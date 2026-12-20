#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Copy-on-Write (`mprotect`) snapshot engine and canonical 4 KiB Merkle page tree.
//!
//! `detwasm-snap` provides sub-millisecond time-travel snapshots for WebAssembly linear
//! memory without duplicating unmodified pages:
//! - [`TrackedRegion`] wraps an `mmap`ped Wasm linear memory and intercepts first writes
//!   via `SIGSEGV`/`SIGBUS` dirty-page tracking.
//! - [`PageTree`] stores canonical 4 KiB pages in a persistent 64-way Merkle radix tree
//!   for structural sharing and O(dirty pages) root hash updates.
//! - [`SnapshotStore`] retains multi-node [`ClusterSnapshot`]s in a deterministic
//!   `BTreeMap` with explicit reference-counted pruning.

/// High-density `XorDelta4K`, SIMD page diffing, `CasSlabArena`, `SpinBitstate`, and `Revolve`.
pub mod delta;
/// Persistent 4 KiB canonical Merkle page tree.
pub mod page_tree;
/// 3-tier adaptive dirty-page tracker for Wasm linear memory.
pub mod tracked_region;

use std::collections::BTreeMap;
use std::sync::Arc;

pub use delta::{
    CasSlabArena, DEFAULT_SPIN_BITSTATE_BYTES, DeltaError, DeltaPageHeader, PageId, RevolveAction,
    SLAB_CHUNK_BYTES, SLAB_CLASS_SIZES, SpinBitstate, XOR_DELTA_MAX_LEN, braid_recency_keep_steps,
    revolve_beta, revolve_binomial_split, revolve_min_sweeps, revolve_reverse_schedule,
    simd_page_is_zero_4k, simd_pages_equal_4k, xor_delta_apply_inplace, xor_delta_encode,
    xor_delta_reconstruct,
};
use detwasm_types::{
    DetRngState, DetVal, IncarnationId, NodeId, PageHash, RngVersion, SimTimeNs, SnapshotId,
};
pub use page_tree::{MAX_PAGE_TREE_BYTES, PageTree, SNAP_PAGE_SIZE, zobrist_mix128};
pub use tracked_region::{
    DirtyBackendTier, SMALL_HEAP_THRESHOLD, TrackedRegion, host_os_page_size,
    probe_dirty_backend_tier, recommended_tier_for_heap, snapshot_backend_name,
};

#[inline]
const fn rng_version_tag(version: RngVersion) -> u8 {
    match version {
        RngVersion::V1LegacyModulo => 1,
        RngVersion::V2LemireUnbiased => 2,
    }
}

/// Serializable snapshot of a single Wasm `funcref` table (size + canonical function indices).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableSnapshot {
    /// Current element count of the Wasm table.
    pub size: u32,
    /// Per-slot canonical function index (`None` for null `funcref`).
    pub slots: Vec<Option<u32>>,
}

/// Full quiescent snapshot of a single Wasm node.
#[derive(Clone)]
pub struct NodeSnapshot {
    /// Dense node identifier.
    pub node_id: NodeId,
    /// Active restart incarnation at capture time.
    pub incarnation: IncarnationId,
    /// Persistent Merkle page tree of Wasm linear memory.
    pub memory: PageTree,
    /// Exported Wasm mutable globals sorted canonically by name.
    pub globals: Arc<BTreeMap<String, DetVal>>,
    /// Exported Wasm `funcref` tables sorted canonically by name.
    pub tables: Arc<BTreeMap<String, TableSnapshot>>,
    /// Exact PRNG state for the node's isolated stream.
    pub rng: DetRngState,
    /// Optional isolated fault/buggify PRNG state (preserved across snapshots and hashed when set).
    pub fault_rng: Option<DetRngState>,
    /// Domain-separated BLAKE3 digest covering all fields above.
    pub state_hash: PageHash,
}

impl NodeSnapshot {
    /// Computes the canonical BLAKE3 digest of a node's complete quiescent state.
    ///
    /// Length-prefixes all variable-sized strings and tables so distinct structures
    /// cannot collide across field boundaries.
    pub fn compute_hash(
        node_id: NodeId,
        incarnation: IncarnationId,
        memory: &PageTree,
        globals: &BTreeMap<String, DetVal>,
        tables: &BTreeMap<String, TableSnapshot>,
        rng: &DetRngState,
    ) -> PageHash {
        let mut h = blake3::Hasher::new();
        h.update(b"detwasm-node-snap-v2:");
        h.update(&node_id.0.to_le_bytes());
        h.update(&incarnation.0.to_le_bytes());
        h.update(&memory.root_hash.0);
        h.update(&(globals.len() as u64).to_le_bytes());
        for (k, v) in globals {
            h.update(&(k.len() as u64).to_le_bytes());
            h.update(k.as_bytes());
            match v {
                DetVal::I32(x) => {
                    h.update(&[1]);
                    h.update(&x.to_le_bytes());
                }
                DetVal::I64(x) => {
                    h.update(&[2]);
                    h.update(&x.to_le_bytes());
                }
                DetVal::F32Bits(x) => {
                    h.update(&[3]);
                    h.update(&x.to_le_bytes());
                }
                DetVal::F64Bits(x) => {
                    h.update(&[4]);
                    h.update(&x.to_le_bytes());
                }
                DetVal::V128Bits(x) => {
                    h.update(&[5]);
                    h.update(&x.to_le_bytes());
                }
            }
        }
        h.update(&(tables.len() as u64).to_le_bytes());
        for (name, tbl) in tables {
            h.update(&(name.len() as u64).to_le_bytes());
            h.update(name.as_bytes());
            h.update(&tbl.size.to_le_bytes());
            h.update(&(tbl.slots.len() as u64).to_le_bytes());
            for slot in &tbl.slots {
                match slot {
                    None => {
                        h.update(&[0]);
                    }
                    Some(idx) => {
                        h.update(&[1]);
                        h.update(&idx.to_le_bytes());
                    }
                }
            }
        }
        h.update(&rng.seed);
        h.update(&rng.stream.to_le_bytes());
        h.update(&rng.word_pos.to_le_bytes());
        h.update(&[rng_version_tag(rng.version)]);
        PageHash(*h.finalize().as_bytes())
    }

    /// Computes the canonical BLAKE3 digest including an optional isolated `fault_rng` stream.
    pub fn compute_hash_with_fault_rng(
        node_id: NodeId,
        incarnation: IncarnationId,
        memory: &PageTree,
        globals: &BTreeMap<String, DetVal>,
        tables: &BTreeMap<String, TableSnapshot>,
        rng: &DetRngState,
        fault_rng: Option<&DetRngState>,
    ) -> PageHash {
        let base = Self::compute_hash(node_id, incarnation, memory, globals, tables, rng);
        match fault_rng {
            None => base,
            Some(fr) => {
                let mut h = blake3::Hasher::new();
                h.update(b"detwasm-node-snap-fault-rng-v1:");
                h.update(&base.0);
                h.update(&fr.seed);
                h.update(&fr.stream.to_le_bytes());
                h.update(&fr.word_pos.to_le_bytes());
                h.update(&[rng_version_tag(fr.version)]);
                PageHash(*h.finalize().as_bytes())
            }
        }
    }
}

/// Atomic multi-node simulation snapshot stored in [`SnapshotStore`].
#[derive(Clone)]
pub struct ClusterSnapshot<S> {
    /// Unique snapshot identifier assigned by [`SnapshotStore::insert`].
    pub id: SnapshotId,
    /// Optional parent snapshot for branching exploration trees.
    pub parent: Option<SnapshotId>,
    /// Logical simulation timestamp when the snapshot was captured.
    pub now: SimTimeNs,
    /// Per-node quiescent snapshots in deterministic `NodeId` order.
    pub nodes: Arc<Vec<NodeSnapshot>>,
    /// Generic simulator state (queues, partitions, pending timers, VFS).
    pub sim_state: Arc<S>,
    /// Canonical BLAKE3 digest over `(now, nodes)`.
    pub cluster_hash: PageHash,
    /// O(N)-computed 128-bit Zobrist XOR-hash combining all nodes' `PageTree::zobrist_hash`.
    pub zobrist_hash: u128,
}

impl<S> ClusterSnapshot<S> {
    /// Computes the canonical BLAKE3 digest over simulation time and all node hashes.
    pub fn compute_cluster_hash(now: SimTimeNs, nodes: &[NodeSnapshot]) -> PageHash {
        let mut h = blake3::Hasher::new();
        h.update(b"detwasm-cluster-snap-v1:");
        h.update(&now.0.to_le_bytes());
        for n in nodes {
            h.update(&n.node_id.0.to_le_bytes());
            h.update(&n.state_hash.0);
        }
        PageHash(*h.finalize().as_bytes())
    }

    /// Computes a fast 128-bit Zobrist cluster state digest over `(now, nodes)`.
    ///
    /// Incorporates each node's full `state_hash` (covering globals, tables, RNGs, incarnation,
    /// and linear memory) alongside `memory.zobrist_hash` so non-memory mutations always alter
    /// the resulting 128-bit Zobrist digest.
    pub fn compute_cluster_zobrist(now: SimTimeNs, nodes: &[NodeSnapshot]) -> u128 {
        let mut acc = u128::from(now.0).wrapping_mul(0x9E37_79B9_7F4A_7C15_D1B5_4A32_D192_ED03);
        for n in nodes {
            let h_lo = u128::from_le_bytes(n.state_hash.0[0..16].try_into().unwrap());
            let h_hi = u128::from_le_bytes(n.state_hash.0[16..32].try_into().unwrap());
            let state_mix = h_lo ^ h_hi.rotate_left(47);
            let node_mix = (u128::from(n.node_id.0) << 64) ^ u128::from(n.incarnation.0);
            let combined = (n.memory.zobrist_hash ^ state_mix)
                .rotate_left((n.node_id.0.wrapping_mul(13)) & 127)
                ^ node_mix.wrapping_mul(0xD6E8_FEB8_6659_FD93_94D0_49BB_1331_11EB);
            acc ^= combined;
        }
        acc
    }
}

/// Doom `z_zone.c`-inspired eviction priority tier for retained snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PurgeTag {
    /// Never evicted automatically (root checkpoint, user-pinned states, failing witnesses).
    Pinned,
    /// Active multiverse beam frontier or Studio scrub cursor neighborhood.
    Frontier,
    /// Cold cached state evictable in O(1) while preserving its compact [`EliteRecipe`].
    Cache,
}

/// Elite (1984) / Doom `.LMP`-inspired compact regeneration recipe retained after a
/// [`PurgeTag::Cache`] snapshot is evicted under memory pressure (`<= 48` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EliteRecipe {
    /// Evicted snapshot identifier.
    pub snapshot_id: SnapshotId,
    /// Nearest surviving ancestor checkpoint (if any) from which deterministic replay can resume.
    pub ancestor_id: Option<SnapshotId>,
    /// Root simulation seed.
    pub root_seed: u64,
    /// Target simulation step to replay up to.
    pub target_step: u64,
    /// Deterministic hash of the branch choice chain leading to this snapshot.
    pub branch_hash: u64,
}

struct SnapshotEntry<S> {
    snapshot: ClusterSnapshot<S>,
    refcount: u32,
    tag: PurgeTag,
    meta_bytes: usize,
    recipe: Option<EliteRecipe>,
    /// Per-node sorted `(page_idx, PageId)` handles owned in [`SnapshotStore::slab`].
    slab_pages: Vec<Vec<(usize, PageId)>>,
    /// Number of pages stored as Depth-1 `XorDelta4K` entries in this snapshot.
    delta_page_count: usize,
}

/// Queries the current process Resident Set Size (RSS) in bytes via `/proc/self/statm` on Linux.
///
/// Synchronous and reliable on both bare-metal Linux and gVisor Sentry containers.
pub fn process_rss_bytes() -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
        let resident_pages: usize = statm.split_whitespace().nth(1)?.parse().ok()?;
        Some(resident_pages.saturating_mul(host_os_page_size()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Queries cgroup v2 or v1 memory utilization ratio (`0.0..=1.0+`) if a finite limit is configured.
///
/// Intended as an opt-in high-water circuit breaker (`> 0.82`) alongside [`process_rss_bytes`].
/// Because reading host `/sys/fs/cgroup` reflects ambient OS memory pressure, cgroup-based
/// cache shedding is disabled (`None`) by default to preserve bit-for-bit deterministic eviction.
pub fn cgroup_memory_ratio() -> Option<f64> {
    #[cfg(target_os = "linux")]
    {
        // cgroup v2: /sys/fs/cgroup/memory.current and memory.max
        if let (Ok(cur_s), Ok(max_s)) = (
            std::fs::read_to_string("/sys/fs/cgroup/memory.current"),
            std::fs::read_to_string("/sys/fs/cgroup/memory.max"),
        ) {
            let max_trim = max_s.trim();
            if max_trim != "max"
                && let (Ok(cur), Ok(max)) = (cur_s.trim().parse::<u64>(), max_trim.parse::<u64>())
                && max > 0
            {
                return Some(cur as f64 / max as f64);
            }
        }
        // cgroup v1 fallback
        if let (Ok(cur_s), Ok(max_s)) = (
            std::fs::read_to_string("/sys/fs/cgroup/memory/memory.usage_in_bytes"),
            std::fs::read_to_string("/sys/fs/cgroup/memory/memory.limit_in_bytes"),
        ) && let (Ok(cur), Ok(max)) = (cur_s.trim().parse::<u64>(), max_s.trim().parse::<u64>())
            && max > 0
            && max < (1u64 << 50)
        {
            return Some(cur as f64 / max as f64);
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Recommended opt-in cgroup memory utilization high-water threshold for host-pressure shedding
/// (disabled by default; enabling introduces host-dependent eviction timing).
pub const DEFAULT_CGROUP_HIGH_WATER_RATIO: f64 = 0.82;

/// Maximum evicted [`EliteRecipe`] entries retained before pruning oldest IDs.
const MAX_EVICTED_RECIPES: usize = 65_536;

/// Deterministic `BTreeMap`-backed CoW snapshot store with refcounted pruning,
/// Doom [`PurgeTag`] tiers, [`EliteRecipe`] eviction survival, `BudgetDAG-GC`,
/// and an embedded 256-bit BLAKE3-deduplicated Depth-1 `XorDelta4K` [`CasSlabArena`].
pub struct SnapshotStore<S> {
    next_id: u64,
    entries: BTreeMap<SnapshotId, SnapshotEntry<S>>,
    evicted_recipes: BTreeMap<SnapshotId, EliteRecipe>,
    /// Live child counts per snapshot so eviction always prunes DAG leaves before ancestors.
    child_counts: BTreeMap<SnapshotId, usize>,
    /// Refcounts of unique non-zero 4 KiB `PageTree` leaf `Arc`s (keyed by pointer address).
    page_refcounts: BTreeMap<usize, u32>,
    meta_bytes: usize,
    tracked_bytes: usize,
    memory_budget_bytes: Option<usize>,
    cgroup_high_water_ratio: Option<f64>,
    slab: CasSlabArena,
    slab_enabled: bool,
    total_delta_pages: usize,
}

impl<S> Default for SnapshotStore<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> SnapshotStore<S> {
    /// Creates an empty snapshot store starting IDs at `SnapshotId(1)`.
    ///
    /// By default, the secondary [`CasSlabArena`] is disabled to avoid duplicating `PageTree`
    /// pages and re-hashing with BLAKE3 when restores go directly through [`PageTree`]. Use
    /// [`Self::with_slab_arena`] to opt into Depth-1 `XorDelta4K` slab storage.
    pub fn new() -> Self {
        Self {
            next_id: 1,
            entries: BTreeMap::new(),
            evicted_recipes: BTreeMap::new(),
            child_counts: BTreeMap::new(),
            page_refcounts: BTreeMap::new(),
            meta_bytes: 0,
            tracked_bytes: 0,
            memory_budget_bytes: None,
            cgroup_high_water_ratio: None,
            slab: CasSlabArena::new(),
            slab_enabled: false,
            total_delta_pages: 0,
        }
    }

    /// Creates an empty snapshot store with the Depth-1 `XorDelta4K` [`CasSlabArena`] enabled.
    ///
    /// Leaf buffers are offloaded into `CasSlabArena` without retaining duplicate 4 KiB
    /// `PageTree` leaves, falling back to `PageTree` automatically if slab allocation hits OOM.
    pub fn with_slab_arena() -> Self {
        let mut store = Self::new();
        store.slab_enabled = true;
        store
    }

    /// Configures a soft/hard memory budget in bytes for `BudgetDAG-GC` eviction.
    pub fn set_memory_budget_bytes(&mut self, budget: Option<usize>) {
        self.memory_budget_bytes = budget;
        if let Some(limit) = budget {
            self.evict_to_budget(limit);
        }
    }

    /// Returns the configured memory budget in bytes (if any).
    pub fn memory_budget_bytes(&self) -> Option<usize> {
        self.memory_budget_bytes
    }

    /// Configures the cgroup memory utilization high-water threshold (opt-in; `None` by default).
    pub fn set_cgroup_high_water_ratio(&mut self, ratio: Option<f64>) {
        self.cgroup_high_water_ratio = ratio;
    }

    /// Returns the configured cgroup memory utilization high-water threshold (if any).
    pub fn cgroup_high_water_ratio(&self) -> Option<f64> {
        self.cgroup_high_water_ratio
    }

    /// Checks [`cgroup_memory_ratio`] against [`Self::cgroup_high_water_ratio`] and sheds
    /// unretained [`PurgeTag::Cache`] leaves (and trims to half budget if configured) when exceeded.
    pub fn enforce_memory_pressure(&mut self) -> Vec<SnapshotId> {
        self.enforce_memory_pressure_with_ratio(cgroup_memory_ratio(), None)
    }

    fn enforce_memory_pressure_with_ratio(
        &mut self,
        ratio: Option<f64>,
        exclude_id: Option<SnapshotId>,
    ) -> Vec<SnapshotId> {
        let (Some(r), Some(limit)) = (ratio, self.cgroup_high_water_ratio) else {
            return Vec::new();
        };
        if r <= limit {
            return Vec::new();
        }
        let mut evicted = self.evict_cache_tier_excluding(exclude_id);
        if let Some(budget) = self.memory_budget_bytes {
            let half = budget / 2;
            if self.tracked_bytes > half {
                evicted.extend(self.evict_to_budget_excluding(half, exclude_id));
            }
        }
        evicted
    }

    /// Returns total estimated tracked bytes across all currently live snapshots.
    pub fn tracked_bytes(&self) -> usize {
        self.tracked_bytes
    }

    #[inline]
    fn recompute_tracked_bytes(&mut self) {
        self.tracked_bytes = self
            .meta_bytes
            .saturating_add(self.slab.live_bytes())
            .saturating_add(self.page_refcounts.len().saturating_mul(SNAP_PAGE_SIZE));
    }

    #[inline]
    fn is_leaf(&self, id: SnapshotId) -> bool {
        self.child_counts.get(&id).copied().unwrap_or(0) == 0
    }

    fn retain_page_tree_refs(&mut self, nodes: &[NodeSnapshot]) {
        for node in nodes {
            node.memory.for_each_non_zero_page_arc(|_, arc| {
                let key = Arc::as_ptr(arc) as usize;
                *self.page_refcounts.entry(key).or_insert(0) += 1;
            });
        }
    }

    fn release_page_tree_refs(&mut self, nodes: &[NodeSnapshot]) {
        for node in nodes {
            node.memory.for_each_non_zero_page_arc(|_, arc| {
                let key = Arc::as_ptr(arc) as usize;
                if let Some(rc) = self.page_refcounts.get_mut(&key) {
                    *rc = rc.saturating_sub(1);
                    if *rc == 0 {
                        self.page_refcounts.remove(&key);
                    }
                }
            });
        }
    }

    /// Inserts a new cluster snapshot with initial refcount `1` and [`PurgeTag::Frontier`].
    pub fn insert(
        &mut self,
        parent: Option<SnapshotId>,
        now: SimTimeNs,
        nodes: Vec<NodeSnapshot>,
        sim_state: S,
    ) -> SnapshotId {
        self.insert_with_tag(parent, now, nodes, sim_state, PurgeTag::Frontier, None)
    }

    /// Inserts a cluster snapshot with an explicit Doom [`PurgeTag`] and optional [`EliteRecipe`].
    ///
    /// If a memory budget is configured and exceeded, automatically runs `BudgetDAG-GC` to
    /// evict [`PurgeTag::Cache`] leaves first (retaining their compact recipes).
    pub fn insert_with_tag(
        &mut self,
        parent: Option<SnapshotId>,
        now: SimTimeNs,
        mut nodes: Vec<NodeSnapshot>,
        sim_state: S,
        tag: PurgeTag,
        mut recipe: Option<EliteRecipe>,
    ) -> SnapshotId {
        assert!(
            nodes.iter().all(|n| !n.memory.is_stripped()),
            "cannot insert stripped PageTree into SnapshotStore; reconstruct leaves first"
        );
        let id = SnapshotId(self.next_id);
        self.next_id += 1;
        if let Some(r) = recipe.as_mut() {
            r.snapshot_id = id;
            if r.ancestor_id.is_none() {
                r.ancestor_id = parent;
            }
        }
        let cluster_hash = ClusterSnapshot::<S>::compute_cluster_hash(now, &nodes);
        let zobrist_hash = ClusterSnapshot::<S>::compute_cluster_zobrist(now, &nodes);

        let mut slab_pages: Vec<Vec<(usize, PageId)>> = Vec::new();
        let mut delta_page_count = 0usize;
        let mut slab_stored = false;

        if self.slab_enabled {
            slab_pages.reserve(nodes.len());
            let mut oom = false;
            for (node_idx, node) in nodes.iter().enumerate() {
                let parent_info = parent.and_then(|pid| self.entries.get(&pid)).and_then(|e| {
                    let pnode = e.snapshot.nodes.get(node_idx)?;
                    let phandles = e.slab_pages.get(node_idx)?;
                    Some((
                        pnode.memory.byte_len,
                        pnode.memory.root_hash,
                        phandles.clone(),
                    ))
                });

                let mut node_handles = Vec::new();
                if let Some((p_len, p_hash, phandles)) = parent_info {
                    if p_len == node.memory.byte_len && p_hash == node.memory.root_hash {
                        node_handles.reserve(phandles.len());
                        for &(p_idx, p_pid) in &phandles {
                            self.slab.retain(p_pid);
                            if p_pid.is_delta() {
                                delta_page_count += 1;
                            }
                            node_handles.push((p_idx, p_pid));
                        }
                    } else {
                        node.memory.for_each_non_zero_page(|page_idx, page_bytes| {
                            if oom {
                                return;
                            }
                            let res = if let Ok(pos) =
                                phandles.binary_search_by_key(&page_idx, |(idx, _)| *idx)
                            {
                                self.slab
                                    .store_delta_or_keyframe(phandles[pos].1, page_bytes)
                                    .or_else(|_| self.slab.try_store_keyframe(page_bytes))
                            } else {
                                self.slab.try_store_keyframe(page_bytes)
                            };
                            match res {
                                Ok(pid) => {
                                    if pid.is_delta() {
                                        delta_page_count += 1;
                                    }
                                    node_handles.push((page_idx, pid));
                                }
                                Err(_) => oom = true,
                            }
                        });
                    }
                } else {
                    node.memory.for_each_non_zero_page(|page_idx, page_bytes| {
                        if oom {
                            return;
                        }
                        match self.slab.try_store_keyframe(page_bytes) {
                            Ok(pid) => node_handles.push((page_idx, pid)),
                            Err(_) => oom = true,
                        }
                    });
                }
                slab_pages.push(node_handles);
                if oom {
                    break;
                }
            }
            if oom {
                for node_handles in &slab_pages {
                    for &(_, pid) in node_handles {
                        self.slab.release(pid);
                    }
                }
                slab_pages.clear();
                delta_page_count = 0;
            } else {
                // Drop duplicate 4 KiB PageTree leaves now that CasSlabArena owns the payloads.
                for node in &mut nodes {
                    node.memory.strip_leaves_preserving_hashes();
                }
                slab_stored = true;
            }
        }

        if !slab_stored {
            self.retain_page_tree_refs(&nodes);
        }

        let meta_bytes = 512usize.saturating_add(
            nodes
                .iter()
                .map(|n| n.globals.len().saturating_mul(64) + n.tables.len().saturating_mul(128))
                .sum::<usize>(),
        );
        let snap = ClusterSnapshot {
            id,
            parent,
            now,
            nodes: Arc::new(nodes),
            sim_state: Arc::new(sim_state),
            cluster_hash,
            zobrist_hash,
        };
        if let Some(pid) = parent
            && self.entries.contains_key(&pid)
        {
            *self.child_counts.entry(pid).or_insert(0) += 1;
        }
        self.meta_bytes = self.meta_bytes.saturating_add(meta_bytes);
        self.total_delta_pages = self.total_delta_pages.saturating_add(delta_page_count);
        self.entries.insert(
            id,
            SnapshotEntry {
                snapshot: snap,
                refcount: 1,
                tag,
                meta_bytes,
                recipe,
                slab_pages,
                delta_page_count,
            },
        );
        self.recompute_tracked_bytes();
        if let Some(limit) = self.memory_budget_bytes
            && self.tracked_bytes > limit
        {
            self.evict_to_budget_excluding(limit, Some(id));
        }
        if id.0.is_multiple_of(256) && self.cgroup_high_water_ratio.is_some() {
            self.enforce_memory_pressure_with_ratio(cgroup_memory_ratio(), Some(id));
        }
        id
    }

    /// Reconstructs a full [`PageTree`] for `(snap_id, node_idx)` from [`CasSlabArena`]
    /// when leaf buffers were offloaded to the slab, or clones the retained [`PageTree`].
    pub fn reconstruct_node_page_tree(
        &self,
        snap_id: SnapshotId,
        node_idx: usize,
    ) -> Option<PageTree> {
        let entry = self.entries.get(&snap_id)?;
        let node = entry.snapshot.nodes.get(node_idx)?;
        if !node.memory.is_stripped() {
            return Some(node.memory.clone());
        }
        let handles = entry.slab_pages.get(node_idx)?;
        let mut updates: Vec<(usize, Option<Arc<[u8; SNAP_PAGE_SIZE]>>)> =
            Vec::with_capacity(handles.len());
        for &(page_idx, pid) in handles {
            let mut buf = [0u8; SNAP_PAGE_SIZE];
            self.slab.resolve_page(pid, &mut buf).ok()?;
            updates.push((page_idx, Some(Arc::new(buf))));
        }
        let rebuilt =
            PageTree::empty(node.memory.byte_len).apply_dirty_batch(node.memory.byte_len, &updates);
        if rebuilt.root_hash != node.memory.root_hash {
            return None;
        }
        Some(rebuilt)
    }

    /// Computes a [`NodeStateDiff`] between two stored snapshots for `node_idx`, automatically
    /// reconstructing stripped slab-backed [`PageTree`]s before diffing.
    pub fn diff_node_snapshots_by_id(
        &self,
        left_snap: SnapshotId,
        right_snap: SnapshotId,
        node_idx: usize,
        max_byte_spans: usize,
    ) -> Option<NodeStateDiff> {
        let left_node = self.entries.get(&left_snap)?.snapshot.nodes.get(node_idx)?;
        let right_node = self
            .entries
            .get(&right_snap)?
            .snapshot
            .nodes
            .get(node_idx)?;
        let mut left_owned;
        let left_ref = if left_node.memory.is_stripped() {
            left_owned = left_node.clone();
            left_owned.memory = self.reconstruct_node_page_tree(left_snap, node_idx)?;
            &left_owned
        } else {
            left_node
        };
        let mut right_owned;
        let right_ref = if right_node.memory.is_stripped() {
            right_owned = right_node.clone();
            right_owned.memory = self.reconstruct_node_page_tree(right_snap, node_idx)?;
            &right_owned
        } else {
            right_node
        };
        Some(diff_node_snapshots(left_ref, right_ref, max_byte_spans))
    }

    /// Returns total live bytes occupied inside the embedded [`CasSlabArena`].
    pub fn slab_live_bytes(&self) -> usize {
        self.slab.live_bytes()
    }

    /// Returns the number of unique 256-bit BLAKE3-deduplicated keyframes in [`CasSlabArena`].
    pub fn slab_unique_keyframes(&self) -> usize {
        self.slab.unique_keyframes()
    }

    /// Returns the number of 2 MiB slab chunks currently empty (and `MADV_DONTNEED`-reclaimed on Linux).
    pub fn slab_empty_chunks(&self) -> usize {
        self.slab.empty_chunks()
    }

    /// Returns the total number of live Depth-1 `XorDelta4K` page entries stored across retained snapshots.
    pub fn slab_delta_page_count(&self) -> usize {
        self.total_delta_pages
    }

    /// Looks up the packed [`PageId`] inside [`CasSlabArena`] for `(snap_id, node_idx, page_idx)`.
    pub fn slab_page_id(
        &self,
        snap_id: SnapshotId,
        node_idx: usize,
        page_idx: usize,
    ) -> Option<PageId> {
        let entry = self.entries.get(&snap_id)?;
        let handles = entry.slab_pages.get(node_idx)?;
        handles
            .binary_search_by_key(&page_idx, |(idx, _)| *idx)
            .ok()
            .map(|pos| handles[pos].1)
    }

    /// Attempts an in-place Depth-1 `XorDelta4K` page transition directly on `live_page`
    /// between `resident_snap` and `target_snap` without copying a full 4 KiB page.
    pub fn try_restore_page_inplace(
        &self,
        resident_snap: SnapshotId,
        target_snap: SnapshotId,
        node_idx: usize,
        page_idx: usize,
        live_page: &mut [u8; SNAP_PAGE_SIZE],
    ) -> Result<bool, DeltaError> {
        let (Some(res_pid), Some(tgt_pid)) = (
            self.slab_page_id(resident_snap, node_idx, page_idx),
            self.slab_page_id(target_snap, node_idx, page_idx),
        ) else {
            return Ok(false);
        };
        self.slab
            .try_apply_inplace_between(res_pid, tgt_pid, live_page)
    }

    /// Restores a live [`TrackedRegion`] for `node_idx` to `target_snap`, automatically taking
    /// the [`CasSlabArena`] Depth-1 `XorDelta4K` in-place fast path when `resident_snap` is known
    /// and a page has not been dirtied since `resident_snap`.
    /// # Safety
    /// Caller must guarantee the Wasm store owning `region` is quiescent (no concurrent guest or
    /// host memory access during in-place restoration).
    pub unsafe fn restore_node_memory(
        &self,
        resident_snap: Option<SnapshotId>,
        target_snap: SnapshotId,
        node_idx: usize,
        current_tree: &PageTree,
        region: &TrackedRegion,
    ) -> std::io::Result<usize> {
        let target_node = self
            .entries
            .get(&target_snap)
            .and_then(|e| e.snapshot.nodes.get(node_idx))
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("target snapshot {target_snap:?} / node {node_idx} not found"),
                )
            })?;
        let reconstructed = if target_node.memory.is_stripped() {
            Some(
                self.reconstruct_node_page_tree(target_snap, node_idx)
                    .ok_or_else(|| {
                        std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "failed to reconstruct slab PageTree for {target_snap:?} / node {node_idx}"
                            ),
                        )
                    })?,
            )
        } else {
            None
        };
        let target_mem = reconstructed.as_ref().unwrap_or(&target_node.memory);
        unsafe {
            region.restore_in_place_with_delta(current_tree, target_mem, |page_idx, live| {
                let Some(res_id) = resident_snap else {
                    return false;
                };
                self.try_restore_page_inplace(res_id, target_snap, node_idx, page_idx, live)
                    .unwrap_or(false)
            })
        }
    }

    /// Updates the Doom [`PurgeTag`] for an existing snapshot.
    pub fn set_purge_tag(&mut self, id: SnapshotId, tag: PurgeTag) -> bool {
        if let Some(e) = self.entries.get_mut(&id) {
            e.tag = tag;
            true
        } else {
            false
        }
    }

    /// Returns the [`PurgeTag`] of a live snapshot.
    pub fn purge_tag(&self, id: SnapshotId) -> Option<PurgeTag> {
        self.entries.get(&id).map(|e| e.tag)
    }

    /// Looks up a retained snapshot by ID.
    pub fn get(&self, id: SnapshotId) -> Option<&ClusterSnapshot<S>> {
        self.entries.get(&id).map(|e| &e.snapshot)
    }

    /// Returns `true` if `id` is currently live in the store.
    pub fn contains(&self, id: SnapshotId) -> bool {
        self.entries.contains_key(&id)
    }

    /// Looks up the surviving [`EliteRecipe`] for a live or evicted snapshot.
    pub fn elite_recipe(&self, id: SnapshotId) -> Option<&EliteRecipe> {
        if let Some(e) = self.entries.get(&id) {
            return e.recipe.as_ref();
        }
        self.evicted_recipes.get(&id)
    }

    /// Number of evicted snapshots whose compact [`EliteRecipe`] is still indexed.
    pub fn evicted_recipe_count(&self) -> usize {
        self.evicted_recipes.len()
    }

    /// Evicts unretained (`refcount <= 1`) [`PurgeTag::Cache`] leaf snapshots (Apollo Tier-1 shed),
    /// keeping their [`EliteRecipe`]s and preserving live ancestors. Returns the evicted count.
    pub fn evict_cache_tier(&mut self) -> usize {
        self.evict_cache_tier_with_ids().len()
    }

    /// Evicts unretained [`PurgeTag::Cache`] leaf snapshots and returns the evicted [`SnapshotId`]s.
    pub fn evict_cache_tier_with_ids(&mut self) -> Vec<SnapshotId> {
        self.evict_cache_tier_excluding(None)
    }

    /// Evicts unretained [`PurgeTag::Cache`] leaf snapshots except `exclude_id`, returning evicted IDs.
    pub fn evict_cache_tier_excluding(
        &mut self,
        exclude_id: Option<SnapshotId>,
    ) -> Vec<SnapshotId> {
        let mut evicted = Vec::new();
        loop {
            let victim = self
                .entries
                .iter()
                .find(|(id, e)| {
                    e.tag == PurgeTag::Cache
                        && e.refcount <= 1
                        && exclude_id != Some(**id)
                        && self.is_leaf(**id)
                })
                .map(|(id, _)| *id);
            let Some(id) = victim else {
                break;
            };
            if self.evict_entry(id) {
                evicted.push(id);
            } else {
                break;
            }
        }
        evicted
    }

    /// Runs deterministic `BudgetDAG-GC` until `tracked_bytes <= target_bytes` or only
    /// [`PurgeTag::Pinned`], live ancestors, or externally retained (`refcount > 1`) entries remain.
    pub fn evict_to_budget(&mut self, target_bytes: usize) -> usize {
        self.evict_to_budget_with_ids(target_bytes).len()
    }

    /// Runs deterministic `BudgetDAG-GC` and returns the evicted [`SnapshotId`]s.
    pub fn evict_to_budget_with_ids(&mut self, target_bytes: usize) -> Vec<SnapshotId> {
        self.evict_to_budget_excluding(target_bytes, None)
    }

    /// Runs deterministic `BudgetDAG-GC` while protecting `exclude_id` from eviction, returning evicted IDs.
    pub fn evict_to_budget_excluding(
        &mut self,
        target_bytes: usize,
        exclude_id: Option<SnapshotId>,
    ) -> Vec<SnapshotId> {
        let mut evicted = Vec::new();
        for tier in [PurgeTag::Cache, PurgeTag::Frontier] {
            while self.tracked_bytes > target_bytes {
                // Evict DAG leaves first so active ancestors (and EliteRecipe::ancestor_id targets)
                // are never pruned while descendants still live.
                let victim = self
                    .entries
                    .iter()
                    .find(|(id, e)| {
                        e.tag == tier
                            && e.refcount <= 1
                            && exclude_id != Some(**id)
                            && self.is_leaf(**id)
                    })
                    .map(|(id, _)| *id);
                let Some(id) = victim else {
                    break;
                };
                if self.evict_entry(id) {
                    evicted.push(id);
                } else {
                    break;
                }
            }
        }
        evicted
    }

    fn release_entry_resources(&mut self, id: SnapshotId, entry: &SnapshotEntry<S>) {
        self.meta_bytes = self.meta_bytes.saturating_sub(entry.meta_bytes);
        self.total_delta_pages = self
            .total_delta_pages
            .saturating_sub(entry.delta_page_count);
        if entry.slab_pages.is_empty() {
            self.release_page_tree_refs(&entry.snapshot.nodes);
        } else {
            for node_handles in &entry.slab_pages {
                for &(_, pid) in node_handles {
                    self.slab.release(pid);
                }
            }
        }
        if let Some(pid) = entry.snapshot.parent
            && let Some(cnt) = self.child_counts.get_mut(&pid)
        {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.child_counts.remove(&pid);
            }
        }
        self.child_counts.remove(&id);
        self.recompute_tracked_bytes();
    }

    fn evict_entry(&mut self, id: SnapshotId) -> bool {
        let Some(entry) = self.entries.remove(&id) else {
            return false;
        };
        self.release_entry_resources(id, &entry);
        if let Some(recipe) = entry.recipe {
            if self.evicted_recipes.len() >= MAX_EVICTED_RECIPES
                && let Some(&oldest) = self.evicted_recipes.keys().next()
            {
                self.evicted_recipes.remove(&oldest);
            }
            self.evicted_recipes.insert(id, recipe);
        }
        true
    }

    /// Increments the reference count for `id`, returning `false` if not present.
    pub fn retain(&mut self, id: SnapshotId) -> bool {
        if let Some(e) = self.entries.get_mut(&id) {
            e.refcount = e
                .refcount
                .checked_add(1)
                .expect("SnapshotStore refcount overflow");
            true
        } else {
            false
        }
    }

    /// Decrements the reference count for `id`, removing the entry when it reaches zero.
    ///
    /// Returns `true` if the snapshot was evicted, `false` if it remains retained or did not exist.
    pub fn release(&mut self, id: SnapshotId) -> bool {
        let should_remove = if let Some(e) = self.entries.get_mut(&id) {
            e.refcount = e.refcount.saturating_sub(1);
            e.refcount == 0
        } else {
            return false;
        };
        if should_remove {
            if let Some(entry) = self.entries.remove(&id) {
                self.release_entry_resources(id, &entry);
            }
            true
        } else {
            false
        }
    }

    /// Iterates over all live [`ClusterSnapshot`]s currently retained in the store.
    pub fn iter_snapshots(&self) -> impl Iterator<Item = &ClusterSnapshot<S>> {
        self.entries.values().map(|e| &e.snapshot)
    }

    /// Returns the number of live snapshots currently retained in the store.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no snapshots are retained.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Single contiguous byte-level linear-memory difference between two [`NodeSnapshot`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryByteDiff {
    /// Starting byte offset inside Wasm linear memory.
    pub byte_offset: usize,
    /// Bytes observed in the left (reference) snapshot (capped at 16 bytes per span).
    pub left: Vec<u8>,
    /// Bytes observed in the right (candidate) snapshot (capped at 16 bytes per span).
    pub right: Vec<u8>,
}

/// Single exported Wasm mutable global difference between two [`NodeSnapshot`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalValDiff {
    /// Exported Wasm global name.
    pub name: String,
    /// Value in the left snapshot (`None` if absent).
    pub left: Option<DetVal>,
    /// Value in the right snapshot (`None` if absent).
    pub right: Option<DetVal>,
}

/// Byte-exact structural diff between two quiescent [`NodeSnapshot`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStateDiff {
    /// Target node identifier.
    pub node_id: NodeId,
    /// Linear memory byte length in the left snapshot.
    pub memory_len_left: usize,
    /// Linear memory byte length in the right snapshot.
    pub memory_len_right: usize,
    /// Differing exported Wasm mutable globals (sorted by name).
    pub global_diffs: Vec<GlobalValDiff>,
    /// First `max_byte_spans` contiguous differing byte spans across diverged 4 KiB pages.
    pub memory_diffs: Vec<MemoryByteDiff>,
    /// Total number of 4 KiB pages whose contents differed.
    pub total_differing_pages: usize,
    /// Exported `funcref` table names whose size or slots differ.
    pub table_diffs: Vec<String>,
    /// Whether the node restart incarnation changed (`(left, right)`).
    pub incarnation_diff: Option<(IncarnationId, IncarnationId)>,
    /// Whether the node PRNG or fault PRNG state diverged.
    pub rng_diff: bool,
}

impl NodeStateDiff {
    /// Returns `true` when memory, globals, tables, incarnation, and PRNGs are bit-identical.
    pub fn is_identical(&self) -> bool {
        self.memory_len_left == self.memory_len_right
            && self.global_diffs.is_empty()
            && self.total_differing_pages == 0
            && self.table_diffs.is_empty()
            && self.incarnation_diff.is_none()
            && !self.rng_diff
    }
}

/// Computes an O(differing 4 KiB pages) structural diff of Wasm globals and linear-memory
/// byte spans between `left` and `right` using [`PageTree::diff_to`].
pub fn diff_node_snapshots(
    left: &NodeSnapshot,
    right: &NodeSnapshot,
    max_byte_spans: usize,
) -> NodeStateDiff {
    assert!(
        !left.memory.is_stripped() && !right.memory.is_stripped(),
        "cannot diff stripped NodeSnapshot(s); use SnapshotStore::diff_node_snapshots_by_id or reconstruct leaves first"
    );
    let mut global_diffs = Vec::new();
    let mut keys: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for k in left.globals.keys() {
        keys.insert(k.as_str());
    }
    for k in right.globals.keys() {
        keys.insert(k.as_str());
    }
    for k in keys {
        let lv = left.globals.get(k).copied();
        let rv = right.globals.get(k).copied();
        if lv != rv {
            global_diffs.push(GlobalValDiff {
                name: k.to_string(),
                left: lv,
                right: rv,
            });
        }
    }

    let mut diff_pages = Vec::new();
    left.memory.diff_to(&right.memory, &mut diff_pages);
    diff_pages.sort_unstable_by_key(|(idx, _)| *idx);
    let total_differing_pages = diff_pages.len();

    let zero_page = [0u8; SNAP_PAGE_SIZE];
    let mut memory_diffs = Vec::new();
    for (page_idx, right_opt) in diff_pages {
        if memory_diffs.len() >= max_byte_spans {
            break;
        }
        let l_bytes = left.memory.get_page(page_idx).unwrap_or(&zero_page);
        let r_bytes = right_opt.as_deref().unwrap_or(&zero_page);
        let mut i = 0usize;
        while i < SNAP_PAGE_SIZE && memory_diffs.len() < max_byte_spans {
            if l_bytes[i] != r_bytes[i] {
                let start = i;
                while i < SNAP_PAGE_SIZE && l_bytes[i] != r_bytes[i] {
                    i += 1;
                }
                let preview_end = (start + 16).min(i);
                memory_diffs.push(MemoryByteDiff {
                    byte_offset: page_idx * SNAP_PAGE_SIZE + start,
                    left: l_bytes[start..preview_end].to_vec(),
                    right: r_bytes[start..preview_end].to_vec(),
                });
            } else {
                i += 1;
            }
        }
    }

    let mut table_diffs = Vec::new();
    for (k, lv) in left.tables.iter() {
        match right.tables.get(k) {
            Some(rv) if rv == lv => {}
            _ => table_diffs.push(k.clone()),
        }
    }
    for k in right.tables.keys() {
        if !left.tables.contains_key(k) {
            table_diffs.push(k.clone());
        }
    }
    let incarnation_diff = if left.incarnation != right.incarnation {
        Some((left.incarnation, right.incarnation))
    } else {
        None
    };
    let rng_diff = left.rng != right.rng || left.fault_rng != right.fault_rng;

    NodeStateDiff {
        node_id: left.node_id,
        memory_len_left: left.memory.byte_len,
        memory_len_right: right.memory.byte_len,
        global_diffs,
        memory_diffs,
        total_differing_pages,
        table_diffs,
        incarnation_diff,
        rng_diff,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rng(pos: u128) -> DetRngState {
        DetRngState {
            seed: [0xAB; 32],
            stream: 7,
            word_pos: pos,
            version: detwasm_types::RngVersion::V2LemireUnbiased,
        }
    }

    fn sample_node(node_id: u32, inc: u64, val: i32) -> NodeSnapshot {
        let mem = PageTree::empty(SNAP_PAGE_SIZE);
        let mut globals = BTreeMap::new();
        globals.insert("g_i32".into(), DetVal::I32(val));
        globals.insert("g_i64".into(), DetVal::I64(i64::from(val)));
        globals.insert("g_f32".into(), DetVal::F32Bits(0x3f80_0000));
        globals.insert("g_f64".into(), DetVal::F64Bits(0x3ff0_0000_0000_0000));
        globals.insert("g_v128".into(), DetVal::V128Bits(42));
        let mut tables = BTreeMap::new();
        tables.insert(
            "__indirect_function_table".into(),
            TableSnapshot {
                size: 2,
                slots: vec![Some(0), None],
            },
        );
        let rng = sample_rng(10);
        let state_hash = NodeSnapshot::compute_hash(
            NodeId(node_id),
            IncarnationId(inc),
            &mem,
            &globals,
            &tables,
            &rng,
        );
        NodeSnapshot {
            node_id: NodeId(node_id),
            incarnation: IncarnationId(inc),
            memory: mem,
            globals: Arc::new(globals),
            tables: Arc::new(tables),
            rng,
            fault_rng: None,
            state_hash,
        }
    }

    #[test]
    fn node_snapshot_hash_is_deterministic_and_sensitive_to_changes() {
        let a = sample_node(0, 1, 100);
        let b = sample_node(0, 1, 100);
        assert_eq!(a.state_hash, b.state_hash);

        let diff_node = sample_node(1, 1, 100);
        let diff_inc = sample_node(0, 2, 100);
        let diff_val = sample_node(0, 1, 101);
        assert_ne!(a.state_hash, diff_node.state_hash);
        assert_ne!(a.state_hash, diff_inc.state_hash);
        assert_ne!(a.state_hash, diff_val.state_hash);
    }

    #[test]
    fn cluster_snapshot_hash_sensitive_to_time_and_nodes() {
        let n0 = sample_node(0, 0, 1);
        let n1 = sample_node(1, 0, 2);
        let h_t0 =
            ClusterSnapshot::<()>::compute_cluster_hash(SimTimeNs(0), &[n0.clone(), n1.clone()]);
        let h_t1 =
            ClusterSnapshot::<()>::compute_cluster_hash(SimTimeNs(1), &[n0.clone(), n1.clone()]);
        let h_swapped = ClusterSnapshot::<()>::compute_cluster_hash(SimTimeNs(0), &[n1, n0]);
        assert_ne!(h_t0, h_t1);
        assert_ne!(h_t0, h_swapped);
    }

    #[test]
    fn snapshot_store_refcount_lifecycle_and_parent_chain() {
        let mut store: SnapshotStore<u32> = SnapshotStore::default();
        assert!(store.is_empty());
        assert_eq!(store.len(), 0);

        let s1 = store.insert(None, SimTimeNs(10), vec![sample_node(0, 0, 1)], 111);
        let s2 = store.insert(Some(s1), SimTimeNs(20), vec![sample_node(0, 0, 2)], 222);
        assert_eq!(store.len(), 2);
        assert!(!store.is_empty());
        assert_eq!(store.get(s2).unwrap().parent, Some(s1));
        assert_eq!(*store.get(s2).unwrap().sim_state, 222);

        // Retaining bumps refcount to 2; first release keeps it alive, second evicts it.
        assert!(store.retain(s1));
        assert!(!store.release(s1));
        assert!(store.get(s1).is_some());
        assert!(store.release(s1));
        assert!(store.get(s1).is_none());
        assert_eq!(store.len(), 1);

        // Operations on missing IDs return false cleanly.
        assert!(!store.retain(SnapshotId(999)));
        assert!(!store.release(SnapshotId(999)));
    }

    #[test]
    fn diff_node_snapshots_pinpoints_mutated_globals_and_memory_byte_offsets() {
        let mut p0 = [0u8; SNAP_PAGE_SIZE];
        p0[128] = 0xAA;
        p0[129] = 0xBB;
        let t_left = PageTree::empty(SNAP_PAGE_SIZE)
            .apply_dirty_batch(SNAP_PAGE_SIZE, &[(0, Some(Arc::new(p0)))]);
        let mut p1 = p0;
        p1[128] = 0xCC;
        p1[129] = 0xDD;
        let t_right = PageTree::empty(SNAP_PAGE_SIZE)
            .apply_dirty_batch(SNAP_PAGE_SIZE, &[(0, Some(Arc::new(p1)))]);

        let mut g_left = BTreeMap::new();
        g_left.insert("term".to_string(), DetVal::I32(1));
        let mut g_right = BTreeMap::new();
        g_right.insert("term".to_string(), DetVal::I32(2));

        let rng = detwasm_types::Seed64(1)
            .derive_node_rng(NodeId(0), IncarnationId(0))
            .snapshot();
        let tables = Arc::new(BTreeMap::new());
        let snap_l = NodeSnapshot {
            node_id: NodeId(0),
            incarnation: IncarnationId(0),
            memory: t_left,
            globals: Arc::new(g_left),
            tables: Arc::clone(&tables),
            rng,
            fault_rng: None,
            state_hash: PageHash::ZERO,
        };
        let snap_r = NodeSnapshot {
            node_id: NodeId(0),
            incarnation: IncarnationId(0),
            memory: t_right,
            globals: Arc::new(g_right),
            tables,
            rng,
            fault_rng: None,
            state_hash: PageHash::ZERO,
        };

        let diff = diff_node_snapshots(&snap_l, &snap_r, 8);
        assert!(!diff.is_identical());
        assert_eq!(diff.global_diffs.len(), 1);
        assert_eq!(diff.global_diffs[0].name, "term");
        assert_eq!(diff.total_differing_pages, 1);
        assert_eq!(diff.memory_diffs.len(), 1);
        assert_eq!(diff.memory_diffs[0].byte_offset, 128);
        assert_eq!(diff.memory_diffs[0].left, vec![0xAA, 0xBB]);
        assert_eq!(diff.memory_diffs[0].right, vec![0xCC, 0xDD]);
    }

    #[test]
    fn partial_page_shrink_zeroes_trailing_bytes() {
        let full = [0xABu8; SNAP_PAGE_SIZE];
        let tree = PageTree::empty(SNAP_PAGE_SIZE * 2).apply_dirty_batch(
            SNAP_PAGE_SIZE * 2,
            &[(0, Some(Arc::new(full))), (1, Some(Arc::new(full)))],
        );
        let shrunk = tree.apply_dirty_batch(100, &[]);
        let mut expected_page = [0u8; SNAP_PAGE_SIZE];
        expected_page[..100].fill(0xAB);
        let expected =
            PageTree::empty(100).apply_dirty_batch(100, &[(0, Some(Arc::new(expected_page)))]);
        assert_eq!(shrunk.root_hash, expected.root_hash);
        assert_eq!(shrunk.get_page(0), expected.get_page(0));
    }

    #[test]
    fn diff_node_snapshots_detects_tables_incarnation_and_rng() {
        let mem = PageTree::empty(SNAP_PAGE_SIZE);
        let globals = Arc::new(BTreeMap::new());
        let rng0 = detwasm_types::Seed64(1)
            .derive_node_rng(NodeId(0), IncarnationId(0))
            .snapshot();
        let rng1 = detwasm_types::Seed64(2)
            .derive_node_rng(NodeId(0), IncarnationId(1))
            .snapshot();
        let mut t1 = BTreeMap::new();
        t1.insert(
            "tbl".to_string(),
            TableSnapshot {
                size: 1,
                slots: vec![Some(1)],
            },
        );
        let snap_l = NodeSnapshot {
            node_id: NodeId(0),
            incarnation: IncarnationId(0),
            memory: mem.clone(),
            globals: Arc::clone(&globals),
            tables: Arc::new(BTreeMap::new()),
            rng: rng0,
            fault_rng: None,
            state_hash: PageHash::ZERO,
        };
        let snap_r = NodeSnapshot {
            node_id: NodeId(0),
            incarnation: IncarnationId(1),
            memory: mem,
            globals,
            tables: Arc::new(t1),
            rng: rng1,
            fault_rng: None,
            state_hash: PageHash::ZERO,
        };
        let diff = diff_node_snapshots(&snap_l, &snap_r, 8);
        assert!(!diff.is_identical());
        assert_eq!(
            diff.incarnation_diff,
            Some((IncarnationId(0), IncarnationId(1)))
        );
        assert!(diff.rng_diff);
        assert_eq!(diff.table_diffs.len(), 1);
    }

    #[test]
    fn budget_dag_gc_20k_snapshots_evicts_cache_preserves_pinned_and_elite_recipes() {
        let mut store: SnapshotStore<u64> = SnapshotStore::new();
        // Tight 512 KiB budget across 20,000 snapshots!
        store.set_memory_budget_bytes(Some(512 * 1024));

        // Pin root snapshot #1.
        let root_id = store.insert_with_tag(
            None,
            SimTimeNs(0),
            vec![sample_node(0, 0, 0)],
            0,
            PurgeTag::Pinned,
            Some(EliteRecipe {
                snapshot_id: SnapshotId(0),
                ancestor_id: None,
                root_seed: 42,
                target_step: 0,
                branch_hash: 0,
            }),
        );

        let mut p = [0u8; SNAP_PAGE_SIZE];
        let mut last_id = root_id;
        for step in 1..=20_000u64 {
            p[0] = (step & 0xFF) as u8;
            p[1] = ((step >> 8) & 0xFF) as u8;
            let mem = PageTree::empty(SNAP_PAGE_SIZE)
                .apply_dirty_batch(SNAP_PAGE_SIZE, &[(0, Some(Arc::new(p)))]);
            let mut node = sample_node(0, 0, step as i32);
            node.memory = mem;
            let id = store.insert_with_tag(
                Some(root_id),
                SimTimeNs(step * 1000),
                vec![node],
                step,
                PurgeTag::Cache,
                Some(EliteRecipe {
                    snapshot_id: SnapshotId(0),
                    ancestor_id: Some(root_id),
                    root_seed: 42,
                    target_step: step,
                    branch_hash: step.wrapping_mul(0x9E37_79B9_7F4A_7C15),
                }),
            );
            last_id = id;
        }

        // Memory budget strictly honored, root Pinned survived, and evicted recipes stay indexed!
        assert!(
            store.tracked_bytes() <= 512 * 1024,
            "tracked_bytes {} exceeded 512 KiB budget",
            store.tracked_bytes()
        );
        assert!(store.get(root_id).is_some(), "Pinned root must survive GC");
        assert!(store.get(last_id).is_some(), "Most recent snapshot lives");
        assert!(store.len() < 200, "live snapshots should be tightly capped");
        assert!(store.evicted_recipe_count() > 19_000);
        let old_recipe = store
            .elite_recipe(SnapshotId(100))
            .expect("evicted snapshot must keep its EliteRecipe");
        assert_eq!(old_recipe.root_seed, 42);
        assert_eq!(old_recipe.ancestor_id, Some(root_id));
        assert!(std::mem::size_of::<EliteRecipe>() <= 64);
    }

    #[test]
    fn dirty_backend_probe_and_simd_tier_region_work() {
        let tier = probe_dirty_backend_tier();
        assert!(!tier.as_str().is_empty());
        let rec = recommended_tier_for_heap(1024 * 1024);
        assert!(matches!(
            rec,
            DirtyBackendTier::PagemapScan | DirtyBackendTier::SimdPageDiff
        ));
        let ps = host_os_page_size();
        let region =
            TrackedRegion::new_with_tier(2 * ps, 4 * ps, 0, DirtyBackendTier::SimdPageDiff)
                .unwrap();
        assert_eq!(region.active_tier(), DirtyBackendTier::SimdPageDiff);
        assert!(region.is_degraded_full_scan());
    }

    #[test]
    fn snapshot_store_wires_cas_slab_arena_xor_delta_and_reclaims_on_release() {
        let mut store: SnapshotStore<u64> = SnapshotStore::with_slab_arena();
        let mut base_page = [0x11u8; SNAP_PAGE_SIZE];
        let t0 = PageTree::empty(SNAP_PAGE_SIZE)
            .apply_dirty_batch(SNAP_PAGE_SIZE, &[(0, Some(Arc::new(base_page)))]);
        let mut n0 = sample_node(0, 0, 1);
        n0.memory = t0;
        let s0 = store.insert(None, SimTimeNs(0), vec![n0], 0);
        assert_eq!(store.slab_unique_keyframes(), 1);
        assert_eq!(store.slab_delta_page_count(), 0);
        assert_eq!(store.slab_live_bytes(), SNAP_PAGE_SIZE);

        // Mutate 32 bytes in child snapshot -> stored as Depth-1 XorDelta4K in 64B slab slot!
        let mut child_page = base_page;
        for b in &mut child_page[256..288] {
            *b ^= 0x5A;
        }
        let t1 = PageTree::empty(SNAP_PAGE_SIZE)
            .apply_dirty_batch(SNAP_PAGE_SIZE, &[(0, Some(Arc::new(child_page)))]);
        let mut n1 = sample_node(0, 0, 2);
        n1.memory = t1;
        let s1 = store.insert(Some(s0), SimTimeNs(10), vec![n1], 1);
        assert_eq!(store.slab_unique_keyframes(), 1);
        assert_eq!(store.slab_delta_page_count(), 1);
        assert_eq!(store.slab_live_bytes(), SNAP_PAGE_SIZE + 64);

        // In-place rewind from s1 back to s0 using CasSlabArena XOR delta!
        let mut live = child_page;
        let applied = store
            .try_restore_page_inplace(s1, s0, 0, 0, &mut live)
            .unwrap();
        assert!(applied);
        assert_eq!(live, base_page);

        // Releasing both snapshots reclaims all slab slots and empties chunks.
        assert!(store.release(s1));
        assert_eq!(store.slab_delta_page_count(), 0);
        assert!(store.release(s0));
        assert_eq!(store.slab_live_bytes(), 0);
        assert_eq!(store.slab_unique_keyframes(), 0);
        assert!(store.slab_empty_chunks() >= 2);
        base_page[0] = 0x22;
        assert_ne!(base_page, child_page);
    }

    #[test]
    fn node_hash_includes_rng_version_and_zobrist_includes_non_memory_state() {
        let mem = PageTree::empty(SNAP_PAGE_SIZE);
        let globals = BTreeMap::new();
        let tables = BTreeMap::new();
        let mut r_v1 = sample_rng(5);
        r_v1.version = RngVersion::V1LegacyModulo;
        let mut r_v2 = sample_rng(5);
        r_v2.version = RngVersion::V2LemireUnbiased;

        let h_v1 =
            NodeSnapshot::compute_hash(NodeId(0), IncarnationId(0), &mem, &globals, &tables, &r_v1);
        let h_v2 =
            NodeSnapshot::compute_hash(NodeId(0), IncarnationId(0), &mem, &globals, &tables, &r_v2);
        assert_ne!(
            h_v1, h_v2,
            "rng.version must affect NodeSnapshot::compute_hash"
        );

        let hf_v1 = NodeSnapshot::compute_hash_with_fault_rng(
            NodeId(0),
            IncarnationId(0),
            &mem,
            &globals,
            &tables,
            &r_v2,
            Some(&r_v1),
        );
        let hf_v2 = NodeSnapshot::compute_hash_with_fault_rng(
            NodeId(0),
            IncarnationId(0),
            &mem,
            &globals,
            &tables,
            &r_v2,
            Some(&r_v2),
        );
        assert_ne!(
            hf_v1, hf_v2,
            "fault_rng.version must affect compute_hash_with_fault_rng"
        );

        // Non-memory mutation (global change) MUST change compute_cluster_zobrist.
        let n_a = sample_node(0, 0, 1);
        let n_b = sample_node(0, 0, 2);
        assert_eq!(n_a.memory.zobrist_hash, n_b.memory.zobrist_hash);
        let z_a = ClusterSnapshot::<()>::compute_cluster_zobrist(SimTimeNs(10), &[n_a]);
        let z_b = ClusterSnapshot::<()>::compute_cluster_zobrist(SimTimeNs(10), &[n_b]);
        assert_ne!(
            z_a, z_b,
            "globals/state_hash mutation must alter cluster zobrist"
        );
    }

    #[test]
    fn insert_with_tag_never_self_evicts_and_gc_respects_refcount() {
        let mut store: SnapshotStore<u64> = SnapshotStore::new();
        // Tiny budget (1 byte): inserting a Cache snapshot must NEVER self-evict!
        store.set_memory_budget_bytes(Some(1));
        let s1 = store.insert_with_tag(
            None,
            SimTimeNs(1),
            vec![sample_node(0, 0, 1)],
            1,
            PurgeTag::Cache,
            None,
        );
        assert!(
            store.get(s1).is_some(),
            "insert_with_tag must never evict the newly inserted id"
        );

        // Retain s1 (refcount == 2), then insert s2: s1 must NOT be evicted by budget GC or evict_cache_tier!
        assert!(store.retain(s1));
        let s2 = store.insert_with_tag(
            Some(s1),
            SimTimeNs(2),
            vec![sample_node(0, 0, 2)],
            2,
            PurgeTag::Cache,
            None,
        );
        assert!(
            store.get(s1).is_some(),
            "retained snapshot (refcount > 1) must survive evict_to_budget"
        );
        assert!(
            store.get(s2).is_some(),
            "newly inserted s2 must survive its own insert_with_tag"
        );

        let evicted = store.evict_cache_tier();
        assert_eq!(evicted, 1, "only unretained s2 should be evicted");
        assert!(
            store.get(s1).is_some(),
            "retained s1 must survive evict_cache_tier"
        );
        assert!(store.get(s2).is_none());
    }

    #[test]
    fn snapshot_store_restore_node_memory_uses_xor_delta_and_avoids_counting_shared_pages() {
        let ps = host_os_page_size();
        let region =
            TrackedRegion::new_with_tier(2 * ps, 4 * ps, 0, DirtyBackendTier::SimdPageDiff)
                .unwrap();
        let mut store: SnapshotStore<u64> = SnapshotStore::with_slab_arena();

        // Populate 2 non-zero pages in live memory and capture s0.
        unsafe {
            std::ptr::write_bytes(region.base_ptr(), 0x11, SNAP_PAGE_SIZE);
            std::ptr::write_bytes(region.base_ptr().add(ps), 0x22, SNAP_PAGE_SIZE);
        }
        let empty = PageTree::empty(2 * ps);
        let (t0, _) = unsafe { region.snapshot_into_tree(&empty) }.unwrap();
        let mut n0 = sample_node(0, 0, 1);
        n0.memory = t0.clone();
        let s0 = store.insert(None, SimTimeNs(0), vec![n0], 0);
        let bytes_after_s0 = store.tracked_bytes();

        // Mutate only 16 bytes in page 0 (page 1 remains shared with parent).
        unsafe {
            for i in 64..80 {
                *region.base_ptr().add(i) ^= 0x5A;
            }
        }
        let (t1, _) = unsafe { region.snapshot_into_tree(&t0) }.unwrap();
        let mut n1 = sample_node(0, 0, 2);
        n1.memory = t1.clone();
        let s1 = store.insert(Some(s0), SimTimeNs(10), vec![n1], 1);
        let delta_tracked = store.tracked_bytes() - bytes_after_s0;
        // Incremental tracked bytes must NOT include the shared 4096 B page 1!
        assert!(
            delta_tracked < SNAP_PAGE_SIZE,
            "shared parent page should not be counted in incremental_slab_bytes (got {delta_tracked})"
        );

        // Restore live region from s1 -> s0 through SnapshotStore::restore_node_memory (XOR delta fast path).
        let restored = unsafe { store.restore_node_memory(Some(s1), s0, 0, &t1, &region) }.unwrap();
        assert_eq!(restored, 1);
        let (t_check, d_check) = unsafe { region.snapshot_into_tree(&t0) }.unwrap();
        assert_eq!(d_check, 0);
        assert_eq!(t_check.root_hash, t0.root_hash);
    }

    #[test]
    fn snapshot_store_accounts_shared_arc_pages_accurately_on_parent_release() {
        let mut store: SnapshotStore<u64> = SnapshotStore::new();
        let p0 = Arc::new([0x11u8; SNAP_PAGE_SIZE]);
        let p1 = Arc::new([0x22u8; SNAP_PAGE_SIZE]);
        let t0 = PageTree::empty(2 * SNAP_PAGE_SIZE).apply_dirty_batch(
            2 * SNAP_PAGE_SIZE,
            &[(0, Some(Arc::clone(&p0))), (1, Some(Arc::clone(&p1)))],
        );
        let mut n0 = sample_node(0, 0, 1);
        n0.memory = t0.clone();
        let s0 = store.insert(None, SimTimeNs(0), vec![n0], 0);
        assert!(store.tracked_bytes() >= 2 * SNAP_PAGE_SIZE);

        // Child s1 mutates page 0 while sharing page 1's Arc with s0.
        let p0_child = Arc::new([0x33u8; SNAP_PAGE_SIZE]);
        let t1 = t0.apply_dirty_batch(2 * SNAP_PAGE_SIZE, &[(0, Some(p0_child))]);
        let mut n1 = sample_node(0, 0, 2);
        n1.memory = t1;
        let s1 = store.insert(Some(s0), SimTimeNs(10), vec![n1], 1);
        let bytes_both = store.tracked_bytes();
        // Total unique pages across s0 + s1 is 3 (p0, p1, p0_child), not 4.
        assert!((3 * SNAP_PAGE_SIZE..4 * SNAP_PAGE_SIZE).contains(&bytes_both));

        // Releasing parent s0 must only free p0 (1 page), NOT shared p1 still held by s1!
        assert!(store.release(s0));
        let bytes_only_s1 = store.tracked_bytes();
        assert!(
            bytes_only_s1 >= 2 * SNAP_PAGE_SIZE,
            "shared page p1 must remain accounted while s1 lives (got {bytes_only_s1})"
        );
        assert!(store.release(s1));
        assert_eq!(store.tracked_bytes(), 0);
    }

    #[test]
    fn snapshot_store_evicts_leaves_before_ancestors_and_respects_cgroup_pressure() {
        let mut store: SnapshotStore<u64> = SnapshotStore::new();
        let s0 = store.insert_with_tag(
            None,
            SimTimeNs(0),
            vec![sample_node(0, 0, 0)],
            0,
            PurgeTag::Cache,
            None,
        );
        let s1 = store.insert_with_tag(
            Some(s0),
            SimTimeNs(10),
            vec![sample_node(0, 0, 1)],
            1,
            PurgeTag::Cache,
            Some(EliteRecipe {
                snapshot_id: SnapshotId(0),
                ancestor_id: Some(s0),
                root_seed: 7,
                target_step: 1,
                branch_hash: 1,
            }),
        );
        let s2 = store.insert_with_tag(
            Some(s1),
            SimTimeNs(20),
            vec![sample_node(0, 0, 2)],
            2,
            PurgeTag::Cache,
            Some(EliteRecipe {
                snapshot_id: SnapshotId(0),
                ancestor_id: Some(s1),
                root_seed: 7,
                target_step: 2,
                branch_hash: 2,
            }),
        );

        // Evicting to a budget that fits 2 snapshots must evict leaf s2 first, keeping ancestors s0 and s1!
        let target = store.tracked_bytes() - 1;
        let evicted = store.evict_to_budget_with_ids(target);
        assert_eq!(evicted, vec![s2]);
        assert!(store.get(s0).is_some());
        assert!(store.get(s1).is_some());
        assert!(store.get(s2).is_none());

        // Pin s1's child s3 so s0 and s1 are active ancestors of a Pinned node: pressure must not evict them!
        let s3 = store.insert_with_tag(
            Some(s1),
            SimTimeNs(30),
            vec![sample_node(0, 0, 3)],
            3,
            PurgeTag::Pinned,
            None,
        );
        let s4 = store.insert_with_tag(
            Some(s1),
            SimTimeNs(40),
            vec![sample_node(0, 0, 4)],
            4,
            PurgeTag::Cache,
            None,
        );
        assert!(
            store
                .enforce_memory_pressure_with_ratio(Some(0.95), None)
                .is_empty(),
            "cgroup pressure shedding must be opt-in by default"
        );
        store.set_cgroup_high_water_ratio(Some(DEFAULT_CGROUP_HIGH_WATER_RATIO));
        let shed = store.enforce_memory_pressure_with_ratio(Some(0.95), None);
        assert_eq!(
            shed,
            vec![s4],
            "pressure shed must evict Cache leaf s4 only once enabled"
        );
        assert!(
            store.get(s0).is_some(),
            "ancestor s0 of Pinned s3 must survive"
        );
        assert!(
            store.get(s1).is_some(),
            "ancestor s1 of Pinned s3 must survive"
        );
        assert!(store.get(s3).is_some(), "Pinned s3 must survive");
    }

    #[test]
    fn slab_enabled_store_does_not_duplicate_page_tree_leaf_arcs() {
        let mut store: SnapshotStore<u64> = SnapshotStore::with_slab_arena();
        let leaf = Arc::new([0x77u8; SNAP_PAGE_SIZE]);
        let tree = PageTree::empty(SNAP_PAGE_SIZE)
            .apply_dirty_batch(SNAP_PAGE_SIZE, &[(0, Some(Arc::clone(&leaf)))]);
        let mut node = sample_node(0, 0, 1);
        node.memory = tree;
        let s0 = store.insert(None, SimTimeNs(0), vec![node], 0);
        // After insert, only our local `leaf` Arc remains (SnapshotStore offloaded it to CasSlabArena).
        assert_eq!(
            Arc::strong_count(&leaf),
            1,
            "SnapshotStore::with_slab_arena must not retain duplicate PageTree leaf Arcs"
        );
        let rebuilt = store.reconstruct_node_page_tree(s0, 0).unwrap();
        assert_eq!(rebuilt.get_page(0).unwrap(), leaf.as_ref());
    }

    #[test]
    fn diff_node_snapshots_does_not_split_large_contiguous_diff_across_spans() {
        let mut page_l = [0u8; SNAP_PAGE_SIZE];
        let mut page_r = [0u8; SNAP_PAGE_SIZE];
        // One 64-byte contiguous diff at [0..64], followed by a second 4-byte diff at [200..204].
        page_r[0..64].fill(0xAA);
        page_l[200..204].fill(0x11);
        page_r[200..204].fill(0x22);

        let mut nl = sample_node(0, 0, 1);
        nl.memory = PageTree::empty(SNAP_PAGE_SIZE)
            .apply_dirty_batch(SNAP_PAGE_SIZE, &[(0, Some(Arc::new(page_l)))]);
        let mut nr = sample_node(0, 0, 1);
        nr.memory = PageTree::empty(SNAP_PAGE_SIZE)
            .apply_dirty_batch(SNAP_PAGE_SIZE, &[(0, Some(Arc::new(page_r)))]);

        let diff = diff_node_snapshots(&nl, &nr, 4);
        assert_eq!(
            diff.memory_diffs.len(),
            2,
            "64-byte contiguous diff must emit 1 capped span, leaving room for offset 200"
        );
        assert_eq!(diff.memory_diffs[0].byte_offset, 0);
        assert_eq!(diff.memory_diffs[0].right.len(), 16);
        assert_eq!(diff.memory_diffs[1].byte_offset, 200);
        assert_eq!(diff.memory_diffs[1].right, vec![0x22; 4]);
    }

    #[test]
    fn reconstruct_node_page_tree_verifies_root_hash() {
        let mut store: SnapshotStore<u64> = SnapshotStore::with_slab_arena();
        let leaf = Arc::new([0x5Au8; SNAP_PAGE_SIZE]);
        let mut node = sample_node(0, 0, 1);
        node.memory =
            PageTree::empty(SNAP_PAGE_SIZE).apply_dirty_batch(SNAP_PAGE_SIZE, &[(0, Some(leaf))]);
        let s0 = store.insert(None, SimTimeNs(0), vec![node], 0);
        assert!(store.reconstruct_node_page_tree(s0, 0).is_some());

        // Corrupt expected root hash on the stripped snapshot; reconstruction must reject it.
        let entry = store.entries.get_mut(&s0).unwrap();
        let mut nodes = (*entry.snapshot.nodes).clone();
        nodes[0].memory.root_hash.0[0] ^= 0xFF;
        entry.snapshot.nodes = Arc::new(nodes);
        assert!(
            store.reconstruct_node_page_tree(s0, 0).is_none(),
            "reconstruct_node_page_tree must return None on root_hash mismatch"
        );
    }

    #[test]
    fn cgroup_high_water_ratio_is_opt_in_by_default() {
        let mut store: SnapshotStore<u64> = SnapshotStore::new();
        assert_eq!(store.cgroup_high_water_ratio(), None);
        let s0 = store.insert_with_tag(
            None,
            SimTimeNs(0),
            vec![sample_node(0, 0, 1)],
            0,
            PurgeTag::Cache,
            None,
        );
        assert!(
            store
                .enforce_memory_pressure_with_ratio(Some(0.99), None)
                .is_empty()
        );
        assert!(store.contains(s0));

        store.set_cgroup_high_water_ratio(Some(DEFAULT_CGROUP_HIGH_WATER_RATIO));
        assert_eq!(
            store.cgroup_high_water_ratio(),
            Some(DEFAULT_CGROUP_HIGH_WATER_RATIO)
        );
        let evicted = store.enforce_memory_pressure_with_ratio(Some(0.99), None);
        assert_eq!(evicted, vec![s0]);
        assert!(!store.contains(s0));
    }

    #[test]
    fn stripped_page_tree_rejects_silent_zero_reads_diffs_and_mutations() {
        let mut leaf = [0u8; SNAP_PAGE_SIZE];
        leaf[42] = 0xAB;
        let mut tree = PageTree::empty(SNAP_PAGE_SIZE * 2)
            .apply_dirty_batch(SNAP_PAGE_SIZE * 2, &[(0, Some(Arc::new(leaf)))]);
        tree.strip_leaves_preserving_hashes();
        assert!(tree.is_stripped());

        assert!(std::panic::catch_unwind(|| tree.get_page(0)).is_err());
        assert!(std::panic::catch_unwind(|| tree.get_page_arc(0)).is_err());
        assert!(std::panic::catch_unwind(|| tree.for_each_non_zero_page(|_, _| {})).is_err());
        assert!(std::panic::catch_unwind(|| tree.for_each_non_zero_page_arc(|_, _| {})).is_err());
        let other = PageTree::empty(SNAP_PAGE_SIZE * 2);
        assert!(
            std::panic::catch_unwind(|| {
                let mut out = Vec::new();
                tree.diff_to(&other, &mut out);
            })
            .is_err()
        );
        assert!(
            std::panic::catch_unwind(|| {
                let mut out = Vec::new();
                other.diff_to(&tree, &mut out);
            })
            .is_err()
        );

        let err = tree
            .try_apply_dirty_batch(SNAP_PAGE_SIZE * 2, &[])
            .err()
            .expect("try_apply_dirty_batch must reject stripped PageTree");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn slab_store_rejects_stripped_reinsert_and_diffs_via_reconstruct() {
        let mut store: SnapshotStore<u64> = SnapshotStore::with_slab_arena();
        let mut leaf_a = [0u8; SNAP_PAGE_SIZE];
        leaf_a[16] = 0x11;
        let mut leaf_b = leaf_a;
        leaf_b[16] = 0x22;

        let mut node_a = sample_node(0, 0, 1);
        node_a.memory = PageTree::empty(SNAP_PAGE_SIZE)
            .apply_dirty_batch(SNAP_PAGE_SIZE, &[(0, Some(Arc::new(leaf_a)))]);
        let mut node_b = sample_node(0, 0, 1);
        node_b.memory = PageTree::empty(SNAP_PAGE_SIZE)
            .apply_dirty_batch(SNAP_PAGE_SIZE, &[(0, Some(Arc::new(leaf_b)))]);

        let s0 = store.insert(None, SimTimeNs(0), vec![node_a], 0);
        let s1 = store.insert(Some(s0), SimTimeNs(10), vec![node_b], 1);
        assert!(store.get(s0).unwrap().nodes[0].memory.is_stripped());
        assert!(store.get(s1).unwrap().nodes[0].memory.is_stripped());

        // Direct diff_node_snapshots on stripped snapshots must panic instead of reporting identical.
        let n0 = store.get(s0).unwrap().nodes[0].clone();
        let n1 = store.get(s1).unwrap().nodes[0].clone();
        assert!(std::panic::catch_unwind(|| diff_node_snapshots(&n0, &n1, 4)).is_err());

        // Re-inserting a stripped NodeSnapshot must panic instead of silently storing zero pages.
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                store.insert(None, SimTimeNs(20), vec![n0], 2);
            }))
            .is_err()
        );

        // Store-aware diff reconstructs stripped leaves and reports the exact byte change.
        let diff = store
            .diff_node_snapshots_by_id(s0, s1, 0, 4)
            .expect("diff_node_snapshots_by_id should succeed");
        assert!(!diff.is_identical());
        assert_eq!(diff.total_differing_pages, 1);
        assert_eq!(diff.memory_diffs.len(), 1);
        assert_eq!(diff.memory_diffs[0].byte_offset, 16);
        assert_eq!(diff.memory_diffs[0].left, vec![0x11]);
        assert_eq!(diff.memory_diffs[0].right, vec![0x22]);

        let same = store
            .diff_node_snapshots_by_id(s0, s0, 0, 4)
            .expect("self-diff should succeed");
        assert!(same.is_identical());
    }
}
