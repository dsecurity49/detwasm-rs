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

/// Persistent 4 KiB canonical Merkle page tree.
pub mod page_tree;
/// `mprotect` + signal-handler dirty-page tracker for Wasm linear memory.
pub mod tracked_region;

use std::collections::BTreeMap;
use std::sync::Arc;

use detwasm_types::{DetRngState, DetVal, IncarnationId, NodeId, PageHash, SimTimeNs, SnapshotId};
pub use page_tree::{PageTree, SNAP_PAGE_SIZE};
pub use tracked_region::{TrackedRegion, host_os_page_size, snapshot_backend_name};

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
        PageHash(*h.finalize().as_bytes())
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
}

struct SnapshotEntry<S> {
    snapshot: ClusterSnapshot<S>,
    refcount: u32,
}

/// Deterministic `BTreeMap`-backed CoW snapshot store with refcounted pruning.
pub struct SnapshotStore<S> {
    next_id: u64,
    entries: BTreeMap<SnapshotId, SnapshotEntry<S>>,
}

impl<S> Default for SnapshotStore<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> SnapshotStore<S> {
    /// Creates an empty snapshot store starting IDs at `SnapshotId(1)`.
    pub fn new() -> Self {
        Self {
            next_id: 1,
            entries: BTreeMap::new(),
        }
    }

    /// Inserts a new cluster snapshot with initial refcount `1` and returns its [`SnapshotId`].
    pub fn insert(
        &mut self,
        parent: Option<SnapshotId>,
        now: SimTimeNs,
        nodes: Vec<NodeSnapshot>,
        sim_state: S,
    ) -> SnapshotId {
        let id = SnapshotId(self.next_id);
        self.next_id += 1;
        let cluster_hash = ClusterSnapshot::<S>::compute_cluster_hash(now, &nodes);
        let snap = ClusterSnapshot {
            id,
            parent,
            now,
            nodes: Arc::new(nodes),
            sim_state: Arc::new(sim_state),
            cluster_hash,
        };
        self.entries.insert(
            id,
            SnapshotEntry {
                snapshot: snap,
                refcount: 1,
            },
        );
        id
    }

    /// Looks up a retained snapshot by ID.
    pub fn get(&self, id: SnapshotId) -> Option<&ClusterSnapshot<S>> {
        self.entries.get(&id).map(|e| &e.snapshot)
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
            self.entries.remove(&id);
            true
        } else {
            false
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_rng(pos: u128) -> DetRngState {
        DetRngState {
            seed: [0xAB; 32],
            stream: 7,
            word_pos: pos,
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
}
