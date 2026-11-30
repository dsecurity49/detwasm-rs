#![deny(clippy::disallowed_types)]

pub mod page_tree;
pub mod tracked_region;

use std::collections::BTreeMap;
use std::sync::Arc;

use detwasm_types::{DetRngState, DetVal, IncarnationId, NodeId, PageHash, SimTimeNs, SnapshotId};
pub use page_tree::{PageTree, SNAP_PAGE_SIZE};
pub use tracked_region::{host_os_page_size, TrackedRegion};

/// Serializable snapshot of a single Wasm `funcref` table (size + canonical function indices).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableSnapshot {
    pub size: u32,
    pub slots: Vec<Option<u32>>,
}

/// Full quiescent snapshot of a single Wasm node.
#[derive(Clone)]
pub struct NodeSnapshot {
    pub node_id: NodeId,
    pub incarnation: IncarnationId,
    pub memory: PageTree,
    pub globals: Arc<BTreeMap<String, DetVal>>,
    pub tables: Arc<BTreeMap<String, TableSnapshot>>,
    pub rng: DetRngState,
    pub state_hash: PageHash,
}

impl NodeSnapshot {
    pub fn compute_hash(
        node_id: NodeId,
        incarnation: IncarnationId,
        memory: &PageTree,
        globals: &BTreeMap<String, DetVal>,
        tables: &BTreeMap<String, TableSnapshot>,
        rng: &DetRngState,
    ) -> PageHash {
        let mut h = blake3::Hasher::new();
        h.update(b"detwasm-node-snap-v1:");
        h.update(&node_id.0.to_le_bytes());
        h.update(&incarnation.0.to_le_bytes());
        h.update(&memory.root_hash.0);
        for (k, v) in globals {
            h.update(&(k.len() as u32).to_le_bytes());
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
        h.update(&(tables.len() as u32).to_le_bytes());
        for (name, tbl) in tables {
            h.update(&(name.len() as u32).to_le_bytes());
            h.update(name.as_bytes());
            h.update(&tbl.size.to_le_bytes());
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

/// Atomic multi-node simulation snapshot (deterministic `BTreeMap` storage).
#[derive(Clone)]
pub struct ClusterSnapshot<S> {
    pub id: SnapshotId,
    pub parent: Option<SnapshotId>,
    pub now: SimTimeNs,
    pub nodes: Arc<Vec<NodeSnapshot>>,
    pub sim_state: Arc<S>,
    pub cluster_hash: PageHash,
}

impl<S> ClusterSnapshot<S> {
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
    pub fn new() -> Self {
        Self {
            next_id: 1,
            entries: BTreeMap::new(),
        }
    }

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

    pub fn get(&self, id: SnapshotId) -> Option<&ClusterSnapshot<S>> {
        self.entries.get(&id).map(|e| &e.snapshot)
    }

    pub fn retain(&mut self, id: SnapshotId) -> bool {
        if let Some(e) = self.entries.get_mut(&id) {
            e.refcount += 1;
            true
        } else {
            false
        }
    }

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

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
