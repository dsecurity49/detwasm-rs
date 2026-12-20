#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]

//! Verification oracles:
//! - Porcupine-style [`crate::oracle::LinearizabilityOracle`] for concurrent histories (completed + in-flight ops).
//! - Bounded virtual-time [`crate::oracle::EventuallyOracle`] with `pause_during_active_faults`.

use std::collections::{BTreeMap, BTreeSet};

use detwasm_types::SimTimeNs;
use serde::{Deserialize, Serialize};

/// Partition scope of a single operation for Porcupine v2 key-disjointness splitting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyScope {
    /// Operation accesses only the listed key identifiers.
    Keys(Vec<u64>),
    /// Operation may access arbitrary keys (prevents partitioning away from other ops).
    TouchesAllKeys,
}

/// Pure sequential specification for a linearizable service (Porcupine-style model).
pub trait LinearizabilityModel {
    /// Deterministic sequential model state (must implement `Ord` for `BTreeSet` memoization).
    type State: Clone + Ord;
    /// Client request type.
    type Input: Clone;
    /// Client response type.
    type Output: Clone;

    /// Returns the initial model state before any operation has linearized.
    fn init(&self) -> Self::State;

    /// Validates a single sequential transition.
    ///
    /// If `output` is a valid sequential result of applying `input` to `state`,
    /// returns `Some(next_state)`; otherwise returns `None`.
    fn step(
        &self,
        state: &Self::State,
        input: &Self::Input,
        output: &Self::Output,
    ) -> Option<Self::State>;

    /// Possible next states if an in-flight operation (with `output: None`) took effect
    /// before its client crashed or timed out.
    fn step_inflight(&self, _state: &Self::State, _input: &Self::Input) -> Vec<Self::State> {
        Vec::new()
    }

    /// Declares which key(s) `input` touches so Porcupine v2 can partition disjoint keys
    /// via Union-Find and solve each key component independently.
    fn key_scope(&self, _input: &Self::Input) -> KeyScope {
        KeyScope::TouchesAllKeys
    }

    /// Estimates dynamic heap bytes owned by `state` (excluding stack `size_of::<Self::State>()`),
    /// used to enforce [`LinearizabilityConfig::max_memo_bytes`] accurately on heap-backed states.
    fn state_heap_bytes(&self, _state: &Self::State) -> usize {
        0
    }
}

/// A single client operation interval in a concurrent history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryOp<I, O> {
    /// Unique operation identifier returned in [`LinearizabilityResult::Linearizable::order`].
    pub id: usize,
    /// Client session identifier.
    pub client: u32,
    /// Logical virtual time when the client invoked the operation.
    pub invoke_ns: SimTimeNs,
    /// Logical virtual time when the response arrived (`None` for in-flight / crashed ops).
    pub return_ns: Option<SimTimeNs>,
    /// Request payload.
    pub input: I,
    /// Observed response payload (`None` if no response was ever observed).
    pub output: Option<O>,
}

/// Outcome of [`LinearizabilityOracle::check`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinearizabilityResult {
    /// A valid sequential linearization order was found.
    Linearizable {
        /// Ordered list of [`HistoryOp::id`] values witnessing linearizability.
        order: Vec<usize>,
    },
    /// No valid linearization exists (search space was exhausted completely).
    NonLinearizable {
        /// Length of the longest valid prefix explored before backtracking failed.
        max_prefix_len: usize,
        /// Human-readable explanation.
        reason: String,
    },
    /// Search state budget was exhausted before proving or disproving linearizability.
    Unknown {
        /// Length of the longest valid prefix explored before the budget ran out.
        max_prefix_len: usize,
        /// Human-readable explanation of the budget exhaustion.
        reason: String,
    },
}

/// Structured diagnostic witness captured when Porcupine v2 fails to linearize a partition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinearizabilityWitness {
    /// Number of operations in the failing key partition.
    pub partition_ops: usize,
    /// Longest valid sequential prefix of [`HistoryOp::id`] values reached before stalling.
    pub longest_prefix: Vec<usize>,
    /// Earliest unlinearized completed operation IDs that could not advance past `longest_prefix`.
    pub blocking_op_ids: Vec<usize>,
}

/// Configuration for [`LinearizabilityOracle::check_with_config`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinearizabilityConfig {
    /// Maximum unique `(bitmask, state)` entries explored per partition.
    pub max_states: usize,
    /// Hard memory cap for memoization tables in bytes (default: 128 MiB).
    pub max_memo_bytes: usize,
}

impl Default for LinearizabilityConfig {
    fn default() -> Self {
        Self {
            max_states: 1_000_000,
            max_memo_bytes: 128 * 1024 * 1024,
        }
    }
}

/// Extended report returned by [`LinearizabilityOracle::check_with_config`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinearizabilityReport {
    /// Core verification outcome.
    pub result: LinearizabilityResult,
    /// Number of independent key partitions checked via Union-Find.
    pub partitions_checked: usize,
    /// Estimated memoization table memory footprint in bytes.
    pub memo_bytes_used: usize,
    /// Structured witness when non-linearizable or budget-exhausted.
    pub witness: Option<LinearizabilityWitness>,
}

/// Compact 64-bit packed bitset replacing `Vec<bool>` in Porcupine memo keys (8x denser).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct PackedBitMask {
    words: Vec<u64>,
}

impl PackedBitMask {
    fn new(bits: usize) -> Self {
        Self {
            words: vec![0u64; bits.div_ceil(64)],
        }
    }

    #[inline]
    fn get(&self, idx: usize) -> bool {
        (self.words[idx >> 6] & (1u64 << (idx & 63))) != 0
    }

    #[inline]
    fn set(&mut self, idx: usize) {
        self.words[idx >> 6] |= 1u64 << (idx & 63);
    }

    #[inline]
    fn clear(&mut self, idx: usize) {
        self.words[idx >> 6] &= !(1u64 << (idx & 63));
    }

    #[inline]
    fn digest128(&self) -> u128 {
        let mut h0: u64 = 0x243f_6a88_85a3_08d3;
        let mut h1: u64 = 0x1319_8a2e_0370_7344;
        for (i, &w) in self.words.iter().enumerate() {
            let mut x = w.wrapping_add((i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
            x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            h0 ^= x;
            h0 = h0.rotate_left(27).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            h1 ^= x.rotate_left(19);
            h1 = h1.rotate_right(13).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        }
        (u128::from(h0) << 64) | u128::from(h1)
    }

    fn byte_len(&self) -> usize {
        self.words.len() * std::mem::size_of::<u64>()
    }
}

/// Union-Find (disjoint-set union) for deterministic key-component partitioning.
struct UnionFind {
    parent: Vec<usize>,
}

impl UnionFind {
    fn new(n: usize) -> Self {
        Self {
            parent: (0..n).collect(),
        }
    }

    fn find(&mut self, mut x: usize) -> usize {
        while self.parent[x] != x {
            let p = self.parent[x];
            self.parent[x] = self.parent[p];
            x = p;
        }
        x
    }

    fn union(&mut self, a: usize, b: usize) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra != rb {
            if ra < rb {
                self.parent[rb] = ra;
            } else {
                self.parent[ra] = rb;
            }
        }
    }
}

/// Porcupine v2 interval-based linearizability checker with Union-Find key partitioning,
/// packed 64-bit bitset memoization, and bounded memo RAM budget.
///
/// Uses deterministic `BTreeSet` (zero `HashSet`) to memoize `(digest128, PackedBitMask, model_state)`
/// entries so concurrent histories across disjoint keys scale linearly without exponential blowup.
pub struct LinearizabilityOracle;

impl LinearizabilityOracle {
    /// Searches for a linearization of all completed operations in `ops` under `model`.
    ///
    /// Explores at most `max_states` unique `(bitmask, state)` pairs per partition before aborting.
    pub fn check<M: LinearizabilityModel>(
        model: &M,
        ops: &[HistoryOp<M::Input, M::Output>],
        max_states: usize,
    ) -> LinearizabilityResult {
        Self::check_with_config(
            model,
            ops,
            LinearizabilityConfig {
                max_states,
                ..LinearizabilityConfig::default()
            },
        )
        .result
    }

    /// Searches for a linearization with full key-partitioning, byte-budgeted memoization,
    /// and a structured [`LinearizabilityWitness`] on failure.
    pub fn check_with_config<M: LinearizabilityModel>(
        model: &M,
        ops: &[HistoryOp<M::Input, M::Output>],
        cfg: LinearizabilityConfig,
    ) -> LinearizabilityReport {
        if ops.is_empty() {
            return LinearizabilityReport {
                result: LinearizabilityResult::Linearizable { order: Vec::new() },
                partitions_checked: 0,
                memo_bytes_used: 0,
                witness: None,
            };
        }
        for (i, op) in ops.iter().enumerate() {
            if let Some(ret) = op.return_ns
                && ret.0 < op.invoke_ns.0
            {
                return LinearizabilityReport {
                    result: LinearizabilityResult::NonLinearizable {
                        max_prefix_len: 0,
                        reason: format!(
                            "invalid operation interval at index {i}: return_ns ({}) < invoke_ns ({})",
                            ret.0, op.invoke_ns.0
                        ),
                    },
                    partitions_checked: 1,
                    memo_bytes_used: 0,
                    witness: Some(LinearizabilityWitness {
                        partition_ops: ops.len(),
                        longest_prefix: Vec::new(),
                        blocking_op_ids: vec![op.id],
                    }),
                };
            }
        }

        // Partition operations by key scope via Union-Find.
        let partitions = Self::partition_ops(model, ops);
        let mut partitions_checked = 0usize;
        let mut total_memo_bytes = 0usize;
        // (linearization_point_ns, partition_idx, pos_in_partition, op_id)
        let mut merged_entries: Vec<(u64, usize, usize, usize)> = Vec::with_capacity(ops.len());

        for (part_idx, part_indices) in partitions.iter().enumerate() {
            let part_ops: Vec<HistoryOp<M::Input, M::Output>> =
                part_indices.iter().map(|&i| ops[i].clone()).collect();
            // Each partition's `visited` map is freed on return, so peak memo budget applies
            // per partition rather than cumulatively across independent keys.
            let part_cfg = LinearizabilityConfig {
                max_states: cfg.max_states,
                max_memo_bytes: cfg.max_memo_bytes,
            };
            let (res, used_bytes, witness) =
                Self::check_single_partition(model, &part_ops, part_cfg);
            partitions_checked += 1;
            total_memo_bytes = total_memo_bytes.saturating_add(used_bytes);
            match res {
                LinearizabilityResult::Linearizable { order } => {
                    // Map op.id -> invoke_ns inside this partition to compute real-time monotonic
                    // linearization timestamps t_k = max_{i <= k} op_i.invoke_ns <= op_k.return_ns.
                    let mut id_to_invoke: BTreeMap<usize, u64> = BTreeMap::new();
                    for op in &part_ops {
                        id_to_invoke.insert(op.id, op.invoke_ns.0);
                    }
                    let mut cur_ts = 0u64;
                    for (pos, op_id) in order.into_iter().enumerate() {
                        let inv = id_to_invoke.get(&op_id).copied().unwrap_or(cur_ts);
                        cur_ts = cur_ts.max(inv);
                        merged_entries.push((cur_ts, part_idx, pos, op_id));
                    }
                }
                other => {
                    return LinearizabilityReport {
                        result: other,
                        partitions_checked,
                        memo_bytes_used: total_memo_bytes,
                        witness,
                    };
                }
            }
        }

        // Merge independent partition orders respecting global real-time intervals.
        merged_entries.sort_by_key(|&(ts, p, pos, _)| (ts, p, pos));
        let global_order: Vec<usize> = merged_entries.into_iter().map(|(_, _, _, id)| id).collect();
        LinearizabilityReport {
            result: LinearizabilityResult::Linearizable {
                order: global_order,
            },
            partitions_checked,
            memo_bytes_used: total_memo_bytes,
            witness: None,
        }
    }

    fn partition_ops<M: LinearizabilityModel>(
        model: &M,
        ops: &[HistoryOp<M::Input, M::Output>],
    ) -> Vec<Vec<usize>> {
        let n = ops.len();
        let mut uf = UnionFind::new(n);
        let mut key_owner: BTreeMap<u64, usize> = BTreeMap::new();
        for (i, op) in ops.iter().enumerate() {
            match model.key_scope(&op.input) {
                KeyScope::TouchesAllKeys => {
                    return vec![(0..n).collect()];
                }
                KeyScope::Keys(keys) if keys.is_empty() => {
                    return vec![(0..n).collect()];
                }
                KeyScope::Keys(keys) => {
                    for k in keys {
                        if let Some(&first_idx) = key_owner.get(&k) {
                            uf.union(first_idx, i);
                        } else {
                            key_owner.insert(k, i);
                        }
                    }
                }
            }
        }
        let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for i in 0..n {
            let root = uf.find(i);
            groups.entry(root).or_default().push(i);
        }
        groups.into_values().collect()
    }

    fn check_single_partition<M: LinearizabilityModel>(
        model: &M,
        ops: &[HistoryOp<M::Input, M::Output>],
        cfg: LinearizabilityConfig,
    ) -> (LinearizabilityResult, usize, Option<LinearizabilityWitness>) {
        let n = ops.len();
        let mut completed_indices = Vec::new();
        for (i, op) in ops.iter().enumerate() {
            // Timed-out / indeterminate ops (`output: None`) may or may not have taken effect
            // under Herlihy & Wing (1990) and Porcupine semantics; only definite completions
            // (`return_ns.is_some() && output.is_some()`) are forced to linearize.
            if op.return_ns.is_some() && op.output.is_some() {
                completed_indices.push(i);
            }
        }

        let mut linearized = PackedBitMask::new(n);
        let mut visited: BTreeSet<(u128, PackedBitMask, M::State)> = BTreeSet::new();
        let mut order = Vec::with_capacity(n);
        let mut best_prefix: Vec<usize> = Vec::new();
        let mut best_linearized = PackedBitMask::new(n);
        let mut budget_exhausted = false;
        let base_entry_bytes = linearized.byte_len() + std::mem::size_of::<M::State>() + 64;
        let mut memo_bytes = 0usize;

        let init_state = model.init();
        let ok = Self::dfs_iterative(
            model,
            ops,
            &completed_indices,
            init_state,
            &mut linearized,
            &mut visited,
            &mut order,
            &mut best_prefix,
            &mut best_linearized,
            cfg.max_states,
            cfg.max_memo_bytes,
            base_entry_bytes,
            &mut memo_bytes,
            &mut budget_exhausted,
        );
        if ok {
            (
                LinearizabilityResult::Linearizable { order },
                memo_bytes,
                None,
            )
        } else {
            let mut blocking: Vec<(u64, usize)> = completed_indices
                .iter()
                .filter(|&&idx| !best_linearized.get(idx))
                .map(|&idx| (ops[idx].return_ns.map_or(u64::MAX, |t| t.0), ops[idx].id))
                .collect();
            blocking.sort_unstable();
            let blocking_op_ids: Vec<usize> =
                blocking.into_iter().take(4).map(|(_, id)| id).collect();
            let best_depth = best_prefix.len();
            let witness = Some(LinearizabilityWitness {
                partition_ops: n,
                longest_prefix: best_prefix,
                blocking_op_ids,
            });
            let res = if budget_exhausted {
                LinearizabilityResult::Unknown {
                    max_prefix_len: best_depth,
                    reason: format!(
                        "search budget exhausted ({} states / {} bytes, longest valid prefix {best_depth}/{})",
                        visited.len(),
                        memo_bytes,
                        completed_indices.len()
                    ),
                }
            } else {
                LinearizabilityResult::NonLinearizable {
                    max_prefix_len: best_depth,
                    reason: format!(
                        "no valid linearization exists (longest valid prefix {best_depth}/{} completed ops)",
                        completed_indices.len()
                    ),
                }
            };
            (res, memo_bytes, witness)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dfs_iterative<M: LinearizabilityModel>(
        model: &M,
        ops: &[HistoryOp<M::Input, M::Output>],
        completed_indices: &[usize],
        init_state: M::State,
        linearized: &mut PackedBitMask,
        visited: &mut BTreeSet<(u128, PackedBitMask, M::State)>,
        order: &mut Vec<usize>,
        best_prefix: &mut Vec<usize>,
        best_linearized: &mut PackedBitMask,
        max_states: usize,
        max_memo_bytes: usize,
        base_entry_bytes: usize,
        memo_bytes: &mut usize,
        budget_exhausted: &mut bool,
    ) -> bool {
        if completed_indices.is_empty() {
            return true;
        }

        // Pre-sort operations once for O(1)-amortized `min_ret_ns` and candidate scanning.
        let mut ops_by_invoke: Vec<usize> = (0..ops.len()).collect();
        ops_by_invoke.sort_by_key(|&i| (ops[i].invoke_ns, ops[i].id));

        let mut completed_by_ret: Vec<usize> = completed_indices.to_vec();
        completed_by_ret.sort_by_key(|&i| (ops[i].return_ns.unwrap_or(SimTimeNs(u64::MAX)), i));

        struct DfsFrame<S> {
            entered_op_idx: Option<usize>,
            inv_start: usize,
            ret_start: usize,
            /// Pending `(op_idx, next_state)` transitions in reverse order so `.pop()` visits
            /// candidates in exact deterministic `(invoke_ns, id)` order.
            pending: Vec<(usize, S)>,
        }

        let build_pending = |state: &M::State,
                             linearized: &PackedBitMask,
                             mut inv_start: usize,
                             mut ret_start: usize|
         -> (usize, usize, Vec<(usize, M::State)>) {
            while ret_start < completed_by_ret.len() && linearized.get(completed_by_ret[ret_start])
            {
                ret_start += 1;
            }
            let min_ret_ns = completed_by_ret
                .get(ret_start)
                .and_then(|&idx| ops[idx].return_ns)
                .unwrap_or(SimTimeNs(u64::MAX));
            while inv_start < ops_by_invoke.len() && linearized.get(ops_by_invoke[inv_start]) {
                inv_start += 1;
            }
            let mut pending = Vec::new();
            for &idx in &ops_by_invoke[inv_start..] {
                if ops[idx].invoke_ns > min_ret_ns {
                    break;
                }
                if linearized.get(idx) {
                    continue;
                }
                let op = &ops[idx];
                match op.output {
                    Some(ref out) => {
                        if let Some(ns) = model.step(state, &op.input, out) {
                            pending.push((idx, ns));
                        }
                    }
                    None => {
                        for ns in model.step_inflight(state, &op.input) {
                            pending.push((idx, ns));
                        }
                    }
                }
            }
            pending.reverse();
            (inv_start, ret_start, pending)
        };

        let root_entry_bytes = base_entry_bytes.saturating_add(model.state_heap_bytes(&init_state));
        if visited.len() >= max_states
            || *memo_bytes >= max_memo_bytes
            || memo_bytes.saturating_add(root_entry_bytes) > max_memo_bytes
        {
            *budget_exhausted = true;
            return false;
        }
        let root_key = (
            linearized.digest128(),
            linearized.clone(),
            init_state.clone(),
        );
        if visited.insert(root_key) {
            *memo_bytes = memo_bytes.saturating_add(root_entry_bytes);
        }

        let (root_inv, root_ret, root_pending) = build_pending(&init_state, linearized, 0, 0);
        let mut stack: Vec<DfsFrame<M::State>> = vec![DfsFrame {
            entered_op_idx: None,
            inv_start: root_inv,
            ret_start: root_ret,
            pending: root_pending,
        }];
        let is_completed = |idx: usize| ops[idx].return_ns.is_some() && ops[idx].output.is_some();
        let mut remaining_completed = completed_indices.len();

        while let Some(top) = stack.last_mut() {
            if let Some((idx, next_state)) = top.pending.pop() {
                let parent_inv = top.inv_start;
                let parent_ret = top.ret_start;

                linearized.set(idx);
                if is_completed(idx) {
                    remaining_completed -= 1;
                }
                order.push(ops[idx].id);
                if order.len() > best_prefix.len() {
                    best_prefix.clear();
                    best_prefix.extend_from_slice(order);
                    *best_linearized = linearized.clone();
                }

                if remaining_completed == 0 {
                    return true;
                }

                let entry_bytes =
                    base_entry_bytes.saturating_add(model.state_heap_bytes(&next_state));
                if visited.len() >= max_states
                    || *memo_bytes >= max_memo_bytes
                    || memo_bytes.saturating_add(entry_bytes) > max_memo_bytes
                {
                    *budget_exhausted = true;
                    return false;
                }

                let key = (
                    linearized.digest128(),
                    linearized.clone(),
                    next_state.clone(),
                );
                if !visited.insert(key) {
                    order.pop();
                    if is_completed(idx) {
                        remaining_completed += 1;
                    }
                    linearized.clear(idx);
                    continue;
                }
                *memo_bytes = memo_bytes.saturating_add(entry_bytes);

                let (child_inv, child_ret, child_pending) =
                    build_pending(&next_state, linearized, parent_inv, parent_ret);
                stack.push(DfsFrame {
                    entered_op_idx: Some(idx),
                    inv_start: child_inv,
                    ret_start: child_ret,
                    pending: child_pending,
                });
            } else {
                let finished = stack.pop().expect("non-empty DFS stack");
                if let Some(idx) = finished.entered_op_idx {
                    order.pop();
                    if is_completed(idx) {
                        remaining_completed += 1;
                    }
                    linearized.clear(idx);
                }
            }
        }
        false
    }
}

/// Request variants for the reference [`KvRegisterModel`] linearizability model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KvInput {
    /// Read the current value for `key`.
    Get {
        /// Key to read.
        key: i32,
    },
    /// Unconditionally overwrite `key` with `val`.
    Put {
        /// Key to write.
        key: i32,
        /// Value to store.
        val: i32,
    },
    /// Atomic compare-and-swap on `key`.
    Cas {
        /// Key to compare-and-swap.
        key: i32,
        /// Expected prior value (`None` if key must be absent).
        expected: Option<i32>,
        /// Replacement value written on match.
        new_val: i32,
    },
}

/// Response variants for the reference [`KvRegisterModel`] linearizability model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KvOutput {
    /// Observed value for a [`KvInput::Get`].
    Value(Option<i32>),
    /// Acknowledgement for a [`KvInput::Put`].
    Ack,
    /// Outcome of a [`KvInput::Cas`].
    CasResult {
        /// Whether the swap succeeded.
        swapped: bool,
        /// Value present immediately before the CAS executed.
        prev: Option<i32>,
    },
}

/// Reference sequential specification for a multi-key read/write/CAS key-value store.
#[derive(Debug, Default, Clone)]
pub struct KvRegisterModel;

impl LinearizabilityModel for KvRegisterModel {
    type State = BTreeMap<i32, i32>;
    type Input = KvInput;
    type Output = KvOutput;

    fn init(&self) -> Self::State {
        BTreeMap::new()
    }

    fn step(&self, state: &Self::State, input: &KvInput, output: &KvOutput) -> Option<Self::State> {
        match (input, output) {
            (KvInput::Get { key }, KvOutput::Value(observed)) => {
                if state.get(key).copied() == *observed {
                    Some(state.clone())
                } else {
                    None
                }
            }
            (KvInput::Put { key, val }, KvOutput::Ack) => {
                let mut next = state.clone();
                next.insert(*key, *val);
                Some(next)
            }
            (
                KvInput::Cas {
                    key,
                    expected,
                    new_val,
                },
                KvOutput::CasResult { swapped, prev },
            ) => {
                let actual = state.get(key).copied();
                if actual != *prev {
                    return None;
                }
                let should_swap = actual == *expected;
                if *swapped != should_swap {
                    return None;
                }
                let mut next = state.clone();
                if should_swap {
                    next.insert(*key, *new_val);
                }
                Some(next)
            }
            _ => None,
        }
    }

    fn step_inflight(&self, state: &Self::State, input: &KvInput) -> Vec<Self::State> {
        match input {
            KvInput::Get { .. } => vec![state.clone()],
            KvInput::Put { key, val } => {
                let mut next = state.clone();
                next.insert(*key, *val);
                vec![next]
            }
            KvInput::Cas {
                key,
                expected,
                new_val,
            } => {
                if state.get(key).copied() == *expected {
                    let mut next = state.clone();
                    next.insert(*key, *new_val);
                    vec![next]
                } else {
                    vec![state.clone()]
                }
            }
        }
    }

    fn key_scope(&self, input: &KvInput) -> KeyScope {
        let k = match input {
            KvInput::Get { key } | KvInput::Put { key, .. } | KvInput::Cas { key, .. } => *key,
        };
        KeyScope::Keys(vec![u64::from(k.cast_unsigned())])
    }

    fn state_heap_bytes(&self, state: &Self::State) -> usize {
        state.len().saturating_mul(48)
    }
}

/// Bounded virtual-time liveness violation emitted by [`EventuallyOracle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivenessViolation {
    /// Name of the liveness property that failed to converge.
    pub property: String,
    /// Configured healthy-time upper bound in nanoseconds.
    pub bound_ns: u64,
    /// Accumulated healthy virtual time while the property remained false.
    pub healthy_elapsed_ns: u64,
    /// Logical timestamp at which the bound was exceeded.
    pub detected_at: SimTimeNs,
}

/// Bounded virtual-time `eventually` liveness oracle with `pause_during_active_faults`.
///
/// Tracks accumulated healthy virtual time since the condition became false; pauses the
/// countdown while network partitions or node crashes are active so liveness checks only
/// fail when a healed cluster genuinely fails to converge within `bound_ns`.
#[derive(Debug, Clone)]
pub struct EventuallyOracle {
    /// Human-readable property name reported in violations.
    pub name: String,
    /// Maximum allowed healthy virtual time (ns) with the condition unmet.
    pub bound_ns: u64,
    /// When `true`, fault intervals do not accrue toward `bound_ns`.
    pub pause_during_active_faults: bool,
    last_observed: Option<SimTimeNs>,
    prev_fault_active: bool,
    prev_condition_met: bool,
    healthy_unmet_ns: u64,
}

impl EventuallyOracle {
    /// Creates a new liveness oracle with a convergence bound in virtual milliseconds.
    pub fn new(name: impl Into<String>, bound_ms: u64, pause_during_active_faults: bool) -> Self {
        Self {
            name: name.into(),
            bound_ns: bound_ms.saturating_mul(1_000_000),
            pause_during_active_faults,
            last_observed: None,
            prev_fault_active: false,
            prev_condition_met: false,
            healthy_unmet_ns: 0,
        }
    }

    /// Observes whether the liveness predicate holds at virtual time `now`.
    ///
    /// Resets the healthy elapsed counter whenever `condition_met` is `true`, and returns
    /// `Some(LivenessViolation)` as soon as healthy unmet time strictly exceeds `bound_ns`.
    pub fn observe(
        &mut self,
        now: SimTimeNs,
        condition_met: bool,
        fault_active: bool,
    ) -> Option<LivenessViolation> {
        let (delta, interval_fault_active, was_met) = match self.last_observed {
            Some(prev) => (
                now.0.saturating_sub(prev.0),
                self.prev_fault_active,
                self.prev_condition_met,
            ),
            None => (0, fault_active, false),
        };
        self.last_observed = Some(now);
        self.prev_fault_active = fault_active;
        self.prev_condition_met = condition_met;

        if condition_met {
            self.healthy_unmet_ns = 0;
            return None;
        }

        if !was_met && (!self.pause_during_active_faults || !interval_fault_active) {
            self.healthy_unmet_ns = self.healthy_unmet_ns.saturating_add(delta);
        }

        if self.healthy_unmet_ns > self.bound_ns {
            Some(LivenessViolation {
                property: self.name.clone(),
                bound_ns: self.bound_ns,
                healthy_elapsed_ns: self.healthy_unmet_ns,
                detected_at: now,
            })
        } else {
            None
        }
    }
}

/// Temporal liveness specification evaluated by [`FairRecoveryLivenessOracle`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LivenessProperty {
    /// `<>[] P` — once faults cease, `P` must stabilize to `true` within `convergence_bound_ns`
    /// and remain `true` through the fault-free healing tail.
    EventuallyAlways {
        /// Human-readable property name.
        name: String,
    },
    /// `[]<> P` — during fault-free operation and the recovery tail, `P` must hold at least
    /// once in every healthy interval of length `convergence_bound_ns`.
    AlwaysEventually {
        /// Human-readable property name.
        name: String,
    },
}

impl LivenessProperty {
    /// Returns the human-readable property name.
    pub fn name(&self) -> &str {
        match self {
            LivenessProperty::EventuallyAlways { name }
            | LivenessProperty::AlwaysEventually { name } => name,
        }
    }
}

/// Configuration for [`FairRecoveryLivenessOracle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FairRecoveryLivenessConfig {
    /// Maximum healthy virtual time allowed before the property must hold or stabilize.
    pub convergence_bound_ns: u64,
    /// Minimum fault-free quiescence/healing tail duration verified at run completion.
    pub healing_tail_ns: u64,
    /// When `true`, active fault intervals do not accrue toward `convergence_bound_ns`.
    pub pause_during_active_faults: bool,
}

impl FairRecoveryLivenessConfig {
    /// Convenience constructor taking millisecond bounds.
    pub fn from_ms(
        convergence_bound_ms: u64,
        healing_tail_ms: u64,
        pause_during_active_faults: bool,
    ) -> Self {
        Self {
            convergence_bound_ns: convergence_bound_ms.saturating_mul(1_000_000),
            healing_tail_ns: healing_tail_ms.saturating_mul(1_000_000),
            pause_during_active_faults,
        }
    }
}

/// Fair-recovery temporal liveness oracle supporting `<>[] P` (`EventuallyAlways`) and
/// `[]<> P` (`AlwaysEventually`) with automatic fault-free healing tail verification.
#[derive(Debug, Clone)]
pub struct FairRecoveryLivenessOracle {
    property: LivenessProperty,
    config: FairRecoveryLivenessConfig,
    inner: EventuallyOracle,
    healthy_tail_start: Option<SimTimeNs>,
    last_false_in_tail: Option<SimTimeNs>,
    last_true_in_tail: Option<SimTimeNs>,
    last_observed: Option<SimTimeNs>,
    last_condition: bool,
}

impl FairRecoveryLivenessOracle {
    /// Creates a new fair-recovery temporal liveness oracle.
    pub fn new(property: LivenessProperty, config: FairRecoveryLivenessConfig) -> Self {
        let inner = EventuallyOracle {
            name: property.name().to_string(),
            bound_ns: config.convergence_bound_ns,
            pause_during_active_faults: config.pause_during_active_faults,
            last_observed: None,
            prev_fault_active: false,
            prev_condition_met: false,
            healthy_unmet_ns: 0,
        };
        Self {
            property,
            config,
            inner,
            healthy_tail_start: None,
            last_false_in_tail: None,
            last_true_in_tail: None,
            last_observed: None,
            last_condition: false,
        }
    }

    /// Feeds one timestamped observation `(now, condition_met, fault_active)` into the oracle.
    pub fn observe(
        &mut self,
        now: SimTimeNs,
        condition_met: bool,
        fault_active: bool,
    ) -> Option<LivenessViolation> {
        self.last_observed = Some(now);
        self.last_condition = condition_met;
        let paused = fault_active && self.config.pause_during_active_faults;
        let mut early_viol = None;
        if paused {
            self.healthy_tail_start = None;
            self.last_false_in_tail = None;
            self.last_true_in_tail = None;
        } else {
            let tail_start = *self.healthy_tail_start.get_or_insert(now);
            if condition_met {
                self.last_true_in_tail = Some(now);
            } else {
                self.last_false_in_tail = Some(now);
                // Under EventuallyAlways (`<>[] P`), if `P` drops back to `false` strictly
                // after `tail_start + convergence_bound_ns`, stabilization failed!
                if matches!(self.property, LivenessProperty::EventuallyAlways { .. }) {
                    let elapsed = now.0.saturating_sub(tail_start.0);
                    if elapsed > self.config.convergence_bound_ns {
                        early_viol = Some(LivenessViolation {
                            property: self.property.name().to_string(),
                            bound_ns: self.config.convergence_bound_ns,
                            healthy_elapsed_ns: elapsed,
                            detected_at: now,
                        });
                    }
                }
            }
        }
        let inner_viol = self.inner.observe(now, condition_met, fault_active);
        early_viol.or(inner_viol)
    }

    /// Finalizes verification at the end of the simulation's fault-free healing tail.
    ///
    /// Returns `Some(LivenessViolation)` if the cluster entered a fault-free tail of at least
    /// `healing_tail_ns` (or `convergence_bound_ns`) and failed to satisfy the temporal property.
    pub fn finalize(&self, end_time: SimTimeNs) -> Option<LivenessViolation> {
        let tail_start = self.healthy_tail_start?;
        let tail_dur = end_time.0.saturating_sub(tail_start.0);
        if tail_dur < self.config.healing_tail_ns {
            return None;
        }
        match &self.property {
            LivenessProperty::EventuallyAlways { name } => {
                let unstable = !self.last_condition
                    || self.last_false_in_tail.is_some_and(|t| {
                        t.0.saturating_sub(tail_start.0) > self.config.convergence_bound_ns
                    });
                if unstable {
                    return Some(LivenessViolation {
                        property: name.clone(),
                        bound_ns: self.config.convergence_bound_ns,
                        healthy_elapsed_ns: tail_dur,
                        detected_at: end_time,
                    });
                }
                None
            }
            LivenessProperty::AlwaysEventually { name } => {
                let since_last_true = self
                    .last_true_in_tail
                    .map_or(tail_dur, |t| end_time.0.saturating_sub(t.0));
                if since_last_true > self.config.convergence_bound_ns {
                    return Some(LivenessViolation {
                        property: name.clone(),
                        bound_ns: self.config.convergence_bound_ns,
                        healthy_elapsed_ns: since_last_true,
                        detected_at: end_time,
                    });
                }
                None
            }
        }
    }
}

/// Single micro-operation inside an `elle-cli` / `adya`-compatible transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ElleMicroOp {
    /// Read a register or list key (`["r", key, value]`).
    Read {
        /// Key identifier (string or integer serialized as JSON).
        key: i64,
        /// Observed value (`None` serializes as JSON `null` for reads before completion or missing keys).
        value: Option<serde_json::Value>,
    },
    /// Write a register key (`["w", key, value]`).
    Write {
        /// Key identifier.
        key: i64,
        /// Value written to the key.
        value: serde_json::Value,
    },
    /// Append an element to a list key (`["append", key, value]`).
    Append {
        /// List key identifier.
        key: i64,
        /// Value appended to the list.
        value: serde_json::Value,
    },
}

impl ElleMicroOp {
    fn to_json_array(&self, hide_read_value: bool) -> serde_json::Value {
        match self {
            ElleMicroOp::Read { key, value } => {
                let v = if hide_read_value {
                    serde_json::Value::Null
                } else {
                    value.clone().unwrap_or(serde_json::Value::Null)
                };
                serde_json::json!(["r", key, v])
            }
            ElleMicroOp::Write { key, value } => serde_json::json!(["w", key, value]),
            ElleMicroOp::Append { key, value } => serde_json::json!(["append", key, value]),
        }
    }
}

/// Terminal outcome of a transactional operation in an `elle-cli` / `adya` history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ElleTxnStatus {
    /// Transaction committed and returned (`"ok"`).
    Ok,
    /// Transaction deterministically aborted (`"fail"`).
    Fail,
    /// Transaction outcome unknown due to crash/timeout (`"info"`).
    Info,
}

impl ElleTxnStatus {
    fn as_str(self) -> &'static str {
        match self {
            ElleTxnStatus::Ok => "ok",
            ElleTxnStatus::Fail => "fail",
            ElleTxnStatus::Info => "info",
        }
    }
}

/// Transactional operation interval exportable to `elle-cli` / `adya` JSON histories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElleTxnOp {
    /// Client process identifier.
    pub client: u32,
    /// Logical virtual invocation timestamp (nanoseconds).
    pub invoke_ns: SimTimeNs,
    /// Logical virtual completion timestamp (`None` if crashed/in-flight -> `"info"`).
    pub return_ns: Option<SimTimeNs>,
    /// Completion status when `return_ns` is `Some`.
    pub status: ElleTxnStatus,
    /// Ordered list of read/write/append micro-operations inside this transaction.
    pub ops: Vec<ElleMicroOp>,
}

/// Converts a KV register [`HistoryOp`] slice into single-statement `rw-register`
/// [`ElleTxnOp`] records suitable for `elle-cli` or `adya`.
pub fn kv_history_to_elle_txns(ops: &[HistoryOp<KvInput, KvOutput>]) -> Vec<ElleTxnOp> {
    ops.iter()
        .map(|op| {
            let (micros, explicit_fail) = match (&op.input, &op.output) {
                (KvInput::Put { key, val }, _) => (
                    vec![ElleMicroOp::Write {
                        key: i64::from(*key),
                        value: serde_json::json!(*val),
                    }],
                    false,
                ),
                (KvInput::Get { key }, Some(KvOutput::Value(Some(v)))) => (
                    vec![ElleMicroOp::Read {
                        key: i64::from(*key),
                        value: Some(serde_json::json!(*v)),
                    }],
                    false,
                ),
                (KvInput::Get { key }, _) => (
                    vec![ElleMicroOp::Read {
                        key: i64::from(*key),
                        value: None,
                    }],
                    false,
                ),
                (
                    KvInput::Cas { key, new_val, .. },
                    Some(KvOutput::CasResult {
                        swapped: true,
                        prev,
                    }),
                ) => (
                    vec![
                        ElleMicroOp::Read {
                            key: i64::from(*key),
                            value: prev.map(|v| serde_json::json!(v)),
                        },
                        ElleMicroOp::Write {
                            key: i64::from(*key),
                            value: serde_json::json!(*new_val),
                        },
                    ],
                    false,
                ),
                (
                    KvInput::Cas { key, .. },
                    Some(KvOutput::CasResult {
                        swapped: false,
                        prev,
                    }),
                ) => (
                    vec![ElleMicroOp::Read {
                        key: i64::from(*key),
                        value: prev.map(|v| serde_json::json!(v)),
                    }],
                    false,
                ),
                (KvInput::Cas { key, new_val, .. }, _) => (
                    vec![
                        ElleMicroOp::Read {
                            key: i64::from(*key),
                            value: None,
                        },
                        ElleMicroOp::Write {
                            key: i64::from(*key),
                            value: serde_json::json!(*new_val),
                        },
                    ],
                    false,
                ),
            };
            let status = if explicit_fail {
                ElleTxnStatus::Fail
            } else if op.return_ns.is_some() && op.output.is_some() {
                ElleTxnStatus::Ok
            } else {
                ElleTxnStatus::Info
            };
            ElleTxnOp {
                client: op.client,
                invoke_ns: op.invoke_ns,
                return_ns: op.return_ns,
                status,
                ops: micros,
            }
        })
        .collect()
}

/// Serializes a slice of [`ElleTxnOp`] intervals into an `elle-cli` / `adya`-compatible
/// JSON history array of chronological `"invoke"` and `"ok"`/`"fail"`/`"info"` events.
pub fn format_elle_history_json(txns: &[ElleTxnOp]) -> Result<String, detwasm_types::DetError> {
    // Compute max observed timestamp so indeterminate `:info` completions sit at `max_ts + 1`
    // (preserving Jepsen/Elle real-time overlap with all concurrent operations).
    let max_ts = txns
        .iter()
        .map(|t| {
            t.return_ns
                .map_or(t.invoke_ns.0, |r| r.0.max(t.invoke_ns.0))
        })
        .max()
        .unwrap_or(0);
    let info_ts = max_ts.saturating_add(1);

    // Assign Jepsen-compliant process IDs so no process overlaps two invocations or is reused after `:info`.
    let mut order: Vec<usize> = (0..txns.len()).collect();
    order.sort_by_key(|&i| (txns[i].invoke_ns.0, i));
    let mut next_synth_proc: u32 = txns
        .iter()
        .map(|t| t.client)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    let mut busy_until: BTreeMap<u32, Option<u64>> = BTreeMap::new();
    let mut assigned_proc: Vec<u32> = vec![0; txns.len()];
    for &idx in &order {
        let txn = &txns[idx];
        let can_reuse = match busy_until.get(&txn.client) {
            None => true,
            Some(Some(prev_ret)) => *prev_ret < txn.invoke_ns.0,
            Some(None) => false, // retired by prior `:info`
        };
        let proc_id = if can_reuse {
            txn.client
        } else {
            let p = next_synth_proc;
            next_synth_proc = next_synth_proc.saturating_add(1);
            p
        };
        let is_info = txn.return_ns.is_none() || txn.status == ElleTxnStatus::Info;
        busy_until.insert(
            proc_id,
            if is_info {
                None
            } else {
                txn.return_ns.map(|r| r.0)
            },
        );
        assigned_proc[idx] = proc_id;
    }

    // Each event sorts deterministically by (timestamp_ns, is_completion, txn_idx) so
    // invocations strictly precede same-timestamp completions.
    let mut events: Vec<(u64, u8, usize, serde_json::Value)> = Vec::with_capacity(txns.len() * 2);
    for (idx, txn) in txns.iter().enumerate() {
        let proc_id = assigned_proc[idx];
        let inv_vals: Vec<serde_json::Value> =
            txn.ops.iter().map(|m| m.to_json_array(true)).collect();
        events.push((
            txn.invoke_ns.0,
            0,
            idx,
            serde_json::json!({
                "type": "invoke",
                "f": "txn",
                "process": proc_id,
                "time": txn.invoke_ns.0,
                "value": inv_vals,
            }),
        ));
        if let Some(ret_ns) = txn.return_ns {
            let ret_vals: Vec<serde_json::Value> =
                txn.ops.iter().map(|m| m.to_json_array(false)).collect();
            events.push((
                ret_ns.0,
                1,
                idx,
                serde_json::json!({
                    "type": txn.status.as_str(),
                    "f": "txn",
                    "process": proc_id,
                    "time": ret_ns.0,
                    "value": ret_vals,
                }),
            ));
        } else {
            events.push((
                info_ts,
                1,
                idx,
                serde_json::json!({
                    "type": "info",
                    "f": "txn",
                    "process": proc_id,
                    "time": info_ts,
                    "value": inv_vals,
                }),
            ));
        }
    }
    events.sort_by_key(|(ts, phase, idx, _)| (*ts, *phase, *idx));

    let indexed: Vec<serde_json::Value> = events
        .into_iter()
        .enumerate()
        .map(|(index, (_, _, _, mut obj))| {
            if let Some(map) = obj.as_object_mut() {
                map.insert("index".to_string(), serde_json::json!(index));
            }
            obj
        })
        .collect();

    serde_json::to_string_pretty(&indexed)
        .map_err(|e| detwasm_types::DetError::Simulation(format!("elle json encode failed: {e}")))
}

/// Writes an `elle-cli` / `adya`-compatible JSON history file to `path`.
pub fn export_elle_history_json(
    path: &std::path::Path,
    txns: &[ElleTxnOp],
) -> Result<(), detwasm_types::DetError> {
    let json = format_elle_history_json(txns)?;
    std::fs::write(path, json)?;
    Ok(())
}

/// Typed directed dependency edge in an Adya Direct Serialization Graph (DSG).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AdyaEdgeKind {
    /// Write-Write (`ww`) version-order dependency.
    Ww,
    /// Write-Read (`wr`) read-from dependency.
    Wr,
    /// Read-Write (`rw`) anti-dependency (read observed older state before later write).
    Rw,
    /// Real-Time (`rt`) external-consistency ordering (`T1.return_ns < T2.invoke_ns`).
    Rt,
}

/// Concrete transactional isolation anomaly detected by [`check_elle_isolation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IsolationAnomaly {
    /// **G0 (Dirty Write)**: cycle composed exclusively of `ww` write-write edges.
    G0DirtyWrite {
        /// Transaction indices forming the minimal witness cycle.
        cycle: Vec<usize>,
    },
    /// **G1a (Aborted Read)**: committed transaction observed a write from a failed/aborted transaction.
    G1aAbortedRead {
        /// Aborted writer transaction index.
        aborted_txn: usize,
        /// Committed reader transaction index.
        reader_txn: usize,
        /// Affected key.
        key: i64,
    },
    /// **G1b (Intermediate Read)**: committed transaction observed a non-final write of another transaction.
    G1bIntermediateRead {
        /// Writer transaction index that later overwrote the same key.
        writer_txn: usize,
        /// Reader transaction index that observed the intermediate value.
        reader_txn: usize,
        /// Affected key.
        key: i64,
    },
    /// **G1c (Circular Information Flow)**: cycle in `ww` + `wr` edges.
    G1cCircularInfoFlow {
        /// Transaction indices forming the witness cycle.
        cycle: Vec<usize>,
    },
    /// **G-SIa (Interference)**: Adya Start-ordered Serialization Graph (SSG) cycle with 0 `rw` edges.
    ///
    /// Note: on black-box histories without internal MVCC start-order timestamps, non-`rt` 0-`rw`
    /// cycles are reported as [`Self::G0DirtyWrite`] / [`Self::G1cCircularInfoFlow`], and `rt`-based
    /// violations are reported as [`Self::StrongSiViolation`]; this variant is retained for
    /// schema compatibility and report predicates.
    GSIaInterference {
        /// Transaction indices forming the witness cycle.
        cycle: Vec<usize>,
    },
    /// **G-SIb (Missed Version)**: Adya Start-ordered Serialization Graph (SSG) cycle with 1 `rw` edge.
    ///
    /// Note: on black-box histories without internal MVCC start-order timestamps, non-`rt` 1-`rw`
    /// cycles are reported as [`Self::GSingleReadSkew`], and `rt`-based violations are reported as
    /// [`Self::StrongSiViolation`]; this variant is retained for schema compatibility and report predicates.
    GSIbMissedVersion {
        /// Transaction indices forming the witness cycle.
        cycle: Vec<usize>,
    },
    /// **Strong Snapshot Isolation Violation**: cycle requiring real-time `rt` edges with no two adjacent `rw` edges (0 `rw`, 1 `rw`, or `>= 2` non-adjacent `rw` edges; valid under Adya SI, invalid under Strong SI / Strict Serializability).
    StrongSiViolation {
        /// Transaction indices forming the witness cycle.
        cycle: Vec<usize>,
    },
    /// **G-single (Read Skew / Single Anti-Dependency Cycle)**: cycle containing exactly one `rw` edge.
    GSingleReadSkew {
        /// Transaction indices forming the witness cycle.
        cycle: Vec<usize>,
    },
    /// **G-nonadjacent (Long Fork / SI Violation)**: cycle with `>= 2` `rw` edges, no two adjacent.
    GNonAdjacent {
        /// Transaction indices forming the witness cycle.
        cycle: Vec<usize>,
    },
    /// **G2-item (Write Skew / Lost Update)**: cycle containing two or more `rw` anti-dependency edges.
    G2ItemWriteSkew {
        /// Transaction indices forming the witness cycle.
        cycle: Vec<usize>,
    },
    /// **Strict Serializability Violation**: serializable under `ww/wr/rw` alone, but cyclic with real-time `rt` edges.
    StrictSerializability {
        /// Transaction indices forming the witness cycle.
        cycle: Vec<usize>,
    },
}

/// Non-fatal history-structure diagnostic emitted by Elle v2 when unique-value assumptions are broken.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ElleHistoryWarning {
    /// Two or more committed transactions wrote the exact same value to `key`, making `wr` ambiguous.
    NonUniqueValue {
        /// Affected key.
        key: i64,
        /// Transaction indices that wrote the duplicate value.
        writers: Vec<usize>,
    },
    /// A single transaction wrote `key` more than once (intermediate writes checked for `G1b`).
    IntraTxnOverwrite {
        /// Transaction index performing multiple writes to `key`.
        txn: usize,
        /// Affected key.
        key: i64,
        /// Number of writes to `key` within `txn`.
        write_count: usize,
    },
    /// Transaction had `return_ns < invoke_ns`; omitted from real-time spine edges.
    InvertedTimestamp {
        /// Transaction index with inverted timestamps.
        txn: usize,
        /// Recorded invocation timestamp in nanoseconds.
        invoke_ns: u64,
        /// Recorded return timestamp in nanoseconds.
        return_ns: u64,
    },
}

/// Summary report returned by [`check_elle_isolation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElleIsolationReport {
    /// Total transactions analyzed.
    pub txns_analyzed: usize,
    /// Number of directed dependency edges constructed (`ww`, `wr`, `rw`, `rt`).
    pub dsg_edges: usize,
    /// Detected isolation anomalies (empty iff strictly serializable).
    pub anomalies: Vec<IsolationAnomaly>,
    /// Structural warnings about history ambiguity (e.g. non-unique written values or intra-txn overwrites).
    pub warnings: Vec<ElleHistoryWarning>,
}

impl ElleIsolationReport {
    /// Returns `true` when zero isolation anomalies were detected.
    pub fn is_strictly_serializable(&self) -> bool {
        self.anomalies.is_empty()
    }

    /// Returns `true` when the history satisfies Adya Snapshot Isolation (no `rt` edges required).
    pub fn is_snapshot_isolated(&self) -> bool {
        !self.anomalies.iter().any(|a| {
            matches!(
                a,
                IsolationAnomaly::G0DirtyWrite { .. }
                    | IsolationAnomaly::G1aAbortedRead { .. }
                    | IsolationAnomaly::G1bIntermediateRead { .. }
                    | IsolationAnomaly::G1cCircularInfoFlow { .. }
                    | IsolationAnomaly::GSIaInterference { .. }
                    | IsolationAnomaly::GSIbMissedVersion { .. }
                    | IsolationAnomaly::GSingleReadSkew { .. }
                    | IsolationAnomaly::GNonAdjacent { .. }
            )
        })
    }

    /// Returns `true` when the history satisfies Strong Snapshot Isolation (Adya SI + real-time ordering).
    pub fn is_strong_snapshot_isolated(&self) -> bool {
        self.is_snapshot_isolated()
            && !self
                .anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::StrongSiViolation { .. }))
    }

    /// Returns `true` when the history is Serializable (ignoring real-time `rt` ordering).
    pub fn is_serializable(&self) -> bool {
        self.is_snapshot_isolated()
            && !self
                .anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::G2ItemWriteSkew { .. }))
    }
}

const EDGE_WW: u8 = 1 << 0;
const EDGE_WR: u8 = 1 << 1;
const EDGE_RW: u8 = 1 << 2;
const EDGE_RT: u8 = 1 << 3;
/// Real-time-ordered blind-overwrite anti-dependency (`r(k, v_from_w1)` where `w1 -rt-> w2` on `k`).
/// Participates only in real-time checks (`StrongSi` / `StrictSerializability`), never non-strict SI/Ser.
const EDGE_RT_RW: u8 = 1 << 4;
/// Continuation edge inside virtual `EDGE_RT_RW` writer-suffix chains (`S[k] -> S[k+1]` and `S[k] -> writer`).
/// Keeps `rw` adjacency semantics intact without materializing quadratic pairwise `ti -> next_w` edges.
const EDGE_RT_RW_CONT: u8 = 1 << 5;
const EDGE_ANY_RW: u8 = EDGE_RW | EDGE_RT_RW;

/// Zero-allocation canonical scalar representation for Elle value indexing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum CanonVal {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Other(String),
}

impl CanonVal {
    #[inline]
    fn from_json(v: &serde_json::Value) -> Self {
        match v {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(b) => Self::Bool(*b),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Self::Int(i)
                } else if let Some(u) = n.as_u64() {
                    Self::Uint(u)
                } else {
                    Self::Other(n.to_string())
                }
            }
            other => Self::Other(other.to_string()),
        }
    }
}

/// Packed 8-byte CSR edge `(target: u32, kind_mask: u8)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
struct CompactEdge {
    target: u32,
    kind_mask: u8,
    _pad: [u8; 3],
}

/// Compact Compressed Sparse Row (CSR) Direct Serialization Graph (8 bytes/edge).
struct CompactDsg {
    offsets: Vec<u32>,
    edges: Vec<CompactEdge>,
    total_typed_edges: usize,
}

impl CompactDsg {
    fn from_raw_edges(num_nodes: usize, mut raw: Vec<(u32, u32, u8)>) -> Self {
        raw.sort_unstable();
        // Deduplicate identical (u, v) pairs by bitwise-ORing kind masks, while counting distinct typed edges.
        let mut counts = vec![0u32; num_nodes];
        let mut merged: Vec<(u32, u32, u8)> = Vec::with_capacity(raw.len());
        let mut total_typed_edges = 0usize;
        for (u, v, mask) in raw {
            if let Some(last) = merged.last_mut()
                && last.0 == u
                && last.1 == v
            {
                let added = mask & !last.2;
                total_typed_edges += added.count_ones() as usize;
                last.2 |= mask;
            } else {
                counts[u as usize] += 1;
                total_typed_edges += mask.count_ones() as usize;
                merged.push((u, v, mask));
            }
        }

        let mut offsets = Vec::with_capacity(num_nodes + 1);
        let mut running = 0u32;
        for c in counts {
            offsets.push(running);
            running += c;
        }
        offsets.push(running);

        let edges: Vec<CompactEdge> = merged
            .into_iter()
            .map(|(_, v, kind_mask)| CompactEdge {
                target: v,
                kind_mask,
                _pad: [0; 3],
            })
            .collect();

        Self {
            offsets,
            edges,
            total_typed_edges,
        }
    }

    #[inline]
    fn neighbors(&self, u: usize) -> &[CompactEdge] {
        let start = self.offsets[u] as usize;
        let end = self.offsets[u + 1] as usize;
        &self.edges[start..end]
    }
}

/// Maximum BFS start roots refined per SCC after at least one witness cycle has been found,
/// preventing `O(N^2)` all-starts BFS blowup on massive cyclic SCCs while remaining exhaustive
/// on all SCCs up to 256 vertices.
const MAX_CYCLE_BFS_STARTS: usize = 256;

/// Iterative CSR Tarjan SCC detector in `O(V + E)` time and `O(V)` memory with zero recursion.
///
/// Returns ALL non-trivial strongly connected components (size `>= 2` or containing a self-loop)
/// restricted to `node_limit` and `allowed_mask` in deterministic order.
fn find_all_nontrivial_sccs_csr(
    dsg: &CompactDsg,
    node_limit: usize,
    allowed_mask: u8,
) -> Vec<Vec<usize>> {
    let mut index = vec![0u32; node_limit];
    let mut lowlink = vec![0u32; node_limit];
    let mut on_stack = vec![false; node_limit];
    let mut has_self_loop = vec![false; node_limit];
    let mut tarjan_stack: Vec<u32> = Vec::new();
    let mut call_stack: Vec<(u32, u32)> = Vec::new();
    let mut next_idx: u32 = 1;
    let mut sccs: Vec<Vec<usize>> = Vec::new();

    for start in 0..node_limit {
        if index[start] != 0 {
            continue;
        }
        index[start] = next_idx;
        lowlink[start] = next_idx;
        next_idx += 1;
        tarjan_stack.push(start as u32);
        on_stack[start] = true;
        call_stack.push((start as u32, dsg.offsets[start]));

        while let Some((u_u32, edge_cursor)) = call_stack.last_mut() {
            let u = *u_u32 as usize;
            let end = dsg.offsets[u + 1];
            if *edge_cursor < end {
                let edge = dsg.edges[*edge_cursor as usize];
                *edge_cursor += 1;
                if (edge.kind_mask & allowed_mask) == 0 {
                    continue;
                }
                let v = edge.target as usize;
                if v >= node_limit {
                    continue;
                }
                if v == u {
                    has_self_loop[u] = true;
                    continue;
                }
                if index[v] == 0 {
                    index[v] = next_idx;
                    lowlink[v] = next_idx;
                    next_idx += 1;
                    tarjan_stack.push(v as u32);
                    on_stack[v] = true;
                    call_stack.push((v as u32, dsg.offsets[v]));
                } else if on_stack[v] {
                    lowlink[u] = lowlink[u].min(index[v]);
                }
            } else {
                if lowlink[u] == index[u] {
                    let mut scc = Vec::new();
                    while let Some(w_u32) = tarjan_stack.pop() {
                        let w = w_u32 as usize;
                        on_stack[w] = false;
                        scc.push(w);
                        if w == u {
                            break;
                        }
                    }
                    if scc.len() >= 2 || (scc.len() == 1 && has_self_loop[scc[0]]) {
                        scc.sort_unstable();
                        sccs.push(scc);
                    }
                }
                call_stack.pop();
                if let Some(&(parent_u32, _)) = call_stack.last() {
                    let p = parent_u32 as usize;
                    lowlink[p] = lowlink[p].min(lowlink[u]);
                }
            }
        }
    }
    sccs
}

/// Finds a shortest simple elementary cycle inside `scc_nodes` on `dsg` restricted to
/// `allowed_mask`, returning `(cycle_nodes, rw_count, union_edge_mask)`.
fn find_shortest_cycle_in_scc(
    dsg: &CompactDsg,
    node_limit: usize,
    scc_nodes: &[usize],
    allowed_mask: u8,
) -> Option<(Vec<usize>, usize, u8)> {
    find_shortest_cycle_with_required_edge(dsg, node_limit, scc_nodes, allowed_mask, allowed_mask)
}

/// Finds a shortest simple directed cycle in `scc_nodes` using edges in `allowed_mask` that
/// contains at least one edge matching `required_mask` (enforced on the first hop from `start`).
fn find_shortest_cycle_with_required_edge(
    dsg: &CompactDsg,
    node_limit: usize,
    scc_nodes: &[usize],
    allowed_mask: u8,
    required_mask: u8,
) -> Option<(Vec<usize>, usize, u8)> {
    let req_mask = allowed_mask & required_mask;
    if req_mask == 0 {
        return None;
    }
    let mut in_scc = vec![false; node_limit];
    for &u in scc_nodes {
        if u < node_limit {
            in_scc[u] = true;
        }
    }
    let mut visited_stamp = vec![0u32; node_limit];
    let mut parent: Vec<(u32, u8)> = vec![(0, 0); node_limit];
    let mut stamp = 0u32;
    let mut best: Option<(Vec<usize>, usize, u8)> = None;
    let mut queue: std::collections::VecDeque<(usize, usize)> = std::collections::VecDeque::new();

    for (starts_checked, &start) in scc_nodes.iter().enumerate() {
        if best.is_some() && starts_checked >= MAX_CYCLE_BFS_STARTS {
            break;
        }
        let best_len = best.as_ref().map_or(usize::MAX, |(b, _, _)| b.len());
        if best_len <= 3 {
            break;
        }

        stamp = stamp.wrapping_add(1);
        if stamp == 0 {
            visited_stamp.fill(0);
            stamp = 1;
        }
        queue.clear();

        let has_out_req = dsg.neighbors(start).iter().any(|e| {
            (e.kind_mask & req_mask) != 0
                && (e.target as usize) < node_limit
                && in_scc[e.target as usize]
        });
        if !has_out_req {
            continue;
        }
        for edge in dsg.neighbors(start) {
            let masked = edge.kind_mask & req_mask;
            if masked == 0 {
                continue;
            }
            let next = edge.target as usize;
            if next >= node_limit || !in_scc[next] {
                continue;
            }
            // Prefer non-rw edge when parallel edges exist on (u, v).
            let chosen = pick_preferred_kind(masked);
            if next == start {
                return Some((
                    vec![start, start],
                    usize::from((chosen & EDGE_ANY_RW) != 0),
                    chosen,
                ));
            }
            if visited_stamp[next] != stamp {
                visited_stamp[next] = stamp;
                parent[next] = (start as u32, chosen);
                queue.push_back((next, 1));
            }
        }
        'bfs: while let Some((u, dist)) = queue.pop_front() {
            // Returning to `start` from `u` creates a cycle of `dist + 2` entries (`[start, .., u, start]`).
            if dist + 2 >= best_len {
                break 'bfs;
            }
            for edge in dsg.neighbors(u) {
                let masked = edge.kind_mask & allowed_mask;
                if masked == 0 {
                    continue;
                }
                let v = edge.target as usize;
                if v >= node_limit || !in_scc[v] {
                    continue;
                }
                let chosen = pick_preferred_kind(masked);
                if v == start {
                    let mut path = vec![start];
                    let mut rw_count = usize::from((chosen & EDGE_ANY_RW) != 0);
                    let mut union_mask = chosen;
                    let mut cur = u;
                    let mut rev = Vec::new();
                    while cur != start {
                        rev.push(cur);
                        let (p, pk) = parent[cur];
                        if (pk & EDGE_ANY_RW) != 0 {
                            rw_count += 1;
                        }
                        union_mask |= pk;
                        cur = p as usize;
                    }
                    rev.reverse();
                    path.extend(rev);
                    path.push(start);
                    if best.as_ref().is_none_or(|(b, _, _)| path.len() < b.len()) {
                        best = Some((path, rw_count, union_mask));
                    }
                    break 'bfs;
                }
                if dist + 3 < best_len && visited_stamp[v] != stamp {
                    visited_stamp[v] = stamp;
                    parent[v] = (u as u32, chosen);
                    queue.push_back((v, dist + 1));
                }
            }
        }
    }
    best
}

#[inline]
fn pick_preferred_kind(mask: u8) -> u8 {
    if (mask & EDGE_WW) != 0 {
        EDGE_WW
    } else if (mask & EDGE_WR) != 0 {
        EDGE_WR
    } else if (mask & EDGE_RT) != 0 {
        EDGE_RT
    } else if (mask & EDGE_RW) != 0 {
        EDGE_RW
    } else {
        EDGE_RT_RW
    }
}

/// Finds a shortest simple elementary cycle in `scc_nodes` containing exactly one `rw`
/// anti-dependency edge and remaining edges in `allowed_mask & !EDGE_RW`, returning
/// `(cycle, 1, union_edge_mask)`.
///
/// Starting from each `rw`-incident vertex `start --rw--> next` and running a single-state BFS
/// over non-`rw` edges guarantees every returned cycle is strictly simple (elementary) with zero
/// repeated interior vertices and avoids `O(N^2)` blowup via depth-pruned bounded starts.
fn find_single_rw_cycle_in_scc(
    dsg: &CompactDsg,
    node_limit: usize,
    scc_nodes: &[usize],
    allowed_mask: u8,
    require_rt: bool,
) -> Option<(Vec<usize>, usize, u8)> {
    find_single_rw_cycle_in_scc_bounded(
        dsg,
        node_limit,
        node_limit,
        scc_nodes,
        allowed_mask,
        require_rt,
    )
}

/// Conflict-aware iterative backtracking fallback for simple cycles starting with `first_mask`
/// and continuing with `cont_mask` that must traverse at least one edge matching `req_rt_mask`
/// and contain at least two distinct real vertices (`< real_node_limit`).
fn find_simple_rt_cycle_dfs_fallback(
    dsg: &CompactDsg,
    node_limit: usize,
    real_node_limit: usize,
    scc_nodes: &[usize],
    first_mask: u8,
    cont_mask: u8,
    req_rt_mask: u8,
) -> Option<Vec<usize>> {
    let mut in_scc = vec![false; node_limit];
    for &u in scc_nodes {
        if u < node_limit {
            in_scc[u] = true;
        }
    }
    let mut on_path = vec![false; node_limit];
    let mut dead_stamp = vec![0u32; node_limit * 2];
    let mut stamp = 0u32;
    let mut total_steps = 0usize;

    struct Frame {
        u: usize,
        seen_rt: usize,
        other_real: bool,
        edge_idx: usize,
        hit_conflict: bool,
    }

    for &start in scc_nodes {
        if start >= real_node_limit || total_steps >= MAX_NONADJACENT_DFS_STEPS {
            continue;
        }
        stamp = stamp.wrapping_add(1);
        if stamp == 0 {
            dead_stamp.fill(0);
            stamp = 1;
        }
        on_path[start] = true;
        for edge in dsg.neighbors(start) {
            if total_steps >= MAX_NONADJACENT_DFS_STEPS {
                break;
            }
            let masked = edge.kind_mask & first_mask;
            if masked == 0 {
                continue;
            }
            let first = edge.target as usize;
            if first >= node_limit || !in_scc[first] || first == start {
                continue;
            }
            let first_rt = usize::from((masked & req_rt_mask) != 0);
            if dead_stamp[first * 2 + first_rt] == stamp {
                continue;
            }
            on_path[first] = true;
            let mut stack = vec![Frame {
                u: first,
                seen_rt: first_rt,
                other_real: first < real_node_limit,
                edge_idx: 0,
                hit_conflict: false,
            }];
            while let Some(top) = stack.last_mut() {
                if total_steps >= MAX_NONADJACENT_DFS_STEPS {
                    break;
                }
                let nbrs = dsg.neighbors(top.u);
                if top.edge_idx >= nbrs.len() {
                    let fin = stack.pop().expect("non-empty DFS stack");
                    on_path[fin.u] = false;
                    if !fin.hit_conflict {
                        dead_stamp[fin.u * 2 + fin.seen_rt] = stamp;
                    } else if let Some(parent) = stack.last_mut() {
                        parent.hit_conflict = true;
                    }
                    continue;
                }
                let e = nbrs[top.edge_idx];
                top.edge_idx += 1;
                let m = e.kind_mask & cont_mask;
                if m == 0 {
                    continue;
                }
                let v = e.target as usize;
                if v >= node_limit || !in_scc[v] {
                    continue;
                }
                let next_rt = top.seen_rt | usize::from((m & req_rt_mask) != 0);
                if v == start {
                    if next_rt == 1 && top.other_real {
                        let mut cycle = Vec::with_capacity(stack.len() + 2);
                        cycle.push(start);
                        for f in &stack {
                            cycle.push(f.u);
                        }
                        cycle.push(start);
                        for f in &stack {
                            on_path[f.u] = false;
                        }
                        on_path[start] = false;
                        return Some(cycle);
                    }
                    continue;
                }
                if on_path[v] {
                    top.hit_conflict = true;
                    continue;
                }
                if dead_stamp[v * 2 + next_rt] == stamp {
                    continue;
                }
                total_steps += 1;
                let next_other_real = top.other_real || v < real_node_limit;
                on_path[v] = true;
                stack.push(Frame {
                    u: v,
                    seen_rt: next_rt,
                    other_real: next_other_real,
                    edge_idx: 0,
                    hit_conflict: false,
                });
            }
            for f in &stack {
                on_path[f.u] = false;
            }
        }
        on_path[start] = false;
    }
    None
}

fn find_single_rw_cycle_in_scc_bounded(
    dsg: &CompactDsg,
    node_limit: usize,
    real_node_limit: usize,
    scc_nodes: &[usize],
    allowed_mask: u8,
    require_rt: bool,
) -> Option<(Vec<usize>, usize, u8)> {
    let rw_mask = allowed_mask & EDGE_ANY_RW;
    if rw_mask == 0 {
        return None;
    }
    let non_rw_mask = allowed_mask & !EDGE_ANY_RW;
    let mut in_scc = vec![false; node_limit];
    for &u in scc_nodes {
        if u < node_limit {
            in_scc[u] = true;
        }
    }
    let state_count = if require_rt {
        node_limit * 2
    } else {
        node_limit
    };
    let mut visited_stamp = vec![0u32; state_count];
    // `(parent_node, parent_rt_flag, edge_kind)`
    let mut parent: Vec<(u32, u8, u8)> = vec![(0, 0, 0); state_count];
    let mut stamp = 0u32;
    let mut best: Option<(Vec<usize>, usize, u8)> = None;
    let mut in_rev_stamp = if require_rt {
        vec![0u32; node_limit]
    } else {
        Vec::new()
    };
    let mut rev_stamp = 0u32;
    let mut saw_non_simple = false;
    let mut queue: std::collections::VecDeque<(usize, u8, usize)> =
        std::collections::VecDeque::new();
    let mut rw_starts_checked = 0usize;

    for &start in scc_nodes {
        if start >= real_node_limit {
            continue;
        }
        let has_out_rw = dsg.neighbors(start).iter().any(|e| {
            (e.kind_mask & rw_mask) != 0
                && (e.target as usize) < node_limit
                && in_scc[e.target as usize]
        });
        if !has_out_rw {
            continue;
        }
        if best.is_some() && rw_starts_checked >= MAX_CYCLE_BFS_STARTS {
            break;
        }
        let best_len = best.as_ref().map_or(usize::MAX, |(b, _, _)| b.len());
        if best_len <= 3 {
            break;
        }
        rw_starts_checked += 1;

        stamp = stamp.wrapping_add(1);
        if stamp == 0 {
            visited_stamp.fill(0);
            stamp = 1;
        }
        queue.clear();

        // First hop MUST be `rw` or `rt_rw` (`start --rw--> next`).
        for edge in dsg.neighbors(start) {
            let masked_rw = edge.kind_mask & rw_mask;
            if masked_rw == 0 {
                continue;
            }
            let next = edge.target as usize;
            if next >= node_limit || !in_scc[next] {
                continue;
            }
            let first_kind = if require_rt && (masked_rw & EDGE_RT_RW) != 0 {
                EDGE_RT_RW
            } else if (masked_rw & EDGE_RW) != 0 {
                EDGE_RW
            } else {
                EDGE_RT_RW
            };
            let first_rt = u8::from(require_rt && first_kind == EDGE_RT_RW);
            if next == start {
                if !require_rt || first_rt == 1 {
                    return Some((vec![start, start], 1, first_kind));
                }
                continue;
            }
            let st_idx = if require_rt {
                next * 2 + first_rt as usize
            } else {
                next
            };
            if visited_stamp[st_idx] != stamp {
                visited_stamp[st_idx] = stamp;
                parent[st_idx] = (start as u32, 0, first_kind);
                queue.push_back((next, first_rt, 1));
            }
        }

        // Return path uses ONLY non-`rw` edges (`ww`/`wr`/`rt`).
        if non_rw_mask == 0 {
            continue;
        }
        'bfs: while let Some((u, seen_rt, dist)) = queue.pop_front() {
            if dist + 2 >= best_len {
                break 'bfs;
            }
            for edge in dsg.neighbors(u) {
                let masked = edge.kind_mask & non_rw_mask;
                if masked == 0 {
                    continue;
                }
                let v = edge.target as usize;
                if v >= node_limit || !in_scc[v] {
                    continue;
                }
                // When `require_rt` is set and we have not yet seen `rt`, prefer `EDGE_RT` if present.
                let chosen = if require_rt && seen_rt == 0 && (masked & EDGE_RT) != 0 {
                    EDGE_RT
                } else {
                    pick_preferred_kind(masked)
                };
                let next_rt = if require_rt {
                    seen_rt | u8::from(chosen == EDGE_RT)
                } else {
                    0
                };
                if v == start {
                    if require_rt && next_rt == 0 {
                        continue;
                    }
                    let mut path = vec![start];
                    let mut union_mask = chosen;
                    let mut rev = Vec::new();
                    let mut cur = u;
                    let mut cur_rt = seen_rt;
                    let mut simple = true;
                    let mut has_other_real = false;
                    if require_rt {
                        rev_stamp = rev_stamp.wrapping_add(1);
                        if rev_stamp == 0 {
                            in_rev_stamp.fill(0);
                            rev_stamp = 1;
                        }
                    }
                    while cur != start {
                        if require_rt {
                            if in_rev_stamp[cur] == rev_stamp {
                                simple = false;
                                break;
                            }
                            in_rev_stamp[cur] = rev_stamp;
                        }
                        if cur < real_node_limit {
                            has_other_real = true;
                        }
                        rev.push(cur);
                        let st_idx = if require_rt {
                            cur * 2 + cur_rt as usize
                        } else {
                            cur
                        };
                        let (p, prt, pk) = parent[st_idx];
                        union_mask |= pk;
                        cur = p as usize;
                        cur_rt = prt;
                    }
                    if !simple {
                        saw_non_simple = true;
                        continue;
                    }
                    if !has_other_real {
                        continue;
                    }
                    rev.reverse();
                    path.extend(rev);
                    path.push(start);
                    if best.as_ref().is_none_or(|(b, _, _)| path.len() < b.len()) {
                        best = Some((path, 1, union_mask));
                    }
                    break 'bfs;
                }
                let st_idx = if require_rt {
                    v * 2 + next_rt as usize
                } else {
                    v
                };
                if dist + 3 < best_len && visited_stamp[st_idx] != stamp {
                    visited_stamp[st_idx] = stamp;
                    parent[st_idx] = (u as u32, seen_rt, chosen);
                    queue.push_back((v, next_rt, dist + 1));
                }
            }
        }
    }
    if best.is_none()
        && require_rt
        && saw_non_simple
        && let Some(cycle) = find_simple_rt_cycle_dfs_fallback(
            dsg,
            node_limit,
            real_node_limit,
            scc_nodes,
            rw_mask,
            non_rw_mask,
            EDGE_RT | EDGE_RT_RW | EDGE_RT_RW_CONT,
        )
    {
        return Some((cycle, 1, allowed_mask));
    }
    best
}

/// Maximum DFS transitions explored per SCC in [`find_nonadjacent_rw_cycle_in_scc`] so
/// conflict-aware backtracking stays strictly bounded even on dense adversarial SCCs.
const MAX_NONADJACENT_DFS_STEPS: usize = 200_000;

/// Detects an Adya/PolySI **G-nonadjacent** (Long Fork) Snapshot Isolation violation inside
/// `scc_nodes`: a simple elementary directed cycle in `{ww, wr, rw}` with at least two `rw` edges
/// where no two `rw` edges are consecutive.
///
/// Uses conflict-aware iterative backtracking DFS `(node, last_was_rw)`: states are only marked
/// permanently `dead` when their entire subtree fails *without* encountering any `on_path` vertex
/// conflict, so a failing shorter prefix can never permanently prune a valid disjoint alternate
/// prefix.
/// Finds a shortest simple directed cycle in `scc_nodes` using `allowed_mask` that contains
/// at least one `rw`/`rt_rw` edge AND at least one `rt`/`rt_rw` edge (so neither a shorter
/// 0-rw `rt` cycle nor a shorter data-only `rw` cycle can mask a `StrictSerializability` cycle).
#[cfg(test)]
fn find_shortest_rw_and_rt_cycle_in_scc(
    dsg: &CompactDsg,
    node_limit: usize,
    scc_nodes: &[usize],
    allowed_mask: u8,
) -> Option<Vec<usize>> {
    find_shortest_rw_and_rt_cycle_in_scc_bounded(
        dsg,
        node_limit,
        node_limit,
        scc_nodes,
        allowed_mask,
    )
}

fn find_shortest_rw_and_rt_cycle_in_scc_bounded(
    dsg: &CompactDsg,
    node_limit: usize,
    real_node_limit: usize,
    scc_nodes: &[usize],
    allowed_mask: u8,
) -> Option<Vec<usize>> {
    let rw_mask = allowed_mask & EDGE_ANY_RW;
    if rw_mask == 0 || (allowed_mask & (EDGE_RT | EDGE_RT_RW)) == 0 {
        return None;
    }
    let mut in_scc = vec![false; node_limit];
    for &u in scc_nodes {
        if u < node_limit {
            in_scc[u] = true;
        }
    }
    let mut visited_stamp = vec![0u32; node_limit * 2];
    let mut parent: Vec<(u32, u8)> = vec![(0, 0); node_limit * 2];
    let mut in_rev_stamp = vec![0u32; node_limit];
    let mut rev_stamp = 0u32;
    let mut saw_non_simple = false;
    let mut stamp = 0u32;
    let mut best: Option<Vec<usize>> = None;
    let mut queue: std::collections::VecDeque<(usize, u8, usize)> =
        std::collections::VecDeque::new();
    let mut starts_checked = 0usize;

    for &start in scc_nodes {
        if start >= real_node_limit {
            continue;
        }
        let has_out_rw = dsg.neighbors(start).iter().any(|e| {
            (e.kind_mask & rw_mask) != 0
                && (e.target as usize) < node_limit
                && in_scc[e.target as usize]
        });
        if !has_out_rw {
            continue;
        }
        if best.is_some() && starts_checked >= MAX_CYCLE_BFS_STARTS {
            break;
        }
        let best_len = best.as_ref().map_or(usize::MAX, Vec::len);
        if best_len <= 3 {
            break;
        }
        starts_checked += 1;

        stamp = stamp.wrapping_add(1);
        if stamp == 0 {
            visited_stamp.fill(0);
            stamp = 1;
        }
        queue.clear();

        // First hop MUST be `rw` or `rt_rw`, guaranteeing `rw_count >= 1`.
        for edge in dsg.neighbors(start) {
            let masked_rw = edge.kind_mask & rw_mask;
            if masked_rw == 0 {
                continue;
            }
            let next = edge.target as usize;
            if next >= node_limit || !in_scc[next] {
                continue;
            }
            let first_rt = u8::from((masked_rw & EDGE_RT_RW) != 0);
            if next == start {
                if first_rt == 1 {
                    return Some(vec![start, start]);
                }
                continue;
            }
            let st_idx = next * 2 + first_rt as usize;
            if visited_stamp[st_idx] != stamp {
                visited_stamp[st_idx] = stamp;
                parent[st_idx] = (start as u32, 0);
                queue.push_back((next, first_rt, 1));
            }
        }

        'bfs: while let Some((u, seen_rt, dist)) = queue.pop_front() {
            if dist + 2 >= best_len {
                break 'bfs;
            }
            for edge in dsg.neighbors(u) {
                let masked = edge.kind_mask & allowed_mask;
                if masked == 0 {
                    continue;
                }
                let v = edge.target as usize;
                if v >= node_limit || !in_scc[v] {
                    continue;
                }
                let edge_has_rt =
                    u8::from((masked & (EDGE_RT | EDGE_RT_RW | EDGE_RT_RW_CONT)) != 0);
                let next_rt = seen_rt | edge_has_rt;
                if v == start {
                    if next_rt == 0 {
                        continue;
                    }
                    let mut path = vec![start];
                    let mut rev = Vec::new();
                    let mut cur = u;
                    let mut cur_rt = seen_rt;
                    let mut simple = true;
                    let mut has_other_real = false;
                    rev_stamp = rev_stamp.wrapping_add(1);
                    if rev_stamp == 0 {
                        in_rev_stamp.fill(0);
                        rev_stamp = 1;
                    }
                    while cur != start {
                        if in_rev_stamp[cur] == rev_stamp {
                            simple = false;
                            break;
                        }
                        in_rev_stamp[cur] = rev_stamp;
                        if cur < real_node_limit {
                            has_other_real = true;
                        }
                        rev.push(cur);
                        let (p, prt) = parent[cur * 2 + cur_rt as usize];
                        cur = p as usize;
                        cur_rt = prt;
                    }
                    if !simple {
                        saw_non_simple = true;
                        continue;
                    }
                    if !has_other_real {
                        continue;
                    }
                    rev.reverse();
                    path.extend(rev);
                    path.push(start);
                    if best.as_ref().is_none_or(|b| path.len() < b.len()) {
                        best = Some(path);
                    }
                    break 'bfs;
                }
                let st_idx = v * 2 + next_rt as usize;
                if dist + 3 < best_len && visited_stamp[st_idx] != stamp {
                    visited_stamp[st_idx] = stamp;
                    parent[st_idx] = (u as u32, seen_rt);
                    queue.push_back((v, next_rt, dist + 1));
                }
            }
        }
    }
    if best.is_none() && saw_non_simple {
        return find_simple_rt_cycle_dfs_fallback(
            dsg,
            node_limit,
            real_node_limit,
            scc_nodes,
            rw_mask,
            allowed_mask,
            EDGE_RT | EDGE_RT_RW | EDGE_RT_RW_CONT,
        );
    }
    best
}

fn find_nonadjacent_rw_cycle_in_scc(
    dsg: &CompactDsg,
    node_limit: usize,
    scc_nodes: &[usize],
) -> Option<Vec<usize>> {
    find_nonadjacent_rw_cycle_in_scc_with_mask(
        dsg,
        node_limit,
        scc_nodes,
        EDGE_WW | EDGE_WR,
        EDGE_RW,
    )
}

fn find_nonadjacent_rw_cycle_in_scc_with_mask(
    dsg: &CompactDsg,
    node_limit: usize,
    scc_nodes: &[usize],
    non_rw_mask: u8,
    rw_mask: u8,
) -> Option<Vec<usize>> {
    let mut in_scc = vec![false; node_limit];
    for &u in scc_nodes {
        if u < node_limit {
            in_scc[u] = true;
        }
    }
    let mut on_path = vec![false; node_limit];
    let mut dead_stamp = vec![0u32; node_limit * 2];
    let mut stamp = 0u32;
    let mut rw_starts_checked = 0usize;
    let mut total_steps = 0usize;

    struct Frame {
        u: usize,
        last_rw: usize,
        rw_count: usize,
        edge_idx: usize,
        /// `0` = try non-`rw` edge at `edge_idx`, `1` = try `rw` edge at `edge_idx`.
        phase: u8,
        hit_conflict: bool,
    }

    for &start in scc_nodes {
        if total_steps >= MAX_NONADJACENT_DFS_STEPS {
            break;
        }
        let has_out_rw = dsg.neighbors(start).iter().any(|e| {
            (e.kind_mask & rw_mask) != 0
                && (e.target as usize) < node_limit
                && in_scc[e.target as usize]
        });
        if !has_out_rw {
            continue;
        }
        if rw_starts_checked >= MAX_CYCLE_BFS_STARTS {
            break;
        }
        rw_starts_checked += 1;

        stamp = stamp.wrapping_add(1);
        if stamp == 0 {
            dead_stamp.fill(0);
            stamp = 1;
        }

        // First hop from `start` MUST be `rw` -> lands in `(next, last_rw = 1, rw_count = 1)`.
        // Returning to `start` via a non-`rw` edge with `rw_count >= 2` guarantees no wrap-around
        // `rw -> rw` adjacency and at least two `rw` edges.
        on_path[start] = true;
        let start_neighbors = dsg.neighbors(start);
        for edge in start_neighbors {
            if total_steps >= MAX_NONADJACENT_DFS_STEPS {
                break;
            }
            if (edge.kind_mask & rw_mask) == 0 {
                continue;
            }
            let first = edge.target as usize;
            if first >= node_limit || !in_scc[first] || first == start {
                continue;
            }
            if dead_stamp[first * 2 + 1] == stamp {
                continue;
            }

            on_path[first] = true;
            let mut stack = vec![Frame {
                u: first,
                last_rw: 1,
                rw_count: 1,
                edge_idx: 0,
                phase: 0,
                hit_conflict: false,
            }];

            while let Some(top) = stack.last_mut() {
                if total_steps >= MAX_NONADJACENT_DFS_STEPS {
                    break;
                }
                let nbrs = dsg.neighbors(top.u);
                if top.edge_idx >= nbrs.len() {
                    let finished = stack.pop().expect("non-empty DFS stack");
                    on_path[finished.u] = false;
                    if !finished.hit_conflict {
                        dead_stamp[finished.u * 2 + finished.last_rw] = stamp;
                    } else if let Some(parent) = stack.last_mut() {
                        parent.hit_conflict = true;
                    }
                    continue;
                }

                let edge = nbrs[top.edge_idx];
                let phase = top.phase;
                if phase == 0 {
                    top.phase = 1;
                } else {
                    top.edge_idx += 1;
                    top.phase = 0;
                }

                let v = edge.target as usize;
                if v >= node_limit || !in_scc[v] {
                    continue;
                }

                if phase == 0 {
                    // Try non-`rw` edge (`ww` or `wr`) -> lands in `(v, 0)`.
                    if (edge.kind_mask & non_rw_mask) == 0 {
                        continue;
                    }
                    if v == start {
                        if top.rw_count >= 2 {
                            let mut cycle = Vec::with_capacity(stack.len() + 2);
                            cycle.push(start);
                            for f in &stack {
                                cycle.push(f.u);
                            }
                            cycle.push(start);
                            for f in &stack {
                                on_path[f.u] = false;
                            }
                            on_path[start] = false;
                            return Some(cycle);
                        }
                        continue;
                    }
                    if on_path[v] {
                        top.hit_conflict = true;
                        continue;
                    }
                    if dead_stamp[v * 2] == stamp {
                        continue;
                    }
                    total_steps += 1;
                    let next_rw_count = top.rw_count;
                    on_path[v] = true;
                    stack.push(Frame {
                        u: v,
                        last_rw: 0,
                        rw_count: next_rw_count,
                        edge_idx: 0,
                        phase: 0,
                        hit_conflict: false,
                    });
                } else {
                    // Either start a new `rw` edge when `last_rw == 0`, or continue an in-flight
                    // virtual `EDGE_RT_RW` suffix chain when `last_rw == 1` (preserving adjacency).
                    let is_new_rw = top.last_rw == 0 && (edge.kind_mask & rw_mask) != 0;
                    let is_rt_rw_cont = top.last_rw == 1 && (edge.kind_mask & EDGE_RT_RW_CONT) != 0;
                    if (!is_new_rw && !is_rt_rw_cont) || v == start {
                        continue;
                    }
                    if on_path[v] {
                        top.hit_conflict = true;
                        continue;
                    }
                    if dead_stamp[v * 2 + 1] == stamp {
                        continue;
                    }
                    total_steps += 1;
                    let next_rw_count = top.rw_count + usize::from(is_new_rw);
                    on_path[v] = true;
                    stack.push(Frame {
                        u: v,
                        last_rw: 1,
                        rw_count: next_rw_count,
                        edge_idx: 0,
                        phase: 0,
                        hit_conflict: false,
                    });
                }
            }

            // Clean up `on_path` if budget was hit mid-stack.
            for f in &stack {
                on_path[f.u] = false;
            }
            on_path[first] = false;
        }
        on_path[start] = false;
    }
    None
}

/// Native pure-Rust Elle v2 / Adya / PolySI transactional isolation anomaly checker (`G0`, `G1a`,
/// `G1b`, `G1c`, `G-single`, `G-nonadjacent`, `G2-item` Write Skew, `StrongSiViolation`, and
/// `StrictSerializability`) backed by a compact 8-byte/edge CSR DSG and `O(N log N)` Virtual Rt-Spine.
///
/// Supports both `list-append` (`ElleMicroOp::Append` + array `Read`) and unique-value
/// `rw-register` (`ElleMicroOp::Write` + scalar `Read`) transactional histories.
pub fn check_elle_isolation(txns: &[ElleTxnOp]) -> ElleIsolationReport {
    let n = txns.len();
    let mut anomalies = Vec::new();
    let mut warnings = Vec::new();

    type WriterEntry = (usize, ElleTxnStatus, bool);
    // Map (key, CanonVal) -> Vec<(writer_txn_idx, status, is_intermediate)>
    let mut val_writers: BTreeMap<(i64, CanonVal), Vec<WriterEntry>> = BTreeMap::new();
    // Map key -> all writer txn indices touching `key` (avoids O(N^2) scans on empty/None reads).
    let mut key_all_writers: BTreeMap<i64, Vec<usize>> = BTreeMap::new();

    for (ti, txn) in txns.iter().enumerate() {
        let mut last_write_pos: BTreeMap<i64, (usize, usize)> = BTreeMap::new();
        let mut last_append_pos: BTreeMap<i64, usize> = BTreeMap::new();
        for (oi, op) in txn.ops.iter().enumerate() {
            match op {
                ElleMicroOp::Write { key, .. } => {
                    last_write_pos
                        .entry(*key)
                        .and_modify(|(pos, cnt)| {
                            *pos = oi;
                            *cnt += 1;
                        })
                        .or_insert((oi, 1));
                }
                ElleMicroOp::Append { key, .. } => {
                    last_append_pos.insert(*key, oi);
                }
                ElleMicroOp::Read { .. } => {}
            }
        }
        for (&key, &(_, cnt)) in &last_write_pos {
            if cnt > 1 {
                warnings.push(ElleHistoryWarning::IntraTxnOverwrite {
                    txn: ti,
                    key,
                    write_count: cnt,
                });
            }
        }
        let mut touched_keys_this_txn: BTreeSet<i64> = BTreeSet::new();
        for (oi, op) in txn.ops.iter().enumerate() {
            match op {
                ElleMicroOp::Write { key, value } => {
                    let is_inter = last_write_pos.get(key).is_some_and(|&(last, _)| oi < last);
                    val_writers
                        .entry((*key, CanonVal::from_json(value)))
                        .or_default()
                        .push((ti, txn.status, is_inter));
                    touched_keys_this_txn.insert(*key);
                }
                ElleMicroOp::Append { key, value } => {
                    let is_inter = last_append_pos.get(key).is_some_and(|&last| oi < last);
                    val_writers
                        .entry((*key, CanonVal::from_json(value)))
                        .or_default()
                        .push((ti, txn.status, is_inter));
                    touched_keys_this_txn.insert(*key);
                }
                ElleMicroOp::Read { .. } => {}
            }
        }
        for key in touched_keys_this_txn {
            key_all_writers.entry(key).or_default().push(ti);
        }
    }

    // Promote `:info` (crashed/indeterminate) transactions into the effectively-committed set
    // whenever any already-committed (or transitively promoted) transaction observes one of their
    // writes — proving the `:info` transaction actually committed on the server.
    let mut effective_ok: Vec<bool> = txns.iter().map(|t| t.status == ElleTxnStatus::Ok).collect();
    loop {
        let mut promoted = false;
        for (ti, txn) in txns.iter().enumerate() {
            if !effective_ok[ti] {
                continue;
            }
            for op in &txn.ops {
                if let ElleMicroOp::Read {
                    key,
                    value: Some(val),
                } = op
                {
                    if let Some(arr) = val.as_array() {
                        for elem in arr {
                            let cv = CanonVal::from_json(elem);
                            if let Some(entries) = val_writers.get(&(*key, cv))
                                && !entries.iter().any(|&(w, _, _)| effective_ok[w])
                                && let Some(&(w_ti, _, _)) = entries
                                    .iter()
                                    .find(|&&(_, st, _)| st == ElleTxnStatus::Info)
                            {
                                effective_ok[w_ti] = true;
                                promoted = true;
                            }
                        }
                    } else {
                        let cv = CanonVal::from_json(val);
                        if let Some(entries) = val_writers.get(&(*key, cv))
                            && !entries.iter().any(|&(w, _, _)| effective_ok[w])
                            && let Some(&(w_ti, _, _)) = entries
                                .iter()
                                .find(|&&(_, st, _)| st == ElleTxnStatus::Info)
                        {
                            effective_ok[w_ti] = true;
                            promoted = true;
                        }
                    }
                }
            }
        }
        if !promoted {
            break;
        }
    }

    // Detect non-unique committed values per key so ambiguous `wr` inference never causes false cycles.
    let mut ambiguous_vals: BTreeSet<(i64, CanonVal)> = BTreeSet::new();
    for ((key, cv), entries) in &val_writers {
        let mut ok_writers: Vec<usize> = entries
            .iter()
            .filter(|&&(w, _, _)| effective_ok[w])
            .map(|&(w, _, _)| w)
            .collect();
        ok_writers.sort_unstable();
        ok_writers.dedup();
        if ok_writers.len() > 1 {
            warnings.push(ElleHistoryWarning::NonUniqueValue {
                key: *key,
                writers: ok_writers,
            });
            ambiguous_vals.insert((*key, cv.clone()));
        }
    }

    let mut raw_edges: Vec<(u32, u32, u8)> = Vec::with_capacity(n.saturating_mul(4));
    // Preserve exact element indices (`None` for ambiguous/unknown elements) so prefix checks
    // never misalign positions across snapshots.
    let mut key_append_lists: BTreeMap<i64, Vec<Vec<Option<usize>>>> = BTreeMap::new();
    // Per-key proven version-order edges (w1 -> w2 on `key`).
    let mut key_ww: BTreeMap<i64, BTreeMap<usize, Vec<usize>>> = BTreeMap::new();

    for (ti, txn) in txns.iter().enumerate() {
        if !effective_ok[ti] {
            continue;
        }
        for op in &txn.ops {
            if let ElleMicroOp::Read {
                key,
                value: Some(val),
            } = op
            {
                if let Some(arr) = val.as_array() {
                    let mut writers_seq: Vec<Option<usize>> = Vec::with_capacity(arr.len());
                    for (idx_in_arr, elem) in arr.iter().enumerate() {
                        let cv = CanonVal::from_json(elem);
                        if ambiguous_vals.contains(&(*key, cv.clone())) {
                            writers_seq.push(None);
                            continue;
                        }
                        if let Some(entries) = val_writers.get(&(*key, cv)) {
                            if let Some(&(w_ti, _, _)) =
                                entries.iter().find(|&&(w, _, _)| effective_ok[w])
                            {
                                // A value written twice by the same txn is only intermediate if it
                                // is never that txn's final write to `key`.
                                let only_intermediate =
                                    !entries.iter().any(|&(w, _, inter)| w == w_ti && !inter);
                                if only_intermediate && w_ti != ti {
                                    let rest_has_same_writer =
                                        arr[idx_in_arr + 1..].iter().any(|e2| {
                                            val_writers
                                                .get(&(*key, CanonVal::from_json(e2)))
                                                .is_some_and(|es| {
                                                    es.iter().any(|&(w2, _, _)| {
                                                        w2 == w_ti && effective_ok[w2]
                                                    })
                                                })
                                        });
                                    if !rest_has_same_writer {
                                        anomalies.push(IsolationAnomaly::G1bIntermediateRead {
                                            writer_txn: w_ti,
                                            reader_txn: ti,
                                            key: *key,
                                        });
                                    }
                                }
                                if w_ti != ti {
                                    raw_edges.push((w_ti as u32, ti as u32, EDGE_WR));
                                }
                                writers_seq.push(Some(w_ti));
                            } else {
                                if let Some(&(w_ti, _, _)) = entries
                                    .iter()
                                    .find(|&&(_, st, _)| st == ElleTxnStatus::Fail)
                                {
                                    anomalies.push(IsolationAnomaly::G1aAbortedRead {
                                        aborted_txn: w_ti,
                                        reader_txn: ti,
                                        key: *key,
                                    });
                                }
                                writers_seq.push(None);
                            }
                        } else {
                            writers_seq.push(None);
                        }
                    }
                    let mut prev_known: Option<usize> = None;
                    for &slot in &writers_seq {
                        if let Some(w_ti) = slot {
                            if let Some(prev) = prev_known
                                && prev != w_ti
                            {
                                raw_edges.push((prev as u32, w_ti as u32, EDGE_WW));
                            }
                            prev_known = Some(w_ti);
                        }
                    }
                    if !writers_seq.is_empty() {
                        key_append_lists.entry(*key).or_default().push(writers_seq);
                    }
                } else {
                    let cv = CanonVal::from_json(val);
                    if ambiguous_vals.contains(&(*key, cv.clone())) {
                        continue;
                    }
                    if let Some(entries) = val_writers.get(&(*key, cv)) {
                        if let Some(&(w_ti, _, _)) =
                            entries.iter().find(|&&(w, _, _)| effective_ok[w])
                        {
                            let only_intermediate =
                                !entries.iter().any(|&(w, _, inter)| w == w_ti && !inter);
                            if only_intermediate && w_ti != ti {
                                anomalies.push(IsolationAnomaly::G1bIntermediateRead {
                                    writer_txn: w_ti,
                                    reader_txn: ti,
                                    key: *key,
                                });
                            }
                            if w_ti != ti {
                                raw_edges.push((w_ti as u32, ti as u32, EDGE_WR));
                            }
                        } else if let Some(&(w_ti, _, _)) = entries
                            .iter()
                            .find(|&&(_, st, _)| st == ElleTxnStatus::Fail)
                        {
                            anomalies.push(IsolationAnomaly::G1aAbortedRead {
                                aborted_txn: w_ti,
                                reader_txn: ti,
                                key: *key,
                            });
                        }
                    }
                }
            }
        }
    }

    // Detect fractured / incompatible list-append histories for the same key in O(total_elements)
    // time: every valid snapshot of an append-only list must agree at each prefix index.
    for lists in key_append_lists.values() {
        let mut expected_at_pos: Vec<Option<usize>> = Vec::new();
        for seq in lists {
            for (pos, &slot) in seq.iter().enumerate() {
                if pos == expected_at_pos.len() {
                    expected_at_pos.push(slot);
                } else if let Some(w) = slot {
                    match expected_at_pos[pos] {
                        None => expected_at_pos[pos] = Some(w),
                        Some(other) if other != w => {
                            raw_edges.push((other as u32, w as u32, EDGE_WW));
                            raw_edges.push((w as u32, other as u32, EDGE_WW));
                            break;
                        }
                        Some(_) => {}
                    }
                }
            }
        }
    }

    // Infer per-key ww edges from in-transaction read-modify-write (Read(k, v_from_w) then Write(k, _)).
    for (ti, txn) in txns.iter().enumerate() {
        if !effective_ok[ti] {
            continue;
        }
        let mut read_writers_for_key: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
        for op in &txn.ops {
            match op {
                ElleMicroOp::Read {
                    key,
                    value: Some(val),
                } if !val.is_array() => {
                    let cv = CanonVal::from_json(val);
                    if !ambiguous_vals.contains(&(*key, cv.clone()))
                        && let Some(entries) = val_writers.get(&(*key, cv))
                        && let Some(&(w_ti, _, _)) =
                            entries.iter().find(|&&(w, _, _)| effective_ok[w])
                    {
                        // Reading two distinct committed versions of the same scalar key within
                        // one transaction is a non-repeatable read (Adya G-single: `ti -rw-> w_ti -wr-> ti`).
                        // Emit `EDGE_RW` (never `EDGE_WW`) so lagging-replica reads are never
                        // misclassified as `G0DirtyWrite` or `G1cCircularInfoFlow`.
                        let prev_list = read_writers_for_key.entry(*key).or_default();
                        if w_ti != ti && prev_list.iter().any(|&prev_w| prev_w != w_ti) {
                            raw_edges.push((ti as u32, w_ti as u32, EDGE_RW));
                        }
                        if w_ti != ti && !prev_list.contains(&w_ti) {
                            prev_list.push(w_ti);
                        }
                    }
                }
                ElleMicroOp::Write { key, .. } => {
                    if let Some(prev_writers) = read_writers_for_key.get(key) {
                        for &w_ti in prev_writers {
                            if w_ti != ti {
                                raw_edges.push((w_ti as u32, ti as u32, EDGE_WW));
                                key_ww
                                    .entry(*key)
                                    .or_default()
                                    .entry(w_ti)
                                    .or_default()
                                    .push(ti);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Build per-key append successor index `(key, writer) -> next_writers` to avoid O(lists^2) scans.
    let mut key_append_next: BTreeMap<i64, BTreeMap<usize, Vec<usize>>> = BTreeMap::new();
    for (&key, lists) in &key_append_lists {
        let map = key_append_next.entry(key).or_default();
        for seq in lists {
            for pair in seq.windows(2) {
                if let (Some(a), Some(b)) = (pair[0], pair[1])
                    && a != b
                {
                    let entry = map.entry(a).or_default();
                    if !entry.contains(&b) {
                        entry.push(b);
                    }
                }
            }
        }
    }

    // Per-key committed writers sorted by `(invoke_ns, return_ns, w_ti)` with suffix-min `return_ns`
    // for O(log W) real-time blind-overwrite anti-dependency (`EDGE_RT_RW`) inference.
    type RtWritersIndex = (Vec<(u64, u64, usize)>, Vec<usize>);
    let mut key_rt_writers: BTreeMap<i64, RtWritersIndex> = BTreeMap::new();
    for (&key, writers) in &key_all_writers {
        let mut sorted: Vec<(u64, u64, usize)> = writers
            .iter()
            .copied()
            .filter_map(|w_ti| {
                if !effective_ok[w_ti] {
                    return None;
                }
                let inv = txns[w_ti].invoke_ns.0;
                let ret = txns[w_ti].return_ns?.0;
                (ret >= inv).then_some((inv, ret, w_ti))
            })
            .collect();
        if sorted.len() < 2 {
            continue;
        }
        sorted.sort_unstable();
        sorted.dedup_by_key(|x| x.2);
        let mut suffix_min = vec![0usize; sorted.len()];
        let mut best_idx = sorted.len() - 1;
        for i in (0..sorted.len()).rev() {
            if sorted[i].1 < sorted[best_idx].1 {
                best_idx = i;
            }
            suffix_min[i] = best_idx;
        }
        key_rt_writers.insert(key, (sorted, suffix_min));
    }

    // Infer rw anti-dependencies (data-derived `EDGE_RW` + real-time blind-overwrite `EDGE_RT_RW`).
    let mut pending_rt_rw_suffixes: Vec<(usize, i64, usize)> = Vec::new();
    for (ti, txn) in txns.iter().enumerate() {
        if !effective_ok[ti] {
            continue;
        }
        for op in &txn.ops {
            if let ElleMicroOp::Read { key, value } = op {
                match value {
                    Some(v) if v.is_array() => {
                        let arr = v.as_array().unwrap();
                        if arr.is_empty() {
                            // Genuine empty-list read: precedes all committed appends on `key`.
                            if let Some(writers) = key_all_writers.get(key) {
                                for &w_ti in writers {
                                    if effective_ok[w_ti] && w_ti != ti {
                                        raw_edges.push((ti as u32, w_ti as u32, EDGE_RW));
                                    }
                                }
                            }
                        } else if let Some(last_elem) = arr.last() {
                            // Non-empty list read: only emit `rw` when the final element uniquely
                            // identifies a committed writer; never fall back to empty-list `rw`
                            // edges or skip backward past an ambiguous final element.
                            let cv = CanonVal::from_json(last_elem);
                            if !ambiguous_vals.contains(&(*key, cv.clone()))
                                && let Some(entries) = val_writers.get(&(*key, cv))
                                && let Some(&(last_w, _, _)) =
                                    entries.iter().find(|&&(w, _, _)| effective_ok[w])
                                && let Some(next_map) = key_append_next.get(key)
                                && let Some(nexts) = next_map.get(&last_w)
                            {
                                for &next_w in nexts {
                                    if next_w != ti {
                                        raw_edges.push((ti as u32, next_w as u32, EDGE_RW));
                                    }
                                }
                            }
                        }
                    }
                    None => {
                        // Only emit initial-nil anti-dependency edges for explicitly committed
                        // transactions; promoted `:info` transactions use `Read { value: None }`
                        // for unobserved pre-timeout reads and must not fabricate `rw` storms.
                        if txns[ti].status == ElleTxnStatus::Ok
                            && let Some(writers) = key_all_writers.get(key)
                        {
                            for &w_ti in writers {
                                if effective_ok[w_ti] && w_ti != ti {
                                    raw_edges.push((ti as u32, w_ti as u32, EDGE_RW));
                                }
                            }
                        }
                    }
                    Some(scalar) => {
                        let cv = CanonVal::from_json(scalar);
                        if !ambiguous_vals.contains(&(*key, cv.clone()))
                            && let Some(entries) = val_writers.get(&(*key, cv))
                            && let Some(&(w_ti, _, _)) =
                                entries.iter().find(|&&(w, _, _)| effective_ok[w])
                        {
                            if let Some(ww_map) = key_ww.get(key)
                                && let Some(nexts) = ww_map.get(&w_ti)
                            {
                                for &to_w in nexts {
                                    if to_w != ti {
                                        raw_edges.push((ti as u32, to_w as u32, EDGE_RW));
                                    }
                                }
                            }
                            // Record `(ti, key, pos)` for compact O(W+R) virtual suffix-chain
                            // `EDGE_RT_RW` linking after `ret_times` virtual spine allocation.
                            if let Some(w_ret_ns) = txns[w_ti].return_ns
                                && w_ret_ns.0 >= txns[w_ti].invoke_ns.0
                                && let Some((rt_writers, _)) = key_rt_writers.get(key)
                            {
                                let pos =
                                    rt_writers.partition_point(|&(inv, _, _)| inv <= w_ret_ns.0);
                                if pos < rt_writers.len() {
                                    pending_rt_rw_suffixes.push((ti, *key, pos));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // O(N log N) Virtual Rt-Spine construction for Start-ordered Serialization Graph (SSG) and
    // strict serializability inside CompactDsg. Skip inverted timestamps (`return_ns < invoke_ns`).
    let mut valid_rt = vec![true; n];
    for (i, txn) in txns.iter().enumerate() {
        if let Some(ret) = txn.return_ns
            && ret.0 < txn.invoke_ns.0
        {
            valid_rt[i] = false;
            warnings.push(ElleHistoryWarning::InvertedTimestamp {
                txn: i,
                invoke_ns: txn.invoke_ns.0,
                return_ns: ret.0,
            });
        }
    }
    let mut ret_times: Vec<u64> = txns
        .iter()
        .enumerate()
        .filter(|&(i, _)| effective_ok[i] && valid_rt[i])
        .filter_map(|(_, t)| t.return_ns.map(|r| r.0))
        .collect();
    ret_times.sort_unstable();
    ret_times.dedup();

    let mut total_nodes = n + ret_times.len();
    for k in 0..ret_times.len().saturating_sub(1) {
        raw_edges.push(((n + k) as u32, (n + k + 1) as u32, EDGE_RT));
    }
    for (i, txn) in txns.iter().enumerate() {
        if !effective_ok[i] || !valid_rt[i] {
            continue;
        }
        if let Some(ret) = txn.return_ns
            && let Ok(s_idx) = ret_times.binary_search(&ret.0)
        {
            raw_edges.push((i as u32, (n + s_idx) as u32, EDGE_RT));
        }
        let pos = ret_times.partition_point(|&t| t < txn.invoke_ns.0);
        if pos > 0 {
            raw_edges.push(((n + pos - 1) as u32, i as u32, EDGE_RT));
        }
    }

    // Compact O(W + R) virtual suffix chains for `EDGE_RT_RW` blind-overwrite anti-dependencies:
    // each read emits 1 edge `ti --EDGE_RT_RW--> S[key, pos]`, and `S[key, k]` chains to
    // `S[key, k+1]` and `rt_writers[k]` via `EDGE_RT_RW_CONT`.
    if !pending_rt_rw_suffixes.is_empty() {
        let mut key_suffix_base: BTreeMap<i64, usize> = BTreeMap::new();
        for &(ti, key, pos) in &pending_rt_rw_suffixes {
            let base = *key_suffix_base.entry(key).or_insert_with(|| {
                let b = total_nodes;
                let (rt_writers, _) = &key_rt_writers[&key];
                for (k, &(_, _, next_w)) in rt_writers.iter().enumerate() {
                    raw_edges.push(((b + k) as u32, next_w as u32, EDGE_RT_RW_CONT));
                    if k + 1 < rt_writers.len() {
                        raw_edges.push(((b + k) as u32, (b + k + 1) as u32, EDGE_RT_RW_CONT));
                    }
                }
                total_nodes += rt_writers.len();
                b
            });
            raw_edges.push((ti as u32, (base + pos) as u32, EDGE_RT_RW));
        }
    }

    let dsg = CompactDsg::from_raw_edges(total_nodes, raw_edges);
    let dsg_edges = dsg.total_typed_edges;

    let strip_spine = |mut cycle: Vec<usize>| -> Vec<usize> {
        cycle.retain(|&u| u < n);
        if let Some(&first) = cycle.first()
            && cycle.last() != Some(&first)
        {
            cycle.push(first);
        }
        cycle
    };

    // Classify anomalies by mutually disjoint edge-type signatures rather than vertex-level
    // masking, so orthogonal cycles sharing a transaction vertex are never hidden while exact
    // lower-tier cycles are never re-reported at higher tiers.
    let canonical_vertex_set = |cycle: &[usize]| -> Vec<usize> {
        let mut vs: Vec<usize> = cycle.iter().copied().filter(|&v| v < n).collect();
        vs.sort_unstable();
        vs.dedup();
        vs
    };

    let ww_sccs = find_all_nontrivial_sccs_csr(&dsg, n, EDGE_WW);
    for scc in &ww_sccs {
        if let Some((cycle, _, _)) = find_shortest_cycle_in_scc(&dsg, n, scc, EDGE_WW) {
            anomalies.push(IsolationAnomaly::G0DirtyWrite { cycle });
        }
    }

    let g1c_sccs = find_all_nontrivial_sccs_csr(&dsg, n, EDGE_WW | EDGE_WR);
    for scc in &g1c_sccs {
        if let Some((cycle, _, _)) =
            find_shortest_cycle_with_required_edge(&dsg, n, scc, EDGE_WW | EDGE_WR, EDGE_WR)
        {
            anomalies.push(IsolationAnomaly::G1cCircularInfoFlow { cycle });
        }
    }

    let ser_sccs = find_all_nontrivial_sccs_csr(&dsg, n, EDGE_WW | EDGE_WR | EDGE_RW);
    for scc in &ser_sccs {
        if let Some((cycle, _, _)) =
            find_single_rw_cycle_in_scc(&dsg, n, scc, EDGE_WW | EDGE_WR | EDGE_RW, false)
        {
            anomalies.push(IsolationAnomaly::GSingleReadSkew { cycle });
        } else if let Some(cycle) = find_nonadjacent_rw_cycle_in_scc(&dsg, n, scc) {
            anomalies.push(IsolationAnomaly::GNonAdjacent { cycle });
        } else if let Some((cycle, _, _)) = find_shortest_cycle_with_required_edge(
            &dsg,
            n,
            scc,
            EDGE_WW | EDGE_WR | EDGE_RW,
            EDGE_RW,
        ) {
            anomalies.push(IsolationAnomaly::G2ItemWriteSkew { cycle });
        }
    }

    // Real-time (external-consistency) checks: separated cleanly from Adya SI so valid Adya SI /
    // Serializable histories with stale real-time reads are classified as Strong SI / Strict
    // Serializability violations rather than Adya G-SIa / G-SIb.
    let mut reported_strong_si: BTreeSet<Vec<usize>> = BTreeSet::new();
    let strong_si_0rw_sccs =
        find_all_nontrivial_sccs_csr(&dsg, total_nodes, EDGE_WW | EDGE_WR | EDGE_RT);
    for scc in &strong_si_0rw_sccs {
        if !scc.iter().any(|&v| v < n) {
            continue;
        }
        if let Some((cycle, _, _)) = find_shortest_cycle_with_required_edge(
            &dsg,
            total_nodes,
            scc,
            EDGE_WW | EDGE_WR | EDGE_RT,
            EDGE_RT,
        ) {
            let stripped = strip_spine(cycle);
            if stripped.len() >= 2 && reported_strong_si.insert(canonical_vertex_set(&stripped)) {
                anomalies.push(IsolationAnomaly::StrongSiViolation { cycle: stripped });
            }
        }
    }

    let sser_mask = EDGE_WW | EDGE_WR | EDGE_RW | EDGE_RT | EDGE_RT_RW | EDGE_RT_RW_CONT;
    let sser_sccs = find_all_nontrivial_sccs_csr(&dsg, total_nodes, sser_mask);
    for scc in &sser_sccs {
        if !scc.iter().any(|&v| v < n) {
            continue;
        }
        if let Some((cycle, _, _)) =
            find_single_rw_cycle_in_scc_bounded(&dsg, total_nodes, n, scc, sser_mask, true)
        {
            let stripped = strip_spine(cycle);
            if stripped.len() >= 2 && reported_strong_si.insert(canonical_vertex_set(&stripped)) {
                anomalies.push(IsolationAnomaly::StrongSiViolation { cycle: stripped });
            }
        } else if let Some(cycle) = find_nonadjacent_rw_cycle_in_scc_with_mask(
            &dsg,
            total_nodes,
            scc,
            EDGE_WW | EDGE_WR | EDGE_RT,
            EDGE_ANY_RW,
        ) && (cycle.iter().any(|&v| v >= n)
            || cycle.windows(2).any(|w| {
                dsg.neighbors(w[0])
                    .iter()
                    .any(|e| e.target as usize == w[1] && (e.kind_mask & EDGE_RT_RW) != 0)
            }))
        {
            let stripped = strip_spine(cycle);
            if stripped.len() >= 2 && reported_strong_si.insert(canonical_vertex_set(&stripped)) {
                anomalies.push(IsolationAnomaly::StrongSiViolation { cycle: stripped });
            }
        } else if let Some(cycle) =
            find_shortest_rw_and_rt_cycle_in_scc_bounded(&dsg, total_nodes, n, scc, sser_mask)
        {
            let stripped = strip_spine(cycle);
            if stripped.len() >= 2 {
                anomalies.push(IsolationAnomaly::StrictSerializability { cycle: stripped });
            }
        }
    }

    ElleIsolationReport {
        txns_analyzed: n,
        dsg_edges,
        anomalies,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn porcupine_accepts_empty_history() {
        let res = LinearizabilityOracle::check(&KvRegisterModel, &[], 100);
        assert_eq!(res, LinearizabilityResult::Linearizable { order: vec![] });
    }

    #[test]
    fn porcupine_accepts_concurrent_linearizable_kv_history_and_rejects_stale_read() {
        // Concurrent Put(k=1, 10) [0..20ms] and Put(k=1, 20) [5..25ms], followed by Get(k=1)->10 [30..40ms]:
        // Linearizable by ordering Put(20) before Put(10).
        let good = vec![
            HistoryOp {
                id: 0,
                client: 1,
                invoke_ns: SimTimeNs::from_ms(0),
                return_ns: Some(SimTimeNs::from_ms(20)),
                input: KvInput::Put { key: 1, val: 10 },
                output: Some(KvOutput::Ack),
            },
            HistoryOp {
                id: 1,
                client: 2,
                invoke_ns: SimTimeNs::from_ms(5),
                return_ns: Some(SimTimeNs::from_ms(25)),
                input: KvInput::Put { key: 1, val: 20 },
                output: Some(KvOutput::Ack),
            },
            HistoryOp {
                id: 2,
                client: 3,
                invoke_ns: SimTimeNs::from_ms(30),
                return_ns: Some(SimTimeNs::from_ms(40)),
                input: KvInput::Get { key: 1 },
                output: Some(KvOutput::Value(Some(10))),
            },
        ];
        match LinearizabilityOracle::check(&KvRegisterModel, &good, 10_000) {
            LinearizabilityResult::Linearizable { order } => {
                assert_eq!(order, vec![1, 0, 2]);
            }
            LinearizabilityResult::NonLinearizable { reason, .. }
            | LinearizabilityResult::Unknown { reason, .. } => {
                panic!("expected linearizable history, got: {reason}");
            }
        }

        // Non-linearizable stale read: Put(10) [0..10], Put(20) [15..25], Get()->10 [30..40].
        let bad = vec![
            HistoryOp {
                id: 0,
                client: 1,
                invoke_ns: SimTimeNs::from_ms(0),
                return_ns: Some(SimTimeNs::from_ms(10)),
                input: KvInput::Put { key: 1, val: 10 },
                output: Some(KvOutput::Ack),
            },
            HistoryOp {
                id: 1,
                client: 2,
                invoke_ns: SimTimeNs::from_ms(15),
                return_ns: Some(SimTimeNs::from_ms(25)),
                input: KvInput::Put { key: 1, val: 20 },
                output: Some(KvOutput::Ack),
            },
            HistoryOp {
                id: 2,
                client: 3,
                invoke_ns: SimTimeNs::from_ms(30),
                return_ns: Some(SimTimeNs::from_ms(40)),
                input: KvInput::Get { key: 1 },
                output: Some(KvOutput::Value(Some(10))),
            },
        ];
        assert!(matches!(
            LinearizabilityOracle::check(&KvRegisterModel, &bad, 10_000),
            LinearizabilityResult::NonLinearizable { .. }
        ));
    }

    #[test]
    fn porcupine_validates_cas_atomicity_and_rejects_double_swap() {
        // Two concurrent CAS(None -> 1) and CAS(None -> 2): one succeeds, the other sees Some(1).
        let valid_cas = vec![
            HistoryOp {
                id: 0,
                client: 1,
                invoke_ns: SimTimeNs::from_ms(0),
                return_ns: Some(SimTimeNs::from_ms(10)),
                input: KvInput::Cas {
                    key: 5,
                    expected: None,
                    new_val: 1,
                },
                output: Some(KvOutput::CasResult {
                    swapped: true,
                    prev: None,
                }),
            },
            HistoryOp {
                id: 1,
                client: 2,
                invoke_ns: SimTimeNs::from_ms(2),
                return_ns: Some(SimTimeNs::from_ms(12)),
                input: KvInput::Cas {
                    key: 5,
                    expected: None,
                    new_val: 2,
                },
                output: Some(KvOutput::CasResult {
                    swapped: false,
                    prev: Some(1),
                }),
            },
        ];
        assert!(matches!(
            LinearizabilityOracle::check(&KvRegisterModel, &valid_cas, 1_000),
            LinearizabilityResult::Linearizable { .. }
        ));

        // Broken CAS where both claim swapped=true from None must be rejected.
        let double_swap = vec![
            valid_cas[0].clone(),
            HistoryOp {
                id: 1,
                client: 2,
                invoke_ns: SimTimeNs::from_ms(2),
                return_ns: Some(SimTimeNs::from_ms(12)),
                input: KvInput::Cas {
                    key: 5,
                    expected: None,
                    new_val: 2,
                },
                output: Some(KvOutput::CasResult {
                    swapped: true,
                    prev: None,
                }),
            },
        ];
        assert!(matches!(
            LinearizabilityOracle::check(&KvRegisterModel, &double_swap, 1_000),
            LinearizabilityResult::NonLinearizable { .. }
        ));
    }

    #[test]
    fn porcupine_accepts_inflight_write_observed_by_subsequent_read() {
        // Client 1 starts Put(k=9, 77) and crashes before receiving response (`return_ns: None`),
        // but Client 2 subsequently reads 77 -> valid iff the in-flight Put linearized.
        let ops = vec![
            HistoryOp {
                id: 0,
                client: 1,
                invoke_ns: SimTimeNs::from_ms(0),
                return_ns: None,
                input: KvInput::Put { key: 9, val: 77 },
                output: Some(KvOutput::Ack),
            },
            HistoryOp {
                id: 1,
                client: 2,
                invoke_ns: SimTimeNs::from_ms(10),
                return_ns: Some(SimTimeNs::from_ms(20)),
                input: KvInput::Get { key: 9 },
                output: Some(KvOutput::Value(Some(77))),
            },
        ];
        match LinearizabilityOracle::check(&KvRegisterModel, &ops, 1_000) {
            LinearizabilityResult::Linearizable { order } => assert_eq!(order, vec![0, 1]),
            other => panic!("expected linearizable with in-flight write, got {other:?}"),
        }
    }

    #[test]
    fn porcupine_reports_search_budget_exhaustion() {
        let ops = vec![
            HistoryOp {
                id: 0,
                client: 1,
                invoke_ns: SimTimeNs::from_ms(0),
                return_ns: Some(SimTimeNs::from_ms(10)),
                input: KvInput::Put { key: 1, val: 1 },
                output: Some(KvOutput::Ack),
            },
            HistoryOp {
                id: 1,
                client: 2,
                invoke_ns: SimTimeNs::from_ms(11),
                return_ns: Some(SimTimeNs::from_ms(20)),
                input: KvInput::Get { key: 1 },
                output: Some(KvOutput::Value(Some(1))),
            },
        ];
        match LinearizabilityOracle::check(&KvRegisterModel, &ops, 1) {
            LinearizabilityResult::Unknown { reason, .. } => {
                assert!(reason.contains("search budget exhausted"));
            }
            other => panic!("expected Unknown budget exhaustion, got {other:?}"),
        }
    }

    #[test]
    fn eventually_oracle_pauses_during_faults_and_fires_after_healthy_bound() {
        let mut oracle = EventuallyOracle::new("leader_elected", 500, true);
        assert!(oracle.observe(SimTimeNs::from_ms(0), false, true).is_none());
        // 2000ms under active partition (heals at t=2000ms) -> paused, must NOT violate.
        assert!(
            oracle
                .observe(SimTimeNs::from_ms(2000), false, false)
                .is_none()
        );
        // 400ms healthy -> still within 500ms bound.
        assert!(
            oracle
                .observe(SimTimeNs::from_ms(2400), false, false)
                .is_none()
        );
        // +200ms healthy (total 600ms > 500ms) -> violation!
        let v = oracle
            .observe(SimTimeNs::from_ms(2600), false, false)
            .expect("must detect liveness violation after healthy bound");
        assert_eq!(v.property, "leader_elected");
        assert_eq!(v.healthy_elapsed_ns, 600_000_000);
    }

    #[test]
    fn eventually_oracle_resets_on_recovery_and_respects_pause_flag() {
        let mut oracle = EventuallyOracle::new("converged", 300, false);
        assert!(
            oracle
                .observe(SimTimeNs::from_ms(0), false, false)
                .is_none()
        );
        // Recovery resets accumulated unmet time back to zero.
        assert!(
            oracle
                .observe(SimTimeNs::from_ms(250), true, false)
                .is_none()
        );
        assert!(
            oracle
                .observe(SimTimeNs::from_ms(500), false, true)
                .is_none()
        );
        // With pause_during_active_faults=false, fault intervals DO count toward the bound
        // starting from when the condition became unmet (t=500ms).
        let v = oracle
            .observe(SimTimeNs::from_ms(850), false, true)
            .expect("must fire when pause_during_active_faults is false");
        assert_eq!(v.healthy_elapsed_ns, 350_000_000);
    }

    #[test]
    fn elle_history_json_export_formats_rw_register_and_list_append_chronologically() {
        let kv_ops = vec![
            HistoryOp {
                id: 0,
                client: 1,
                invoke_ns: SimTimeNs::from_ms(10),
                return_ns: Some(SimTimeNs::from_ms(20)),
                input: KvInput::Put { key: 7, val: 42 },
                output: Some(KvOutput::Ack),
            },
            HistoryOp {
                id: 1,
                client: 2,
                invoke_ns: SimTimeNs::from_ms(15),
                return_ns: Some(SimTimeNs::from_ms(25)),
                input: KvInput::Get { key: 7 },
                output: Some(KvOutput::Value(Some(42))),
            },
            HistoryOp {
                id: 2,
                client: 3,
                invoke_ns: SimTimeNs::from_ms(30),
                return_ns: None,
                input: KvInput::Put { key: 7, val: 99 },
                output: None,
            },
        ];
        let txns = kv_history_to_elle_txns(&kv_ops);
        let json = format_elle_history_json(&txns).unwrap();
        let parsed: Vec<serde_json::Value> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.len(), 6);
        assert_eq!(parsed[0]["index"], 0);
        assert_eq!(parsed[0]["type"], "invoke");
        assert_eq!(parsed[0]["f"], "txn");
        assert_eq!(parsed[0]["value"], serde_json::json!([["w", 7, 42]]));
        // Client 2's invoke at 15ms has null read value before completion.
        assert_eq!(parsed[1]["type"], "invoke");
        assert_eq!(parsed[1]["value"], serde_json::json!([["r", 7, null]]));
        // Client 2's ok at 25ms carries observed value 42.
        assert_eq!(parsed[3]["type"], "ok");
        assert_eq!(parsed[3]["value"], serde_json::json!([["r", 7, 42]]));
        // Client 3 crashed -> info entry.
        assert_eq!(parsed[5]["type"], "info");

        // Also verify list-append transactions serialize cleanly.
        let append_txns = vec![ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(100),
            return_ns: Some(SimTimeNs(200)),
            status: ElleTxnStatus::Ok,
            ops: vec![
                ElleMicroOp::Append {
                    key: 1,
                    value: serde_json::json!(10),
                },
                ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!([10])),
                },
            ],
        }];
        let append_json = format_elle_history_json(&append_txns).unwrap();
        let append_parsed: Vec<serde_json::Value> = serde_json::from_str(&append_json).unwrap();
        assert_eq!(
            append_parsed[1]["value"],
            serde_json::json!([["append", 1, 10], ["r", 1, [10]]])
        );
    }

    #[test]
    fn elle_checker_detects_g0_g1a_g1b_g1c_g2_write_skew_and_strict_serializability() {
        // 1. G1a: Aborted read
        let g1a = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(5)),
                status: ElleTxnStatus::Fail,
                ops: vec![ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(99),
                }],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(2),
                return_ns: Some(SimTimeNs(6)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!(99)),
                }],
            },
        ];
        let rep = check_elle_isolation(&g1a);
        assert!(
            rep.anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::G1aAbortedRead { .. }))
        );

        // 2. G1b: Intermediate read
        let g1b = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Write {
                        key: 1,
                        value: serde_json::json!(10),
                    },
                    ElleMicroOp::Write {
                        key: 1,
                        value: serde_json::json!(20),
                    },
                ],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(3),
                return_ns: Some(SimTimeNs(6)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!(10)),
                }],
            },
        ];
        let rep_b = check_elle_isolation(&g1b);
        assert!(
            rep_b
                .anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::G1bIntermediateRead { .. }))
        );

        // 3. G2-item (Write Skew under Snapshot Isolation):
        // T0 reads x=None, writes y=1; T1 reads y=None, writes x=2 -> T0 -rw-> T1 -rw-> T0!
        let g2 = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 1,
                        value: None,
                    },
                    ElleMicroOp::Write {
                        key: 2,
                        value: serde_json::json!(1),
                    },
                ],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(2),
                return_ns: Some(SimTimeNs(11)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 2,
                        value: None,
                    },
                    ElleMicroOp::Write {
                        key: 1,
                        value: serde_json::json!(2),
                    },
                ],
            },
        ];
        let rep_g2 = check_elle_isolation(&g2);
        assert!(
            rep_g2
                .anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::G2ItemWriteSkew { .. })),
            "expected G2-item write skew, got {:?}",
            rep_g2.anomalies
        );

        // 4. G0 Dirty Write (list-append cycle of ww edges):
        // T0 appends 1 to x, 2 to y; T1 appends 3 to x, 4 to y;
        // Reader sees x=[1,3] (T0->T1) and y=[4,2] (T1->T0)!
        let g0 = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(5)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Append {
                        key: 1,
                        value: serde_json::json!(1),
                    },
                    ElleMicroOp::Append {
                        key: 2,
                        value: serde_json::json!(2),
                    },
                ],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(5)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Append {
                        key: 1,
                        value: serde_json::json!(3),
                    },
                    ElleMicroOp::Append {
                        key: 2,
                        value: serde_json::json!(4),
                    },
                ],
            },
            ElleTxnOp {
                client: 2,
                invoke_ns: SimTimeNs(6),
                return_ns: Some(SimTimeNs(9)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 1,
                        value: Some(serde_json::json!([1, 3])),
                    },
                    ElleMicroOp::Read {
                        key: 2,
                        value: Some(serde_json::json!([4, 2])),
                    },
                ],
            },
        ];
        let rep_g0 = check_elle_isolation(&g0);
        assert!(
            rep_g0
                .anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::G0DirtyWrite { .. })),
            "expected G0 dirty write, got {:?}",
            rep_g0.anomalies
        );

        // 5. Clean strictly-serializable list-append history passes with 0 anomalies.
        let clean = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(5)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Append {
                    key: 1,
                    value: serde_json::json!(1),
                }],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(6),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 1,
                        value: Some(serde_json::json!([1])),
                    },
                    ElleMicroOp::Append {
                        key: 1,
                        value: serde_json::json!(2),
                    },
                ],
            },
            ElleTxnOp {
                client: 2,
                invoke_ns: SimTimeNs(11),
                return_ns: Some(SimTimeNs(15)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!([1, 2])),
                }],
            },
        ];
        assert!(check_elle_isolation(&clean).is_strictly_serializable());
    }

    #[test]
    fn linearizability_rejects_inverted_interval_and_elle_detects_fractured_append_and_empty_rw() {
        let inverted = vec![HistoryOp {
            id: 1,
            client: 0,
            invoke_ns: SimTimeNs(500),
            return_ns: Some(SimTimeNs(100)),
            input: KvInput::Get { key: 1 },
            output: Some(KvOutput::Value(None)),
        }];
        assert!(matches!(
            LinearizabilityOracle::check(&KvRegisterModel, &inverted, 100),
            LinearizabilityResult::NonLinearizable { .. }
        ));

        // Fractured list-append: T0 appends 1, T1 appends 2, T2 reads [1, 2], T3 reads [2, 1] -> G0!
        let fractured = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(10),
                return_ns: Some(SimTimeNs(20)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Append {
                    key: 1,
                    value: serde_json::json!(1),
                }],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(10),
                return_ns: Some(SimTimeNs(20)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Append {
                    key: 1,
                    value: serde_json::json!(2),
                }],
            },
            ElleTxnOp {
                client: 2,
                invoke_ns: SimTimeNs(30),
                return_ns: Some(SimTimeNs(40)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!([1, 2])),
                }],
            },
            ElleTxnOp {
                client: 3,
                invoke_ns: SimTimeNs(30),
                return_ns: Some(SimTimeNs(40)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!([2, 1])),
                }],
            },
        ];
        let rep = check_elle_isolation(&fractured);
        assert!(
            rep.anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::G0DirtyWrite { .. })),
            "expected G0DirtyWrite on fractured list-append, got {:?}",
            rep.anomalies
        );
    }

    #[test]
    fn elle_promotes_observed_info_writer_and_virtual_rt_spine_catches_stale_read() {
        // T0 (`:info`, crashed client) writes k=1 -> 42 and k=2 -> 100.
        // T1 (`:ok`) reads k=1 -> 42 (proving T0 committed!), writes k=1 -> 43.
        // T2 (`:ok`) reads k=2 -> 100 and reads k=1 -> 42? Better: circular wr between T0 (:info) and T1 (:ok).
        // T0 (`:info`) reads k=2 -> 20, writes k=1 -> 10.
        // T1 (`:ok`) reads k=1 -> 10 (promotes T0!), writes k=2 -> 20 -> G1c cycle T0 -> T1 -> T0!
        let info_cycle = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(10),
                return_ns: None,
                status: ElleTxnStatus::Info,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 2,
                        value: Some(serde_json::json!(20)),
                    },
                    ElleMicroOp::Write {
                        key: 1,
                        value: serde_json::json!(10),
                    },
                ],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(12),
                return_ns: Some(SimTimeNs(25)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 1,
                        value: Some(serde_json::json!(10)),
                    },
                    ElleMicroOp::Write {
                        key: 2,
                        value: serde_json::json!(20),
                    },
                ],
            },
        ];
        let rep = check_elle_isolation(&info_cycle);
        assert!(
            rep.anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::G1cCircularInfoFlow { .. })),
            "expected observed :info writer promotion to catch G1c, got {:?}",
            rep.anomalies
        );

        // Large-N Virtual Rt-Spine test: 400 sequential transactions + 1 stale read violating strict serializability.
        let mut txns = Vec::with_capacity(402);
        for i in 0..400u64 {
            txns.push(ElleTxnOp {
                client: (i % 4) as u32,
                invoke_ns: SimTimeNs(i * 10 + 1),
                return_ns: Some(SimTimeNs(i * 10 + 5)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: 100 + i as i64,
                    value: serde_json::json!(i),
                }],
            });
        }
        // T_write at [5000..5010] appends 1 to key 7; T_stale at [6000..6010] reads empty None on key 7!
        txns.push(ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(5000),
            return_ns: Some(SimTimeNs(5010)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Append {
                key: 7,
                value: serde_json::json!(1),
            }],
        });
        txns.push(ElleTxnOp {
            client: 1,
            invoke_ns: SimTimeNs(6000),
            return_ns: Some(SimTimeNs(6010)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Read {
                key: 7,
                value: None,
            }],
        });
        let spine_rep = check_elle_isolation(&txns);
        // Edge count must be linear O(N) (< 5*N), NOT quadratic O(N^2) (~80,000).
        assert!(
            spine_rep.dsg_edges < 2_000,
            "Virtual Rt-Spine must keep edges O(N), got {}",
            spine_rep.dsg_edges
        );
        assert!(
            spine_rep.anomalies.iter().any(|a| match a {
                IsolationAnomaly::StrongSiViolation { cycle } => {
                    // Virtual spine nodes (>= txns.len()) must be stripped from reported cycle.
                    !cycle.is_empty() && cycle.iter().all(|&u| u < txns.len())
                }
                _ => false,
            }),
            "expected StrongSiViolation cycle with virtual spine nodes stripped, got {:?}",
            spine_rep.anomalies
        );
    }

    #[test]
    fn elle_v2_detects_gsia_gsib_gnonadjacent_and_warnings() {
        // 1. G-SIa (Start-ordered Interference): 0 rw edges in SSG (T0 -rt-> T1 -ww-> T0).
        // T0 commits [1..10] appending 10; T1 starts later [20..30] appending 20; T2 reads [20, 10] => T1 -ww-> T0.
        let gsia = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Append {
                    key: 1,
                    value: serde_json::json!(10),
                }],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(20),
                return_ns: Some(SimTimeNs(30)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Append {
                    key: 1,
                    value: serde_json::json!(20),
                }],
            },
            ElleTxnOp {
                client: 2,
                invoke_ns: SimTimeNs(40),
                return_ns: Some(SimTimeNs(45)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!([20, 10])),
                }],
            },
        ];
        let rep_a = check_elle_isolation(&gsia);
        assert!(
            rep_a.is_snapshot_isolated(),
            "rt-only cycle is valid Adya SI"
        );
        assert!(!rep_a.is_strong_snapshot_isolated());
        assert!(
            rep_a
                .anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::StrongSiViolation { .. })),
            "expected StrongSiViolation, got {:?}",
            rep_a.anomalies
        );
        assert!(
            !rep_a
                .anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::GSingleReadSkew { .. })),
            "G-SIa must not duplicate GSingleReadSkew: {:?}",
            rep_a.anomalies
        );

        // 2. G-SIb (Start-ordered Missed Version): 1 rw edge in SSG (T0 -rt-> T1 -rw-> T0).
        let gsib = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(1),
                }],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(20),
                return_ns: Some(SimTimeNs(30)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Read {
                    key: 1,
                    value: None,
                }],
            },
        ];
        let rep_b = check_elle_isolation(&gsib);
        assert!(
            rep_b.is_snapshot_isolated(),
            "stale real-time read is valid Adya SI"
        );
        assert!(!rep_b.is_strong_snapshot_isolated());
        assert!(
            rep_b
                .anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::StrongSiViolation { .. })),
            "expected StrongSiViolation, got {:?}",
            rep_b.anomalies
        );

        // 2b. Concurrent Read Skew (G-single in DSG) emits GSingleReadSkew without duplicating G-SIb.
        let gsingle = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Write {
                        key: 1,
                        value: serde_json::json!(1),
                    },
                    ElleMicroOp::Write {
                        key: 2,
                        value: serde_json::json!(2),
                    },
                ],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(2),
                return_ns: Some(SimTimeNs(11)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 1,
                        value: None,
                    },
                    ElleMicroOp::Read {
                        key: 2,
                        value: Some(serde_json::json!(2)),
                    },
                ],
            },
        ];
        let rep_single = check_elle_isolation(&gsingle);
        assert_eq!(
            rep_single.anomalies.len(),
            1,
            "concurrent read skew must emit only GSingleReadSkew: {:?}",
            rep_single.anomalies
        );
        assert!(matches!(
            rep_single.anomalies[0],
            IsolationAnomaly::GSingleReadSkew { .. }
        ));

        // 3. G-nonadjacent (Long Fork / SI violation with >= 2 non-adjacent rw edges):
        // T0 writes x=1; T1 writes y=2;
        // T2 reads x=1, y=None (T0 -wr-> T2 -rw-> T1);
        // T3 reads y=2, x=None (T1 -wr-> T3 -rw-> T0).
        let long_fork = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(5)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(1),
                }],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(5)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: 2,
                    value: serde_json::json!(2),
                }],
            },
            ElleTxnOp {
                client: 2,
                invoke_ns: SimTimeNs(2),
                return_ns: Some(SimTimeNs(8)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 1,
                        value: Some(serde_json::json!(1)),
                    },
                    ElleMicroOp::Read {
                        key: 2,
                        value: None,
                    },
                ],
            },
            ElleTxnOp {
                client: 3,
                invoke_ns: SimTimeNs(2),
                return_ns: Some(SimTimeNs(8)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 2,
                        value: Some(serde_json::json!(2)),
                    },
                    ElleMicroOp::Read {
                        key: 1,
                        value: None,
                    },
                ],
            },
        ];
        let rep_lf = check_elle_isolation(&long_fork);
        assert!(
            rep_lf
                .anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::GNonAdjacent { .. })),
            "expected G-nonadjacent (Long Fork), got {:?}",
            rep_lf.anomalies
        );

        // 4. NonUniqueValue & IntraTxnOverwrite warnings without false cycle.
        let warn_txns = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(5)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Write {
                        key: 9,
                        value: serde_json::json!(1),
                    },
                    ElleMicroOp::Write {
                        key: 9,
                        value: serde_json::json!(42),
                    },
                ],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(10),
                return_ns: Some(SimTimeNs(15)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: 9,
                    value: serde_json::json!(42),
                }],
            },
        ];
        let rep_w = check_elle_isolation(&warn_txns);
        assert!(rep_w.is_strictly_serializable());
        assert!(
            rep_w
                .warnings
                .iter()
                .any(|w| matches!(w, ElleHistoryWarning::NonUniqueValue { key: 9, .. }))
        );
        assert!(rep_w.warnings.iter().any(|w| matches!(
            w,
            ElleHistoryWarning::IntraTxnOverwrite {
                txn: 0,
                key: 9,
                write_count: 2
            }
        )));
    }

    #[test]
    fn elle_v2_csr_100k_txns_fast_and_compact() {
        assert_eq!(std::mem::size_of::<CompactEdge>(), 8);
        let n = 100_000usize;
        let mut txns = Vec::with_capacity(n);
        for i in 0..n {
            let t = (i as u64) * 10;
            txns.push(ElleTxnOp {
                client: (i % 8) as u32,
                invoke_ns: SimTimeNs(t + 1),
                return_ns: Some(SimTimeNs(t + 5)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: (i % 1_000) as i64,
                    value: serde_json::json!(i as i64),
                }],
            });
        }
        let rep = check_elle_isolation(&txns);
        assert!(rep.is_strictly_serializable());
        assert_eq!(rep.txns_analyzed, n);
        // Linear O(N) Virtual Rt-Spine edges (~3*N), well under 5*N.
        assert!(rep.dsg_edges < n * 4, "dsg_edges={}", rep.dsg_edges);
    }

    #[test]
    fn elle_v2_virtual_rt_spine_matches_exact_dense_rt_on_randomized_histories() {
        // Deterministic SplitMix64 generator for 40 randomized histories of 28 txns each.
        let mut rng = 0x517c_c1b7_2722_0a95u64;
        let mut next_u64 = || {
            rng = rng.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = rng;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        };

        for trial in 0..40usize {
            let n = 28usize;
            let mut txns = Vec::with_capacity(n);
            let mut written_vals: Vec<(i64, i64)> = Vec::new();
            for i in 0..n {
                let start = (next_u64() % 100) + 1;
                let dur = (next_u64() % 20) + 1;
                let key = (next_u64() % 5) as i64;
                let mut ops = Vec::new();
                if !written_vals.is_empty() && (next_u64() % 3) != 0 {
                    let pick = (next_u64() as usize) % written_vals.len();
                    let (rk, rv) = written_vals[pick];
                    ops.push(ElleMicroOp::Read {
                        key: rk,
                        value: if (next_u64() % 5) == 0 {
                            None
                        } else {
                            Some(serde_json::json!(rv))
                        },
                    });
                }
                let val = (trial * 100 + i + 1) as i64;
                ops.push(ElleMicroOp::Write {
                    key,
                    value: serde_json::json!(val),
                });
                written_vals.push((key, val));
                txns.push(ElleTxnOp {
                    client: (i % 4) as u32,
                    invoke_ns: SimTimeNs(start),
                    return_ns: Some(SimTimeNs(start + dur)),
                    status: ElleTxnStatus::Ok,
                    ops,
                });
            }

            let rep = check_elle_isolation(&txns);
            // Independently verify exact O(N^2) dense Rt + data edges has a cycle iff !rep.is_strictly_serializable().
            let mut val_map: BTreeMap<(i64, i64), usize> = BTreeMap::new();
            for (ti, txn) in txns.iter().enumerate() {
                for op in &txn.ops {
                    if let ElleMicroOp::Write { key, value } = op
                        && let Some(v) = value.as_i64()
                    {
                        val_map.insert((*key, v), ti);
                    }
                }
            }
            let mut dense_raw: Vec<(u32, u32, u8)> = Vec::new();
            let mut key_ww: BTreeMap<i64, Vec<(usize, usize)>> = BTreeMap::new();
            let mut key_writers: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
            for (ti, txn) in txns.iter().enumerate() {
                let mut read_w: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
                for op in &txn.ops {
                    match op {
                        ElleMicroOp::Read {
                            key,
                            value: Some(v),
                        } => {
                            if let Some(iv) = v.as_i64()
                                && let Some(&w) = val_map.get(&(*key, iv))
                                && w != ti
                            {
                                dense_raw.push((w as u32, ti as u32, EDGE_WR));
                                read_w.entry(*key).or_default().push(w);
                            }
                        }
                        ElleMicroOp::Write { key, .. } => {
                            key_writers.entry(*key).or_default().push(ti);
                            if let Some(prevs) = read_w.get(key) {
                                for &w in prevs {
                                    if w != ti {
                                        dense_raw.push((w as u32, ti as u32, EDGE_WW));
                                        key_ww.entry(*key).or_default().push((w, ti));
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            for (ti, txn) in txns.iter().enumerate() {
                for op in &txn.ops {
                    if let ElleMicroOp::Read { key, value } = op {
                        match value {
                            None => {
                                if let Some(ws) = key_writers.get(key) {
                                    for &w in ws {
                                        if w != ti {
                                            dense_raw.push((ti as u32, w as u32, EDGE_RW));
                                        }
                                    }
                                }
                            }
                            Some(v) => {
                                if let Some(iv) = v.as_i64()
                                    && let Some(&w) = val_map.get(&(*key, iv))
                                    && let Some(wws) = key_ww.get(key)
                                {
                                    for &(a, b) in wws {
                                        if a == w && b != ti {
                                            dense_raw.push((ti as u32, b as u32, EDGE_RW));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // Exact O(N^2) dense pairwise Rt edges:
            for (i, ti_txn) in txns.iter().enumerate() {
                let ret_i = ti_txn.return_ns.unwrap().0;
                for (j, tj_txn) in txns.iter().enumerate() {
                    if i != j && ret_i < tj_txn.invoke_ns.0 {
                        dense_raw.push((i as u32, j as u32, EDGE_RT));
                    }
                }
            }
            let dense_dsg = CompactDsg::from_raw_edges(n, dense_raw);
            let dense_cyclic =
                !find_all_nontrivial_sccs_csr(&dense_dsg, n, EDGE_WW | EDGE_WR | EDGE_RW | EDGE_RT)
                    .is_empty();
            assert_eq!(
                !rep.is_strictly_serializable(),
                dense_cyclic,
                "Virtual Rt-Spine disagreed with exact O(N^2) dense Rt on trial {trial}"
            );
        }
    }

    #[test]
    fn porcupine_v2_key_partitioned_10k_ops_and_witness_on_failure() {
        // 10,000 operations across 200 disjoint keys (50 ops per key with concurrent reads/writes).
        let num_keys = 200i32;
        let ops_per_key = 50usize;
        let mut ops = Vec::with_capacity((num_keys as usize) * ops_per_key);
        let mut next_id = 0usize;
        for step in 0..ops_per_key {
            let base_t = (step as u64) * 20;
            for k in 0..num_keys {
                let (input, output) = if step % 2 == 0 {
                    (
                        KvInput::Put {
                            key: k,
                            val: (step as i32) * 1000 + k,
                        },
                        KvOutput::Ack,
                    )
                } else {
                    (
                        KvInput::Get { key: k },
                        KvOutput::Value(Some(((step - 1) as i32) * 1000 + k)),
                    )
                };
                ops.push(HistoryOp {
                    id: next_id,
                    client: (k % 16) as u32,
                    invoke_ns: SimTimeNs(base_t + 1),
                    return_ns: Some(SimTimeNs(base_t + 15)),
                    input,
                    output: Some(output),
                });
                next_id += 1;
            }
        }
        let report = LinearizabilityOracle::check_with_config(
            &KvRegisterModel,
            &ops,
            LinearizabilityConfig::default(),
        );
        assert_eq!(report.partitions_checked, num_keys as usize);
        assert!(report.memo_bytes_used < 8 * 1024 * 1024);
        match report.result {
            LinearizabilityResult::Linearizable { order } => {
                assert_eq!(order.len(), ops.len());
            }
            other => panic!("expected 10k partitioned history to linearize, got {other:?}"),
        }

        // Verify structured witness on non-linearizable history.
        let bad = vec![
            HistoryOp {
                id: 10,
                client: 1,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(5)),
                input: KvInput::Put { key: 7, val: 1 },
                output: Some(KvOutput::Ack),
            },
            HistoryOp {
                id: 11,
                client: 2,
                invoke_ns: SimTimeNs(10),
                return_ns: Some(SimTimeNs(15)),
                input: KvInput::Get { key: 7 },
                output: Some(KvOutput::Value(Some(999))),
            },
        ];
        let bad_rep = LinearizabilityOracle::check_with_config(
            &KvRegisterModel,
            &bad,
            LinearizabilityConfig::default(),
        );
        assert!(matches!(
            bad_rep.result,
            LinearizabilityResult::NonLinearizable { .. }
        ));
        let witness = bad_rep.witness.expect("must return LinearizabilityWitness");
        assert_eq!(witness.longest_prefix, vec![10]);
        assert_eq!(witness.blocking_op_ids, vec![11]);
    }

    #[test]
    fn fair_recovery_liveness_oracle_checks_eventually_always_and_always_eventually() {
        // 1. EventuallyAlways (`<>[] P`): passes when stabilized within convergence bound.
        let cfg = FairRecoveryLivenessConfig::from_ms(300, 500, true);
        let mut ea = FairRecoveryLivenessOracle::new(
            LivenessProperty::EventuallyAlways {
                name: "cluster_converged".to_string(),
            },
            cfg,
        );
        assert!(ea.observe(SimTimeNs::from_ms(0), false, true).is_none());
        // Partition heals at t=1000ms.
        assert!(ea.observe(SimTimeNs::from_ms(1000), false, false).is_none());
        // Converges at t=1200ms (within 300ms) and stays true through t=1700ms.
        assert!(ea.observe(SimTimeNs::from_ms(1200), true, false).is_none());
        assert!(ea.observe(SimTimeNs::from_ms(1700), true, false).is_none());
        assert!(ea.finalize(SimTimeNs::from_ms(1700)).is_none());

        // Flickering back to false after convergence bound violates `<>[] P`.
        let v = ea
            .observe(SimTimeNs::from_ms(1800), false, false)
            .expect("flicker after stabilization must violate EventuallyAlways");
        assert_eq!(v.property, "cluster_converged");

        // 2. AlwaysEventually (`[]<> P`): fails at finalize if no progress in tail window.
        let mut ae = FairRecoveryLivenessOracle::new(
            LivenessProperty::AlwaysEventually {
                name: "commits_advance".to_string(),
            },
            FairRecoveryLivenessConfig::from_ms(200, 400, true),
        );
        assert!(ae.observe(SimTimeNs::from_ms(0), true, false).is_none());
        assert!(ae.observe(SimTimeNs::from_ms(100), false, false).is_none());
        let v_fin = ae
            .finalize(SimTimeNs::from_ms(500))
            .expect("stalled tail must violate AlwaysEventually");
        assert_eq!(v_fin.property, "commits_advance");
    }

    #[test]
    fn porcupine_iterative_dfs_handles_deep_3000_op_single_key_history_without_stack_overflow() {
        let mut ops = Vec::with_capacity(3_000);
        for i in 0..1_500usize {
            let t0 = (i as u64) * 10;
            ops.push(HistoryOp {
                id: i * 2,
                client: 1,
                invoke_ns: SimTimeNs(t0),
                return_ns: Some(SimTimeNs(t0 + 2)),
                input: KvInput::Put {
                    key: 1,
                    val: i as i32,
                },
                output: Some(KvOutput::Ack),
            });
            ops.push(HistoryOp {
                id: i * 2 + 1,
                client: 2,
                invoke_ns: SimTimeNs(t0 + 3),
                return_ns: Some(SimTimeNs(t0 + 5)),
                input: KvInput::Get { key: 1 },
                output: Some(KvOutput::Value(Some(i as i32))),
            });
        }
        let res = LinearizabilityOracle::check(&KvRegisterModel, &ops, 50_000);
        match res {
            LinearizabilityResult::Linearizable { order } => assert_eq!(order.len(), 3_000),
            other => {
                panic!("expected 3000-op linearizable history without overflow, got {other:?}")
            }
        }
    }

    #[test]
    fn elle_does_not_emit_bogus_rw_edges_on_ambiguous_non_empty_list_reads() {
        // T0 and T1 both append the same non-unique value `7` to key 1 (so `7` is ambiguous).
        // T2 reads `[7]` (non-empty!) and later writes key 2; T0 reads key 2 = None.
        // Previously, T2's ambiguous `[7]` fell through into the empty-list branch and emitted
        // bogus `T2 -rw-> T0`, falsely creating a cycle with `T0 -rw-> T2`!
        let txns = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(5)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Append {
                        key: 1,
                        value: serde_json::json!(7),
                    },
                    ElleMicroOp::Read {
                        key: 2,
                        value: None,
                    },
                ],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(2),
                return_ns: Some(SimTimeNs(6)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Append {
                    key: 1,
                    value: serde_json::json!(7),
                }],
            },
            ElleTxnOp {
                client: 2,
                invoke_ns: SimTimeNs(7),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 1,
                        value: Some(serde_json::json!([7])),
                    },
                    ElleMicroOp::Write {
                        key: 2,
                        value: serde_json::json!(100),
                    },
                ],
            },
        ];
        let rep = check_elle_isolation(&txns);
        assert!(
            rep.is_strictly_serializable(),
            "ambiguous non-empty list read must NOT synthesize bogus empty-list rw edges: {:?}",
            rep.anomalies
        );
    }

    #[test]
    fn elle_inspects_all_sccs_and_does_not_mask_severe_anomaly_behind_write_skew() {
        // SCC #1 (keys 1, 2): pure G2-item Write Skew between T0 and T1.
        // SCC #2 (keys 10, 11): G-SIb / G-single read skew between T2 (writes 10=1, 11=1) and T3
        // (reads 10=[1], reads 11=[]).
        let txns = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 1,
                        value: None,
                    },
                    ElleMicroOp::Write {
                        key: 2,
                        value: serde_json::json!(1),
                    },
                ],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 2,
                        value: None,
                    },
                    ElleMicroOp::Write {
                        key: 1,
                        value: serde_json::json!(2),
                    },
                ],
            },
            ElleTxnOp {
                client: 2,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Append {
                        key: 10,
                        value: serde_json::json!(1),
                    },
                    ElleMicroOp::Append {
                        key: 11,
                        value: serde_json::json!(2),
                    },
                ],
            },
            ElleTxnOp {
                client: 3,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 10,
                        value: Some(serde_json::json!([1])),
                    },
                    ElleMicroOp::Read {
                        key: 11,
                        value: Some(serde_json::json!([])),
                    },
                ],
            },
        ];
        let rep = check_elle_isolation(&txns);
        assert!(
            rep.anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::G2ItemWriteSkew { .. })),
            "must report G2-item from SCC #1: {:?}",
            rep.anomalies
        );
        assert!(
            rep.anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::GSingleReadSkew { .. })),
            "must ALSO report G-single from SCC #2 instead of stopping at first SCC: {:?}",
            rep.anomalies
        );
    }

    #[test]
    fn elle_nonadjacent_cycle_finder_rejects_figure_eight_non_simple_walks() {
        // Construct a graph with a figure-8 walk `0 -rw-> 1 -ww-> 2 -rw-> 1 -ww-> 0` where vertex 1
        // is visited twice in different states, PLUS a genuine simple non-adjacent cycle
        // `0 -rw-> 3 -ww-> 4 -rw-> 5 -ww-> 0`. Returned cycle must be strictly simple!
        let edges = vec![
            (0, 1, EDGE_RW),
            (1, 2, EDGE_WW),
            (2, 1, EDGE_RW),
            (1, 0, EDGE_WW),
            (0, 3, EDGE_RW),
            (3, 4, EDGE_WW),
            (4, 5, EDGE_RW),
            (5, 0, EDGE_WW),
        ];
        let dsg = CompactDsg::from_raw_edges(6, edges);
        let scc = vec![0, 1, 2, 3, 4, 5];
        let cycle =
            find_nonadjacent_rw_cycle_in_scc(&dsg, 6, &scc).expect("must find simple cycle");
        assert_eq!(cycle.first(), cycle.last());
        let interior = &cycle[..cycle.len() - 1];
        let unique: BTreeSet<usize> = interior.iter().copied().collect();
        assert_eq!(
            unique.len(),
            interior.len(),
            "cycle must be simple (no repeated vertices), got {cycle:?}"
        );
    }

    #[test]
    fn elle_list_append_preserves_index_alignment_and_g1b_double_write_and_inverted_ts() {
        // Double-writing the same final value in one txn is NOT a G1b intermediate read.
        let double_write = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Write {
                        key: 1,
                        value: serde_json::json!(42),
                    },
                    ElleMicroOp::Write {
                        key: 1,
                        value: serde_json::json!(42),
                    },
                ],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(11),
                return_ns: Some(SimTimeNs(20)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!(42)),
                }],
            },
        ];
        let rep_dw = check_elle_isolation(&double_write);
        assert!(
            rep_dw.anomalies.is_empty(),
            "double-writing identical final value must not emit G1b: {:?}",
            rep_dw.anomalies
        );

        // Unknown/external prefix element at index 0 must not shift index 1 left into a false G0 fracture.
        let aligned_lists = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(5)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Append {
                    key: 7,
                    value: serde_json::json!(100),
                }],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(11),
                return_ns: Some(SimTimeNs(15)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Append {
                    key: 7,
                    value: serde_json::json!(200),
                }],
            },
            ElleTxnOp {
                client: 2,
                invoke_ns: SimTimeNs(6),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Read {
                    key: 7,
                    value: Some(serde_json::json!([999, 100])),
                }],
            },
            ElleTxnOp {
                client: 3,
                invoke_ns: SimTimeNs(16),
                return_ns: Some(SimTimeNs(20)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Read {
                    key: 7,
                    value: Some(serde_json::json!([999, 100, 200])),
                }],
            },
        ];
        let rep_al = check_elle_isolation(&aligned_lists);
        assert!(
            rep_al.anomalies.is_empty(),
            "unknown prefix element must not cause false G0 fracture: {:?}",
            rep_al.anomalies
        );

        // Inverted timestamps (`return_ns < invoke_ns`) emit InvertedTimestamp warning and don't break Rt-Spine.
        let inv = vec![ElleTxnOp {
            client: 0,
            invoke_ns: SimTimeNs(100),
            return_ns: Some(SimTimeNs(50)),
            status: ElleTxnStatus::Ok,
            ops: vec![ElleMicroOp::Write {
                key: 1,
                value: serde_json::json!(1),
            }],
        }];
        let rep_inv = check_elle_isolation(&inv);
        assert!(
            rep_inv
                .warnings
                .iter()
                .any(|w| matches!(w, ElleHistoryWarning::InvertedTimestamp { txn: 0, .. })),
            "expected InvertedTimestamp warning: {:?}",
            rep_inv.warnings
        );

        // Pure StrictSerializability violation (valid under Strong SI, 2 rw edges + 1 rt edge):
        // T0 [1..10] writes x=1; T1 [2..15] reads x=None, writes y=1 (T1 -rw-> T0);
        // T2 [12..20] reads y=None (T2 -rw-> T1) and T0 -rt-> T2!
        let pure_sser = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(1),
                }],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(2),
                return_ns: Some(SimTimeNs(15)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 1,
                        value: None,
                    },
                    ElleMicroOp::Write {
                        key: 2,
                        value: serde_json::json!(2),
                    },
                ],
            },
            ElleTxnOp {
                client: 2,
                invoke_ns: SimTimeNs(12),
                return_ns: Some(SimTimeNs(20)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Read {
                    key: 2,
                    value: None,
                }],
            },
        ];
        let rep_sser = check_elle_isolation(&pure_sser);
        assert!(
            rep_sser
                .anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::StrictSerializability { .. })),
            "expected StrictSerializability (2 rw + rt), got {:?}",
            rep_sser.anomalies
        );
    }

    #[test]
    fn porcupine_rejects_non_linearizable_history_with_timed_out_op() {
        // Op 0 completes Put(1, 10). Op 1 is timed-out (`return_ns: Some`, `output: None`).
        // Op 2 completes Get(1) -> 99 (impossible). Timed-out Op 1 MUST NOT decrement
        // `remaining_completed`, otherwise DFS falsely accepts after linearizing Op 0 + Op 1.
        let history = vec![
            HistoryOp {
                id: 0,
                client: 1,
                invoke_ns: SimTimeNs::from_ms(0),
                return_ns: Some(SimTimeNs::from_ms(5)),
                input: KvInput::Put { key: 1, val: 10 },
                output: Some(KvOutput::Ack),
            },
            HistoryOp {
                id: 1,
                client: 2,
                invoke_ns: SimTimeNs::from_ms(6),
                return_ns: Some(SimTimeNs::from_ms(10)),
                input: KvInput::Put { key: 1, val: 20 },
                output: None,
            },
            HistoryOp {
                id: 2,
                client: 3,
                invoke_ns: SimTimeNs::from_ms(15),
                return_ns: Some(SimTimeNs::from_ms(20)),
                input: KvInput::Get { key: 1 },
                output: Some(KvOutput::Value(Some(99))),
            },
        ];
        let res = LinearizabilityOracle::check(&KvRegisterModel, &history, 10_000);
        assert!(
            matches!(res, LinearizabilityResult::NonLinearizable { .. }),
            "non-linearizable history with timed-out op must be rejected, got {res:?}"
        );
    }

    #[test]
    fn elle_separates_adya_si_from_strong_si_and_strict_serializability() {
        // T0 [1..10] w(x, 1); T1 [20..30] r(x, None):
        // Valid under Adya SI and Serializable (T1 ordered before T0), invalid under Strong SI
        // and Strict Serializability (T0 -rt-> T1 -rw-> T0).
        let hist = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(1),
                }],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(20),
                return_ns: Some(SimTimeNs(30)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Read {
                    key: 1,
                    value: None,
                }],
            },
        ];
        let rep = check_elle_isolation(&hist);
        assert!(
            rep.is_snapshot_isolated(),
            "stale rt read must pass Adya SI: {:?}",
            rep.anomalies
        );
        assert!(
            rep.is_serializable(),
            "stale rt read must pass Serializability: {:?}",
            rep.anomalies
        );
        assert!(
            !rep.anomalies.iter().any(|a| matches!(
                a,
                IsolationAnomaly::GSIaInterference { .. }
                    | IsolationAnomaly::GSIbMissedVersion { .. }
            )),
            "must not emit Adya GSIa/GSIb for real-time edge: {:?}",
            rep.anomalies
        );
        assert!(
            !rep.is_strong_snapshot_isolated(),
            "stale rt read must fail Strong SI"
        );
        assert!(
            !rep.is_strictly_serializable(),
            "stale rt read must fail Strict Serializability"
        );
        assert!(
            rep.anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::StrongSiViolation { .. })),
            "expected StrongSiViolation, got {:?}",
            rep.anomalies
        );
    }

    #[test]
    fn elle_nonadjacent_dfs_does_not_prune_disjoint_alternate_prefix() {
        // Shorter prefix from start=0 reaches (3, last_rw=1) via vertex 2:
        //   0 -rw-> 1 -wr-> 2 -rw-> 3
        // Only valid return from (3, 1) to 0 uses vertex 2:
        //   3 -wr-> 4 -rw-> 2 -wr-> 0
        // Prefix 1 conflicts on vertex 2, so the old BFS permanently stamped (3, 1) and pruned
        // the valid disjoint alternate prefix:
        //   0 -rw-> 5 -wr-> 6 -wr-> 7 -rw-> 3 -wr-> 4 -rw-> 2 -wr-> 0.
        // We restrict `scc_nodes` to start from 0 first and verify the simple G-nonadjacent cycle
        // `[0, 5, 6, 7, 3, 4, 2, 0]` is found without false negatives.
        let edges = vec![
            (0, 1, EDGE_RW),
            (1, 2, EDGE_WR),
            (2, 3, EDGE_RW),
            (3, 4, EDGE_WR),
            (4, 2, EDGE_RW),
            (2, 0, EDGE_WR),
            (0, 5, EDGE_RW),
            (5, 6, EDGE_WR),
            (6, 7, EDGE_WR),
            (7, 3, EDGE_RW),
        ];
        let dsg = CompactDsg::from_raw_edges(8, edges);
        // Put 0 first; only 0, 2, 4, 7 have outgoing rw edges. Also verify directly from start=0
        // by ensuring every cycle found is simple and non-adjacent with >= 2 rw edges.
        let scc = vec![0, 1, 2, 3, 4, 5, 6, 7];
        let cycle = find_nonadjacent_rw_cycle_in_scc(&dsg, 8, &scc)
            .expect("must find valid G-nonadjacent cycle via disjoint alternate prefix");
        assert_eq!(cycle.first(), cycle.last());
        let interior = &cycle[..cycle.len() - 1];
        let unique: BTreeSet<usize> = interior.iter().copied().collect();
        assert_eq!(
            unique.len(),
            interior.len(),
            "cycle must be simple: {cycle:?}"
        );
        assert!(
            cycle.len() >= 5,
            "expected nontrivial simple G-nonadjacent cycle, got {cycle:?}"
        );
    }

    #[test]
    fn elle_explained_does_not_hide_orthogonal_anomaly_in_rt_merged_scc() {
        // SCC 1 (G2-item write skew at [1..10]):
        //   T0 [1..10]: r(1, None), w(2, 10), w(4, 40)
        //   T1 [2..11]: r(2, None), w(1, 11)
        // Orthogonal Strong SI violation at [20..35]:
        //   T2 [20..25]: w(3, 30)
        //   T3 [30..35]: r(3, None), r(4, None)
        // Because T0 -rt-> T2 and T3 -rw(k4)-> T0, all 4 txns merge into a single `rt` SCC!
        // Explaining {T0, T1} for G2ItemWriteSkew MUST NOT hide {T2, T3}'s StrongSiViolation.
        let txns = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 1,
                        value: None,
                    },
                    ElleMicroOp::Write {
                        key: 2,
                        value: serde_json::json!(10),
                    },
                    ElleMicroOp::Write {
                        key: 4,
                        value: serde_json::json!(40),
                    },
                ],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(2),
                return_ns: Some(SimTimeNs(11)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 2,
                        value: None,
                    },
                    ElleMicroOp::Write {
                        key: 1,
                        value: serde_json::json!(11),
                    },
                ],
            },
            ElleTxnOp {
                client: 2,
                invoke_ns: SimTimeNs(20),
                return_ns: Some(SimTimeNs(25)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: 3,
                    value: serde_json::json!(30),
                }],
            },
            ElleTxnOp {
                client: 3,
                invoke_ns: SimTimeNs(30),
                return_ns: Some(SimTimeNs(35)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 3,
                        value: None,
                    },
                    ElleMicroOp::Read {
                        key: 4,
                        value: None,
                    },
                ],
            },
        ];
        let rep = check_elle_isolation(&txns);
        assert!(
            rep.anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::G2ItemWriteSkew { .. })),
            "expected G2ItemWriteSkew on {{T0, T1}}, got {:?}",
            rep.anomalies
        );
        assert!(
            rep.anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::StrongSiViolation { .. })),
            "orthogonal StrongSiViolation on {{T2, T3}} must not be hidden by rt-merged SCC: {:?}",
            rep.anomalies
        );
    }

    #[test]
    fn porcupine_memo_budget_accounts_for_model_heap_bytes() {
        // Custom unpartitioned multi-key wrapper around KvRegisterModel so a single partition
        // grows a BTreeMap<i32, i32> with multiple keys and exercises `state_heap_bytes`.
        struct UnpartitionedKvModel;
        impl LinearizabilityModel for UnpartitionedKvModel {
            type State = BTreeMap<i32, i32>;
            type Input = KvInput;
            type Output = KvOutput;

            fn init(&self) -> Self::State {
                KvRegisterModel.init()
            }

            fn step(
                &self,
                state: &Self::State,
                input: &KvInput,
                output: &KvOutput,
            ) -> Option<Self::State> {
                KvRegisterModel.step(state, input, output)
            }

            fn state_heap_bytes(&self, state: &Self::State) -> usize {
                KvRegisterModel.state_heap_bytes(state)
            }
        }

        // 10 concurrent Put operations on 10 distinct keys -> BTreeMap grows to 10 entries
        // (480 heap bytes per full state), plus stack/overhead.
        let ops: Vec<HistoryOp<KvInput, KvOutput>> = (0..10)
            .map(|k| HistoryOp {
                id: k as usize,
                client: k as u32,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(100)),
                input: KvInput::Put { key: k, val: k },
                output: Some(KvOutput::Ack),
            })
            .collect();

        // With generous budget, linearizes and reports heap-inclusive memo_bytes_used.
        let full = LinearizabilityOracle::check_with_config(
            &UnpartitionedKvModel,
            &ops,
            LinearizabilityConfig {
                max_states: 100_000,
                max_memo_bytes: 1024 * 1024,
            },
        );
        assert!(matches!(
            full.result,
            LinearizabilityResult::Linearizable { .. }
        ));
        // Stack-only estimate for 10 visited states would be 10 * (8 + 24 + 64) = 960 bytes;
        // heap accounting adds (0 + 1 + ... + 9) * 48 = 2160 bytes (total >= 3000 bytes).
        assert!(
            full.memo_bytes_used >= 2_500,
            "memo_bytes_used must include BTreeMap heap bytes, got {}",
            full.memo_bytes_used
        );

        // Tight byte budget (1500 bytes) would have been bypassed by stack-only accounting (960B),
        // but now triggers Unknown budget exhaustion before exceeding 1500 bytes.
        let capped = LinearizabilityOracle::check_with_config(
            &UnpartitionedKvModel,
            &ops,
            LinearizabilityConfig {
                max_states: 100_000,
                max_memo_bytes: 1_500,
            },
        );
        assert!(
            matches!(capped.result, LinearizabilityResult::Unknown { .. }),
            "expected Unknown when heap-inclusive memo budget is exceeded, got {:?}",
            capped.result
        );
        assert!(
            capped.memo_bytes_used <= 1_500,
            "memo_bytes_used ({}) must not exceed max_memo_bytes (1500)",
            capped.memo_bytes_used
        );
    }

    #[test]
    fn porcupine_partitions_checked_stops_counting_on_early_abort() {
        // 3 disjoint keys: key 1 is linearizable, key 2 is non-linearizable, key 3 is linearizable.
        // Partitioning orders by earliest op index -> key 1 (checked #1), key 2 (checked #2, fails),
        // key 3 (never checked). `partitions_checked` must be 2, not 3.
        let ops = vec![
            HistoryOp {
                id: 0,
                client: 1,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(5)),
                input: KvInput::Put { key: 1, val: 10 },
                output: Some(KvOutput::Ack),
            },
            HistoryOp {
                id: 1,
                client: 1,
                invoke_ns: SimTimeNs(10),
                return_ns: Some(SimTimeNs(15)),
                input: KvInput::Get { key: 1 },
                output: Some(KvOutput::Value(Some(10))),
            },
            HistoryOp {
                id: 2,
                client: 2,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(5)),
                input: KvInput::Put { key: 2, val: 20 },
                output: Some(KvOutput::Ack),
            },
            HistoryOp {
                id: 3,
                client: 2,
                invoke_ns: SimTimeNs(10),
                return_ns: Some(SimTimeNs(15)),
                input: KvInput::Get { key: 2 },
                output: Some(KvOutput::Value(Some(999))),
            },
            HistoryOp {
                id: 4,
                client: 3,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(5)),
                input: KvInput::Put { key: 3, val: 30 },
                output: Some(KvOutput::Ack),
            },
        ];
        let rep = LinearizabilityOracle::check_with_config(
            &KvRegisterModel,
            &ops,
            LinearizabilityConfig::default(),
        );
        assert!(matches!(
            rep.result,
            LinearizabilityResult::NonLinearizable { .. }
        ));
        assert_eq!(
            rep.partitions_checked, 2,
            "partitions_checked must reflect only partitions actually checked before abort"
        );
    }

    #[test]
    fn elle_strong_si_catches_nonadjacent_rw_realtime_cycle_while_allowing_adjacent_rw_rt() {
        // G-nonadjacent-realtime cycle: T0 -rw(x)-> T1 -rt-> T2 -rw(y)-> T3 -wr(z)-> T0.
        // Acyclic without `rt` (Serializable + Adya SI), has no 0-rw or 1-rw `rt` cycle,
        // but violates Strong Snapshot Isolation because the two `rw` edges are non-adjacent.
        let nonadj_rt = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(25)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 3,
                        value: Some(serde_json::json!(30)),
                    },
                    ElleMicroOp::Read {
                        key: 1,
                        value: None,
                    },
                ],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(2),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(10),
                }],
            },
            ElleTxnOp {
                client: 2,
                invoke_ns: SimTimeNs(15),
                return_ns: Some(SimTimeNs(30)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Read {
                    key: 2,
                    value: None,
                }],
            },
            ElleTxnOp {
                client: 3,
                invoke_ns: SimTimeNs(5),
                return_ns: Some(SimTimeNs(28)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Write {
                        key: 2,
                        value: serde_json::json!(20),
                    },
                    ElleMicroOp::Write {
                        key: 3,
                        value: serde_json::json!(30),
                    },
                ],
            },
        ];
        let rep = check_elle_isolation(&nonadj_rt);
        assert!(
            rep.is_snapshot_isolated(),
            "non-adjacent rw+rt cycle is valid Adya SI: {:?}",
            rep.anomalies
        );
        assert!(
            rep.is_serializable(),
            "non-adjacent rw+rt cycle is Serializable: {:?}",
            rep.anomalies
        );
        assert!(
            !rep.is_strong_snapshot_isolated(),
            "non-adjacent rw+rt cycle MUST violate Strong SI: {:?}",
            rep.anomalies
        );
        assert!(
            !rep.is_strictly_serializable(),
            "non-adjacent rw+rt cycle must violate Strict Serializability"
        );
        assert!(
            rep.anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::StrongSiViolation { .. })),
            "expected StrongSiViolation for G-nonadjacent-realtime, got {:?}",
            rep.anomalies
        );
    }

    #[test]
    fn elle_catches_stale_read_after_blind_overwrite_without_false_positives() {
        // Stale read after sequential blind overwrite:
        //   T0 [1..10]: w(k=1, 1)
        //   T1 [20..30]: w(k=1, 2) (blind overwrite, no prior read of k=1)
        //   T2 [40..50]: r(k=1, 1) (stale read of T0 after T1 committed)
        let stale = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(1),
                }],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(20),
                return_ns: Some(SimTimeNs(30)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(2),
                }],
            },
            ElleTxnOp {
                client: 2,
                invoke_ns: SimTimeNs(40),
                return_ns: Some(SimTimeNs(50)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!(1)),
                }],
            },
        ];
        let rep = check_elle_isolation(&stale);
        assert!(
            rep.is_serializable(),
            "non-strict serializability allows T1 -> T0 -> T2: {:?}",
            rep.anomalies
        );
        assert!(
            !rep.is_strong_snapshot_isolated() && !rep.is_strictly_serializable(),
            "stale read after blind overwrite must fail Strong SI / Strict Serializability: {:?}",
            rep.anomalies
        );

        // Concurrent blind overwrites (T0 [1..50], T1 [10..40]) followed by T2 [60..70] r(1)
        // are valid Strict Serializability (T1 -> T0 -> T2) and must NOT trigger false positives.
        let valid_concurrent = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(50)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(1),
                }],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(10),
                return_ns: Some(SimTimeNs(40)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(2),
                }],
            },
            ElleTxnOp {
                client: 2,
                invoke_ns: SimTimeNs(60),
                return_ns: Some(SimTimeNs(70)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Read {
                    key: 1,
                    value: Some(serde_json::json!(1)),
                }],
            },
        ];
        let ok_rep = check_elle_isolation(&valid_concurrent);
        assert!(
            ok_rep.is_strictly_serializable(),
            "concurrent blind overwrites must not produce false positives: {:?}",
            ok_rep.anomalies
        );
    }

    #[test]
    fn elle_catches_blind_overwrite_rw_via_in_txn_sequential_read_order() {
        // T0: w(1, 10)
        // T1: w(1, 20), r(2, None) (blind overwrite of key 1)
        // T2: r(1, 10), r(1, 20)   (observes T0 -ww-> T1 on key 1)
        // T3: r(1, 10), w(2, 99)   (T3 -rw(1)-> T1 and T1 -rw(2)-> T3 => G2-item write skew!)
        let txns = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(10),
                }],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(2),
                return_ns: Some(SimTimeNs(12)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Write {
                        key: 1,
                        value: serde_json::json!(20),
                    },
                    ElleMicroOp::Read {
                        key: 2,
                        value: None,
                    },
                ],
            },
            ElleTxnOp {
                client: 2,
                invoke_ns: SimTimeNs(3),
                return_ns: Some(SimTimeNs(14)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 1,
                        value: Some(serde_json::json!(10)),
                    },
                    ElleMicroOp::Read {
                        key: 1,
                        value: Some(serde_json::json!(20)),
                    },
                ],
            },
            ElleTxnOp {
                client: 3,
                invoke_ns: SimTimeNs(4),
                return_ns: Some(SimTimeNs(16)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 1,
                        value: Some(serde_json::json!(10)),
                    },
                    ElleMicroOp::Write {
                        key: 2,
                        value: serde_json::json!(99),
                    },
                ],
            },
        ];
        let rep = check_elle_isolation(&txns);
        assert!(
            !rep.is_serializable(),
            "in-txn sequential read order must derive rw for blind overwrite: {:?}",
            rep.anomalies
        );
    }

    #[test]
    fn elle_shared_vertex_g0_does_not_mask_orthogonal_g2_write_skew() {
        // G0 dirty-write cycle on list keys 1 & 2 between T0 and T1:
        //   T0 appends 1 to k1, 1 to k2; T1 appends 2 to k1, 2 to k2.
        //   T3 observes k1=[1,2] (T0 -ww-> T1) and k2=[2,1] (T1 -ww-> T0).
        // Orthogonal G2-item write skew sharing vertex T1 with T2 on keys 3 & 4:
        //   T1 reads k3=None, writes k4=40; T2 reads k4=None, writes k3=30.
        let txns = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Append {
                        key: 1,
                        value: serde_json::json!(1),
                    },
                    ElleMicroOp::Append {
                        key: 2,
                        value: serde_json::json!(1),
                    },
                ],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(2),
                return_ns: Some(SimTimeNs(11)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Append {
                        key: 1,
                        value: serde_json::json!(2),
                    },
                    ElleMicroOp::Append {
                        key: 2,
                        value: serde_json::json!(2),
                    },
                    ElleMicroOp::Read {
                        key: 3,
                        value: None,
                    },
                    ElleMicroOp::Write {
                        key: 4,
                        value: serde_json::json!(40),
                    },
                ],
            },
            ElleTxnOp {
                client: 2,
                invoke_ns: SimTimeNs(3),
                return_ns: Some(SimTimeNs(12)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 4,
                        value: None,
                    },
                    ElleMicroOp::Write {
                        key: 3,
                        value: serde_json::json!(30),
                    },
                ],
            },
            ElleTxnOp {
                client: 3,
                invoke_ns: SimTimeNs(20),
                return_ns: Some(SimTimeNs(30)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 1,
                        value: Some(serde_json::json!([1, 2])),
                    },
                    ElleMicroOp::Read {
                        key: 2,
                        value: Some(serde_json::json!([2, 1])),
                    },
                ],
            },
        ];
        let rep = check_elle_isolation(&txns);
        assert!(
            rep.anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::G0DirtyWrite { .. })),
            "expected G0DirtyWrite, got {:?}",
            rep.anomalies
        );
        assert!(
            rep.anomalies.iter().any(|a| matches!(
                a,
                IsolationAnomaly::G2ItemWriteSkew { .. } | IsolationAnomaly::GSingleReadSkew { .. }
            )),
            "G0DirtyWrite on shared vertex T1 must not mask orthogonal write skew: {:?}",
            rep.anomalies
        );
    }

    #[test]
    fn elle_non_repeatable_read_never_fabricates_g0_dirty_write() {
        // Lagging-replica non-repeatable read: T0 writes k=1, T1 writes k=2,
        // T2 reads k=2 then k=1, T3 reads k=1 then k=2. Must report G-single (read skew),
        // NEVER G0DirtyWrite or G1cCircularInfoFlow.
        let txns = vec![
            ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(1),
                return_ns: Some(SimTimeNs(10)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(1),
                }],
            },
            ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(2),
                return_ns: Some(SimTimeNs(11)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: 1,
                    value: serde_json::json!(2),
                }],
            },
            ElleTxnOp {
                client: 2,
                invoke_ns: SimTimeNs(3),
                return_ns: Some(SimTimeNs(12)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 1,
                        value: Some(serde_json::json!(2)),
                    },
                    ElleMicroOp::Read {
                        key: 1,
                        value: Some(serde_json::json!(1)),
                    },
                ],
            },
            ElleTxnOp {
                client: 3,
                invoke_ns: SimTimeNs(4),
                return_ns: Some(SimTimeNs(13)),
                status: ElleTxnStatus::Ok,
                ops: vec![
                    ElleMicroOp::Read {
                        key: 1,
                        value: Some(serde_json::json!(1)),
                    },
                    ElleMicroOp::Read {
                        key: 1,
                        value: Some(serde_json::json!(2)),
                    },
                ],
            },
        ];
        let rep = check_elle_isolation(&txns);
        assert!(
            !rep.anomalies.iter().any(|a| matches!(
                a,
                IsolationAnomaly::G0DirtyWrite { .. }
                    | IsolationAnomaly::G1cCircularInfoFlow { .. }
            )),
            "non-repeatable read must not fabricate G0/G1c: {:?}",
            rep.anomalies
        );
        assert!(
            rep.anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::GSingleReadSkew { .. })),
            "expected GSingleReadSkew for non-repeatable read, got {:?}",
            rep.anomalies
        );
    }

    #[test]
    fn elle_shorter_0rw_rt_cycle_does_not_hide_strict_serializability_cycle() {
        // Synthetic DSG SCC containing both a 2-node 0-rw `rt` cycle (0 -wr-> 1 -rt-> 0)
        // and a 3-node 2-adjacent-rw `rt` cycle (0 -rw-> 2 -rw-> 3 -rt-> 0).
        let edges = vec![
            (0, 1, EDGE_WR),
            (1, 0, EDGE_RT),
            (0, 2, EDGE_RW),
            (2, 3, EDGE_RW),
            (3, 0, EDGE_RT),
        ];
        let dsg = CompactDsg::from_raw_edges(4, edges);
        let scc = vec![0, 1, 2, 3];
        let sser_mask = EDGE_WW | EDGE_WR | EDGE_RW | EDGE_RT | EDGE_RT_RW;
        let cycle = find_shortest_rw_and_rt_cycle_in_scc(&dsg, 4, &scc, sser_mask)
            .expect("must find 2-adjacent-rw + rt cycle despite shorter 0-rw rt cycle");
        assert_eq!(cycle.first(), cycle.last());
        assert!(cycle.contains(&2) && cycle.contains(&3), "got {cycle:?}");
    }

    #[test]
    fn elle_product_state_recovers_shadowed_simple_cycle_and_rt_rw_scales_linearly() {
        let edges = vec![
            (0, 1, EDGE_RW),
            (0, 2, EDGE_RW),
            (0, 3, EDGE_RT),
            (1, 0, EDGE_WR),
            (1, 3, EDGE_WR),
            (2, 3, EDGE_RT),
            (3, 1, EDGE_RT),
        ];
        let dsg = CompactDsg::from_raw_edges(4, edges);
        let scc = vec![0, 1, 2, 3];
        let sser_mask = EDGE_WW | EDGE_WR | EDGE_RW | EDGE_RT | EDGE_RT_RW;
        let single = find_single_rw_cycle_in_scc(&dsg, 4, &scc, sser_mask, true)
            .expect("single-rw+rt fallback must recover shadowed simple cycle [0,2,3,1,0]");
        assert_eq!(single.0, vec![0, 2, 3, 1, 0]);
        let sser = find_shortest_rw_and_rt_cycle_in_scc(&dsg, 4, &scc, sser_mask)
            .expect("rw+rt fallback must recover shadowed simple cycle [0,2,3,1,0]");
        assert_eq!(sser, vec![0, 2, 3, 1, 0]);

        let mut txns = Vec::with_capacity(2_000);
        for i in 0..1_000u64 {
            let base = i * 20;
            txns.push(ElleTxnOp {
                client: 0,
                invoke_ns: SimTimeNs(base),
                return_ns: Some(SimTimeNs(base + 5)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Write {
                    key: 7,
                    value: serde_json::json!(i as i64 + 1),
                }],
            });
            txns.push(ElleTxnOp {
                client: 1,
                invoke_ns: SimTimeNs(base + 6),
                return_ns: Some(SimTimeNs(base + 10)),
                status: ElleTxnStatus::Ok,
                ops: vec![ElleMicroOp::Read {
                    key: 7,
                    value: Some(serde_json::json!(i as i64 + 1)),
                }],
            });
        }
        let rep = check_elle_isolation(&txns);
        assert!(
            rep.is_serializable(),
            "sequential history must pass: {:?}",
            rep.anomalies
        );
        assert!(
            rep.dsg_edges < 20_000,
            "compact suffix chain must avoid quadratic EDGE_RT_RW blowup; got {} edges",
            rep.dsg_edges
        );
    }
}
