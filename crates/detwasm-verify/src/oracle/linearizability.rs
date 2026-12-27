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
        let mut visited: BTreeMap<u128, BTreeMap<PackedBitMask, BTreeSet<M::State>>> =
            BTreeMap::new();
        let mut visited_count = 0usize;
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
            &mut visited_count,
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
                        visited_count,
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
        visited: &mut BTreeMap<u128, BTreeMap<PackedBitMask, BTreeSet<M::State>>>,
        visited_count: &mut usize,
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
        if *visited_count >= max_states
            || *memo_bytes >= max_memo_bytes
            || memo_bytes.saturating_add(root_entry_bytes) > max_memo_bytes
        {
            *budget_exhausted = true;
            return false;
        }
        let root_digest = linearized.digest128();
        let root_states = visited
            .entry(root_digest)
            .or_default()
            .entry(linearized.clone())
            .or_default();
        if root_states.insert(init_state.clone()) {
            *visited_count += 1;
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

                let digest = linearized.digest128();
                if visited
                    .get(&digest)
                    .and_then(|by_mask| by_mask.get(linearized))
                    .is_some_and(|states| states.contains(&next_state))
                {
                    order.pop();
                    if is_completed(idx) {
                        remaining_completed += 1;
                    }
                    linearized.clear(idx);
                    continue;
                }

                let entry_bytes =
                    base_entry_bytes.saturating_add(model.state_heap_bytes(&next_state));
                if *visited_count >= max_states
                    || *memo_bytes >= max_memo_bytes
                    || memo_bytes.saturating_add(entry_bytes) > max_memo_bytes
                {
                    *budget_exhausted = true;
                    return false;
                }

                visited
                    .entry(digest)
                    .or_default()
                    .entry(linearized.clone())
                    .or_default()
                    .insert(next_state.clone());
                *visited_count += 1;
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
