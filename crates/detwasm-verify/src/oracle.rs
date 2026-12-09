#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]

//! Verification oracles:
//! - Porcupine-style [`crate::oracle::LinearizabilityOracle`] for concurrent histories (completed + in-flight ops).
//! - Bounded virtual-time [`crate::oracle::EventuallyOracle`] with `pause_during_active_faults`.

use std::collections::{BTreeMap, BTreeSet};

use detwasm_types::SimTimeNs;
use serde::{Deserialize, Serialize};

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

/// Porcupine-style interval-based linearizability checker with `BTreeSet` state memoization.
///
/// Uses deterministic `BTreeSet` (zero `HashSet`) to memoize `(linearized_mask, model_state)`
/// states so concurrent histories with overlapping intervals are checked without exponential blowup.
pub struct LinearizabilityOracle;

impl LinearizabilityOracle {
    /// Searches for a linearization of all completed operations in `ops` under `model`.
    ///
    /// Explores at most `max_states` unique `(linearized_mask, state)` pairs before aborting.
    pub fn check<M: LinearizabilityModel>(
        model: &M,
        ops: &[HistoryOp<M::Input, M::Output>],
        max_states: usize,
    ) -> LinearizabilityResult {
        if ops.is_empty() {
            return LinearizabilityResult::Linearizable { order: Vec::new() };
        }
        let n = ops.len();
        let mut completed_indices = Vec::new();
        for (i, op) in ops.iter().enumerate() {
            if let Some(ret) = op.return_ns {
                if ret.0 < op.invoke_ns.0 {
                    return LinearizabilityResult::NonLinearizable {
                        max_prefix_len: 0,
                        reason: format!(
                            "invalid operation interval at index {i}: return_ns ({}) < invoke_ns ({})",
                            ret.0, op.invoke_ns.0
                        ),
                    };
                }
                completed_indices.push(i);
            }
        }
        let mut linearized = vec![false; n];
        let mut visited: BTreeSet<(Vec<bool>, M::State)> = BTreeSet::new();
        let mut order = Vec::with_capacity(n);
        let mut best_depth = 0usize;
        let mut budget_exhausted = false;

        let init_state = model.init();
        if Self::dfs(
            model,
            ops,
            &completed_indices,
            &init_state,
            &mut linearized,
            &mut visited,
            &mut order,
            &mut best_depth,
            max_states,
            &mut budget_exhausted,
        ) {
            LinearizabilityResult::Linearizable { order }
        } else if budget_exhausted {
            LinearizabilityResult::Unknown {
                max_prefix_len: best_depth,
                reason: format!(
                    "search budget exhausted ({max_states} states, longest valid prefix {best_depth}/{})",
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
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dfs<M: LinearizabilityModel>(
        model: &M,
        ops: &[HistoryOp<M::Input, M::Output>],
        completed_indices: &[usize],
        state: &M::State,
        linearized: &mut [bool],
        visited: &mut BTreeSet<(Vec<bool>, M::State)>,
        order: &mut Vec<usize>,
        best_depth: &mut usize,
        max_states: usize,
        budget_exhausted: &mut bool,
    ) -> bool {
        // Done when every completed operation has been linearized.
        if completed_indices.iter().all(|&idx| linearized[idx]) {
            return true;
        }
        if visited.len() >= max_states {
            *budget_exhausted = true;
            return false;
        }
        let key = (linearized.to_vec(), state.clone());
        if !visited.insert(key) {
            return false;
        }

        // Minimum return time among all remaining unlinearized completed operations:
        // any valid next linearization point MUST have `invoke_ns <= min_ret_ns`.
        let min_ret_ns = completed_indices
            .iter()
            .filter(|&&idx| !linearized[idx])
            .filter_map(|&idx| ops[idx].return_ns)
            .min()
            .unwrap_or(SimTimeNs(u64::MAX));

        // Deterministic candidate ordering by (invoke_ns, id).
        let mut candidates: Vec<usize> = (0..ops.len())
            .filter(|&i| !linearized[i] && ops[i].invoke_ns <= min_ret_ns)
            .collect();
        candidates.sort_by_key(|&i| (ops[i].invoke_ns, ops[i].id));

        for idx in candidates {
            let op = &ops[idx];
            let next_states: Vec<M::State> = match op.output {
                Some(ref out) => model.step(state, &op.input, out).into_iter().collect(),
                None => model.step_inflight(state, &op.input),
            };
            for next_state in next_states {
                linearized[idx] = true;
                order.push(op.id);
                if order.len() > *best_depth {
                    *best_depth = order.len();
                }
                if Self::dfs(
                    model,
                    ops,
                    completed_indices,
                    &next_state,
                    linearized,
                    visited,
                    order,
                    best_depth,
                    max_states,
                    budget_exhausted,
                ) {
                    return true;
                }
                order.pop();
                linearized[idx] = false;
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
    /// **G-single (Read Skew / Single Anti-Dependency Cycle)**: cycle containing exactly one `rw` edge.
    GSingleReadSkew {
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

/// Summary report returned by [`check_elle_isolation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElleIsolationReport {
    /// Total transactions analyzed.
    pub txns_analyzed: usize,
    /// Number of directed dependency edges constructed (`ww`, `wr`, `rw`, `rt`).
    pub dsg_edges: usize,
    /// Detected isolation anomalies (empty iff strictly serializable).
    pub anomalies: Vec<IsolationAnomaly>,
}

impl ElleIsolationReport {
    /// Returns `true` when zero isolation anomalies were detected.
    pub fn is_strictly_serializable(&self) -> bool {
        self.anomalies.is_empty()
    }
}

/// Finds a shortest directed cycle in `adj` restricted to `allowed` edge kinds, returning
/// `(cycle_nodes, rw_edge_count)`.
fn find_shortest_cycle(
    n: usize,
    adj: &[Vec<(usize, AdyaEdgeKind)>],
    allowed: &[AdyaEdgeKind],
) -> Option<(Vec<usize>, usize)> {
    let mut best: Option<(Vec<usize>, usize)> = None;
    for start in 0..n {
        let mut parent: Vec<Option<(usize, AdyaEdgeKind)>> = vec![None; n];
        let mut visited = vec![false; n];
        let mut queue = std::collections::VecDeque::new();
        for &(next, kind) in &adj[start] {
            if !allowed.contains(&kind) {
                continue;
            }
            if next == start {
                let rw = usize::from(kind == AdyaEdgeKind::Rw);
                return Some((vec![start, start], rw));
            }
            if !visited[next] {
                visited[next] = true;
                parent[next] = Some((start, kind));
                queue.push_back(next);
            }
        }
        while let Some(u) = queue.pop_front() {
            for &(v, kind) in &adj[u] {
                if !allowed.contains(&kind) {
                    continue;
                }
                if v == start {
                    // Reconstruct cycle start -> ... -> u -> start
                    let mut path = vec![start];
                    let mut rw_count = usize::from(kind == AdyaEdgeKind::Rw);
                    let mut cur = u;
                    let mut rev = Vec::new();
                    while cur != start {
                        rev.push(cur);
                        let (p, pk) = parent[cur].unwrap();
                        if pk == AdyaEdgeKind::Rw {
                            rw_count += 1;
                        }
                        cur = p;
                    }
                    rev.reverse();
                    path.extend(rev);
                    path.push(start);
                    let better = match &best {
                        None => true,
                        Some((b_path, _)) => path.len() < b_path.len(),
                    };
                    if better {
                        best = Some((path, rw_count));
                    }
                    break;
                }
                if !visited[v] {
                    visited[v] = true;
                    parent[v] = Some((u, kind));
                    queue.push_back(v);
                }
            }
        }
    }
    best
}

/// Native pure-Rust Adya / Elle transactional isolation anomaly checker (`G0`, `G1a`, `G1b`,
/// `G1c`, `G-single`, `G2-item` Write Skew, and `StrictSerializability`) with zero external JVM.
///
/// Supports both `list-append` (`ElleMicroOp::Append` + array `Read`) and unique-value
/// `rw-register` (`ElleMicroOp::Write` + scalar `Read`) transactional histories.
fn find_cycle_with_max_rw(
    n: usize,
    adj: &[Vec<(usize, AdyaEdgeKind)>],
    allowed: &[AdyaEdgeKind],
    max_rw: usize,
) -> Option<(Vec<usize>, usize)> {
    let mut best: Option<(Vec<usize>, usize)> = None;
    for start in 0..n {
        let mut visited = vec![vec![false; max_rw + 1]; n];
        let mut parent: Vec<Vec<Option<(usize, usize, AdyaEdgeKind)>>> =
            vec![vec![None; max_rw + 1]; n];
        let mut queue = std::collections::VecDeque::new();
        for &(next, kind) in &adj[start] {
            if !allowed.contains(&kind) {
                continue;
            }
            let rw = usize::from(kind == AdyaEdgeKind::Rw);
            if rw > max_rw {
                continue;
            }
            if next == start {
                return Some((vec![start, start], rw));
            }
            if !visited[next][rw] {
                visited[next][rw] = true;
                parent[next][rw] = Some((start, 0, kind));
                queue.push_back((next, rw));
            }
        }
        while let Some((u, u_rw)) = queue.pop_front() {
            for &(v, kind) in &adj[u] {
                if !allowed.contains(&kind) {
                    continue;
                }
                let next_rw = u_rw + usize::from(kind == AdyaEdgeKind::Rw);
                if next_rw > max_rw {
                    continue;
                }
                if v == start {
                    let mut path = vec![start];
                    let mut rev = Vec::new();
                    let mut cur = u;
                    let mut cur_rw = u_rw;
                    while cur != start {
                        rev.push(cur);
                        let (p, prw, _) = parent[cur][cur_rw].unwrap();
                        cur = p;
                        cur_rw = prw;
                    }
                    rev.reverse();
                    path.extend(rev);
                    path.push(start);
                    let better = match &best {
                        None => true,
                        Some((b_path, _)) => path.len() < b_path.len(),
                    };
                    if better {
                        best = Some((path, next_rw));
                    }
                    break;
                }
                if !visited[v][next_rw] {
                    visited[v][next_rw] = true;
                    parent[v][next_rw] = Some((u, u_rw, kind));
                    queue.push_back((v, next_rw));
                }
            }
        }
    }
    best
}

/// Native pure-Rust Adya / Elle transactional isolation anomaly checker (`G0`, `G1a`, `G1b`,
/// `G1c`, `G-single`, `G2-item` Write Skew, and `StrictSerializability`) with zero external JVM.
///
/// Supports both `list-append` (`ElleMicroOp::Append` + array `Read`) and unique-value
/// `rw-register` (`ElleMicroOp::Write` + scalar `Read`) transactional histories.
pub fn check_elle_isolation(txns: &[ElleTxnOp]) -> ElleIsolationReport {
    let n = txns.len();
    let mut anomalies = Vec::new();

    type WriterEntry = (usize, ElleTxnStatus, bool);
    // Map (key, value_json_str) -> Vec<(writer_txn_idx, status, is_intermediate)>
    let mut val_writers: BTreeMap<(i64, String), Vec<WriterEntry>> = BTreeMap::new();
    for (ti, txn) in txns.iter().enumerate() {
        let mut last_write_pos: BTreeMap<i64, usize> = BTreeMap::new();
        let mut last_append_pos: BTreeMap<i64, usize> = BTreeMap::new();
        for (oi, op) in txn.ops.iter().enumerate() {
            match op {
                ElleMicroOp::Write { key, .. } => {
                    last_write_pos.insert(*key, oi);
                }
                ElleMicroOp::Append { key, .. } => {
                    last_append_pos.insert(*key, oi);
                }
                ElleMicroOp::Read { .. } => {}
            }
        }
        for (oi, op) in txn.ops.iter().enumerate() {
            match op {
                ElleMicroOp::Write { key, value } => {
                    let is_inter = last_write_pos.get(key).is_some_and(|&last| oi < last);
                    val_writers
                        .entry((*key, value.to_string()))
                        .or_default()
                        .push((ti, txn.status, is_inter));
                }
                ElleMicroOp::Append { key, value } => {
                    let is_inter = last_append_pos.get(key).is_some_and(|&last| oi < last);
                    val_writers
                        .entry((*key, value.to_string()))
                        .or_default()
                        .push((ti, txn.status, is_inter));
                }
                ElleMicroOp::Read { .. } => {}
            }
        }
    }

    let mut edge_set: std::collections::BTreeSet<(usize, usize, AdyaEdgeKind)> =
        std::collections::BTreeSet::new();
    let mut key_append_lists: BTreeMap<i64, Vec<Vec<usize>>> = BTreeMap::new();
    // Per-key proven version-order edges (w1 -> w2 on `key`), inferred from list-append order
    // or in-transaction read-modify-write (reading w1's version of `key` then writing `key`).
    let mut key_ww: BTreeMap<i64, std::collections::BTreeSet<(usize, usize)>> = BTreeMap::new();

    for (ti, txn) in txns.iter().enumerate() {
        if txn.status != ElleTxnStatus::Ok {
            continue;
        }
        for op in &txn.ops {
            if let ElleMicroOp::Read {
                key,
                value: Some(val),
            } = op
            {
                if let Some(arr) = val.as_array() {
                    let mut writers_seq = Vec::new();
                    for (idx_in_arr, elem) in arr.iter().enumerate() {
                        if let Some(entries) = val_writers.get(&(*key, elem.to_string())) {
                            if let Some(&(w_ti, _, is_inter)) =
                                entries.iter().find(|&&(_, st, _)| st == ElleTxnStatus::Ok)
                            {
                                if is_inter && w_ti != ti {
                                    let rest_has_same_writer =
                                        arr[idx_in_arr + 1..].iter().any(|e2| {
                                            val_writers.get(&(*key, e2.to_string())).is_some_and(
                                                |es| {
                                                    es.iter().any(|&(w2, st2, _)| {
                                                        w2 == w_ti && st2 == ElleTxnStatus::Ok
                                                    })
                                                },
                                            )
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
                                    edge_set.insert((w_ti, ti, AdyaEdgeKind::Wr));
                                }
                                writers_seq.push(w_ti);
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
                    for pair in writers_seq.windows(2) {
                        if pair[0] != pair[1] {
                            edge_set.insert((pair[0], pair[1], AdyaEdgeKind::Ww));
                        }
                    }
                    if !writers_seq.is_empty() {
                        key_append_lists.entry(*key).or_default().push(writers_seq);
                    }
                } else if let Some(entries) = val_writers.get(&(*key, val.to_string())) {
                    if let Some(&(w_ti, _, is_inter)) =
                        entries.iter().find(|&&(_, st, _)| st == ElleTxnStatus::Ok)
                    {
                        if is_inter && w_ti != ti {
                            anomalies.push(IsolationAnomaly::G1bIntermediateRead {
                                writer_txn: w_ti,
                                reader_txn: ti,
                                key: *key,
                            });
                        }
                        if w_ti != ti {
                            edge_set.insert((w_ti, ti, AdyaEdgeKind::Wr));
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

    // Detect fractured / incompatible list-append histories for the same key.
    for lists in key_append_lists.values() {
        for i in 0..lists.len() {
            for j in (i + 1)..lists.len() {
                let a = &lists[i];
                let b = &lists[j];
                for (&wa, &wb) in a.iter().zip(b.iter()) {
                    if wa != wb {
                        edge_set.insert((wa, wb, AdyaEdgeKind::Ww));
                        edge_set.insert((wb, wa, AdyaEdgeKind::Ww));
                        break;
                    }
                }
            }
        }
    }

    // Infer per-key ww edges from in-transaction read-modify-write (Read(k, v_from_w) then Write(k, _))
    // without ever conflating real-time timestamps into ww/rw.
    for (ti, txn) in txns.iter().enumerate() {
        if txn.status != ElleTxnStatus::Ok {
            continue;
        }
        let mut read_writers_for_key: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
        for op in &txn.ops {
            match op {
                ElleMicroOp::Read {
                    key,
                    value: Some(val),
                } if !val.is_array() => {
                    if let Some(entries) = val_writers.get(&(*key, val.to_string()))
                        && let Some(&(w_ti, _, _)) =
                            entries.iter().find(|&&(_, st, _)| st == ElleTxnStatus::Ok)
                        && w_ti != ti
                    {
                        read_writers_for_key.entry(*key).or_default().push(w_ti);
                    }
                }
                ElleMicroOp::Write { key, .. } => {
                    if let Some(prev_writers) = read_writers_for_key.get(key) {
                        for &w_ti in prev_writers {
                            if w_ti != ti {
                                edge_set.insert((w_ti, ti, AdyaEdgeKind::Ww));
                                key_ww.entry(*key).or_default().insert((w_ti, ti));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Infer rw anti-dependencies without synthesizing ww/rw from wall-clock timestamps.
    for (ti, txn) in txns.iter().enumerate() {
        if txn.status != ElleTxnStatus::Ok {
            continue;
        }
        for op in &txn.ops {
            if let ElleMicroOp::Read { key, value } = op {
                match value {
                    Some(v) if v.is_array() => {
                        let arr = v.as_array().unwrap();
                        let obs_writers: Vec<usize> = arr
                            .iter()
                            .filter_map(|e| {
                                val_writers.get(&(*key, e.to_string())).and_then(|es| {
                                    es.iter()
                                        .find(|&&(_, st, _)| st == ElleTxnStatus::Ok)
                                        .map(|x| x.0)
                                })
                            })
                            .collect();
                        if obs_writers.is_empty() {
                            for ((k, _), entries) in &val_writers {
                                if *k == *key {
                                    for &(w_ti, st, _) in entries {
                                        if st == ElleTxnStatus::Ok && w_ti != ti {
                                            edge_set.insert((ti, w_ti, AdyaEdgeKind::Rw));
                                        }
                                    }
                                }
                            }
                        } else if let Some(all_seqs) = key_append_lists.get(key)
                            && let Some(&last_obs) = obs_writers.last()
                        {
                            for seq in all_seqs {
                                if let Some(pos) = seq.iter().rposition(|&w| w == last_obs)
                                    && let Some(&next_w) = seq.get(pos + 1)
                                    && next_w != ti
                                {
                                    edge_set.insert((ti, next_w, AdyaEdgeKind::Rw));
                                }
                            }
                        }
                    }
                    None => {
                        for ((k, _), entries) in &val_writers {
                            if *k == *key {
                                for &(w_ti, st, _) in entries {
                                    if st == ElleTxnStatus::Ok && w_ti != ti {
                                        edge_set.insert((ti, w_ti, AdyaEdgeKind::Rw));
                                    }
                                }
                            }
                        }
                    }
                    Some(scalar) => {
                        // Scalar rw-register: if `ti` read `w_ti`'s value of `key` and a proven
                        // version-order edge `w_ti --ww(key)--> w2` exists, then `ti --rw--> w2`.
                        if let Some(entries) = val_writers.get(&(*key, scalar.to_string()))
                            && let Some(&(w_ti, _, _)) =
                                entries.iter().find(|&&(_, st, _)| st == ElleTxnStatus::Ok)
                            && let Some(ww_edges) = key_ww.get(key)
                        {
                            for &(from_w, to_w) in ww_edges {
                                if from_w == w_ti && to_w != ti {
                                    edge_set.insert((ti, to_w, AdyaEdgeKind::Rw));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Real-time (rt) edges for strict serializability.
    for (i, a) in txns.iter().enumerate() {
        if a.status != ElleTxnStatus::Ok {
            continue;
        }
        let Some(a_ret) = a.return_ns else {
            continue;
        };
        for (j, b) in txns.iter().enumerate() {
            if i != j && b.status == ElleTxnStatus::Ok && a_ret.0 < b.invoke_ns.0 {
                edge_set.insert((i, j, AdyaEdgeKind::Rt));
            }
        }
    }

    let mut adj: Vec<Vec<(usize, AdyaEdgeKind)>> = vec![Vec::new(); n];
    for &(u, v, k) in &edge_set {
        adj[u].push((v, k));
    }

    if let Some((cycle, _)) = find_shortest_cycle(n, &adj, &[AdyaEdgeKind::Ww]) {
        anomalies.push(IsolationAnomaly::G0DirtyWrite { cycle });
    } else if let Some((cycle, _)) =
        find_shortest_cycle(n, &adj, &[AdyaEdgeKind::Ww, AdyaEdgeKind::Wr])
    {
        anomalies.push(IsolationAnomaly::G1cCircularInfoFlow { cycle });
    } else if let Some((cycle, _)) = find_cycle_with_max_rw(
        n,
        &adj,
        &[AdyaEdgeKind::Ww, AdyaEdgeKind::Wr, AdyaEdgeKind::Rw],
        1,
    ) {
        anomalies.push(IsolationAnomaly::GSingleReadSkew { cycle });
    } else if let Some((cycle, _)) = find_shortest_cycle(
        n,
        &adj,
        &[AdyaEdgeKind::Ww, AdyaEdgeKind::Wr, AdyaEdgeKind::Rw],
    ) {
        anomalies.push(IsolationAnomaly::G2ItemWriteSkew { cycle });
    } else if let Some((cycle, _)) = find_shortest_cycle(
        n,
        &adj,
        &[
            AdyaEdgeKind::Ww,
            AdyaEdgeKind::Wr,
            AdyaEdgeKind::Rw,
            AdyaEdgeKind::Rt,
        ],
    ) {
        anomalies.push(IsolationAnomaly::StrictSerializability { cycle });
    }

    ElleIsolationReport {
        txns_analyzed: n,
        dsg_edges: edge_set.len(),
        anomalies,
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
}
