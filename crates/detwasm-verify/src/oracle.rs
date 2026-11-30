#![deny(clippy::disallowed_types)]

//! Verification oracles:
//! - Porcupine-style `LinearizabilityOracle` for concurrent histories (completed + in-flight ops).
//! - Bounded virtual-time `EventuallyOracle` with `pause_during_active_faults`.

use std::collections::{BTreeMap, BTreeSet};

use detwasm_types::SimTimeNs;
use serde::{Deserialize, Serialize};

/// Pure sequential specification for a linearizable service (Porcupine-style model).
pub trait LinearizabilityModel {
    type State: Clone + Ord;
    type Input: Clone;
    type Output: Clone;

    fn init(&self) -> Self::State;

    /// If `output` is a valid sequential result of applying `input` to `state`,
    /// return `Some(next_state)`; otherwise return `None`.
    fn step(
        &self,
        state: &Self::State,
        input: &Self::Input,
        output: &Self::Output,
    ) -> Option<Self::State>;
}

/// A single client operation interval in a concurrent history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryOp<I, O> {
    pub id: usize,
    pub client: u32,
    pub invoke_ns: SimTimeNs,
    /// `None` represents an in-flight / crashed operation whose effect may or may not have linearized.
    pub return_ns: Option<SimTimeNs>,
    pub input: I,
    pub output: Option<O>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinearizabilityResult {
    Linearizable {
        order: Vec<usize>,
    },
    NonLinearizable {
        max_prefix_len: usize,
        reason: String,
    },
}

/// Porcupine-style interval-based linearizability checker with `BTreeSet` state memoization.
///
/// Uses deterministic `BTreeSet` (zero `HashSet`) to memoize `(linearized_mask, model_state)`
/// states so concurrent histories with overlapping intervals are checked without exponential blowup.
pub struct LinearizabilityOracle;

impl LinearizabilityOracle {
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
            if op.return_ns.is_some() {
                completed_indices.push(i);
            }
        }
        let mut linearized = vec![false; n];
        let mut visited: BTreeSet<(Vec<bool>, M::State)> = BTreeSet::new();
        let mut order = Vec::with_capacity(n);
        let mut best_depth = 0usize;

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
        ) {
            LinearizabilityResult::Linearizable { order }
        } else {
            let reason = if visited.len() >= max_states {
                format!(
                    "search budget exhausted ({max_states} states, longest valid prefix {best_depth}/{})",
                    completed_indices.len()
                )
            } else {
                format!(
                    "no valid linearization exists (longest valid prefix {best_depth}/{} completed ops)",
                    completed_indices.len()
                )
            };
            LinearizabilityResult::NonLinearizable {
                max_prefix_len: best_depth,
                reason,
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
    ) -> bool {
        // Done when every completed operation has been linearized.
        if completed_indices.iter().all(|&idx| linearized[idx]) {
            return true;
        }
        if visited.len() >= max_states {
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
            let Some(ref out) = op.output else {
                // In-flight op with unknown output cannot be stepped unless it has an observed output.
                continue;
            };
            if let Some(next_state) = model.step(state, &op.input, out) {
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

/// Reference linearizability model for a multi-key read/write/CAS key-value store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KvInput {
    Get {
        key: i32,
    },
    Put {
        key: i32,
        val: i32,
    },
    Cas {
        key: i32,
        expected: Option<i32>,
        new_val: i32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum KvOutput {
    Value(Option<i32>),
    Ack,
    CasResult { swapped: bool, prev: Option<i32> },
}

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
}

/// Bounded virtual-time liveness violation emitted by `EventuallyOracle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LivenessViolation {
    pub property: String,
    pub bound_ns: u64,
    pub healthy_elapsed_ns: u64,
    pub detected_at: SimTimeNs,
}

/// Bounded virtual-time `eventually` liveness oracle with `pause_during_active_faults`.
///
/// Tracks accumulated healthy virtual time since the condition became false; pauses the
/// countdown while network partitions or node crashes are active so liveness checks only
/// fail when a healed cluster genuinely fails to converge within `bound_ns`.
#[derive(Debug, Clone)]
pub struct EventuallyOracle {
    pub name: String,
    pub bound_ns: u64,
    pub pause_during_active_faults: bool,
    last_observed: Option<SimTimeNs>,
    healthy_unmet_ns: u64,
}

impl EventuallyOracle {
    pub fn new(name: impl Into<String>, bound_ms: u64, pause_during_active_faults: bool) -> Self {
        Self {
            name: name.into(),
            bound_ns: bound_ms.saturating_mul(1_000_000),
            pause_during_active_faults,
            last_observed: None,
            healthy_unmet_ns: 0,
        }
    }

    /// Observe whether the liveness predicate holds at virtual time `now`.
    pub fn observe(
        &mut self,
        now: SimTimeNs,
        condition_met: bool,
        fault_active: bool,
    ) -> Option<LivenessViolation> {
        let delta = match self.last_observed {
            Some(prev) => now.0.saturating_sub(prev.0),
            None => 0,
        };
        self.last_observed = Some(now);

        if condition_met {
            self.healthy_unmet_ns = 0;
            return None;
        }

        if !self.pause_during_active_faults || !fault_active {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn porcupine_accepts_concurrent_linearizable_kv_history_and_rejects_stale_read() {
        // Concurrent Put(k=1, 10) [0..20ms] and Put(k=1, 20) [5..25ms], followed by Get(k=1)->10 [30..40ms]:
        // Linearizable by ordering Put(20) before Put(10)!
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
            LinearizabilityResult::NonLinearizable { reason, .. } => {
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
    fn eventually_oracle_pauses_during_faults_and_fires_after_healthy_bound() {
        let mut oracle = EventuallyOracle::new("leader_elected", 500, true);
        assert!(oracle
            .observe(SimTimeNs::from_ms(0), false, false)
            .is_none());
        // 2000ms under active partition -> paused, must NOT violate.
        assert!(oracle
            .observe(SimTimeNs::from_ms(2000), false, true)
            .is_none());
        // 400ms healthy -> still within 500ms bound.
        assert!(oracle
            .observe(SimTimeNs::from_ms(2400), false, false)
            .is_none());
        // +200ms healthy (total 600ms > 500ms) -> violation!
        let v = oracle
            .observe(SimTimeNs::from_ms(2600), false, false)
            .expect("must detect liveness violation after healthy bound");
        assert_eq!(v.property, "leader_elected");
        assert_eq!(v.healthy_elapsed_ns, 600_000_000);
    }
}
