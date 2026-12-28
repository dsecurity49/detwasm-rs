use detwasm_types::SimTimeNs;
use serde::{Deserialize, Serialize};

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
    first_violation: Option<LivenessViolation>,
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
            first_violation: None,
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
        let mut early_viol = None;
        if fault_active {
            // A fault-free healing tail requires no active faults regardless of `pause_during_active_faults`.
            self.healthy_tail_start = None;
            self.last_false_in_tail = None;
            self.last_true_in_tail = None;
            if matches!(self.property, LivenessProperty::EventuallyAlways { .. })
                && self.config.pause_during_active_faults
            {
                self.inner.healthy_unmet_ns = 0;
            }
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
        let viol = early_viol.or(inner_viol);
        if self.first_violation.is_none()
            && let Some(ref v) = viol
        {
            self.first_violation = Some(v.clone());
        }
        viol
    }

    /// Finalizes verification with a 3-state [`LivenessVerdict`] distinguishing a proven pass
    /// (`Satisfied`), a concrete violation (`Violated`), and an insufficient fault-free tail
    /// (`Inconclusive`).
    pub fn finalize_verdict(&self, end_time: SimTimeNs) -> LivenessVerdict {
        if let Some(ref v) = self.first_violation {
            return LivenessVerdict::Violated(v.clone());
        }
        let Some(tail_start) = self.healthy_tail_start else {
            return LivenessVerdict::Inconclusive {
                healthy_observed_ns: 0,
                required_ns: self.config.healing_tail_ns,
            };
        };
        let tail_dur = end_time.0.saturating_sub(tail_start.0);
        if tail_dur < self.config.healing_tail_ns {
            return LivenessVerdict::Inconclusive {
                healthy_observed_ns: tail_dur,
                required_ns: self.config.healing_tail_ns,
            };
        }
        match &self.property {
            LivenessProperty::EventuallyAlways { name } => {
                let unstable = !self.last_condition
                    || self.last_false_in_tail.is_some_and(|t| {
                        t.0.saturating_sub(tail_start.0) > self.config.convergence_bound_ns
                    });
                if unstable {
                    LivenessVerdict::Violated(LivenessViolation {
                        property: name.clone(),
                        bound_ns: self.config.convergence_bound_ns,
                        healthy_elapsed_ns: tail_dur,
                        detected_at: end_time,
                    })
                } else {
                    LivenessVerdict::Satisfied
                }
            }
            LivenessProperty::AlwaysEventually { name } => {
                let since_last_true = self
                    .last_true_in_tail
                    .map_or(tail_dur, |t| end_time.0.saturating_sub(t.0));
                if since_last_true > self.config.convergence_bound_ns {
                    LivenessVerdict::Violated(LivenessViolation {
                        property: name.clone(),
                        bound_ns: self.config.convergence_bound_ns,
                        healthy_elapsed_ns: since_last_true,
                        detected_at: end_time,
                    })
                } else {
                    LivenessVerdict::Satisfied
                }
            }
        }
    }

    /// Finalizes verification at the end of the simulation's fault-free healing tail.
    ///
    /// Returns `Some(LivenessViolation)` only when [`Self::finalize_verdict`] is
    /// [`LivenessVerdict::Violated`]. Use [`Self::finalize_verdict`] to distinguish a proven
    /// pass from an inconclusive short healing tail.
    #[deprecated(
        note = "use finalize_verdict() so LivenessVerdict::Inconclusive is not treated as a silent pass"
    )]
    pub fn finalize(&self, end_time: SimTimeNs) -> Option<LivenessViolation> {
        match self.finalize_verdict(end_time) {
            LivenessVerdict::Violated(v) => Some(v),
            LivenessVerdict::Satisfied | LivenessVerdict::Inconclusive { .. } => None,
        }
    }
}

/// Three-state verdict returned by [`FairRecoveryLivenessOracle::finalize_verdict`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LivenessVerdict {
    /// Fault-free healing tail met `healing_tail_ns` and satisfied the liveness property.
    Satisfied,
    /// Fault-free healing tail violated the liveness property.
    Violated(LivenessViolation),
    /// Observed fault-free healing tail was shorter than `healing_tail_ns` (neither pass nor fail).
    Inconclusive {
        /// Observed fault-free tail duration in nanoseconds (`0` if still faulted).
        healthy_observed_ns: u64,
        /// Minimum fault-free tail required by `FairRecoveryLivenessConfig::healing_tail_ns`.
        required_ns: u64,
    },
}
