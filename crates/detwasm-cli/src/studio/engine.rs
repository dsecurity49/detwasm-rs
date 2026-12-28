use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
use std::time::Instant;

use detwasm_runtime::vfs::{DetVfs, DetVfsSnapshot};
use detwasm_runtime::wasi_core::{
    DetWasiConfig, WasiClusterFault, WasiClusterManifest, WasiVersion, parse_wasi_property_markers,
};
use detwasm_runtime::wasi_p1::run_wasip1_bytes_traced;
use detwasm_runtime::{DetEngineOptions, WasmActorBlueprint, WasmActorNode, run_wasi_manifest};
use detwasm_sim::{ChaosConfig, FaultTapeMode, SimCluster};
use detwasm_snap::{braid_recency_keep_steps, diff_node_snapshots};
use detwasm_types::{DetError, NodeId, PageHash, Seed64, SnapshotId, TraceEntry, trace_kind};

use crate::actor::build_cluster_from_blueprint;
use crate::triage::TriageTraceRow;

use super::http_ws::validate_workspace_path;
use super::is_fault_trace_kind;
use super::{
    STUDIO_CHECKPOINT_BUDGET_BYTES, STUDIO_MAX_BRANCHES, STUDIO_MEM_DIFF_MAX_PAGES, StudioApiError,
    StudioBranchInfo, StudioBranchListResponse, StudioFrame, StudioInjectedFault,
    StudioMemDiffResponse, StudioMemPageDiff, StudioNodeMemDiff, StudioVfsDiffResponse,
};

pub(super) enum WorkerCommand {
    Scrub {
        step: u64,
        reply: mpsc::Sender<Result<StudioFrame, String>>,
    },
    DiffMemory {
        branch_a: u32,
        step_a: u64,
        branch_b: u32,
        step_b: u64,
        node_id: u32,
        reply: mpsc::Sender<Result<StudioMemDiffResponse, StudioApiError>>,
    },
    DiffVfs {
        step_a: u64,
        step_b: u64,
        node_id: u32,
        reply: mpsc::Sender<Result<StudioVfsDiffResponse, StudioApiError>>,
    },
    ListBranches {
        reply: mpsc::Sender<Result<StudioBranchListResponse, StudioApiError>>,
    },
    BranchInject {
        from_branch: u32,
        at_step: u64,
        fault: StudioInjectedFault,
        advance_steps: u64,
        label: Option<String>,
        reply: mpsc::Sender<Result<(StudioBranchInfo, StudioFrame), StudioApiError>>,
    },
    BranchSelect {
        branch_id: u32,
        step: Option<u64>,
        reply: mpsc::Sender<Result<StudioFrame, StudioApiError>>,
    },
    BranchDelete {
        branch_id: u32,
        reply: mpsc::Sender<Result<StudioBranchListResponse, StudioApiError>>,
    },
    Shutdown,
}

pub(super) struct BranchRecord {
    pub(super) id: u32,
    pub(super) parent_id: Option<u32>,
    pub(super) fork_step: u64,
    pub(super) fork_snap_id: SnapshotId,
    pub(super) label: String,
    pub(super) injected_faults: Vec<StudioInjectedFault>,
    pub(super) checkpoints: BTreeMap<u64, SnapshotId>,
    pub(super) lru_order: VecDeque<u64>,
    pub(super) max_step: u64,
}

pub(super) struct CoreActorTimeline {
    pub(super) cluster: SimCluster<WasmActorNode>,
    pub(super) max_steps: u64,
    pub(super) num_nodes: u32,
    pub(super) branches: BTreeMap<u32, BranchRecord>,
    pub(super) active_branch: u32,
    pub(super) next_branch_id: u32,
    pub(super) max_checkpoints: usize,
    pub(super) checkpoint_stride: u64,
}

pub(super) struct EventTimelineState {
    events: Vec<TraceEntry>,
    num_nodes: u32,
    fault_prefix_counts: Vec<usize>,
    violation_prefix_counts: Vec<usize>,
    merkle_prefix: Vec<String>,
    first_violation_at: Option<(usize, String)>,
    final_merkle: String,
    vfs_checkpoints: BTreeMap<(u32, u64), DetVfsSnapshot>,
}

impl EventTimelineState {
    pub(super) fn from_events(
        events: Vec<TraceEntry>,
        num_nodes: u32,
        final_merkle: String,
        first_violation_msg: Option<String>,
    ) -> Self {
        let mut fault_prefix_counts = Vec::with_capacity(events.len() + 1);
        let mut violation_prefix_counts = Vec::with_capacity(events.len() + 1);
        let mut merkle_prefix = Vec::with_capacity(events.len() + 1);
        fault_prefix_counts.push(0);
        violation_prefix_counts.push(0);
        merkle_prefix.push(PageHash::ZERO.to_hex());

        let mut faults = 0usize;
        let mut violations = 0usize;
        let mut first_violation_idx: Option<usize> = None;
        let mut last_merkle = PageHash::ZERO.to_hex();

        for (idx, ev) in events.iter().enumerate() {
            if is_fault_trace_kind(ev.event_kind) {
                faults += 1;
            }
            if ev.event_kind == trace_kind::VIOLATION {
                if first_violation_idx.is_none() {
                    first_violation_idx = Some(idx);
                }
                violations += 1;
            }
            if ev.state_merkle_root != [0u8; 32] {
                last_merkle = PageHash(ev.state_merkle_root).to_hex();
            }
            fault_prefix_counts.push(faults);
            violation_prefix_counts.push(violations);
            merkle_prefix.push(last_merkle.clone());
        }

        let first_violation_at = first_violation_msg.map(|msg| {
            let idx = first_violation_idx.unwrap_or_else(|| events.len().saturating_sub(1));
            (idx, msg)
        });

        Self {
            events,
            num_nodes: num_nodes.max(1),
            fault_prefix_counts,
            violation_prefix_counts,
            merkle_prefix,
            first_violation_at,
            final_merkle,
            vfs_checkpoints: BTreeMap::new(),
        }
    }

    fn scrub(&self, target_step: u64) -> StudioFrame {
        #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
        let t0 = Instant::now();
        let max_steps = self.events.len() as u64;
        let clamped = target_step.min(max_steps);
        let prefix_len = clamped as usize;

        let sim_time_ns = if prefix_len == 0 {
            0
        } else {
            self.events[prefix_len - 1].sim_time_ns
        };
        let merkle_root = if prefix_len == self.events.len() && !self.final_merkle.is_empty() {
            self.final_merkle.clone()
        } else {
            self.merkle_prefix[prefix_len].clone()
        };
        let tail_start = prefix_len.saturating_sub(32);
        let recent_events = self.events[tail_start..prefix_len]
            .iter()
            .map(TriageTraceRow::from_entry)
            .collect();
        let violation_message = self
            .first_violation_at
            .as_ref()
            .and_then(|(idx, msg)| (prefix_len > *idx).then(|| msg.clone()));

        StudioFrame {
            step: clamped,
            max_steps,
            num_nodes: self.num_nodes,
            sim_time_ns,
            merkle_root,
            fault_count: self.fault_prefix_counts[prefix_len],
            violation_count: self.violation_prefix_counts[prefix_len],
            violation_message,
            checkpoints_cached: self.events.len(),
            scrub_latency_us: t0.elapsed().as_micros() as u64,
            recent_events,
            memory_diffs: Vec::new(),
        }
    }
}

pub(super) enum StudioBackend {
    CoreActor(Box<CoreActorTimeline>),
    EventTimeline(EventTimelineState),
}

/// CoW checkpoint-accelerated (Core Actor) and event-level (WASI P1/P2/P3) simulation timeline
/// supporting `< 20 ms` interactive scrubbing.
pub struct StudioTimelineEngine {
    pub(super) backend: StudioBackend,
}

impl StudioTimelineEngine {
    /// Compiles `wasm_bytes`, seeds the simulation, and caches step-0 and uniform-stride + Braid exponential-recency checkpoints.
    pub fn new(
        wasm_bytes: &[u8],
        seed: Seed64,
        num_nodes: u32,
        bug_mode: i32,
        max_steps: u64,
        max_memory_bytes: usize,
    ) -> Result<Self, DetError> {
        Self::new_with_chaos(
            wasm_bytes,
            seed,
            num_nodes,
            bug_mode,
            max_steps,
            max_memory_bytes,
            ChaosConfig::default(),
        )
    }

    /// Constructs a core-actor timeline engine with an explicit [`ChaosConfig`] (e.g. custom scheduler).
    pub fn new_with_chaos(
        wasm_bytes: &[u8],
        seed: Seed64,
        num_nodes: u32,
        bug_mode: i32,
        max_steps: u64,
        max_memory_bytes: usize,
        chaos: ChaosConfig,
    ) -> Result<Self, DetError> {
        let blueprint =
            WasmActorBlueprint::compile(wasm_bytes, &DetEngineOptions::default(), false)?;
        let mut cluster = build_cluster_from_blueprint(
            &blueprint,
            seed,
            num_nodes,
            bug_mode,
            chaos,
            FaultTapeMode::Record,
            max_memory_bytes,
        )?;
        cluster.enable_trace_recording(true);
        let (snap0, _) = cluster.snapshot(None)?;
        cluster.snapshots.retain(snap0);

        // Bound checkpoint slots within STUDIO_CHECKPOINT_BUDGET_BYTES (512 MiB) assuming
        // worst-case ~256 KiB delta per CoW snapshot (capped at 2048 slots).
        let max_checkpoints = (STUDIO_CHECKPOINT_BUDGET_BYTES / (256 * 1024)).clamp(16, 2048);
        let stride_budget = (max_checkpoints.min(32) as u64).max(1);
        let checkpoint_stride = (max_steps.max(1) / stride_budget).max(1).clamp(4, 32);

        let mut checkpoints = BTreeMap::new();
        checkpoints.insert(0, snap0);
        let mut lru_order = VecDeque::new();
        lru_order.push_back(0);
        let mut branches = BTreeMap::new();
        branches.insert(
            0,
            BranchRecord {
                id: 0,
                parent_id: None,
                fork_step: 0,
                fork_snap_id: snap0,
                label: "root".to_string(),
                injected_faults: Vec::new(),
                checkpoints,
                lru_order,
                max_step: max_steps,
            },
        );

        Ok(Self {
            backend: StudioBackend::CoreActor(Box::new(CoreActorTimeline {
                cluster,
                max_steps,
                num_nodes,
                branches,
                active_branch: 0,
                next_branch_id: 1,
                max_checkpoints,
                checkpoint_stride,
            })),
        })
    }

    /// Executes a `wasm32-wasip1` core module deterministically and builds an event-level Studio timeline.
    pub fn from_wasip1(
        wasm_bytes: &[u8],
        seed: Seed64,
        max_memory_bytes: usize,
    ) -> Result<Self, DetError> {
        let cfg = DetWasiConfig {
            seed,
            node_id: NodeId(0),
            max_memory_bytes,
            ..DetWasiConfig::default()
        };
        let mut vfs = DetVfs::new();
        let vfs_snap0 = vfs.snapshot();
        let traced = run_wasip1_bytes_traced(wasm_bytes, cfg, &mut vfs)?;
        let vfs_snap_end = vfs.snapshot();
        let markers = parse_wasi_property_markers(&traced.outcome.stdout, &traced.outcome.stderr);
        let first_viol = markers
            .always_violations
            .first()
            .map(|id| format!("[WASI-P1 always] {id}"))
            .or_else(|| {
                markers
                    .unreachable_hits
                    .first()
                    .map(|id| format!("[WASI-P1 unreachable] {id}"))
            })
            .or_else(|| {
                (traced.outcome.exit_code != 0)
                    .then(|| format!("[WASI-P1 exit] exit_code={}", traced.outcome.exit_code))
            });
        let mut events = traced.trace_entries;
        if traced.outcome.exit_code != 0
            && !events.iter().any(|e| e.event_kind == trace_kind::VIOLATION)
        {
            let seq_id = events.len() as u64;
            events.push(TraceEntry {
                sim_time_ns: traced.outcome.final_time.0,
                seq_id,
                node_id: 0,
                event_kind: trace_kind::VIOLATION,
                flags: traced.outcome.exit_code as u32,
                state_merkle_root: traced.outcome.vfs_merkle_root.0,
                payload_hash: [0u8; 16],
                payload_ref: 0,
            });
        }
        let end_step = events.len() as u64;
        let mut timeline = EventTimelineState::from_events(
            events,
            1,
            traced.outcome.vfs_merkle_root.to_hex(),
            first_viol,
        );
        timeline.vfs_checkpoints.insert((0, 0), vfs_snap0);
        timeline.vfs_checkpoints.insert((0, end_step), vfs_snap_end);
        Ok(Self {
            backend: StudioBackend::EventTimeline(timeline),
        })
    }

    /// Loads a WASI Preview 2 or Preview 3 [`WasiClusterManifest`], confines every referenced
    /// Wasm binary inside `workspace_root`, runs the cluster deterministically, and builds an
    /// event-level timeline for O(1) scrubbing.
    pub fn from_wasi_manifest(
        manifest_path: &Path,
        workspace_root: &Path,
        seed_override: Option<u64>,
        wasi_version_override: Option<&str>,
        mem_limit_override_bytes: Option<usize>,
    ) -> Result<Self, DetError> {
        let safe_manifest = validate_workspace_path(workspace_root, manifest_path)?;
        let base_dir = safe_manifest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(workspace_root);
        let raw = std::fs::read_to_string(&safe_manifest)?;
        let mut spec: WasiClusterManifest = serde_json::from_str(&raw)
            .map_err(|e| DetError::Simulation(format!("parse cluster manifest: {e}")))?;
        if let Some(seed) = seed_override {
            spec.seed = seed;
        }
        if let Some(limit) = mem_limit_override_bytes {
            spec.pool_config
                .get_or_insert_with(Default::default)
                .max_memory_bytes = limit;
        }
        if let Some(ver) = wasi_version_override {
            spec.wasi_version = match ver.trim().to_ascii_lowercase().as_str() {
                "p2" | "2" | "wasip2" => WasiVersion::P2,
                "p3" | "3" | "wasip3" => WasiVersion::P3,
                other => {
                    return Err(DetError::Simulation(format!(
                        "invalid --wasi-version `{other}` (expected p2 or p3)"
                    )));
                }
            };
        }
        // Enforce workspace confinement and bind canonicalized paths on every node and UpgradeNode binary.
        for node in &mut spec.nodes {
            let candidate = if Path::new(&node.component).is_absolute() {
                PathBuf::from(&node.component)
            } else {
                base_dir.join(&node.component)
            };
            let safe_comp = validate_workspace_path(workspace_root, &candidate)?;
            node.component = safe_comp
                .to_str()
                .ok_or_else(|| {
                    DetError::Simulation("canonical component path is not valid UTF-8".to_string())
                })?
                .to_string();
        }
        for fault in &mut spec.faults {
            if let WasiClusterFault::UpgradeNode { new_wasm, .. } = fault {
                let candidate = if Path::new(new_wasm.as_str()).is_absolute() {
                    PathBuf::from(new_wasm.as_str())
                } else {
                    base_dir.join(new_wasm.as_str())
                };
                let safe_upgrade = validate_workspace_path(workspace_root, &candidate)?;
                *new_wasm = safe_upgrade
                    .to_str()
                    .ok_or_else(|| {
                        DetError::Simulation(
                            "canonical upgrade_node path is not valid UTF-8".to_string(),
                        )
                    })?
                    .to_string();
            }
        }
        let num_nodes = u32::try_from(spec.nodes.len()).unwrap_or(1).max(1);
        let report = run_wasi_manifest(base_dir, &spec)?;
        let mut events = report.trace_entries.clone();
        let outcome_msg = |out: &detwasm_runtime::wasi_core::WasiRunOutcome| {
            let m = parse_wasi_property_markers(&out.stdout, &out.stderr);
            if let Some(id) = m.always_violations.first() {
                return Some(format!("[N{} always] {id}", out.node_id.0));
            }
            if let Some(id) = m.unreachable_hits.first() {
                return Some(format!("[N{} unreachable] {id}", out.node_id.0));
            }
            if out.exit_code != 0 {
                return Some(format!(
                    "[N{} exit] exit_code={}",
                    out.node_id.0, out.exit_code
                ));
            }
            None
        };
        // Match the message to the earliest VIOLATION event in sorted trace order.
        let mut first_viol = events
            .iter()
            .find(|ev| ev.event_kind == trace_kind::VIOLATION)
            .and_then(|ev| {
                report
                    .outcomes
                    .iter()
                    .find(|o| o.node_id.0 == u32::from(ev.node_id))
                    .and_then(outcome_msg)
            })
            .or_else(|| report.outcomes.iter().find_map(outcome_msg));
        if first_viol.is_none() {
            if spec.check_kv_linearizability {
                let hist = crate::wasi::parse_kv_history_from_outcomes(&report.outcomes);
                match detwasm_verify::oracle::LinearizabilityOracle::check(
                    &detwasm_verify::oracle::KvRegisterModel,
                    &hist,
                    10_000,
                ) {
                    detwasm_verify::oracle::LinearizabilityResult::Linearizable { .. } => {}
                    detwasm_verify::oracle::LinearizabilityResult::NonLinearizable {
                        reason,
                        ..
                    } => {
                        first_viol = Some(format!("NON-LINEARIZABLE: {reason}"));
                    }
                    detwasm_verify::oracle::LinearizabilityResult::Unknown { reason, .. } => {
                        first_viol = Some(format!("LINEARIZABILITY UNKNOWN: {reason}"));
                    }
                }
            }
            if first_viol.is_none()
                && spec.check_liveness
                && let Some(err) = crate::wasi::evaluate_manifest_liveness(&spec, &report)
            {
                first_viol = Some(err);
            }
            if first_viol.is_some() && !events.iter().any(|e| e.event_kind == trace_kind::VIOLATION)
            {
                let sim_time_ns = events.last().map(|e| e.sim_time_ns).unwrap_or(0);
                let seq_id = events.len() as u64;
                events.push(TraceEntry {
                    sim_time_ns,
                    seq_id,
                    node_id: 0,
                    event_kind: trace_kind::VIOLATION,
                    flags: 0,
                    state_merkle_root: report.final_sockets_merkle.0,
                    payload_hash: [0u8; 16],
                    payload_ref: 0,
                });
            }
        }
        let end_step = events.len() as u64;
        let mut timeline = EventTimelineState::from_events(
            events,
            num_nodes,
            report.final_sockets_merkle.to_hex(),
            first_viol,
        );
        let empty_snap = DetVfs::new().snapshot();
        for (nid, final_snap) in report.final_vfs_snapshots {
            timeline
                .vfs_checkpoints
                .insert((nid.0, 0), empty_snap.clone());
            timeline
                .vfs_checkpoints
                .insert((nid.0, end_step), final_snap);
        }
        Ok(Self {
            backend: StudioBackend::EventTimeline(timeline),
        })
    }

    /// Returns the total number of live snapshots currently retained in the underlying CoW store.
    pub fn live_snapshot_count(&self) -> usize {
        match &self.backend {
            StudioBackend::CoreActor(core) => core.cluster.snapshots.len(),
            StudioBackend::EventTimeline(_) => 0,
        }
    }

    #[cfg(test)]
    pub(super) fn core_actor(&self) -> &CoreActorTimeline {
        match &self.backend {
            StudioBackend::CoreActor(c) => c,
            StudioBackend::EventTimeline(_) => panic!("expected CoreActor backend"),
        }
    }

    #[cfg(test)]
    pub(super) fn core_actor_mut(&mut self) -> &mut CoreActorTimeline {
        match &mut self.backend {
            StudioBackend::CoreActor(c) => c,
            StudioBackend::EventTimeline(_) => panic!("expected CoreActor backend"),
        }
    }

    /// Scrubs the timeline deterministically to `target_step`.
    pub fn scrub(&mut self, target_step: u64) -> Result<StudioFrame, DetError> {
        match &mut self.backend {
            StudioBackend::CoreActor(core) => core.scrub(target_step),
            StudioBackend::EventTimeline(ev) => Ok(ev.scrub(target_step)),
        }
    }

    /// Computes a bounded CoW linear-memory diff between `(branch_a, step_a)` and `(branch_b, step_b)`.
    pub fn diff_memory(
        &mut self,
        branch_a: u32,
        step_a: u64,
        branch_b: u32,
        step_b: u64,
        node_id: u32,
    ) -> Result<StudioMemDiffResponse, StudioApiError> {
        match &mut self.backend {
            StudioBackend::CoreActor(core) => {
                core.diff_memory(branch_a, step_a, branch_b, step_b, node_id)
            }
            StudioBackend::EventTimeline(_) => Err(StudioApiError::not_implemented(
                "linear-memory diff is only available in Core Actor mode",
            )),
        }
    }

    /// Computes a bounded deterministic VFS diff between `step_a` and `step_b` for `node_id`.
    pub fn diff_vfs(
        &self,
        step_a: u64,
        step_b: u64,
        node_id: u32,
    ) -> Result<StudioVfsDiffResponse, StudioApiError> {
        match &self.backend {
            StudioBackend::CoreActor(_) => Err(StudioApiError::not_implemented(
                "VFS diff is only available in WASI P1/P2/P3 modes",
            )),
            StudioBackend::EventTimeline(ev) => ev.diff_vfs(step_a, step_b, node_id),
        }
    }

    /// Lists all live branches in Studio's branch DAG.
    pub fn list_branches(&self) -> Result<StudioBranchListResponse, StudioApiError> {
        match &self.backend {
            StudioBackend::CoreActor(core) => Ok(core.list_branches()),
            StudioBackend::EventTimeline(_) => Err(StudioApiError::not_implemented(
                "interactive branching is only available in Core Actor mode",
            )),
        }
    }

    /// Forks a new branch at `(from_branch, at_step)`, injects `fault`, and advances `advance_steps`.
    pub fn branch_inject(
        &mut self,
        from_branch: u32,
        at_step: u64,
        fault: StudioInjectedFault,
        advance_steps: u64,
        label: Option<String>,
    ) -> Result<(StudioBranchInfo, StudioFrame), StudioApiError> {
        match &mut self.backend {
            StudioBackend::CoreActor(core) => {
                core.branch_inject(from_branch, at_step, fault, advance_steps, label)
            }
            StudioBackend::EventTimeline(_) => Err(StudioApiError::not_implemented(
                "interactive fault injection & branching is only available in Core Actor mode",
            )),
        }
    }

    /// Switches the active branch to `branch_id` and scrubs to `step` (or its fork step).
    pub fn branch_select(
        &mut self,
        branch_id: u32,
        step: Option<u64>,
    ) -> Result<StudioFrame, StudioApiError> {
        match &mut self.backend {
            StudioBackend::CoreActor(core) => core.branch_select(branch_id, step),
            StudioBackend::EventTimeline(_) => Err(StudioApiError::not_implemented(
                "branch selection is only available in Core Actor mode",
            )),
        }
    }

    /// Deletes a non-root leaf branch and releases its retained CoW snapshots.
    pub fn branch_delete(
        &mut self,
        branch_id: u32,
    ) -> Result<StudioBranchListResponse, StudioApiError> {
        match &mut self.backend {
            StudioBackend::CoreActor(core) => core.branch_delete(branch_id),
            StudioBackend::EventTimeline(_) => Err(StudioApiError::not_implemented(
                "branch deletion is only available in Core Actor mode",
            )),
        }
    }
}

impl EventTimelineState {
    fn nearest_vfs_snapshot(&self, node_id: u32, step: u64) -> Option<(u64, &DetVfsSnapshot)> {
        self.vfs_checkpoints
            .range((node_id, 0)..=(node_id, step))
            .next_back()
            .or_else(|| {
                self.vfs_checkpoints
                    .range((node_id, 0)..=(node_id, u64::MAX))
                    .next()
            })
            .map(|(&(_, s), snap)| (s, snap))
    }

    fn diff_vfs(
        &self,
        step_a: u64,
        step_b: u64,
        node_id: u32,
    ) -> Result<StudioVfsDiffResponse, StudioApiError> {
        let Some((sa, snap_a)) = self.nearest_vfs_snapshot(node_id, step_a) else {
            return Err(StudioApiError::not_found(format!(
                "no VFS snapshot captured for node {node_id}"
            )));
        };
        let Some((sb, snap_b)) = self.nearest_vfs_snapshot(node_id, step_b) else {
            return Err(StudioApiError::not_found(format!(
                "no VFS snapshot captured for node {node_id}"
            )));
        };
        Ok(StudioVfsDiffResponse {
            step_a: sa,
            step_b: sb,
            node_id,
            diff: snap_a.diff(snap_b),
        })
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

impl CoreActorTimeline {
    fn active_branch_record_mut(&mut self) -> &mut BranchRecord {
        let id = self.active_branch;
        self.branches
            .get_mut(&id)
            .expect("active branch always exists")
    }

    fn total_cached_checkpoints(&self) -> usize {
        self.branches.values().map(|b| b.checkpoints.len()).sum()
    }

    fn touch_lru(&mut self, step: u64) {
        let br = self.active_branch_record_mut();
        if let Some(pos) = br.lru_order.iter().position(|&s| s == step) {
            br.lru_order.remove(pos);
            br.lru_order.push_back(step);
        }
    }

    fn cache_checkpoint(&mut self, step: u64) -> Result<(), DetError> {
        let branch_id = self.active_branch;
        if self.branches[&branch_id].checkpoints.contains_key(&step) {
            self.touch_lru(step);
            return Ok(());
        }
        let stride = self.checkpoint_stride.max(1);
        let pinned_fork_step = self.branches[&branch_id].fork_step;
        let per_branch_cap = (self.max_checkpoints / self.branches.len().max(1)).max(8);
        while self.branches[&branch_id].checkpoints.len() >= per_branch_cap {
            let stride_idx = step / stride;
            let keep_set: BTreeSet<u64> = braid_recency_keep_steps(stride_idx, per_branch_cap)
                .into_iter()
                .map(|k| k.saturating_mul(stride))
                .collect();
            let br = self.branches.get_mut(&branch_id).unwrap();
            let evict_step = br
                .lru_order
                .iter()
                .copied()
                .find(|&s| s != 0 && s != pinned_fork_step && !keep_set.contains(&s))
                .or_else(|| {
                    br.lru_order
                        .iter()
                        .copied()
                        .find(|&s| s != 0 && s != pinned_fork_step)
                });
            let Some(victim) = evict_step else {
                break;
            };
            if let Some(pos) = br.lru_order.iter().position(|&s| s == victim) {
                br.lru_order.remove(pos);
            }
            if let Some(evicted_sid) = br.checkpoints.remove(&victim) {
                self.cluster.snapshots.release(evicted_sid);
                self.cluster.release_snapshot(evicted_sid);
            }
        }
        let (sid, _) = self.cluster.snapshot(None)?;
        self.cluster.snapshots.retain(sid);
        let br = self.branches.get_mut(&branch_id).unwrap();
        br.checkpoints.insert(step, sid);
        br.lru_order.push_back(step);
        Ok(())
    }

    fn compute_memory_diffs(
        &self,
        base_sid: SnapshotId,
        cur_sid: SnapshotId,
    ) -> Vec<StudioNodeMemDiff> {
        if base_sid == cur_sid {
            return Vec::new();
        }
        let (Some(snap_a), Some(snap_b)) = (
            self.cluster.snapshots.get(base_sid),
            self.cluster.snapshots.get(cur_sid),
        ) else {
            return Vec::new();
        };
        let mut diffs = Vec::new();
        for (na, nb) in snap_a.nodes.iter().zip(snap_b.nodes.iter()) {
            let d = diff_node_snapshots(na, nb, 4);
            if d.total_differing_pages > 0 || !d.global_diffs.is_empty() {
                diffs.push(StudioNodeMemDiff {
                    node_id: d.node_id.0,
                    differing_pages: d.total_differing_pages,
                    first_diff_offset: d.memory_diffs.first().map(|p| p.byte_offset),
                    global_diffs: d.global_diffs.len(),
                });
            }
        }
        diffs
    }

    fn scrub_branch_to_snapshot(
        &mut self,
        branch_id: u32,
        target_step: u64,
    ) -> Result<(SnapshotId, bool), StudioApiError> {
        let Some(br) = self.branches.get(&branch_id) else {
            return Err(StudioApiError::not_found(format!(
                "branch {branch_id} not found"
            )));
        };
        let clamped = target_step.clamp(br.fork_step, self.max_steps);
        if let Some(&sid) = br.checkpoints.get(&clamped) {
            return Ok((sid, false));
        }
        let prev_active = self.active_branch;
        self.active_branch = branch_id;
        let restore_sid = self.branches[&branch_id]
            .checkpoints
            .range(..=clamped)
            .next_back()
            .map(|(_, &sid)| sid)
            .unwrap_or(self.branches[&branch_id].fork_snap_id);
        self.cluster
            .restore(restore_sid)
            .map_err(|e| StudioApiError::internal(e.to_string()))?;
        while self.cluster.steps_executed < clamped {
            if !self
                .cluster
                .step_once()
                .map_err(|e| StudioApiError::internal(e.to_string()))?
            {
                break;
            }
        }
        let (tmp_sid, _) = self
            .cluster
            .snapshot(None)
            .map_err(|e| StudioApiError::internal(e.to_string()))?;
        self.active_branch = prev_active;
        Ok((tmp_sid, true))
    }

    fn diff_memory(
        &mut self,
        branch_a: u32,
        step_a: u64,
        branch_b: u32,
        step_b: u64,
        node_id: u32,
    ) -> Result<StudioMemDiffResponse, StudioApiError> {
        if node_id >= self.num_nodes {
            return Err(StudioApiError::bad_request(format!(
                "node_id {node_id} out of range (cluster has {} nodes)",
                self.num_nodes
            )));
        }
        let (sid_a, release_a) = self.scrub_branch_to_snapshot(branch_a, step_a)?;
        let (sid_b, release_b) = self.scrub_branch_to_snapshot(branch_b, step_b)?;

        let result = (|| {
            let (Some(snap_a), Some(snap_b)) = (
                self.cluster.snapshots.get(sid_a),
                self.cluster.snapshots.get(sid_b),
            ) else {
                return Err(StudioApiError::internal("missing snapshot for memory diff"));
            };
            let (Some(na), Some(nb)) = (
                snap_a.nodes.get(node_id as usize),
                snap_b.nodes.get(node_id as usize),
            ) else {
                return Err(StudioApiError::not_found(format!(
                    "node {node_id} not present in snapshot"
                )));
            };
            let d = diff_node_snapshots(na, nb, STUDIO_MEM_DIFF_MAX_PAGES);
            let pages: Vec<StudioMemPageDiff> = d
                .memory_diffs
                .into_iter()
                .take(STUDIO_MEM_DIFF_MAX_PAGES)
                .map(|m| StudioMemPageDiff {
                    page_index: m.byte_offset / 4096,
                    byte_offset: (m.byte_offset / 4096) * 4096,
                    first_diff_offset: m.byte_offset,
                    diff_len: m.left.len().max(m.right.len()),
                    before_hex: encode_hex_lower(&m.left),
                    after_hex: encode_hex_lower(&m.right),
                })
                .collect();
            let truncated = d.total_differing_pages > pages.len();
            Ok(StudioMemDiffResponse {
                branch_a,
                step_a,
                branch_b,
                step_b,
                node_id,
                total_differing_pages: d.total_differing_pages,
                truncated,
                pages,
                global_diffs: d.global_diffs.len(),
            })
        })();

        if release_a {
            self.cluster.release_snapshot(sid_a);
        }
        if release_b {
            self.cluster.release_snapshot(sid_b);
        }
        result
    }

    fn branch_info(&self, br: &BranchRecord) -> StudioBranchInfo {
        StudioBranchInfo {
            id: br.id,
            parent_id: br.parent_id,
            fork_step: br.fork_step,
            label: br.label.clone(),
            injected_faults: br.injected_faults.clone(),
            max_step: br.max_step,
            active: br.id == self.active_branch,
        }
    }

    fn list_branches(&self) -> StudioBranchListResponse {
        StudioBranchListResponse {
            active_branch: self.active_branch,
            branches: self
                .branches
                .values()
                .map(|b| self.branch_info(b))
                .collect(),
        }
    }

    fn branch_inject(
        &mut self,
        from_branch: u32,
        at_step: u64,
        fault: StudioInjectedFault,
        advance_steps: u64,
        label: Option<String>,
    ) -> Result<(StudioBranchInfo, StudioFrame), StudioApiError> {
        if self.branches.len() >= STUDIO_MAX_BRANCHES {
            return Err(StudioApiError::conflict(format!(
                "maximum branch limit ({STUDIO_MAX_BRANCHES}) reached"
            )));
        }
        if !self.branches.contains_key(&from_branch) {
            return Err(StudioApiError::not_found(format!(
                "parent branch {from_branch} not found"
            )));
        }
        match &fault {
            StudioInjectedFault::IsolateNode { node_id }
            | StudioInjectedFault::CrashNode { node_id, .. } => {
                if *node_id >= self.num_nodes {
                    return Err(StudioApiError::bad_request(format!(
                        "node_id {node_id} out of range (cluster has {} nodes)",
                        self.num_nodes
                    )));
                }
            }
            StudioInjectedFault::HealAllPartitions => {}
        }

        self.active_branch = from_branch;
        let _ = self
            .scrub(at_step)
            .map_err(|e| StudioApiError::internal(e.to_string()))?;
        let actual_fork_step = self.cluster.steps_executed;

        match &fault {
            StudioInjectedFault::IsolateNode { node_id } => {
                self.cluster.isolate_node_now(NodeId(*node_id));
            }
            StudioInjectedFault::HealAllPartitions => {
                self.cluster.heal_all_partitions_now();
            }
            StudioInjectedFault::CrashNode {
                node_id,
                restart_delay_ms,
            } => {
                self.cluster
                    .schedule_crash_now(NodeId(*node_id), *restart_delay_ms);
            }
        }

        let (fork_snap_id, _) = self
            .cluster
            .snapshot(None)
            .map_err(|e| StudioApiError::internal(e.to_string()))?;
        self.cluster.snapshots.retain(fork_snap_id);

        let new_id = self.next_branch_id;
        self.next_branch_id = self.next_branch_id.saturating_add(1);
        let default_label = match &fault {
            StudioInjectedFault::IsolateNode { node_id } => {
                format!("b{new_id}: isolate N{node_id} @s{actual_fork_step}")
            }
            StudioInjectedFault::HealAllPartitions => {
                format!("b{new_id}: heal all @s{actual_fork_step}")
            }
            StudioInjectedFault::CrashNode { node_id, .. } => {
                format!("b{new_id}: crash N{node_id} @s{actual_fork_step}")
            }
        };
        let mut checkpoints = BTreeMap::new();
        checkpoints.insert(actual_fork_step, fork_snap_id);
        let mut lru_order = VecDeque::new();
        lru_order.push_back(actual_fork_step);

        self.branches.insert(
            new_id,
            BranchRecord {
                id: new_id,
                parent_id: Some(from_branch),
                fork_step: actual_fork_step,
                fork_snap_id,
                label: label.unwrap_or(default_label),
                injected_faults: vec![fault],
                checkpoints,
                lru_order,
                max_step: self.max_steps,
            },
        );
        self.active_branch = new_id;

        let target = actual_fork_step
            .saturating_add(advance_steps)
            .min(self.max_steps);
        let frame = self
            .scrub(target)
            .map_err(|e| StudioApiError::internal(e.to_string()))?;
        let info = self.branch_info(&self.branches[&new_id]);
        Ok((info, frame))
    }

    fn branch_select(
        &mut self,
        branch_id: u32,
        step: Option<u64>,
    ) -> Result<StudioFrame, StudioApiError> {
        let Some(br) = self.branches.get(&branch_id) else {
            return Err(StudioApiError::not_found(format!(
                "branch {branch_id} not found"
            )));
        };
        let target_step = step.unwrap_or(br.fork_step).max(br.fork_step);
        let restore_sid = br
            .checkpoints
            .range(..=target_step)
            .next_back()
            .map(|(_, &sid)| sid)
            .unwrap_or(br.fork_snap_id);
        self.active_branch = branch_id;
        self.cluster
            .restore(restore_sid)
            .map_err(|e| StudioApiError::internal(e.to_string()))?;
        self.scrub(target_step)
            .map_err(|e| StudioApiError::internal(e.to_string()))
    }

    fn branch_delete(
        &mut self,
        branch_id: u32,
    ) -> Result<StudioBranchListResponse, StudioApiError> {
        if branch_id == 0 {
            return Err(StudioApiError::conflict("cannot delete root branch 0"));
        }
        if !self.branches.contains_key(&branch_id) {
            return Err(StudioApiError::not_found(format!(
                "branch {branch_id} not found"
            )));
        }
        let has_children = self
            .branches
            .values()
            .any(|b| b.parent_id == Some(branch_id));
        if has_children {
            return Err(StudioApiError::conflict(format!(
                "cannot delete branch {branch_id} while child branches exist"
            )));
        }
        if let Some(removed) = self.branches.remove(&branch_id) {
            for (_, sid) in removed.checkpoints {
                self.cluster.snapshots.release(sid);
                self.cluster.release_snapshot(sid);
            }
        }
        if self.active_branch == branch_id {
            self.active_branch = 0;
            let root_sid = self.branches[&0].fork_snap_id;
            let _ = self.cluster.restore(root_sid);
        }
        Ok(self.list_branches())
    }

    fn scrub(&mut self, target_step: u64) -> Result<StudioFrame, DetError> {
        #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
        let t0 = Instant::now();
        let branch_id = self.active_branch;
        let fork_step = self.branches[&branch_id].fork_step;
        let clamped = target_step.clamp(fork_step, self.max_steps);

        if clamped < self.cluster.steps_executed {
            if let Some((&ckpt_step, &sid)) = self.branches[&branch_id]
                .checkpoints
                .range(..=clamped)
                .next_back()
            {
                self.cluster.restore(sid)?;
                self.touch_lru(ckpt_step);
            }
        } else if clamped > self.cluster.steps_executed
            && let Some((&ckpt_step, &sid)) = self.branches[&branch_id]
                .checkpoints
                .range(..=clamped)
                .next_back()
            && ckpt_step > self.cluster.steps_executed
        {
            self.cluster.restore(sid)?;
            self.touch_lru(ckpt_step);
        }

        while self.cluster.steps_executed < clamped {
            if !self.cluster.step_once()? {
                break;
            }
            if self
                .cluster
                .steps_executed
                .is_multiple_of(self.checkpoint_stride)
            {
                self.cache_checkpoint(self.cluster.steps_executed)?;
            }
        }

        let cur_step = self.cluster.steps_executed;
        let prev_ckpt_sid = self.branches[&branch_id]
            .checkpoints
            .range(..cur_step)
            .next_back()
            .or_else(|| {
                self.branches[&branch_id]
                    .checkpoints
                    .get_key_value(&fork_step)
            })
            .map(|(_, &sid)| sid);

        let (merkle, memory_diffs) =
            if let Some(&cached_sid) = self.branches[&branch_id].checkpoints.get(&cur_step) {
                self.touch_lru(cur_step);
                let h = self
                    .cluster
                    .snapshots
                    .get(cached_sid)
                    .map(|s| s.cluster_hash.to_hex())
                    .unwrap_or_default();
                let diffs = prev_ckpt_sid
                    .map(|base| self.compute_memory_diffs(base, cached_sid))
                    .unwrap_or_default();
                (h, diffs)
            } else if let Ok((tmp_sid, _)) = self.cluster.snapshot(None) {
                let h = self
                    .cluster
                    .snapshots
                    .get(tmp_sid)
                    .map(|s| s.cluster_hash.to_hex())
                    .unwrap_or_default();
                let diffs = prev_ckpt_sid
                    .map(|base| self.compute_memory_diffs(base, tmp_sid))
                    .unwrap_or_default();
                self.cluster.release_snapshot(tmp_sid);
                (h, diffs)
            } else {
                (String::new(), Vec::new())
            };

        let tail_start = self.cluster.trace_entries.len().saturating_sub(32);
        let recent_events = self.cluster.trace_entries[tail_start..]
            .iter()
            .map(TriageTraceRow::from_entry)
            .collect();

        Ok(StudioFrame {
            step: cur_step,
            max_steps: self.max_steps,
            num_nodes: self.num_nodes,
            sim_time_ns: self.cluster.now.0,
            merkle_root: merkle,
            fault_count: self.cluster.recorded_faults.len(),
            violation_count: self.cluster.violations.len(),
            violation_message: self
                .cluster
                .violations
                .first()
                .map(|v| format!("[{}] {}", v.kind, v.message)),
            checkpoints_cached: self.total_cached_checkpoints(),
            scrub_latency_us: t0.elapsed().as_micros() as u64,
            recent_events,
            memory_diffs,
        })
    }
}

impl Drop for CoreActorTimeline {
    fn drop(&mut self) {
        for (_, br) in std::mem::take(&mut self.branches) {
            for (_, sid) in br.checkpoints {
                self.cluster.snapshots.release(sid);
                self.cluster.release_snapshot(sid);
            }
        }
    }
}

/// Serializes scrub, diff, and branching commands on the single worker thread so concurrent
/// HTTP handlers never race on simulation state or overwrite newer frames with older ones.
pub(super) fn run_studio_worker(
    mut engine: StudioTimelineEngine,
    worker_rx: mpsc::Receiver<WorkerCommand>,
    latest_frame: Arc<Mutex<StudioFrame>>,
) {
    while let Ok(cmd) = worker_rx.recv() {
        match cmd {
            WorkerCommand::Scrub { step, reply } => {
                let res = engine.scrub(step).map_err(|e| e.to_string());
                if let Ok(ref frame) = res {
                    *latest_frame.lock().unwrap_or_else(|e| e.into_inner()) = frame.clone();
                }
                let _ = reply.send(res);
            }
            WorkerCommand::DiffMemory {
                branch_a,
                step_a,
                branch_b,
                step_b,
                node_id,
                reply,
            } => {
                let _ = reply.send(engine.diff_memory(branch_a, step_a, branch_b, step_b, node_id));
            }
            WorkerCommand::DiffVfs {
                step_a,
                step_b,
                node_id,
                reply,
            } => {
                let _ = reply.send(engine.diff_vfs(step_a, step_b, node_id));
            }
            WorkerCommand::ListBranches { reply } => {
                let _ = reply.send(engine.list_branches());
            }
            WorkerCommand::BranchInject {
                from_branch,
                at_step,
                fault,
                advance_steps,
                label,
                reply,
            } => {
                let res = engine.branch_inject(from_branch, at_step, fault, advance_steps, label);
                if let Ok((_, ref frame)) = res {
                    *latest_frame.lock().unwrap_or_else(|e| e.into_inner()) = frame.clone();
                }
                let _ = reply.send(res);
            }
            WorkerCommand::BranchSelect {
                branch_id,
                step,
                reply,
            } => {
                let res = engine.branch_select(branch_id, step);
                if let Ok(ref frame) = res {
                    *latest_frame.lock().unwrap_or_else(|e| e.into_inner()) = frame.clone();
                }
                let _ = reply.send(res);
            }
            WorkerCommand::BranchDelete { branch_id, reply } => {
                let _ = reply.send(engine.branch_delete(branch_id));
            }
            WorkerCommand::Shutdown => break,
        }
    }
}
