use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
use std::time::Instant;

use detwasm_runtime::vfs::DetVfs;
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
use super::{STUDIO_CHECKPOINT_BUDGET_BYTES, StudioFrame, StudioNodeMemDiff};

pub(super) enum WorkerCommand {
    Scrub {
        step: u64,
        reply: mpsc::Sender<Result<StudioFrame, String>>,
    },
    Shutdown,
}

pub(super) struct CoreActorTimeline {
    pub(super) cluster: SimCluster<WasmActorNode>,
    pub(super) max_steps: u64,
    pub(super) num_nodes: u32,
    pub(super) checkpoints: BTreeMap<u64, SnapshotId>,
    pub(super) lru_order: VecDeque<u64>,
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
    /// Compiles `wasm_bytes`, seeds the simulation, and caches step-0 and `Revolve`-guided checkpoints.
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

        Ok(Self {
            backend: StudioBackend::CoreActor(Box::new(CoreActorTimeline {
                cluster,
                max_steps,
                num_nodes,
                checkpoints,
                lru_order,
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
        let traced = run_wasip1_bytes_traced(wasm_bytes, cfg, &mut vfs)?;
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
        let timeline = EventTimelineState::from_events(
            events,
            1,
            traced.outcome.vfs_merkle_root.to_hex(),
            first_viol,
        );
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
        let timeline = EventTimelineState::from_events(
            events,
            num_nodes,
            report.final_sockets_merkle.to_hex(),
            first_viol,
        );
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
}

impl CoreActorTimeline {
    fn touch_lru(&mut self, step: u64) {
        if let Some(pos) = self.lru_order.iter().position(|&s| s == step) {
            self.lru_order.remove(pos);
            self.lru_order.push_back(step);
        }
    }

    fn cache_checkpoint(&mut self, step: u64) -> Result<(), DetError> {
        if self.checkpoints.contains_key(&step) {
            self.touch_lru(step);
            return Ok(());
        }
        let stride = self.checkpoint_stride.max(1);
        while self.checkpoints.len() >= self.max_checkpoints {
            // Map Braid exponential-recency indices onto the actual checkpoint stride grid
            // so kept milestones align with `step % checkpoint_stride == 0`.
            let stride_idx = step / stride;
            let keep_set: BTreeSet<u64> =
                braid_recency_keep_steps(stride_idx, self.max_checkpoints)
                    .into_iter()
                    .map(|k| k.saturating_mul(stride))
                    .collect();
            let evict_step = self
                .lru_order
                .iter()
                .copied()
                .find(|&s| s != 0 && !keep_set.contains(&s))
                .or_else(|| self.lru_order.iter().copied().find(|&s| s != 0));
            let Some(victim) = evict_step else {
                break;
            };
            if let Some(pos) = self.lru_order.iter().position(|&s| s == victim) {
                self.lru_order.remove(pos);
            }
            if let Some(evicted_sid) = self.checkpoints.remove(&victim) {
                // Release both Studio's retain pin and the creation ref so pages reclaim immediately.
                self.cluster.snapshots.release(evicted_sid);
                self.cluster.release_snapshot(evicted_sid);
            }
        }
        let (sid, _) = self.cluster.snapshot(None)?;
        self.cluster.snapshots.retain(sid);
        self.checkpoints.insert(step, sid);
        self.lru_order.push_back(step);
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

    fn scrub(&mut self, target_step: u64) -> Result<StudioFrame, DetError> {
        #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
        let t0 = Instant::now();
        let clamped = target_step.min(self.max_steps);

        if clamped < self.cluster.steps_executed {
            if let Some((&ckpt_step, &sid)) = self.checkpoints.range(..=clamped).next_back() {
                self.cluster.restore(sid)?;
                self.touch_lru(ckpt_step);
            }
        } else if clamped > self.cluster.steps_executed
            && let Some((&ckpt_step, &sid)) = self.checkpoints.range(..=clamped).next_back()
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
        let prev_ckpt_sid = self
            .checkpoints
            .range(..cur_step)
            .next_back()
            .or_else(|| self.checkpoints.get_key_value(&0))
            .map(|(_, &sid)| sid);

        // Reuse cached checkpoint snapshot when available; otherwise take a transient snapshot
        // to compute Merkle root + CoW memory diffs and release it immediately (zero leak).
        let (merkle, memory_diffs) = if let Some(&cached_sid) = self.checkpoints.get(&cur_step) {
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
            checkpoints_cached: self.checkpoints.len(),
            scrub_latency_us: t0.elapsed().as_micros() as u64,
            recent_events,
            memory_diffs,
        })
    }
}

impl Drop for CoreActorTimeline {
    fn drop(&mut self) {
        for (_, sid) in std::mem::take(&mut self.checkpoints) {
            self.cluster.snapshots.release(sid);
            self.cluster.release_snapshot(sid);
        }
    }
}

/// Serializes scrub execution and `latest_frame` publication on the single worker thread
/// so concurrent `/api/scrub` handlers can never overwrite newer frames with older ones.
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
            WorkerCommand::Shutdown => break,
        }
    }
}
