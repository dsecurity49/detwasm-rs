#![deny(clippy::disallowed_types)]
//! WASI Preview 1/2/3 CLI commands (`wasip1`, `wasip2`, `wasip3`, `cluster`, `pathfinder`).

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
use std::time::Instant;

use detwasm_runtime::run_wasi_manifest;
use detwasm_runtime::sockets::{DetSocketHub, SwizzleClogConfig};
use detwasm_runtime::vfs::{DetVfs, PersistenceProfile};
use detwasm_runtime::wasi_core::{
    DetWasiConfig, WasiVersion, parse_wasi_property_markers, sort_cluster_faults,
    synthesize_fuzz_faults,
};
use detwasm_runtime::wasi_p1::run_wasip1_bytes;
use detwasm_runtime::wasi_p2::{
    DetWasiP2Config, WasiClusterManifest, run_wasip2_bytes, run_wasip2_pathfinder_with_mem_limit,
};
use detwasm_runtime::wasi_p3::run_wasip3_bytes;
use detwasm_types::{DetError, NodeId, PageHash, Seed64, SimTimeNs};
use detwasm_verify::oracle::{
    ElleMicroOp, ElleTxnOp, ElleTxnStatus, FairRecoveryLivenessConfig, FairRecoveryLivenessOracle,
    HistoryOp, KvInput, KvOutput, KvRegisterModel, LinearizabilityOracle, LinearizabilityResult,
    LivenessProperty, check_elle_isolation, export_elle_history_json, kv_history_to_elle_txns,
};
use detwasm_verify::perfetto::export_perfetto_pftrace;
use detwasm_verify::report::{HtmlReportInput, ReportStatus, export_html_report};

use crate::exit_codes::{EXIT_NONDETERMINISM, EXIT_PASS, EXIT_VIOLATION, to_exit_code};
use crate::triage::{
    SarifFinding, SarifRuleId, TRIAGE_BUNDLE_SCHEMA_VERSION, TriageBundle, TriageTraceRow,
    export_sarif_2_1_0,
};
use crate::{Command, actor_memory_limit_bytes, hash_file_bytes, parse_directed_link};

pub(crate) fn parse_kv_history_from_outcomes(
    outcomes: &[detwasm_runtime::wasi_p2::WasiP2RunOutcome],
) -> Vec<HistoryOp<KvInput, KvOutput>> {
    let mut history = Vec::new();
    let mut op_id = 0usize;
    for out in outcomes {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some(json_str) = line.strip_prefix("DETWASM_EVENT ") {
                let ev = match serde_json::from_str::<serde_json::Value>(json_str.trim()) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!(
                            "warning: ignoring malformed DETWASM_EVENT JSON on node {}: {e}",
                            out.node_id.0
                        );
                        continue;
                    }
                };
                if ev.get("kind").and_then(|v| v.as_str()) == Some("kv_op") {
                    let client = ev
                        .get("client")
                        .and_then(|v| v.as_u64())
                        .map(|c| c as u32)
                        .unwrap_or(out.node_id.0);
                    let inv = ev.get("invoke_ms").and_then(|v| v.as_u64()).unwrap_or(0);
                    let ret = ev.get("return_ms").and_then(|v| v.as_u64());
                    let op = ev.get("op").and_then(|v| v.as_str()).unwrap_or("");
                    let key = ev.get("key").and_then(|v| v.as_i64()).map(|k| k as i32);
                    match (op, key) {
                        ("put", Some(k)) => {
                            if let Some(val) = ev.get("val").and_then(|v| v.as_i64()) {
                                history.push(HistoryOp {
                                    id: op_id,
                                    client,
                                    invoke_ns: SimTimeNs::from_ms(inv),
                                    return_ns: ret.map(SimTimeNs::from_ms),
                                    input: KvInput::Put {
                                        key: k,
                                        val: val as i32,
                                    },
                                    output: ret.map(|_| KvOutput::Ack),
                                });
                                op_id += 1;
                            }
                        }
                        ("get", Some(k)) => {
                            let val = ev.get("val").and_then(|v| v.as_i64()).map(|v| v as i32);
                            history.push(HistoryOp {
                                id: op_id,
                                client,
                                invoke_ns: SimTimeNs::from_ms(inv),
                                return_ns: ret.map(SimTimeNs::from_ms),
                                input: KvInput::Get { key: k },
                                output: ret.map(|_| KvOutput::Value(val)),
                            });
                            op_id += 1;
                        }
                        _ => {}
                    }
                }
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            match parts.as_slice() {
                ["OP", "PUT", k_s, v_s, "OK", inv_s, ret_s] => {
                    if let (Ok(key), Ok(val), Ok(inv), Ok(ret)) = (
                        k_s.parse::<i32>(),
                        v_s.parse::<i32>(),
                        inv_s.parse::<u64>(),
                        ret_s.parse::<u64>(),
                    ) {
                        history.push(HistoryOp {
                            id: op_id,
                            client: out.node_id.0,
                            invoke_ns: SimTimeNs::from_ms(inv),
                            return_ns: Some(SimTimeNs::from_ms(ret)),
                            input: KvInput::Put { key, val },
                            output: Some(KvOutput::Ack),
                        });
                        op_id += 1;
                    }
                }
                ["OP", "GET", k_s, "VAL", v_s, inv_s, ret_s] => {
                    if let (Ok(key), Ok(val), Ok(inv), Ok(ret)) = (
                        k_s.parse::<i32>(),
                        v_s.parse::<i32>(),
                        inv_s.parse::<u64>(),
                        ret_s.parse::<u64>(),
                    ) {
                        history.push(HistoryOp {
                            id: op_id,
                            client: out.node_id.0,
                            invoke_ns: SimTimeNs::from_ms(inv),
                            return_ns: Some(SimTimeNs::from_ms(ret)),
                            input: KvInput::Get { key },
                            output: Some(KvOutput::Value(Some(val))),
                        });
                        op_id += 1;
                    }
                }
                ["OP", "GET", k_s, "NONE", inv_s, ret_s] => {
                    if let (Ok(key), Ok(inv), Ok(ret)) = (
                        k_s.parse::<i32>(),
                        inv_s.parse::<u64>(),
                        ret_s.parse::<u64>(),
                    ) {
                        history.push(HistoryOp {
                            id: op_id,
                            client: out.node_id.0,
                            invoke_ns: SimTimeNs::from_ms(inv),
                            return_ns: Some(SimTimeNs::from_ms(ret)),
                            input: KvInput::Get { key },
                            output: Some(KvOutput::Value(None)),
                        });
                        op_id += 1;
                    }
                }
                _ => {}
            }
        }
    }
    history
}

/// Parses multi-operation `DETWASM_EVENT` JSONL and legacy `TXN` lines from WASI cluster stdout
/// for native Adya/Elle isolation checking (`G0`, `G1a`, `G1b`, `G1c`, `G-single`, `G2-item`
/// Write Skew, `StrictSerializability`).
///
/// Supported structured JSONL protocol:
/// - `DETWASM_EVENT {"kind":"txn","client":0,"invoke_ms":10,"return_ms":20,"status":"ok","ops":[...]}`
///
/// Supported legacy stdout line grammar:
/// - `TXN <txn_id> BEGIN <invoke_ms>`
/// - `TXN <txn_id> READ <key> VAL <val>` / `TXN <txn_id> READ <key> NONE`
/// - `TXN <txn_id> WRITE <key> <val>` / `TXN <txn_id> APPEND <key> <val>`
/// - `TXN <txn_id> COMMIT <return_ms>` / `TXN <txn_id> ABORT <return_ms>`
///
/// Falls back to single-statement `kv_history_to_elle_txns` when no transactional events are emitted.
fn parse_elle_txns_from_outcomes(
    outcomes: &[detwasm_runtime::wasi_p2::WasiP2RunOutcome],
) -> Vec<ElleTxnOp> {
    let mut txns: Vec<ElleTxnOp> = Vec::new();
    let mut active: BTreeMap<(u32, u64), usize> = BTreeMap::new();
    for out in outcomes {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            if let Some(json_str) = line.strip_prefix("DETWASM_EVENT ")
                && let Some(ev) = match serde_json::from_str::<serde_json::Value>(json_str.trim()) {
                    Ok(v) => Some(v),
                    Err(e) => {
                        eprintln!(
                            "warning: ignoring malformed DETWASM_EVENT JSON on node {}: {e}",
                            out.node_id.0
                        );
                        None
                    }
                }
                && ev.get("kind").and_then(|v| v.as_str()) == Some("txn")
            {
                let client = ev
                    .get("client")
                    .and_then(|v| v.as_u64())
                    .map(|c| c as u32)
                    .unwrap_or(out.node_id.0);
                let inv = ev.get("invoke_ms").and_then(|v| v.as_u64()).unwrap_or(0);
                let ret = ev.get("return_ms").and_then(|v| v.as_u64());
                let status = match ev.get("status").and_then(|v| v.as_str()) {
                    Some("ok") | Some("commit") => ElleTxnStatus::Ok,
                    Some("fail") | Some("abort") => ElleTxnStatus::Fail,
                    _ => ElleTxnStatus::Info,
                };
                let mut ops = Vec::new();
                if let Some(arr) = ev.get("ops").and_then(|v| v.as_array()) {
                    for mop in arr {
                        let mkind = mop.get("op").and_then(|v| v.as_str()).unwrap_or("");
                        let Some(key) = mop.get("key").and_then(|v| v.as_i64()) else {
                            continue;
                        };
                        match mkind {
                            "r" | "read" => {
                                let val = mop.get("value").filter(|v| !v.is_null()).cloned();
                                ops.push(ElleMicroOp::Read { key, value: val });
                            }
                            "w" | "write" => {
                                if let Some(val) = mop.get("value").cloned() {
                                    ops.push(ElleMicroOp::Write { key, value: val });
                                }
                            }
                            "append" | "a" => {
                                if let Some(val) = mop.get("value").cloned() {
                                    ops.push(ElleMicroOp::Append { key, value: val });
                                }
                            }
                            _ => {}
                        }
                    }
                }
                txns.push(ElleTxnOp {
                    client,
                    invoke_ns: SimTimeNs::from_ms(inv),
                    return_ns: ret.map(SimTimeNs::from_ms),
                    status,
                    ops,
                });
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            match parts.as_slice() {
                ["TXN", tid_s, "BEGIN", inv_s] => {
                    if let (Ok(tid), Ok(inv)) = (tid_s.parse::<u64>(), inv_s.parse::<u64>()) {
                        let idx = txns.len();
                        txns.push(ElleTxnOp {
                            client: out.node_id.0,
                            invoke_ns: SimTimeNs::from_ms(inv),
                            return_ns: None,
                            status: ElleTxnStatus::Info,
                            ops: Vec::new(),
                        });
                        active.insert((out.node_id.0, tid), idx);
                    }
                }
                ["TXN", tid_s, "READ", k_s, "VAL", v_s]
                | ["TXN", tid_s, "READ", k_s, "LIST", v_s] => {
                    if let (Ok(tid), Ok(key)) = (tid_s.parse::<u64>(), k_s.parse::<i64>())
                        && let Some(&idx) = active.get(&(out.node_id.0, tid))
                    {
                        let parsed = if let Ok(v) = v_s.parse::<i64>() {
                            Some(serde_json::json!(v))
                        } else {
                            serde_json::from_str::<serde_json::Value>(v_s).ok()
                        };
                        if let Some(val) = parsed {
                            txns[idx].ops.push(ElleMicroOp::Read {
                                key,
                                value: Some(val),
                            });
                        }
                    }
                }
                ["TXN", tid_s, "READ", k_s, "NONE"] => {
                    if let (Ok(tid), Ok(key)) = (tid_s.parse::<u64>(), k_s.parse::<i64>())
                        && let Some(&idx) = active.get(&(out.node_id.0, tid))
                    {
                        txns[idx].ops.push(ElleMicroOp::Read { key, value: None });
                    }
                }
                ["TXN", tid_s, "WRITE", k_s, v_s] => {
                    if let (Ok(tid), Ok(key), Ok(val)) =
                        (tid_s.parse::<u64>(), k_s.parse::<i64>(), v_s.parse::<i64>())
                        && let Some(&idx) = active.get(&(out.node_id.0, tid))
                    {
                        txns[idx].ops.push(ElleMicroOp::Write {
                            key,
                            value: serde_json::json!(val),
                        });
                    }
                }
                ["TXN", tid_s, "APPEND", k_s, v_s] => {
                    if let (Ok(tid), Ok(key), Ok(val)) =
                        (tid_s.parse::<u64>(), k_s.parse::<i64>(), v_s.parse::<i64>())
                        && let Some(&idx) = active.get(&(out.node_id.0, tid))
                    {
                        txns[idx].ops.push(ElleMicroOp::Append {
                            key,
                            value: serde_json::json!(val),
                        });
                    }
                }
                ["TXN", tid_s, "COMMIT", ret_s] => {
                    if let (Ok(tid), Ok(ret)) = (tid_s.parse::<u64>(), ret_s.parse::<u64>())
                        && let Some(idx) = active.remove(&(out.node_id.0, tid))
                    {
                        txns[idx].return_ns = Some(SimTimeNs::from_ms(ret));
                        txns[idx].status = ElleTxnStatus::Ok;
                    }
                }
                ["TXN", tid_s, "ABORT", ret_s] => {
                    if let (Ok(tid), Ok(ret)) = (tid_s.parse::<u64>(), ret_s.parse::<u64>())
                        && let Some(idx) = active.remove(&(out.node_id.0, tid))
                    {
                        txns[idx].return_ns = Some(SimTimeNs::from_ms(ret));
                        txns[idx].status = ElleTxnStatus::Fail;
                    }
                }
                _ => {}
            }
        }
    }
    if !txns.is_empty() {
        txns.sort_by_key(|t| (t.invoke_ns, t.client));
        txns
    } else {
        let history = parse_kv_history_from_outcomes(outcomes);
        kv_history_to_elle_txns(&history)
    }
}

fn check_manifest_violation(
    base_dir: &std::path::Path,
    manifest: &WasiClusterManifest,
    check_isolation: bool,
) -> Result<(detwasm_runtime::wasi_p2::WasiClusterReport, Option<String>), DetError> {
    let report = match run_wasi_manifest(base_dir, manifest) {
        Ok(rep) => rep,
        Err(DetError::Runtime(msg))
            if msg.contains("wasi p2 trap") || msg.contains("wasip3 trap") =>
        {
            let summary = format_wasi_trap_summary(&msg);
            let empty = detwasm_runtime::wasi_p2::WasiClusterReport {
                outcomes: Vec::new(),
                final_sockets_merkle: PageHash::ZERO,
                trace_entries: Vec::new(),
                prior_assertions: detwasm_sim::AssertionMatrix::default(),
                coverage_summary: None,
                final_vfs_snapshots: Vec::new(),
            };
            return Ok((empty, Some(format!("GUEST TRAP: {summary}"))));
        }
        Err(DetError::Simulation(msg)) if msg.contains("cluster deadlock") => {
            let empty = detwasm_runtime::wasi_p2::WasiClusterReport {
                outcomes: Vec::new(),
                final_sockets_merkle: PageHash::ZERO,
                trace_entries: Vec::new(),
                prior_assertions: detwasm_sim::AssertionMatrix::default(),
                coverage_summary: None,
                final_vfs_snapshots: Vec::new(),
            };
            return Ok((empty, Some(format!("CLUSTER DEADLOCK: {msg}"))));
        }
        Err(e) => return Err(e),
    };
    for o in &report.outcomes {
        let props = parse_wasi_property_markers(&o.stdout, &o.stderr);
        if let Some(id) = props.always_violations.first() {
            let msg = format!("ALWAYS_VIOLATION:{id} on node {}", o.node_id.0);
            return Ok((report, Some(msg)));
        }
        if let Some(id) = props.unreachable_hits.first() {
            let msg = format!("UNREACHABLE_HIT:{id} on node {}", o.node_id.0);
            return Ok((report, Some(msg)));
        }
    }
    if manifest.check_kv_linearizability {
        let hist = parse_kv_history_from_outcomes(&report.outcomes);
        match LinearizabilityOracle::check(&KvRegisterModel, &hist, 10_000) {
            LinearizabilityResult::Linearizable { .. } => {}
            LinearizabilityResult::NonLinearizable { reason, .. } => {
                return Ok((report, Some(format!("NON-LINEARIZABLE: {reason}"))));
            }
            LinearizabilityResult::Unknown { reason, .. } => {
                return Ok((report, Some(format!("LINEARIZABILITY UNKNOWN: {reason}"))));
            }
        }
    }
    if check_isolation {
        let txns = parse_elle_txns_from_outcomes(&report.outcomes);
        let iso = check_elle_isolation(&txns);
        if let Some(a) = iso.anomalies.first() {
            return Ok((report, Some(format!("ELLE_ISOLATION: {a:?}"))));
        }
    }
    if manifest.check_liveness
        && let Some(liveness_err) = evaluate_manifest_liveness(manifest, &report)
    {
        return Ok((report, Some(liveness_err)));
    }
    if let Some((nid, code)) = report
        .outcomes
        .iter()
        .find(|o| o.exit_code != 0)
        .map(|o| (o.node_id.0, o.exit_code))
    {
        return Ok((report, Some(format!("node {nid} exited with code {code}"))));
    }
    Ok((report, None))
}

pub(crate) fn evaluate_manifest_liveness(
    manifest: &WasiClusterManifest,
    report: &detwasm_runtime::wasi_p2::WasiClusterReport,
) -> Option<String> {
    let healing_ms = manifest.liveness_healing_tail_ms.max(1);
    let convergence_ms = (healing_ms / 2).max(1);
    let mut oracle = FairRecoveryLivenessOracle::new(
        LivenessProperty::EventuallyAlways {
            name: "cluster_recovery_progress".to_string(),
        },
        FairRecoveryLivenessConfig::from_ms(convergence_ms, healing_ms, true),
    );

    let mut by_time: BTreeMap<u64, Vec<(u32, bool, bool)>> = BTreeMap::new();
    for o in &report.outcomes {
        let text = String::from_utf8_lossy(&o.stdout);
        for line in text.lines() {
            if let Some(json_str) = line.strip_prefix("DETWASM_EVENT ")
                && let Some(ev) = match serde_json::from_str::<serde_json::Value>(json_str.trim()) {
                    Ok(v) => Some(v),
                    Err(e) => {
                        eprintln!(
                            "warning: ignoring malformed DETWASM_EVENT JSON on node {}: {e}",
                            o.node_id.0
                        );
                        None
                    }
                }
                && ev.get("kind").and_then(|v| v.as_str()) == Some("liveness")
                && let (Some(t_ms), Some(ok)) = (
                    ev.get("time_ms").and_then(|v| v.as_u64()),
                    ev.get("ok").and_then(|v| v.as_bool()),
                )
            {
                let fault_active = ev
                    .get("fault_active")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                by_time
                    .entry(t_ms.saturating_mul(1_000_000))
                    .or_default()
                    .push((o.node_id.0, ok, fault_active));
                continue;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if let ["DETWASM_LIVENESS", ok_s, t_ms_s] = parts.as_slice()
                && let (Ok(ok_n), Ok(t_ms)) = (ok_s.parse::<u8>(), t_ms_s.parse::<u64>())
            {
                by_time
                    .entry(t_ms.saturating_mul(1_000_000))
                    .or_default()
                    .push((o.node_id.0, ok_n != 0, false));
            }
        }
    }

    let max_end_ns = report
        .outcomes
        .iter()
        .map(|o| o.final_time.0)
        .max()
        .unwrap_or(0);

    if by_time.is_empty() {
        let all_healthy =
            !report.outcomes.is_empty() && report.outcomes.iter().all(|o| o.exit_code == 0);
        let last_fault_ns = manifest
            .faults
            .iter()
            .map(detwasm_runtime::wasi_core::WasiClusterFault::at_ns)
            .max()
            .unwrap_or(0);
        if !all_healthy && max_end_ns <= last_fault_ns {
            return Some(format!(
                "LIVENESS_VIOLATION: cluster failed before post-fault healing tail (non-zero node exit at t={}ms <= last_fault={}ms)",
                max_end_ns / 1_000_000,
                last_fault_ns / 1_000_000,
            ));
        }
        if last_fault_ns > 0 {
            by_time
                .entry(last_fault_ns)
                .or_default()
                .push((0, false, true));
        }
        let recovery_start = last_fault_ns.saturating_add(1);
        if max_end_ns >= recovery_start {
            by_time
                .entry(recovery_start)
                .or_default()
                .push((0, all_healthy, false));
            by_time
                .entry(max_end_ns)
                .or_default()
                .push((0, all_healthy, false));
        }
    }

    // Track per-node health and fault state so healthy node 0 never masks unhealthy node 1
    // reporting at the same or interleaved virtual timestamps.
    let mut node_ok: BTreeMap<u32, bool> = BTreeMap::new();
    let mut node_fault: BTreeMap<u32, bool> = BTreeMap::new();
    for (t_ns, events) in by_time {
        for (node_id, ok, fault_active) in events {
            node_ok.insert(node_id, ok);
            node_fault.insert(node_id, fault_active);
        }
        let cluster_ok = !node_ok.is_empty() && node_ok.values().all(|&ok| ok);
        let cluster_fault = node_fault.values().any(|&f| f);
        if let Some(v) = oracle.observe(SimTimeNs(t_ns), cluster_ok, cluster_fault) {
            return Some(format!(
                "LIVENESS_VIOLATION: {} (healthy_elapsed={}ms > bound={}ms at t={}ms)",
                v.property,
                v.healthy_elapsed_ns / 1_000_000,
                v.bound_ns / 1_000_000,
                v.detected_at.as_ms()
            ));
        }
    }
    match oracle.finalize_verdict(SimTimeNs(max_end_ns)) {
        detwasm_verify::oracle::LivenessVerdict::Violated(v) => Some(format!(
            "LIVENESS_VIOLATION: {} (healthy_elapsed={}ms > bound={}ms at t={}ms)",
            v.property,
            v.healthy_elapsed_ns / 1_000_000,
            v.bound_ns / 1_000_000,
            v.detected_at.as_ms()
        )),
        _ => None,
    }
}

fn check_manifest_determinism(
    base_dir: &std::path::Path,
    manifest: &WasiClusterManifest,
    check_isolation: bool,
    rep1: &detwasm_runtime::wasi_p2::WasiClusterReport,
    viol1: &Option<String>,
) -> Result<bool, DetError> {
    let (rep2, viol2) = check_manifest_violation(base_dir, manifest, check_isolation)?;
    let same_nodes = rep1.outcomes.len() == rep2.outcomes.len()
        && rep1
            .outcomes
            .iter()
            .zip(rep2.outcomes.iter())
            .all(|(a, b)| {
                a.exit_code == b.exit_code
                    && a.final_time == b.final_time
                    && a.stdout == b.stdout
                    && a.stderr == b.stderr
                    && a.vfs_merkle_root == b.vfs_merkle_root
            });
    Ok(same_nodes && rep1.final_sockets_merkle == rep2.final_sockets_merkle && *viol1 == viol2)
}

/// Append deterministic seed-derived faults to `spec` via the shared `wasi_core` generator.
fn apply_fuzz_faults(spec: &mut WasiClusterManifest, count: usize, window_ms: u64) {
    if count == 0 || spec.nodes.is_empty() {
        return;
    }
    let nodes: Vec<(NodeId, Vec<String>)> = spec
        .nodes
        .iter()
        .map(|n| (NodeId(n.id), n.args.clone()))
        .collect();
    spec.faults.extend(synthesize_fuzz_faults(
        Seed64(spec.seed),
        &nodes,
        count,
        window_ms,
    ));
    sort_cluster_faults(&mut spec.faults);
}

/// Resolve relative component paths against `base_dir` before writing a shrunk manifest
/// so the output file can be replayed directly from any working directory.
fn save_shrunk_manifest(
    base_dir: &std::path::Path,
    out_path: &std::path::Path,
    min_spec: &WasiClusterManifest,
) -> Result<(), DetError> {
    let mut portable = min_spec.clone();
    for node in &mut portable.nodes {
        let p = std::path::Path::new(&node.component);
        if p.is_relative() {
            let joined = base_dir.join(p);
            let resolved = std::fs::canonicalize(&joined).unwrap_or(joined);
            node.component = resolved.to_string_lossy().to_string();
        }
    }
    for fault in &mut portable.faults {
        if let detwasm_runtime::wasi_p2::WasiClusterFault::UpgradeNode { new_wasm, .. } = fault {
            let p = std::path::Path::new(new_wasm.as_str());
            if p.is_relative() {
                let joined = base_dir.join(p);
                let resolved = std::fs::canonicalize(&joined).unwrap_or(joined);
                *new_wasm = resolved.to_string_lossy().to_string();
            }
        }
    }
    let f = std::fs::File::create(out_path)?;
    serde_json::to_writer_pretty(f, &portable)
        .map_err(|e| DetError::Simulation(format!("write shrunk manifest: {e}")))
}

fn wasi_report_assertion_matrix(
    rep: &detwasm_runtime::wasi_core::WasiClusterReport,
) -> detwasm_sim::AssertionMatrix {
    let mut merged = rep.prior_assertions.clone();
    for o in &rep.outcomes {
        let props = detwasm_runtime::wasi_core::parse_wasi_property_markers(&o.stdout, &o.stderr);
        merged.merge(&props.to_assertion_matrix(&[]));
    }
    merged
}

fn format_wasi_trap_summary(msg: &str) -> String {
    let first = msg.lines().next().unwrap_or(msg).trim();
    let before_stderr = msg.split("| stderr=").next().unwrap_or(msg);
    let caused = before_stderr.lines().map(str::trim).find_map(|l| {
        if l.starts_with("wasm trap:") {
            Some(l)
        } else {
            l.strip_prefix("Caused by:")
                .map(str::trim)
                .filter(|rest| !rest.is_empty())
        }
    });
    let stderr_part = msg
        .find("| stderr=")
        .map(|idx| msg[idx + 9..].trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.replace('\n', " "));
    let top_frame = msg
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("0:") || l.starts_with("1:"));
    let mut parts = vec![first.to_string()];
    if let Some(c) = caused
        && !c.is_empty()
        && !first.contains(c)
    {
        parts.push(c.to_string());
    }
    if let Some(se) = stderr_part {
        let clipped: String = se.chars().take(240).collect();
        parts.push(format!("stderr={clipped}"));
    } else if let Some(fr) = top_frame {
        parts.push(format!("frame=[{fr}]"));
    }
    parts.join(" | ")
}

fn violation_class(msg: &str) -> &str {
    let trimmed = msg.trim();
    if let Some(colon_idx) = trimmed.find(':') {
        let prefix = trimmed[..colon_idx].trim();
        if prefix == "ALWAYS_VIOLATION" || prefix == "UNREACHABLE_HIT" {
            let after_colon = &trimmed[colon_idx + 1..];
            let trimmed_after = after_colon.trim_start();
            let id_len = trimmed_after
                .find(|c: char| c.is_whitespace() || c == ':')
                .unwrap_or(trimmed_after.len());
            let end = (trimmed.len() - trimmed_after.len()) + id_len;
            return trimmed[..end].trim();
        }
        return prefix;
    }
    trimmed
}

fn shrink_manifest_faults(
    base_dir: &std::path::Path,
    manifest: &WasiClusterManifest,
    target_violation: &str,
    check_isolation: bool,
) -> Result<(WasiClusterManifest, usize), DetError> {
    const MAX_SHRINK_EVALS: usize = 256;
    let target_cls = violation_class(target_violation);
    let mut current = manifest.faults.clone();
    let mut evals = 0usize;
    if current.is_empty() {
        return Ok((manifest.clone(), 0));
    }

    // Fast path: check if zero faults already reproduces the same violation class.
    {
        let mut cand = manifest.clone();
        cand.faults.clear();
        evals += 1;
        let (_, viol) = check_manifest_violation(base_dir, &cand, check_isolation)?;
        if viol
            .as_deref()
            .is_some_and(|v| violation_class(v) == target_cls)
        {
            return Ok((cand, evals));
        }
    }

    // Chunked ddmin bounded by MAX_SHRINK_EVALS.
    let mut granularity = 2usize;
    while current.len() >= 2 && evals < MAX_SHRINK_EVALS {
        let chunks = granularity.min(current.len());
        let chunk_size = current.len().div_ceil(chunks);
        let mut reduced = false;

        // Try removing each chunk (complements) first for rapid reduction.
        let mut idx = 0usize;
        while idx < current.len() && evals < MAX_SHRINK_EVALS {
            let end = (idx + chunk_size).min(current.len());
            let mut cand_faults = Vec::with_capacity(current.len() - (end - idx));
            cand_faults.extend_from_slice(&current[..idx]);
            cand_faults.extend_from_slice(&current[end..]);
            let mut cand = manifest.clone();
            cand.faults = cand_faults;
            evals += 1;
            let (_, viol) = check_manifest_violation(base_dir, &cand, check_isolation)?;
            if viol
                .as_deref()
                .is_some_and(|v| violation_class(v) == target_cls)
            {
                current = cand.faults;
                granularity = (granularity - 1).max(2);
                reduced = true;
                break;
            }
            idx = end;
        }

        if !reduced {
            if granularity >= current.len() {
                break;
            }
            granularity = (granularity.saturating_mul(2)).min(current.len());
        }
    }

    let mut out = manifest.clone();
    out.faults = current;
    Ok((out, evals))
}

struct ClusterReplayCmdArgs<'a> {
    manifest: &'a std::path::Path,
    seed: u64,
    mem_limit_mib: Option<u64>,
    wasi: Option<&'a str>,
    fuzz_faults: usize,
    fuzz_window_ms: u64,
    check_isolation: bool,
    check_liveness: bool,
    read_bitrot_ppm: Option<u32>,
    write_misdirect_ppm: Option<u32>,
    crash_corrupt_ppm: Option<u32>,
    fsync_eio_ppm: Option<u32>,
    persistence_profile: Option<&'a str>,
    phantom_write_ppm: Option<u32>,
    swizzle_clog_ms: Option<u64>,
    grey_pareto_ms: Option<u64>,
    grey_pareto_alpha_x100: Option<u32>,
    grey_pareto_max_ms: Option<u64>,
    grey_bandwidth_bps: Option<u64>,
    grey_burst_bytes: Option<usize>,
    grey_asymmetric_drop: &'a [String],
    grey_slow_loris: &'a [String],
    isolate_loopback: bool,
    pooling_allocator: bool,
    disk_fail_slow: bool,
}

fn format_cluster_replay_cmd(args: &ClusterReplayCmdArgs<'_>) -> String {
    let ClusterReplayCmdArgs {
        manifest,
        seed,
        mem_limit_mib,
        wasi,
        fuzz_faults,
        fuzz_window_ms,
        check_isolation,
        check_liveness,
        read_bitrot_ppm,
        write_misdirect_ppm,
        crash_corrupt_ppm,
        fsync_eio_ppm,
        persistence_profile,
        phantom_write_ppm,
        swizzle_clog_ms,
        grey_pareto_ms,
        grey_pareto_alpha_x100,
        grey_pareto_max_ms,
        grey_bandwidth_bps,
        grey_burst_bytes,
        grey_asymmetric_drop,
        grey_slow_loris,
        isolate_loopback,
        pooling_allocator,
        disk_fail_slow,
    } = *args;
    use std::fmt::Write as _;
    let mut cmd = String::from("detwasm");
    if let Some(mib) = mem_limit_mib {
        let _ = write!(&mut cmd, " --mem-limit-mib {mib}");
    }
    let _ = write!(&mut cmd, " cluster {} --seed {seed}", manifest.display());
    if let Some(w) = wasi {
        let _ = write!(&mut cmd, " --wasi {w}");
    }
    if fuzz_faults > 0 {
        let _ = write!(
            &mut cmd,
            " --fuzz-faults {fuzz_faults} --fuzz-window-ms {fuzz_window_ms}"
        );
    }
    if check_isolation {
        cmd.push_str(" --check-isolation");
    }
    if check_liveness {
        cmd.push_str(" --check-liveness");
    }
    if let Some(ppm) = read_bitrot_ppm {
        let _ = write!(&mut cmd, " --read-bitrot-ppm {ppm}");
    }
    if let Some(ppm) = write_misdirect_ppm {
        let _ = write!(&mut cmd, " --write-misdirect-ppm {ppm}");
    }
    if let Some(ppm) = crash_corrupt_ppm {
        let _ = write!(&mut cmd, " --crash-corrupt-ppm {ppm}");
    }
    if let Some(ppm) = fsync_eio_ppm {
        let _ = write!(&mut cmd, " --fsync-eio-ppm {ppm}");
    }
    if let Some(prof) = persistence_profile {
        let _ = write!(&mut cmd, " --persistence-profile {prof}");
    }
    if let Some(ppm) = phantom_write_ppm {
        let _ = write!(&mut cmd, " --phantom-write-ppm {ppm}");
    }
    if let Some(ms) = swizzle_clog_ms {
        let _ = write!(&mut cmd, " --swizzle-clog-ms {ms}");
    }
    if let Some(ms) = grey_pareto_ms {
        let _ = write!(&mut cmd, " --grey-pareto-ms {ms}");
    }
    if let Some(a) = grey_pareto_alpha_x100 {
        let _ = write!(&mut cmd, " --grey-pareto-alpha-x100 {a}");
    }
    if let Some(ms) = grey_pareto_max_ms {
        let _ = write!(&mut cmd, " --grey-pareto-max-ms {ms}");
    }
    if let Some(bps) = grey_bandwidth_bps {
        let _ = write!(&mut cmd, " --grey-bandwidth-bps {bps}");
    }
    if let Some(burst) = grey_burst_bytes {
        let _ = write!(&mut cmd, " --grey-burst-bytes {burst}");
    }
    for link in grey_asymmetric_drop {
        let _ = write!(&mut cmd, " --grey-asymmetric-drop {link}");
    }
    for link in grey_slow_loris {
        let _ = write!(&mut cmd, " --grey-slow-loris {link}");
    }
    if isolate_loopback {
        cmd.push_str(" --isolate-loopback");
    }
    if pooling_allocator {
        cmd.push_str(" --pooling-allocator");
    }
    if disk_fail_slow {
        cmd.push_str(" --disk-fail-slow");
    }
    cmd
}

pub(crate) fn dispatch(cmd: Command, mem_limit_mib: Option<u64>) -> Result<ExitCode, DetError> {
    let wasi_max_mem = mem_limit_mib.map(|m| actor_memory_limit_bytes(Some(m)));
    match cmd {
        Command::Wasip1(args) => {
            let crate::Wasip1Args {
                module,
                seed,
                fuel,
                check_determinism,
                args,
                env,
            } = *args;
            let wasm_bytes = std::fs::read(&module)?;
            let mut full_args = vec![
                module
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "guest.wasm".to_string()),
            ];
            full_args.extend(args);
            let mut parsed_env = Vec::with_capacity(env.len());
            for kv in env {
                let Some((k, v)) = kv.split_once('=') else {
                    return Err(DetError::Simulation(format!(
                        "invalid --env '{kv}': expected KEY=VAL"
                    )));
                };
                parsed_env.push((k.to_string(), v.to_string()));
            }
            let mut cfg = DetWasiConfig {
                seed: Seed64(seed),
                node_id: NodeId(0),
                args: full_args,
                env: parsed_env,
                fuel_budget: fuel,
                ..DetWasiConfig::default()
            };
            if let Some(limit) = wasi_max_mem {
                cfg.max_memory_bytes = limit;
            }
            let mut vfs1 = DetVfs::new();
            let out1 = run_wasip1_bytes(&wasm_bytes, cfg.clone(), &mut vfs1)?;
            println!(
                "wasip1 seed={seed} exit={} time_ms={:.3} sleeps={} fuel={} vfs={}",
                out1.exit_code,
                out1.final_time.0 as f64 / 1_000_000.0,
                out1.virtual_sleeps,
                out1.fuel_consumed,
                &out1.vfs_merkle_root.to_hex()[..16],
            );
            if !out1.stdout.is_empty() {
                print!("{}", String::from_utf8_lossy(&out1.stdout));
            }
            if !out1.stderr.is_empty() {
                eprint!("{}", String::from_utf8_lossy(&out1.stderr));
            }
            if check_determinism {
                let mut vfs2 = DetVfs::new();
                let out2 = run_wasip1_bytes(&wasm_bytes, cfg, &mut vfs2)?;
                if out1.exit_code != out2.exit_code
                    || out1.final_time != out2.final_time
                    || out1.stdout != out2.stdout
                    || out1.stderr != out2.stderr
                    || out1.vfs_merkle_root != out2.vfs_merkle_root
                {
                    eprintln!("NON-DETERMINISM DETECTED on wasip1 seed={seed}");
                    return Ok(to_exit_code(EXIT_NONDETERMINISM));
                }
            }
            Ok(if out1.exit_code == 0 {
                to_exit_code(EXIT_PASS)
            } else {
                to_exit_code(EXIT_VIOLATION)
            })
        }
        Command::Wasip2(args) => {
            let crate::Wasip2Args {
                component,
                seed,
                fuel,
                check_determinism,
                args,
                env,
            } = *args;
            let wasm_bytes = std::fs::read(&component)?;
            let mut full_args = vec![
                component
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "guest.wasm".to_string()),
            ];
            full_args.extend(args);

            let mut parsed_env = Vec::with_capacity(env.len());
            for item in env {
                let Some((k, v)) = item.split_once('=') else {
                    return Err(DetError::Simulation(format!(
                        "invalid --env `{item}` (expected KEY=VALUE)"
                    )));
                };
                parsed_env.push((k.to_string(), v.to_string()));
            }

            let mut cfg = DetWasiP2Config {
                seed: Seed64(seed),
                args: full_args,
                env: parsed_env,
                fuel_budget: fuel,
                ..Default::default()
            };
            if let Some(limit) = wasi_max_mem {
                cfg.max_memory_bytes = limit;
            }

            #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
            let t0 = Instant::now();
            let mut vfs1 = DetVfs::new();
            let mut socks1 = DetSocketHub::new();
            let r1 = run_wasip2_bytes(&wasm_bytes, cfg.clone(), &mut vfs1, &mut socks1)?;
            let dt = t0.elapsed().as_secs_f64() * 1000.0;

            if check_determinism {
                let mut vfs2 = DetVfs::new();
                let mut socks2 = DetSocketHub::new();
                let r2 = run_wasip2_bytes(&wasm_bytes, cfg, &mut vfs2, &mut socks2)?;
                if r1.exit_code != r2.exit_code
                    || r1.final_time != r2.final_time
                    || r1.stdout != r2.stdout
                    || r1.stderr != r2.stderr
                    || r1.vfs_merkle_root != r2.vfs_merkle_root
                    || r1.sockets_merkle_root != r2.sockets_merkle_root
                {
                    eprintln!("NON-DETERMINISM DETECTED on wasip2 seed={seed}");
                    return Ok(to_exit_code(EXIT_NONDETERMINISM));
                }
            }

            if !r1.stdout.is_empty() {
                print!("{}", String::from_utf8_lossy(&r1.stdout));
            }
            if !r1.stderr.is_empty() {
                eprint!("{}", String::from_utf8_lossy(&r1.stderr));
            }
            println!(
                "wasip2 seed={seed} exit={} virtual_t={}ms sleeps={} fuel={} elapsed={:.2}ms vfs_merkle={}",
                r1.exit_code,
                r1.final_time.as_ms(),
                r1.virtual_sleeps,
                r1.fuel_consumed,
                dt,
                &r1.vfs_merkle_root.to_hex()[..16],
            );
            if r1.exit_code != 0 {
                return Ok(to_exit_code(EXIT_VIOLATION));
            }
            Ok(to_exit_code(EXIT_PASS))
        }
        Command::Cluster(args) => {
            let crate::ClusterArgs {
                manifest,
                seed,
                seeds,
                jobs,
                stop_on_first,
                check_determinism,
                shrink_out,
                fuzz_faults,
                fuzz_window_ms,
                wasi,
                export_elle,
                check_isolation,
                read_bitrot_ppm,
                write_misdirect_ppm,
                crash_corrupt_ppm,
                fsync_eio_ppm,
                persistence_profile,
                phantom_write_ppm,
                swizzle_clog_ms,
                grey_pareto_ms,
                grey_pareto_alpha_x100,
                grey_pareto_max_ms,
                grey_bandwidth_bps,
                grey_burst_bytes,
                grey_asymmetric_drop,
                grey_slow_loris,
                isolate_loopback,
                check_liveness,
                pooling_allocator,
                disk_fail_slow,
                perfetto,
                html_report,
                sarif,
                triage_bundle,
                guided,
                cmplog,
                ortho_seed,
                fault_policy,
            } = *args;
            if seeds == 0 {
                return Err(DetError::Simulation("--seeds must be >= 1".to_string()));
            }
            let base_dir = manifest
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let raw = std::fs::read_to_string(&manifest)?;
            let mut spec: WasiClusterManifest = serde_json::from_str(&raw)
                .map_err(|e| DetError::Simulation(format!("parse cluster manifest: {e}")))?;
            if let Some(s) = seed {
                spec.seed = s;
            }
            if guided || cmplog {
                spec.enable_cov_edges = true;
            }
            if cmplog {
                spec.enable_cmplog = true;
            }
            if ortho_seed {
                spec.ortho_seed = true;
            }
            let parsed_fault_policy = match fault_policy.to_ascii_lowercase().as_str() {
                "safety" => detwasm_types::FaultPolicy::Safety,
                "liveness" => detwasm_types::FaultPolicy::Liveness,
                other => {
                    return Err(DetError::Simulation(format!(
                        "invalid --fault-policy `{other}` (expected `safety` or `liveness`)"
                    )));
                }
            };
            spec.fault_policy = parsed_fault_policy;
            if let Some(limit) = wasi_max_mem {
                let mut pool_cfg = spec.pool_config.unwrap_or_default();
                pool_cfg.max_memory_bytes = limit;
                spec.pool_config = Some(pool_cfg);
            }
            if let Some(ppm) = read_bitrot_ppm {
                spec.disk_faults.read_bitrot_prob_ppm = ppm.min(1_000_000);
            }
            if let Some(ppm) = write_misdirect_ppm {
                spec.disk_faults.write_misdirect_prob_ppm = ppm.min(1_000_000);
            }
            if let Some(ppm) = crash_corrupt_ppm {
                spec.disk_faults.crash_corrupt_prob_ppm = ppm.min(1_000_000);
            }
            if let Some(ppm) = fsync_eio_ppm {
                spec.disk_faults.fsync_eio_prob_ppm = ppm.min(1_000_000);
            }
            if let Some(ref prof) = persistence_profile {
                spec.disk_faults.persistence_profile = parse_persistence_profile(prof)?;
            }
            if let Some(ppm) = phantom_write_ppm {
                spec.disk_faults.phantom_write_prob_ppm = ppm.min(1_000_000);
            }
            if let Some(clog_ms) = swizzle_clog_ms {
                let max_clogged_links = spec
                    .swizzle_clog
                    .as_ref()
                    .map(|c| c.max_clogged_links)
                    .unwrap_or(2);
                spec.swizzle_clog = Some(SwizzleClogConfig {
                    clog_duration_ns: clog_ms.max(1).saturating_mul(1_000_000),
                    max_clogged_links,
                });
            }
            if let Some(pareto_ms) = grey_pareto_ms {
                let scale_ns = pareto_ms.max(1).saturating_mul(1_000_000);
                spec.grey_failure.pareto_scale_ns = scale_ns;
                if spec.grey_failure.pareto_alpha_x100 < 105 {
                    spec.grey_failure.pareto_alpha_x100 = 150;
                }
                if spec.grey_failure.pareto_max_ns < scale_ns {
                    spec.grey_failure.pareto_max_ns = scale_ns.saturating_mul(10);
                }
            }
            if let Some(alpha) = grey_pareto_alpha_x100 {
                spec.grey_failure.pareto_alpha_x100 = alpha.max(105);
            }
            if let Some(max_ms) = grey_pareto_max_ms {
                spec.grey_failure.pareto_max_ns = max_ms.max(1).saturating_mul(1_000_000);
            }
            if let Some(bps) = grey_bandwidth_bps {
                spec.grey_failure.bandwidth_bytes_per_sec = bps;
            }
            if let Some(burst) = grey_burst_bytes {
                spec.grey_failure.burst_bytes = burst;
            }
            for link in &grey_asymmetric_drop {
                let (src, dst) = parse_directed_link(link, "--grey-asymmetric-drop")?;
                spec.grey_failure
                    .asymmetric_drop_links
                    .insert((NodeId(src), NodeId(dst)));
            }
            for link in &grey_slow_loris {
                let (src, dst) = parse_directed_link(link, "--grey-slow-loris")?;
                spec.grey_failure
                    .slow_loris_links
                    .insert((NodeId(src), NodeId(dst)));
            }
            if isolate_loopback {
                spec.isolate_loopback = true;
            }
            if check_liveness {
                spec.check_liveness = true;
            }
            if pooling_allocator {
                spec.use_pooling_allocator = true;
            }
            if disk_fail_slow {
                spec.disk_latency = detwasm_runtime::vfs::DiskLatencyModel::nvme_fail_slow();
            }
            if let Some(ref w) = wasi {
                spec.wasi_version = match w.as_str() {
                    "p2" | "0.2" => WasiVersion::P2,
                    "p3" | "0.3" => WasiVersion::P3,
                    other => {
                        return Err(DetError::Simulation(format!(
                            "invalid --wasi `{other}` (expected `p2` or `p3`)"
                        )));
                    }
                };
            }

            let make_replay_cmd = |replay_seed: u64| -> String {
                format_cluster_replay_cmd(&ClusterReplayCmdArgs {
                    manifest: &manifest,
                    seed: replay_seed,
                    mem_limit_mib,
                    wasi: wasi.as_deref(),
                    fuzz_faults,
                    fuzz_window_ms,
                    check_isolation,
                    check_liveness,
                    read_bitrot_ppm,
                    write_misdirect_ppm,
                    crash_corrupt_ppm,
                    fsync_eio_ppm,
                    persistence_profile: persistence_profile.as_deref(),
                    phantom_write_ppm,
                    swizzle_clog_ms,
                    grey_pareto_ms,
                    grey_pareto_alpha_x100,
                    grey_pareto_max_ms,
                    grey_bandwidth_bps,
                    grey_burst_bytes,
                    grey_asymmetric_drop: &grey_asymmetric_drop,
                    grey_slow_loris: &grey_slow_loris,
                    isolate_loopback,
                    pooling_allocator,
                    disk_fail_slow,
                })
            };

            if guided {
                let fuzz_cfg = detwasm_runtime::WasiFuzzConfig {
                    seeds: seeds.min(u64::from(u32::MAX)) as u32,
                    base_seed: spec.seed,
                    enable_cmplog: spec.enable_cmplog,
                    ortho_seed: spec.ortho_seed,
                    fault_policy: spec.fault_policy,
                    max_fault_mutations: spec.max_fault_mutations,
                    max_cmplog_sites: spec.max_cmplog_sites,
                    ..detwasm_runtime::WasiFuzzConfig::default()
                };
                let frep = detwasm_runtime::run_guided_wasi_fuzz(base_dir, &spec, &fuzz_cfg)?;
                println!(
                    "guided-wasi-fuzz seeds={} corpus={} unique_states={} peak_edges={} cmplog={} gt_p0={:.4} chao1={:.1} ac3_rejected={} best_seed={}",
                    frep.seeds_run,
                    frep.corpus_size,
                    frep.unique_coverage_states,
                    frep.peak_unique_edges,
                    frep.total_cmplog_entries,
                    frep.good_turing_unseen_prob,
                    frep.chao1_estimated_states,
                    frep.ac3_rejected_mutations,
                    frep.best_seed,
                );
                if let Some(fail_seed) = frep.failing_seed {
                    eprintln!(
                        "GUIDED FUZZ FAILURE seed={fail_seed}: {}",
                        frep.failing_reason.as_deref().unwrap_or("unknown")
                    );
                    return Ok(to_exit_code(EXIT_VIOLATION));
                }
                return Ok(to_exit_code(EXIT_PASS));
            }

            if seeds == 1 {
                apply_fuzz_faults(&mut spec, fuzz_faults, fuzz_window_ms);
                #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
                let t0 = Instant::now();
                let (rep1, viol1) = check_manifest_violation(base_dir, &spec, check_isolation)?;
                let dt = t0.elapsed().as_secs_f64() * 1000.0;

                if check_determinism
                    && !check_manifest_determinism(base_dir, &spec, check_isolation, &rep1, &viol1)?
                {
                    eprintln!("NON-DETERMINISM DETECTED on cluster seed={}", spec.seed);
                    return Ok(to_exit_code(EXIT_NONDETERMINISM));
                }

                println!(
                    "cluster seed={} nodes={} faults={} elapsed={:.2}ms sockets_merkle={}",
                    spec.seed,
                    rep1.outcomes.len(),
                    spec.faults.len(),
                    dt,
                    &rep1.final_sockets_merkle.to_hex()[..16],
                );
                for o in &rep1.outcomes {
                    let out_s = String::from_utf8_lossy(&o.stdout);
                    println!(
                        "  node={} exit={} t={}ms fuel={} vfs_merkle={} stdout={:?}",
                        o.node_id.0,
                        o.exit_code,
                        o.final_time.as_ms(),
                        o.fuel_consumed,
                        &o.vfs_merkle_root.to_hex()[..16],
                        out_s.trim(),
                    );
                }

                if let Some(ref elle_path) = export_elle {
                    let txns = parse_elle_txns_from_outcomes(&rep1.outcomes);
                    export_elle_history_json(elle_path, &txns)?;
                    println!(
                        "  elle history exported={} ({} ops)",
                        elle_path.display(),
                        txns.len()
                    );
                }

                if check_isolation {
                    let txns = parse_elle_txns_from_outcomes(&rep1.outcomes);
                    let iso = check_elle_isolation(&txns);
                    println!(
                        "  elle_isolation txns={} dsg_edges={} anomalies={}",
                        iso.txns_analyzed,
                        iso.dsg_edges,
                        iso.anomalies.len()
                    );
                    for a in &iso.anomalies {
                        println!("    ANOMALY: {a:?}");
                    }
                }

                if let Some(ref pf_path) = perfetto {
                    let (raw_b, zst_b) = export_perfetto_pftrace(pf_path, &rep1.trace_entries)?;
                    println!(
                        "  perfetto exported={} ({} entries, {}B proto -> {}B zstd)",
                        pf_path.display(),
                        rep1.trace_entries.len(),
                        raw_b,
                        zst_b
                    );
                }

                if let Some(ref hp) = html_report {
                    let status = match &viol1 {
                        Some(r) => ReportStatus::Failed(r.clone()),
                        None => ReportStatus::Passed,
                    };
                    let bytes = export_html_report(
                        hp,
                        &HtmlReportInput {
                            title: format!("WASI Cluster: {}", manifest.display()),
                            seed: spec.seed,
                            status,
                            merkle_root: rep1.final_sockets_merkle.to_hex(),
                            replay_cmd: Some(make_replay_cmd(spec.seed)),
                            entries: rep1.trace_entries.clone(),
                            sometimes_counts: std::collections::BTreeMap::new(),
                            missing_sometimes: Vec::new(),
                            guidance: None,
                            assertion_matrix: {
                                let m = wasi_report_assertion_matrix(&rep1);
                                (!m.is_empty()).then_some(m)
                            },
                        },
                    )?;
                    println!("  html_report exported={} ({bytes}B)", hp.display());
                }

                if let Some(reason) = viol1 {
                    println!("  VIOLATION: {reason}");
                    let replay_cmd = make_replay_cmd(spec.seed);
                    let rule_id = SarifRuleId::classify(&reason, &reason);
                    if let Some(ref sarif_path) = sarif {
                        let bytes = export_sarif_2_1_0(
                            sarif_path,
                            &[SarifFinding {
                                rule_id,
                                message: reason.clone(),
                                artifact_uri: manifest.to_string_lossy().to_string(),
                                location: None,
                                seed: spec.seed,
                                merkle_root: rep1.final_sockets_merkle.to_hex(),
                                replay_command: replay_cmd.clone(),
                            }],
                        )?;
                        println!("  sarif exported={} ({bytes}B)", sarif_path.display());
                    }
                    if let Some(ref tb_path) = triage_bundle {
                        let tail_start = rep1.trace_entries.len().saturating_sub(128);
                        let bundle = TriageBundle {
                            schema_version: TRIAGE_BUNDLE_SCHEMA_VERSION,
                            tool_version: env!("CARGO_PKG_VERSION").to_string(),
                            rule_id: rule_id.as_str().to_string(),
                            seed: spec.seed,
                            target_blake3: hash_file_bytes(raw.as_bytes()).to_hex(),
                            merkle_root: rep1.final_sockets_merkle.to_hex(),
                            replay_command: replay_cmd,
                            violation_kind: violation_class(&reason).to_string(),
                            violation_message: reason.clone(),
                            fault_count: spec.faults.len(),
                            fault_summary: spec.faults.iter().map(|f| format!("{f:?}")).collect(),
                            trace_tail: rep1.trace_entries[tail_start..]
                                .iter()
                                .map(TriageTraceRow::from_entry)
                                .collect(),
                            symbolized_frames: Vec::new(),
                            assertion_matrix: wasi_report_assertion_matrix(&rep1)
                                .entries
                                .into_values()
                                .collect(),
                            truncated: false,
                        };
                        let bytes = bundle.write_to_file(tb_path)?;
                        println!("  triage_bundle exported={} ({bytes}B)", tb_path.display());
                    }
                    if let Some(out_path) = shrink_out {
                        let orig_faults = spec.faults.len();
                        let (min_spec, evals) =
                            shrink_manifest_faults(base_dir, &spec, &reason, check_isolation)?;
                        save_shrunk_manifest(base_dir, &out_path, &min_spec)?;
                        println!(
                            "  shrunk faults: {} -> {} (evals={evals}) saved={}",
                            orig_faults,
                            min_spec.faults.len(),
                            out_path.display()
                        );
                    }
                    return Ok(to_exit_code(EXIT_VIOLATION));
                }
                if let Some(ref sarif_path) = sarif {
                    let bytes = export_sarif_2_1_0(sarif_path, &[])?;
                    println!("  sarif exported={} ({bytes}B)", sarif_path.display());
                }
                return Ok(to_exit_code(EXIT_PASS));
            }

            // Multi-seed parallel WASI P2 cluster swarm mode with scheduling-deterministic
            // lowest-seed early-stop (`earliest_fail_offset`).
            let base_seed = spec.seed;
            let workers = jobs.max(1).min(seeds as usize);
            let next_offset = AtomicU64::new(0);
            let earliest_fail_offset = AtomicU64::new(u64::MAX);
            let executed = AtomicU64::new(0);
            let failures: Mutex<
                Vec<(
                    u64,
                    WasiClusterManifest,
                    detwasm_runtime::wasi_p2::WasiClusterReport,
                    String,
                )>,
            > = Mutex::new(Vec::new());
            let nondet_seeds: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());
            let first_err: Mutex<Option<DetError>> = Mutex::new(None);

            #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
            let t0 = Instant::now();
            std::thread::scope(|s| {
                for _ in 0..workers {
                    s.spawn(|| {
                        loop {
                            if first_err
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .is_some()
                            {
                                break;
                            }
                            let offset = next_offset.fetch_add(1, Ordering::Relaxed);
                            if offset >= seeds {
                                break;
                            }
                            if stop_on_first
                                && offset >= earliest_fail_offset.load(Ordering::Acquire)
                            {
                                break;
                            }
                            let mut seed_spec = spec.clone();
                            seed_spec.seed = base_seed.wrapping_add(offset);
                            apply_fuzz_faults(&mut seed_spec, fuzz_faults, fuzz_window_ms);
                            match check_manifest_violation(base_dir, &seed_spec, check_isolation) {
                                Ok((rep, viol)) => {
                                    executed.fetch_add(1, Ordering::Relaxed);
                                    if check_determinism {
                                        match check_manifest_determinism(
                                            base_dir,
                                            &seed_spec,
                                            check_isolation,
                                            &rep,
                                            &viol,
                                        ) {
                                            Ok(true) => {}
                                            Ok(false) => {
                                                earliest_fail_offset
                                                    .fetch_min(offset, Ordering::Release);
                                                nondet_seeds
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner())
                                                    .push((offset, seed_spec.seed));
                                            }
                                            Err(e) => {
                                                let mut guard = first_err
                                                    .lock()
                                                    .unwrap_or_else(|e| e.into_inner());
                                                if guard.is_none() {
                                                    *guard = Some(e);
                                                }
                                                break;
                                            }
                                        }
                                    }
                                    if let Some(reason) = viol {
                                        earliest_fail_offset.fetch_min(offset, Ordering::Release);
                                        failures
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .push((offset, seed_spec, rep, reason));
                                    }
                                }
                                Err(e) => {
                                    let mut guard =
                                        first_err.lock().unwrap_or_else(|e| e.into_inner());
                                    if guard.is_none() {
                                        *guard = Some(e);
                                    }
                                    break;
                                }
                            }
                        }
                    });
                }
            });
            let dt = t0.elapsed().as_secs_f64() * 1000.0;

            if let Some(e) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
                return Err(e);
            }
            let mut nondet_list = nondet_seeds.into_inner().unwrap_or_else(|e| e.into_inner());
            nondet_list.sort_by_key(|(offset, _)| *offset);
            if let Some((_, bad_seed)) = nondet_list.first() {
                eprintln!("NON-DETERMINISM DETECTED on cluster seed={bad_seed}");
                return Ok(to_exit_code(EXIT_NONDETERMINISM));
            }
            let mut fail_list = failures.into_inner().unwrap_or_else(|e| e.into_inner());
            fail_list.sort_by_key(|(offset, _, _, _)| *offset);
            if stop_on_first && fail_list.len() > 1 {
                fail_list.truncate(1);
            }

            println!(
                "cluster-swarm base_seed={} workers={} executed={}/{} failures={} elapsed={:.1}ms",
                base_seed,
                workers,
                executed.load(Ordering::Relaxed),
                seeds,
                fail_list.len(),
                dt,
            );

            if let Some((_, fail_spec, fail_rep, reason)) = fail_list.first() {
                println!(
                    "  FAIL seed={} faults={} sockets_merkle={} violation={}",
                    fail_spec.seed,
                    fail_spec.faults.len(),
                    &fail_rep.final_sockets_merkle.to_hex()[..16],
                    reason,
                );
                let replay_cmd = make_replay_cmd(fail_spec.seed);
                let rule_id = SarifRuleId::classify(reason, reason);
                if let Some(ref elle_path) = export_elle {
                    let txns = parse_elle_txns_from_outcomes(&fail_rep.outcomes);
                    export_elle_history_json(elle_path, &txns)?;
                    println!(
                        "  elle history exported={} ({} ops)",
                        elle_path.display(),
                        txns.len()
                    );
                }
                if let Some(ref pf_path) = perfetto {
                    let (raw_b, zst_b) = export_perfetto_pftrace(pf_path, &fail_rep.trace_entries)?;
                    println!(
                        "  perfetto exported={} ({} entries, {}B proto -> {}B zstd)",
                        pf_path.display(),
                        fail_rep.trace_entries.len(),
                        raw_b,
                        zst_b
                    );
                }
                if let Some(ref hp) = html_report {
                    let bytes = export_html_report(
                        hp,
                        &HtmlReportInput {
                            title: format!("WASI Cluster: {}", manifest.display()),
                            seed: fail_spec.seed,
                            status: ReportStatus::Failed(reason.clone()),
                            merkle_root: fail_rep.final_sockets_merkle.to_hex(),
                            replay_cmd: Some(replay_cmd.clone()),
                            entries: fail_rep.trace_entries.clone(),
                            sometimes_counts: std::collections::BTreeMap::new(),
                            missing_sometimes: Vec::new(),
                            guidance: None,
                            assertion_matrix: {
                                let m = wasi_report_assertion_matrix(fail_rep);
                                (!m.is_empty()).then_some(m)
                            },
                        },
                    )?;
                    println!("  html_report exported={} ({bytes}B)", hp.display());
                }
                if let Some(ref sarif_path) = sarif {
                    let findings: Vec<SarifFinding> = fail_list
                        .iter()
                        .map(|(_, f_spec, f_rep, f_reason)| SarifFinding {
                            rule_id: SarifRuleId::classify(f_reason, f_reason),
                            message: f_reason.clone(),
                            artifact_uri: manifest.to_string_lossy().to_string(),
                            location: None,
                            seed: f_spec.seed,
                            merkle_root: f_rep.final_sockets_merkle.to_hex(),
                            replay_command: make_replay_cmd(f_spec.seed),
                        })
                        .collect();
                    let bytes = export_sarif_2_1_0(sarif_path, &findings)?;
                    println!("  sarif exported={} ({bytes}B)", sarif_path.display());
                }
                if let Some(ref tb_path) = triage_bundle {
                    let tail_start = fail_rep.trace_entries.len().saturating_sub(128);
                    let bundle = TriageBundle {
                        schema_version: TRIAGE_BUNDLE_SCHEMA_VERSION,
                        tool_version: env!("CARGO_PKG_VERSION").to_string(),
                        rule_id: rule_id.as_str().to_string(),
                        seed: fail_spec.seed,
                        target_blake3: hash_file_bytes(raw.as_bytes()).to_hex(),
                        merkle_root: fail_rep.final_sockets_merkle.to_hex(),
                        replay_command: replay_cmd,
                        violation_kind: violation_class(reason).to_string(),
                        violation_message: reason.clone(),
                        fault_count: fail_spec.faults.len(),
                        fault_summary: fail_spec.faults.iter().map(|f| format!("{f:?}")).collect(),
                        trace_tail: fail_rep.trace_entries[tail_start..]
                            .iter()
                            .map(TriageTraceRow::from_entry)
                            .collect(),
                        symbolized_frames: Vec::new(),
                        assertion_matrix: wasi_report_assertion_matrix(fail_rep)
                            .entries
                            .into_values()
                            .collect(),
                        truncated: false,
                    };
                    let bytes = bundle.write_to_file(tb_path)?;
                    println!("  triage_bundle exported={} ({bytes}B)", tb_path.display());
                }
                if let Some(out_path) = shrink_out {
                    let orig_faults = fail_spec.faults.len();
                    let (min_spec, evals) =
                        shrink_manifest_faults(base_dir, fail_spec, reason, check_isolation)?;
                    save_shrunk_manifest(base_dir, &out_path, &min_spec)?;
                    println!(
                        "  shrunk faults: {} -> {} (evals={evals}) saved={}",
                        orig_faults,
                        min_spec.faults.len(),
                        out_path.display()
                    );
                }
                return Ok(to_exit_code(EXIT_VIOLATION));
            }

            let need_pass_exports =
                export_elle.is_some() || perfetto.is_some() || html_report.is_some();
            if need_pass_exports {
                let mut rep_spec = spec.clone();
                apply_fuzz_faults(&mut rep_spec, fuzz_faults, fuzz_window_ms);
                let (rep1, viol1) = check_manifest_violation(base_dir, &rep_spec, check_isolation)?;
                if let Some(code) = evaluate_pass_export_violation(
                    rep_spec.seed,
                    viol1.as_deref(),
                    check_determinism,
                ) {
                    return Ok(code);
                }
                if let Some(ref elle_path) = export_elle {
                    let txns = parse_elle_txns_from_outcomes(&rep1.outcomes);
                    export_elle_history_json(elle_path, &txns)?;
                    println!(
                        "  elle history exported={} ({} ops)",
                        elle_path.display(),
                        txns.len()
                    );
                }
                if let Some(ref pf_path) = perfetto {
                    let (raw_b, zst_b) = export_perfetto_pftrace(pf_path, &rep1.trace_entries)?;
                    println!(
                        "  perfetto exported={} ({} entries, {}B proto -> {}B zstd)",
                        pf_path.display(),
                        rep1.trace_entries.len(),
                        raw_b,
                        zst_b
                    );
                }
                if let Some(ref hp) = html_report {
                    let bytes = export_html_report(
                        hp,
                        &HtmlReportInput {
                            title: format!("WASI Cluster: {}", manifest.display()),
                            seed: rep_spec.seed,
                            status: ReportStatus::Passed,
                            merkle_root: rep1.final_sockets_merkle.to_hex(),
                            replay_cmd: Some(make_replay_cmd(rep_spec.seed)),
                            entries: rep1.trace_entries.clone(),
                            sometimes_counts: std::collections::BTreeMap::new(),
                            missing_sometimes: Vec::new(),
                            guidance: None,
                            assertion_matrix: {
                                let m = wasi_report_assertion_matrix(&rep1);
                                (!m.is_empty()).then_some(m)
                            },
                        },
                    )?;
                    println!("  html_report exported={} ({bytes}B)", hp.display());
                }
            }
            if let Some(ref sarif_path) = sarif {
                let bytes = export_sarif_2_1_0(sarif_path, &[])?;
                println!("  sarif exported={} ({bytes}B)", sarif_path.display());
            }
            Ok(to_exit_code(EXIT_PASS))
        }
        Command::Wasip3(args) => {
            let crate::Wasip3Args {
                component,
                seed,
                fuel,
                check_determinism,
                args,
                env,
            } = *args;
            let wasm_bytes = std::fs::read(&component)?;
            let mut full_args = vec![
                component
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "guest.wasm".to_string()),
            ];
            full_args.extend(args);

            let mut parsed_env = Vec::with_capacity(env.len());
            for item in env {
                let Some((k, v)) = item.split_once('=') else {
                    return Err(DetError::Simulation(format!(
                        "invalid --env `{item}` (expected KEY=VALUE)"
                    )));
                };
                parsed_env.push((k.to_string(), v.to_string()));
            }

            let mut cfg = DetWasiConfig {
                seed: Seed64(seed),
                args: full_args,
                env: parsed_env,
                fuel_budget: fuel,
                ..Default::default()
            };
            if let Some(limit) = wasi_max_mem {
                cfg.max_memory_bytes = limit;
            }

            #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
            let t0 = Instant::now();
            let mut vfs1 = DetVfs::new();
            let r1 = run_wasip3_bytes(&wasm_bytes, cfg.clone(), &mut vfs1)?;
            let dt = t0.elapsed().as_secs_f64() * 1000.0;

            if check_determinism {
                let mut vfs2 = DetVfs::new();
                let r2 = run_wasip3_bytes(&wasm_bytes, cfg, &mut vfs2)?;
                if r1.exit_code != r2.exit_code
                    || r1.final_time != r2.final_time
                    || r1.stdout != r2.stdout
                    || r1.stderr != r2.stderr
                    || r1.vfs_merkle_root != r2.vfs_merkle_root
                {
                    eprintln!("NON-DETERMINISM DETECTED on wasip3 seed={seed}");
                    return Ok(to_exit_code(EXIT_NONDETERMINISM));
                }
            }

            if !r1.stdout.is_empty() {
                print!("{}", String::from_utf8_lossy(&r1.stdout));
            }
            if !r1.stderr.is_empty() {
                eprint!("{}", String::from_utf8_lossy(&r1.stderr));
            }
            println!(
                "wasip3 seed={seed} exit={} virtual_t={}ms sleeps={} fuel={} elapsed={:.2}ms vfs_merkle={}",
                r1.exit_code,
                r1.final_time.as_ms(),
                r1.virtual_sleeps,
                r1.fuel_consumed,
                dt,
                &r1.vfs_merkle_root.to_hex()[..16],
            );
            if r1.exit_code != 0 {
                return Ok(to_exit_code(EXIT_VIOLATION));
            }
            Ok(to_exit_code(EXIT_PASS))
        }

        Command::Pathfinder(args) => {
            let crate::PathfinderArgs {
                component,
                seed,
                workload_args,
                recover_args,
                max_cuts,
                double_crash,
                fuel,
            } = *args;
            let wasm_bytes = std::fs::read(&component)?;
            let prog = component
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "guest.wasm".to_string());
            let mut w_args = vec![prog.clone()];
            w_args.extend(workload_args);
            let mut r_args = vec![prog];
            r_args.extend(recover_args);

            #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
            let t0 = Instant::now();
            let rep = run_wasip2_pathfinder_with_mem_limit(
                &wasm_bytes,
                Seed64(seed),
                w_args,
                r_args,
                max_cuts,
                double_crash,
                fuel,
                wasi_max_mem.unwrap_or(64 * 1024 * 1024),
            )?;
            let dt = t0.elapsed().as_secs_f64() * 1000.0;

            println!(
                "pathfinder seed={} persistence_ops={} single_cuts={} double_cuts={} failures={} elapsed={:.1}ms",
                seed,
                rep.persistence_ops,
                rep.single_crash_cuts.len(),
                rep.double_crash_cuts.len(),
                rep.total_failures,
                dt
            );
            for cut in rep
                .single_crash_cuts
                .iter()
                .chain(rep.double_crash_cuts.iter())
            {
                let status = cut.violation.as_deref().unwrap_or("OK");
                println!(
                    "  [pass={}] cut={:<34} crash_vfs={} exit={} status={}",
                    cut.pass,
                    cut.label,
                    &cut.crash_vfs_merkle.to_hex()[..16],
                    cut.outcome.exit_code,
                    status
                );
            }
            if rep.total_failures > 0 {
                Ok(to_exit_code(EXIT_VIOLATION))
            } else {
                Ok(to_exit_code(EXIT_PASS))
            }
        }

        _ => unreachable!(),
    }
}

fn parse_persistence_profile(prof: &str) -> Result<PersistenceProfile, DetError> {
    match prof.to_ascii_lowercase().as_str() {
        "strict" | "posix" | "strict_posix" | "strict-posix" => Ok(PersistenceProfile::StrictPosix),
        "ext4" | "ext4_ordered" | "ext4-ordered" => Ok(PersistenceProfile::Ext4Ordered),
        "ext4-writeback" | "ext4_writeback" | "writeback" => Ok(PersistenceProfile::Ext4Writeback),
        "xfs" | "xfs_reorder" | "xfs-reorder" => Ok(PersistenceProfile::XfsReorder),
        other => Err(DetError::Simulation(format!(
            "invalid --persistence-profile `{other}` (expected `strict`, `ext4`, `ext4-writeback`, or `xfs`)"
        ))),
    }
}

/// Surfaces any unexpected violation returned during post-swarm export replay,
/// regardless of whether `--check-determinism` was enabled.
fn evaluate_pass_export_violation(
    seed: u64,
    viol: Option<&str>,
    check_determinism: bool,
) -> Option<ExitCode> {
    let reason = viol?;
    if check_determinism {
        eprintln!(
            "NON-DETERMINISM DETECTED on cluster seed={seed} (unexpected violation: {reason})"
        );
        Some(to_exit_code(EXIT_NONDETERMINISM))
    } else {
        eprintln!("  FAIL seed={seed} violation={reason}");
        Some(to_exit_code(EXIT_VIOLATION))
    }
}

/// Checks determinism across every seed in `base_seed..base_seed+seeds`, returning
/// the first failing seed (lowest offset) if any seed diverges.
#[cfg(test)]
fn find_first_nondeterministic_seed<F>(
    base_seed: u64,
    seeds: u64,
    mut is_deterministic: F,
) -> Option<u64>
where
    F: FnMut(u64) -> bool,
{
    for offset in 0..seeds {
        let seed = base_seed.wrapping_add(offset);
        if !is_deterministic(seed) {
            return Some(seed);
        }
    }
    None
}

#[cfg(test)]
mod cli_unit_tests {
    use super::*;
    use detwasm_runtime::wasi_core::WasiP2RunOutcome;
    use detwasm_verify::oracle::IsolationAnomaly;

    #[test]
    fn parse_elle_txns_detects_multi_op_g2_item_write_skew() {
        let mk = |node: u32, stdout: &[u8]| WasiP2RunOutcome {
            node_id: NodeId(node),
            exit_code: 0,
            final_time: SimTimeNs(0),
            virtual_sleeps: 0,
            fuel_consumed: 0,
            stdout: stdout.to_vec(),
            stderr: Vec::new(),
            vfs_merkle_root: PageHash([0u8; 32]),
            sockets_merkle_root: PageHash([0u8; 32]),
            coverage: None,
            cmplog_sample: Vec::new(),
        };
        let outcomes = vec![
            mk(
                0,
                b"TXN 1 BEGIN 0\nTXN 1 WRITE 1 10\nTXN 1 WRITE 2 20\nTXN 1 COMMIT 5\nTXN 2 BEGIN 10\nTXN 2 READ 1 VAL 10\nTXN 2 READ 2 VAL 20\nTXN 2 WRITE 1 11\nTXN 2 COMMIT 25\n",
            ),
            mk(
                1,
                b"TXN 3 BEGIN 12\nTXN 3 READ 1 VAL 10\nTXN 3 READ 2 VAL 20\nTXN 3 WRITE 2 21\nTXN 3 COMMIT 28\n",
            ),
        ];
        let txns = parse_elle_txns_from_outcomes(&outcomes);
        assert_eq!(txns.len(), 3);
        let report = check_elle_isolation(&txns);
        assert!(
            report
                .anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::G2ItemWriteSkew { .. })),
            "expected G2-item Write Skew from multi-op TXN logs, got {:?}",
            report.anomalies
        );
    }

    #[test]
    fn parse_elle_txns_handles_reused_txn_ids_append_and_array_reads() {
        let out = detwasm_runtime::wasi_p2::WasiP2RunOutcome {
            node_id: NodeId(0),
            exit_code: 0,
            final_time: SimTimeNs::from_ms(100),
            virtual_sleeps: 0,
            fuel_consumed: 0,
            stdout: concat!(
                "TXN 1 BEGIN 10\n",
                "TXN 1 APPEND 7 101\n",
                "TXN 1 COMMIT 20\n",
                "TXN 1 BEGIN 30\n",
                "TXN 1 READ 7 LIST [101]\n",
                "TXN 1 COMMIT 40\n"
            )
            .as_bytes()
            .to_vec(),
            stderr: Vec::new(),
            vfs_merkle_root: detwasm_types::PageHash([0u8; 32]),
            sockets_merkle_root: detwasm_types::PageHash([0u8; 32]),
            coverage: None,
            cmplog_sample: Vec::new(),
        };
        let txns = parse_elle_txns_from_outcomes(&[out]);
        assert_eq!(txns.len(), 2);
        assert_eq!(
            txns[0].ops,
            vec![ElleMicroOp::Append {
                key: 7,
                value: serde_json::json!(101)
            }]
        );
        assert_eq!(
            txns[1].ops,
            vec![ElleMicroOp::Read {
                key: 7,
                value: Some(serde_json::json!([101]))
            }]
        );
    }

    #[test]
    fn parse_detwasm_event_jsonl_supports_kv_and_elle_txns() {
        let out = detwasm_runtime::wasi_p2::WasiP2RunOutcome {
            node_id: NodeId(0),
            exit_code: 0,
            final_time: SimTimeNs::from_ms(50),
            virtual_sleeps: 0,
            fuel_consumed: 0,
            stdout: concat!(
                r#"DETWASM_EVENT {"kind":"kv_op","op":"put","key":1,"val":99,"invoke_ms":1,"return_ms":5}"#,
                "\n",
                r#"DETWASM_EVENT {"kind":"kv_op","op":"get","key":1,"val":99,"invoke_ms":6,"return_ms":10}"#,
                "\n",
                r#"DETWASM_EVENT {"kind":"txn","client":0,"invoke_ms":1,"return_ms":5,"status":"ok","ops":[{"op":"w","key":1,"value":10},{"op":"w","key":2,"value":20}]}"#,
                "\n",
                r#"DETWASM_EVENT {"kind":"txn","client":0,"invoke_ms":10,"return_ms":20,"status":"ok","ops":[{"op":"r","key":1,"value":10},{"op":"r","key":2,"value":20},{"op":"w","key":1,"value":11}]}"#,
                "\n",
                r#"DETWASM_EVENT {"kind":"txn","client":1,"invoke_ms":12,"return_ms":22,"status":"ok","ops":[{"op":"r","key":1,"value":10},{"op":"r","key":2,"value":20},{"op":"w","key":2,"value":21}]}"#,
                "\n",
            )
            .as_bytes()
            .to_vec(),
            stderr: Vec::new(),
            vfs_merkle_root: PageHash([0u8; 32]),
            sockets_merkle_root: PageHash([0u8; 32]),
            coverage: None,
            cmplog_sample: Vec::new(),
        };
        let hist = parse_kv_history_from_outcomes(std::slice::from_ref(&out));
        assert_eq!(hist.len(), 2);
        let txns = parse_elle_txns_from_outcomes(&[out]);
        assert_eq!(txns.len(), 3);
        let iso = check_elle_isolation(&txns);
        assert!(
            iso.anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::G2ItemWriteSkew { .. })),
            "expected DETWASM_EVENT JSONL to detect G2-item write skew, got {:?}",
            iso.anomalies
        );
    }

    #[test]
    fn evaluate_manifest_liveness_detects_unrecovered_tail_and_passes_clean_recovery() {
        let manifest: WasiClusterManifest = serde_json::from_str(
            r#"{
                "seed": 7,
                "check_liveness": true,
                "liveness_healing_tail_ms": 1000,
                "use_pooling_allocator": true,
                "swizzle_clog": { "clog_duration_ns": 100000000, "max_clogged_links": 2 },
                "grey_failure": { "pareto_scale_ns": 5000000, "pareto_alpha_x100": 150, "pareto_max_ns": 50000000 },
                "nodes": []
            }"#,
        )
        .expect("parse v0.4.0 manifest");
        assert!(manifest.check_liveness);
        assert!(manifest.use_pooling_allocator);
        assert!(manifest.swizzle_clog.is_some());
        assert_eq!(manifest.grey_failure.pareto_scale_ns, 5_000_000);

        let make_report = |stdout: &str| detwasm_runtime::wasi_p2::WasiClusterReport {
            outcomes: vec![detwasm_runtime::wasi_p2::WasiP2RunOutcome {
                node_id: NodeId(0),
                exit_code: 0,
                final_time: SimTimeNs::from_ms(2_000),
                virtual_sleeps: 0,
                fuel_consumed: 0,
                stdout: stdout.as_bytes().to_vec(),
                stderr: Vec::new(),
                vfs_merkle_root: PageHash::ZERO,
                sockets_merkle_root: PageHash::ZERO,
                coverage: None,
                cmplog_sample: Vec::new(),
            }],
            final_sockets_merkle: PageHash::ZERO,
            trace_entries: Vec::new(),
            prior_assertions: detwasm_sim::AssertionMatrix::default(),
            coverage_summary: None,
            final_vfs_snapshots: Vec::new(),
        };

        // Healthy stabilization during the post-fault healing tail passes.
        let healthy = make_report(concat!(
            "DETWASM_EVENT {\"kind\":\"liveness\",\"time_ms\":100,\"ok\":false,\"fault_active\":true}\n",
            "DETWASM_EVENT {\"kind\":\"liveness\",\"time_ms\":200,\"ok\":false,\"fault_active\":false}\n",
            "DETWASM_EVENT {\"kind\":\"liveness\",\"time_ms\":400,\"ok\":true,\"fault_active\":false}\n",
            "DETWASM_EVENT {\"kind\":\"liveness\",\"time_ms\":1800,\"ok\":true,\"fault_active\":false}\n",
        ));
        assert!(evaluate_manifest_liveness(&manifest, &healthy).is_none());

        // Never recovering across the 1000ms healing tail triggers LIVENESS_VIOLATION.
        let stuck = make_report(concat!(
            "DETWASM_EVENT {\"kind\":\"liveness\",\"time_ms\":100,\"ok\":false,\"fault_active\":true}\n",
            "DETWASM_EVENT {\"kind\":\"liveness\",\"time_ms\":200,\"ok\":false,\"fault_active\":false}\n",
            "DETWASM_EVENT {\"kind\":\"liveness\",\"time_ms\":1800,\"ok\":false,\"fault_active\":false}\n",
        ));
        let err = evaluate_manifest_liveness(&manifest, &stuck)
            .expect("stuck recovery must trigger liveness violation");
        assert!(err.starts_with("LIVENESS_VIOLATION:"));
    }

    #[test]
    fn evaluate_manifest_liveness_tracks_per_node_health_and_prefault_crashes() {
        let manifest: WasiClusterManifest = serde_json::from_str(
            r#"{
                "seed": 9,
                "check_liveness": true,
                "liveness_healing_tail_ms": 500,
                "nodes": [],
                "faults": [{ "PartitionNode": { "at_ms": 1000, "node": 0, "isolated": true } }]
            }"#,
        )
        .expect("parse manifest");

        // Multi-node: node 0 reports ok=true at the exact same timestamps node 1 stays ok=false.
        // Node 0 MUST NOT mask node 1's liveness failure.
        let multi = detwasm_runtime::wasi_p2::WasiClusterReport {
            outcomes: vec![
                detwasm_runtime::wasi_p2::WasiP2RunOutcome {
                    node_id: NodeId(0),
                    exit_code: 0,
                    final_time: SimTimeNs::from_ms(1_500),
                    virtual_sleeps: 0,
                    fuel_consumed: 0,
                    stdout: concat!(
                        "DETWASM_EVENT {\"kind\":\"liveness\",\"time_ms\":100,\"ok\":true,\"fault_active\":false}\n",
                        "DETWASM_EVENT {\"kind\":\"liveness\",\"time_ms\":1000,\"ok\":true,\"fault_active\":false}\n",
                    )
                    .as_bytes()
                    .to_vec(),
                    stderr: Vec::new(),
                    vfs_merkle_root: PageHash::ZERO,
                    sockets_merkle_root: PageHash::ZERO,
            coverage: None,
            cmplog_sample: Vec::new(),
                },
                detwasm_runtime::wasi_p2::WasiP2RunOutcome {
                    node_id: NodeId(1),
                    exit_code: 0,
                    final_time: SimTimeNs::from_ms(1_500),
                    virtual_sleeps: 0,
                    fuel_consumed: 0,
                    stdout: concat!(
                        "DETWASM_EVENT {\"kind\":\"liveness\",\"time_ms\":100,\"ok\":false,\"fault_active\":false}\n",
                        "DETWASM_EVENT {\"kind\":\"liveness\",\"time_ms\":1000,\"ok\":false,\"fault_active\":false}\n",
                    )
                    .as_bytes()
                    .to_vec(),
                    stderr: Vec::new(),
                    vfs_merkle_root: PageHash::ZERO,
                    sockets_merkle_root: PageHash::ZERO,
            coverage: None,
            cmplog_sample: Vec::new(),
                },
            ],
            final_sockets_merkle: PageHash::ZERO,
            trace_entries: Vec::new(),
            prior_assertions: detwasm_sim::AssertionMatrix::default(),
            coverage_summary: None,
                final_vfs_snapshots: Vec::new(),
        };
        let multi_err = evaluate_manifest_liveness(&manifest, &multi)
            .expect("node 1 unhealthy must not be masked by node 0 ok=true");
        assert!(multi_err.starts_with("LIVENESS_VIOLATION:"));

        // Pre-fault crash with non-zero exit code and no liveness markers must FAIL liveness.
        let crashed_early = detwasm_runtime::wasi_p2::WasiClusterReport {
            outcomes: vec![detwasm_runtime::wasi_p2::WasiP2RunOutcome {
                node_id: NodeId(0),
                exit_code: 1,
                final_time: SimTimeNs::from_ms(200),
                virtual_sleeps: 0,
                fuel_consumed: 0,
                stdout: Vec::new(),
                stderr: Vec::new(),
                vfs_merkle_root: PageHash::ZERO,
                sockets_merkle_root: PageHash::ZERO,
                coverage: None,
                cmplog_sample: Vec::new(),
            }],
            final_sockets_merkle: PageHash::ZERO,
            trace_entries: Vec::new(),
            prior_assertions: detwasm_sim::AssertionMatrix::default(),
            coverage_summary: None,
            final_vfs_snapshots: Vec::new(),
        };
        let early_err = evaluate_manifest_liveness(&manifest, &crashed_early)
            .expect("pre-fault non-zero exit must fail liveness");
        assert!(early_err.starts_with("LIVENESS_VIOLATION:"));
    }

    #[test]
    fn format_cluster_replay_cmd_preserves_all_active_flags() {
        let cmd = format_cluster_replay_cmd(&ClusterReplayCmdArgs {
            manifest: std::path::Path::new("cluster.json"),
            seed: 42,
            mem_limit_mib: Some(32),
            wasi: Some("p3"),
            fuzz_faults: 5,
            fuzz_window_ms: 250,
            check_isolation: true,
            check_liveness: true,
            read_bitrot_ppm: Some(100),
            write_misdirect_ppm: Some(200),
            crash_corrupt_ppm: Some(300),
            fsync_eio_ppm: Some(400),
            persistence_profile: Some("ext4"),
            phantom_write_ppm: Some(500),
            swizzle_clog_ms: Some(50),
            grey_pareto_ms: Some(10),
            grey_pareto_alpha_x100: Some(180),
            grey_pareto_max_ms: Some(90),
            grey_bandwidth_bps: Some(65536),
            grey_burst_bytes: Some(4096),
            grey_asymmetric_drop: &["0:1".to_string()],
            grey_slow_loris: &["1:2".to_string()],
            isolate_loopback: true,
            pooling_allocator: true,
            disk_fail_slow: true,
        });
        for expected in [
            "--mem-limit-mib 32",
            "cluster cluster.json --seed 42",
            "--wasi p3",
            "--fuzz-faults 5 --fuzz-window-ms 250",
            "--check-isolation",
            "--check-liveness",
            "--read-bitrot-ppm 100",
            "--write-misdirect-ppm 200",
            "--crash-corrupt-ppm 300",
            "--fsync-eio-ppm 400",
            "--persistence-profile ext4",
            "--phantom-write-ppm 500",
            "--swizzle-clog-ms 50",
            "--grey-pareto-ms 10",
            "--grey-pareto-alpha-x100 180",
            "--grey-pareto-max-ms 90",
            "--grey-bandwidth-bps 65536",
            "--grey-burst-bytes 4096",
            "--grey-asymmetric-drop 0:1",
            "--grey-slow-loris 1:2",
            "--isolate-loopback",
            "--pooling-allocator",
            "--disk-fail-slow",
        ] {
            assert!(cmd.contains(expected), "missing `{expected}` in `{cmd}`");
        }
    }

    #[test]
    fn partial_disk_fault_config_and_power_loss_crash_use_serde_defaults() {
        let partial: detwasm_runtime::vfs::DiskFaultConfig =
            serde_json::from_str(r#"{"persistence_profile":"Ext4Writeback"}"#).unwrap();
        assert_eq!(partial.torn_write_prob_ppm, 500_000);
        assert!(partial.drop_unfsynced_creates);
        assert!(!partial.require_parent_dir_sync);
        assert_eq!(
            partial.persistence_profile,
            detwasm_runtime::vfs::PersistenceProfile::Ext4Writeback
        );

        let fault: detwasm_runtime::wasi_core::WasiClusterFault = serde_json::from_str(
            r#"{"PowerLossCrash":{"at_ms":5,"node":0,"restart_args":["recover"]}}"#,
        )
        .unwrap();
        match fault {
            detwasm_runtime::wasi_core::WasiClusterFault::PowerLossCrash { disk_cfg, .. } => {
                assert_eq!(disk_cfg, detwasm_runtime::vfs::DiskFaultConfig::default());
            }
            other => panic!("unexpected fault: {other:?}"),
        }
    }

    #[test]
    fn format_wasi_trap_summary_preserves_cause_and_guest_stderr() {
        let msg = "node 1 wasi p2 trap: error while executing at wasm backtrace:
    0: 0x10 - app.wasm!abort

Caused by:
    wasm trap: wasm `unreachable` instruction executed | stderr=thread 'main' panicked at 'boom'";
        let s = super::format_wasi_trap_summary(msg);
        assert!(s.contains("node 1 wasi p2 trap"), "got: {s}");
        assert!(s.contains("wasm trap:"), "got: {s}");
        assert!(
            s.contains("stderr=thread 'main' panicked at 'boom'"),
            "got: {s}"
        );
    }

    #[test]
    fn parse_persistence_profile_supports_ext4_writeback_and_rejects_unknown() {
        assert_eq!(
            parse_persistence_profile("strict").unwrap(),
            PersistenceProfile::StrictPosix
        );
        assert_eq!(
            parse_persistence_profile("ext4").unwrap(),
            PersistenceProfile::Ext4Ordered
        );
        assert_eq!(
            parse_persistence_profile("ext4-writeback").unwrap(),
            PersistenceProfile::Ext4Writeback
        );
        assert_eq!(
            parse_persistence_profile("ext4_writeback").unwrap(),
            PersistenceProfile::Ext4Writeback
        );
        assert_eq!(
            parse_persistence_profile("xfs").unwrap(),
            PersistenceProfile::XfsReorder
        );
        assert!(parse_persistence_profile("ntfs").is_err());
    }

    #[test]
    fn pass_export_violation_is_never_ignored_and_multi_seed_determinism_checks_all_seeds() {
        assert_eq!(evaluate_pass_export_violation(0, None, false), None);
        assert_eq!(
            evaluate_pass_export_violation(0, Some("linearizability mismatch"), false),
            Some(to_exit_code(EXIT_VIOLATION))
        );
        assert_eq!(
            evaluate_pass_export_violation(0, Some("linearizability mismatch"), true),
            Some(to_exit_code(EXIT_NONDETERMINISM))
        );
        // Non-determinism on a non-zero seed (seed 12) must be detected.
        let found = find_first_nondeterministic_seed(10, 5, |seed| seed != 12);
        assert_eq!(found, Some(12));
        assert_eq!(find_first_nondeterministic_seed(10, 5, |_| true), None);
    }
}
