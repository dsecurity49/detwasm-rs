#![deny(clippy::disallowed_types)]
//! WASI Preview 1/2/3 CLI commands (`wasip1`, `wasip2`, `wasip3`, `cluster`, `pathfinder`).

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
#[allow(clippy::disallowed_types)]
use std::time::Instant;

use detwasm_runtime::run_wasi_manifest;
use detwasm_runtime::sockets::DetSocketHub;
use detwasm_runtime::vfs::DetVfs;
use detwasm_runtime::wasi_core::{
    DetWasiConfig, WasiVersion, parse_wasi_property_markers, sort_cluster_faults,
    synthesize_fuzz_faults,
};
use detwasm_runtime::wasi_p1::run_wasip1_bytes;
use detwasm_runtime::wasi_p2::{
    DetWasiP2Config, WasiClusterManifest, run_wasip2_bytes, run_wasip2_pathfinder,
};
use detwasm_runtime::wasi_p3::run_wasip3_bytes;
use detwasm_types::{DetError, NodeId, PageHash, Seed64, SimTimeNs};
use detwasm_verify::oracle::{
    ElleMicroOp, ElleTxnOp, ElleTxnStatus, HistoryOp, KvInput, KvOutput, KvRegisterModel,
    LinearizabilityOracle, LinearizabilityResult, check_elle_isolation, export_elle_history_json,
    kv_history_to_elle_txns,
};
use detwasm_verify::perfetto::export_perfetto_pftrace;
use detwasm_verify::report::{HtmlReportInput, ReportStatus, export_html_report};

use crate::Command;

fn parse_kv_history_from_outcomes(
    outcomes: &[detwasm_runtime::wasi_p2::WasiP2RunOutcome],
) -> Vec<HistoryOp<KvInput, KvOutput>> {
    let mut history = Vec::new();
    let mut op_id = 0usize;
    for out in outcomes {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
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

/// Parses multi-operation `TXN` lines from WASI cluster stdout for native Adya/Elle isolation
/// checking (`G0`, `G1a`, `G1b`, `G1c`, `G-single`, `G2-item` Write Skew, `StrictSerializability`).
///
/// Supported stdout line grammar:
/// - `TXN <txn_id> BEGIN <invoke_ms>`
/// - `TXN <txn_id> READ <key> VAL <val>` / `TXN <txn_id> READ <key> NONE`
/// - `TXN <txn_id> WRITE <key> <val>`
/// - `TXN <txn_id> COMMIT <return_ms>` / `TXN <txn_id> ABORT <return_ms>`
///
/// Falls back to single-statement `kv_history_to_elle_txns` when no `TXN` lines are emitted.
fn parse_elle_txns_from_outcomes(
    outcomes: &[detwasm_runtime::wasi_p2::WasiP2RunOutcome],
) -> Vec<ElleTxnOp> {
    let mut txns: Vec<ElleTxnOp> = Vec::new();
    let mut active: BTreeMap<(u32, u64), usize> = BTreeMap::new();
    for out in outcomes {
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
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
) -> Result<(detwasm_runtime::wasi_p2::WasiClusterReport, Option<String>), DetError> {
    let report = match run_wasi_manifest(base_dir, manifest) {
        Ok(rep) => rep,
        Err(DetError::Runtime(msg))
            if msg.contains("wasi p2 trap") || msg.contains("wasip3 trap") =>
        {
            let summary = msg.lines().next().unwrap_or(&msg).to_string();
            let empty = detwasm_runtime::wasi_p2::WasiClusterReport {
                outcomes: Vec::new(),
                final_sockets_merkle: PageHash::ZERO,
                trace_entries: Vec::new(),
            };
            return Ok((empty, Some(format!("GUEST TRAP: {summary}"))));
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

fn check_manifest_determinism(
    base_dir: &std::path::Path,
    manifest: &WasiClusterManifest,
    rep1: &detwasm_runtime::wasi_p2::WasiClusterReport,
    viol1: &Option<String>,
) -> Result<bool, DetError> {
    let (rep2, viol2) = check_manifest_violation(base_dir, manifest)?;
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
    let f = std::fs::File::create(out_path)?;
    serde_json::to_writer_pretty(f, &portable)
        .map_err(|e| DetError::Simulation(format!("write shrunk manifest: {e}")))
}

fn violation_class(msg: &str) -> &str {
    msg.split(':').next().unwrap_or(msg).trim()
}

fn shrink_manifest_faults(
    base_dir: &std::path::Path,
    manifest: &WasiClusterManifest,
    target_violation: &str,
) -> Result<(WasiClusterManifest, usize), DetError> {
    let target_cls = violation_class(target_violation);
    let mut current = manifest.faults.clone();
    let mut evals = 0usize;
    let mut i = 0usize;
    while i < current.len() {
        let mut cand_faults = Vec::with_capacity(current.len() - 1);
        cand_faults.extend_from_slice(&current[..i]);
        cand_faults.extend_from_slice(&current[i + 1..]);
        let mut cand = manifest.clone();
        cand.faults = cand_faults;
        evals += 1;
        let (_, viol) = check_manifest_violation(base_dir, &cand)?;
        if viol
            .as_deref()
            .is_some_and(|v| violation_class(v) == target_cls)
        {
            current = cand.faults;
        } else {
            i += 1;
        }
    }
    let mut out = manifest.clone();
    out.faults = current;
    Ok((out, evals))
}


pub(crate) fn dispatch(cmd: Command) -> Result<ExitCode, DetError> {
    match cmd {
        Command::Wasip1 {
            module,
            seed,
            fuel,
            check_determinism,
            args,
            env,
        } => {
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
            let cfg = DetWasiConfig {
                seed: Seed64(seed),
                node_id: NodeId(0),
                args: full_args,
                env: parsed_env,
                fuel_budget: fuel,
                ..DetWasiConfig::default()
            };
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
                    return Ok(ExitCode::from(3));
                }
            }
            Ok(if out1.exit_code == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            })
        }
        Command::Wasip2 {
            component,
            seed,
            fuel,
            check_determinism,
            args,
            env,
        } => {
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

            let cfg = DetWasiP2Config {
                seed: Seed64(seed),
                args: full_args,
                env: parsed_env,
                fuel_budget: fuel,
                ..Default::default()
            };

            #[allow(clippy::disallowed_types)]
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
                    return Ok(ExitCode::from(3));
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
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Cluster {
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
            disk_fail_slow,
            perfetto,
            html_report,
        } => {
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

            if seeds == 1 {
                apply_fuzz_faults(&mut spec, fuzz_faults, fuzz_window_ms);
                #[allow(clippy::disallowed_types)]
                let t0 = Instant::now();
                let (rep1, viol1) = check_manifest_violation(base_dir, &spec)?;
                let dt = t0.elapsed().as_secs_f64() * 1000.0;

                if check_determinism && !check_manifest_determinism(base_dir, &spec, &rep1, &viol1)?
                {
                    eprintln!("NON-DETERMINISM DETECTED on cluster seed={}", spec.seed);
                    return Ok(ExitCode::from(3));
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
                    if !iso.anomalies.is_empty() {
                        for a in &iso.anomalies {
                            println!("    ANOMALY: {a:?}");
                        }
                        return Ok(ExitCode::from(1));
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
                            replay_cmd: Some(format!(
                                "detwasm cluster {} --seed {}",
                                manifest.display(),
                                spec.seed
                            )),
                            entries: rep1.trace_entries.clone(),
                            sometimes_counts: std::collections::BTreeMap::new(),
                            missing_sometimes: Vec::new(),
                            guidance: None,
                        },
                    )?;
                    println!("  html_report exported={} ({bytes}B)", hp.display());
                }

                if let Some(reason) = viol1 {
                    println!("  VIOLATION: {reason}");
                    if let Some(out_path) = shrink_out {
                        let orig_faults = spec.faults.len();
                        let (min_spec, evals) = shrink_manifest_faults(base_dir, &spec, &reason)?;
                        save_shrunk_manifest(base_dir, &out_path, &min_spec)?;
                        println!(
                            "  shrunk faults: {} -> {} (evals={evals}) saved={}",
                            orig_faults,
                            min_spec.faults.len(),
                            out_path.display()
                        );
                    }
                    return Ok(ExitCode::from(1));
                }
                return Ok(ExitCode::SUCCESS);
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
            let first_err: Mutex<Option<DetError>> = Mutex::new(None);

            #[allow(clippy::disallowed_types)]
            let t0 = Instant::now();
            std::thread::scope(|s| {
                for _ in 0..workers {
                    s.spawn(|| {
                        loop {
                            if first_err.lock().unwrap().is_some() {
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
                            match check_manifest_violation(base_dir, &seed_spec) {
                                Ok((rep, mut viol)) => {
                                    executed.fetch_add(1, Ordering::Relaxed);
                                    if viol.is_none() && check_isolation {
                                        let txns = parse_elle_txns_from_outcomes(&rep.outcomes);
                                        let iso = check_elle_isolation(&txns);
                                        if let Some(a) = iso.anomalies.first() {
                                            viol = Some(format!("elle isolation anomaly: {a:?}"));
                                        }
                                    }
                                    if let Some(reason) = viol {
                                        earliest_fail_offset.fetch_min(offset, Ordering::Release);
                                        failures
                                            .lock()
                                            .unwrap()
                                            .push((offset, seed_spec, rep, reason));
                                    }
                                }
                                Err(e) => {
                                    let mut guard = first_err.lock().unwrap();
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

            if let Some(e) = first_err.into_inner().unwrap() {
                return Err(e);
            }
            let mut fail_list = failures.into_inner().unwrap();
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
                if check_determinism
                    && !check_manifest_determinism(
                        base_dir,
                        fail_spec,
                        fail_rep,
                        &Some(reason.clone()),
                    )?
                {
                    eprintln!(
                        "NON-DETERMINISM DETECTED on cluster seed={}",
                        fail_spec.seed
                    );
                    return Ok(ExitCode::from(3));
                }
                println!(
                    "  FAIL seed={} faults={} sockets_merkle={} violation={}",
                    fail_spec.seed,
                    fail_spec.faults.len(),
                    &fail_rep.final_sockets_merkle.to_hex()[..16],
                    reason,
                );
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
                            replay_cmd: Some(format!(
                                "detwasm cluster {} --seed {}",
                                manifest.display(),
                                fail_spec.seed
                            )),
                            entries: fail_rep.trace_entries.clone(),
                            sometimes_counts: std::collections::BTreeMap::new(),
                            missing_sometimes: Vec::new(),
                            guidance: None,
                        },
                    )?;
                    println!("  html_report exported={} ({bytes}B)", hp.display());
                }
                if let Some(out_path) = shrink_out {
                    let orig_faults = fail_spec.faults.len();
                    let (min_spec, evals) = shrink_manifest_faults(base_dir, fail_spec, reason)?;
                    save_shrunk_manifest(base_dir, &out_path, &min_spec)?;
                    println!(
                        "  shrunk faults: {} -> {} (evals={evals}) saved={}",
                        orig_faults,
                        min_spec.faults.len(),
                        out_path.display()
                    );
                }
                return Ok(ExitCode::from(1));
            }

            if check_determinism {
                let mut det_spec = spec.clone();
                apply_fuzz_faults(&mut det_spec, fuzz_faults, fuzz_window_ms);
                let (rep1, viol1) = check_manifest_violation(base_dir, &det_spec)?;
                if !check_manifest_determinism(base_dir, &det_spec, &rep1, &viol1)? {
                    eprintln!("NON-DETERMINISM DETECTED on cluster seed={}", det_spec.seed);
                    return Ok(ExitCode::from(3));
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Command::Wasip3 {
            component,
            seed,
            fuel,
            check_determinism,
            args,
            env,
        } => {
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

            let cfg = DetWasiConfig {
                seed: Seed64(seed),
                args: full_args,
                env: parsed_env,
                fuel_budget: fuel,
                ..Default::default()
            };

            #[allow(clippy::disallowed_types)]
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
                    return Ok(ExitCode::from(3));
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
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        }


        Command::Pathfinder {
            component,
            seed,
            workload_args,
            recover_args,
            max_cuts,
            double_crash,
            fuel,
        } => {
            let wasm_bytes = std::fs::read(&component)?;
            let prog = component
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "guest.wasm".to_string());
            let mut w_args = vec![prog.clone()];
            w_args.extend(workload_args);
            let mut r_args = vec![prog];
            r_args.extend(recover_args);

            #[allow(clippy::disallowed_types)]
            let t0 = Instant::now();
            let rep = run_wasip2_pathfinder(
                &wasm_bytes,
                Seed64(seed),
                w_args,
                r_args,
                max_cuts,
                double_crash,
                fuel,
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
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }

        _ => unreachable!(),
    }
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
}
