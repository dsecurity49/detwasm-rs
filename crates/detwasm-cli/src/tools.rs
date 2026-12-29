#![deny(clippy::disallowed_types)]
//! Trace, diagnostic, scaffold, inspection, validation, completion, and bisect CLI commands.

use std::path::Path;
use std::process::ExitCode;

use clap::CommandFactory;
use detwasm_runtime::wasi_p2::WasiClusterManifest;
use detwasm_runtime::{DetEngineOptions, WasmActorBlueprint};
use detwasm_sim::{ChaosConfig, FaultTapeMode};
use detwasm_types::{DetError, PageHash, Seed64, trace_kind};
use detwasm_verify::ReproArtifact;
use detwasm_verify::perfetto::{export_perfetto_pftrace, export_perfetto_pftrace_v2};
use detwasm_verify::report::{HtmlReportInput, ReportStatus, export_html_report};
use detwasm_verify::trace::{
    DETTRACE_VERSION_V2, diff_traces, diff_traces_v2, export_trace_json, export_trace_v2_json,
    read_dettrace,
};

use crate::actor::build_cluster_from_blueprint;
use crate::exit_codes::{EXIT_DIVERGENCE, EXIT_PASS, to_exit_code};
use crate::triage::WasmSymbolizer;
use crate::{Cli, Command, actor_memory_limit_bytes, hash_file_bytes};

pub(crate) fn dispatch(cmd: Command, mem_limit_mib: Option<u64>) -> Result<ExitCode, DetError> {
    let max_memory_bytes = actor_memory_limit_bytes(mem_limit_mib);
    match cmd {
        Command::Trace(args) => {
            let crate::TraceArgs {
                trace,
                perfetto,
                export_json,
                html_report,
            } = *args;
            let tf = read_dettrace(&trace)?;
            let total_entries = if tf.header.version == DETTRACE_VERSION_V2 {
                tf.entries_v2.len()
            } else {
                tf.entries.len()
            };
            if let Some(ref pf) = perfetto {
                let (entry_count, raw_b, zst_b) =
                    if tf.header.version == DETTRACE_VERSION_V2 && !tf.entries_v2.is_empty() {
                        let (r, z) = export_perfetto_pftrace_v2(pf, &tf.entries_v2)?;
                        (tf.entries_v2.len(), r, z)
                    } else {
                        let (r, z) = export_perfetto_pftrace(pf, &tf.entries)?;
                        (tf.entries.len(), r, z)
                    };
                println!(
                    "trace seed={} entries={} perfetto={} ({}B proto -> {}B zstd)",
                    tf.header.seed.0,
                    entry_count,
                    pf.display(),
                    raw_b,
                    zst_b
                );
            }
            if let Some(ref jp) = export_json {
                if tf.header.version == DETTRACE_VERSION_V2 {
                    export_trace_v2_json(jp, &tf.entries_v2)?;
                } else {
                    export_trace_json(jp, &tf.entries)?;
                }
                println!(
                    "trace seed={} entries={} json={}",
                    tf.header.seed.0,
                    total_entries,
                    jp.display()
                );
            }
            if let Some(ref hp) = html_report {
                let has_viol = if tf.header.version == DETTRACE_VERSION_V2 {
                    tf.entries_v2
                        .iter()
                        .any(|e| e.kind() == trace_kind::VIOLATION)
                } else {
                    tf.entries
                        .iter()
                        .any(|e| e.event_kind == trace_kind::VIOLATION)
                };
                let merkle = if tf.header.version == DETTRACE_VERSION_V2 {
                    "n/a (v2)".to_string()
                } else {
                    tf.entries
                        .last()
                        .map(|e| PageHash(e.state_merkle_root).to_hex())
                        .unwrap_or_else(|| PageHash::ZERO.to_hex())
                };
                let report_entries = if tf.header.version == DETTRACE_VERSION_V2 {
                    tf.entries_v2
                        .iter()
                        .map(|e| e.to_legacy_v1([0u8; 32]))
                        .collect()
                } else {
                    tf.entries.clone()
                };
                let bytes = export_html_report(
                    hp,
                    &HtmlReportInput {
                        title: format!("Trace: {}", trace.display()),
                        seed: tf.header.seed.0,
                        status: if has_viol {
                            ReportStatus::Failed("Violation recorded in trace".to_string())
                        } else {
                            ReportStatus::Passed
                        },
                        merkle_root: merkle,
                        replay_cmd: None,
                        entries: report_entries,
                        sometimes_counts: std::collections::BTreeMap::new(),
                        missing_sometimes: Vec::new(),
                        guidance: None,
                        assertion_matrix: None,
                    },
                )?;
                println!(
                    "trace seed={} entries={} html_report={} ({bytes}B)",
                    tf.header.seed.0,
                    total_entries,
                    hp.display()
                );
            }
            if perfetto.is_none() && export_json.is_none() && html_report.is_none() {
                println!(
                    "trace seed={} version={} entries={} wasm_blake3={}",
                    tf.header.seed.0,
                    tf.header.version,
                    total_entries,
                    &tf.header.wasm_blake3.to_hex()[..16]
                );
            }
            Ok(to_exit_code(EXIT_PASS))
        }

        Command::Diff(args) => {
            let crate::DiffArgs { left, right } = *args;
            let a = read_dettrace(&left)?;
            let b = read_dettrace(&right)?;
            if a.header.version != b.header.version {
                return Err(DetError::Simulation(format!(
                    "cannot diff traces of mismatched format versions: left=v{} vs right=v{}",
                    a.header.version, b.header.version
                )));
            }
            let diff = if a.header.version == DETTRACE_VERSION_V2 {
                diff_traces_v2(&a.entries_v2, &b.entries_v2)
            } else {
                diff_traces(&a.entries, &b.entries)
            };
            match diff {
                None => {
                    let count = if a.header.version == DETTRACE_VERSION_V2
                        && b.header.version == DETTRACE_VERSION_V2
                    {
                        a.entries_v2.len()
                    } else {
                        a.entries.len()
                    };
                    println!(
                        "IDENTICAL: {} entries (left seed={}, right seed={})",
                        count, a.header.seed.0, b.header.seed.0
                    );
                    Ok(to_exit_code(EXIT_PASS))
                }
                Some(div) => {
                    println!(
                        "DIVERGENCE at index={} ({}): left=({:?}, seq={:?}, t={:?}ns) vs right=({:?}, seq={:?}, t={:?}ns)",
                        div.index,
                        div.reason,
                        div.left_kind,
                        div.left_seq,
                        div.left_time_ns,
                        div.right_kind,
                        div.right_seq,
                        div.right_time_ns,
                    );
                    Ok(to_exit_code(EXIT_DIVERGENCE))
                }
            }
        }

        Command::Doctor => {
            println!("detwasm {}", env!("CARGO_PKG_VERSION"));
            println!(
                "  platform: {}-{}",
                std::env::consts::OS,
                std::env::consts::ARCH
            );
            println!(
                "  snapshot_backend: {}",
                detwasm_snap::snapshot_backend_name()
            );
            println!(
                "  os_page_size: {} bytes",
                detwasm_snap::host_os_page_size()
            );
            let expected_targets = [
                "wasm32-unknown-unknown",
                "wasm32-wasip1",
                "wasm32-wasip2",
                "wasm32-wasip3",
            ];
            match std::process::Command::new("rustup")
                .args(["target", "list", "--installed"])
                .output()
            {
                Ok(out) if out.status.success() => {
                    let installed = String::from_utf8_lossy(&out.stdout);
                    for target in expected_targets {
                        let status = if installed.lines().any(|l| l.trim() == target) {
                            "installed"
                        } else {
                            "missing"
                        };
                        println!("  target {target}: {status}");
                    }
                }
                _ => {
                    println!("  rustup: unavailable (skipping Wasm/WASI target check)");
                }
            }
            Ok(to_exit_code(EXIT_PASS))
        }

        Command::Bisect(args) => {
            let crate::BisectArgs {
                good_wasm,
                bad_wasm,
                seed,
                nodes,
                bug_mode_good,
                bug_mode_bad,
                steps,
                scheduler,
                pctcp_depth,
                html_report,
            } = *args;
            let good_bytes = std::fs::read(&good_wasm)?;
            let bad_bytes = std::fs::read(&bad_wasm)?;
            let chaos = ChaosConfig {
                scheduler: crate::parse_scheduler_mode(&scheduler, pctcp_depth)?,
                ..ChaosConfig::default()
            };

            let good_bp =
                WasmActorBlueprint::compile(&good_bytes, &DetEngineOptions::default(), false)?;
            let bad_bp =
                WasmActorBlueprint::compile(&bad_bytes, &DetEngineOptions::default(), false)?;

            let mut c_good = build_cluster_from_blueprint(
                &good_bp,
                Seed64(seed),
                nodes,
                bug_mode_good,
                chaos.clone(),
                FaultTapeMode::Record,
                max_memory_bytes,
            )?;
            c_good.enable_trace_recording(true);
            let rep_good = c_good.run(steps, false)?;

            let mut c_bad = build_cluster_from_blueprint(
                &bad_bp,
                Seed64(seed),
                nodes,
                bug_mode_bad,
                chaos.clone(),
                FaultTapeMode::Record,
                max_memory_bytes,
            )?;
            c_bad.enable_trace_recording(true);
            let rep_bad = c_bad.run(steps, false)?;

            if let Some(ref hp) = html_report {
                let status = if let Some(v) = rep_bad.violations.first() {
                    ReportStatus::Failed(format!("[{}] {}", v.kind, v.message))
                } else {
                    ReportStatus::Passed
                };
                let bytes = export_html_report(
                    hp,
                    &HtmlReportInput {
                        title: format!("Bisect Bad: {}", bad_wasm.display()),
                        seed,
                        status,
                        merkle_root: rep_bad.cluster_merkle_root.to_hex(),
                        replay_cmd: Some(format!(
                            "detwasm run {} --seed {} --nodes {} --bug-mode {} --steps {} --scheduler {} --pctcp-depth {}",
                            bad_wasm.display(),
                            seed,
                            nodes,
                            bug_mode_bad,
                            steps,
                            scheduler,
                            pctcp_depth
                        )),
                        entries: if !rep_bad.trace_entries.is_empty() {
                            rep_bad.trace_entries.clone()
                        } else {
                            rep_bad
                                .trace_entries_v2
                                .iter()
                                .map(|e| e.to_legacy_v1([0u8; 32]))
                                .collect()
                        },
                        sometimes_counts: rep_bad.sometimes.counts.clone(),
                        missing_sometimes: Vec::new(),
                        guidance: Some(rep_bad.guidance.clone()),
                        assertion_matrix: (!rep_bad.assertions.is_empty())
                            .then(|| rep_bad.assertions.clone()),
                    },
                )?;
                println!("  html_report exported={} ({bytes}B)", hp.display());
            }

            let divergence =
                if !rep_good.trace_entries_v2.is_empty() || !rep_bad.trace_entries_v2.is_empty() {
                    diff_traces_v2(&rep_good.trace_entries_v2, &rep_bad.trace_entries_v2)
                } else {
                    diff_traces(&rep_good.trace_entries, &rep_bad.trace_entries)
                };
            if let Some(d) = divergence {
                println!(
                    "bisect DIVERGED seed={} first_seq={} reason={}",
                    seed,
                    d.left_seq.or(d.right_seq).unwrap_or(d.index as u64),
                    d.reason
                );
                println!(
                    "  good: kind={:?} seq={:?} t={:?}ns | bad: kind={:?} seq={:?} t={:?}ns",
                    d.left_kind,
                    d.left_seq,
                    d.left_time_ns,
                    d.right_kind,
                    d.right_seq,
                    d.right_time_ns
                );
                let mut cg_exact = replay_bisect_cluster_to_index(
                    &good_bp,
                    Seed64(seed),
                    nodes,
                    bug_mode_good,
                    chaos.clone(),
                    max_memory_bytes,
                    d.index,
                    steps,
                )?;
                let mut cb_exact = replay_bisect_cluster_to_index(
                    &bad_bp,
                    Seed64(seed),
                    nodes,
                    bug_mode_bad,
                    chaos.clone(),
                    max_memory_bytes,
                    d.index,
                    steps,
                )?;
                if let (Ok((snap_g, _)), Ok((snap_b, _))) =
                    (cg_exact.snapshot(None), cb_exact.snapshot(None))
                    && let (Some(cg), Some(cb)) = (
                        cg_exact.snapshots.get(snap_g),
                        cb_exact.snapshots.get(snap_b),
                    )
                {
                    for (ng, nb) in cg.nodes.iter().zip(cb.nodes.iter()) {
                        let diff = detwasm_snap::diff_node_snapshots(ng, nb, 4);
                        if !diff.is_identical() {
                            println!(
                                "  state_diff node={}: {} global(s), {} differing 4KiB page(s)",
                                diff.node_id.0,
                                diff.global_diffs.len(),
                                diff.total_differing_pages
                            );
                            for gd in diff.global_diffs.iter().take(4) {
                                println!(
                                    "    global `{}`: good={:?} vs bad={:?}",
                                    gd.name, gd.left, gd.right
                                );
                            }
                            for md in &diff.memory_diffs {
                                println!(
                                    "    mem[0x{:06x}]: good={:02x?} vs bad={:02x?}",
                                    md.byte_offset, md.left, md.right
                                );
                            }
                        }
                    }
                }
                Ok(to_exit_code(EXIT_DIVERGENCE))
            } else {
                let bisect_entries =
                    if rep_good.trace_entries.is_empty() && !rep_good.trace_entries_v2.is_empty() {
                        rep_good.trace_entries_v2.len()
                    } else {
                        rep_good.trace_entries.len()
                    };
                println!(
                    "bisect IDENTICAL seed={} entries={} merkle={}",
                    seed,
                    bisect_entries,
                    &rep_good.cluster_merkle_root.to_hex()[..16]
                );
                Ok(to_exit_code(EXIT_PASS))
            }
        }

        Command::Init(args) => {
            let crate::InitArgs { dir, force } = *args;
            run_init(&dir, force)
        }
        Command::Inspect(args) => {
            let crate::InspectArgs { path, json } = *args;
            run_inspect(&path, json)
        }
        Command::Validate(args) => {
            let crate::ValidateArgs { manifest } = *args;
            run_validate(&manifest)
        }
        Command::Completions(args) => {
            let crate::CompletionsArgs { shell } = *args;
            run_completions(&shell)
        }
        _ => unreachable!(),
    }
}

fn run_init(dir: &Path, force: bool) -> Result<ExitCode, DetError> {
    std::fs::create_dir_all(dir.join("src"))?;
    let files: [(&str, &str); 3] = [
        (
            "Cargo.toml",
            r#"[package]
name = "detwasm-starter"
version = "0.1.0"
edition = "2024"

[workspace]
"#,
        ),
        (
            "src/main.rs",
            r#"use std::env;

fn main() {
    let role = env::args().nth(1).unwrap_or_else(|| "node".to_string());
    println!("DETWASM_EVENT {{\"kind\":\"kv_op\",\"op\":\"put\",\"key\":1,\"val\":42,\"invoke_ms\":1,\"return_ms\":5}}");
    println!("DETWASM_EVENT {{\"kind\":\"kv_op\",\"op\":\"get\",\"key\":1,\"val\":42,\"invoke_ms\":6,\"return_ms\":10}}");
    println!("starter role={role} ok");
}
"#,
        ),
        (
            "cluster.json",
            r#"{
  "seed": 42,
  "wasi_version": "p2",
  "check_kv_linearizability": true,
  "nodes": [
    {
      "id": 0,
      "component": "target/wasm32-wasip2/release/detwasm-starter.wasm",
      "args": ["primary"],
      "fuel": 50000000
    }
  ],
  "faults": []
}
"#,
        ),
    ];

    for (rel, content) in files {
        let dest = dir.join(rel);
        if dest.exists() && !force {
            return Err(DetError::Simulation(format!(
                "refusing to overwrite existing `{}` (pass --force to overwrite)",
                dest.display()
            )));
        }
        std::fs::write(&dest, content)?;
    }

    println!("initialized starter detwasm project in {}", dir.display());
    println!("  next steps:");
    println!("    cargo build --release --target wasm32-wasip2");
    println!(
        "    detwasm validate {}",
        dir.join("cluster.json").display()
    );
    println!(
        "    detwasm cluster {} --check-determinism",
        dir.join("cluster.json").display()
    );
    Ok(to_exit_code(EXIT_PASS))
}

fn run_inspect(path: &Path, json: bool) -> Result<ExitCode, DetError> {
    let bytes = std::fs::read(path)?;
    let blake3_hex = hash_file_bytes(&bytes).to_hex();

    if bytes.starts_with(b"\0asm") {
        let sym = WasmSymbolizer::from_wasm(&bytes);
        let is_component = bytes.len() >= 8 && bytes[4..8] != [1, 0, 0, 0];
        if json {
            let doc = serde_json::json!({
                "kind": if is_component { "wasm_component" } else { "wasm_core_module" },
                "path": path.display().to_string(),
                "size_bytes": bytes.len(),
                "blake3": blake3_hex,
                "has_dwarf": sym.has_dwarf(),
                "defined_functions": sym.defined_function_count(),
                "named_functions": sym.named_function_count(),
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&doc)
                    .map_err(|e| DetError::Simulation(format!("encode inspect json: {e}")))?
            );
        } else {
            println!(
                "inspect kind={} size={}B blake3={} has_dwarf={} defined_funcs={} named_funcs={}",
                if is_component {
                    "wasm_component"
                } else {
                    "wasm_core_module"
                },
                bytes.len(),
                &blake3_hex[..16],
                sym.has_dwarf(),
                sym.defined_function_count(),
                sym.named_function_count(),
            );
        }
        return Ok(to_exit_code(EXIT_PASS));
    }

    if let Ok(tf) = read_dettrace(path) {
        let violations = tf
            .entries
            .iter()
            .filter(|e| e.event_kind == trace_kind::VIOLATION)
            .count();
        if json {
            let doc = serde_json::json!({
                "kind": "dettrace",
                "path": path.display().to_string(),
                "version": tf.header.version,
                "seed": tf.header.seed.0,
                "wasm_blake3": tf.header.wasm_blake3.to_hex(),
                "entries": tf.entries.len(),
                "violations": violations,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&doc)
                    .map_err(|e| DetError::Simulation(format!("encode inspect json: {e}")))?
            );
        } else {
            println!(
                "inspect kind=dettrace version={} seed={} entries={} violations={} wasm_blake3={}",
                tf.header.version,
                tf.header.seed.0,
                tf.entries.len(),
                violations,
                &tf.header.wasm_blake3.to_hex()[..16],
            );
        }
        return Ok(to_exit_code(EXIT_PASS));
    }

    if let Ok(art) = ReproArtifact::load(path) {
        if json {
            let doc = serde_json::json!({
                "kind": "detrepro",
                "schema_version": art.schema_version,
                "path": path.display().to_string(),
                "wasm_path": art.wasm_path,
                "wasm_blake3": art.wasm_blake3,
                "seed": art.seed.0,
                "num_nodes": art.num_nodes,
                "bug_mode": art.bug_mode,
                "max_steps": art.max_steps,
                "faults": art.fault_tape.len(),
                "original_faults": art.original_fault_count,
                "replay_anchored": art.replay_anchored,
                "branches": art.branch_chain.len(),
                "violation_kind": art.violation.kind,
                "violation_message": art.violation.message,
                "merkle_root": art.merkle_root,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&doc)
                    .map_err(|e| DetError::Simulation(format!("encode inspect json: {e}")))?
            );
        } else {
            println!(
                "inspect kind=detrepro schema=v{} seed={} nodes={} faults={}/{} anchored={} branches={} violation=[{}] {}",
                art.schema_version,
                art.seed.0,
                art.num_nodes,
                art.fault_tape.len(),
                art.original_fault_count,
                art.replay_anchored,
                art.branch_chain.len(),
                art.violation.kind,
                art.violation.message,
            );
        }
        return Ok(to_exit_code(EXIT_PASS));
    }

    Err(DetError::Simulation(format!(
        "unrecognized artifact `{}` (expected .wasm, .dettrace, or .detrepro)",
        path.display()
    )))
}

fn run_validate(manifest: &Path) -> Result<ExitCode, DetError> {
    let raw = std::fs::read_to_string(manifest)?;
    let spec: WasiClusterManifest = serde_json::from_str(&raw)
        .map_err(|e| DetError::Simulation(format!("invalid cluster manifest: {e}")))?;
    if spec.nodes.is_empty() {
        return Err(DetError::Simulation(
            "invalid cluster manifest: `nodes` must contain at least one node".to_string(),
        ));
    }
    let base_dir = manifest.parent().unwrap_or_else(|| Path::new("."));
    let mut seen_ids = std::collections::BTreeSet::new();
    for node in &spec.nodes {
        if !seen_ids.insert(node.id) {
            return Err(DetError::Simulation(format!(
                "invalid cluster manifest: duplicate node id {}",
                node.id
            )));
        }
        if node.component.trim().is_empty() {
            return Err(DetError::Simulation(format!(
                "invalid cluster manifest: node {} has empty component path",
                node.id
            )));
        }
        let comp_path = base_dir.join(&node.component);
        if !comp_path.is_file() {
            eprintln!(
                "warning: node {} component `{}` does not exist on disk yet",
                node.id,
                comp_path.display()
            );
        }
    }
    let check_ppm = |name: &str, val: u32| -> Result<(), DetError> {
        if val > 1_000_000 {
            return Err(DetError::Simulation(format!(
                "invalid cluster manifest: `{name}` ({val}) exceeds 1_000_000 ppm"
            )));
        }
        Ok(())
    };
    check_ppm(
        "tcp_pathology.clog_prob_ppm",
        spec.tcp_pathology.clog_prob_ppm,
    )?;
    check_ppm(
        "tcp_pathology.rst_prob_ppm",
        spec.tcp_pathology.rst_prob_ppm,
    )?;
    check_ppm("udp_pathology.loss_ppm", spec.udp_pathology.loss_ppm)?;
    check_ppm(
        "udp_pathology.duplicate_ppm",
        spec.udp_pathology.duplicate_ppm,
    )?;
    check_ppm(
        "disk_latency.slow_prob_ppm",
        spec.disk_latency.slow_prob_ppm,
    )?;
    check_ppm(
        "disk_faults.torn_write_prob_ppm",
        spec.disk_faults.torn_write_prob_ppm,
    )?;
    check_ppm(
        "disk_faults.fsync_eio_prob_ppm",
        spec.disk_faults.fsync_eio_prob_ppm,
    )?;
    check_ppm(
        "disk_faults.read_bitrot_prob_ppm",
        spec.disk_faults.read_bitrot_prob_ppm,
    )?;
    check_ppm(
        "disk_faults.write_misdirect_prob_ppm",
        spec.disk_faults.write_misdirect_prob_ppm,
    )?;
    check_ppm(
        "disk_faults.phantom_write_prob_ppm",
        spec.disk_faults.phantom_write_prob_ppm,
    )?;
    check_ppm(
        "disk_faults.crash_corrupt_prob_ppm",
        spec.disk_faults.crash_corrupt_prob_ppm,
    )?;
    for (idx, fault) in spec.faults.iter().enumerate() {
        let check_node = |field: &str, nid: detwasm_types::NodeId| -> Result<(), DetError> {
            if !seen_ids.contains(&nid.0) {
                return Err(DetError::Simulation(format!(
                    "invalid cluster manifest: fault[{idx}] references unknown node {field}={}",
                    nid.0
                )));
            }
            Ok(())
        };
        match fault {
            detwasm_runtime::wasi_p2::WasiClusterFault::PartitionNode { node, .. }
            | detwasm_runtime::wasi_p2::WasiClusterFault::SetDiskQuota { node, .. }
            | detwasm_runtime::wasi_p2::WasiClusterFault::InjectNextSyncEio { node, .. }
            | detwasm_runtime::wasi_p2::WasiClusterFault::CorruptDiskSector { node, .. }
            | detwasm_runtime::wasi_p2::WasiClusterFault::WipeDisk { node, .. } => {
                check_node("node", *node)?;
            }
            detwasm_runtime::wasi_p2::WasiClusterFault::UpgradeNode { node, new_wasm, .. } => {
                check_node("node", *node)?;
                if new_wasm.trim().is_empty() {
                    return Err(DetError::Simulation(format!(
                        "invalid cluster manifest: fault[{idx}] UpgradeNode has empty new_wasm path"
                    )));
                }
                let wasm_path = if Path::new(new_wasm).is_absolute() {
                    std::path::PathBuf::from(new_wasm)
                } else {
                    base_dir.join(new_wasm)
                };
                if !wasm_path.is_file() {
                    eprintln!(
                        "warning: fault[{idx}] UpgradeNode new_wasm `{}` does not exist on disk yet",
                        wasm_path.display()
                    );
                }
            }
            detwasm_runtime::wasi_p2::WasiClusterFault::PowerLossCrash {
                node, disk_cfg, ..
            } => {
                check_node("node", *node)?;
                check_ppm(
                    "fault.disk_cfg.torn_write_prob_ppm",
                    disk_cfg.torn_write_prob_ppm,
                )?;
                check_ppm(
                    "fault.disk_cfg.fsync_eio_prob_ppm",
                    disk_cfg.fsync_eio_prob_ppm,
                )?;
                check_ppm(
                    "fault.disk_cfg.read_bitrot_prob_ppm",
                    disk_cfg.read_bitrot_prob_ppm,
                )?;
                check_ppm(
                    "fault.disk_cfg.write_misdirect_prob_ppm",
                    disk_cfg.write_misdirect_prob_ppm,
                )?;
                check_ppm(
                    "fault.disk_cfg.phantom_write_prob_ppm",
                    disk_cfg.phantom_write_prob_ppm,
                )?;
                check_ppm(
                    "fault.disk_cfg.crash_corrupt_prob_ppm",
                    disk_cfg.crash_corrupt_prob_ppm,
                )?;
            }
            detwasm_runtime::wasi_p2::WasiClusterFault::LinkPartition { src, dst, .. }
            | detwasm_runtime::wasi_p2::WasiClusterFault::ClogLink { src, dst, .. } => {
                check_node("src", *src)?;
                check_node("dst", *dst)?;
            }
        }
    }
    println!(
        "VALID manifest={} seed={} wasi={:?} nodes={} faults={}",
        manifest.display(),
        spec.seed,
        spec.wasi_version,
        spec.nodes.len(),
        spec.faults.len(),
    );
    Ok(to_exit_code(EXIT_PASS))
}

fn escape_single_quotes(s: &str) -> String {
    s.replace('\'', "'\\''")
}

/// Generates full clap-introspected shell completion scripts (subcommands, per-subcommand flags,
/// possible enum values, help descriptions, and file completions) for `bash`, `zsh`, `fish`, and `powershell`.
pub(crate) fn render_completions_script(shell: &str) -> Result<String, DetError> {
    use std::fmt::Write as _;

    let cmd = Cli::command();
    let global_flags: Vec<String> = cmd
        .get_arguments()
        .filter(|a| !a.is_positional() && !a.is_hide_set())
        .flat_map(|a| {
            let mut flags = Vec::new();
            if let Some(long) = a.get_long() {
                flags.push(format!("--{long}"));
            }
            if let Some(short) = a.get_short() {
                flags.push(format!("-{short}"));
            }
            flags
        })
        .collect();
    let subcommands: Vec<&clap::Command> = cmd.get_subcommands().collect();
    let sub_names: Vec<&str> = subcommands.iter().map(|s| s.get_name()).collect();
    let mut out = String::new();

    match shell.to_ascii_lowercase().as_str() {
        "bash" => {
            let top_words = format!(
                "{} {} --help --version",
                sub_names.join(" "),
                global_flags.join(" ")
            );
            let _ = writeln!(out, "_detwasm_completions() {{");
            let _ = writeln!(out, "    local cur prev subcmd");
            let _ = writeln!(out, "    cur=\"${{COMP_WORDS[COMP_CWORD]}}\"");
            let _ = writeln!(out, "    prev=\"${{COMP_WORDS[COMP_CWORD-1]}}\"");
            let _ = writeln!(out, "    subcmd=\"\"");
            let _ = writeln!(out, "    for ((i=1; i<COMP_CWORD; i++)); do");
            let _ = writeln!(out, "        case \"${{COMP_WORDS[i]}}\" in");
            let _ = writeln!(out, "            --mem-limit-mib) ((i++)) ;;");
            let _ = writeln!(out, "            -*) ;;");
            let _ = writeln!(
                out,
                "            *) subcmd=\"${{COMP_WORDS[i]}}\"; break ;;"
            );
            let _ = writeln!(out, "        esac");
            let _ = writeln!(out, "    done");
            let _ = writeln!(out, "    if [[ -z \"$subcmd\" ]]; then");
            let _ = writeln!(
                out,
                "        COMPREPLY=( $(compgen -W \"{top_words}\" -- \"$cur\") )"
            );
            let _ = writeln!(out, "        return 0");
            let _ = writeln!(out, "    fi");
            let _ = writeln!(out, "    case \"$subcmd\" in");
            for sub in &subcommands {
                let mut opts: Vec<String> = global_flags.clone();
                opts.push("--help".to_string());
                let mut value_cases: Vec<(String, String)> = Vec::new();
                for arg in sub.get_arguments() {
                    if arg.is_positional() || arg.is_hide_set() {
                        continue;
                    }
                    let vals: Vec<String> = arg
                        .get_possible_values()
                        .into_iter()
                        .filter(|v| !v.is_hide_set())
                        .map(|v| v.get_name().to_string())
                        .collect();
                    if let Some(long) = arg.get_long() {
                        let f = format!("--{long}");
                        if !vals.is_empty() {
                            value_cases.push((f.clone(), vals.join(" ")));
                        }
                        opts.push(f);
                    }
                    if let Some(short) = arg.get_short() {
                        let f = format!("-{short}");
                        if !vals.is_empty() {
                            value_cases.push((f.clone(), vals.join(" ")));
                        }
                        opts.push(f);
                    }
                }
                let _ = writeln!(out, "        {})", sub.get_name());
                if !value_cases.is_empty() {
                    let _ = writeln!(out, "            case \"$prev\" in");
                    for (flag, vlist) in &value_cases {
                        let _ = writeln!(
                            out,
                            "                {flag}) COMPREPLY=( $(compgen -W \"{vlist}\" -- \"$cur\") ); return 0 ;;"
                        );
                    }
                    let _ = writeln!(out, "            esac");
                }
                let _ = writeln!(out, "            if [[ \"$cur\" == -* ]]; then");
                let _ = writeln!(
                    out,
                    "                COMPREPLY=( $(compgen -W \"{}\" -- \"$cur\") )",
                    opts.join(" ")
                );
                let _ = writeln!(out, "            else");
                let _ = writeln!(
                    out,
                    "                local IFS=$'\\n'; COMPREPLY=( $(compgen -f -- \"$cur\") )"
                );
                let _ = writeln!(out, "            fi ;;");
            }
            let _ = writeln!(out, "    esac");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out, "complete -F _detwasm_completions detwasm");
        }
        "zsh" => {
            let _ = writeln!(out, "#compdef detwasm");
            let _ = writeln!(out, "_detwasm() {{");
            let _ = writeln!(out, "    local -a commands");
            let _ = writeln!(out, "    commands=(");
            for sub in &subcommands {
                let about = sub
                    .get_about()
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| format!("{} subcommand", sub.get_name()));
                let _ = writeln!(
                    out,
                    "        '{}:{}'",
                    sub.get_name(),
                    escape_single_quotes(&about).replace(':', r"\:")
                );
            }
            let _ = writeln!(out, "    )");
            let _ = writeln!(out, "    _arguments -C '1:command:->cmd' '*::arg:->args'");
            let _ = writeln!(out, "    case \"$state\" in");
            let _ = writeln!(out, "        cmd) _describe 'command' commands ;;");
            let _ = writeln!(out, "        args)");
            let _ = writeln!(out, "            case \"$words[1]\" in");
            for sub in &subcommands {
                let mut specs: Vec<String> = Vec::new();
                for arg in sub.get_arguments() {
                    if arg.is_positional() || arg.is_hide_set() {
                        continue;
                    }
                    let help = arg
                        .get_help()
                        .map(|h| escape_single_quotes(&h.to_string()).replace(['[', ']'], ""))
                        .unwrap_or_default();
                    let vals: Vec<String> = arg
                        .get_possible_values()
                        .into_iter()
                        .filter(|v| !v.is_hide_set())
                        .map(|v| v.get_name().to_string())
                        .collect();
                    let suffix = if !vals.is_empty() {
                        format!(":value:({})", vals.join(" "))
                    } else if arg.get_action().takes_values() {
                        ":value:_files".to_string()
                    } else {
                        String::new()
                    };
                    if let Some(long) = arg.get_long() {
                        specs.push(format!("'--{long}[{help}]{suffix}'"));
                    }
                }
                specs.push("'*:file:_files'".to_string());
                let _ = writeln!(
                    out,
                    "                {}) _arguments {} ;;",
                    sub.get_name(),
                    specs.join(" ")
                );
            }
            let _ = writeln!(out, "            esac ;;");
            let _ = writeln!(out, "    esac");
            let _ = writeln!(out, "}}");
            let _ = writeln!(out, "compdef _detwasm detwasm");
        }
        "fish" => {
            for sub in &subcommands {
                let about = sub
                    .get_about()
                    .map(|a| escape_single_quotes(&a.to_string()))
                    .unwrap_or_else(|| format!("{} subcommand", sub.get_name()));
                let _ = writeln!(
                    out,
                    "complete -c detwasm -n '__fish_use_subcommand' -a '{}' -d '{}'",
                    sub.get_name(),
                    about
                );
                for arg in sub.get_arguments() {
                    if arg.is_positional() || arg.is_hide_set() {
                        continue;
                    }
                    let help = arg
                        .get_help()
                        .map(|h| escape_single_quotes(&h.to_string()))
                        .unwrap_or_default();
                    let vals: Vec<String> = arg
                        .get_possible_values()
                        .into_iter()
                        .filter(|v| !v.is_hide_set())
                        .map(|v| v.get_name().to_string())
                        .collect();
                    let mut line = format!(
                        "complete -c detwasm -n '__fish_seen_subcommand_from {}'",
                        sub.get_name()
                    );
                    if let Some(short) = arg.get_short() {
                        let _ = write!(line, " -s {short}");
                    }
                    if let Some(long) = arg.get_long() {
                        let _ = write!(line, " -l {long}");
                    }
                    if !vals.is_empty() {
                        let _ = write!(line, " -xa '{}'", vals.join(" "));
                    } else if arg.get_action().takes_values() {
                        line.push_str(" -r");
                    }
                    if !help.is_empty() {
                        let _ = write!(line, " -d '{help}'");
                    }
                    let _ = writeln!(out, "{line}");
                }
            }
            for arg in cmd.get_arguments() {
                if arg.is_positional() || arg.is_hide_set() {
                    continue;
                }
                if let Some(long) = arg.get_long() {
                    let help = arg
                        .get_help()
                        .map(|h| escape_single_quotes(&h.to_string()))
                        .unwrap_or_default();
                    let _ = writeln!(out, "complete -c detwasm -l {long} -d '{help}'");
                }
            }
        }
        "powershell" => {
            let _ = writeln!(
                out,
                "Register-ArgumentCompleter -Native -CommandName detwasm -ScriptBlock {{"
            );
            let _ = writeln!(
                out,
                "    param($wordToComplete, $commandAst, $cursorPosition)"
            );
            let _ = writeln!(out, "    $elements = $commandAst.CommandElements");
            let _ = writeln!(out, "    $sub = ''");
            let _ = writeln!(out, "    for ($i = 1; $i -lt $elements.Count; $i++) {{");
            let _ = writeln!(out, "        $tok = $elements[$i].Extent.Text");
            let _ = writeln!(
                out,
                "        if ($tok -eq '--mem-limit-mib') {{ $i++; continue }}"
            );
            let _ = writeln!(out, "        if ($tok -like '-*') {{ continue }}");
            let _ = writeln!(out, "        $sub = $tok; break");
            let _ = writeln!(out, "    }}");
            let sub_quoted = sub_names
                .iter()
                .map(|s| format!("'{s}'"))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "    $candidates = switch ($sub) {{");
            for sub in &subcommands {
                let mut opts: Vec<String> = Vec::new();
                for arg in sub.get_arguments() {
                    if arg.is_positional() || arg.is_hide_set() {
                        continue;
                    }
                    if let Some(long) = arg.get_long() {
                        opts.push(format!("'--{long}'"));
                    }
                    if let Some(short) = arg.get_short() {
                        opts.push(format!("'-{short}'"));
                    }
                }
                opts.push("'--help'".to_string());
                let _ = writeln!(
                    out,
                    "        '{}' {{ @({}) }}",
                    sub.get_name(),
                    opts.join(", ")
                );
            }
            let _ = writeln!(out, "        default {{ @({sub_quoted}) }}");
            let _ = writeln!(out, "    }}");
            let _ = writeln!(
                out,
                "    $candidates | Where-Object {{ $_ -like \"$wordToComplete*\" }} | ForEach-Object {{"
            );
            let _ = writeln!(
                out,
                "        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)"
            );
            let _ = writeln!(out, "    }}");
            let _ = writeln!(out, "}}");
        }
        other => {
            return Err(DetError::Simulation(format!(
                "unsupported shell `{other}` (expected `bash`, `zsh`, `fish`, or `powershell`)"
            )));
        }
    }
    Ok(out)
}

fn run_completions(shell: &str) -> Result<ExitCode, DetError> {
    let script = render_completions_script(shell)?;
    print!("{script}");
    Ok(to_exit_code(EXIT_PASS))
}

#[allow(clippy::too_many_arguments)]
fn replay_bisect_cluster_to_index(
    bp: &WasmActorBlueprint,
    seed: Seed64,
    nodes: u32,
    bug_mode: i32,
    chaos: ChaosConfig,
    max_memory_bytes: usize,
    target_trace_index: usize,
    steps: u64,
) -> Result<detwasm_sim::SimCluster<detwasm_runtime::WasmActorNode>, DetError> {
    let mut cluster = build_cluster_from_blueprint(
        bp,
        seed,
        nodes,
        bug_mode,
        chaos,
        FaultTapeMode::Record,
        max_memory_bytes,
    )?;
    cluster.enable_trace_recording(true);
    for _ in 0..steps {
        if cluster.trace_entries.len() > target_trace_index || !cluster.step_once()? {
            break;
        }
    }
    Ok(cluster)
}

#[cfg(test)]
mod tests {
    use super::*;
    use detwasm_sim::SchedulerMode;
    use detwasm_types::TraceEntryV2;
    use detwasm_verify::trace::write_dettrace_v2;
    use std::path::PathBuf;

    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root")
            .to_path_buf()
    }

    #[test]
    fn bisect_state_diff_replay_propagates_scheduler_and_pctcp_depth() {
        let wasm_bytes =
            std::fs::read(workspace_root().join("guests/kv_raft.wasm")).expect("read kv_raft");
        let bp = WasmActorBlueprint::compile(&wasm_bytes, &DetEngineOptions::default(), false)
            .expect("compile blueprint");
        let chaos = ChaosConfig {
            scheduler: crate::parse_scheduler_mode("pctcp", 4).expect("parse pctcp"),
            ..ChaosConfig::default()
        };
        let cluster =
            replay_bisect_cluster_to_index(&bp, Seed64(7), 3, 0, chaos, 16 * 1024 * 1024, 5, 20)
                .expect("replay bisect cluster");
        assert_eq!(
            cluster.chaos.scheduler,
            SchedulerMode::Pctcp {
                depth: 4,
                window_ms: 50
            }
        );
    }

    #[test]
    fn trace_v2_perfetto_export_writes_pftrace() {
        let dir = std::env::temp_dir().join("detwasm_cli_perfetto_v2_test");
        let _ = std::fs::create_dir_all(&dir);
        let trace_path = dir.join("sample_v2.dettrace.zst");
        let pf_path = dir.join("sample_v2.pftrace");
        let entries = vec![
            TraceEntryV2::new(1, 0, 1_000, 0, 0, 100, trace_kind::TICK, 0, 8, [0u8; 16]),
            TraceEntryV2::new(
                2,
                1,
                2_000,
                0,
                1,
                100,
                trace_kind::DELIVER_MSG,
                0,
                8,
                [0u8; 16],
            ),
        ];
        write_dettrace_v2(&trace_path, Seed64(42), PageHash::ZERO, &entries)
            .expect("write v2 trace");
        let tf = read_dettrace(&trace_path).expect("read v2 trace");
        assert_eq!(tf.header.version, DETTRACE_VERSION_V2);
        assert_eq!(tf.entries_v2.len(), 2);
        let (raw_b, zst_b) =
            export_perfetto_pftrace_v2(&pf_path, &tf.entries_v2).expect("export v2 pftrace");
        assert!(raw_b > 0 && zst_b > 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn trace_v2_html_report_avoids_fake_zero_merkle_root() {
        let dir = std::env::temp_dir().join("detwasm_cli_trace_v2_html_test");
        let _ = std::fs::create_dir_all(&dir);
        let trace_path = dir.join("sample_v2.dettrace.zst");
        let html_path = dir.join("sample_v2.html");
        let entries = vec![TraceEntryV2::new(
            1,
            0,
            1_000,
            0,
            0,
            100,
            trace_kind::TICK,
            0,
            8,
            [0u8; 16],
        )];
        write_dettrace_v2(&trace_path, Seed64(7), PageHash::ZERO, &entries)
            .expect("write v2 trace");
        let _ = dispatch(
            Command::Trace(Box::new(crate::TraceArgs {
                trace: trace_path,
                perfetto: None,
                export_json: None,
                html_report: Some(html_path.clone()),
            })),
            None,
        )
        .expect("trace --html-report");
        let html = std::fs::read_to_string(&html_path).expect("read html");
        assert!(html.contains("n/a (v2)"), "expected n/a (v2) in html");
        assert!(!html.contains(">0000000000000000</div>"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bisect_html_report_replay_cmd_includes_nodes_scheduler_and_pctcp_depth() {
        let dir = std::env::temp_dir().join("detwasm_cli_bisect_html_test");
        let _ = std::fs::create_dir_all(&dir);
        let html_path = dir.join("bisect.html");
        let wasm = workspace_root().join("guests/kv_raft.wasm");
        let _ = dispatch(
            Command::Bisect(Box::new(crate::BisectArgs {
                good_wasm: wasm.clone(),
                bad_wasm: wasm,
                seed: 9,
                nodes: 5,
                bug_mode_good: 0,
                bug_mode_bad: 1,
                steps: 25,
                scheduler: "pctcp".to_string(),
                pctcp_depth: 4,
                html_report: Some(html_path.clone()),
            })),
            None,
        )
        .expect("bisect --html-report");
        let html = std::fs::read_to_string(&html_path).expect("read bisect html");
        assert!(html.contains("--nodes 5"), "missing --nodes in {html}");
        assert!(
            html.contains("--scheduler pctcp"),
            "missing --scheduler in {html}"
        );
        assert!(
            html.contains("--pctcp-depth 4"),
            "missing --pctcp-depth in {html}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_rejects_out_of_range_power_loss_disk_fault_ppms() {
        let dir = std::env::temp_dir().join("detwasm_cli_validate_ppm_test");
        let _ = std::fs::create_dir_all(&dir);
        for field in [
            "read_bitrot_prob_ppm",
            "write_misdirect_prob_ppm",
            "phantom_write_prob_ppm",
        ] {
            let mut disk_cfg = detwasm_runtime::vfs::DiskFaultConfig::default();
            match field {
                "read_bitrot_prob_ppm" => disk_cfg.read_bitrot_prob_ppm = 1_000_001,
                "write_misdirect_prob_ppm" => disk_cfg.write_misdirect_prob_ppm = 1_000_001,
                "phantom_write_prob_ppm" => disk_cfg.phantom_write_prob_ppm = 1_000_001,
                _ => unreachable!(),
            }
            let manifest = dir.join(format!("{field}.json"));
            let mut spec: WasiClusterManifest = serde_json::from_str(
                r#"{"seed":1,"wasi_version":"p2","nodes":[{"id":0,"component":"a.wasm","args":[]}],"faults":[]}"#,
            )
            .expect("parse base manifest");
            spec.faults
                .push(detwasm_runtime::wasi_p2::WasiClusterFault::PowerLossCrash {
                    at_ms: 10,
                    node: detwasm_types::NodeId(0),
                    restart_args: None,
                    disk_cfg,
                });
            let json = serde_json::to_string_pretty(&spec).expect("serialize manifest");
            std::fs::write(&manifest, json).expect("write manifest");
            let err = run_validate(&manifest).expect_err("must reject > 1_000_000 ppm");
            assert!(
                err.to_string().contains(field),
                "expected error mentioning {field}, got: {err}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_wipe_disk_and_upgrade_node_faults() {
        let dir = std::env::temp_dir().join("detwasm_cli_validate_step2_test");
        let _ = std::fs::create_dir_all(&dir);
        let ok_manifest = dir.join("ok.json");
        std::fs::write(
            &ok_manifest,
            r#"{
              "seed": 7,
              "wasi_version": "p2",
              "nodes": [{"id": 0, "component": "v1.wasm", "args": []}],
              "faults": [
                {"WipeDisk": {"at_ms": 10, "node": 0}},
                {"UpgradeNode": {"at_ms": 20, "node": 0, "new_wasm": "v2.wasm"}}
              ]
            }"#,
        )
        .unwrap();
        assert!(run_validate(&ok_manifest).is_ok());

        let bad_manifest = dir.join("bad_upgrade.json");
        std::fs::write(
            &bad_manifest,
            r#"{
              "seed": 7,
              "wasi_version": "p2",
              "nodes": [{"id": 0, "component": "v1.wasm", "args": []}],
              "faults": [
                {"UpgradeNode": {"at_ms": 20, "node": 0, "new_wasm": "   "}}
              ]
            }"#,
        )
        .unwrap();
        let err = run_validate(&bad_manifest).expect_err("must reject empty new_wasm");
        assert!(err.to_string().contains("empty new_wasm"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod completions_tests {
    use super::render_completions_script;

    #[test]
    fn f8_completions_emit_subcommand_flags_for_all_four_shells() {
        for shell in ["bash", "zsh", "fish", "powershell"] {
            let script = render_completions_script(shell).unwrap();
            assert!(script.contains("swarm"), "{shell} missing swarm subcommand");
            assert!(
                script.contains("--seeds") || script.contains("-l seeds"),
                "{shell} missing per-subcommand flag completion"
            );
            assert!(
                script.contains("--triage-bundle") || script.contains("-l triage-bundle"),
                "{shell} missing --triage-bundle flag completion"
            );
        }
        assert!(render_completions_script("tcsh").is_err());
    }
}
