#![deny(clippy::disallowed_types)]
//! Trace, diagnostic, and regression-bisect CLI commands (`trace`, `diff`, `bisect`, `doctor`).

use std::collections::BTreeMap;
use std::process::ExitCode;

use detwasm_sim::{ChaosConfig, FaultTapeMode};
use detwasm_types::{DetError, PageHash, Seed64, trace_kind};
use detwasm_verify::perfetto::export_perfetto_pftrace;
use detwasm_verify::report::{HtmlReportInput, ReportStatus, export_html_report};
use detwasm_verify::trace::{diff_traces, export_trace_json, read_dettrace};

use crate::Command;
use crate::actor::build_cluster;

pub(crate) fn dispatch(cmd: Command) -> Result<ExitCode, DetError> {
    match cmd {
        Command::Trace {
            trace,
            perfetto,
            export_json,
            html_report,
        } => {
            let tf = read_dettrace(&trace)?;
            if let Some(ref pf) = perfetto {
                let (raw_b, zst_b) = export_perfetto_pftrace(pf, &tf.entries)?;
                println!(
                    "trace seed={} entries={} perfetto={} ({}B proto -> {}B zstd)",
                    tf.header.seed.0,
                    tf.entries.len(),
                    pf.display(),
                    raw_b,
                    zst_b
                );
            }
            if let Some(ref jp) = export_json {
                export_trace_json(jp, &tf.entries)?;
                println!(
                    "trace seed={} entries={} json={}",
                    tf.header.seed.0,
                    tf.entries.len(),
                    jp.display()
                );
            }
            if let Some(ref hp) = html_report {
                let has_viol = tf
                    .entries
                    .iter()
                    .any(|e| e.event_kind == trace_kind::VIOLATION);
                let merkle = tf
                    .entries
                    .last()
                    .map(|e| PageHash(e.state_merkle_root).to_hex())
                    .unwrap_or_else(|| PageHash::ZERO.to_hex());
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
                        entries: tf.entries.clone(),
                        sometimes_counts: std::collections::BTreeMap::new(),
                        missing_sometimes: Vec::new(),
                        guidance: None,
                    },
                )?;
                println!(
                    "trace seed={} entries={} html_report={} ({bytes}B)",
                    tf.header.seed.0,
                    tf.entries.len(),
                    hp.display()
                );
            }
            if perfetto.is_none() && export_json.is_none() && html_report.is_none() {
                println!(
                    "trace seed={} version={} entries={} wasm_blake3={}",
                    tf.header.seed.0,
                    tf.header.version,
                    tf.entries.len(),
                    &tf.header.wasm_blake3.to_hex()[..16]
                );
            }
            Ok(ExitCode::SUCCESS)
        }


        Command::Diff { left, right } => {
            let a = read_dettrace(&left)?;
            let b = read_dettrace(&right)?;
            match diff_traces(&a.entries, &b.entries) {
                None => {
                    println!(
                        "IDENTICAL: {} entries (left seed={}, right seed={})",
                        a.entries.len(),
                        a.header.seed.0,
                        b.header.seed.0
                    );
                    Ok(ExitCode::SUCCESS)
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
                    Ok(ExitCode::from(1))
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
            Ok(ExitCode::SUCCESS)
        }


        Command::Bisect {
            good_wasm,
            bad_wasm,
            seed,
            nodes,
            bug_mode_good,
            bug_mode_bad,
            steps,
            html_report,
        } => {
            let good_bytes = std::fs::read(&good_wasm)?;
            let bad_bytes = std::fs::read(&bad_wasm)?;
            let chaos = ChaosConfig::default();

            let mut c_good = build_cluster(
                &good_bytes,
                Seed64(seed),
                nodes,
                bug_mode_good,
                chaos.clone(),
                FaultTapeMode::Record,
            )?;
            c_good.enable_trace_recording(true);
            let rep_good = c_good.run(steps, false)?;

            let mut c_bad = build_cluster(
                &bad_bytes,
                Seed64(seed),
                nodes,
                bug_mode_bad,
                chaos,
                FaultTapeMode::Record,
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
                            "detwasm run {} --seed {} --bug-mode {} --steps {}",
                            bad_wasm.display(),
                            seed,
                            bug_mode_bad,
                            steps
                        )),
                        entries: rep_bad.trace_entries.clone(),
                        sometimes_counts: rep_bad.sometimes.counts.clone(),
                        missing_sometimes: Vec::new(),
                        guidance: Some(rep_bad.guidance.clone()),
                    },
                )?;
                println!("  html_report exported={} ({bytes}B)", hp.display());
            }

            if let Some(d) = diff_traces(&rep_good.trace_entries, &rep_bad.trace_entries) {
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
                // Re-run both builds until the exact step that emits trace index `d.index`.
                let mut cg_exact = build_cluster(
                    &good_bytes,
                    Seed64(seed),
                    nodes,
                    bug_mode_good,
                    ChaosConfig::default(),
                    FaultTapeMode::Record,
                )?;
                cg_exact.enable_trace_recording(true);
                for _ in 0..steps {
                    if cg_exact.trace_entries.len() > d.index || !cg_exact.step_once()? {
                        break;
                    }
                }
                let mut cb_exact = build_cluster(
                    &bad_bytes,
                    Seed64(seed),
                    nodes,
                    bug_mode_bad,
                    ChaosConfig::default(),
                    FaultTapeMode::Record,
                )?;
                cb_exact.enable_trace_recording(true);
                for _ in 0..steps {
                    if cb_exact.trace_entries.len() > d.index || !cb_exact.step_once()? {
                        break;
                    }
                }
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
                Ok(ExitCode::from(1))
            } else {
                println!(
                    "bisect IDENTICAL seed={} entries={} merkle={}",
                    seed,
                    rep_good.trace_entries.len(),
                    &rep_good.cluster_merkle_root.to_hex()[..16]
                );
                Ok(ExitCode::SUCCESS)
            }
        }
        _ => unreachable!(),
    }
}
