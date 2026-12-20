#![deny(clippy::disallowed_types)]
//! Core WebAssembly actor CLI commands (`run`, `swarm`, `replay`, `shrink`, `blame`, `explore`).

use std::path::PathBuf;
use std::process::ExitCode;
#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
use std::time::Instant;

use detwasm_runtime::{DetEngineOptions, WasmActorBlueprint, WasmActorNode};
use detwasm_sim::{ChaosConfig, FaultTapeMode, SimCluster};
use detwasm_types::{DetError, IncarnationId, NodeId, Seed64, SimTimeNs, trace_kind};
use detwasm_verify::multiverse::{
    BlameConfig, ExploreConfig, ExploreStrategy, export_blame_html_report,
    run_counterfactual_blame, run_snapshot_tree_explorer,
};
use detwasm_verify::perfetto::{export_perfetto_pftrace, export_perfetto_pftrace_v2};
use detwasm_verify::report::{HtmlReportInput, ReportStatus, export_html_report};
use detwasm_verify::trace::{export_trace_v2_json, write_dettrace_v2};
use detwasm_verify::{
    GuidedSwarmConfig, REPRO_SCHEMA_VERSION, ReproArtifact, ShrinkAlgorithm, ShrinkConfig,
    SwarmConfig, run_guided_swarm, run_swarm, shrink_fault_tape_with_branches,
};

use crate::exit_codes::{
    EXIT_NONDETERMINISM, EXIT_PASS, EXIT_VACUOUS, EXIT_VIOLATION, to_exit_code,
};
use crate::triage::{
    SarifFinding, SarifRuleId, TRIAGE_BUNDLE_SCHEMA_VERSION, TriageBundle, TriageTraceRow,
    WasmSymbolizer, export_sarif_2_1_0,
};
use crate::{
    Command, ProbeMemSlice, ProbeRange, actor_memory_limit_bytes, bytes_to_hex, hash_file_bytes,
    parse_probe_mem_spec, parse_probe_spec, parse_scheduler_mode,
};

pub(crate) fn build_cluster_from_blueprint(
    blueprint: &WasmActorBlueprint,
    seed: Seed64,
    num_nodes: u32,
    bug_mode: i32,
    chaos: ChaosConfig,
    fault_mode: FaultTapeMode,
    max_memory_bytes: usize,
) -> Result<SimCluster<WasmActorNode>, DetError> {
    build_cluster_from_blueprint_with_rng_version(
        blueprint,
        seed,
        num_nodes,
        bug_mode,
        chaos,
        fault_mode,
        max_memory_bytes,
        detwasm_types::RngVersion::V2LemireUnbiased,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_cluster_from_blueprint_with_rng_version(
    blueprint: &WasmActorBlueprint,
    seed: Seed64,
    num_nodes: u32,
    bug_mode: i32,
    chaos: ChaosConfig,
    fault_mode: FaultTapeMode,
    max_memory_bytes: usize,
    rng_version: detwasm_types::RngVersion,
) -> Result<SimCluster<WasmActorNode>, DetError> {
    let mut nodes = Vec::with_capacity(num_nodes as usize);
    for i in 0..num_nodes {
        let nid = NodeId(i);
        let rng = seed.derive_node_rng_versioned(nid, IncarnationId(0), rng_version);
        nodes.push(blueprint.instantiate_node(nid, IncarnationId(0), rng, max_memory_bytes)?);
    }
    let mut cluster = SimCluster::with_fault_mode_and_rng_version(
        seed,
        nodes,
        chaos,
        bug_mode,
        fault_mode,
        rng_version,
    )?;
    let budget_bytes = max_memory_bytes
        .saturating_mul((num_nodes as usize).max(1))
        .saturating_mul(2);
    cluster.set_memory_budget_bytes(Some(budget_bytes));
    cluster.set_memory_parachute(Some(detwasm_sim::survival::MemoryParachute::new(
        detwasm_sim::survival::DEFAULT_PARACHUTE_RESERVE_BYTES,
        None,
    )));
    Ok(cluster)
}

pub(crate) fn dispatch(cmd: Command, mem_limit_mib: Option<u64>) -> Result<ExitCode, DetError> {
    let max_memory_bytes = actor_memory_limit_bytes(mem_limit_mib);
    match cmd {
        Command::Run(args) => {
            let crate::RunArgs {
                wasm,
                seed,
                nodes,
                bug_mode,
                steps,
                trace,
                check_determinism,
                scheduler,
                pctcp_depth,
            } = *args;
            let wasm_bytes = std::fs::read(&wasm)?;
            let wasm_hash = hash_file_bytes(&wasm_bytes);
            let chaos = ChaosConfig {
                scheduler: parse_scheduler_mode(&scheduler, pctcp_depth)?,
                ..ChaosConfig::default()
            };
            let blueprint =
                WasmActorBlueprint::compile(&wasm_bytes, &DetEngineOptions::default(), false)?;

            #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
            let t0 = Instant::now();
            let mut c1 = build_cluster_from_blueprint(
                &blueprint,
                Seed64(seed),
                nodes,
                bug_mode,
                chaos.clone(),
                FaultTapeMode::Record,
                max_memory_bytes,
            )?;
            c1.enable_trace_recording(trace.is_some());
            let r1 = c1.run(steps, false)?;
            let dt = t0.elapsed().as_secs_f64() * 1000.0;

            if check_determinism {
                let mut c2 = build_cluster_from_blueprint(
                    &blueprint,
                    Seed64(seed),
                    nodes,
                    bug_mode,
                    chaos,
                    FaultTapeMode::Record,
                    max_memory_bytes,
                )?;
                let r2 = c2.run(steps, false)?;
                if r1.cluster_merkle_root != r2.cluster_merkle_root
                    || r1.trace_hash != r2.trace_hash
                {
                    eprintln!("NON-DETERMINISM DETECTED on seed={seed}");
                    return Ok(to_exit_code(EXIT_NONDETERMINISM));
                }
            }

            if let Some(ref trace_path) = trace {
                write_dettrace_v2(trace_path, Seed64(seed), wasm_hash, &r1.trace_entries_v2)?;
            }

            println!(
                "run seed={seed} steps={} t={}ms fuel={} commits={} violations={} faults={} hb_novelty={} elapsed={:.2}ms merkle={} trace={}",
                r1.steps,
                r1.sim_time_ns.as_ms(),
                r1.total_fuel,
                r1.commits.len(),
                r1.violations.len(),
                r1.recorded_faults.len(),
                r1.hb_novelty.len(),
                dt,
                &r1.cluster_merkle_root.to_hex()[..16],
                &r1.trace_hash.to_hex()[..16],
            );
            if !r1.violations.is_empty() {
                println!("  VIOLATION: {}", r1.violations[0].message);
                return Ok(to_exit_code(EXIT_VIOLATION));
            }
            Ok(to_exit_code(EXIT_PASS))
        }

        Command::Swarm(args) => {
            let crate::SwarmArgs {
                wasm,
                base_seed,
                seeds,
                jobs,
                nodes,
                bug_mode,
                steps,
                stop_on_first,
                out,
                scheduler,
                pctcp_depth,
                require_sometimes,
                guided,
                champions_per_assertion,
                coverage,
                sarif,
                triage_bundle,
            } = *args;
            let (workers, guided_batch_size) = normalize_swarm_workers(jobs, seeds)?;
            let wasm_bytes = std::fs::read(&wasm)?;
            let wasm_hash = hash_file_bytes(&wasm_bytes);
            let chaos = ChaosConfig {
                scheduler: parse_scheduler_mode(&scheduler, pctcp_depth)?,
                ..ChaosConfig::default()
            };
            // Hoist Engine + Module + InstancePre ONCE across all swarm workers and seeds.
            let blueprint =
                WasmActorBlueprint::compile(&wasm_bytes, &DetEngineOptions::default(), coverage)?;
            let tot_e = u64::from(blueprint.total_edges());

            let cfg = SwarmConfig {
                base_seed,
                total_seeds: seeds,
                workers,
                max_steps_per_seed: steps,
                stop_on_first,
                required_sometimes: require_sometimes,
            };

            #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
            let t0 = Instant::now();
            let (failures, missing_sometimes, assertions_matrix) = if guided {
                let gcfg = GuidedSwarmConfig {
                    base_seed,
                    total_runs: seeds,
                    batch_size: guided_batch_size,
                    workers,
                    max_steps_per_run: steps,
                    champions_per_assertion,
                    stop_on_first,
                    required_sometimes: cfg.required_sometimes.clone(),
                };
                let grep = run_guided_swarm(&gcfg, &chaos, |seed, chaos_override| {
                    build_cluster_from_blueprint(
                        &blueprint,
                        seed,
                        nodes,
                        bug_mode,
                        chaos_override,
                        FaultTapeMode::Record,
                        max_memory_bytes,
                    )
                })?;
                let dt = t0.elapsed().as_secs_f64() * 1000.0;
                let cov_str = if coverage && tot_e > 0 {
                    format!(
                        " cov_edges={}/{} ({:.1}%)",
                        grep.total_cov_edges,
                        tot_e,
                        (grep.total_cov_edges as f64 / tot_e as f64) * 100.0
                    )
                } else {
                    String::new()
                };
                println!(
                    "guided_swarm workers={} executed={}/{} branches={} champions={} elapsed={:.1}ms failures={} hb_novelty={}{cov_str} sometimes={:?}",
                    workers,
                    grep.runs_executed,
                    seeds,
                    grep.prefix_branches_executed,
                    grep.champions.len(),
                    dt,
                    grep.failures.len(),
                    grep.total_hb_novelty,
                    grep.sometimes.counts
                );
                (grep.failures, grep.missing_sometimes, grep.assertions)
            } else {
                let rep = run_swarm(&cfg, |seed| {
                    build_cluster_from_blueprint(
                        &blueprint,
                        seed,
                        nodes,
                        bug_mode,
                        chaos.clone(),
                        FaultTapeMode::Record,
                        max_memory_bytes,
                    )
                })?;
                let dt = t0.elapsed().as_secs_f64() * 1000.0;
                let cov_str = if coverage && tot_e > 0 {
                    format!(
                        " cov_edges={}/{} ({:.1}%)",
                        rep.total_cov_edges,
                        tot_e,
                        (rep.total_cov_edges as f64 / tot_e as f64) * 100.0
                    )
                } else {
                    String::new()
                };
                println!(
                    "swarm workers={} executed={}/{} elapsed={:.1}ms failures={} hb_novelty={}{cov_str} sometimes={:?}",
                    workers,
                    rep.seeds_executed,
                    seeds,
                    dt,
                    rep.failures.len(),
                    rep.hb_novelty_edges,
                    rep.sometimes.counts
                );
                (rep.failures, rep.missing_sometimes, rep.assertions)
            };
            if !assertions_matrix.is_empty() {
                println!("  assertions: {}", assertions_matrix.format_summary_line());
            }

            if let Some(first) = failures.first() {
                println!(
                    "  FAIL seed={} steps={} violation=[{}] {}",
                    first.seed.0, first.steps, first.violation.kind, first.violation.message
                );
                let sched_suffix = if scheduler.eq_ignore_ascii_case("fifo") {
                    String::new()
                } else if scheduler.eq_ignore_ascii_case("pctcp") {
                    format!(" --scheduler pctcp --pctcp-depth {pctcp_depth}")
                } else {
                    format!(" --scheduler {scheduler}")
                };
                let seed_replay_cmd = |seed_val: u64| -> String {
                    format!(
                        "detwasm run {} --seed {} --nodes {} --bug-mode {} --steps {}{}",
                        wasm.display(),
                        seed_val,
                        nodes,
                        bug_mode,
                        steps,
                        sched_suffix
                    )
                };
                let replay_cmd = if let Some(ref out_path) = out {
                    let repro = ReproArtifact {
                        schema_version: REPRO_SCHEMA_VERSION,
                        wasm_path: wasm.to_string_lossy().to_string(),
                        wasm_blake3: wasm_hash.to_hex(),
                        seed: first.seed,
                        num_nodes: nodes,
                        bug_mode,
                        max_steps: steps,
                        chaos: first.chaos_used.clone().unwrap_or(chaos),
                        original_fault_count: first.recorded_faults.len(),
                        fault_tape: first.recorded_faults.clone(),
                        replay_anchored: false,
                        violation: first.violation.clone(),
                        merkle_root: first.merkle_root.to_hex(),
                        branch_chain: first.branch_chain.clone(),
                        trace_hash: Some(first.trace_hash.to_hex()),
                    };
                    repro.save(out_path)?;
                    println!("  saved repro: {}", out_path.display());
                    format!("detwasm replay {}", out_path.display())
                } else {
                    seed_replay_cmd(first.seed.0)
                };

                let rule_id =
                    SarifRuleId::classify(&first.violation.kind, &first.violation.message);
                let sym = (sarif.is_some() || triage_bundle.is_some())
                    .then(|| WasmSymbolizer::from_wasm(&wasm_bytes));
                if let Some(ref sarif_path) = sarif {
                    let findings: Vec<SarifFinding> = failures
                        .iter()
                        .enumerate()
                        .map(|(idx, f)| SarifFinding {
                            rule_id: SarifRuleId::classify(&f.violation.kind, &f.violation.message),
                            message: format!("[{}] {}", f.violation.kind, f.violation.message),
                            artifact_uri: wasm.to_string_lossy().to_string(),
                            location: sym.as_ref().and_then(|s| {
                                s.symbolize_violation_frames(&f.violation.wasm_backtrace)
                                    .into_iter()
                                    .next()
                            }),
                            seed: f.seed.0,
                            merkle_root: f.merkle_root.to_hex(),
                            replay_command: if idx == 0 && out.is_some() {
                                replay_cmd.clone()
                            } else {
                                seed_replay_cmd(f.seed.0)
                            },
                        })
                        .collect();
                    let bytes = export_sarif_2_1_0(sarif_path, &findings)?;
                    println!("  sarif exported={} ({bytes}B)", sarif_path.display());
                }
                if let Some(ref tb_path) = triage_bundle {
                    let frames = sym
                        .as_ref()
                        .map(|s| s.symbolize_violation_frames(&first.violation.wasm_backtrace))
                        .unwrap_or_default();
                    let fault_summary: Vec<String> = first
                        .recorded_faults
                        .iter()
                        .map(|f| {
                            format!(
                                "step={} t={}ms node={} op={:?}",
                                f.trigger_step,
                                f.deliver_at.as_ms(),
                                f.target.0,
                                f.op
                            )
                        })
                        .collect();
                    let bundle = TriageBundle {
                        schema_version: TRIAGE_BUNDLE_SCHEMA_VERSION,
                        tool_version: env!("CARGO_PKG_VERSION").to_string(),
                        rule_id: rule_id.as_str().to_string(),
                        seed: first.seed.0,
                        target_blake3: wasm_hash.to_hex(),
                        merkle_root: first.merkle_root.to_hex(),
                        replay_command: replay_cmd,
                        violation_kind: first.violation.kind.clone(),
                        violation_message: first.violation.message.clone(),
                        fault_count: first.recorded_faults.len(),
                        fault_summary,
                        trace_tail: Vec::new(),
                        symbolized_frames: frames,
                        assertion_matrix: assertions_matrix.entries.values().cloned().collect(),
                        truncated: false,
                    };
                    let bytes = bundle.write_to_file(tb_path)?;
                    println!("  triage_bundle exported={} ({bytes}B)", tb_path.display());
                }
                return Ok(to_exit_code(EXIT_VIOLATION));
            }

            if !missing_sometimes.is_empty() {
                eprintln!(
                    "VACUOUS PROPERTY: unreached sometimes assertions: {:?}",
                    missing_sometimes
                );
                if let Some(ref sarif_path) = sarif {
                    let finding = SarifFinding {
                        rule_id: SarifRuleId::DETWASM006,
                        message: format!(
                            "Vacuous sometimes assertions (0 hits): {:?}",
                            missing_sometimes
                        ),
                        artifact_uri: wasm.to_string_lossy().to_string(),
                        location: None,
                        seed: base_seed,
                        merkle_root: String::new(),
                        replay_command: format!(
                            "detwasm swarm {} --base-seed {} --seeds {}",
                            wasm.display(),
                            base_seed,
                            seeds
                        ),
                    };
                    let bytes = export_sarif_2_1_0(sarif_path, &[finding])?;
                    println!("  sarif exported={} ({bytes}B)", sarif_path.display());
                }
                return Ok(to_exit_code(EXIT_VACUOUS));
            }
            if let Some(ref sarif_path) = sarif {
                let bytes = export_sarif_2_1_0(sarif_path, &[])?;
                println!("  sarif exported={} ({bytes}B)", sarif_path.display());
            }
            Ok(to_exit_code(EXIT_PASS))
        }

        Command::Replay(args) => {
            let crate::ReplayArgs {
                repro,
                wasm,
                trace,
                export_json,
                perfetto,
                html_report,
                sarif,
                triage_bundle,
                probes,
                probe_mem,
                probe_out,
                verbose_sink,
                export_rr,
            } = *args;
            let art = ReproArtifact::load(&repro)?;
            let wasm_path = wasm.unwrap_or_else(|| PathBuf::from(&art.wasm_path));
            let wasm_bytes = std::fs::read(&wasm_path)?;
            art.verify_wasm_bytes(&wasm_bytes)?;
            let wasm_hash = hash_file_bytes(&wasm_bytes);

            let probe_ranges: Vec<ProbeRange> = probes
                .iter()
                .map(|sp| parse_probe_spec(sp))
                .collect::<Result<_, _>>()?;
            let mem_slices: Vec<ProbeMemSlice> = probe_mem
                .iter()
                .map(|sp| parse_probe_mem_spec(sp))
                .collect::<Result<_, _>>()?;
            for ms in &mem_slices {
                if ms.node_id >= art.num_nodes {
                    return Err(DetError::Simulation(format!(
                        "--probe-mem node_id {} out of bounds for cluster of {} nodes",
                        ms.node_id, art.num_nodes
                    )));
                }
            }
            let need_trace = trace.is_some()
                || export_json.is_some()
                || perfetto.is_some()
                || html_report.is_some()
                || triage_bundle.is_some()
                || verbose_sink.is_some()
                || !probe_ranges.is_empty();

            let blueprint =
                WasmActorBlueprint::compile(&wasm_bytes, &DetEngineOptions::default(), false)?;

            #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
            let t0 = Instant::now();
            let mut c = build_cluster_from_blueprint_with_rng_version(
                &blueprint,
                art.seed,
                art.num_nodes,
                art.bug_mode,
                art.chaos.clone(),
                art.fault_tape_mode(),
                max_memory_bytes,
                art.rng_version(),
            )?;
            c.enable_trace_recording(need_trace);

            let mut probe_records: Vec<serde_json::Value> = Vec::new();
            let rep = if art.branch_chain.is_empty() {
                if probe_ranges.is_empty() {
                    c.run(art.max_steps, true)?
                } else {
                    c.run_with_probe(art.max_steps, true, |step, sim_time, entries, nodes| {
                        record_step_probes(
                            step,
                            sim_time,
                            entries,
                            nodes,
                            &probe_ranges,
                            &mem_slices,
                            &mut probe_records,
                        );
                    })?
                }
            } else {
                let mut chain_cursor = 0usize;
                while c.steps_executed < art.max_steps {
                    while chain_cursor < art.branch_chain.len()
                        && art.branch_chain[chain_cursor].at_step <= c.steps_executed
                    {
                        let st = &art.branch_chain[chain_cursor];
                        c.apply_branch_replay(st.branch_seed, st.chaos.clone());
                        chain_cursor += 1;
                    }
                    let prev_trace_len = c.trace_entries.len();
                    if !c.step_once()? {
                        break;
                    }
                    if !probe_ranges.is_empty() {
                        let entries = &c.trace_entries[prev_trace_len..];
                        record_step_probes(
                            c.steps_executed,
                            c.now,
                            entries,
                            &mut c.nodes,
                            &probe_ranges,
                            &mem_slices,
                            &mut probe_records,
                        );
                    }
                    if !c.violations.is_empty() {
                        break;
                    }
                }
                let executed_steps = c.steps_executed;
                let mut rep = c.run(0, true)?;
                rep.steps = executed_steps;
                rep
            };
            let dt = t0.elapsed().as_secs_f64() * 1000.0;
            let actual_merkle = rep.cluster_merkle_root.to_hex();
            let actual_trace_hash = rep.trace_hash.to_hex();
            if !art.merkle_root.is_empty()
                && !art.merkle_root.eq_ignore_ascii_case("n/a")
                && !art.merkle_root.eq_ignore_ascii_case(&actual_merkle)
            {
                return Err(DetError::Simulation(format!(
                    "replay merkle_root mismatch: artifact={} vs actual={}",
                    art.merkle_root, actual_merkle
                )));
            }
            let expected_trace_hash = art.trace_hash.as_deref().filter(|s| !s.is_empty());
            if let Some(expected_th) = expected_trace_hash
                && !expected_th.eq_ignore_ascii_case(&actual_trace_hash)
            {
                return Err(DetError::Simulation(format!(
                    "replay trace_hash mismatch: artifact={} vs actual={}",
                    expected_th, actual_trace_hash
                )));
            }
            if let Some(ref sink_path) = verbose_sink {
                // On legacy artifacts without a saved `trace_hash`, run a silent control replay
                // to prove zero perturbation from retroactive verbose capture.
                if expected_trace_hash.is_none() {
                    let mut ctrl = build_cluster_from_blueprint_with_rng_version(
                        &blueprint,
                        art.seed,
                        art.num_nodes,
                        art.bug_mode,
                        art.chaos.clone(),
                        art.fault_tape_mode(),
                        max_memory_bytes,
                        art.rng_version(),
                    )?;
                    ctrl.enable_trace_recording(false);
                    let ctrl_rep = if art.branch_chain.is_empty() {
                        ctrl.run(art.max_steps, true)?
                    } else {
                        let mut chain_cursor = 0usize;
                        while ctrl.steps_executed < art.max_steps {
                            while chain_cursor < art.branch_chain.len()
                                && art.branch_chain[chain_cursor].at_step <= ctrl.steps_executed
                            {
                                let st = &art.branch_chain[chain_cursor];
                                ctrl.apply_branch_replay(st.branch_seed, st.chaos.clone());
                                chain_cursor += 1;
                            }
                            if !ctrl.step_once()? || !ctrl.violations.is_empty() {
                                break;
                            }
                        }
                        ctrl.run(0, true)?
                    };
                    let ctrl_th = ctrl_rep.trace_hash.to_hex();
                    if ctrl_th != actual_trace_hash {
                        return Err(DetError::Simulation(format!(
                            "verbose-sink trace_hash perturbation detected: control={} vs verbose={}",
                            ctrl_th, actual_trace_hash
                        )));
                    }
                }
                use std::io::Write as _;
                let f = std::fs::File::create(sink_path)?;
                let mut w = std::io::BufWriter::new(f);
                for entry in &rep.trace_entries {
                    let mut merkle_hex = String::with_capacity(64);
                    for b in &entry.state_merkle_root {
                        use std::fmt::Write as _;
                        let _ = write!(merkle_hex, "{b:02x}");
                    }
                    let line = serde_json::json!({
                        "seq_id": entry.seq_id,
                        "sim_time_ns": entry.sim_time_ns,
                        "node_id": entry.node_id,
                        "event_kind": entry.event_kind,
                        "event_name": detwasm_types::trace_kind::name(entry.event_kind),
                        "flags": entry.flags,
                        "state_merkle_root": merkle_hex,
                        "trace_hash": actual_trace_hash,
                    });
                    serde_json::to_writer(&mut w, &line)
                        .map_err(|e| DetError::Simulation(format!("write verbose_sink: {e}")))?;
                    w.write_all(b"\n")?;
                }
                w.flush()?;
                println!(
                    "  verbose_sink exported={} ({} events, trace_hash={} verified)",
                    sink_path.display(),
                    rep.trace_entries.len(),
                    &actual_trace_hash[..16]
                );
            }
            if let Some(ref rr_path) = export_rr {
                let rr_opts = DetEngineOptions {
                    rr_mode: detwasm_runtime::RrEngineMode::Recording,
                    ..DetEngineOptions::default()
                };
                let rr_blueprint = WasmActorBlueprint::compile(&wasm_bytes, &rr_opts, false)?;
                if !detwasm_runtime::engine_is_rr_recording(rr_blueprint.engine()) {
                    return Err(DetError::Runtime(
                        "wasmtime RR recording mode was not active on compiled engine".to_string(),
                    ));
                }
                let mut rr_cluster = build_cluster_from_blueprint_with_rng_version(
                    &rr_blueprint,
                    art.seed,
                    art.num_nodes,
                    art.bug_mode,
                    art.chaos.clone(),
                    art.fault_tape_mode(),
                    max_memory_bytes,
                    art.rng_version(),
                )?;
                rr_cluster.enable_trace_recording(true);
                let rr_rep = if art.branch_chain.is_empty() {
                    rr_cluster.run(art.max_steps, true)?
                } else {
                    let mut chain_cursor = 0usize;
                    while rr_cluster.steps_executed < art.max_steps {
                        while chain_cursor < art.branch_chain.len()
                            && art.branch_chain[chain_cursor].at_step <= rr_cluster.steps_executed
                        {
                            let st = &art.branch_chain[chain_cursor];
                            rr_cluster.apply_branch_replay(st.branch_seed, st.chaos.clone());
                            chain_cursor += 1;
                        }
                        if !rr_cluster.step_once()? || !rr_cluster.violations.is_empty() {
                            break;
                        }
                    }
                    let executed_steps = rr_cluster.steps_executed;
                    let mut out = rr_cluster.run(0, true)?;
                    out.steps = executed_steps;
                    out
                };
                let rr_merkle = rr_rep.cluster_merkle_root.to_hex();
                let rr_trace_hash = rr_rep.trace_hash.to_hex();
                if rr_merkle != actual_merkle || rr_trace_hash != actual_trace_hash {
                    return Err(DetError::Simulation(format!(
                        "wasmtime RR recording perturbed replay: merkle {} vs {}, trace_hash {} vs {}",
                        actual_merkle, rr_merkle, actual_trace_hash, rr_trace_hash
                    )));
                }
                let rr_events: Vec<serde_json::Value> = rr_rep
                    .trace_entries
                    .iter()
                    .map(|entry| {
                        let mut merkle_hex = String::with_capacity(64);
                        for b in &entry.state_merkle_root {
                            use std::fmt::Write as _;
                            let _ = write!(merkle_hex, "{b:02x}");
                        }
                        serde_json::json!({
                            "seq_id": entry.seq_id,
                            "sim_time_ns": entry.sim_time_ns,
                            "node_id": entry.node_id,
                            "event_kind": entry.event_kind,
                            "event_name": detwasm_types::trace_kind::name(entry.event_kind),
                            "flags": entry.flags,
                            "state_merkle_root": merkle_hex,
                        })
                    })
                    .collect();
                let rr_bundle = serde_json::json!({
                    "schema_version": "detwasm-rr-v1",
                    "wasmtime_rr_recording": true,
                    "wasm_blake3": wasm_hash.to_hex(),
                    "seed": art.seed.0,
                    "num_nodes": art.num_nodes,
                    "bug_mode": art.bug_mode,
                    "max_steps": art.max_steps,
                    "rng_version": art.rng_version(),
                    "chaos": art.chaos,
                    "steps": rr_rep.steps,
                    "cluster_merkle_root": rr_merkle,
                    "trace_hash": rr_trace_hash,
                    "recorded_faults": rr_rep.recorded_faults,
                    "violations": rr_rep.violations,
                    "events": rr_events,
                });
                let rr_bytes = serde_json::to_vec_pretty(&rr_bundle)
                    .map_err(|e| DetError::Simulation(format!("serialize rr bundle: {e}")))?;
                std::fs::write(rr_path, rr_bytes)?;
                println!(
                    "  rr_trace exported={} (wasmtime_rr=recording, events={}, trace_hash={} verified)",
                    rr_path.display(),
                    rr_rep.trace_entries.len(),
                    &rr_trace_hash[..16]
                );
            }

            if let Some(ref tp) = trace {
                write_dettrace_v2(tp, art.seed, wasm_hash, &rep.trace_entries_v2)?;
            }
            if let Some(ref jp) = export_json {
                export_trace_v2_json(jp, &rep.trace_entries_v2)?;
            }
            if let Some(ref pf) = perfetto {
                let (entry_count, raw_b, zst_b) = if !rep.trace_entries_v2.is_empty() {
                    let (r, z) = export_perfetto_pftrace_v2(pf, &rep.trace_entries_v2)?;
                    (rep.trace_entries_v2.len(), r, z)
                } else {
                    let (r, z) = export_perfetto_pftrace(pf, &rep.trace_entries)?;
                    (rep.trace_entries.len(), r, z)
                };
                println!(
                    "  perfetto exported={} ({entry_count} entries, {}B proto -> {}B zstd)",
                    pf.display(),
                    raw_b,
                    zst_b
                );
            }
            if let Some(ref hp) = html_report {
                let status = if let Some(v) = rep.violations.first() {
                    ReportStatus::Failed(format!("[{}] {}", v.kind, v.message))
                } else {
                    ReportStatus::Passed
                };
                let bytes = export_html_report(
                    hp,
                    &HtmlReportInput {
                        title: format!("Replay: {}", repro.display()),
                        seed: art.seed.0,
                        status,
                        merkle_root: rep.cluster_merkle_root.to_hex(),
                        replay_cmd: Some(format!("detwasm replay {}", repro.display())),
                        entries: rep.trace_entries.clone(),
                        sometimes_counts: rep.sometimes.counts.clone(),
                        missing_sometimes: Vec::new(),
                        guidance: Some(rep.guidance.clone()),
                        assertion_matrix: (!rep.assertions.is_empty())
                            .then(|| rep.assertions.clone()),
                    },
                )?;
                println!("  html_report exported={} ({bytes}B)", hp.display());
            }
            if !probe_records.is_empty() {
                println!(
                    "  probed {} matching seq_id(s) (host-side, 0 fuel/RNG perturbation)",
                    probe_records.len()
                );
                for rec in &probe_records {
                    println!(
                        "    probe seq_id={} t={}ns kind={} node={}",
                        rec["seq_id"], rec["sim_time_ns"], rec["event_kind"], rec["node_id"]
                    );
                }
            }
            if let Some(ref po) = probe_out {
                let body = serde_json::to_string_pretty(&probe_records)
                    .map_err(|e| DetError::Simulation(format!("encode probe json: {e}")))?;
                std::fs::write(po, body)?;
                println!("  probe report written={}", po.display());
            }

            let replay_sym = (sarif.is_some() || triage_bundle.is_some())
                .then(|| WasmSymbolizer::from_wasm(&wasm_bytes));
            if let Some(ref sarif_path) = sarif {
                let findings: Vec<SarifFinding> = rep
                    .violations
                    .iter()
                    .map(|v| SarifFinding {
                        rule_id: SarifRuleId::classify(&v.kind, &v.message),
                        message: format!("[{}] {}", v.kind, v.message),
                        artifact_uri: wasm_path.to_string_lossy().to_string(),
                        location: replay_sym.as_ref().and_then(|s| {
                            s.symbolize_violation_frames(&v.wasm_backtrace)
                                .into_iter()
                                .next()
                        }),
                        seed: art.seed.0,
                        merkle_root: rep.cluster_merkle_root.to_hex(),
                        replay_command: format!("detwasm replay {}", repro.display()),
                    })
                    .collect();
                let bytes = export_sarif_2_1_0(sarif_path, &findings)?;
                println!("  sarif exported={} ({bytes}B)", sarif_path.display());
            }

            if let Some(ref tb_path) = triage_bundle
                && let Some(v) = rep.violations.first()
            {
                let frames = replay_sym
                    .as_ref()
                    .map(|s| s.symbolize_violation_frames(&v.wasm_backtrace))
                    .unwrap_or_default();
                let tail_start = rep.trace_entries.len().saturating_sub(128);
                let trace_tail: Vec<TriageTraceRow> = rep.trace_entries[tail_start..]
                    .iter()
                    .map(TriageTraceRow::from_entry)
                    .collect();
                let fault_summary: Vec<String> = art
                    .fault_tape
                    .iter()
                    .map(|f| {
                        format!(
                            "step={} t={}ms node={} op={:?}",
                            f.trigger_step,
                            f.deliver_at.as_ms(),
                            f.target.0,
                            f.op
                        )
                    })
                    .collect();
                let bundle = TriageBundle {
                    schema_version: TRIAGE_BUNDLE_SCHEMA_VERSION,
                    tool_version: env!("CARGO_PKG_VERSION").to_string(),
                    rule_id: SarifRuleId::classify(&v.kind, &v.message)
                        .as_str()
                        .to_string(),
                    seed: art.seed.0,
                    target_blake3: wasm_hash.to_hex(),
                    merkle_root: rep.cluster_merkle_root.to_hex(),
                    replay_command: format!("detwasm replay {}", repro.display()),
                    violation_kind: v.kind.clone(),
                    violation_message: v.message.clone(),
                    fault_count: art.fault_tape.len(),
                    fault_summary,
                    trace_tail,
                    symbolized_frames: frames,
                    assertion_matrix: rep.assertions.entries.values().cloned().collect(),
                    truncated: false,
                };
                let bytes = bundle.write_to_file(tb_path)?;
                println!("  triage_bundle exported={} ({bytes}B)", tb_path.display());
            }

            println!(
                "replay seed={} faults={} steps={} violations={} elapsed={:.2}ms merkle={}",
                art.seed.0,
                art.fault_tape.len(),
                rep.steps,
                rep.violations.len(),
                dt,
                &actual_merkle[..16]
            );
            if !rep.assertions.is_empty() {
                println!("  assertions: {}", rep.assertions.format_summary_line());
            }
            if let Some(v) = rep.violations.first() {
                println!("  REPRODUCED [{}]: {}", v.kind, v.message);
                return Ok(to_exit_code(EXIT_VIOLATION));
            }
            Ok(to_exit_code(EXIT_PASS))
        }

        Command::Shrink(args) => {
            let crate::ShrinkArgs {
                repro,
                wasm,
                out,
                snap_interval,
                budget,
                shrinker,
            } = *args;
            let algo = match shrinker.to_ascii_lowercase().as_str() {
                "probdd" => ShrinkAlgorithm::ProbDd,
                "ddmin" => ShrinkAlgorithm::Ddmin,
                other => {
                    return Err(DetError::Simulation(format!(
                        "invalid --shrinker `{other}` (expected `probdd` or `ddmin`)"
                    )));
                }
            };
            let art = ReproArtifact::load(&repro)?;
            let wasm_path = wasm.unwrap_or_else(|| PathBuf::from(&art.wasm_path));
            let wasm_bytes = std::fs::read(&wasm_path)?;
            art.verify_wasm_bytes(&wasm_bytes)?;
            let blueprint =
                WasmActorBlueprint::compile(&wasm_bytes, &DetEngineOptions::default(), false)?;

            #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
            let t0 = Instant::now();
            let res = shrink_fault_tape_with_branches(
                |mode| {
                    build_cluster_from_blueprint_with_rng_version(
                        &blueprint,
                        art.seed,
                        art.num_nodes,
                        art.bug_mode,
                        art.chaos.clone(),
                        mode,
                        max_memory_bytes,
                        art.rng_version(),
                    )
                },
                &art.fault_tape,
                &art.branch_chain,
                &art.violation.kind,
                art.max_steps,
                &ShrinkConfig {
                    snap_interval,
                    max_evals: budget,
                    step_slack: 64,
                },
                algo,
            )?;
            let dt = t0.elapsed().as_secs_f64() * 1000.0;

            let shrunk_tape_mode = if res.replay_anchored {
                FaultTapeMode::ReplayAnchored(res.minimal_faults.clone())
            } else {
                FaultTapeMode::Replay(res.minimal_faults.clone())
            };
            let shrunk_merkle = build_cluster_from_blueprint_with_rng_version(
                &blueprint,
                art.seed,
                art.num_nodes,
                art.bug_mode,
                art.chaos.clone(),
                shrunk_tape_mode,
                max_memory_bytes,
                art.rng_version(),
            )
            .and_then(|mut c| {
                if art.branch_chain.is_empty() {
                    c.run(art.max_steps, true)
                } else {
                    let mut chain_cursor = 0usize;
                    while c.steps_executed < art.max_steps {
                        while chain_cursor < art.branch_chain.len()
                            && art.branch_chain[chain_cursor].at_step <= c.steps_executed
                        {
                            let st = &art.branch_chain[chain_cursor];
                            c.apply_branch_replay(st.branch_seed, st.chaos.clone());
                            chain_cursor += 1;
                        }
                        if !c.step_once()? || !c.violations.is_empty() {
                            break;
                        }
                    }
                    c.run(0, true)
                }
            })
            .map(|r| (r.cluster_merkle_root.to_hex(), r.trace_hash.to_hex()))?;

            let min_art = ReproArtifact {
                schema_version: art.schema_version,
                fault_tape: res.minimal_faults.clone(),
                replay_anchored: res.replay_anchored,
                violation: res.reproduced_violation.clone(),
                merkle_root: shrunk_merkle.0,
                trace_hash: Some(shrunk_merkle.1),
                ..art
            };
            min_art.save(&out)?;
            println!(
                "shrink faults: {} -> {} | evals={} | snapshots_cached={} | steps_skipped_via_snap={} | elapsed={:.1}ms | saved={}",
                res.original_faults,
                res.minimal_faults.len(),
                res.evals,
                res.snapshots_cached,
                res.steps_skipped_via_snap,
                dt,
                out.display()
            );
            Ok(to_exit_code(EXIT_PASS))
        }

        Command::Blame(args) => {
            let crate::BlameArgs {
                wasm,
                seed,
                nodes,
                steps,
                bug_mode,
                checkpoints,
                branches,
                scheduler,
                pctcp_depth,
                html_report,
            } = *args;
            let wasm_bytes = std::fs::read(&wasm)?;
            let chaos = ChaosConfig {
                scheduler: parse_scheduler_mode(&scheduler, pctcp_depth)?,
                ..ChaosConfig::default()
            };
            let blueprint =
                WasmActorBlueprint::compile(&wasm_bytes, &DetEngineOptions::default(), false)?;
            let cfg = BlameConfig {
                failing_seed: Seed64(seed),
                num_nodes: nodes,
                max_steps: steps,
                bug_mode,
                checkpoints,
                branches_per_checkpoint: branches,
                chaos,
            };
            let report = run_counterfactual_blame(&cfg, |s, n| {
                let mut v = Vec::with_capacity(n as usize);
                for i in 0..n {
                    let nid = NodeId(i);
                    let rng = s.derive_node_rng(nid, IncarnationId(0));
                    v.push(blueprint.instantiate_node(
                        nid,
                        IncarnationId(0),
                        rng,
                        max_memory_bytes,
                    )?);
                }
                Ok(v)
            })?;
            if !report.baseline_failed {
                println!(
                    "BLAME seed={seed} baseline_failed=false (no invariant violation in {steps} steps)"
                );
                return Ok(to_exit_code(EXIT_PASS));
            }
            println!(
                "BLAME seed={seed} failure_step={} cow_restores={} causal_window=[{}..{}] delta_prob={:+.1}%",
                report.failure_step,
                report.total_cow_restores,
                report.causal_jump_from_step,
                report.causal_jump_to_step,
                report.causal_jump_delta_pct,
            );
            if let Some(msg) = &report.failure_message {
                println!("  violation: {msg}");
            }
            for ckpt in &report.checkpoints {
                println!(
                    "  step={:>4} P(bug)={:>5.1}% ({}/{}) merkle={}",
                    ckpt.step,
                    ckpt.failure_prob_pct,
                    ckpt.failures,
                    ckpt.branches,
                    ckpt.merkle_root.to_hex()
                );
            }
            if !report.causal_events.is_empty() {
                println!("  causal_events_in_window: {}", report.causal_events.len());
                for ev in report.causal_events.iter().take(12) {
                    println!(
                        "    seq={} kind={} node={} t={}ns",
                        ev.seq_id,
                        detwasm_types::trace_kind::name(ev.event_kind),
                        ev.node_id,
                        ev.sim_time_ns
                    );
                }
            }
            for diff in &report.causal_memory_diffs {
                println!(
                    "  causal_diff node={} dirty_4k_pages={} mem_diffs={} global_diffs={}",
                    diff.node_id.0,
                    diff.total_differing_pages,
                    diff.memory_diffs.len(),
                    diff.global_diffs.len()
                );
            }
            if let Some(path) = html_report {
                let html = export_blame_html_report(&report);
                std::fs::write(&path, html)?;
                println!("  wrote HTML blame report -> {}", path.display());
            }
            Ok(to_exit_code(EXIT_VIOLATION))
        }

        Command::Explore(args) => {
            let crate::ExploreArgs {
                wasm,
                seed,
                nodes,
                bug_mode,
                strategy,
                max_depth,
                branch_factor,
                stride_steps,
                max_states,
                scheduler,
                pctcp_depth,
            } = *args;
            let wasm_bytes = std::fs::read(&wasm)?;
            let strat_lower = strategy.to_ascii_lowercase();
            let strat = match strat_lower.as_str() {
                "bfs" => ExploreStrategy::Bfs,
                "dfs" => ExploreStrategy::Dfs,
                "beam" => ExploreStrategy::Beam { width: 16 },
                s if s.starts_with("beam:") => {
                    let w: usize = s[5..].parse().map_err(|_| {
                        DetError::Simulation(format!(
                            "invalid --strategy `{strategy}` (expected `beam:<width>`)"
                        ))
                    })?;
                    ExploreStrategy::Beam { width: w.max(1) }
                }
                other => {
                    return Err(DetError::Simulation(format!(
                        "invalid --strategy `{other}` (expected `bfs`, `dfs`, or `beam[:width]`)"
                    )));
                }
            };
            let chaos = ChaosConfig {
                scheduler: parse_scheduler_mode(&scheduler, pctcp_depth)?,
                ..ChaosConfig::default()
            };
            let blueprint =
                WasmActorBlueprint::compile(&wasm_bytes, &DetEngineOptions::default(), false)?;
            let cfg = ExploreConfig {
                base_seed: Seed64(seed),
                num_nodes: nodes,
                bug_mode,
                strategy: strat,
                max_depth,
                branch_factor,
                stride_steps,
                max_states,
                max_live_snapshots: detwasm_verify::DEFAULT_MAX_LIVE_SNAPSHOTS,
                chaos,
            };
            let report = run_snapshot_tree_explorer(&cfg, |s, n| {
                let mut v = Vec::with_capacity(n as usize);
                for i in 0..n {
                    let nid = NodeId(i);
                    let rng = s.derive_node_rng(nid, IncarnationId(0));
                    v.push(blueprint.instantiate_node(
                        nid,
                        IncarnationId(0),
                        rng,
                        max_memory_bytes,
                    )?);
                }
                Ok(v)
            })?;
            println!(
                "EXPLORE strategy={:?} states_explored={} unique_states={} states_pruned={} max_depth={} cow_restores={} counterexample={}",
                report.strategy,
                report.states_explored,
                report.unique_states,
                report.states_pruned,
                report.max_depth_reached,
                report.total_cow_restores,
                report.counterexample_found,
            );
            if report.counterexample_found {
                println!(
                    "  counterexample_depth={} actions={:?} branch_seeds={:?} violation={}",
                    report.counterexample_depth.unwrap_or(0),
                    report.counterexample_actions,
                    report.counterexample_branch_seeds,
                    report.violation_message.as_deref().unwrap_or("")
                );
                Ok(to_exit_code(EXIT_VIOLATION))
            } else {
                Ok(to_exit_code(EXIT_PASS))
            }
        }
        _ => unreachable!(),
    }
}

fn record_step_probes(
    step: u64,
    sim_time: SimTimeNs,
    entries: &[detwasm_types::TraceEntry],
    nodes: &mut [WasmActorNode],
    probe_ranges: &[ProbeRange],
    mem_slices: &[ProbeMemSlice],
    probe_records: &mut Vec<serde_json::Value>,
) {
    let matching: Vec<_> = entries
        .iter()
        .filter(|e| probe_ranges.iter().any(|r| r.contains(e.seq_id)))
        .collect();
    if matching.is_empty() {
        return;
    }
    let mut globals_by_node = serde_json::Map::new();
    for (idx, node) in nodes.iter_mut().enumerate() {
        let globals: serde_json::Map<String, serde_json::Value> = node
            .probe_globals()
            .into_iter()
            .map(|(k, v)| (k, serde_json::Value::String(v)))
            .collect();
        globals_by_node.insert(format!("node_{idx}"), serde_json::Value::Object(globals));
    }
    let mut mem_dumps = Vec::new();
    for ms in mem_slices {
        if let Some(node) = nodes.get(ms.node_id as usize) {
            let bytes = node.probe_memory(ms.offset, ms.len);
            mem_dumps.push(serde_json::json!({
                "node_id": ms.node_id,
                "offset": ms.offset,
                "len": bytes.len(),
                "hex": bytes_to_hex(&bytes),
            }));
        }
    }
    for entry in matching {
        probe_records.push(serde_json::json!({
            "step": step,
            "seq_id": entry.seq_id,
            "sim_time_ns": sim_time.0,
            "node_id": entry.node_id,
            "event_kind": trace_kind::name(entry.event_kind),
            "globals": globals_by_node,
            "memory": mem_dumps,
        }));
    }
}

fn normalize_swarm_workers(jobs: usize, seeds: u64) -> Result<(usize, usize), DetError> {
    if seeds == 0 {
        return Err(DetError::Simulation("--seeds must be >= 1".to_string()));
    }
    let max_workers = usize::try_from(seeds).unwrap_or(usize::MAX).max(1);
    let workers = jobs.clamp(1, max_workers);
    let guided_batch_size = jobs.saturating_mul(4).max(8);
    Ok((workers, guided_batch_size))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exit_codes::EXIT_USAGE;

    #[test]
    fn swarm_workers_rejects_zero_seeds_clamps_and_saturates() {
        let err = normalize_swarm_workers(4, 0).expect_err("--seeds 0 must fail");
        assert_eq!(crate::exit_code_for_error(&err), EXIT_USAGE);
        assert_eq!(normalize_swarm_workers(16, 3).unwrap(), (3, 64));
        assert_eq!(normalize_swarm_workers(0, 5).unwrap(), (1, 8));
        assert_eq!(
            normalize_swarm_workers(usize::MAX, 4).unwrap(),
            (4, usize::MAX)
        );
    }
}
