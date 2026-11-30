#![allow(clippy::disallowed_types)] // CLI wall-clock reporting intentionally uses Instant.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use clap::{Parser, Subcommand};
use detwasm_runtime::sockets::DetSocketHub;
use detwasm_runtime::vfs::DetVfs;
use detwasm_runtime::wasi_p2::{run_wasip2_bytes, DetWasiP2Config};
use detwasm_runtime::{build_deterministic_engine, DetEngineOptions, WasmActorNode};
use detwasm_sim::{ChaosConfig, FaultTapeMode, SimCluster};
use detwasm_types::{DetError, IncarnationId, NodeId, PageHash, Seed64};
use detwasm_verify::trace::{diff_traces, export_trace_json, read_dettrace, write_dettrace};
use detwasm_verify::{run_swarm, shrink_fault_tape, ReproArtifact, ShrinkConfig, SwarmConfig};

#[derive(Parser)]
#[command(
    name = "detwasm",
    version,
    about = "Deterministic WebAssembly cluster simulator & CoW time-travel debugger"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run a single deterministic simulation seed
    Run {
        wasm: PathBuf,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        #[arg(long, default_value_t = 3)]
        nodes: u32,
        #[arg(long, default_value_t = 1)]
        bug_mode: i32,
        #[arg(long, default_value_t = 1000)]
        steps: u64,
        #[arg(long)]
        trace: Option<PathBuf>,
        #[arg(long)]
        check_determinism: bool,
    },
    /// Run multi-core parallel swarm fuzzing across seeds
    Swarm {
        wasm: PathBuf,
        #[arg(long, default_value_t = 1)]
        base_seed: u64,
        #[arg(long, default_value_t = 100)]
        seeds: u64,
        #[arg(short = 'j', long, default_value_t = 4)]
        jobs: usize,
        #[arg(long, default_value_t = 3)]
        nodes: u32,
        #[arg(long, default_value_t = 1)]
        bug_mode: i32,
        #[arg(long, default_value_t = 600)]
        steps: u64,
        #[arg(long)]
        stop_on_first: bool,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Replay a saved .detrepro artifact and optionally export JSON trace
    Replay {
        repro: PathBuf,
        #[arg(long)]
        wasm: Option<PathBuf>,
        #[arg(long)]
        trace: Option<PathBuf>,
        #[arg(long)]
        export_json: Option<PathBuf>,
    },
    /// Shrink a failing .detrepro fault tape using CoW snapshot-accelerated ddmin
    Shrink {
        repro: PathBuf,
        #[arg(long)]
        wasm: Option<PathBuf>,
        #[arg(short = 'o', long)]
        out: PathBuf,
        #[arg(long, default_value_t = 64)]
        snap_interval: u64,
        #[arg(long, default_value_t = 200)]
        budget: usize,
    },
    /// Diff two .dettrace files and pinpoint the exact first divergent seq_id
    Diff { left: PathBuf, right: PathBuf },
    /// Run an unmodified wasm32-wasip2 component under deterministic virtual clocks, RNG, VFS, and sockets
    Wasip2 {
        component: PathBuf,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        #[arg(long, default_value_t = 50_000_000)]
        fuel: u64,
        #[arg(long)]
        check_determinism: bool,
        /// Additional guest CLI arguments (repeatable)
        #[arg(long = "arg")]
        args: Vec<String>,
        /// Environment variables in KEY=VALUE form (repeatable)
        #[arg(long = "env")]
        env: Vec<String>,
    },
}

fn build_cluster(
    wasm_bytes: &[u8],
    seed: Seed64,
    num_nodes: u32,
    bug_mode: i32,
    chaos: ChaosConfig,
    fault_mode: FaultTapeMode,
) -> Result<SimCluster<WasmActorNode>, DetError> {
    let engine = build_deterministic_engine(&DetEngineOptions::default())?;
    let module = WasmActorNode::compile_instrumented(&engine, wasm_bytes)?;
    let mut nodes = Vec::with_capacity(num_nodes as usize);
    for i in 0..num_nodes {
        let nid = NodeId(i);
        let rng = seed.derive_node_rng(nid, IncarnationId(0));
        nodes.push(WasmActorNode::new(
            engine.clone(),
            module.clone(),
            nid,
            IncarnationId(0),
            rng,
            16 * 1024 * 1024,
        )?);
    }
    SimCluster::with_fault_mode(seed, nodes, chaos, bug_mode, fault_mode)
}

fn hash_file_bytes(bytes: &[u8]) -> PageHash {
    PageHash(*blake3::hash(bytes).as_bytes())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

fn dispatch(cli: Cli) -> Result<ExitCode, DetError> {
    match cli.cmd {
        Command::Run {
            wasm,
            seed,
            nodes,
            bug_mode,
            steps,
            trace,
            check_determinism,
        } => {
            let wasm_bytes = std::fs::read(&wasm)?;
            let wasm_hash = hash_file_bytes(&wasm_bytes);
            let chaos = ChaosConfig::default();

            let t0 = Instant::now();
            let mut c1 = build_cluster(
                &wasm_bytes,
                Seed64(seed),
                nodes,
                bug_mode,
                chaos.clone(),
                FaultTapeMode::Record,
            )?;
            c1.enable_trace_recording(trace.is_some());
            let r1 = c1.run(steps, false)?;
            let dt = t0.elapsed().as_secs_f64() * 1000.0;

            if check_determinism {
                let mut c2 = build_cluster(
                    &wasm_bytes,
                    Seed64(seed),
                    nodes,
                    bug_mode,
                    chaos,
                    FaultTapeMode::Record,
                )?;
                let r2 = c2.run(steps, false)?;
                if r1.cluster_merkle_root != r2.cluster_merkle_root
                    || r1.trace_hash != r2.trace_hash
                {
                    eprintln!("NON-DETERMINISM DETECTED on seed={seed}");
                    return Ok(ExitCode::from(3));
                }
            }

            if let Some(ref trace_path) = trace {
                write_dettrace(trace_path, Seed64(seed), wasm_hash, &r1.trace_entries)?;
            }

            println!(
                "run seed={seed} steps={} t={}ms fuel={} commits={} violations={} faults={} elapsed={:.2}ms merkle={} trace={}",
                r1.steps,
                r1.sim_time_ns.as_ms(),
                r1.total_fuel,
                r1.commits.len(),
                r1.violations.len(),
                r1.recorded_faults.len(),
                dt,
                &r1.cluster_merkle_root.to_hex()[..16],
                &r1.trace_hash.to_hex()[..16],
            );
            if !r1.violations.is_empty() {
                println!("  VIOLATION: {}", r1.violations[0].message);
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Swarm {
            wasm,
            base_seed,
            seeds,
            jobs,
            nodes,
            bug_mode,
            steps,
            stop_on_first,
            out,
        } => {
            let wasm_bytes = std::fs::read(&wasm)?;
            let wasm_hash = hash_file_bytes(&wasm_bytes);
            let chaos = ChaosConfig::default();
            let cfg = SwarmConfig {
                base_seed,
                total_seeds: seeds,
                workers: jobs,
                max_steps_per_seed: steps,
                stop_on_first,
                required_sometimes: vec![
                    "commit_recorded".to_string(),
                    "partition_injected".to_string(),
                    "node_crashed".to_string(),
                ],
            };

            let t0 = Instant::now();
            let report = run_swarm(&cfg, |seed| {
                build_cluster(
                    &wasm_bytes,
                    seed,
                    nodes,
                    bug_mode,
                    chaos.clone(),
                    FaultTapeMode::Record,
                )
            })?;
            let dt = t0.elapsed().as_secs_f64() * 1000.0;

            println!(
                "swarm workers={} executed={}/{} elapsed={:.1}ms failures={} sometimes={:?}",
                jobs,
                report.seeds_executed,
                seeds,
                dt,
                report.failures.len(),
                report.sometimes.counts
            );

            if let Some(first) = report.failures.first() {
                println!(
                    "  FAIL seed={} steps={} violation=[{}] {}",
                    first.seed.0, first.steps, first.violation.kind, first.violation.message
                );
                if let Some(out_path) = out {
                    let repro = ReproArtifact {
                        wasm_path: wasm.to_string_lossy().to_string(),
                        wasm_blake3: wasm_hash.to_hex(),
                        seed: first.seed,
                        num_nodes: nodes,
                        bug_mode,
                        max_steps: steps,
                        chaos,
                        original_fault_count: first.recorded_faults.len(),
                        fault_tape: first.recorded_faults.clone(),
                        violation: first.violation.clone(),
                        merkle_root: first.merkle_root.to_hex(),
                    };
                    repro.save(&out_path)?;
                    println!("  saved repro: {}", out_path.display());
                }
                return Ok(ExitCode::from(1));
            }

            if !report.missing_sometimes.is_empty() {
                eprintln!(
                    "VACUOUS PROPERTY: unreached sometimes assertions: {:?}",
                    report.missing_sometimes
                );
                return Ok(ExitCode::from(2));
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Replay {
            repro,
            wasm,
            trace,
            export_json,
        } => {
            let art = ReproArtifact::load(&repro)?;
            let wasm_path = wasm.unwrap_or_else(|| PathBuf::from(&art.wasm_path));
            let wasm_bytes = std::fs::read(&wasm_path)?;
            art.verify_wasm_bytes(&wasm_bytes)?;
            let wasm_hash = hash_file_bytes(&wasm_bytes);

            let t0 = Instant::now();
            let mut c = build_cluster(
                &wasm_bytes,
                art.seed,
                art.num_nodes,
                art.bug_mode,
                art.chaos.clone(),
                FaultTapeMode::Replay(art.fault_tape.clone()),
            )?;
            c.enable_trace_recording(trace.is_some() || export_json.is_some());
            let rep = c.run(art.max_steps, true)?;
            let dt = t0.elapsed().as_secs_f64() * 1000.0;

            if let Some(ref tp) = trace {
                write_dettrace(tp, art.seed, wasm_hash, &rep.trace_entries)?;
            }
            if let Some(ref jp) = export_json {
                export_trace_json(jp, &rep.trace_entries)?;
            }

            println!(
                "replay seed={} faults={} steps={} violations={} elapsed={:.2}ms merkle={}",
                art.seed.0,
                art.fault_tape.len(),
                rep.steps,
                rep.violations.len(),
                dt,
                &rep.cluster_merkle_root.to_hex()[..16]
            );
            if let Some(v) = rep.violations.first() {
                println!("  REPRODUCED [{}]: {}", v.kind, v.message);
                return Ok(ExitCode::from(1));
            }
            Ok(ExitCode::SUCCESS)
        }

        Command::Shrink {
            repro,
            wasm,
            out,
            snap_interval,
            budget,
        } => {
            let art = ReproArtifact::load(&repro)?;
            let wasm_path = wasm.unwrap_or_else(|| PathBuf::from(&art.wasm_path));
            let wasm_bytes = std::fs::read(&wasm_path)?;
            art.verify_wasm_bytes(&wasm_bytes)?;

            let t0 = Instant::now();
            let res = shrink_fault_tape(
                |mode| {
                    build_cluster(
                        &wasm_bytes,
                        art.seed,
                        art.num_nodes,
                        art.bug_mode,
                        art.chaos.clone(),
                        mode,
                    )
                },
                &art.fault_tape,
                &art.violation.kind,
                art.max_steps,
                &ShrinkConfig {
                    snap_interval,
                    max_evals: budget,
                    step_slack: 64,
                },
            )?;
            let dt = t0.elapsed().as_secs_f64() * 1000.0;

            let min_art = ReproArtifact {
                fault_tape: res.minimal_faults.clone(),
                violation: res.reproduced_violation.clone(),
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

        Command::Wasip2 {
            component,
            seed,
            fuel,
            check_determinism,
            args,
            env,
        } => {
            let wasm_bytes = std::fs::read(&component)?;
            let mut full_args = vec![component
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "guest.wasm".to_string())];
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
    }
}
