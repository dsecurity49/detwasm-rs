#![deny(clippy::disallowed_types)] // CLI wall-clock reporting intentionally uses Instant.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
#[allow(clippy::disallowed_types)]
use std::time::Instant;

use clap::{Parser, Subcommand};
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
use detwasm_runtime::{
    DetEngineOptions, WasmActorNode, build_deterministic_engine, run_wasi_manifest,
};
use detwasm_sim::{ChaosConfig, FaultTapeMode, SchedulerMode, SimCluster};
use detwasm_types::trace_kind;
use detwasm_types::{DetError, IncarnationId, NodeId, PageHash, Seed64, SimTimeNs};
use detwasm_verify::multiverse::{
    BlameConfig, ExploreConfig, ExploreStrategy, export_blame_html_report,
    run_counterfactual_blame, run_snapshot_tree_explorer,
};
use detwasm_verify::oracle::{
    ElleMicroOp, ElleTxnOp, ElleTxnStatus, HistoryOp, KvInput, KvOutput, KvRegisterModel,
    LinearizabilityOracle, LinearizabilityResult, check_elle_isolation, export_elle_history_json,
    kv_history_to_elle_txns,
};
use detwasm_verify::perfetto::export_perfetto_pftrace;
use detwasm_verify::report::{HtmlReportInput, ReportStatus, export_html_report};
use detwasm_verify::trace::{diff_traces, export_trace_json, read_dettrace, write_dettrace};
use detwasm_verify::{
    GuidedSwarmConfig, ReproArtifact, ShrinkAlgorithm, ShrinkConfig, SwarmConfig, run_guided_swarm,
    run_swarm, shrink_fault_tape_with_branches,
};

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
        /// Event scheduling strategy (`fifo`, `pctcp`, or `urw`)
        #[arg(long, default_value = "fifo")]
        scheduler: String,
        /// PCTCP bug depth when `--scheduler pctcp` is enabled
        #[arg(long, default_value_t = 3)]
        pctcp_depth: usize,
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
        /// Event scheduling strategy (`fifo`, `pctcp`, or `urw`)
        #[arg(long, default_value = "fifo")]
        scheduler: String,
        /// PCTCP bug depth when `--scheduler pctcp` is enabled
        #[arg(long, default_value_t = 3)]
        pctcp_depth: usize,
        /// Additional required `sometimes!` property IDs (repeatable; fails CI if 0 hits)
        #[arg(long = "require-sometimes")]
        require_sometimes: Vec<String>,
        /// Enable VOPR swarm profiles, numeric/boolean guidance, and champion trace-prefix branching
        #[arg(long)]
        guided: bool,
        /// Maximum champion traces retained per guidance assertion when `--guided` is enabled
        #[arg(long, default_value_t = 3)]
        champions_per_assertion: usize,
        /// Inject load-time Wasm bytecode branch-edge coverage probes (zero source changes)
        #[arg(long)]
        coverage: bool,
    },
    /// Replay a saved .detrepro artifact with optional Perfetto/JSON export and host-side probing
    Replay {
        repro: PathBuf,
        #[arg(long)]
        wasm: Option<PathBuf>,
        #[arg(long)]
        trace: Option<PathBuf>,
        #[arg(long)]
        export_json: Option<PathBuf>,
        /// Export a native zstd-compressed Perfetto `.pftrace` timeline
        #[arg(long)]
        perfetto: Option<PathBuf>,
        /// Export a self-contained interactive HTML/SVG audit report
        #[arg(long)]
        html_report: Option<PathBuf>,
        /// Host-side retroactive probe at seq_id or inclusive range `start..=end` (repeatable, zero fuel/RNG perturbation)
        #[arg(long = "probe")]
        probes: Vec<String>,
        /// Optional linear-memory slice to read during --probe as `node:offset:len` (repeatable)
        #[arg(long = "probe-mem")]
        probe_mem: Vec<String>,
        /// Optional path to write captured host-side probe records as JSON
        #[arg(long)]
        probe_out: Option<PathBuf>,
    },
    /// Convert a `.dettrace` binary ledger into native Perfetto `.pftrace` or JSON
    Trace {
        trace: PathBuf,
        /// Export a native zstd-compressed Perfetto `.pftrace` timeline
        #[arg(long)]
        perfetto: Option<PathBuf>,
        /// Export a pretty-printed JSON trace summary
        #[arg(long)]
        export_json: Option<PathBuf>,
        /// Export a self-contained interactive HTML/SVG audit report
        #[arg(long)]
        html_report: Option<PathBuf>,
    },
    /// Shrink a failing .detrepro fault tape using CoW snapshot-accelerated ddmin
    Shrink {
        repro: PathBuf,
        #[arg(long)]
        wasm: Option<PathBuf>,
        #[arg(short = 'o', long)]
        out: PathBuf,
        #[arg(long, default_value_t = 64, value_parser = clap::value_parser!(u64).range(1..))]
        snap_interval: u64,
        #[arg(long, default_value_t = 200)]
        budget: usize,
        /// Shrinking algorithm (`probdd` or `ddmin`)
        #[arg(long, default_value = "probdd")]
        shrinker: String,
    },
    /// Diff two .dettrace files and pinpoint the exact first divergent seq_id
    Diff { left: PathBuf, right: PathBuf },
    /// Run an unmodified WASI Preview 1 core module (Go/Zig/C/Rust wasip1) deterministically
    Wasip1 {
        /// Path to the wasm32-wasip1 core .wasm module
        module: PathBuf,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        #[arg(long, default_value_t = 500_000_000)]
        fuel: u64,
        /// Re-run twice and verify bit-identical stdout, exit code, time, and VFS Merkle root
        #[arg(long)]
        check_determinism: bool,
        /// Guest CLI arguments (repeatable)
        #[arg(long = "arg")]
        args: Vec<String>,
        /// Guest environment variables as KEY=VAL (repeatable)
        #[arg(long = "env")]
        env: Vec<String>,
    },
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
    /// Run a declarative multi-node WASI 0.2/0.3 cluster manifest with faults, linearizability checking, parallel multi-seed swarm mode, and optional fault shrinking
    Cluster {
        manifest: PathBuf,
        #[arg(long)]
        seed: Option<u64>,
        #[arg(long, default_value_t = 1)]
        seeds: u64,
        #[arg(short = 'j', long, default_value_t = 1)]
        jobs: usize,
        #[arg(long)]
        stop_on_first: bool,
        #[arg(long)]
        check_determinism: bool,
        #[arg(long)]
        shrink_out: Option<PathBuf>,
        /// Deterministically synthesize N random faults per seed from Seed64::derive_fault_rng
        #[arg(long, default_value_t = 0)]
        fuzz_faults: usize,
        /// Virtual time window (ms) over which --fuzz-faults are scheduled
        #[arg(long, default_value_t = 120)]
        fuzz_window_ms: u64,
        /// Override manifest WASI version (`p2` or `p3`)
        #[arg(long)]
        wasi: Option<String>,
        /// Export parsed cluster client history in `elle-cli` / `adya`-compatible JSON format
        #[arg(long)]
        export_elle: Option<PathBuf>,
        /// Run native pure-Rust Adya/Elle DSG transactional isolation checker (G0/G1a/G1b/G1c/G-single/G2-item)
        #[arg(long)]
        check_isolation: bool,
        /// TigerBeetle persistent sector read-bitrot probability (0..=1_000_000 ppm)
        #[arg(long)]
        read_bitrot_ppm: Option<u32>,
        /// TigerBeetle misdirected-write probability on multi-sector files (0..=1_000_000 ppm)
        #[arg(long)]
        write_misdirect_ppm: Option<u32>,
        /// TigerBeetle crash-target sector corruption probability (0..=1_000_000 ppm)
        #[arg(long)]
        crash_corrupt_ppm: Option<u32>,
        /// Antithesis Amnesia fsyncgate EIO probability (0..=1_000_000 ppm)
        #[arg(long)]
        fsync_eio_ppm: Option<u32>,
        /// Enable NVMe fail-slow DiskLatencyModel preset (5% 40x tail spikes)
        #[arg(long)]
        disk_fail_slow: bool,
        /// Export a native zstd-compressed Perfetto `.pftrace` cluster timeline
        #[arg(long)]
        perfetto: Option<PathBuf>,
        /// Export a self-contained interactive HTML/SVG audit report
        #[arg(long)]
        html_report: Option<PathBuf>,
    },
    /// Run an unmodified wasm32-wasip3 component under deterministic virtual clocks, RNG, and VFS
    Wasip3 {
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
    /// Antithesis-style counterfactual causality analysis over 4 KiB CoW checkpoints
    Blame {
        #[arg(long)]
        wasm: PathBuf,
        #[arg(long)]
        seed: u64,
        #[arg(long, default_value_t = 3)]
        nodes: u32,
        #[arg(long, default_value_t = 400)]
        steps: u64,
        #[arg(long, default_value_t = 1)]
        bug_mode: i32,
        #[arg(long, default_value_t = 6)]
        checkpoints: usize,
        #[arg(long, default_value_t = 16)]
        branches: usize,
        /// Event scheduling strategy (`fifo`, `pctcp`, or `urw`)
        #[arg(long, default_value = "fifo")]
        scheduler: String,
        #[arg(long, default_value_t = 3)]
        pctcp_depth: usize,
        /// Optional path to write a self-contained HTML + SVG counterfactual blame report.
        #[arg(long)]
        html_report: Option<PathBuf>,
    },
    /// Stateright-style explicit-state BFS/DFS model checking over compiled Wasm binaries via 4 KiB CoW Merkle deduplication
    Explore {
        #[arg(long)]
        wasm: PathBuf,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        #[arg(long, default_value_t = 3)]
        nodes: u32,
        #[arg(long, default_value_t = 1)]
        bug_mode: i32,
        /// Traversal strategy (`bfs` or `dfs`)
        #[arg(long, default_value = "bfs")]
        strategy: String,
        #[arg(long, default_value_t = 4)]
        max_depth: usize,
        #[arg(long, default_value_t = 3)]
        branch_factor: usize,
        #[arg(long, default_value_t = 60)]
        stride_steps: u64,
        #[arg(long, default_value_t = 64)]
        max_states: usize,
        /// Event scheduling strategy (`fifo`, `pctcp`, or `urw`)
        #[arg(long, default_value = "fifo")]
        scheduler: String,
        #[arg(long, default_value_t = 3)]
        pctcp_depth: usize,
    },
    /// Inspect local platform snapshot backend, page size, and installed Wasm/WASI targets
    Doctor,
    /// Run offline Pathfinder crash-image enumeration & Double-Crash recovery on a WASI 0.2 component
    Pathfinder {
        /// Path to the wasm32-wasip2 component
        component: PathBuf,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Guest CLI arguments for the initial workload run (repeatable)
        #[arg(long = "workload-arg")]
        workload_args: Vec<String>,
        /// Guest CLI arguments for the post-crash recovery run (repeatable)
        #[arg(long = "recover-arg")]
        recover_args: Vec<String>,
        /// Maximum unique post-crash filesystem images to enumerate
        #[arg(long, default_value_t = 8)]
        max_cuts: usize,
        /// Enable second-pass Double-Crash (`crash-during-recovery`) enumeration
        #[arg(long)]
        double_crash: bool,
        #[arg(long, default_value_t = 50_000_000)]
        fuel: u64,
    },
    /// Deterministically bisect two core Wasm binaries to pinpoint the exact first divergent seq_id
    Bisect {
        /// Reference (passing) core Wasm binary
        good_wasm: PathBuf,
        /// Candidate (regressed) core Wasm binary
        bad_wasm: PathBuf,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        #[arg(long, default_value_t = 3)]
        nodes: u32,
        #[arg(long, default_value_t = 0)]
        bug_mode_good: i32,
        #[arg(long, default_value_t = 1)]
        bug_mode_bad: i32,
        #[arg(long, default_value_t = 400)]
        steps: u64,
        /// Export an interactive HTML/SVG audit report for the bad run
        #[arg(long)]
        html_report: Option<PathBuf>,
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
    build_cluster_opt_cov(
        wasm_bytes, seed, num_nodes, bug_mode, chaos, fault_mode, false,
    )
    .map(|(c, _)| c)
}

fn build_cluster_opt_cov(
    wasm_bytes: &[u8],
    seed: Seed64,
    num_nodes: u32,
    bug_mode: i32,
    chaos: ChaosConfig,
    fault_mode: FaultTapeMode,
    coverage: bool,
) -> Result<(SimCluster<WasmActorNode>, u32), DetError> {
    let engine = build_deterministic_engine(&DetEngineOptions::default())?;
    let (module, total_edges) = if coverage {
        WasmActorNode::compile_with_coverage(&engine, wasm_bytes)?
    } else {
        (WasmActorNode::compile_instrumented(&engine, wasm_bytes)?, 0)
    };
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
    let cluster = SimCluster::with_fault_mode(seed, nodes, chaos, bug_mode, fault_mode)?;
    Ok((cluster, total_edges))
}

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

fn hash_file_bytes(bytes: &[u8]) -> PageHash {
    PageHash(*blake3::hash(bytes).as_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeRange {
    start: u64,
    end: u64,
}

impl ProbeRange {
    fn contains(&self, seq_id: u64) -> bool {
        seq_id >= self.start && seq_id <= self.end
    }
}

fn parse_probe_spec(spec: &str) -> Result<ProbeRange, DetError> {
    if let Some((a, b)) = spec.split_once("..=") {
        let start = a
            .trim()
            .parse::<u64>()
            .map_err(|_| DetError::Simulation(format!("invalid --probe range start `{spec}`")))?;
        let end = b
            .trim()
            .parse::<u64>()
            .map_err(|_| DetError::Simulation(format!("invalid --probe range end `{spec}`")))?;
        if end < start {
            return Err(DetError::Simulation(format!(
                "invalid --probe range `{spec}`: end < start"
            )));
        }
        return Ok(ProbeRange { start, end });
    }
    if let Some((a, b)) = spec.split_once("..") {
        let start = a
            .trim()
            .parse::<u64>()
            .map_err(|_| DetError::Simulation(format!("invalid --probe range start `{spec}`")))?;
        let end_excl = b
            .trim()
            .parse::<u64>()
            .map_err(|_| DetError::Simulation(format!("invalid --probe range end `{spec}`")))?;
        if end_excl <= start {
            return Err(DetError::Simulation(format!(
                "invalid --probe range `{spec}`: empty exclusive range"
            )));
        }
        return Ok(ProbeRange {
            start,
            end: end_excl - 1,
        });
    }
    let single = spec
        .trim()
        .parse::<u64>()
        .map_err(|_| DetError::Simulation(format!("invalid --probe seq_id `{spec}`")))?;
    Ok(ProbeRange {
        start: single,
        end: single,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeMemSlice {
    node_id: u32,
    offset: usize,
    len: usize,
}

fn parse_probe_mem_spec(spec: &str) -> Result<ProbeMemSlice, DetError> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() != 3 {
        return Err(DetError::Simulation(format!(
            "invalid --probe-mem `{spec}` (expected node:offset:len)"
        )));
    }
    let node_id = parts[0]
        .parse::<u32>()
        .map_err(|_| DetError::Simulation(format!("invalid node_id in --probe-mem `{spec}`")))?;
    let offset = parts[1]
        .parse::<usize>()
        .map_err(|_| DetError::Simulation(format!("invalid offset in --probe-mem `{spec}`")))?;
    let len = parts[2]
        .parse::<usize>()
        .map_err(|_| DetError::Simulation(format!("invalid len in --probe-mem `{spec}`")))?;
    Ok(ProbeMemSlice {
        node_id,
        offset,
        len,
    })
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn parse_scheduler_mode(name: &str, depth: usize) -> Result<SchedulerMode, DetError> {
    match name.to_ascii_lowercase().as_str() {
        "fifo" => Ok(SchedulerMode::Fifo),
        "pctcp" => Ok(SchedulerMode::Pctcp {
            depth: depth.max(1),
            window_ms: 50,
        }),
        "urw" => Ok(SchedulerMode::Urw { window_ms: 50 }),
        other => Err(DetError::Simulation(format!(
            "invalid --scheduler `{other}` (expected `fifo`, `pctcp`, or `urw`)"
        ))),
    }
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

// CLI exit code contract: 0 = pass, 1 = safety violation / error, 2 = unreached `sometimes!` property, 3 = non-determinism detected.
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
            scheduler,
            pctcp_depth,
        } => {
            let wasm_bytes = std::fs::read(&wasm)?;
            let wasm_hash = hash_file_bytes(&wasm_bytes);
            let chaos = ChaosConfig {
                scheduler: parse_scheduler_mode(&scheduler, pctcp_depth)?,
                ..ChaosConfig::default()
            };

            #[allow(clippy::disallowed_types)]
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
            scheduler,
            pctcp_depth,
            require_sometimes,
            guided,
            champions_per_assertion,
            coverage,
        } => {
            let wasm_bytes = std::fs::read(&wasm)?;
            let wasm_hash = hash_file_bytes(&wasm_bytes);
            let chaos = ChaosConfig {
                scheduler: parse_scheduler_mode(&scheduler, pctcp_depth)?,
                ..ChaosConfig::default()
            };
            let cfg = SwarmConfig {
                base_seed,
                total_seeds: seeds,
                workers: jobs,
                max_steps_per_seed: steps,
                stop_on_first,
                required_sometimes: {
                    let mut req = vec![
                        "commit_recorded".to_string(),
                        "partition_injected".to_string(),
                        "node_crashed".to_string(),
                    ];
                    req.extend(require_sometimes);
                    req
                },
            };

            #[allow(clippy::disallowed_types)]
            let t0 = Instant::now();
            let (failures, missing_sometimes) = if guided {
                let gcfg = GuidedSwarmConfig {
                    base_seed,
                    total_runs: seeds,
                    batch_size: (jobs * 4).max(8),
                    workers: jobs,
                    max_steps_per_run: steps,
                    champions_per_assertion,
                    stop_on_first,
                    required_sometimes: cfg.required_sometimes.clone(),
                };
                let total_cov_edges = AtomicU64::new(0);
                let grep = run_guided_swarm(&gcfg, &chaos, |seed, chaos_override| {
                    let (c, edges) = build_cluster_opt_cov(
                        &wasm_bytes,
                        seed,
                        nodes,
                        bug_mode,
                        chaos_override,
                        FaultTapeMode::Record,
                        coverage,
                    )?;
                    total_cov_edges.store(u64::from(edges), Ordering::Relaxed);
                    Ok(c)
                })?;
                let dt = t0.elapsed().as_secs_f64() * 1000.0;
                let tot_e = total_cov_edges.load(Ordering::Relaxed);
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
                    jobs,
                    grep.runs_executed,
                    seeds,
                    grep.prefix_branches_executed,
                    grep.champions.len(),
                    dt,
                    grep.failures.len(),
                    grep.total_hb_novelty,
                    grep.sometimes.counts
                );
                (grep.failures, grep.missing_sometimes)
            } else {
                let total_cov_edges = AtomicU64::new(0);
                let rep = run_swarm(&cfg, |seed| {
                    let (c, edges) = build_cluster_opt_cov(
                        &wasm_bytes,
                        seed,
                        nodes,
                        bug_mode,
                        chaos.clone(),
                        FaultTapeMode::Record,
                        coverage,
                    )?;
                    total_cov_edges.store(u64::from(edges), Ordering::Relaxed);
                    Ok(c)
                })?;
                let dt = t0.elapsed().as_secs_f64() * 1000.0;
                let tot_e = total_cov_edges.load(Ordering::Relaxed);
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
                    jobs,
                    rep.seeds_executed,
                    seeds,
                    dt,
                    rep.failures.len(),
                    rep.hb_novelty_edges,
                    rep.sometimes.counts
                );
                (rep.failures, rep.missing_sometimes)
            };

            if let Some(first) = failures.first() {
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
                        chaos: first.chaos_used.clone().unwrap_or(chaos),
                        original_fault_count: first.recorded_faults.len(),
                        fault_tape: first.recorded_faults.clone(),
                        violation: first.violation.clone(),
                        merkle_root: first.merkle_root.to_hex(),
                        branch_chain: first.branch_chain.clone(),
                    };
                    repro.save(&out_path)?;
                    println!("  saved repro: {}", out_path.display());
                }
                return Ok(ExitCode::from(1));
            }

            if !missing_sometimes.is_empty() {
                eprintln!(
                    "VACUOUS PROPERTY: unreached sometimes assertions: {:?}",
                    missing_sometimes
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
            perfetto,
            html_report,
            probes,
            probe_mem,
            probe_out,
        } => {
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
                || !probe_ranges.is_empty();

            #[allow(clippy::disallowed_types)]
            let t0 = Instant::now();
            let mut c = build_cluster(
                &wasm_bytes,
                art.seed,
                art.num_nodes,
                art.bug_mode,
                art.chaos.clone(),
                FaultTapeMode::Replay(art.fault_tape.clone()),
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

            if let Some(ref tp) = trace {
                write_dettrace(tp, art.seed, wasm_hash, &rep.trace_entries)?;
            }
            if let Some(ref jp) = export_json {
                export_trace_json(jp, &rep.trace_entries)?;
            }
            if let Some(ref pf) = perfetto {
                let (raw_b, zst_b) = export_perfetto_pftrace(pf, &rep.trace_entries)?;
                println!(
                    "  perfetto exported={} ({} entries, {}B proto -> {}B zstd)",
                    pf.display(),
                    rep.trace_entries.len(),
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

        Command::Shrink {
            repro,
            wasm,
            out,
            snap_interval,
            budget,
            shrinker,
        } => {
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

            #[allow(clippy::disallowed_types)]
            let t0 = Instant::now();
            let res = shrink_fault_tape_with_branches(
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

            let shrunk_merkle = build_cluster(
                &wasm_bytes,
                art.seed,
                art.num_nodes,
                art.bug_mode,
                art.chaos.clone(),
                FaultTapeMode::Replay(res.minimal_faults.clone()),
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
            .map(|r| r.cluster_merkle_root.to_hex())
            .unwrap_or_else(|_| art.merkle_root.clone());

            let min_art = ReproArtifact {
                fault_tape: res.minimal_faults.clone(),
                violation: res.reproduced_violation.clone(),
                merkle_root: shrunk_merkle,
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

        Command::Blame {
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
        } => {
            let wasm_bytes = std::fs::read(&wasm)?;
            let chaos = ChaosConfig {
                scheduler: parse_scheduler_mode(&scheduler, pctcp_depth)?,
                ..ChaosConfig::default()
            };
            let engine = build_deterministic_engine(&DetEngineOptions::default())?;
            let module = WasmActorNode::compile_instrumented(&engine, &wasm_bytes)?;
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
                    v.push(WasmActorNode::new(
                        engine.clone(),
                        module.clone(),
                        nid,
                        IncarnationId(0),
                        rng,
                        16 * 1024 * 1024,
                    )?);
                }
                Ok(v)
            })?;
            if !report.baseline_failed {
                println!(
                    "BLAME seed={seed} baseline_failed=false (no invariant violation in {steps} steps)"
                );
                return Ok(ExitCode::SUCCESS);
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
            Ok(ExitCode::from(1))
        }
        Command::Explore {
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
        } => {
            let wasm_bytes = std::fs::read(&wasm)?;
            let strat = match strategy.to_ascii_lowercase().as_str() {
                "bfs" => ExploreStrategy::Bfs,
                "dfs" => ExploreStrategy::Dfs,
                other => {
                    return Err(DetError::Simulation(format!(
                        "invalid --strategy `{other}` (expected `bfs` or `dfs`)"
                    )));
                }
            };
            let chaos = ChaosConfig {
                scheduler: parse_scheduler_mode(&scheduler, pctcp_depth)?,
                ..ChaosConfig::default()
            };
            let engine = build_deterministic_engine(&DetEngineOptions::default())?;
            let module = WasmActorNode::compile_instrumented(&engine, &wasm_bytes)?;
            let cfg = ExploreConfig {
                base_seed: Seed64(seed),
                num_nodes: nodes,
                bug_mode,
                strategy: strat,
                max_depth,
                branch_factor,
                stride_steps,
                max_states,
                chaos,
            };
            let report = run_snapshot_tree_explorer(&cfg, |s, n| {
                let mut v = Vec::with_capacity(n as usize);
                for i in 0..n {
                    let nid = NodeId(i);
                    let rng = s.derive_node_rng(nid, IncarnationId(0));
                    v.push(WasmActorNode::new(
                        engine.clone(),
                        module.clone(),
                        nid,
                        IncarnationId(0),
                        rng,
                        16 * 1024 * 1024,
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
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_probe_and_mem_specs() {
        assert_eq!(
            parse_probe_spec("42").unwrap(),
            ProbeRange { start: 42, end: 42 }
        );
        assert_eq!(
            parse_probe_spec("10..=20").unwrap(),
            ProbeRange { start: 10, end: 20 }
        );
        assert_eq!(
            parse_probe_spec("10..20").unwrap(),
            ProbeRange { start: 10, end: 19 }
        );
        assert!(parse_probe_spec("20..=10").is_err());
        assert!(parse_probe_spec("10..10").is_err());

        assert_eq!(
            parse_probe_mem_spec("1:64:16").unwrap(),
            ProbeMemSlice {
                node_id: 1,
                offset: 64,
                len: 16
            }
        );
        assert!(parse_probe_mem_spec("1:64").is_err());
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
