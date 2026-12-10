#![deny(clippy::disallowed_types)]

mod actor;
mod tools;
mod wasi;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use detwasm_sim::SchedulerMode;
use detwasm_types::{DetError, PageHash};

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
pub(crate) enum Command {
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


pub(crate) fn hash_file_bytes(bytes: &[u8]) -> PageHash {
    PageHash(*blake3::hash(bytes).as_bytes())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProbeRange {
    start: u64,
    end: u64,
}

impl ProbeRange {
    pub(crate) fn contains(&self, seq_id: u64) -> bool {
        seq_id >= self.start && seq_id <= self.end
    }
}

pub(crate) fn parse_probe_spec(spec: &str) -> Result<ProbeRange, DetError> {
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
pub(crate) struct ProbeMemSlice {
    node_id: u32,
    pub(crate) offset: usize,
    pub(crate) len: usize,
}

pub(crate) fn parse_probe_mem_spec(spec: &str) -> Result<ProbeMemSlice, DetError> {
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

pub(crate) fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

pub(crate) fn parse_scheduler_mode(name: &str, depth: usize) -> Result<SchedulerMode, DetError> {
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
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(1)
        }
    }
}

fn dispatch(cli: Cli) -> Result<ExitCode, DetError> {
    match &cli.command {
        Command::Run { .. }
        | Command::Swarm { .. }
        | Command::Replay { .. }
        | Command::Shrink { .. }
        | Command::Blame { .. }
        | Command::Explore { .. } => actor::dispatch(cli.command),
        Command::Wasip1 { .. }
        | Command::Wasip2 { .. }
        | Command::Wasip3 { .. }
        | Command::Cluster { .. }
        | Command::Pathfinder { .. } => wasi::dispatch(cli.command),
        Command::Diff { .. }
        | Command::Trace { .. }
        | Command::Bisect { .. }
        | Command::Doctor => tools::dispatch(cli.command),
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

