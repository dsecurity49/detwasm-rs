#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Reusable library crate for the `detwasm` CLI, triage/SARIF export, and strict CI exit codes.

mod actor;
#[cfg(feature = "studio")]
/// Opt-in localhost time-travel debugger (`--features studio`, zero Tokio).
pub mod studio;
mod tools;
/// DWARF/Wasm `name` symbolization, SARIF 2.1.0 reporting, and bounded `<= 32 KiB` triage bundles.
pub mod triage;
mod wasi;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};
use detwasm_sim::SchedulerMode;
use detwasm_types::{DetError, PageHash};

/// Strict semantic process exit codes returned by `detwasm` commands for CI pipelines.
pub mod exit_codes {
    use std::process::ExitCode;

    /// Simulation passed with zero violations, or diff/bisect matched identically.
    pub const EXIT_PASS: u8 = 0;
    /// Runtime, I/O, or configuration error.
    pub const EXIT_ERROR: u8 = 1;
    /// Command-line usage or argument validation error (matches `clap` default).
    pub const EXIT_USAGE: u8 = 2;
    /// Safety invariant, linearizability, isolation, trap, deadlock, or crash-consistency violation.
    pub const EXIT_VIOLATION: u8 = 10;
    /// Vacuous `sometimes!` property (0 hits across the simulation campaign).
    pub const EXIT_VACUOUS: u8 = 11;
    /// Non-determinism detected across identical-seed replays (`--check-determinism`).
    pub const EXIT_NONDETERMINISM: u8 = 12;
    /// Trace `diff` or binary `bisect` detected behavioral divergence.
    pub const EXIT_DIVERGENCE: u8 = 13;

    /// Converts a raw semantic exit code into [`ExitCode`].
    pub fn to_exit_code(code: u8) -> ExitCode {
        ExitCode::from(code)
    }
}

/// Top-level `detwasm` command-line interface.
#[derive(Parser)]
#[command(
    name = "detwasm",
    version,
    about = "Deterministic WebAssembly cluster simulator & CoW time-travel debugger"
)]
pub struct Cli {
    /// Global soft memory ceiling per guest actor / snapshot budget in MiB (default: 16 MiB for core actors, 64 MiB for WASI guests).
    #[arg(long, global = true, value_name = "MIB")]
    pub mem_limit_mib: Option<u64>,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub cmd: Command,
}

/// Supported `detwasm` CLI subcommands.
#[derive(Subcommand)]
pub enum Command {
    /// Run a single deterministic simulation seed
    Run(Box<RunArgs>),
    /// Run multi-core parallel swarm fuzzing across seeds
    Swarm(Box<SwarmArgs>),
    /// Replay a saved `.detrepro` artifact with optional Perfetto/JSON/SARIF export and host-side probing
    Replay(Box<ReplayArgs>),
    /// Convert a `.dettrace` binary ledger into native Perfetto `.pftrace`, HTML, or JSON
    Trace(Box<TraceArgs>),
    /// Shrink a failing `.detrepro` fault tape using CoW snapshot-accelerated ProbDD or ddmin
    Shrink(Box<ShrinkArgs>),
    /// Diff two `.dettrace` files and pinpoint the exact first divergent seq_id
    Diff(Box<DiffArgs>),
    /// Run an unmodified WASI Preview 1 core module (Go/Zig/C/Rust wasip1) deterministically
    Wasip1(Box<Wasip1Args>),
    /// Run an unmodified `wasm32-wasip2` component under deterministic virtual clocks, RNG, VFS, and sockets
    Wasip2(Box<Wasip2Args>),
    /// Run a declarative multi-node WASI 0.2/0.3 cluster manifest with faults, linearizability, isolation, and shrinking
    Cluster(Box<ClusterArgs>),
    /// Run an unmodified `wasm32-wasip3` component under deterministic virtual clocks, RNG, and VFS
    Wasip3(Box<Wasip3Args>),
    /// Antithesis-style counterfactual causality analysis over 4 KiB CoW checkpoints
    Blame(Box<BlameArgs>),
    /// Stateright-style explicit-state BFS/DFS/Beam model checking over compiled Wasm binaries via 4 KiB CoW Merkle deduplication
    Explore(Box<ExploreArgs>),
    /// Inspect local platform snapshot backend, page size, and installed Wasm/WASI targets
    Doctor,
    /// Run offline Pathfinder crash-image enumeration & Double-Crash recovery on a WASI 0.2 component
    Pathfinder(Box<PathfinderArgs>),
    /// Deterministically bisect two core Wasm binaries to pinpoint the exact first divergent seq_id
    Bisect(Box<BisectArgs>),
    /// Scaffold a starter deterministic WASI project and cluster manifest in `dir`
    Init(Box<InitArgs>),
    /// Inspect a `.detrepro`, `.dettrace`, or `.wasm` file (DWARF/name symbols, schema, metadata)
    Inspect(Box<InspectArgs>),
    /// Validate a WASI cluster manifest JSON file without executing the cluster
    Validate(Box<ValidateArgs>),
    /// Generate shell tab-completion scripts (`bash`, `zsh`, `fish`, or `powershell`)
    Completions(Box<CompletionsArgs>),
    /// Launch the opt-in localhost time-travel Studio UI (requires `--features studio`)
    #[cfg(feature = "studio")]
    Studio(Box<StudioArgs>),
}

/// Arguments for the `run` subcommand.
#[derive(Args)]
pub struct RunArgs {
    /// Path to the core Wasm actor binary.
    pub wasm: PathBuf,
    /// Root 64-bit deterministic seed.
    #[arg(long, default_value_t = 1)]
    pub seed: u64,
    /// Number of nodes in the simulated cluster.
    #[arg(long, default_value_t = 3)]
    pub nodes: u32,
    /// Guest bug-injection mode flag.
    #[arg(long, default_value_t = 1)]
    pub bug_mode: i32,
    /// Maximum discrete simulation steps.
    #[arg(long, default_value_t = 1000)]
    pub steps: u64,
    /// Optional path to write a binary `.dettrace` ledger.
    #[arg(long)]
    pub trace: Option<PathBuf>,
    /// Re-run twice and assert bit-identical Merkle root and trace hash.
    #[arg(long)]
    pub check_determinism: bool,
    /// Event scheduling strategy (`fifo`, `pctcp`, `urw`, `pos`, `dpor`, or `ql`).
    #[arg(long, default_value = "fifo")]
    pub scheduler: String,
    /// PCTCP bug depth when `--scheduler pctcp` is enabled.
    #[arg(long, default_value_t = 3)]
    pub pctcp_depth: usize,
}

/// Arguments for the `swarm` subcommand.
#[derive(Args)]
pub struct SwarmArgs {
    /// Path to the core Wasm actor binary.
    pub wasm: PathBuf,
    /// Starting 64-bit seed.
    #[arg(long, default_value_t = 1)]
    pub base_seed: u64,
    /// Number of seeds or guided runs to execute.
    #[arg(long, default_value_t = 100)]
    pub seeds: u64,
    /// Parallel worker thread count.
    #[arg(short = 'j', long, default_value_t = 4)]
    pub jobs: usize,
    /// Number of nodes in the simulated cluster.
    #[arg(long, default_value_t = 3)]
    pub nodes: u32,
    /// Guest bug-injection mode flag.
    #[arg(long, default_value_t = 1)]
    pub bug_mode: i32,
    /// Maximum steps per seed.
    #[arg(long, default_value_t = 600)]
    pub steps: u64,
    /// Stop deterministically once the lowest failing seed is confirmed.
    #[arg(long)]
    pub stop_on_first: bool,
    /// Optional path to write a `.detrepro` schema v2 artifact on failure.
    #[arg(long)]
    pub out: Option<PathBuf>,
    /// Event scheduling strategy (`fifo`, `pctcp`, `urw`, `pos`, `dpor`, or `ql`).
    #[arg(long, default_value = "fifo")]
    pub scheduler: String,
    /// PCTCP bug depth when `--scheduler pctcp` is enabled.
    #[arg(long, default_value_t = 3)]
    pub pctcp_depth: usize,
    /// Additional required `sometimes!` property IDs (repeatable; fails CI with exit 11 if 0 hits).
    #[arg(long = "require-sometimes")]
    pub require_sometimes: Vec<String>,
    /// Enable Entropic swarm energy, numeric/boolean guidance, and champion prefix branching.
    #[arg(long)]
    pub guided: bool,
    /// Maximum champion traces retained per guidance assertion when `--guided` is enabled.
    #[arg(long, default_value_t = 3)]
    pub champions_per_assertion: usize,
    /// Inject load-time Wasm bytecode branch-edge coverage probes (zero source changes).
    #[arg(long)]
    pub coverage: bool,
    /// Export violations or vacuous properties as a SARIF 2.1.0 JSON report.
    #[arg(long)]
    pub sarif: Option<PathBuf>,
    /// Export a bounded `<= 32 KiB` schema v2 triage JSON bundle on failure.
    #[arg(long)]
    pub triage_bundle: Option<PathBuf>,
}

/// Arguments for the `replay` subcommand.
#[derive(Args)]
pub struct ReplayArgs {
    /// Path to the `.detrepro` file.
    pub repro: PathBuf,
    /// Optional override path to the guest Wasm binary.
    #[arg(long)]
    pub wasm: Option<PathBuf>,
    /// Optional path to write a binary `.dettrace` ledger.
    #[arg(long)]
    pub trace: Option<PathBuf>,
    /// Optional path to export a JSON trace summary.
    #[arg(long)]
    pub export_json: Option<PathBuf>,
    /// Export a native zstd-compressed Perfetto `.pftrace` timeline.
    #[arg(long)]
    pub perfetto: Option<PathBuf>,
    /// Export a self-contained interactive HTML/SVG audit report.
    #[arg(long)]
    pub html_report: Option<PathBuf>,
    /// Export reproduced violations as a SARIF 2.1.0 JSON report.
    #[arg(long)]
    pub sarif: Option<PathBuf>,
    /// Export a bounded `<= 32 KiB` schema v2 triage JSON bundle on failure.
    #[arg(long)]
    pub triage_bundle: Option<PathBuf>,
    /// Host-side retroactive probe at seq_id or inclusive range `start..=end` (repeatable, zero fuel/RNG perturbation).
    #[arg(long = "probe")]
    pub probes: Vec<String>,
    /// Optional linear-memory slice to read during `--probe` as `node:offset:len` (repeatable).
    #[arg(long = "probe-mem")]
    pub probe_mem: Vec<String>,
    /// Optional path to write captured host-side probe records as JSON.
    #[arg(long)]
    pub probe_out: Option<PathBuf>,
    /// Retroactively capture full per-step verbose NDJSON trace to PATH while verifying strict `trace_hash` equality.
    #[arg(long)]
    pub verbose_sink: Option<PathBuf>,
    /// Export a Wasmtime `RRConfig::Recording` verified trace bundle (`detwasm-rr-v1` JSON) to PATH.
    #[arg(long)]
    pub export_rr: Option<PathBuf>,
}

/// Arguments for the `trace` subcommand.
#[derive(Args)]
pub struct TraceArgs {
    /// Path to the `.dettrace` file.
    pub trace: PathBuf,
    /// Export a native zstd-compressed Perfetto `.pftrace` timeline.
    #[arg(long)]
    pub perfetto: Option<PathBuf>,
    /// Export a pretty-printed JSON trace summary.
    #[arg(long)]
    pub export_json: Option<PathBuf>,
    /// Export a self-contained interactive HTML/SVG audit report.
    #[arg(long)]
    pub html_report: Option<PathBuf>,
}

/// Arguments for the `shrink` subcommand.
#[derive(Args)]
pub struct ShrinkArgs {
    /// Path to the failing `.detrepro` file.
    pub repro: PathBuf,
    /// Optional override path to the guest Wasm binary.
    #[arg(long)]
    pub wasm: Option<PathBuf>,
    /// Output path for the minimized `.detrepro` artifact.
    #[arg(short = 'o', long)]
    pub out: PathBuf,
    /// CoW snapshot caching interval in simulation steps.
    #[arg(long, default_value_t = 64, value_parser = clap::value_parser!(u64).range(1..))]
    pub snap_interval: u64,
    /// Maximum candidate evaluations.
    #[arg(long, default_value_t = 200)]
    pub budget: usize,
    /// Shrinking algorithm (`probdd` or `ddmin`).
    #[arg(long, default_value = "probdd")]
    pub shrinker: String,
}

/// Arguments for the `diff` subcommand.
#[derive(Args)]
pub struct DiffArgs {
    /// Left `.dettrace` path.
    pub left: PathBuf,
    /// Right `.dettrace` path.
    pub right: PathBuf,
}

/// Arguments for the `wasip1` subcommand.
#[derive(Args)]
pub struct Wasip1Args {
    /// Path to the `wasm32-wasip1` core `.wasm` module.
    pub module: PathBuf,
    /// Root 64-bit deterministic seed.
    #[arg(long, default_value_t = 42)]
    pub seed: u64,
    /// Instruction fuel budget.
    #[arg(long, default_value_t = 500_000_000)]
    pub fuel: u64,
    /// Re-run twice and verify bit-identical stdout, exit code, time, and VFS Merkle root.
    #[arg(long)]
    pub check_determinism: bool,
    /// Guest CLI arguments (repeatable).
    #[arg(long = "arg")]
    pub args: Vec<String>,
    /// Guest environment variables as `KEY=VAL` (repeatable).
    #[arg(long = "env")]
    pub env: Vec<String>,
}

/// Arguments for the `wasip2` subcommand.
#[derive(Args)]
pub struct Wasip2Args {
    /// Path to the `wasm32-wasip2` component.
    pub component: PathBuf,
    /// Root 64-bit deterministic seed.
    #[arg(long, default_value_t = 1)]
    pub seed: u64,
    /// Instruction fuel budget.
    #[arg(long, default_value_t = 50_000_000)]
    pub fuel: u64,
    /// Re-run twice and verify bit-identical outputs and Merkle roots.
    #[arg(long)]
    pub check_determinism: bool,
    /// Additional guest CLI arguments (repeatable).
    #[arg(long = "arg")]
    pub args: Vec<String>,
    /// Environment variables in `KEY=VALUE` form (repeatable).
    #[arg(long = "env")]
    pub env: Vec<String>,
}

/// Arguments for the `cluster` subcommand.
#[derive(Args)]
pub struct ClusterArgs {
    /// Path to the cluster manifest JSON file.
    pub manifest: PathBuf,
    /// Override seed from the manifest.
    #[arg(long)]
    pub seed: Option<u64>,
    /// Number of sequential seeds to sweep.
    #[arg(long, default_value_t = 1)]
    pub seeds: u64,
    /// Parallel worker count for multi-seed cluster sweeps.
    #[arg(short = 'j', long, default_value_t = 1)]
    pub jobs: usize,
    /// Stop deterministically once the lowest failing seed is found.
    #[arg(long)]
    pub stop_on_first: bool,
    /// Re-run and verify bit-identical outputs and Merkle roots.
    #[arg(long)]
    pub check_determinism: bool,
    /// Save minimized cluster manifest on failure.
    #[arg(long)]
    pub shrink_out: Option<PathBuf>,
    /// Deterministically synthesize N random faults per seed from `Seed64::derive_fault_rng`.
    #[arg(long, default_value_t = 0)]
    pub fuzz_faults: usize,
    /// Virtual time window (ms) over which `--fuzz-faults` are scheduled.
    #[arg(long, default_value_t = 120)]
    pub fuzz_window_ms: u64,
    /// Override manifest WASI version (`p2` or `p3`).
    #[arg(long)]
    pub wasi: Option<String>,
    /// Export parsed cluster client history in `elle-cli` / `adya`-compatible JSON format.
    #[arg(long)]
    pub export_elle: Option<PathBuf>,
    /// Run native pure-Rust Adya/Elle DSG transactional isolation checker (`G0`/`G1a`/`G1b`/`G1c`/`G-single`/`G2-item`/`GSI`).
    #[arg(long)]
    pub check_isolation: bool,
    /// TigerBeetle persistent sector read-bitrot probability (`0..=1_000_000` ppm).
    #[arg(long)]
    pub read_bitrot_ppm: Option<u32>,
    /// TigerBeetle misdirected-write probability on multi-sector files (`0..=1_000_000` ppm).
    #[arg(long)]
    pub write_misdirect_ppm: Option<u32>,
    /// TigerBeetle crash-target sector corruption probability (`0..=1_000_000` ppm).
    #[arg(long)]
    pub crash_corrupt_ppm: Option<u32>,
    /// Antithesis Amnesia fsyncgate EIO probability (`0..=1_000_000` ppm).
    #[arg(long)]
    pub fsync_eio_ppm: Option<u32>,
    /// OS filesystem persistence profile (`strict`, `ext4`, `ext4-writeback`, or `xfs`).
    #[arg(long)]
    pub persistence_profile: Option<String>,
    /// Phantom/dropped-write probability on durable storage (`0..=1_000_000` ppm).
    #[arg(long)]
    pub phantom_write_ppm: Option<u32>,
    /// Enable FoundationDB-style rolling SwizzleClog link clogs with the given duration in ms.
    #[arg(long)]
    pub swizzle_clog_ms: Option<u64>,
    /// Enable HotOS '17 Pareto heavy-tail latency with the given scale parameter in ms.
    #[arg(long)]
    pub grey_pareto_ms: Option<u64>,
    /// HotOS '17 Pareto shape parameter `alpha * 100` (e.g. `150` = 1.5, clamped `>= 105`).
    #[arg(long)]
    pub grey_pareto_alpha_x100: Option<u32>,
    /// Upper clamp in ms for a single HotOS '17 Pareto heavy-tail latency sample.
    #[arg(long)]
    pub grey_pareto_max_ms: Option<u64>,
    /// Per-directed-link token-bucket bandwidth limit in bytes/sec (`0` = unlimited).
    #[arg(long)]
    pub grey_bandwidth_bps: Option<u64>,
    /// Token-bucket burst capacity in bytes (used with `--grey-bandwidth-bps`).
    #[arg(long)]
    pub grey_burst_bytes: Option<usize>,
    /// Directed link `SRC:DST` experiencing silent one-way drops (repeatable).
    #[arg(long = "grey-asymmetric-drop", value_name = "SRC:DST")]
    pub grey_asymmetric_drop: Vec<String>,
    /// Directed link `SRC:DST` throttled to slow-loris 1-byte TCP trickle reads (repeatable).
    #[arg(long = "grey-slow-loris", value_name = "SRC:DST")]
    pub grey_slow_loris: Vec<String>,
    /// Isolate per-node loopback (`NodeNetNs`) and assign `10.0.<hi>.<lo>` cluster IPs.
    #[arg(long)]
    pub isolate_loopback: bool,
    /// Evaluate fair-recovery temporal liveness (`<>[] P`) across the post-fault healing tail.
    #[arg(long)]
    pub check_liveness: bool,
    /// Use Wasmtime's pre-allocated pooling allocator for WASI component instantiation.
    #[arg(long)]
    pub pooling_allocator: bool,
    /// Enable NVMe fail-slow `DiskLatencyModel` preset (5% 40x tail spikes).
    #[arg(long)]
    pub disk_fail_slow: bool,
    /// Export a native zstd-compressed Perfetto `.pftrace` cluster timeline.
    #[arg(long)]
    pub perfetto: Option<PathBuf>,
    /// Export a self-contained interactive HTML/SVG audit report.
    #[arg(long)]
    pub html_report: Option<PathBuf>,
    /// Export violations as a SARIF 2.1.0 JSON report.
    #[arg(long)]
    pub sarif: Option<PathBuf>,
    /// Export a bounded `<= 32 KiB` schema v2 triage JSON bundle on failure.
    #[arg(long)]
    pub triage_bundle: Option<PathBuf>,
}

/// Arguments for the `wasip3` subcommand.
#[derive(Args)]
pub struct Wasip3Args {
    /// Path to the `wasm32-wasip3` component.
    pub component: PathBuf,
    /// Root 64-bit deterministic seed.
    #[arg(long, default_value_t = 1)]
    pub seed: u64,
    /// Instruction fuel budget.
    #[arg(long, default_value_t = 50_000_000)]
    pub fuel: u64,
    /// Re-run twice and verify bit-identical outputs and Merkle roots.
    #[arg(long)]
    pub check_determinism: bool,
    /// Additional guest CLI arguments (repeatable).
    #[arg(long = "arg")]
    pub args: Vec<String>,
    /// Environment variables in `KEY=VALUE` form (repeatable).
    #[arg(long = "env")]
    pub env: Vec<String>,
}

/// Arguments for the `blame` subcommand.
#[derive(Args)]
pub struct BlameArgs {
    /// Path to the core Wasm actor binary.
    #[arg(long)]
    pub wasm: PathBuf,
    /// Failing seed to analyze.
    #[arg(long)]
    pub seed: u64,
    /// Number of nodes in the cluster.
    #[arg(long, default_value_t = 3)]
    pub nodes: u32,
    /// Maximum steps to execute.
    #[arg(long, default_value_t = 400)]
    pub steps: u64,
    /// Guest bug-injection mode flag.
    #[arg(long, default_value_t = 1)]
    pub bug_mode: i32,
    /// Number of CoW checkpoints sampled along the failing timeline.
    #[arg(long, default_value_t = 6)]
    pub checkpoints: usize,
    /// Counterfactual branches per checkpoint.
    #[arg(long, default_value_t = 16)]
    pub branches: usize,
    /// Event scheduling strategy (`fifo`, `pctcp`, `urw`, `pos`, `dpor`, or `ql`).
    #[arg(long, default_value = "fifo")]
    pub scheduler: String,
    /// PCTCP bug depth when `--scheduler pctcp` is enabled.
    #[arg(long, default_value_t = 3)]
    pub pctcp_depth: usize,
    /// Optional path to write a self-contained HTML + SVG counterfactual blame report.
    #[arg(long)]
    pub html_report: Option<PathBuf>,
}

/// Arguments for the `explore` subcommand.
#[derive(Args)]
pub struct ExploreArgs {
    /// Path to the core Wasm actor binary.
    #[arg(long)]
    pub wasm: PathBuf,
    /// Root seed.
    #[arg(long, default_value_t = 1)]
    pub seed: u64,
    /// Number of nodes in the cluster.
    #[arg(long, default_value_t = 3)]
    pub nodes: u32,
    /// Guest bug-injection mode flag.
    #[arg(long, default_value_t = 1)]
    pub bug_mode: i32,
    /// Traversal strategy (`bfs`, `dfs`, `beam`, or `beam:<width>`).
    #[arg(long, default_value = "bfs")]
    pub strategy: String,
    /// Maximum exploration tree depth.
    #[arg(long, default_value_t = 4)]
    pub max_depth: usize,
    /// Branching factor per expanded state.
    #[arg(long, default_value_t = 3)]
    pub branch_factor: usize,
    /// Steps executed per stride.
    #[arg(long, default_value_t = 60)]
    pub stride_steps: u64,
    /// Maximum total states evaluated.
    #[arg(long, default_value_t = 64)]
    pub max_states: usize,
    /// Event scheduling strategy (`fifo`, `pctcp`, `urw`, `pos`, `dpor`, or `ql`).
    #[arg(long, default_value = "fifo")]
    pub scheduler: String,
    /// PCTCP bug depth when `--scheduler pctcp` is enabled.
    #[arg(long, default_value_t = 3)]
    pub pctcp_depth: usize,
}

/// Arguments for the `pathfinder` subcommand.
#[derive(Args)]
pub struct PathfinderArgs {
    /// Path to the `wasm32-wasip2` component.
    pub component: PathBuf,
    /// Root 64-bit deterministic seed.
    #[arg(long, default_value_t = 42)]
    pub seed: u64,
    /// Guest CLI arguments for the initial workload run (repeatable).
    #[arg(long = "workload-arg")]
    pub workload_args: Vec<String>,
    /// Guest CLI arguments for the post-crash recovery run (repeatable).
    #[arg(long = "recover-arg")]
    pub recover_args: Vec<String>,
    /// Maximum unique post-crash filesystem images to enumerate.
    #[arg(long, default_value_t = 8)]
    pub max_cuts: usize,
    /// Enable second-pass Double-Crash (`crash-during-recovery`) enumeration.
    #[arg(long)]
    pub double_crash: bool,
    /// Instruction fuel budget.
    #[arg(long, default_value_t = 50_000_000)]
    pub fuel: u64,
}

/// Arguments for the `bisect` subcommand.
#[derive(Args)]
pub struct BisectArgs {
    /// Reference (passing) core Wasm binary.
    pub good_wasm: PathBuf,
    /// Candidate (regressed) core Wasm binary.
    pub bad_wasm: PathBuf,
    /// Root 64-bit deterministic seed.
    #[arg(long, default_value_t = 1)]
    pub seed: u64,
    /// Number of cluster nodes.
    #[arg(long, default_value_t = 3)]
    pub nodes: u32,
    /// Bug mode for the reference binary.
    #[arg(long, default_value_t = 0)]
    pub bug_mode_good: i32,
    /// Bug mode for the candidate binary.
    #[arg(long, default_value_t = 1)]
    pub bug_mode_bad: i32,
    /// Maximum steps to execute.
    #[arg(long, default_value_t = 400)]
    pub steps: u64,
    /// Event scheduling strategy (`fifo`, `pctcp`, `urw`, `pos`, `dpor`, or `ql`).
    #[arg(long, default_value = "fifo")]
    pub scheduler: String,
    /// PCTCP bug depth when `--scheduler pctcp` is enabled.
    #[arg(long, default_value_t = 3)]
    pub pctcp_depth: usize,
    /// Export an interactive HTML/SVG audit report for the bad run.
    #[arg(long)]
    pub html_report: Option<PathBuf>,
}

/// Arguments for the `init` subcommand.
#[derive(Args)]
pub struct InitArgs {
    /// Target directory to scaffold (created if absent).
    #[arg(default_value = ".")]
    pub dir: PathBuf,
    /// Overwrite existing starter files if present.
    #[arg(long)]
    pub force: bool,
}

/// Arguments for the `inspect` subcommand.
#[derive(Args)]
pub struct InspectArgs {
    /// Path to a `.detrepro`, `.dettrace`, or `.wasm` artifact.
    pub path: PathBuf,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for the `validate` subcommand.
#[derive(Args)]
pub struct ValidateArgs {
    /// Path to the WASI cluster manifest JSON file.
    pub manifest: PathBuf,
}

/// Arguments for the `completions` subcommand.
#[derive(Args)]
pub struct CompletionsArgs {
    /// Target shell (`bash`, `zsh`, `fish`, or `powershell`).
    pub shell: String,
}

/// Arguments for the `studio` subcommand.
#[cfg(feature = "studio")]
#[derive(Args)]
pub struct StudioArgs {
    /// Path to the core Wasm actor binary (must live inside `--workspace-root`).
    pub wasm: PathBuf,
    /// Workspace root confining all served file paths.
    #[arg(long, default_value = ".")]
    pub workspace_root: PathBuf,
    /// Optional 64-bit deterministic seed override (defaults to 1 for actor/WASI P1; preserves manifest seed when omitted).
    #[arg(long)]
    pub seed: Option<u64>,
    /// Number of nodes in the cluster.
    #[arg(long, default_value_t = 3)]
    pub nodes: u32,
    /// Guest bug-injection mode flag.
    #[arg(long, default_value_t = 1)]
    pub bug_mode: i32,
    /// Maximum timeline steps to explore.
    #[arg(long, default_value_t = 400)]
    pub steps: u64,
    /// Localhost port to listen on (`0` chooses an ephemeral port).
    #[arg(long, default_value_t = 7878)]
    pub port: u16,
    /// Event scheduling strategy (`fifo`, `pctcp`, `urw`, `pos`, `dpor`, or `ql`).
    #[arg(long, default_value = "fifo")]
    pub scheduler: String,
    /// PCTCP bug depth when `--scheduler pctcp` is enabled.
    #[arg(long, default_value_t = 3)]
    pub pctcp_depth: usize,
    /// Studio target mode: `auto` (default), `actor`, `wasip1`, or `wasi-manifest`.
    #[arg(long, default_value = "auto")]
    pub mode: String,
    /// Optional WASI version override (`p2` or `p3`) when scrubbing a WASI cluster manifest.
    #[arg(long)]
    pub wasi_version: Option<String>,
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
        "pos" => Ok(SchedulerMode::Pos { window_ms: 50 }),
        "dpor" => Ok(SchedulerMode::Dpor { window_ms: 50 }),
        "ql" => Ok(SchedulerMode::Ql { window_ms: 50 }),
        other => Err(DetError::Simulation(format!(
            "invalid --scheduler `{other}` (expected `fifo`, `pctcp`, `urw`, `pos`, `dpor`, or `ql`)"
        ))),
    }
}

/// Parses a directed link specification `SRC:DST` or `SRC->DST` into `(src, dst)` node IDs.
pub(crate) fn parse_directed_link(spec: &str, flag: &str) -> Result<(u32, u32), DetError> {
    let parts = spec
        .split_once("->")
        .or_else(|| spec.split_once(':'))
        .ok_or_else(|| {
            DetError::Simulation(format!(
                "invalid {flag} `{spec}` (expected SRC:DST or SRC->DST)"
            ))
        })?;
    let src = parts.0.trim().parse::<u32>().map_err(|_| {
        DetError::Simulation(format!(
            "invalid {flag} source node `{}` in `{spec}`",
            parts.0.trim()
        ))
    })?;
    let dst = parts.1.trim().parse::<u32>().map_err(|_| {
        DetError::Simulation(format!(
            "invalid {flag} destination node `{}` in `{spec}`",
            parts.1.trim()
        ))
    })?;
    Ok((src, dst))
}

/// Converts an optional `--mem-limit-mib` value into a safe per-actor byte limit.
pub(crate) fn actor_memory_limit_bytes(mem_limit_mib: Option<u64>) -> usize {
    const DEFAULT_MIB: u64 = 16;
    let mib = mem_limit_mib.unwrap_or(DEFAULT_MIB).clamp(1, 2048);
    (mib as usize).saturating_mul(1024 * 1024)
}

/// Classifies a CLI [`DetError`] into [`exit_codes::EXIT_USAGE`] (2) for invalid CLI flags/arguments
/// or [`exit_codes::EXIT_ERROR`] (1) for runtime/I/O failures.
pub fn exit_code_for_error(err: &DetError) -> u8 {
    match err {
        DetError::Simulation(msg) => {
            let m = msg.trim_start();
            let is_usage = m.starts_with("invalid --")
                || m.starts_with("invalid node_id in --")
                || m.starts_with("invalid offset in --")
                || m.starts_with("invalid len in --")
                || m.starts_with("unsupported shell ")
                || m.starts_with("--seeds must be")
                || m.starts_with("--probe-mem");
            if is_usage {
                exit_codes::EXIT_USAGE
            } else {
                exit_codes::EXIT_ERROR
            }
        }
        _ => exit_codes::EXIT_ERROR,
    }
}

/// Parses process arguments and runs the `detwasm` CLI, returning a strict semantic [`ExitCode`].
pub fn run_cli() -> ExitCode {
    let cli = Cli::parse();
    match dispatch(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err}");
            exit_codes::to_exit_code(exit_code_for_error(&err))
        }
    }
}

/// Dispatches a parsed [`Cli`] command and returns its semantic [`ExitCode`].
pub fn dispatch(cli: Cli) -> Result<ExitCode, DetError> {
    let mem_limit_mib = cli.mem_limit_mib;
    match cli.cmd {
        cmd @ (Command::Run(_)
        | Command::Swarm(_)
        | Command::Replay(_)
        | Command::Shrink(_)
        | Command::Blame(_)
        | Command::Explore(_)) => actor::dispatch(cmd, mem_limit_mib),
        cmd @ (Command::Wasip1(_)
        | Command::Wasip2(_)
        | Command::Wasip3(_)
        | Command::Cluster(_)
        | Command::Pathfinder(_)) => wasi::dispatch(cmd, mem_limit_mib),
        cmd @ (Command::Diff(_)
        | Command::Trace(_)
        | Command::Bisect(_)
        | Command::Doctor
        | Command::Init(_)
        | Command::Inspect(_)
        | Command::Validate(_)
        | Command::Completions(_)) => tools::dispatch(cmd, mem_limit_mib),
        #[cfg(feature = "studio")]
        Command::Studio(args) => {
            let StudioArgs {
                wasm,
                workspace_root,
                seed,
                nodes,
                bug_mode,
                steps,
                port,
                scheduler,
                pctcp_depth,
                mode,
                wasi_version,
            } = *args;
            studio::run_studio(studio::StudioConfig {
                wasm,
                workspace_root,
                seed,
                nodes,
                bug_mode,
                steps,
                port,
                max_memory_bytes: actor_memory_limit_bytes(mem_limit_mib),
                mem_limit_override_bytes: mem_limit_mib
                    .map(|_| actor_memory_limit_bytes(mem_limit_mib)),
                scheduler,
                pctcp_depth,
                mode,
                wasi_version,
            })
        }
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

    #[test]
    fn parse_directed_link_accepts_colon_and_arrow() {
        assert_eq!(
            parse_directed_link("0:2", "--grey-asymmetric-drop").unwrap(),
            (0, 2)
        );
        assert_eq!(
            parse_directed_link("1->3", "--grey-slow-loris").unwrap(),
            (1, 3)
        );
        let err = parse_directed_link("bad", "--grey-slow-loris").unwrap_err();
        assert_eq!(exit_code_for_error(&err), exit_codes::EXIT_USAGE);
    }

    #[test]
    fn exit_code_for_error_maps_usage_errors_to_exit_usage() {
        assert_eq!(
            exit_code_for_error(&parse_scheduler_mode("bogus", 3).unwrap_err()),
            exit_codes::EXIT_USAGE
        );
        assert_eq!(
            exit_code_for_error(&DetError::Simulation(
                "unsupported shell `tcsh` (expected `bash`, `zsh`, `fish`, or `powershell`)"
                    .to_string()
            )),
            exit_codes::EXIT_USAGE
        );
        assert_eq!(
            exit_code_for_error(&DetError::Simulation("--seeds must be >= 1".to_string())),
            exit_codes::EXIT_USAGE
        );
        assert_eq!(
            exit_code_for_error(&DetError::Simulation(
                "invalid cluster manifest: bad field".to_string()
            )),
            exit_codes::EXIT_ERROR
        );
        assert_eq!(
            exit_code_for_error(&DetError::Simulation(
                "parse cluster manifest: unexpected EOF".to_string()
            )),
            exit_codes::EXIT_ERROR
        );
        assert_eq!(
            exit_code_for_error(&DetError::Runtime("wasm trap".to_string())),
            exit_codes::EXIT_ERROR
        );
    }

    #[test]
    fn cli_command_parses_within_compact_stack_frame_for_windows_1mib_limit() {
        assert!(
            std::mem::size_of::<Command>() <= 32,
            "Command enum should stay boxed and compact (got {} bytes)",
            std::mem::size_of::<Command>()
        );
        // Verify full clap subcommand construction succeeds on a 512 KiB stack
        // (half of Windows MSVC's default 1 MiB main-thread stack).
        let handle = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(|| {
                let err = match Cli::try_parse_from(["detwasm", "--version"]) {
                    Err(e) => e,
                    Ok(_) => panic!("expected DisplayVersion error"),
                };
                assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
                let parsed = match Cli::try_parse_from(["detwasm", "doctor"]) {
                    Ok(p) => p,
                    Err(e) => panic!("parse doctor failed: {e}"),
                };
                assert!(matches!(parsed.cmd, Command::Doctor));
            })
            .expect("spawn 512 KiB stack thread");
        handle.join().expect("512 KiB stack thread panicked");
    }

    #[test]
    fn actor_memory_limit_clamps_cleanly() {
        assert_eq!(actor_memory_limit_bytes(None), 16 * 1024 * 1024);
        assert_eq!(actor_memory_limit_bytes(Some(0)), 1024 * 1024);
        assert_eq!(actor_memory_limit_bytes(Some(64)), 64 * 1024 * 1024);
    }

    #[test]
    fn replay_export_rr_writes_verified_wasmtime_rr_bundle() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root");
        let wasm_path = root.join("guests/kv_raft.wasm");
        let dir = std::env::temp_dir().join(format!("detwasm_rr_cli_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let repro_path = dir.join("case.detrepro");
        let rr_path = dir.join("trace.rr.json");

        let run_cli = Cli::try_parse_from([
            "detwasm",
            "swarm",
            wasm_path.to_str().unwrap(),
            "--base-seed",
            "1",
            "--seeds",
            "40",
            "--jobs",
            "2",
            "--nodes",
            "3",
            "--bug-mode",
            "1",
            "--steps",
            "600",
            "--stop-on-first",
            "--out",
            repro_path.to_str().unwrap(),
        ])
        .expect("parse swarm");
        let _ = dispatch(run_cli).expect("dispatch swarm");
        assert!(repro_path.exists(), "swarm should write .detrepro");

        let replay_cli = Cli::try_parse_from([
            "detwasm",
            "replay",
            repro_path.to_str().unwrap(),
            "--wasm",
            wasm_path.to_str().unwrap(),
            "--export-rr",
            rr_path.to_str().unwrap(),
        ])
        .expect("parse replay --export-rr");
        let _ = dispatch(replay_cli).expect("dispatch replay --export-rr");

        let raw = std::fs::read_to_string(&rr_path).expect("read rr bundle");
        let json: serde_json::Value = serde_json::from_str(&raw).expect("parse rr json");
        assert_eq!(json["schema_version"], "detwasm-rr-v1");
        assert_eq!(json["wasmtime_rr_recording"], true);
        assert!(json["seed"].as_u64().is_some_and(|v| (1..=40).contains(&v)));
        assert!(json["events"].as_array().is_some_and(|a| !a.is_empty()));
        assert!(json["trace_hash"].as_str().is_some_and(|h| h.len() == 64));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
