#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Deterministic WebAssembly execution runtime built on Wasmtime 51 (zero Tokio).
//!
//! `detwasm-runtime` is the sole crate in the workspace depending on `wasmtime`. It seals
//! non-determinism (NaN canonicalization, fuel metering, disabled relaxed SIMD, fixed stack
//! limits, zeroed async stacks, and CoW linear memory) and provides:
//! - [`actor::WasmActorNode`]: Core Actor runner implementing [`detwasm_sim::SimNode`] with
//!   sub-millisecond `TrackedRegion` CoW snapshots and `funcref` table snapshotting.
//! - [`engine::build_deterministic_engine`]: Validated deterministic Wasmtime engine builder.
//! - [`wasi_p1`]: Pure-Rust deterministic WASI Preview 1 (`wasi_snapshot_preview1`) host.
//! - [`wasi_p2`]: Deterministic WASI 0.2.12 Component Model single-node & multi-node cluster host.
//! - [`wasi_p3`]: Deterministic WASI 0.3.0 async stream/future Component Model host.
//! - [`vfs`] & [`sockets`]: In-memory crash-consistent [`vfs::DetVfs`] and [`sockets::DetSocketHub`].
//! - [`harness::ClusterTestHarness`]: Ergonomic `cargo test` builder for multi-node WASI tests.

/// Single-node deterministic WebAssembly actor runner.
pub mod actor;
/// Validated deterministic Wasmtime engine configuration.
pub mod engine;
/// Ergonomic `cargo test` harness for multi-node deterministic WASI clusters.
pub mod harness;
/// Load-time Wasm bytecode instrumentation for exporting private mutable globals and tables.
pub mod instrument;
/// Wasmtime `MemoryCreator` adapter backed by `detwasm-snap::TrackedRegion`.
pub mod memory;
/// In-memory deterministic virtual TCP, UDP, and DNS socket hub.
pub mod sockets;
/// Crash-consistent 512-byte sector virtual filesystem with parent-dir `fsync` modeling.
pub mod vfs;
/// Shared WASI virtual clock, fault specification, and cluster manifest primitives.
pub mod wasi_core;
/// Coverage-guided WASI P2/P3 cluster fuzzing engine (Entropic, Chao1, AETG, AC-3).
pub mod wasi_fuzz;
/// Deterministic WASI 0.3.0 (`wasi:http@0.3.0`) service and middleware chaos harness.
pub mod wasi_http_p3;
/// Pure-Rust deterministic WASI Preview 1 (`wasi_snapshot_preview1`) host.
pub mod wasi_p1;
/// Deterministic WASI 0.2.12 Component Model single-node and cluster host.
pub mod wasi_p2;
/// Deterministic WASI 0.3.0 async stream/future Component Model host.
pub mod wasi_p3;

use detwasm_types::DetError;

pub use actor::{
    ActorHostState, CMPLOG_PER_PC_CAP, CMPLOG_RING_CAPACITY, CmpLogEntry, CmpLogRing,
    WasmActorBlueprint, WasmActorNode,
};
pub use detwasm_types::{CoverageSummary, FaultPolicy, chao1_bias_corrected};
pub use engine::{DetEngineOptions, build_deterministic_engine};
pub use instrument::{
    COV_BR_TABLE_FLAG, ComponentCoverageResult, CoverageInstrumentOptions,
    DETWASM_COV_HOOKS_INTERFACE, InstrumentationMap, MAX_CMPLOG_SITES,
    export_mutable_globals_with_map, instrument_edge_coverage_with_options,
    instrument_wasi_component, instrument_wasi_component_with_options,
};
pub use memory::{PooledRegionHandle, TrackedRegionPool};
pub use sockets::{GreyFailureConfig, NodeNetNs, SwizzleClogConfig, TcpRfcState};
pub use vfs::{
    DEFAULT_VFS_DIFF_MAX_BYTES, DEFAULT_VFS_DIFF_MAX_NODES, DetVfsDiff, DetVfsSnapshot,
    PersistenceProfile, VfsChangeKind, VfsDiffEntry, VfsNodeKind, VfsSectorFlags,
};
pub use wasi_core::{
    ComponentCovState, WasiPoolConfig, build_wasi_component_engine_with_pool_config,
};
pub use wasi_fuzz::{FaultMutationOp, WasiFuzzConfig, WasiFuzzReport, run_guided_wasi_fuzz};

/// Execute a `WasiClusterManifest` on either the WASI 0.2 or WASI 0.3 cluster runner.
pub fn run_wasi_manifest(
    base_dir: &std::path::Path,
    manifest: &wasi_core::WasiClusterManifest,
) -> Result<wasi_core::WasiClusterReport, DetError> {
    match manifest.wasi_version {
        wasi_core::WasiVersion::P2 => wasi_p2::run_wasip2_manifest(base_dir, manifest),
        wasi_core::WasiVersion::P3 => wasi_p3::run_wasip3_manifest(base_dir, manifest),
    }
}
