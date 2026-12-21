#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Deterministic Wasmtime engine configuration.

use detwasm_types::DetError;
use wasmtime::{Config, Engine, InstanceAllocationStrategy, PoolingAllocationConfig};

use std::sync::Arc;

use crate::memory::{DetMemoryCreator, TrackedRegionPool};

/// Wasmtime record/replay (`rr`) execution mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RrEngineMode {
    /// Standard deterministic execution without Wasmtime RR instrumentation.
    #[default]
    None,
    /// Enable Wasmtime RR recording mode (`RRConfig::Recording`) with strict determinism checks.
    Recording,
    /// Enable Wasmtime RR replaying mode (`RRConfig::Replaying`) with strict determinism checks.
    Replaying,
}

/// Validated deterministic Wasmtime engine configuration.
#[derive(Debug, Clone)]
pub struct DetEngineOptions {
    /// Virtual address space reserved per linear memory (bytes).
    pub memory_reservation_bytes: u64,
    /// Unmapped guard region after linear memory to trap OOB accesses (bytes).
    pub memory_guard_bytes: u64,
    /// Maximum native Wasm stack size (bytes).
    pub max_wasm_stack_bytes: usize,
    /// Whether Wasm relaxed-SIMD instructions are permitted (disabled by default for determinism).
    pub allow_relaxed_simd: bool,
    /// Use Wasmtime's pre-allocated pooling instance allocator (`memory_init_cow(false)`).
    ///
    /// Wired in [`build_deterministic_engine`] for stateless/non-CoW engines. Keep `false` for
    /// `WasmActorNode`/`WasmActorBlueprint` CoW snapshots, which require `DetMemoryCreator`.
    pub use_pooling_allocator: bool,
    /// Maximum concurrent instances in the pooling allocator when `use_pooling_allocator` is `true`.
    pub pooling_max_instances: u32,
    /// Optional Wasmtime record/replay (`rr`) engine mode.
    pub rr_mode: RrEngineMode,
    /// Optional shared [`TrackedRegionPool`] used by `DetMemoryCreator` to recycle linear-memory mappings.
    pub region_pool: Option<Arc<TrackedRegionPool>>,
}

impl Default for DetEngineOptions {
    fn default() -> Self {
        Self {
            memory_reservation_bytes: 64 * 1024 * 1024, // 64 MiB default per node
            memory_guard_bytes: 64 * 1024,              // 64 KiB = lcm(4KiB, 16KiB, 64KiB)
            max_wasm_stack_bytes: 1024 * 1024,          // 1 MiB
            allow_relaxed_simd: false,
            use_pooling_allocator: false,
            pooling_max_instances: 64,
            rr_mode: RrEngineMode::None,
            region_pool: None,
        }
    }
}

/// Builds the shared baseline deterministic Wasmtime [`Config`] used by both core actor and
/// WASI Preview 1 engines (NaN canonicalization, fuel metering, no threads/GC/multi-memory/memory64).
pub(crate) fn deterministic_core_config(opts: &DetEngineOptions) -> Config {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let guard_bytes = opts.memory_guard_bytes;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let guard_bytes = 0u64;

    let mut cfg = Config::new();
    cfg.cranelift_nan_canonicalization(true);
    cfg.wasm_relaxed_simd(opts.allow_relaxed_simd);
    if opts.allow_relaxed_simd {
        cfg.relaxed_simd_deterministic(true);
    }
    cfg.shared_memory(false);
    cfg.wasm_gc(false);
    cfg.wasm_multi_memory(false);
    cfg.wasm_memory64(false);
    cfg.wasm_custom_page_sizes(false);
    cfg.async_stack_zeroing(true);
    cfg.consume_fuel(true);
    cfg.epoch_interruption(false);
    cfg.memory_init_cow(false);
    cfg.memory_guard_size(guard_bytes);
    cfg.max_wasm_stack(opts.max_wasm_stack_bytes);
    #[cfg(target_os = "macos")]
    cfg.macos_use_mach_ports(false);
    match opts.rr_mode {
        RrEngineMode::None => {}
        RrEngineMode::Recording => {
            cfg.relaxed_simd_deterministic(true);
            cfg.rr(wasmtime::RRConfig::Recording);
        }
        RrEngineMode::Replaying => {
            cfg.relaxed_simd_deterministic(true);
            cfg.rr(wasmtime::RRConfig::Replaying);
        }
    }
    cfg
}

/// Build a Wasmtime engine with NaN canonicalization, fuel metering, fixed-base
/// linear memory, and no threads or relaxed SIMD for cross-run determinism.
pub fn build_deterministic_engine(opts: &DetEngineOptions) -> Result<Engine, DetError> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let guard_bytes = opts.memory_guard_bytes;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let guard_bytes = 0u64;

    let mut cfg = deterministic_core_config(opts);
    cfg.memory_reservation(opts.memory_reservation_bytes);
    cfg.memory_reservation_for_growth(0);
    cfg.memory_may_move(false);
    if opts.use_pooling_allocator {
        let slots = opts.pooling_max_instances.max(1);
        let mut pool = PoolingAllocationConfig::default();
        pool.total_component_instances(slots);
        pool.total_core_instances(slots);
        pool.total_memories(slots);
        pool.total_tables(slots.saturating_mul(4));
        pool.total_stacks(0);
        pool.max_memories_per_module(1);
        pool.max_tables_per_module(4);
        pool.table_elements(4096);
        pool.max_memory_size(opts.memory_reservation_bytes as usize);
        pool.linear_memory_keep_resident(0);
        pool.table_keep_resident(0);
        cfg.allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
    } else {
        let mem_creator = match &opts.region_pool {
            Some(pool) => DetMemoryCreator::new_with_pool(
                opts.memory_reservation_bytes as usize,
                guard_bytes as usize,
                Arc::clone(pool),
            ),
            None => {
                DetMemoryCreator::new(opts.memory_reservation_bytes as usize, guard_bytes as usize)
            }
        };
        cfg.allocation_strategy(InstanceAllocationStrategy::OnDemand);
        // Portable TrackedRegion allocates RW heap memory without PROT_NONE guards,
        // so non-Unix targets must rely on explicit bounds checks.
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        cfg.signals_based_traps(false);
        cfg.with_host_memory(mem_creator);
    }
    cfg.wasm_backtrace_details(wasmtime::WasmBacktraceDetails::Enable);

    Engine::new(&cfg).map_err(|e| DetError::Runtime(format!("Engine::new failed: {e}")))
}

/// Returns `true` when `engine` was built with Wasmtime `RRConfig::Recording`.
pub fn engine_is_rr_recording(engine: &Engine) -> bool {
    engine.is_recording()
}

/// Returns `true` when `engine` was built with Wasmtime `RRConfig::Replaying`.
pub fn engine_is_rr_replaying(engine: &Engine) -> bool {
    engine.is_replaying()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmtime::{Instance, Module, Store};

    #[test]
    fn pooling_allocator_engine_builds_and_runs_deterministically() {
        let opts = DetEngineOptions {
            memory_reservation_bytes: 4 * 1024 * 1024,
            use_pooling_allocator: true,
            pooling_max_instances: 8,
            ..Default::default()
        };
        let engine = build_deterministic_engine(&opts).expect("pooling engine");
        let wasm = wat::parse_str(
            r#"(module
                (memory (export "memory") 1)
                (func (export "add") (param i32 i32) (result i32)
                    (i32.add (local.get 0) (local.get 1)))
            )"#,
        )
        .expect("parse wat");
        let module = Module::new(&engine, &wasm).expect("compile");
        let mut store = Store::new(&engine, ());
        store.set_fuel(10_000).expect("set_fuel");
        let inst = Instance::new(&mut store, &module, &[]).expect("instantiate");
        let add = inst
            .get_typed_func::<(i32, i32), i32>(&mut store, "add")
            .expect("get_typed_func");
        assert_eq!(add.call(&mut store, (19, 23)).expect("call"), 42);
    }

    #[test]
    fn wasmtime_rr_modes_configure_engine_deterministically() {
        let base = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        assert!(!engine_is_rr_recording(&base));
        assert!(!engine_is_rr_replaying(&base));

        let rec = build_deterministic_engine(&DetEngineOptions {
            rr_mode: RrEngineMode::Recording,
            ..DetEngineOptions::default()
        })
        .unwrap();
        assert!(engine_is_rr_recording(&rec));
        assert!(!engine_is_rr_replaying(&rec));

        let rep = build_deterministic_engine(&DetEngineOptions {
            rr_mode: RrEngineMode::Replaying,
            ..DetEngineOptions::default()
        })
        .unwrap();
        assert!(!engine_is_rr_recording(&rep));
        assert!(engine_is_rr_replaying(&rep));
    }
}
