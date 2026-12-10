#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Deterministic Wasmtime engine configuration.

use detwasm_types::DetError;
use wasmtime::{Config, Engine, InstanceAllocationStrategy};

use crate::memory::DetMemoryCreator;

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
}

impl Default for DetEngineOptions {
    fn default() -> Self {
        Self {
            memory_reservation_bytes: 64 * 1024 * 1024, // 64 MiB default per node
            memory_guard_bytes: 64 * 1024,              // 64 KiB = lcm(4KiB, 16KiB, 64KiB)
            max_wasm_stack_bytes: 1024 * 1024,          // 1 MiB
            allow_relaxed_simd: false,
        }
    }
}

/// Build a Wasmtime engine with NaN canonicalization, fuel metering, fixed-base
/// linear memory, and no threads or relaxed SIMD for cross-run determinism.
pub fn build_deterministic_engine(opts: &DetEngineOptions) -> Result<Engine, DetError> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let guard_bytes = opts.memory_guard_bytes;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let guard_bytes = 0u64;

    let mem_creator =
        DetMemoryCreator::new(opts.memory_reservation_bytes as usize, guard_bytes as usize);

    let mut cfg = Config::new();
    cfg.cranelift_nan_canonicalization(true);
    cfg.wasm_relaxed_simd(opts.allow_relaxed_simd);
    if opts.allow_relaxed_simd {
        cfg.relaxed_simd_deterministic(true);
    }
    cfg.shared_memory(false);
    cfg.wasm_gc(false);
    cfg.consume_fuel(true);
    cfg.epoch_interruption(false);
    cfg.allocation_strategy(InstanceAllocationStrategy::OnDemand);
    cfg.memory_init_cow(false);
    cfg.memory_reservation(opts.memory_reservation_bytes);
    cfg.memory_reservation_for_growth(0);
    cfg.memory_may_move(false);
    cfg.memory_guard_size(guard_bytes);
    // Portable TrackedRegion (Windows/non-Unix) allocates its full reservation as RW heap memory
    // without PROT_NONE guard or unmapped tail pages, so Wasmtime must emit explicit bounds checks.
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    cfg.signals_based_traps(false);
    cfg.with_host_memory(mem_creator);
    cfg.max_wasm_stack(opts.max_wasm_stack_bytes);
    #[cfg(target_os = "macos")]
    cfg.macos_use_mach_ports(false);

    Engine::new(&cfg).map_err(|e| DetError::Runtime(format!("Engine::new failed: {e}")))
}
