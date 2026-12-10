#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Deterministic WebAssembly execution runtime built on Wasmtime 50 (zero Tokio).
//!
//! `detwasm-runtime` is the sole crate in the workspace depending on `wasmtime`. It seals
//! non-determinism (NaN canonicalization, fuel metering, disabled relaxed SIMD, fixed stack
//! limits, zeroed async stacks, and `mprotect` CoW linear memory) and provides:
//! - [`WasmActorNode`]: Core Actor runner implementing [`detwasm_sim::SimNode`] with
//!   sub-millisecond `TrackedRegion` CoW snapshots and `funcref` table snapshotting.
//! - [`wasi_p1`]: Pure-Rust deterministic WASI Preview 1 (`wasi_snapshot_preview1`) host.
//! - [`wasi_p2`]: Deterministic WASI 0.2.12 Component Model single-node & multi-node cluster host.
//! - [`wasi_p3`]: Deterministic WASI 0.3.0 async stream/future Component Model host.
//! - [`vfs`] & [`sockets`]: In-memory crash-consistent [`vfs::DetVfs`] and [`sockets::DetSocketHub`].
//! - [`harness::ClusterTestHarness`]: Ergonomic `cargo test` builder for multi-node WASI tests.

/// Ergonomic `cargo test` harness for multi-node deterministic WASI clusters.
pub mod harness;
/// Load-time Wasm bytecode instrumentation for exporting private mutable globals and tables.
pub mod instrument;
/// Wasmtime `MemoryCreator` adapter backed by `detwasm-snap::TrackedRegion`.
pub mod memory;
/// In-memory deterministic virtual TCP, UDP, and DNS socket hub.
pub mod sockets;
/// Crash-consistent 512-byte sector virtual filesystem with ALICE-style `fsync` modeling.
pub mod vfs;
/// Shared WASI virtual clock, fault specification, and cluster manifest primitives.
pub mod wasi_core;
/// Pure-Rust deterministic WASI Preview 1 (`wasi_snapshot_preview1`) host.
pub mod wasi_p1;
/// Deterministic WASI 0.2.12 Component Model single-node and cluster host.
pub mod wasi_p2;
/// Deterministic WASI 0.3.0 async stream/future Component Model host.
pub mod wasi_p3;

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

/// Fuel headroom armed above the requested step budget so instrumentation probes can
/// distinguish genuine budget exhaustion from probe overhead without granting free fuel.
const FUEL_HEADROOM: u64 = 16;

use detwasm_sim::{HostOutbox, NetMessage, SimNode};
use detwasm_snap::{NodeSnapshot, PageTree, TableSnapshot, TrackedRegion};
use detwasm_types::{
    DetError, DetRng, DetVal, IncarnationId, NodeId, SimTimeNs, StepOutcome, TrapReason,
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use wasmtime::unix::StoreExt;
use wasmtime::{
    Caller, Config, Engine, Func, Global, Instance, InstanceAllocationStrategy, Linker, Memory,
    Module, Mutability, Ref, Store, StoreLimits, StoreLimitsBuilder, Table, Trap, Val,
};

use crate::instrument::{
    DETWASM_CMP_I32_IMPORT, DETWASM_CMP_I64_IMPORT, DETWASM_COV_HIT_IMPORT,
    DETWASM_FUNC_EXPORT_PREFIX, export_mutable_globals, instrument_edge_coverage,
};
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

/// Host state held inside `wasmtime::Store<ActorHostState>`.
pub struct ActorHostState {
    /// Dense cluster node identifier.
    pub node_id: NodeId,
    /// Current deterministic virtual timestamp.
    pub now: SimTimeNs,
    /// Isolated per-node ChaCha8 PRNG stream.
    pub rng: DetRng,
    /// Isolated PRNG stream exclusively for `env::det_buggify` so fault biasing never perturbs `env::rand_u64`.
    pub fault_rng: DetRng,
    /// Buffered outbound messages, commits, and property observations for the current step.
    pub outbox: HostOutbox,
    /// Previous basic-block location ID for AFL++ edge-pair hashing `(prev >> 1) ^ cur`.
    pub cov_prev_loc: u32,
    /// Wasmtime linear memory and table resource limits.
    pub limits: StoreLimits,
}

/// Single-node deterministic Wasm actor runtime with `mprotect` dirty-page CoW snapshots.
/// Single guest actor backed by an `mprotect`-tracked linear memory region
/// and load-time exported private globals/tables for CoW snapshot restore.
pub struct WasmActorNode {
    engine: Engine,
    module: Module,
    node_id: NodeId,
    incarnation: IncarnationId,
    store: Store<ActorHostState>,
    instance: Instance,
    memory: Memory,
    tracked: Arc<TrackedRegion>,
    current_tree: PageTree,
    mutable_globals: Vec<(String, Global)>,
    funcref_tables: Vec<(String, Table)>,
    func_by_idx: BTreeMap<u32, Func>,
    idx_by_raw: BTreeMap<usize, u32>,
    quiescent: bool,
    max_memory_bytes: usize,
    last_num_nodes: u32,
    last_bug_mode: i32,
}

impl WasmActorNode {
    /// Rewrite private mutable globals and tables as `__detwasm_*` exports before
    /// compiling so CoW snapshots capture compiler-internal state like `__stack_pointer`.
    pub fn compile_instrumented(engine: &Engine, raw_wasm: &[u8]) -> Result<Module, DetError> {
        let instrumented = export_mutable_globals(raw_wasm)?;
        Module::new(engine, &instrumented)
            .map_err(|e| DetError::Runtime(format!("Module::new failed: {e}")))
    }

    /// Runs load-time Wasm bytecode branch-edge coverage instrumentation and compiles `raw_wasm`.
    ///
    /// Returns `(compiled_module, total_instrumented_edges)`.
    pub fn compile_with_coverage(
        engine: &Engine,
        raw_wasm: &[u8],
    ) -> Result<(Module, u32), DetError> {
        let res = instrument_edge_coverage(raw_wasm)?;
        let module = Module::new(engine, &res.wasm)
            .map_err(|e| DetError::Runtime(format!("Module::new failed: {e}")))?;
        Ok((module, res.total_edges))
    }

    /// Instantiates a fresh deterministic Wasm actor backed by an `mprotect`-tracked memory region.
    pub fn new(
        engine: Engine,
        module: Module,
        node_id: NodeId,
        incarnation: IncarnationId,
        rng: DetRng,
        max_memory_bytes: usize,
    ) -> Result<Self, DetError> {
        let (
            store,
            instance,
            memory,
            tracked,
            mutable_globals,
            funcref_tables,
            func_by_idx,
            idx_by_raw,
        ) = Self::instantiate_fresh(&engine, &module, node_id, rng, max_memory_bytes)?;
        let initial_len = tracked.active_len();
        let current_tree = PageTree::empty(initial_len);

        Ok(Self {
            engine,
            module,
            node_id,
            incarnation,
            store,
            instance,
            memory,
            tracked,
            current_tree,
            mutable_globals,
            funcref_tables,
            func_by_idx,
            idx_by_raw,
            quiescent: true,
            max_memory_bytes,
            last_num_nodes: 0,
            last_bug_mode: 0,
        })
    }

    #[allow(clippy::type_complexity)]
    fn instantiate_fresh(
        engine: &Engine,
        module: &Module,
        node_id: NodeId,
        rng: DetRng,
        max_memory_bytes: usize,
    ) -> Result<
        (
            Store<ActorHostState>,
            Instance,
            Memory,
            Arc<TrackedRegion>,
            Vec<(String, Global)>,
            Vec<(String, Table)>,
            BTreeMap<u32, Func>,
            BTreeMap<usize, u32>,
        ),
        DetError,
    > {
        let limits = StoreLimitsBuilder::new()
            .memory_size(max_memory_bytes)
            .tables(16)
            .instances(4)
            .build();

        let fault_rng = detwasm_types::Seed64(
            u64::from_le_bytes(rng.snapshot().seed[0..8].try_into().unwrap())
                ^ (u64::from(node_id.0) << 32),
        )
        .derive_fault_rng();
        let host_state = ActorHostState {
            node_id,
            now: SimTimeNs::ZERO,
            rng,
            fault_rng,
            outbox: HostOutbox::default(),
            cov_prev_loc: 0,
            limits,
        };

        let mut store = Store::new(engine, host_state);
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(1_000_000)
            .map_err(|e| DetError::Runtime(format!("set_fuel failed: {e}")))?;

        let mut linker: Linker<ActorHostState> = Linker::new(engine);
        linker
            .func_wrap(
                "env",
                "clock_now",
                |caller: Caller<'_, ActorHostState>| -> i64 { caller.data().now.as_ms() as i64 },
            )
            .map_err(|e| DetError::Runtime(e.to_string()))?;

        linker
            .func_wrap(
                "env",
                "rand_u64",
                |mut caller: Caller<'_, ActorHostState>| -> i64 {
                    caller.data_mut().rng.next_u64() as i64
                },
            )
            .map_err(|e| DetError::Runtime(e.to_string()))?;

        linker
            .func_wrap(
                "env",
                "send_msg",
                |mut caller: Caller<'_, ActorHostState>,
                 dst: i32,
                 msg_type: i32,
                 term: i32,
                 key: i32,
                 val: i32|
                 -> i32 {
                    let src = caller.data().node_id;
                    caller.data_mut().outbox.sent_msgs.push(NetMessage {
                        src,
                        dst: NodeId(dst as u32),
                        msg_type,
                        term,
                        key,
                        val,
                    });
                    1
                },
            )
            .map_err(|e| DetError::Runtime(e.to_string()))?;

        linker
            .func_wrap(
                "env",
                "log_commit",
                |mut caller: Caller<'_, ActorHostState>, term: i32, key: i32, val: i32| {
                    caller.data_mut().outbox.commits.push((term, key, val));
                },
            )
            .map_err(|e| DetError::Runtime(e.to_string()))?;

        let read_guest_str =
            |caller: &mut Caller<'_, ActorHostState>, ptr: i32, len: i32| -> String {
                let off = ptr as u32 as usize;
                let Ok(raw_len) = usize::try_from(len) else {
                    return "<invalid-len>".to_string();
                };
                let Some(wasmtime::Extern::Memory(mem)) = caller.get_export("memory") else {
                    return "<no-memory>".to_string();
                };
                let data = mem.data(&*caller);
                let Some(raw_end) = off.checked_add(raw_len) else {
                    return "<oob-prop-id>".to_string();
                };
                if raw_end > data.len() {
                    return "<oob-prop-id>".to_string();
                }
                let capped = raw_len.min(256);
                String::from_utf8_lossy(&data[off..off + capped]).into_owned()
            };

        linker
            .func_wrap(
                "env",
                "det_always",
                move |mut caller: Caller<'_, ActorHostState>, ptr: i32, len: i32, cond: i32| {
                    if cond == 0 {
                        let id = read_guest_str(&mut caller, ptr, len);
                        caller.data_mut().outbox.always_violations.push(id);
                    }
                },
            )
            .map_err(|e| DetError::Runtime(e.to_string()))?;

        linker
            .func_wrap(
                "env",
                "det_sometimes",
                move |mut caller: Caller<'_, ActorHostState>, ptr: i32, len: i32, cond: i32| {
                    if cond != 0 {
                        let id = read_guest_str(&mut caller, ptr, len);
                        caller.data_mut().outbox.sometimes_hits.push(id);
                    }
                },
            )
            .map_err(|e| DetError::Runtime(e.to_string()))?;

        linker
            .func_wrap(
                "env",
                "det_unreachable",
                move |mut caller: Caller<'_, ActorHostState>, ptr: i32, len: i32| {
                    let id = read_guest_str(&mut caller, ptr, len);
                    caller.data_mut().outbox.unreachable_hits.push(id);
                },
            )
            .map_err(|e| DetError::Runtime(e.to_string()))?;

        linker
            .func_wrap(
                "env",
                "det_buggify",
                |mut caller: Caller<'_, ActorHostState>, _ptr: i32, _len: i32, ppm: i32| -> i32 {
                    let p = ppm.clamp(0, 1_000_000) as u32;
                    if p == 0 {
                        return 0;
                    }
                    if p >= 1_000_000 {
                        return 1;
                    }
                    i32::from(caller.data_mut().fault_rng.chance_ppm(p))
                },
            )
            .map_err(|e| DetError::Runtime(e.to_string()))?;

        linker
            .func_wrap(
                "env",
                "det_guide_numeric",
                move |mut caller: Caller<'_, ActorHostState>,
                      ptr: i32,
                      len: i32,
                      maximize: i32,
                      left: i64,
                      right: i64| {
                    let id = read_guest_str(&mut caller, ptr, len);
                    caller.data_mut().outbox.guidance_hits.push(
                        detwasm_sim::GuidanceHit::Numeric {
                            id,
                            maximize: maximize != 0,
                            left,
                            right,
                        },
                    );
                },
            )
            .map_err(|e| DetError::Runtime(e.to_string()))?;

        linker
            .func_wrap(
                "env",
                DETWASM_COV_HIT_IMPORT,
                |mut caller: Caller<'_, ActorHostState>, cur_loc: i32| {
                    let cur = cur_loc as u32;
                    let st = caller.data_mut();
                    // AFL++ edge-pair hashing: `(prev_loc >> 1) ^ cur_loc`.
                    let edge = (st.cov_prev_loc >> 1) ^ cur;
                    st.cov_prev_loc = cur;
                    st.outbox.cov_edges.push(edge);
                    // Refund the 2 injected Wasm instructions unless the guest already exhausted
                    // its real budget (entered the headroom zone), in which case force immediate OOF.
                    if let Ok(rem) = caller.get_fuel() {
                        if rem <= FUEL_HEADROOM {
                            let _ = caller.set_fuel(0);
                        } else {
                            let _ = caller.set_fuel(rem.saturating_add(2));
                        }
                    }
                },
            )
            .map_err(|e| DetError::Runtime(e.to_string()))?;

        linker
            .func_wrap(
                "env",
                DETWASM_CMP_I32_IMPORT,
                |mut caller: Caller<'_, ActorHostState>, site_id: i32, lhs: i32, rhs: i32| {
                    let raw_id = site_id as u32;
                    let unsigned = (raw_id & 0x8000_0000) != 0;
                    let clean_site = raw_id & 0x7FFF_FFFF;
                    let dist = if unsigned {
                        u64::from((lhs as u32).abs_diff(rhs as u32))
                    } else {
                        (i64::from(lhs) - i64::from(rhs)).unsigned_abs()
                    };
                    let entry = caller
                        .data_mut()
                        .outbox
                        .cmp_distances
                        .entry(clean_site)
                        .or_insert(u64::MAX);
                    if dist < *entry {
                        *entry = dist;
                    }
                    // Refund the 7 injected stack-invariant CmpLog instructions unless in headroom.
                    if let Ok(rem) = caller.get_fuel() {
                        if rem <= FUEL_HEADROOM {
                            let _ = caller.set_fuel(0);
                        } else {
                            let _ = caller.set_fuel(rem.saturating_add(7));
                        }
                    }
                },
            )
            .map_err(|e| DetError::Runtime(e.to_string()))?;

        linker
            .func_wrap(
                "env",
                DETWASM_CMP_I64_IMPORT,
                |mut caller: Caller<'_, ActorHostState>, site_id: i32, lhs: i64, rhs: i64| {
                    let raw_id = site_id as u32;
                    let unsigned = (raw_id & 0x8000_0000) != 0;
                    let clean_site = raw_id & 0x7FFF_FFFF;
                    let dist = if unsigned {
                        (lhs as u64).abs_diff(rhs as u64)
                    } else {
                        (i128::from(lhs) - i128::from(rhs))
                            .unsigned_abs()
                            .min(u128::from(u64::MAX)) as u64
                    };
                    let entry = caller
                        .data_mut()
                        .outbox
                        .cmp_distances
                        .entry(clean_site)
                        .or_insert(u64::MAX);
                    if dist < *entry {
                        *entry = dist;
                    }
                    // Refund the 7 injected stack-invariant CmpLog instructions unless in headroom.
                    if let Ok(rem) = caller.get_fuel() {
                        if rem <= FUEL_HEADROOM {
                            let _ = caller.set_fuel(0);
                        } else {
                            let _ = caller.set_fuel(rem.saturating_add(7));
                        }
                    }
                },
            )
            .map_err(|e| DetError::Runtime(e.to_string()))?;

        linker
            .func_wrap(
                "env",
                "det_guide_bool",
                move |mut caller: Caller<'_, ActorHostState>,
                      ptr: i32,
                      len: i32,
                      true_count: i32,
                      total_count: i32| {
                    let id = read_guest_str(&mut caller, ptr, len);
                    caller
                        .data_mut()
                        .outbox
                        .guidance_hits
                        .push(detwasm_sim::GuidanceHit::Bool {
                            id,
                            true_count: true_count as u32,
                            total_count: total_count as u32,
                        });
                },
            )
            .map_err(|e| DetError::Runtime(e.to_string()))?;

        // Install the per-store Unix write-fault handler BEFORE `linker.instantiate` so any
        // module `start` function that writes or grows linear memory is handled cleanly.
        let sig_region_slot: Arc<OnceLock<Arc<TrackedRegion>>> = Arc::new(OnceLock::new());
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            // SAFETY: `OnceLock::get` (atomic load) and `TrackedRegion::handle_write_fault` are
            // strictly async-signal-safe (zero allocations, zero locks).
            let slot_for_sig = Arc::clone(&sig_region_slot);
            unsafe {
                store.set_signal_handler(move |signum, siginfo, _ucontext| {
                    #[cfg(target_os = "linux")]
                    let is_write_sig = signum == libc::SIGSEGV;
                    #[cfg(target_os = "macos")]
                    let is_write_sig = signum == libc::SIGBUS || signum == libc::SIGSEGV;

                    if !is_write_sig || siginfo.is_null() {
                        return false;
                    }
                    let Some(region) = slot_for_sig.get() else {
                        return false;
                    };
                    let fault_addr = (*siginfo).si_addr() as usize;
                    region.handle_write_fault(fault_addr)
                });
            }
        }

        let regions_guard = memory::CreatedRegionsGuard::enter(Some(Arc::clone(&sig_region_slot)));
        let inst_res = linker.instantiate(&mut store, module);
        let regions = regions_guard.take_regions();
        let instance =
            inst_res.map_err(|e| DetError::Runtime(format!("instantiate failed: {e}")))?;

        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or_else(|| DetError::Runtime("guest missing exported `memory`".into()))?;
        let mem_ptr = memory.data_ptr(&store);
        let tracked = regions
            .into_iter()
            .find(|r| r.base_ptr() == mem_ptr)
            .ok_or_else(|| {
                DetError::Runtime(
                    "DetMemoryCreator did not produce a TrackedRegion matching exported `memory`"
                        .into(),
                )
            })?;
        // Ensure the signal handler binds to the exact exported `memory` if a module had multiple memories.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if sig_region_slot.get().map(|r| r.base_ptr()) != Some(mem_ptr) {
            let region_for_sig = Arc::clone(&tracked);
            unsafe {
                store.set_signal_handler(move |signum, siginfo, _ucontext| {
                    #[cfg(target_os = "linux")]
                    let is_write_sig = signum == libc::SIGSEGV;
                    #[cfg(target_os = "macos")]
                    let is_write_sig = signum == libc::SIGBUS || signum == libc::SIGSEGV;

                    if !is_write_sig || siginfo.is_null() {
                        return false;
                    }
                    let fault_addr = (*siginfo).si_addr() as usize;
                    region_for_sig.handle_write_fault(fault_addr)
                });
            }
        }

        // Collect all exported mutable globals in deterministic sorted name order.
        let mut globals_map: BTreeMap<String, Global> = BTreeMap::new();
        for exp in module.exports() {
            if let wasmtime::ExternType::Global(gty) = exp.ty()
                && gty.mutability() == Mutability::Var
            {
                match gty.content() {
                    wasmtime::ValType::I32
                    | wasmtime::ValType::I64
                    | wasmtime::ValType::F32
                    | wasmtime::ValType::F64
                    | wasmtime::ValType::V128 => {}
                    other => {
                        return Err(DetError::Runtime(format!(
                            "unsupported mutable reference global `{}` of type {other:?} cannot be snapshotted",
                            exp.name()
                        )));
                    }
                }
                if let Some(g) = instance.get_global(&mut store, exp.name()) {
                    globals_map.insert(exp.name().to_string(), g);
                }
            }
        }
        let mutable_globals: Vec<(String, Global)> = globals_map.into_iter().collect();

        // Collect all exported `funcref` tables and canonical `__detwasm_f{i}` function handles.
        let mut tables_map: BTreeMap<String, Table> = BTreeMap::new();
        let mut func_by_idx: BTreeMap<u32, Func> = BTreeMap::new();
        let mut idx_by_raw: BTreeMap<usize, u32> = BTreeMap::new();
        for exp in module.exports() {
            match exp.ty() {
                wasmtime::ExternType::Table(tty) => {
                    if matches!(tty.element().heap_type(), wasmtime::HeapType::Func)
                        && let Some(t) = instance.get_table(&mut store, exp.name())
                    {
                        tables_map.insert(exp.name().to_string(), t);
                    }
                }
                wasmtime::ExternType::Func(_) => {
                    if let Some(suffix) = exp.name().strip_prefix(DETWASM_FUNC_EXPORT_PREFIX)
                        && let Ok(f_idx) = suffix.parse::<u32>()
                        && let Some(f) = instance.get_func(&mut store, exp.name())
                    {
                        let raw = f.to_raw(&mut store) as usize;
                        func_by_idx.insert(f_idx, f);
                        idx_by_raw.insert(raw, f_idx);
                    }
                }
                _ => {}
            }
        }
        let funcref_tables: Vec<(String, Table)> = tables_map.into_iter().collect();

        Ok((
            store,
            instance,
            memory,
            tracked,
            mutable_globals,
            funcref_tables,
            func_by_idx,
            idx_by_raw,
        ))
    }

    /// Returns the underlying `mprotect` [`TrackedRegion`] backing linear memory.
    pub fn tracked_region(&self) -> &Arc<TrackedRegion> {
        &self.tracked
    }

    /// Returns the active linear memory size in bytes.
    pub fn memory_byte_len(&self) -> usize {
        self.memory.data_size(&self.store)
    }

    /// Reads a slice of the guest's linear memory strictly on the host side.
    ///
    /// Executes zero Wasm instructions and consumes zero fuel or RNG state, guaranteeing
    /// zero-perturbation retroactive probing during replay.
    pub fn probe_memory(&self, offset: usize, len: usize) -> Vec<u8> {
        let data = self.memory.data(&self.store);
        if offset >= data.len() || len == 0 {
            return Vec::new();
        }
        let end = offset.saturating_add(len).min(data.len());
        data[offset..end].to_vec()
    }

    /// Reads all tracked mutable Wasm globals strictly on the host side (zero fuel/RNG impact).
    pub fn probe_globals(&mut self) -> Vec<(String, String)> {
        let mut out = Vec::with_capacity(self.mutable_globals.len());
        for (name, g) in &self.mutable_globals {
            let formatted = match g.get(&mut self.store) {
                Val::I32(v) => format!("i32({v})"),
                Val::I64(v) => format!("i64({v})"),
                Val::F32(bits) => format!("f32(0x{bits:08x})"),
                Val::F64(bits) => format!("f64(0x{bits:016x})"),
                Val::V128(v) => format!("v128(0x{:032x})", v.as_u128()),
                other => format!("{other:?}"),
            };
            out.push((name.clone(), formatted));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    /// Invokes a zero-argument exported `() -> i32` function with the given fuel budget.
    pub fn call_exported_i32(&mut self, name: &str, fuel: u64) -> Result<i32, DetError> {
        self.store
            .set_fuel(fuel.saturating_add(FUEL_HEADROOM))
            .map_err(|e| DetError::Runtime(e.to_string()))?;
        let f = self
            .instance
            .get_typed_func::<(), i32>(&mut self.store, name)
            .map_err(|e| DetError::Runtime(e.to_string()))?;
        f.call(&mut self.store, ())
            .map_err(|e| DetError::Runtime(e.to_string()))
    }

    /// Invokes an exported `(i32) -> i32` function with the given fuel budget.
    pub fn call_exported_i32_arg(
        &mut self,
        name: &str,
        arg: i32,
        fuel: u64,
    ) -> Result<i32, DetError> {
        self.store
            .set_fuel(fuel.saturating_add(FUEL_HEADROOM))
            .map_err(|e| DetError::Runtime(e.to_string()))?;
        let f = self
            .instance
            .get_typed_func::<i32, i32>(&mut self.store, name)
            .map_err(|e| DetError::Runtime(e.to_string()))?;
        f.call(&mut self.store, arg)
            .map_err(|e| DetError::Runtime(e.to_string()))
    }

    /// Invokes a zero-argument exported `() -> ()` function with the given fuel budget.
    pub fn call_exported_void(&mut self, name: &str, fuel: u64) -> Result<(), DetError> {
        self.store
            .set_fuel(fuel.saturating_add(FUEL_HEADROOM))
            .map_err(|e| DetError::Runtime(e.to_string()))?;
        let f = self
            .instance
            .get_typed_func::<(), ()>(&mut self.store, name)
            .map_err(|e| DetError::Runtime(e.to_string()))?;
        f.call(&mut self.store, ())
            .map_err(|e| DetError::Runtime(e.to_string()))
    }

    fn run_step<F>(
        &mut self,
        now: SimTimeNs,
        fuel: u64,
        f: F,
    ) -> Result<(StepOutcome, HostOutbox), DetError>
    where
        F: FnOnce(&mut Store<ActorHostState>, &Instance) -> wasmtime::Result<()>,
    {
        self.quiescent = false;
        self.store.data_mut().now = now;
        self.store.data_mut().outbox = HostOutbox::default();
        let armed_fuel = fuel.saturating_add(FUEL_HEADROOM);
        self.store
            .set_fuel(armed_fuel)
            .map_err(|e| DetError::Runtime(format!("set_fuel failed: {e}")))?;

        let call_res = f(&mut self.store, &self.instance);
        let mut outbox = std::mem::take(&mut self.store.data_mut().outbox);
        self.quiescent = true;

        match call_res {
            Ok(()) => {
                let rem = self.store.get_fuel().unwrap_or(0);
                let consumed = armed_fuel.saturating_sub(rem);
                if consumed > fuel {
                    let _ = self.store.set_fuel(0);
                    outbox.sent_msgs.clear();
                    outbox.commits.clear();
                    return Ok((
                        StepOutcome::FuelExhausted {
                            consumed_fuel: fuel,
                        },
                        outbox,
                    ));
                }
                Ok((
                    StepOutcome::Completed {
                        consumed_fuel: consumed,
                    },
                    outbox,
                ))
            }
            Err(err) => {
                // Seal post-trap fuel imprecision by zeroing residual store fuel, and drop
                // uncommitted network/commit side-effects from the aborted step while preserving
                // diagnostic/coverage/CmpLog signals.
                let _ = self.store.set_fuel(0);
                outbox.sent_msgs.clear();
                outbox.commits.clear();
                let reason = classify_trap(&err);
                let outcome = if matches!(reason, TrapReason::OutOfFuel) {
                    StepOutcome::FuelExhausted {
                        consumed_fuel: fuel,
                    }
                } else {
                    StepOutcome::Trapped {
                        reason,
                        consumed_fuel: fuel,
                    }
                };
                Ok((outcome, outbox))
            }
        }
    }

    fn read_globals(&mut self) -> BTreeMap<String, DetVal> {
        let mut map = BTreeMap::new();
        for (name, g) in &self.mutable_globals {
            let v = match g.get(&mut self.store) {
                Val::I32(x) => DetVal::I32(x),
                Val::I64(x) => DetVal::I64(x),
                Val::F32(bits) => DetVal::F32Bits(bits),
                Val::F64(bits) => DetVal::F64Bits(bits),
                Val::V128(x) => DetVal::V128Bits(x.as_u128()),
                _ => continue,
            };
            map.insert(name.clone(), v);
        }
        map
    }

    fn write_globals(&mut self, saved: &BTreeMap<String, DetVal>) -> Result<(), DetError> {
        for (name, g) in &self.mutable_globals {
            if let Some(dv) = saved.get(name) {
                let val = match *dv {
                    DetVal::I32(x) => Val::I32(x),
                    DetVal::I64(x) => Val::I64(x),
                    DetVal::F32Bits(bits) => Val::F32(bits),
                    DetVal::F64Bits(bits) => Val::F64(bits),
                    DetVal::V128Bits(bits) => Val::V128(bits.into()),
                };
                g.set(&mut self.store, val)
                    .map_err(|e| DetError::Snapshot(format!("restore global `{name}`: {e}")))?;
            }
        }
        Ok(())
    }

    fn read_tables(&mut self) -> Result<BTreeMap<String, TableSnapshot>, DetError> {
        let mut out = BTreeMap::new();
        for (name, tbl) in &self.funcref_tables {
            let size = tbl.size(&self.store) as u32;
            let mut slots = Vec::with_capacity(size as usize);
            for i in 0..u64::from(size) {
                let slot = match tbl.get(&mut self.store, i) {
                    Some(Ref::Func(Some(f))) => {
                        let raw = f.to_raw(&mut self.store) as usize;
                        let idx = self.idx_by_raw.get(&raw).copied().ok_or_else(|| {
                            DetError::Snapshot(format!(
                                "unmapped non-null funcref in table `{name}`[{i}]; compile with export_mutable_globals"
                            ))
                        })?;
                        Some(idx)
                    }
                    _ => None,
                };
                slots.push(slot);
            }
            out.insert(name.clone(), TableSnapshot { size, slots });
        }
        Ok(out)
    }

    fn any_table_exceeds(&self, saved: &BTreeMap<String, TableSnapshot>) -> bool {
        for (name, tbl) in &self.funcref_tables {
            if let Some(ts) = saved.get(name)
                && (tbl.size(&self.store) as u32) > ts.size
            {
                return true;
            }
        }
        false
    }

    fn write_tables(&mut self, saved: &BTreeMap<String, TableSnapshot>) -> Result<(), DetError> {
        for (name, tbl) in &self.funcref_tables {
            let Some(ts) = saved.get(name) else {
                continue;
            };
            let cur_size = tbl.size(&self.store) as u32;
            if cur_size < ts.size {
                let delta = u64::from(ts.size - cur_size);
                tbl.grow(&mut self.store, delta, Ref::Func(None))
                    .map_err(|e| {
                        DetError::Snapshot(format!("grow table `{name}` on restore: {e}"))
                    })?;
            }
            for (i, slot) in ts.slots.iter().enumerate() {
                let val = match slot {
                    None => Ref::Func(None),
                    Some(f_idx) => {
                        let f = self.func_by_idx.get(f_idx).copied().ok_or_else(|| {
                            DetError::Snapshot(format!(
                                "missing function index {f_idx} restoring table `{name}`"
                            ))
                        })?;
                        Ref::Func(Some(f))
                    }
                };
                tbl.set(&mut self.store, i as u64, val)
                    .map_err(|e| DetError::Snapshot(format!("restore table `{name}`[{i}]: {e}")))?;
            }
        }
        Ok(())
    }
}

fn classify_trap(err: &wasmtime::Error) -> TrapReason {
    if let Some(trap) = err.downcast_ref::<Trap>() {
        match trap {
            Trap::OutOfFuel => TrapReason::OutOfFuel,
            Trap::UnreachableCodeReached => TrapReason::UnreachableCode,
            Trap::MemoryOutOfBounds => TrapReason::MemoryOutOfBounds,
            Trap::StackOverflow => TrapReason::StackOverflow,
            Trap::IntegerDivisionByZero => TrapReason::IntegerDivisionByZero,
            Trap::IntegerOverflow => TrapReason::IntegerOverflow,
            Trap::BadSignature => TrapReason::IndirectCallTypeMismatch,
            _ => TrapReason::HostError(trap.to_string()),
        }
    } else {
        TrapReason::HostError(err.to_string())
    }
}

impl SimNode for WasmActorNode {
    fn node_id(&self) -> NodeId {
        self.node_id
    }

    fn incarnation(&self) -> IncarnationId {
        self.incarnation
    }

    fn is_quiescent(&self) -> bool {
        self.quiescent
    }

    fn call_init(&mut self, num_nodes: u32, bug_mode: i32) -> Result<StepOutcome, DetError> {
        self.last_num_nodes = num_nodes;
        self.last_bug_mode = bug_mode;
        let nid = self.node_id.0 as i32;
        let (outcome, _) = self.run_step(SimTimeNs::ZERO, 1_000_000, |store, inst| {
            let f = inst.get_typed_func::<(i32, i32, i32), ()>(&mut *store, "init")?;
            f.call(&mut *store, (nid, num_nodes as i32, bug_mode))
        })?;
        Ok(outcome)
    }

    fn call_tick(
        &mut self,
        now: SimTimeNs,
        fuel: u64,
    ) -> Result<(StepOutcome, HostOutbox), DetError> {
        self.run_step(now, fuel, |store, inst| {
            let f = inst.get_typed_func::<(), ()>(&mut *store, "on_tick")?;
            f.call(&mut *store, ())
        })
    }

    fn call_msg(
        &mut self,
        now: SimTimeNs,
        msg: &NetMessage,
        fuel: u64,
    ) -> Result<(StepOutcome, HostOutbox), DetError> {
        let src = msg.src.0 as i32;
        let mt = msg.msg_type;
        let term = msg.term;
        let key = msg.key;
        let val = msg.val;
        self.run_step(now, fuel, |store, inst| {
            let f =
                inst.get_typed_func::<(i32, i32, i32, i32, i32), ()>(&mut *store, "on_message")?;
            f.call(&mut *store, (src, mt, term, key, val))
        })
    }

    fn call_client_write(
        &mut self,
        now: SimTimeNs,
        key: i32,
        val: i32,
        fuel: u64,
    ) -> Result<(StepOutcome, HostOutbox), DetError> {
        self.run_step(now, fuel, |store, inst| {
            let f = inst.get_typed_func::<(i32, i32), i32>(&mut *store, "on_client_write")?;
            let _ = f.call(&mut *store, (key, val))?;
            Ok(())
        })
    }

    fn simulate_crash_and_restart(
        &mut self,
        next_inc: IncarnationId,
        new_rng: DetRng,
    ) -> Result<(), DetError> {
        // Preserve durable memory slice [0x1000..active_len] while cleanly re-instantiating the
        // Wasm module so all volatile globals, __stack_pointer, tables, RefCells, cov_prev_loc,
        // and fault_rng reset cleanly on reboot.
        let active_len = self.tracked.active_len();
        let durable_bytes = if active_len > 0x1000 {
            self.memory.data(&self.store)[0x1000..active_len].to_vec()
        } else {
            Vec::new()
        };

        let (
            store,
            instance,
            memory,
            tracked,
            mutable_globals,
            funcref_tables,
            func_by_idx,
            idx_by_raw,
        ) = Self::instantiate_fresh(
            &self.engine,
            &self.module,
            self.node_id,
            new_rng,
            self.max_memory_bytes,
        )?;
        self.store = store;
        self.instance = instance;
        self.memory = memory;
        self.tracked = tracked;
        self.mutable_globals = mutable_globals;
        self.funcref_tables = funcref_tables;
        self.func_by_idx = func_by_idx;
        self.idx_by_raw = idx_by_raw;

        if !durable_bytes.is_empty() {
            let needed = 0x1000 + durable_bytes.len();
            if self.tracked.active_len() < needed {
                let delta_pages = ((needed - self.tracked.active_len()).div_ceil(65536)) as u64;
                self.memory
                    .grow(&mut self.store, delta_pages)
                    .map_err(|e| DetError::Runtime(format!("crash restart memory.grow: {e}")))?;
            }
            self.tracked
                .mark_range_writable(0x1000, durable_bytes.len())
                .map_err(|e| DetError::Runtime(format!("crash mark_range_writable: {e}")))?;
            self.memory.data_mut(&mut self.store)[0x1000..0x1000 + durable_bytes.len()]
                .copy_from_slice(&durable_bytes);
        }

        self.current_tree = PageTree::empty(self.tracked.active_len());
        self.incarnation = next_inc;
        if self.last_num_nodes > 0 {
            let outcome = self.call_init(self.last_num_nodes, self.last_bug_mode)?;
            if !matches!(outcome, StepOutcome::Completed { .. }) {
                return Err(DetError::Runtime(format!(
                    "guest init failed after crash/restart: {outcome:?}"
                )));
            }
        }
        Ok(())
    }

    fn capture_snapshot(&mut self) -> Result<(NodeSnapshot, usize), DetError> {
        if !self.quiescent {
            return Err(DetError::Snapshot(
                "cannot snapshot non-quiescent node".into(),
            ));
        }
        let (new_tree, dirty_4k) = self
            .tracked
            .snapshot_into_tree(&self.current_tree)
            .map_err(|e| DetError::Snapshot(format!("snapshot_into_tree: {e}")))?;
        self.current_tree = new_tree.clone();
        let globals = self.read_globals();
        let tables = self.read_tables()?;
        let rng = self.store.data().rng.snapshot();
        let fault_rng = self.store.data().fault_rng.snapshot();
        let state_hash = NodeSnapshot::compute_hash_with_fault_rng(
            self.node_id,
            self.incarnation,
            &new_tree,
            &globals,
            &tables,
            &rng,
            Some(&fault_rng),
        );
        Ok((
            NodeSnapshot {
                node_id: self.node_id,
                incarnation: self.incarnation,
                memory: new_tree,
                globals: Arc::new(globals),
                tables: Arc::new(tables),
                rng,
                fault_rng: Some(fault_rng),
                state_hash,
            },
            dirty_4k,
        ))
    }

    fn restore_snapshot(&mut self, snap: &NodeSnapshot) -> Result<usize, DetError> {
        if !self.quiescent {
            return Err(DetError::Snapshot(
                "cannot restore non-quiescent node".into(),
            ));
        }
        let live_len = self.tracked.active_len();
        let needs_reinstantiate =
            live_len > snap.memory.byte_len || self.any_table_exceeds(&snap.tables);
        let patched = if needs_reinstantiate {
            // Hole #2 fix: Wasm linear memory & tables cannot shrink in-place without desyncing sizes.
            // Fast re-instantiate from cached `Module`, then restore `PageTree` pages & tables directly.
            let rng = DetRng::restore(&snap.rng);
            let (
                store,
                instance,
                memory,
                tracked,
                mutable_globals,
                funcref_tables,
                func_by_idx,
                idx_by_raw,
            ) = Self::instantiate_fresh(
                &self.engine,
                &self.module,
                self.node_id,
                rng,
                self.max_memory_bytes,
            )?;
            self.store = store;
            self.instance = instance;
            self.memory = memory;
            self.tracked = tracked;
            self.mutable_globals = mutable_globals;
            self.funcref_tables = funcref_tables;
            self.func_by_idx = func_by_idx;
            self.idx_by_raw = idx_by_raw;
            if self.tracked.active_len() < snap.memory.byte_len {
                let delta_pages =
                    ((snap.memory.byte_len - self.tracked.active_len()) / 65536) as u64;
                self.memory
                    .grow(&mut self.store, delta_pages)
                    .map_err(|e| DetError::Snapshot(format!("re-instantiate memory.grow: {e}")))?;
            }
            let empty_tree = PageTree::empty(self.tracked.active_len());
            self.tracked
                .restore_in_place(&empty_tree, &snap.memory)
                .map_err(|e| DetError::Snapshot(format!("re-instantiate restore: {e}")))?
        } else {
            if self.tracked.active_len() < snap.memory.byte_len {
                let delta_pages =
                    ((snap.memory.byte_len - self.tracked.active_len()) / 65536) as u64;
                self.memory
                    .grow(&mut self.store, delta_pages)
                    .map_err(|e| DetError::Snapshot(format!("restore memory.grow: {e}")))?;
            }
            self.tracked
                .restore_in_place(&self.current_tree, &snap.memory)
                .map_err(|e| DetError::Snapshot(format!("restore_in_place: {e}")))?
        };

        self.current_tree = snap.memory.clone();
        self.incarnation = snap.incarnation;
        self.store.data_mut().rng = DetRng::restore(&snap.rng);
        if let Some(fr) = &snap.fault_rng {
            self.store.data_mut().fault_rng = DetRng::restore(fr);
        }
        self.write_globals(&snap.globals)?;
        self.write_tables(&snap.tables)?;
        Ok(patched)
    }

    fn cov_prev_loc(&self) -> u32 {
        self.store.data().cov_prev_loc
    }

    fn set_cov_prev_loc(&mut self, val: u32) {
        self.store.data_mut().cov_prev_loc = val;
    }
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use detwasm_sim::SimNode;
    use detwasm_types::{NodeId, Seed64, SimTimeNs, StepOutcome, TrapReason};

    fn actor_wat(body_tick: &str) -> Vec<u8> {
        let src = format!(
            r#"(module
                (import "env" "clock_now" (func $clock (result i64)))
                (import "env" "rand_u64" (func $rand (result i64)))
                (import "env" "send_msg" (func $send (param i32 i32 i32 i32 i32) (result i32)))
                (import "env" "log_commit" (func $commit (param i32 i32 i32)))
                (memory (export "memory") 1 4)
                (global $counter (mut i32) (i32.const 0))
                (func (export "init") (param i32 i32 i32))
                (func (export "on_tick") {body_tick})
                (func (export "on_message") (param i32 i32 i32 i32 i32))
                (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 0))
                (func (export "read_counter") (result i32) (global.get $counter))
            )"#
        );
        wat::parse_str(&src).expect("parse actor wat")
    }

    #[test]
    fn wasm_actor_snapshot_restore_reverts_memory_and_private_globals() {
        let wasm = actor_wat(
            r#"
            (global.set $counter (i32.add (global.get $counter) (i32.const 1)))
            (i32.store (i32.const 0) (global.get $counter))
            "#,
        );
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let module = WasmActorNode::compile_instrumented(&engine, &wasm).unwrap();
        let seed = Seed64(77);
        let mut node = WasmActorNode::new(
            engine.clone(),
            module.clone(),
            NodeId(0),
            IncarnationId(0),
            seed.derive_node_rng(NodeId(0), IncarnationId(0)),
            16 * 1024 * 1024,
        )
        .unwrap();
        node.call_init(1, 0).unwrap();

        let (snap0, _) = node.capture_snapshot().unwrap();
        node.call_tick(SimTimeNs::from_ms(10), 100_000).unwrap();
        node.call_tick(SimTimeNs::from_ms(20), 100_000).unwrap();
        assert_eq!(node.call_exported_i32("read_counter", 10_000).unwrap(), 2);

        // Restoring snap0 must rewind private mutable global $counter and linear memory back to 0.
        node.restore_snapshot(&snap0).unwrap();
        assert_eq!(node.call_exported_i32("read_counter", 10_000).unwrap(), 0);
    }

    #[test]
    fn wasm_actor_restore_handles_memory_grow_and_shrink_reinstantiation() {
        let wasm = actor_wat(r#"(drop (memory.grow (i32.const 1)))"#);
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let module = WasmActorNode::compile_instrumented(&engine, &wasm).unwrap();
        let seed = Seed64(88);
        let mut node = WasmActorNode::new(
            engine.clone(),
            module.clone(),
            NodeId(0),
            IncarnationId(0),
            seed.derive_node_rng(NodeId(0), IncarnationId(0)),
            16 * 1024 * 1024,
        )
        .unwrap();
        node.call_init(1, 0).unwrap();

        assert_eq!(node.memory_byte_len(), 65_536);
        let (snap_1page, _) = node.capture_snapshot().unwrap();

        node.call_tick(SimTimeNs::from_ms(10), 100_000).unwrap();
        assert_eq!(node.memory_byte_len(), 131_072);
        let (snap_2page, _) = node.capture_snapshot().unwrap();

        // Shrinking from 2 pages -> 1 page re-instantiates cleanly.
        node.restore_snapshot(&snap_1page).unwrap();
        assert_eq!(node.memory_byte_len(), 65_536);

        // Growing back from 1 page -> 2 pages via restore_snapshot syncs Wasmtime memory length.
        node.restore_snapshot(&snap_2page).unwrap();
        assert_eq!(node.memory_byte_len(), 131_072);
    }

    #[test]
    fn wasm_actor_classifies_unreachable_divzero_oob_and_out_of_fuel_traps() {
        let cases = [
            ("(unreachable)", TrapReason::UnreachableCode),
            (
                "(drop (i32.div_s (i32.const 1) (i32.const 0)))",
                TrapReason::IntegerDivisionByZero,
            ),
            (
                "(i32.store (i32.const 999999) (i32.const 1))",
                TrapReason::MemoryOutOfBounds,
            ),
        ];
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        for (body, expected) in cases {
            let wasm = actor_wat(body);
            let module = WasmActorNode::compile_instrumented(&engine, &wasm).unwrap();
            let mut node = WasmActorNode::new(
                engine.clone(),
                module.clone(),
                NodeId(0),
                IncarnationId(0),
                Seed64(1).derive_node_rng(NodeId(0), IncarnationId(0)),
                16 * 1024 * 1024,
            )
            .unwrap();
            let (outcome, _) = node.call_tick(SimTimeNs::ZERO, 100_000).unwrap();
            match outcome {
                StepOutcome::Trapped { reason, .. } => assert_eq!(reason, expected),
                other => panic!("expected {expected:?}, got {other:?}"),
            }
        }

        // Infinite loop reports FuelExhausted.
        let loop_wasm = actor_wat("(loop $l (br $l))");
        let module = WasmActorNode::compile_instrumented(&engine, &loop_wasm).unwrap();
        let mut node = WasmActorNode::new(
            engine.clone(),
            module.clone(),
            NodeId(0),
            IncarnationId(0),
            Seed64(1).derive_node_rng(NodeId(0), IncarnationId(0)),
            16 * 1024 * 1024,
        )
        .unwrap();
        let (outcome, _) = node.call_tick(SimTimeNs::ZERO, 2_000).unwrap();
        assert!(matches!(outcome, StepOutcome::FuelExhausted { .. }));
    }

    #[test]
    fn host_side_probing_causes_zero_fuel_rng_or_merkle_perturbation() {
        let wat = r#"
            (module
              (memory (export "memory") 1)
              (global $ticks (mut i32) (i32.const 0))
              (data (i32.const 0) "detwasm-probe")
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick")
                (global.set $ticks (i32.add (global.get $ticks) (i32.const 1)))
                (i32.store (i32.const 64) (global.get $ticks))
              )
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 0))
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let module = WasmActorNode::compile_instrumented(&engine, &wasm).unwrap();
        let make_cluster = || {
            let seed = Seed64(77);
            let nodes = (0..2)
                .map(|i| {
                    let nid = NodeId(i);
                    let rng = seed.derive_node_rng(nid, IncarnationId(0));
                    WasmActorNode::new(
                        engine.clone(),
                        module.clone(),
                        nid,
                        IncarnationId(0),
                        rng,
                        4 * 1024 * 1024,
                    )
                    .unwrap()
                })
                .collect();
            let mut c = detwasm_sim::SimCluster::with_fault_mode(
                seed,
                nodes,
                detwasm_sim::ChaosConfig::default(),
                0,
                detwasm_sim::FaultTapeMode::Record,
            )
            .unwrap();
            c.enable_trace_recording(true);
            c
        };

        let mut c_plain = make_cluster();
        let r_plain = c_plain.run(30, false).unwrap();

        let mut c_probed = make_cluster();
        let mut captured = 0usize;
        let mut saw_magic = false;
        let mut saw_globals = false;
        let r_probed = c_probed
            .run_with_probe(30, false, |_step, _t, _entry, nodes| {
                captured += 1;
                for n in nodes.iter_mut() {
                    let globals = n.probe_globals();
                    if !globals.is_empty() {
                        saw_globals = true;
                    }
                    if n.probe_memory(0, 13) == b"detwasm-probe" {
                        saw_magic = true;
                    }
                }
            })
            .unwrap();

        assert!(captured > 0);
        assert!(
            r_plain.total_fuel > 0,
            "probe test guest must actually execute"
        );
        assert!(saw_magic);
        assert!(saw_globals);
        assert_eq!(r_plain.steps, r_probed.steps);
        assert_eq!(r_plain.total_fuel, r_probed.total_fuel);
        assert_eq!(r_plain.cluster_merkle_root, r_probed.cluster_merkle_root);
        assert_eq!(r_plain.trace_hash, r_probed.trace_hash);
    }

    #[test]
    fn guest_property_and_buggify_env_imports_work_inside_sim_cluster() {
        let wat = r#"
            (module
              (import "env" "det_always" (func $always (param i32 i32 i32)))
              (import "env" "det_sometimes" (func $sometimes (param i32 i32 i32)))
              (import "env" "det_unreachable" (func $unreach (param i32 i32)))
              (import "env" "det_buggify" (func $buggify (param i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "ok_inv")
              (data (i32.const 16) "bad_inv")
              (data (i32.const 32) "hit_sometimes")
              (data (i32.const 64) "hit_buggify")
              (data (i32.const 80) "dead_code")
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick")
                (call $always (i32.const 0) (i32.const 6) (i32.const 1))
                (call $sometimes (i32.const 32) (i32.const 13) (i32.const 1))
                (if (call $buggify (i32.const 64) (i32.const 11) (i32.const 1000000))
                  (then
                    (call $always (i32.const 16) (i32.const 7) (i32.const 0))
                    (call $unreach (i32.const 80) (i32.const 9))
                  )
                )
              )
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 0))
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let module = WasmActorNode::compile_instrumented(&engine, &wasm).unwrap();
        let seed = Seed64(5);
        let node = WasmActorNode::new(
            engine,
            module,
            NodeId(0),
            IncarnationId(0),
            seed.derive_node_rng(NodeId(0), IncarnationId(0)),
            4 * 1024 * 1024,
        )
        .unwrap();
        let mut cluster =
            detwasm_sim::SimCluster::new(seed, vec![node], detwasm_sim::ChaosConfig::default(), 0)
                .unwrap();
        let rep = cluster.run(5, true).unwrap();
        assert_eq!(rep.sometimes.counts.get("hit_sometimes"), Some(&1));
        assert_eq!(rep.violations.len(), 2);
        assert_eq!(rep.violations[0].kind, "ALWAYS_VIOLATION:bad_inv");
        assert_eq!(rep.violations[1].kind, "UNREACHABLE_HIT:dead_code");
    }

    #[test]
    fn cmplog_instrumentation_has_exact_zero_fuel_perturbation_and_tracks_operand_distance() {
        let src = r#"(module
            (import "env" "clock_now" (func $clock (result i64)))
            (import "env" "rand_u64" (func $rand (result i64)))
            (import "env" "send_msg" (func $send (param i32 i32 i32 i32 i32) (result i32)))
            (import "env" "log_commit" (func $commit (param i32 i32 i32)))
            (memory (export "memory") 1 2)
            (func (export "init") (param i32 i32 i32))
            (func (export "on_tick"))
            (func (export "on_message") (param i32 i32 i32 i32 i32))
            (func (export "on_client_write") (param $k i32) (param $v i32) (result i32)
                (if (i32.eq (local.get $v) (i32.const 1000))
                    (then (return (i32.const 1)))
                )
                (i32.const 0)
            )
        )"#;
        let raw_wasm = wat::parse_str(src).expect("parse cmplog wat");
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let raw_mod = Module::new(&engine, &raw_wasm).unwrap();
        let (inst_mod, total_edges) =
            WasmActorNode::compile_with_coverage(&engine, &raw_wasm).unwrap();
        assert!(
            total_edges >= 1,
            "expected at least 1 instrumented branch edge"
        );

        let mut raw_node = WasmActorNode::new(
            engine.clone(),
            raw_mod,
            NodeId(0),
            IncarnationId(0),
            Seed64(1).derive_node_rng(NodeId(0), IncarnationId(0)),
            1024 * 1024,
        )
        .unwrap();
        let mut inst_node = WasmActorNode::new(
            engine,
            inst_mod,
            NodeId(0),
            IncarnationId(0),
            Seed64(1).derive_node_rng(NodeId(0), IncarnationId(0)),
            1024 * 1024,
        )
        .unwrap();

        let mut observed_min_dists = Vec::new();
        for probe_val in [100i32, 950i32, 999i32, 1000i32] {
            let (raw_out, _) = raw_node
                .call_client_write(SimTimeNs(10), 1, probe_val, 50_000)
                .unwrap();
            let (inst_out, outbox) = inst_node
                .call_client_write(SimTimeNs(10), 1, probe_val, 50_000)
                .unwrap();
            let raw_fuel = match raw_out {
                StepOutcome::Completed { consumed_fuel } => consumed_fuel,
                other => panic!("unexpected raw outcome: {other:?}"),
            };
            let inst_fuel = match inst_out {
                StepOutcome::Completed { consumed_fuel } => consumed_fuel,
                other => panic!("unexpected inst outcome: {other:?}"),
            };
            assert_eq!(
                inst_fuel, raw_fuel,
                "AFL++/CmpLog instrumentation MUST preserve exact Wasm fuel consumption for probe={probe_val}"
            );
            assert!(
                !outbox.cov_edges.is_empty(),
                "instrumented call at probe={probe_val} should emit AFL++ edge-pair coverage"
            );
            let min_d = *outbox
                .cmp_distances
                .values()
                .min()
                .expect("instrumented i32.eq should emit CmpLog operand distance");
            observed_min_dists.push(min_d);
        }
        assert_eq!(
            observed_min_dists,
            vec![900, 50, 1, 0],
            "CmpLog should measure exact |v - 1000| distances without source annotations"
        );
        // Verify cov_prev_loc survives SimCluster snapshot/restore
        let prev_before = inst_node.cov_prev_loc();
        assert_ne!(
            prev_before, 0,
            "cov_prev_loc should be non-zero after instrumented call"
        );
        inst_node.set_cov_prev_loc(0xDEAD);
        assert_eq!(inst_node.cov_prev_loc(), 0xDEAD);
        inst_node.set_cov_prev_loc(prev_before);
        assert_eq!(inst_node.cov_prev_loc(), prev_before);
    }

    #[test]
    fn coverage_instrumented_infinite_loop_halts_with_fuel_exhausted() {
        let wat = r#"
            (module
              (memory (export "memory") 1)
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick")
                (loop $l
                  (br $l)
                )
              )
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 0))
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let (module, edges) = WasmActorNode::compile_with_coverage(&engine, &wasm).unwrap();
        assert!(edges >= 2);
        let rng = detwasm_types::Seed64(1).derive_node_rng(NodeId(0), IncarnationId(0));
        let mut node =
            WasmActorNode::new(engine, module, NodeId(0), IncarnationId(0), rng, 4 << 20).unwrap();
        let (outcome, outbox) = node.call_tick(SimTimeNs::from_ms(1), 500).unwrap();
        assert!(
            matches!(outcome, StepOutcome::FuelExhausted { consumed_fuel: 500 }),
            "expected FuelExhausted, got {outcome:?}"
        );
        assert!(outbox.sent_msgs.is_empty());
        assert!(outbox.commits.is_empty());
    }

    #[test]
    fn cmplog_handles_unsigned_and_eqz_distances_accurately() {
        let wat = r#"
            (module
              (memory (export "memory") 1)
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick")
                ;; unsigned comparison: 0xFFFF_FFFF (-1i32) vs 0u32 -> unsigned abs_diff = u32::MAX
                (drop (i32.lt_u (i32.const -1) (i32.const 0)))
                ;; unary eqz: 42 vs 0 -> distance = 42
                (drop (i32.eqz (i32.const 42)))
              )
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 0))
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let (module, _) = WasmActorNode::compile_with_coverage(&engine, &wasm).unwrap();
        let rng = detwasm_types::Seed64(2).derive_node_rng(NodeId(0), IncarnationId(0));
        let mut node =
            WasmActorNode::new(engine, module, NodeId(0), IncarnationId(0), rng, 4 << 20).unwrap();
        let (outcome, outbox) = node.call_tick(SimTimeNs::from_ms(1), 10_000).unwrap();
        assert!(matches!(outcome, StepOutcome::Completed { .. }));
        let dists: Vec<u64> = outbox.cmp_distances.values().copied().collect();
        assert!(
            dists.contains(&(u32::MAX as u64)),
            "expected unsigned u32::MAX dist, got {dists:?}"
        );
        assert!(
            dists.contains(&42),
            "expected i32.eqz dist 42, got {dists:?}"
        );
    }

    #[test]
    fn start_function_memory_write_and_fault_rng_snapshot_restore() {
        let wat = r#"
            (module
              (import "env" "det_buggify" (func $buggify (param i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (global $g (mut i32) (i32.const 7))
              (func $start
                (i32.store (i32.const 0) (i32.const 12345))
              )
              (start $start)
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick")
                (global.set $g (call $buggify (i32.const 0) (i32.const 0) (i32.const 500000)))
              )
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param i32 i32) (result i32) (global.get $g))
              (func (export "get_g") (result i32) (global.get $g))
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let module = WasmActorNode::compile_instrumented(&engine, &wasm).unwrap();
        let rng = detwasm_types::Seed64(3).derive_node_rng(NodeId(0), IncarnationId(0));
        let mut node =
            WasmActorNode::new(engine, module, NodeId(0), IncarnationId(0), rng, 4 << 20).unwrap();
        let bytes = node.probe_memory(0, 4);
        assert_eq!(i32::from_le_bytes(bytes.try_into().unwrap()), 12345);

        let (snap, _) = node.capture_snapshot().unwrap();
        assert!(snap.fault_rng.is_some());
        let mut seq1 = Vec::new();
        for _ in 0..8 {
            node.call_tick(SimTimeNs::from_ms(1), 10_000).unwrap();
            seq1.push(node.call_exported_i32("get_g", 10_000).unwrap());
        }
        node.restore_snapshot(&snap).unwrap();
        let mut seq2 = Vec::new();
        for _ in 0..8 {
            node.call_tick(SimTimeNs::from_ms(1), 10_000).unwrap();
            seq2.push(node.call_exported_i32("get_g", 10_000).unwrap());
        }
        assert_eq!(
            seq1, seq2,
            "fault_rng must restore identically across snapshots"
        );
    }
}
