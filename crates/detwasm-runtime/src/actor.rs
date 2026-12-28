#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Single-node deterministic WebAssembly actor runner with CoW memory snapshots.

use crate::memory::{PooledRegionHandle, TrackedRegionPool};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock};

use detwasm_sim::{HostOutbox, NetMessage, SimNode};
use detwasm_snap::{NodeSnapshot, PageTree, TableSnapshot, TrackedRegion};
use detwasm_types::{
    DetError, DetRng, DetVal, IncarnationId, NodeId, SimTimeNs, StepOutcome, TrapReason,
    WasmTrapFrame,
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use wasmtime::unix::StoreExt;
use wasmtime::{
    Caller, Engine, Func, Global, Instance, InstancePre, Linker, Memory, Module, Mutability, Ref,
    Store, StoreLimits, StoreLimitsBuilder, Table, Trap, Val, WasmBacktrace,
};

use crate::instrument::{
    COV_BR_TABLE_FLAG, DETWASM_CMP_I32_IMPORT, DETWASM_CMP_I64_IMPORT, DETWASM_COV_HIT_IMPORT,
    DETWASM_FUNC_EXPORT_PREFIX, InstrumentationMap, export_mutable_globals,
    export_mutable_globals_with_map, instrument_edge_coverage,
};
use crate::memory;

/// Fixed capacity of the per-actor bounded CmpLog operand ring buffer (4,096 slots).
pub const CMPLOG_RING_CAPACITY: usize = 4_096;

/// Maximum CmpLog observations accepted per comparison site (`site_id`) during a single actor step.
pub const CMPLOG_PER_PC_CAP: u32 = 64;

/// Hard per-step cap on recorded coverage edge hits to prevent unbounded `outbox.cov_edges` growth.
pub const MAX_STEP_COV_EDGES: usize = 65_536;

/// Hard per-step ceiling on total probe fuel refunds even for instrumented modules.
pub const MAX_STEP_FUEL_REFUND: u64 = 2_000_000;

const MAX_INSTRUMENTED_MODULES: usize = 4_096;
/// Default deterministic fuel budget allocated to module `start` and `init` entrypoints.
pub const DEFAULT_START_FUEL: u64 = 1_000_000;

struct InstrumentedModuleRegistry {
    by_range: BTreeMap<(usize, usize), (u64, [u8; 32])>,
    by_seq: BTreeMap<u64, (usize, usize)>,
    next_seq: u64,
}

impl InstrumentedModuleRegistry {
    fn new() -> Self {
        Self {
            by_range: BTreeMap::new(),
            by_seq: BTreeMap::new(),
            next_seq: 0,
        }
    }

    fn insert(&mut self, key: (usize, usize), fingerprint: [u8; 32]) {
        if let Some((old_seq, _)) = self.by_range.remove(&key) {
            self.by_seq.remove(&old_seq);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        self.by_range.insert(key, (seq, fingerprint));
        self.by_seq.insert(seq, key);
        while self.by_range.len() > MAX_INSTRUMENTED_MODULES {
            if let Some((_, oldest_key)) = self.by_seq.pop_first() {
                self.by_range.remove(&oldest_key);
            } else {
                break;
            }
        }
    }

    fn remove(&mut self, key: &(usize, usize)) {
        if let Some((old_seq, _)) = self.by_range.remove(key) {
            self.by_seq.remove(&old_seq);
        }
    }
}

static INSTRUMENTED_MODULES: OnceLock<Mutex<InstrumentedModuleRegistry>> = OnceLock::new();

fn module_image_key(module: &Module) -> (usize, usize) {
    let r = module.image_range();
    (r.start as usize, r.end as usize)
}

fn module_structural_fingerprint(module: &Module) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    let (start, end) = module_image_key(module);
    h.update(&(end.saturating_sub(start) as u64).to_le_bytes());
    if let Some(name) = module.name() {
        h.update(&[1u8]);
        h.update(&(name.len() as u64).to_le_bytes());
        h.update(name.as_bytes());
    } else {
        h.update(&[0u8]);
    }
    let mut imp_count = 0u64;
    for imp in module.imports() {
        imp_count += 1;
        h.update(b"I");
        h.update(&(imp.module().len() as u64).to_le_bytes());
        h.update(imp.module().as_bytes());
        h.update(&(imp.name().len() as u64).to_le_bytes());
        h.update(imp.name().as_bytes());
        let ty = format!("{:?}", imp.ty());
        h.update(&(ty.len() as u64).to_le_bytes());
        h.update(ty.as_bytes());
    }
    h.update(&imp_count.to_le_bytes());
    let mut exp_count = 0u64;
    for exp in module.exports() {
        exp_count += 1;
        h.update(b"E");
        h.update(&(exp.name().len() as u64).to_le_bytes());
        h.update(exp.name().as_bytes());
        let ty = format!("{:?}", exp.ty());
        h.update(&(ty.len() as u64).to_le_bytes());
        h.update(ty.as_bytes());
    }
    h.update(&exp_count.to_le_bytes());
    *h.finalize().as_bytes()
}

fn module_has_all_coverage_imports(module: &Module) -> bool {
    let (mut cov, mut cmp32, mut cmp64) = (false, false, false);
    for imp in module.imports() {
        if imp.module() == "env" && matches!(imp.ty(), wasmtime::ExternType::Func(_)) {
            match imp.name() {
                "__detwasm_cov_hit" => cov = true,
                "__detwasm_cmp_i32" => cmp32 = true,
                "__detwasm_cmp_i64" => cmp64 = true,
                _ => {}
            }
        }
    }
    cov && cmp32 && cmp64
}

fn register_instrumented_module(module: &Module) {
    let reg = INSTRUMENTED_MODULES.get_or_init(|| Mutex::new(InstrumentedModuleRegistry::new()));
    if let Ok(mut guard) = reg.lock() {
        guard.insert(
            module_image_key(module),
            module_structural_fingerprint(module),
        );
    }
}

fn unregister_instrumented_module(module: &Module) {
    if let Some(reg) = INSTRUMENTED_MODULES.get()
        && let Ok(mut guard) = reg.lock()
    {
        guard.remove(&module_image_key(module));
    }
}

fn is_instrumented_module(module: &Module) -> bool {
    if !module_has_all_coverage_imports(module) {
        return false;
    }
    let Some(reg) = INSTRUMENTED_MODULES.get() else {
        return false;
    };
    let key = module_image_key(module);
    let fp = module_structural_fingerprint(module);
    reg.lock()
        .map(|guard| {
            guard
                .by_range
                .get(&key)
                .is_some_and(|(_, saved)| *saved == fp)
        })
        .unwrap_or(false)
}

/// Refunds probe fuel only for coverage-instrumented modules, strictly bounded so fuel never increases.
fn refund_probe_fuel(caller: &mut Caller<'_, ActorHostState>, requested: u64) {
    let (is_inst, last_fuel, max_budget, refunded_so_far) = {
        let st = caller.data();
        (
            st.is_instrumented,
            st.last_probe_fuel,
            st.step_fuel_budget,
            st.step_fuel_refunded,
        )
    };
    if !is_inst || requested == 0 {
        return;
    }
    let Ok(rem) = caller.get_fuel() else {
        return;
    };
    if rem == 0 {
        return;
    }
    let spent_since_last = last_fuel.saturating_sub(rem);
    let max_step_refund = max_budget.saturating_mul(10).min(MAX_STEP_FUEL_REFUND);
    let remaining_cap = max_step_refund.saturating_sub(refunded_so_far);
    let desired_refund = requested.min(spent_since_last);
    let capped = remaining_cap < desired_refund;
    let actual_refund = desired_refund.min(remaining_cap);
    let new_rem = rem
        .saturating_add(actual_refund)
        .min(last_fuel)
        .min(max_budget);
    if actual_refund > 0 {
        let _ = caller.set_fuel(new_rem);
    }
    let st = caller.data_mut();
    st.last_probe_fuel = new_rem;
    st.step_fuel_refunded = st.step_fuel_refunded.saturating_add(actual_refund);
    if capped {
        st.step_fuel_refund_capped = true;
    }
}

/// Single comparison operand observation recorded into [`CmpLogRing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CmpLogEntry {
    /// Deterministic comparison site identifier.
    pub site_id: u32,
    /// Left-hand comparison operand (sign- or zero-extended to `u64`).
    pub lhs: u64,
    /// Right-hand comparison operand (sign- or zero-extended to `u64`).
    pub rhs: u64,
    /// Whether the comparison opcode was unsigned.
    pub unsigned: bool,
}

/// Bounded 4,096-slot ring buffer with per-PC saturation capping (`64` hits per site per step).
#[derive(Debug, Clone)]
pub struct CmpLogRing {
    slots: Vec<CmpLogEntry>,
    head: usize,
    len: usize,
    total_recorded: u64,
    saturated_drops: u64,
    per_site_hits: BTreeMap<u32, u32>,
}

impl Default for CmpLogRing {
    fn default() -> Self {
        Self::new()
    }
}

impl CmpLogRing {
    /// Creates an empty lazily-allocated CmpLog ring buffer (`0` bytes until first probe write).
    pub fn new() -> Self {
        Self {
            slots: Vec::new(),
            head: 0,
            len: 0,
            total_recorded: 0,
            saturated_drops: 0,
            per_site_hits: BTreeMap::new(),
        }
    }

    /// Clears recorded ring history and per-site counters (used on snapshot restore).
    pub fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
        self.total_recorded = 0;
        self.saturated_drops = 0;
        self.per_site_hits.clear();
    }

    /// Resets per-site step hit counters at the start of a new actor step while preserving ring history.
    pub fn reset_step(&mut self) {
        self.per_site_hits.clear();
    }

    /// Attempts to record a comparison observation; returns `false` once `site_id` hits [`CMPLOG_PER_PC_CAP`].
    pub fn record(&mut self, site_id: u32, lhs: u64, rhs: u64, unsigned: bool) -> bool {
        let count = self.per_site_hits.entry(site_id).or_insert(0);
        if *count >= CMPLOG_PER_PC_CAP {
            self.saturated_drops = self.saturated_drops.saturating_add(1);
            return false;
        }
        *count += 1;
        if self.slots.is_empty() {
            self.slots = vec![CmpLogEntry::default(); CMPLOG_RING_CAPACITY];
        }
        let idx = (self.head + self.len) % CMPLOG_RING_CAPACITY;
        if self.len == CMPLOG_RING_CAPACITY {
            self.head = (self.head + 1) % CMPLOG_RING_CAPACITY;
        } else {
            self.len += 1;
        }
        self.slots[idx] = CmpLogEntry {
            site_id,
            lhs,
            rhs,
            unsigned,
        };
        self.total_recorded = self.total_recorded.saturating_add(1);
        true
    }

    /// Number of valid entries currently retained in the bounded ring (`<= 4096`).
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no entries have been recorded.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Total number of non-saturated observations recorded across steps.
    pub fn total_recorded(&self) -> u64 {
        self.total_recorded
    }

    /// Total observations suppressed by the per-PC saturation cap.
    pub fn saturated_drops(&self) -> u64 {
        self.saturated_drops
    }

    /// Returns entries in chronological order (oldest to newest).
    pub fn entries(&self) -> Vec<CmpLogEntry> {
        let mut out = Vec::with_capacity(self.len);
        for i in 0..self.len {
            out.push(self.slots[(self.head + i) % CMPLOG_RING_CAPACITY]);
        }
        out
    }
}

/// Host state held inside `wasmtime::Store<ActorHostState>`.
pub struct ActorHostState {
    /// Dense cluster node identifier.
    pub node_id: NodeId,
    /// Current deterministic virtual timestamp.
    pub now: SimTimeNs,
    /// Per-node virtual wall-clock timestamp in nanoseconds (may jump backward under NTP chaos).
    pub realtime_ns: i128,
    /// Isolated per-node ChaCha8 PRNG stream.
    pub rng: DetRng,
    /// Isolated PRNG stream exclusively for `env::det_buggify` so fault biasing never perturbs `env::rand_u64`.
    pub fault_rng: DetRng,
    /// Buffered outbound messages, commits, and property observations for the current step.
    pub outbox: HostOutbox,
    /// Bounded 4,096-slot CmpLog operand ring with per-PC saturation cap.
    pub cmplog: CmpLogRing,
    /// Previous basic-block location ID for AFL++ edge-pair hashing `(prev >> 1) ^ cur`.
    pub cov_prev_loc: u32,
    /// Exact fuel budget armed for the active guest call.
    pub step_fuel_budget: u64,
    /// Whether this module was compiled with coverage/CmpLog instrumentation (enables bounded refunds).
    pub is_instrumented: bool,
    /// Remaining fuel watermark after the previous probe refund (or step start).
    pub last_probe_fuel: u64,
    /// Cumulative probe fuel refunded during the active guest call.
    pub step_fuel_refunded: u64,
    /// Set to `true` if probe fuel refund hit the anti-forgery ceiling (`MAX_STEP_FUEL_REFUND` or
    /// `step_fuel_budget * 10`), signaling that instrumented fuel parity may no longer hold for this step.
    pub step_fuel_refund_capped: bool,
    /// Optional remapping table back to original uninstrumented Wasm coordinates.
    pub inst_map: Option<Arc<InstrumentationMap>>,
    /// Wasmtime linear memory and table resource limits.
    pub limits: StoreLimits,
}

/// Pre-compiled, pre-linked actor blueprint holding a hoisted `Engine`, `Module`, and `InstancePre`.
///
/// Reusing one `WasmActorBlueprint` across all swarm seeds, exploration branches, counterfactual
/// blame checkpoints, and shrink evaluations eliminates repeated JIT compilation and `Linker` setup.
#[derive(Clone)]
pub struct WasmActorBlueprint {
    engine: Engine,
    module: Module,
    instance_pre: InstancePre<ActorHostState>,
    total_edges: u32,
    is_instrumented: bool,
    inst_map: Option<Arc<InstrumentationMap>>,
    region_pool: Arc<TrackedRegionPool>,
}

impl WasmActorBlueprint {
    /// Returns a reference to the underlying deterministic Wasmtime [`Engine`].
    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    /// Compiles and pre-links `raw_wasm` once with optional load-time edge-coverage instrumentation.
    pub fn compile(
        raw_wasm: &[u8],
        options: &crate::engine::DetEngineOptions,
        coverage: bool,
    ) -> Result<Self, DetError> {
        Self::compile_with_options(
            raw_wasm,
            options,
            coverage.then(crate::instrument::CoverageInstrumentOptions::default),
        )
    }

    /// Compiles and pre-links `raw_wasm` with explicit [`crate::instrument::CoverageInstrumentOptions`].
    pub fn compile_with_options(
        raw_wasm: &[u8],
        options: &crate::engine::DetEngineOptions,
        coverage_opts: Option<crate::instrument::CoverageInstrumentOptions>,
    ) -> Result<Self, DetError> {
        if options.use_pooling_allocator {
            return Err(DetError::Runtime(
                "WasmActorBlueprint requires OnDemand DetMemoryCreator (use_pooling_allocator is unsupported)".into(),
            ));
        }
        let region_pool = options
            .region_pool
            .clone()
            .unwrap_or_else(|| Arc::new(TrackedRegionPool::default()));
        let mut pooled_opts = options.clone();
        pooled_opts.region_pool = Some(Arc::clone(&region_pool));
        let engine = crate::engine::build_deterministic_engine(&pooled_opts)?;
        let is_instrumented = coverage_opts.is_some();
        let (module, total_edges, inst_map) = if let Some(cov_opts) = coverage_opts {
            let res = crate::instrument::instrument_edge_coverage_with_options(raw_wasm, cov_opts)?;
            let m = Module::new(&engine, &res.wasm)
                .map_err(|e| DetError::Runtime(format!("Module::new failed: {e}")))?;
            register_instrumented_module(&m);
            (m, res.total_edges, Some(Arc::new(res.map)))
        } else {
            let (patched, map) = export_mutable_globals_with_map(raw_wasm)?;
            let m = Module::new(&engine, &patched)
                .map_err(|e| DetError::Runtime(format!("Module::new failed: {e}")))?;
            unregister_instrumented_module(&m);
            (m, 0, Some(Arc::new(map)))
        };
        let instance_pre = WasmActorNode::precompile(&engine, &module)?;
        Ok(Self {
            engine,
            module,
            instance_pre,
            total_edges,
            is_instrumented,
            inst_map,
            region_pool,
        })
    }

    /// Total instrumented branch edges when compiled with `coverage = true` (`0` otherwise).
    pub fn total_edges(&self) -> u32 {
        self.total_edges
    }

    /// Optional instrumentation coordinate map back to the original uninstrumented Wasm module.
    pub fn instrumentation_map(&self) -> Option<&Arc<InstrumentationMap>> {
        self.inst_map.as_ref()
    }

    /// Returns the shared [`TrackedRegionPool`] used to recycle linear-memory reservations across nodes.
    pub fn region_pool(&self) -> &Arc<TrackedRegionPool> {
        &self.region_pool
    }

    /// Instantiates a fresh [`WasmActorNode`] directly from the hoisted [`InstancePre`].
    pub fn instantiate_node(
        &self,
        node_id: NodeId,
        incarnation: IncarnationId,
        rng: DetRng,
        max_memory_bytes: usize,
    ) -> Result<WasmActorNode, DetError> {
        let mut node = WasmActorNode::new_with_pre_instrumented(
            self.engine.clone(),
            self.module.clone(),
            self.instance_pre.clone(),
            node_id,
            incarnation,
            rng,
            max_memory_bytes,
            self.is_instrumented,
        )?;
        if let Some(map) = &self.inst_map {
            node.set_instrumentation_map(Arc::clone(map));
        }
        node.set_region_pool(Arc::clone(&self.region_pool));
        Ok(node)
    }
}

/// Single guest actor backed by an `mprotect`-tracked linear memory region
/// and load-time exported private globals/tables for CoW snapshot restore.
pub struct WasmActorNode {
    engine: Engine,
    module: Module,
    instance_pre: InstancePre<ActorHostState>,
    node_id: NodeId,
    incarnation: IncarnationId,
    store: Store<ActorHostState>,
    instance: Instance,
    memory: Memory,
    tracked: PooledRegionHandle,
    region_pool: Option<Arc<TrackedRegionPool>>,
    current_tree: PageTree,
    mutable_globals: Vec<(String, Global)>,
    funcref_tables: Vec<(String, Table)>,
    func_by_idx: BTreeMap<u32, Func>,
    idx_by_raw: BTreeMap<usize, u32>,
    quiescent: bool,
    max_memory_bytes: usize,
    last_num_nodes: u32,
    last_bug_mode: i32,
    is_instrumented: bool,
    inst_map: Option<Arc<InstrumentationMap>>,
    last_init_outbox: Option<HostOutbox>,
}

impl WasmActorNode {
    /// Rewrite private mutable globals and tables as `__detwasm_*` exports before
    /// compiling so CoW snapshots capture compiler-internal state like `__stack_pointer`.
    pub fn compile_instrumented(engine: &Engine, raw_wasm: &[u8]) -> Result<Module, DetError> {
        let instrumented = export_mutable_globals(raw_wasm)?;
        let module = Module::new(engine, &instrumented)
            .map_err(|e| DetError::Runtime(format!("Module::new failed: {e}")))?;
        unregister_instrumented_module(&module);
        Ok(module)
    }

    /// Runs load-time Wasm bytecode branch-edge coverage instrumentation and compiles `raw_wasm`.
    ///
    /// Returns `(compiled_module, total_instrumented_edges)`.
    pub fn compile_with_coverage(
        engine: &Engine,
        raw_wasm: &[u8],
    ) -> Result<(Module, u32), DetError> {
        let (module, total_edges, _) = Self::compile_with_coverage_and_map(engine, raw_wasm)?;
        Ok((module, total_edges))
    }

    /// Runs load-time Wasm bytecode coverage/CmpLog instrumentation and returns the compiled
    /// module, total edge count, and exact [`InstrumentationMap`] for DWARF symbolization.
    pub fn compile_with_coverage_and_map(
        engine: &Engine,
        raw_wasm: &[u8],
    ) -> Result<(Module, u32, Arc<InstrumentationMap>), DetError> {
        let res = instrument_edge_coverage(raw_wasm)?;
        let module = Module::new(engine, &res.wasm)
            .map_err(|e| DetError::Runtime(format!("Module::new failed: {e}")))?;
        register_instrumented_module(&module);
        Ok((module, res.total_edges, Arc::new(res.map)))
    }

    /// Takes the [`HostOutbox`] emitted by the most recent `init` call, if any.
    pub fn take_init_outbox(&mut self) -> Option<HostOutbox> {
        self.last_init_outbox.take()
    }

    /// Explicitly marks whether this actor runs coverage-instrumented bytecode.
    pub fn set_instrumented(&mut self, instrumented: bool) {
        self.is_instrumented = instrumented;
        self.store.data_mut().is_instrumented = instrumented;
    }

    /// Attaches an [`InstrumentationMap`] so captured trap/assertion backtraces remap cleanly to
    /// original uninstrumented `func_index` and `module_offset` coordinates.
    pub fn set_instrumentation_map(&mut self, map: Arc<InstrumentationMap>) {
        self.store.data_mut().inst_map = Some(Arc::clone(&map));
        self.inst_map = Some(map);
    }

    /// Pre-links all deterministic actor host imports into a reusable [`InstancePre`].
    ///
    /// Hoisting `InstancePre` eliminates per-crash and per-run `Linker` setup overhead.
    pub fn precompile(
        engine: &Engine,
        module: &Module,
    ) -> Result<InstancePre<ActorHostState>, DetError> {
        let linker = Self::build_linker(engine)?;
        linker
            .instantiate_pre(module)
            .map_err(|e| DetError::Runtime(format!("instantiate_pre failed: {e}")))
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
        let instance_pre = Self::precompile(&engine, &module)?;
        Self::new_with_pre(
            engine,
            module,
            instance_pre,
            node_id,
            incarnation,
            rng,
            max_memory_bytes,
        )
    }

    /// Instantiates a fresh deterministic Wasm actor from an already-hoisted [`InstancePre`].
    pub fn new_with_pre(
        engine: Engine,
        module: Module,
        instance_pre: InstancePre<ActorHostState>,
        node_id: NodeId,
        incarnation: IncarnationId,
        rng: DetRng,
        max_memory_bytes: usize,
    ) -> Result<Self, DetError> {
        let is_instrumented = is_instrumented_module(&module);
        Self::new_with_pre_instrumented(
            engine,
            module,
            instance_pre,
            node_id,
            incarnation,
            rng,
            max_memory_bytes,
            is_instrumented,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn new_with_pre_instrumented(
        engine: Engine,
        module: Module,
        instance_pre: InstancePre<ActorHostState>,
        node_id: NodeId,
        incarnation: IncarnationId,
        rng: DetRng,
        max_memory_bytes: usize,
        is_instrumented: bool,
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
        ) = Self::instantiate_fresh(
            &engine,
            &module,
            &instance_pre,
            node_id,
            rng,
            max_memory_bytes,
            None,
            SimTimeNs::ZERO,
            0,
            is_instrumented,
        )?;
        let initial_len = tracked.active_len();
        let current_tree = PageTree::empty(initial_len);

        Ok(Self {
            engine,
            module,
            instance_pre,
            node_id,
            incarnation,
            store,
            instance,
            memory,
            tracked,
            region_pool: None,
            current_tree,
            mutable_globals,
            funcref_tables,
            func_by_idx,
            idx_by_raw,
            quiescent: true,
            max_memory_bytes,
            last_num_nodes: 0,
            last_bug_mode: 0,
            is_instrumented,
            inst_map: None,
            last_init_outbox: None,
        })
    }

    fn build_linker(engine: &Engine) -> Result<Linker<ActorHostState>, DetError> {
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
                "clock_realtime_ns",
                |caller: Caller<'_, ActorHostState>| -> i64 {
                    caller
                        .data()
                        .realtime_ns
                        .clamp(i128::from(i64::MIN), i128::from(i64::MAX))
                        as i64
                },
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
                    let id = read_guest_str(&mut caller, ptr, len);
                    if cond == 0 {
                        let need_bt = caller.data().outbox.trap_frames.is_empty();
                        let frames = if need_bt {
                            let bt = WasmBacktrace::force_capture(&caller);
                            Some(extract_backtrace_frames(
                                &bt,
                                caller.data().inst_map.as_deref(),
                            ))
                        } else {
                            None
                        };
                        let outbox = &mut caller.data_mut().outbox;
                        outbox.always_violations.push(id);
                        if let Some(frames) = frames
                            && outbox.trap_frames.is_empty()
                        {
                            outbox.trap_frames = frames;
                        }
                    } else {
                        caller.data_mut().outbox.always_passes.push(id);
                    }
                },
            )
            .map_err(|e| DetError::Runtime(e.to_string()))?;

        linker
            .func_wrap(
                "env",
                "det_sometimes",
                move |mut caller: Caller<'_, ActorHostState>, ptr: i32, len: i32, cond: i32| {
                    let id = read_guest_str(&mut caller, ptr, len);
                    if cond != 0 {
                        caller.data_mut().outbox.sometimes_hits.push(id);
                    } else {
                        caller.data_mut().outbox.sometimes_misses.push(id);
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
                    let need_bt = caller.data().outbox.trap_frames.is_empty();
                    let frames = if need_bt {
                        let bt = WasmBacktrace::force_capture(&caller);
                        Some(extract_backtrace_frames(
                            &bt,
                            caller.data().inst_map.as_deref(),
                        ))
                    } else {
                        None
                    };
                    let outbox = &mut caller.data_mut().outbox;
                    outbox.unreachable_hits.push(id);
                    if let Some(frames) = frames
                        && outbox.trap_frames.is_empty()
                    {
                        outbox.trap_frames = frames;
                    }
                },
            )
            .map_err(|e| DetError::Runtime(e.to_string()))?;

        linker
            .func_wrap(
                "env",
                "det_buggify",
                move |mut caller: Caller<'_, ActorHostState>,
                      ptr: i32,
                      len: i32,
                      ppm: i32|
                      -> i32 {
                    let p = ppm.clamp(0, 1_000_000) as u32;
                    if p == 0 {
                        return 0;
                    }
                    let fired = p >= 1_000_000 || caller.data_mut().fault_rng.chance_ppm(p);
                    if fired && len > 0 {
                        let site = read_guest_str(&mut caller, ptr, len);
                        if !site.is_empty() {
                            caller
                                .data_mut()
                                .outbox
                                .sometimes_hits
                                .push(format!("buggify:{site}"));
                        }
                    }
                    i32::from(fired)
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
                    let raw = cur_loc as u32;
                    let is_br_table = (raw & COV_BR_TABLE_FLAG) != 0;
                    let cur = raw & !COV_BR_TABLE_FLAG;
                    let st = caller.data_mut();
                    // AFL++ edge-pair hashing: `(prev_loc >> 1) ^ cur_loc`.
                    let edge = (st.cov_prev_loc >> 1) ^ cur;
                    st.cov_prev_loc = cur;
                    if st.outbox.cov_edges.len() < MAX_STEP_COV_EDGES {
                        st.outbox.cov_edges.push(edge);
                    }
                    // Refund exact injected instruction count (10 for BrTable arm probe, 2 otherwise).
                    let refund = if is_br_table { 10u64 } else { 2u64 };
                    refund_probe_fuel(&mut caller, refund);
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
                    let unary = (raw_id & 0x4000_0000) != 0;
                    let clean_site = raw_id & 0x3FFF_FFFF;
                    // Sign-extend signed i32 operands to preserve negative values in CmpLog.
                    let (lhs_u64, rhs_u64) = if unsigned {
                        (u64::from(lhs as u32), u64::from(rhs as u32))
                    } else {
                        (i64::from(lhs) as u64, i64::from(rhs) as u64)
                    };
                    let _ = caller
                        .data_mut()
                        .cmplog
                        .record(clean_site, lhs_u64, rhs_u64, unsigned);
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
                    let refund_ops = if unary { 6u64 } else { 7u64 };
                    refund_probe_fuel(&mut caller, refund_ops);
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
                    let unary = (raw_id & 0x4000_0000) != 0;
                    let clean_site = raw_id & 0x3FFF_FFFF;
                    let _ = caller
                        .data_mut()
                        .cmplog
                        .record(clean_site, lhs as u64, rhs as u64, unsigned);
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
                    let refund_ops = if unary { 6u64 } else { 7u64 };
                    refund_probe_fuel(&mut caller, refund_ops);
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
                            true_count: true_count.max(0) as u32,
                            total_count: total_count.max(0) as u32,
                            maximize_true: true,
                        });
                },
            )
            .map_err(|e| DetError::Runtime(e.to_string()))?;

        linker
            .func_wrap(
                "env",
                "det_guide_bool_v2",
                move |mut caller: Caller<'_, ActorHostState>,
                      ptr: i32,
                      len: i32,
                      maximize_true: i32,
                      true_count: i32,
                      total_count: i32| {
                    let id = read_guest_str(&mut caller, ptr, len);
                    caller
                        .data_mut()
                        .outbox
                        .guidance_hits
                        .push(detwasm_sim::GuidanceHit::Bool {
                            id,
                            true_count: true_count.max(0) as u32,
                            total_count: total_count.max(0) as u32,
                            maximize_true: maximize_true != 0,
                        });
                },
            )
            .map_err(|e| DetError::Runtime(e.to_string()))?;

        Ok(linker)
    }

    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    fn instantiate_fresh(
        engine: &Engine,
        module: &Module,
        instance_pre: &InstancePre<ActorHostState>,
        node_id: NodeId,
        rng: DetRng,
        max_memory_bytes: usize,
        inst_map: Option<Arc<InstrumentationMap>>,
        initial_now: SimTimeNs,
        initial_realtime_ns: i128,
        is_instrumented: bool,
    ) -> Result<
        (
            Store<ActorHostState>,
            Instance,
            Memory,
            PooledRegionHandle,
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

        let rng_snap = rng.snapshot();
        let mut frng_h = blake3::Hasher::new();
        frng_h.update(b"detwasm-actor-fault-rng-v1");
        frng_h.update(&rng_snap.seed);
        frng_h.update(&rng_snap.word_pos.to_le_bytes());
        frng_h.update(&node_id.0.to_le_bytes());
        let frng_digest = frng_h.finalize();
        let mut frng_seed_bytes = [0u8; 8];
        frng_seed_bytes.copy_from_slice(&frng_digest.as_bytes()[0..8]);
        let fault_rng =
            detwasm_types::Seed64(u64::from_le_bytes(frng_seed_bytes)).derive_fault_rng();
        let host_state = ActorHostState {
            node_id,
            now: initial_now,
            realtime_ns: initial_realtime_ns,
            rng,
            fault_rng,
            outbox: HostOutbox::default(),
            cmplog: CmpLogRing::new(),
            cov_prev_loc: 0,
            step_fuel_budget: DEFAULT_START_FUEL,
            is_instrumented,
            last_probe_fuel: DEFAULT_START_FUEL,
            step_fuel_refunded: 0,
            step_fuel_refund_capped: false,
            inst_map,
            limits,
        };

        let mut store = Store::new(engine, host_state);
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(DEFAULT_START_FUEL)
            .map_err(|e| DetError::Runtime(format!("set_fuel failed: {e}")))?;

        // Install the per-store Unix write-fault handler BEFORE `instance_pre.instantiate` so any
        // module `start` function that writes or grows linear memory is handled cleanly.
        let sig_region_slots = Arc::new(memory::SignalRegionSlots::new());
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        fn install_write_fault_handler<F>(store: &mut Store<ActorHostState>, on_fault: F)
        where
            F: Fn(usize) -> bool + Send + Sync + 'static,
        {
            // SAFETY: `on_fault` only invokes async-signal-safe `TrackedRegion::handle_write_fault`.
            unsafe {
                store.set_signal_handler(move |signum, siginfo, _ucontext| {
                    if siginfo.is_null() {
                        return false;
                    }
                    // POSIX `si_code` values for invalid permissions on mapped memory
                    // (not exported uniformly across all `libc` target versions).
                    #[cfg(target_os = "linux")]
                    const POSIX_SEGV_ACCERR: libc::c_int = 2;
                    #[cfg(target_os = "linux")]
                    let is_write_sig =
                        signum == libc::SIGSEGV && (*siginfo).si_code == POSIX_SEGV_ACCERR;
                    // On macOS, Wasmtime's Mach exception handler synthesizes `siginfo_t` with
                    // `si_code == 0` when translating `EXC_BAD_ACCESS` to `SIGBUS`/`SIGSEGV`, so
                    // rely on `TrackedRegion::handle_write_fault`'s strict `[base, base+active_len)`
                    // range check rather than filtering on `si_code`.
                    #[cfg(target_os = "macos")]
                    let is_write_sig = signum == libc::SIGBUS || signum == libc::SIGSEGV;

                    if !is_write_sig {
                        return false;
                    }
                    let fault_addr = (*siginfo).si_addr() as usize;
                    on_fault(fault_addr)
                });
            }
        }

        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let slots_for_sig = Arc::clone(&sig_region_slots);
            install_write_fault_handler(&mut store, move |fault_addr| unsafe {
                slots_for_sig.handle_write_fault(fault_addr)
            });
        }

        let regions_guard = memory::CreatedRegionsGuard::enter(Some(Arc::clone(&sig_region_slots)));
        let inst_res = instance_pre.instantiate(&mut store);
        let regions = regions_guard.take_pooled_regions();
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
        // Ensure the signal handler binds to the exact exported `memory` if a module exceeded slot capacity.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if !sig_region_slots.contains_base(mem_ptr) {
            let region_for_sig = Arc::clone(tracked.arc());
            install_write_fault_handler(&mut store, move |fault_addr| unsafe {
                region_for_sig.handle_write_fault(fault_addr)
            });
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
                    if !matches!(tty.element().heap_type(), wasmtime::HeapType::Func) {
                        return Err(DetError::Runtime(format!(
                            "unsupported non-funcref table `{}` ({:?}) cannot be snapshotted",
                            exp.name(),
                            tty.element().heap_type()
                        )));
                    }
                    if let Some(t) = instance.get_table(&mut store, exp.name()) {
                        tables_map.insert(exp.name().to_string(), t);
                    }
                }
                wasmtime::ExternType::Func(_) => {
                    if let Some(suffix) = exp.name().strip_prefix(DETWASM_FUNC_EXPORT_PREFIX)
                        && let Ok(f_idx) = suffix.parse::<u32>()
                        && let Some(f) = instance.get_func(&mut store, exp.name())
                    {
                        // INVARIANT: `Func::to_raw` is valid strictly within the lifetime of this
                        // `Store`; `idx_by_raw` is never serialized or compared across stores and
                        // is rebuilt from scratch on every `instantiate_fresh`.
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
        self.tracked.arc()
    }

    /// Returns `true` if the most recent step's probe fuel refund hit [`MAX_STEP_FUEL_REFUND`]
    /// (or `step_fuel_budget * 10`), signaling loss of strict fuel parity with uninstrumented replay.
    pub fn step_fuel_refund_capped(&self) -> bool {
        self.store.data().step_fuel_refund_capped
    }

    /// Attaches a [`TrackedRegionPool`] so this node recycles its linear memory on drop/restart.
    pub fn set_region_pool(&mut self, pool: Arc<TrackedRegionPool>) {
        self.region_pool = Some(Arc::clone(&pool));
        self.tracked.set_pool(pool);
    }

    /// Returns the actor's bounded 4,096-slot CmpLog operand ring buffer.
    pub fn cmplog_ring(&self) -> &CmpLogRing {
        &self.store.data().cmplog
    }

    /// Returns mutable access to the actor's CmpLog operand ring buffer.
    pub fn cmplog_ring_mut(&mut self) -> &mut CmpLogRing {
        &mut self.store.data_mut().cmplog
    }

    /// Drains all recorded CmpLog entries in chronological order and clears the ring.
    pub fn drain_cmplog(&mut self) -> Vec<CmpLogEntry> {
        let entries = self.store.data().cmplog.entries();
        self.store.data_mut().cmplog.clear();
        entries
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

    /// Invokes a zero-argument exported `() -> i32` function with the given exact fuel budget.
    pub fn call_exported_i32(&mut self, name: &str, fuel: u64) -> Result<i32, DetError> {
        {
            let st = self.store.data_mut();
            st.step_fuel_budget = fuel;
            st.last_probe_fuel = fuel;
            st.step_fuel_refunded = 0;
            st.step_fuel_refund_capped = false;
        }
        self.store
            .set_fuel(fuel)
            .map_err(|e| DetError::Runtime(e.to_string()))?;
        let f = self
            .instance
            .get_typed_func::<(), i32>(&mut self.store, name)
            .map_err(|e| DetError::Runtime(e.to_string()))?;
        f.call(&mut self.store, ())
            .map_err(|e| DetError::Runtime(e.to_string()))
    }

    /// Invokes an exported `(i32) -> i32` function with the given exact fuel budget.
    pub fn call_exported_i32_arg(
        &mut self,
        name: &str,
        arg: i32,
        fuel: u64,
    ) -> Result<i32, DetError> {
        {
            let st = self.store.data_mut();
            st.step_fuel_budget = fuel;
            st.last_probe_fuel = fuel;
            st.step_fuel_refunded = 0;
            st.step_fuel_refund_capped = false;
        }
        self.store
            .set_fuel(fuel)
            .map_err(|e| DetError::Runtime(e.to_string()))?;
        let f = self
            .instance
            .get_typed_func::<i32, i32>(&mut self.store, name)
            .map_err(|e| DetError::Runtime(e.to_string()))?;
        f.call(&mut self.store, arg)
            .map_err(|e| DetError::Runtime(e.to_string()))
    }

    /// Invokes a zero-argument exported `() -> ()` function with the given exact fuel budget.
    pub fn call_exported_void(&mut self, name: &str, fuel: u64) -> Result<(), DetError> {
        {
            let st = self.store.data_mut();
            st.step_fuel_budget = fuel;
            st.last_probe_fuel = fuel;
            st.step_fuel_refunded = 0;
            st.step_fuel_refund_capped = false;
        }
        self.store
            .set_fuel(fuel)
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
        if fuel == 0 {
            self.store.data_mut().step_fuel_refund_capped = false;
            return Ok((
                StepOutcome::FuelExhausted { consumed_fuel: 0 },
                HostOutbox::default(),
            ));
        }
        // Grant exact requested fuel with zero overshoot headroom; probes refund their own cost.
        self.quiescent = false;
        self.store.data_mut().now = now;
        self.store.data_mut().outbox = HostOutbox::default();
        self.store.data_mut().cmplog.reset_step();
        {
            let st = self.store.data_mut();
            st.step_fuel_budget = fuel;
            st.last_probe_fuel = fuel;
            st.step_fuel_refunded = 0;
            st.step_fuel_refund_capped = false;
        }
        self.store
            .set_fuel(fuel)
            .map_err(|e| DetError::Runtime(format!("set_fuel failed: {e}")))?;

        let call_res = f(&mut self.store, &self.instance);
        let mut outbox = std::mem::take(&mut self.store.data_mut().outbox);
        self.quiescent = true;

        match call_res {
            Ok(()) => {
                let rem = self.store.get_fuel().unwrap_or(0);
                let consumed = fuel.saturating_sub(rem);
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
                // diagnostic/coverage/CmpLog signals and real Wasm backtrace frames.
                let _ = self.store.set_fuel(0);
                outbox.sent_msgs.clear();
                outbox.commits.clear();
                let mut trap_frames = Vec::new();
                if let Some(bt) = err.downcast_ref::<WasmBacktrace>() {
                    trap_frames = extract_backtrace_frames(bt, self.inst_map.as_deref());
                    // Preserve earlier `det_always`/`det_unreachable` frames in `outbox.trap_frames`
                    // if already captured; `StepOutcome::Trapped.trap_frames` carries the trap's own frames.
                    if outbox.trap_frames.is_empty() {
                        outbox.trap_frames = trap_frames.clone();
                    }
                }
                let reason = classify_trap(&err);
                let outcome = if matches!(reason, TrapReason::OutOfFuel) {
                    StepOutcome::FuelExhausted {
                        consumed_fuel: fuel,
                    }
                } else {
                    StepOutcome::Trapped {
                        reason,
                        consumed_fuel: fuel,
                        trap_frames,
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
            if ts.slots.len() != ts.size as usize {
                return Err(DetError::Snapshot(format!(
                    "table `{name}` snapshot length mismatch: slots={} size={}",
                    ts.slots.len(),
                    ts.size
                )));
            }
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

fn extract_backtrace_frames(
    bt: &WasmBacktrace,
    inst_map: Option<&InstrumentationMap>,
) -> Vec<WasmTrapFrame> {
    bt.frames()
        .iter()
        .map(|frame| {
            let mut tf = WasmTrapFrame {
                func_index: frame.func_index(),
                module_offset: frame.module_offset().map(|off| off as u64),
                func_name: frame.func_name().map(str::to_string),
            };
            if let Some(map) = inst_map {
                map.remap_frame(&mut tf);
            }
            tf
        })
        .collect()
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
        let now = self.store.data().now;
        let nid = self.node_id.0 as i32;
        let (outcome, outbox) = self.run_step(now, DEFAULT_START_FUEL, |store, inst| {
            // Host-driven recovery hook: clear any stale BORROWED StateCell left by a prior trap
            // before calling `init` (safe because no guest callback frame is on the Wasm stack).
            if let Ok(reset_fn) =
                inst.get_typed_func::<(), ()>(&mut *store, "__detwasm_reset_after_trap")
            {
                reset_fn.call(&mut *store, ())?;
            }
            let f = inst.get_typed_func::<(i32, i32, i32), ()>(&mut *store, "init")?;
            f.call(&mut *store, (nid, num_nodes as i32, bug_mode))
        })?;
        self.last_init_outbox = Some(outbox);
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
        // Preserve virtual clock across reboot while wiping volatile guest memory/globals/tables.
        let preserved_now = self.store.data().now;
        let preserved_realtime_ns = self.store.data().realtime_ns;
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
            &self.instance_pre,
            self.node_id,
            new_rng,
            self.max_memory_bytes,
            self.inst_map.clone(),
            preserved_now,
            preserved_realtime_ns,
            self.is_instrumented,
        )?;
        self.store = store;
        self.instance = instance;
        self.memory = memory;
        self.tracked = tracked;
        if let Some(pool) = &self.region_pool {
            self.tracked.set_pool(Arc::clone(pool));
        }
        self.mutable_globals = mutable_globals;
        self.funcref_tables = funcref_tables;
        self.func_by_idx = func_by_idx;
        self.idx_by_raw = idx_by_raw;

        self.current_tree = PageTree::empty(self.tracked.active_len());
        self.incarnation = next_inc;
        self.last_init_outbox = None;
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
        // SAFETY: `&mut self` guarantees exclusive quiescent access to the Wasm store.
        let (new_tree, dirty_4k) =
            unsafe { self.tracked.snapshot_into_tree(&self.current_tree) }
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
        if snap.node_id != self.node_id {
            return Err(DetError::Snapshot(format!(
                "snapshot node_id mismatch: expected {:?}, got {:?}",
                self.node_id, snap.node_id
            )));
        }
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
            let preserved_now = self.store.data().now;
            let preserved_realtime_ns = self.store.data().realtime_ns;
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
                &self.instance_pre,
                self.node_id,
                rng,
                self.max_memory_bytes,
                self.inst_map.clone(),
                preserved_now,
                preserved_realtime_ns,
                self.is_instrumented,
            )?;
            self.store = store;
            self.instance = instance;
            self.memory = memory;
            self.tracked = tracked;
            if let Some(pool) = &self.region_pool {
                self.tracked.set_pool(Arc::clone(pool));
            }
            self.mutable_globals = mutable_globals;
            self.funcref_tables = funcref_tables;
            self.func_by_idx = func_by_idx;
            self.idx_by_raw = idx_by_raw;
            if self.tracked.active_len() > snap.memory.byte_len {
                return Err(DetError::Snapshot(format!(
                    "re-instantiated start function grew memory to {} bytes, exceeding snapshot size {}",
                    self.tracked.active_len(),
                    snap.memory.byte_len
                )));
            }
            if self.any_table_exceeds(&snap.tables) {
                return Err(DetError::Snapshot(
                    "re-instantiated start function grew table past snapshot size".into(),
                ));
            }
            if self.tracked.active_len() < snap.memory.byte_len {
                let delta_bytes = snap.memory.byte_len - self.tracked.active_len();
                if !delta_bytes.is_multiple_of(65536) {
                    return Err(DetError::Snapshot(format!(
                        "snapshot memory growth delta ({delta_bytes} bytes) is not 64 KiB Wasm-page aligned"
                    )));
                }
                let delta_pages = (delta_bytes / 65536) as u64;
                self.memory
                    .grow(&mut self.store, delta_pages)
                    .map_err(|e| DetError::Snapshot(format!("re-instantiate memory.grow: {e}")))?;
            }
            let empty_tree = PageTree::empty(self.tracked.active_len());
            // SAFETY: `&mut self` guarantees exclusive quiescent access to the Wasm store.
            unsafe { self.tracked.restore_in_place(&empty_tree, &snap.memory) }
                .map_err(|e| DetError::Snapshot(format!("re-instantiate restore: {e}")))?
        } else {
            if self.tracked.active_len() < snap.memory.byte_len {
                let delta_bytes = snap.memory.byte_len - self.tracked.active_len();
                if !delta_bytes.is_multiple_of(65536) {
                    return Err(DetError::Snapshot(format!(
                        "snapshot memory growth delta ({delta_bytes} bytes) is not 64 KiB Wasm-page aligned"
                    )));
                }
                let delta_pages = (delta_bytes / 65536) as u64;
                self.memory
                    .grow(&mut self.store, delta_pages)
                    .map_err(|e| DetError::Snapshot(format!("restore memory.grow: {e}")))?;
            }
            // SAFETY: `&mut self` guarantees exclusive quiescent access to the Wasm store.
            unsafe {
                self.tracked
                    .restore_in_place(&self.current_tree, &snap.memory)
            }
            .map_err(|e| DetError::Snapshot(format!("restore_in_place: {e}")))?
        };

        self.current_tree = snap.memory.clone();
        self.incarnation = snap.incarnation;
        self.last_init_outbox = None;
        self.store.data_mut().rng = DetRng::restore(&snap.rng);
        self.store.data_mut().cmplog.clear();
        // Reset cov_prev_loc identically across in-place and re-instantiated restores
        // (`SimCluster::restore` subsequently restores the saved edge cursor if tracked).
        self.store.data_mut().cov_prev_loc = 0;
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

    fn set_node_realtime_ns(&mut self, realtime_ns: i128) {
        self.store.data_mut().realtime_ns = realtime_ns;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DetEngineOptions, build_deterministic_engine};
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

    #[test]
    fn cmplog_ring_enforces_per_pc_saturation_cap_and_4096_slot_bound() {
        let wat = r#"
            (module
              (memory (export "memory") 1)
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick")
                (local $i i32)
                (local.set $i (i32.const 0))
                (loop $l
                  (local.set $i (i32.add (local.get $i) (i32.const 1)))
                  (br_if $l (i32.lt_u (local.get $i) (i32.const 200)))
                )
              )
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 0))
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let (module, _) = WasmActorNode::compile_with_coverage(&engine, &wasm).unwrap();
        let pre = WasmActorNode::precompile(&engine, &module).unwrap();
        let rng = detwasm_types::Seed64(99).derive_node_rng(NodeId(0), IncarnationId(0));
        let mut node = WasmActorNode::new_with_pre(
            engine,
            module,
            pre,
            NodeId(0),
            IncarnationId(0),
            rng,
            4 << 20,
        )
        .unwrap();

        let (outcome, _) = node.call_tick(SimTimeNs::from_ms(1), 100_000).unwrap();
        assert!(matches!(outcome, StepOutcome::Completed { .. }));
        assert_eq!(node.cmplog_ring().len(), CMPLOG_PER_PC_CAP as usize);
        assert_eq!(
            node.cmplog_ring().saturated_drops(),
            200 - u64::from(CMPLOG_PER_PC_CAP)
        );

        // Run 80 ticks (80 * 64 = 5,120 > 4,096) and verify ring never exceeds 4,096 slots.
        for t in 2..=81u64 {
            let (out, _) = node.call_tick(SimTimeNs::from_ms(t), 100_000).unwrap();
            assert!(matches!(out, StepOutcome::Completed { .. }));
        }
        assert_eq!(node.cmplog_ring().len(), CMPLOG_RING_CAPACITY);
        assert_eq!(node.cmplog_ring().entries().len(), CMPLOG_RING_CAPACITY);
    }

    #[test]
    fn trap_and_always_violation_capture_real_wasm_backtrace_frames() {
        let wat = r#"
            (module
              (import "env" "det_always" (func $always (param i32 i32 i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "invariant_x")
              (func $helper_trap
                (unreachable)
              )
              (func $helper_always
                (call $always (i32.const 0) (i32.const 11) (i32.const 0))
              )
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick")
                (call $helper_trap)
              )
              (func (export "on_message") (param i32 i32 i32 i32 i32)
                (call $helper_always)
              )
              (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 0))
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let module = Module::new(&engine, &wasm).unwrap();
        let pre = WasmActorNode::precompile(&engine, &module).unwrap();
        let rng = detwasm_types::Seed64(5).derive_node_rng(NodeId(0), IncarnationId(0));
        let mut node = WasmActorNode::new_with_pre(
            engine,
            module,
            pre,
            NodeId(0),
            IncarnationId(0),
            rng,
            4 << 20,
        )
        .unwrap();

        let (trap_out, _trap_box) = node.call_tick(SimTimeNs::from_ms(1), 100_000).unwrap();
        let StepOutcome::Trapped {
            reason,
            trap_frames,
            ..
        } = trap_out
        else {
            panic!("expected StepOutcome::Trapped, got {trap_out:?}");
        };
        assert_eq!(reason, TrapReason::UnreachableCode);
        assert!(
            !trap_frames.is_empty(),
            "guest trap must capture real WasmTrapFrame backtrace directly in StepOutcome::Trapped"
        );
        assert!(
            trap_frames.iter().any(|f| f.module_offset.is_some()),
            "captured trap frame must carry a real module_offset PC: {:?}",
            trap_frames
        );

        let dummy_msg = NetMessage {
            src: NodeId(0),
            dst: NodeId(0),
            msg_type: 1,
            term: 1,
            key: 0,
            val: 0,
        };
        let (msg_out, msg_box) = node
            .call_msg(SimTimeNs::from_ms(2), &dummy_msg, 100_000)
            .unwrap();
        assert!(matches!(msg_out, StepOutcome::Completed { .. }));
        assert_eq!(msg_box.always_violations, vec!["invariant_x".to_string()]);
        assert!(
            !msg_box.trap_frames.is_empty(),
            "guest always! failure must capture live WasmBacktrace frames"
        );
    }

    #[test]
    fn det_guide_bool_v2_preserves_directionality_without_inverting_counts() {
        let wat_src = r#"
            (module
              (import "env" "det_guide_bool_v2" (func $guide_v2 (param i32 i32 i32 i32 i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "always_some_alive")
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick")
                ;; maximize_true = 0 (false), true_count = 1, total_count = 4
                (call $guide_v2 (i32.const 0) (i32.const 17) (i32.const 0) (i32.const 1) (i32.const 4))
              )
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 1))
            )
        "#;
        let wasm = wat::parse_str(wat_src).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let module = Module::new(&engine, &wasm).unwrap();
        let pre = WasmActorNode::precompile(&engine, &module).unwrap();
        let rng = detwasm_types::Seed64(77).derive_node_rng(NodeId(0), IncarnationId(0));
        let mut node = WasmActorNode::new_with_pre(
            engine,
            module,
            pre,
            NodeId(0),
            IncarnationId(0),
            rng,
            4 << 20,
        )
        .unwrap();

        let (out, outbox) = node.call_tick(SimTimeNs::from_ms(1), 100_000).unwrap();
        assert!(matches!(out, StepOutcome::Completed { .. }));
        assert_eq!(outbox.guidance_hits.len(), 1);
        assert_eq!(
            outbox.guidance_hits[0],
            detwasm_sim::GuidanceHit::Bool {
                id: "always_some_alive".to_string(),
                true_count: 1,
                total_count: 4,
                maximize_true: false,
            }
        );
        assert_eq!(outbox.guidance_hits[0].score(), 750_000);
    }

    #[test]
    fn sansio_wit_contract_parses_and_enforces_directed_bool_and_structured_msg() {
        let mut resolve = wit_parser::Resolve::default();
        let pkg_id = resolve
            .push_str("detwasm-sim.wit", detwasm_sansio::WIT_CONTRACT)
            .expect("detwasm-sansio/wit/detwasm-sim.wit must parse cleanly with wit-parser");
        let pkg = &resolve.packages[pkg_id];
        assert_eq!(pkg.name.namespace, "detwasm");
        assert_eq!(pkg.name.name, "sim");
        assert_eq!(
            pkg.name.version.as_ref().map(|v| v.to_string()),
            Some("0.4.0".to_string())
        );

        let world_id = *pkg
            .worlds
            .get("detwasm-actor")
            .expect("world detwasm-actor must exist");
        let world = &resolve.worlds[world_id];
        assert!(!world.imports.is_empty() && !world.exports.is_empty());

        let types_id = *pkg
            .interfaces
            .get("types")
            .expect("interface types must exist");
        let types_iface = &resolve.interfaces[types_id];

        let net_msg_id = *types_iface
            .types
            .get("net-msg")
            .expect("record net-msg must exist");
        let wit_parser::TypeDefKind::Record(net_msg_rec) = &resolve.types[net_msg_id].kind else {
            panic!("net-msg must be a record");
        };
        let net_msg_fields: Vec<&str> =
            net_msg_rec.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            net_msg_fields,
            vec!["src", "msg-type", "term", "key", "val", "payload"]
        );

        let delta_id = *types_iface
            .types
            .get("assertion-delta")
            .expect("record assertion-delta must exist");
        let wit_parser::TypeDefKind::Record(delta_rec) = &resolve.types[delta_id].kind else {
            panic!("assertion-delta must be a record");
        };
        let delta_fields: Vec<&str> = delta_rec.fields.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(delta_fields, vec!["true-inc", "false-inc", "maximize-true"]);

        let host_id = *pkg
            .interfaces
            .get("host")
            .expect("interface host must exist");
        let host_iface = &resolve.interfaces[host_id];
        let guide_bool_fn = host_iface
            .functions
            .get("det-guide-bool")
            .expect("host::det-guide-bool must exist");
        let param_names: Vec<&str> = guide_bool_fn
            .params
            .iter()
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(param_names, vec!["id", "delta"]);

        let disk_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../detwasm-sansio/wit/detwasm-sim.wit");
        let on_disk = std::fs::read_to_string(&disk_path).expect("wit file must exist on disk");
        assert_eq!(on_disk, detwasm_sansio::WIT_CONTRACT);
    }

    #[test]
    fn instrumented_trap_backtrace_remaps_to_original_func_index_and_module_offset() {
        let wat = r#"
            (module
              (import "env" "det_always" (func $always (param i32 i32 i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "inv")
              (func $helper_trap
                (if (i32.eq (i32.const 1) (i32.const 1))
                  (then (unreachable))
                )
              )
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick")
                (call $helper_trap)
              )
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 0))
            )
        "#;
        let raw_wasm = wat::parse_str(wat).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();

        // Capture reference frames from uninstrumented Wasm.
        let raw_mod = Module::new(&engine, &raw_wasm).unwrap();
        let mut raw_node = WasmActorNode::new(
            engine.clone(),
            raw_mod,
            NodeId(0),
            IncarnationId(0),
            Seed64(1).derive_node_rng(NodeId(0), IncarnationId(0)),
            4 << 20,
        )
        .unwrap();
        let (
            StepOutcome::Trapped {
                trap_frames: raw_frames,
                ..
            },
            _,
        ) = raw_node.call_tick(SimTimeNs::ZERO, 100_000).unwrap()
        else {
            panic!("expected trap on raw node");
        };

        // Capture remapped frames from coverage+CmpLog instrumented Wasm via WasmActorBlueprint.
        let bp =
            WasmActorBlueprint::compile(&raw_wasm, &DetEngineOptions::default(), true).unwrap();
        let mut inst_node = bp
            .instantiate_node(
                NodeId(0),
                IncarnationId(0),
                Seed64(1).derive_node_rng(NodeId(0), IncarnationId(0)),
                4 << 20,
            )
            .unwrap();
        let (
            StepOutcome::Trapped {
                trap_frames: inst_frames,
                ..
            },
            _,
        ) = inst_node.call_tick(SimTimeNs::ZERO, 100_000).unwrap()
        else {
            panic!("expected trap on instrumented node");
        };

        assert_eq!(inst_frames.len(), raw_frames.len());
        for (inst_f, raw_f) in inst_frames.iter().zip(raw_frames.iter()) {
            assert_eq!(inst_f.func_index, raw_f.func_index, "func_index must remap");
            assert_eq!(
                inst_f.module_offset, raw_f.module_offset,
                "module_offset must remap exactly back to uninstrumented Wasm"
            );
        }
    }

    #[test]
    fn br_table_instrumentation_and_tight_fuel_headroom_preserve_exact_fuel() {
        let wat = r#"
            (module
              (memory (export "memory") 1)
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick"))
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param $k i32) (param $v i32) (result i32)
                (block $d
                  (block $b2
                    (block $b1
                      (block $b0
                        (local.get $v)
                        (br_table $b0 $b1 $b2 $d)
                      )
                      (return (i32.const 10))
                    )
                    (return (i32.const 20))
                  )
                  (return (i32.const 30))
                )
                (i32.const 99)
              )
            )
        "#;
        let raw_wasm = wat::parse_str(wat).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let raw_mod = Module::new(&engine, &raw_wasm).unwrap();
        let (inst_mod, _, map) =
            WasmActorNode::compile_with_coverage_and_map(&engine, &raw_wasm).unwrap();

        let mut raw_node = WasmActorNode::new(
            engine.clone(),
            raw_mod,
            NodeId(0),
            IncarnationId(0),
            Seed64(9).derive_node_rng(NodeId(0), IncarnationId(0)),
            1 << 20,
        )
        .unwrap();
        let mut inst_node = WasmActorNode::new(
            engine,
            inst_mod,
            NodeId(0),
            IncarnationId(0),
            Seed64(9).derive_node_rng(NodeId(0), IncarnationId(0)),
            1 << 20,
        )
        .unwrap();
        inst_node.set_instrumentation_map(map);

        for arm in 0..=3i32 {
            let (
                StepOutcome::Completed {
                    consumed_fuel: raw_fuel,
                },
                _,
            ) = raw_node
                .call_client_write(SimTimeNs(1), 0, arm, 10_000)
                .unwrap()
            else {
                panic!("raw br_table failed");
            };
            // Run instrumented node with standard budget and verify 10-fuel BrTable refund yields exact raw_fuel.
            let (
                StepOutcome::Completed {
                    consumed_fuel: inst_fuel,
                },
                _,
            ) = inst_node
                .call_client_write(SimTimeNs(1), 0, arm, 10_000)
                .unwrap()
            else {
                panic!("instrumented br_table failed for arm={arm}");
            };
            assert_eq!(inst_fuel, raw_fuel, "BrTable fuel mismatch for arm={arm}");
        }
    }

    #[test]
    fn simulate_crash_and_restart_wipes_volatile_linear_memory() {
        let wasm = actor_wat(r#"(i32.store (i32.const 4096) (i32.const 0x12345678))"#);
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let module = WasmActorNode::compile_instrumented(&engine, &wasm).unwrap();
        let mut node = WasmActorNode::new(
            engine,
            module,
            NodeId(0),
            IncarnationId(0),
            Seed64(7).derive_node_rng(NodeId(0), IncarnationId(0)),
            4 << 20,
        )
        .unwrap();
        node.call_init(1, 0).unwrap();
        node.call_tick(SimTimeNs::from_ms(1), 10_000).unwrap();
        assert_eq!(
            i32::from_le_bytes(node.probe_memory(4096, 4).try_into().unwrap()),
            0x12345678
        );

        node.simulate_crash_and_restart(
            IncarnationId(1),
            Seed64(7).derive_node_rng(NodeId(0), IncarnationId(1)),
        )
        .unwrap();
        assert_eq!(
            i32::from_le_bytes(node.probe_memory(4096, 4).try_into().unwrap()),
            0,
            "power-loss crash restart must wipe volatile RAM instead of copying raw memory"
        );
    }

    #[test]
    fn exact_fuel_with_trailing_probe_completes_without_false_exhaustion() {
        let wat = r#"
            (module
              (memory (export "memory") 1)
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick")
                (local $x i32)
                (local.set $x (i32.const 1))
                (local.set $x (i32.add (local.get $x) (i32.const 2)))
                (local.set $x (i32.add (local.get $x) (i32.const 3)))
                (local.set $x (i32.add (local.get $x) (i32.const 4)))
                (if (local.get $x)
                  (then
                    (i32.store (i32.const 0) (local.get $x))
                  )
                )
              )
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 0))
            )
        "#;
        let raw_wasm = wat::parse_str(wat).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let raw_mod = Module::new(&engine, &raw_wasm).unwrap();
        let (inst_mod, _) = WasmActorNode::compile_with_coverage(&engine, &raw_wasm).unwrap();

        let mut raw_node = WasmActorNode::new(
            engine.clone(),
            raw_mod,
            NodeId(0),
            IncarnationId(0),
            Seed64(11).derive_node_rng(NodeId(0), IncarnationId(0)),
            1 << 20,
        )
        .unwrap();
        let mut inst_node = WasmActorNode::new(
            engine,
            inst_mod,
            NodeId(0),
            IncarnationId(0),
            Seed64(11).derive_node_rng(NodeId(0), IncarnationId(0)),
            1 << 20,
        )
        .unwrap();

        let (
            StepOutcome::Completed {
                consumed_fuel: raw_fuel,
            },
            _,
        ) = raw_node.call_tick(SimTimeNs(1), 10_000).unwrap()
        else {
            panic!("raw tick failed");
        };
        let (outcome, _) = inst_node.call_tick(SimTimeNs(1), raw_fuel).unwrap();
        assert_eq!(
            outcome,
            StepOutcome::Completed {
                consumed_fuel: raw_fuel
            },
            "exact fuel budget on instrumented module with trailing probe must complete"
        );
        assert_eq!(
            i32::from_le_bytes(inst_node.probe_memory(0, 4).try_into().unwrap()),
            10
        );
    }

    #[test]
    fn instrumented_fuel_exhaustion_has_zero_overshoot_side_effects() {
        let wat = r#"
            (module
              (memory (export "memory") 1)
              (func $post_budget_side_effect
                (i32.store (i32.const 64) (i32.const 0x77777777))
                (unreachable)
              )
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick")
                (local $x i32)
                (local.set $x (i32.const 1))
                (local.set $x (i32.add (local.get $x) (i32.const 1)))
                (local.set $x (i32.add (local.get $x) (i32.const 1)))
                (call $post_budget_side_effect)
              )
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 0))
            )
        "#;
        let raw_wasm = wat::parse_str(wat).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let (inst_mod, _) = WasmActorNode::compile_with_coverage(&engine, &raw_wasm).unwrap();
        let mut inst_node = WasmActorNode::new(
            engine,
            inst_mod,
            NodeId(0),
            IncarnationId(0),
            Seed64(12).derive_node_rng(NodeId(0), IncarnationId(0)),
            1 << 20,
        )
        .unwrap();

        // Budget of 5 fuel must exhaust BEFORE the memory store and unreachable trap.
        let (outcome, _) = inst_node.call_tick(SimTimeNs(1), 5).unwrap();
        assert_eq!(
            outcome,
            StepOutcome::FuelExhausted { consumed_fuel: 5 },
            "must exhaust fuel instead of overshooting into unreachable trap"
        );
        assert_eq!(
            i32::from_le_bytes(inst_node.probe_memory(64, 4).try_into().unwrap()),
            0,
            "post-budget memory write must not execute on FuelExhausted"
        );
    }

    #[test]
    fn cmplog_i32_sign_extends_signed_and_zero_extends_unsigned() {
        let wat = r#"
            (module
              (memory (export "memory") 1)
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick")
                (drop (i32.lt_s (i32.const -5) (i32.const 3)))
                (drop (i32.lt_u (i32.const -5) (i32.const 3)))
              )
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 0))
            )
        "#;
        let raw_wasm = wat::parse_str(wat).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let (inst_mod, _) = WasmActorNode::compile_with_coverage(&engine, &raw_wasm).unwrap();
        let mut node = WasmActorNode::new(
            engine,
            inst_mod,
            NodeId(0),
            IncarnationId(0),
            Seed64(13).derive_node_rng(NodeId(0), IncarnationId(0)),
            1 << 20,
        )
        .unwrap();

        let (outcome, _) = node.call_tick(SimTimeNs(1), 10_000).unwrap();
        assert!(matches!(outcome, StepOutcome::Completed { .. }));
        let entries = node.drain_cmplog();
        assert_eq!(entries.len(), 2);
        assert!(!entries[0].unsigned);
        assert_eq!(entries[0].lhs, (-5i64) as u64);
        assert_eq!(entries[0].rhs, 3u64);
        assert!(entries[1].unsigned);
        assert_eq!(entries[1].lhs, u64::from((-5i32) as u32));
        assert_eq!(entries[1].rhs, 3u64);
        assert!(node.cmplog_ring().is_empty());
    }

    #[test]
    fn simulate_crash_and_restart_preserves_virtual_clock_during_reboot_init() {
        let wat = r#"
            (module
              (import "env" "clock_now" (func $clock_now (result i64)))
              (memory (export "memory") 1)
              (func (export "init") (param i32 i32 i32)
                (i64.store (i32.const 0) (call $clock_now))
              )
              (func (export "on_tick"))
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 0))
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let module = WasmActorNode::compile_instrumented(&engine, &wasm).unwrap();
        let mut node = WasmActorNode::new(
            engine,
            module,
            NodeId(0),
            IncarnationId(0),
            Seed64(14).derive_node_rng(NodeId(0), IncarnationId(0)),
            4 << 20,
        )
        .unwrap();
        node.call_init(1, 0).unwrap();
        assert_eq!(
            i64::from_le_bytes(node.probe_memory(0, 8).try_into().unwrap()),
            0
        );
        node.call_tick(SimTimeNs::from_ms(1234), 10_000).unwrap();
        node.simulate_crash_and_restart(
            IncarnationId(1),
            Seed64(14).derive_node_rng(NodeId(0), IncarnationId(1)),
        )
        .unwrap();
        assert_eq!(
            i64::from_le_bytes(node.probe_memory(0, 8).try_into().unwrap()),
            1234,
            "reboot init() must observe preserved virtual clock rather than 0"
        );
    }

    #[test]
    fn forged_cov_hit_refund_loop_exhausts_fuel_and_bounds_cov_edges() {
        let wat = r#"
            (module
              (import "env" "__detwasm_cov_hit" (func $cov (param i32)))
              (memory (export "memory") 1)
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick")
                (loop $l
                  (call $cov (i32.const -2147483648))
                  (br $l)
                )
              )
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 0))
            )
        "#;
        let raw_wasm = wat::parse_str(wat).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();

        // Uninstrumented malicious guest must receive 0 refund and halt with FuelExhausted.
        let uninst_mod = Module::new(&engine, &raw_wasm).unwrap();
        let mut uninst_node = WasmActorNode::new(
            engine.clone(),
            uninst_mod,
            NodeId(0),
            IncarnationId(0),
            Seed64(99).derive_node_rng(NodeId(0), IncarnationId(0)),
            4 << 20,
        )
        .unwrap();
        let (outcome, outbox) = uninst_node.call_tick(SimTimeNs::from_ms(1), 500).unwrap();
        assert_eq!(outcome, StepOutcome::FuelExhausted { consumed_fuel: 500 });
        assert!(outbox.cov_edges.len() <= MAX_STEP_COV_EDGES);
        assert!(outbox.cov_edges.len() <= 200);

        // Even if marked instrumented, bounded refunds must still halt with FuelExhausted and cap cov_edges.
        let forced_mod = Module::new(&engine, &raw_wasm).unwrap();
        let mut forced_inst = WasmActorNode::new(
            engine,
            forced_mod,
            NodeId(0),
            IncarnationId(0),
            Seed64(100).derive_node_rng(NodeId(0), IncarnationId(0)),
            4 << 20,
        )
        .unwrap();
        forced_inst.set_instrumented(true);
        let (outcome2, outbox2) = forced_inst.call_tick(SimTimeNs::from_ms(1), 500).unwrap();
        assert_eq!(outcome2, StepOutcome::FuelExhausted { consumed_fuel: 500 });
        assert!(outbox2.cov_edges.len() <= MAX_STEP_COV_EDGES);
    }

    #[test]
    fn start_function_observes_preserved_clock_on_restart_and_restore_reinstantiation() {
        let wat = r#"
            (module
              (import "env" "clock_now" (func $clock_now (result i64)))
              (import "env" "clock_realtime_ns" (func $clock_rt (result i64)))
              (memory (export "memory") 1 4)
              (global $start_now (mut i64) (i64.const -1))
              (global $start_rt (mut i64) (i64.const -1))
              (func $on_start
                (global.set $start_now (call $clock_now))
                (global.set $start_rt (call $clock_rt))
                (i64.store (i32.const 0) (global.get $start_now))
                (i64.store (i32.const 8) (global.get $start_rt))
              )
              (start $on_start)
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick")
                (drop (memory.grow (i32.const 1)))
              )
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 0))
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let module = WasmActorNode::compile_instrumented(&engine, &wasm).unwrap();
        let mut node = WasmActorNode::new(
            engine,
            module,
            NodeId(0),
            IncarnationId(0),
            Seed64(15).derive_node_rng(NodeId(0), IncarnationId(0)),
            4 << 20,
        )
        .unwrap();
        let (snap0, _) = node.capture_snapshot().unwrap();
        node.set_node_realtime_ns(9_876_543_210);
        node.call_tick(SimTimeNs::from_ms(4321), 10_000).unwrap();

        // 1. Crash/restart must pass preserved (now, realtime_ns) before Wasm `start` executes.
        node.simulate_crash_and_restart(
            IncarnationId(1),
            Seed64(15).derive_node_rng(NodeId(0), IncarnationId(1)),
        )
        .unwrap();
        assert_eq!(
            i64::from_le_bytes(node.probe_memory(0, 8).try_into().unwrap()),
            4321
        );
        assert_eq!(
            i64::from_le_bytes(node.probe_memory(8, 8).try_into().unwrap()),
            9_876_543_210
        );

        // 2. Restore re-instantiation (after memory.grow) must also preserve virtual clock on the store.
        node.call_tick(SimTimeNs::from_ms(5555), 10_000).unwrap();
        node.set_node_realtime_ns(1_234_567_890);
        node.restore_snapshot(&snap0).unwrap();
        assert_eq!(node.store.data().now, SimTimeNs::from_ms(5555));
        assert_eq!(node.store.data().realtime_ns, 1_234_567_890);
    }

    #[test]
    fn instrumented_module_registry_stays_bounded_and_avoids_stale_aba_eviction() {
        let mut reg = InstrumentedModuleRegistry::new();
        let k0 = (0x1000, 0x2000);
        let fp1 = [1u8; 32];
        let fp2 = [2u8; 32];

        // Churn insert/remove on the same key must keep both maps bounded to <= 1.
        for _ in 0..10_000 {
            reg.insert(k0, fp1);
            reg.remove(&k0);
        }
        assert!(reg.by_range.is_empty());
        assert!(reg.by_seq.is_empty());

        // Re-inserting k0 after filling up to MAX_INSTRUMENTED_MODULES must not be prematurely evicted.
        reg.insert(k0, fp1);
        reg.remove(&k0);
        for i in 1..=MAX_INSTRUMENTED_MODULES {
            reg.insert((i * 0x1000, i * 0x1000 + 0x100), [3u8; 32]);
        }
        reg.insert(k0, fp2);
        assert_eq!(reg.by_range.len(), MAX_INSTRUMENTED_MODULES);
        assert_eq!(reg.by_seq.len(), MAX_INSTRUMENTED_MODULES);
        assert_eq!(reg.by_range.get(&k0).map(|(_, fp)| *fp), Some(fp2));
    }

    #[test]
    fn restore_snapshot_resets_cov_prev_loc_consistently_and_retains_init_outbox() {
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let wasm = wat::parse_str(
            r#"(module
                (import "env" "send_msg" (func $send_msg (param i32 i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (func (export "init") (param i32 i32 i32)
                    (drop (call $send_msg (i32.const 1) (i32.const 7) (i32.const 1) (i32.const 2) (i32.const 3)))
                )
                (func (export "on_tick"))
            )"#,
        )
        .unwrap();
        let module = Module::new(&engine, &wasm).unwrap();
        let mut node = WasmActorNode::new(
            engine,
            module,
            NodeId(0),
            IncarnationId(0),
            detwasm_types::Seed64(42).derive_node_rng(NodeId(0), IncarnationId(0)),
            4 * 1024 * 1024,
        )
        .unwrap();
        node.call_init(2, 0).unwrap();
        let outbox = node
            .take_init_outbox()
            .expect("call_init should retain emitted HostOutbox");
        assert_eq!(outbox.sent_msgs.len(), 1);
        assert_eq!(outbox.sent_msgs[0].msg_type, 7);

        let (snap, _) = node.capture_snapshot().unwrap();
        node.set_cov_prev_loc(0x1234);
        node.restore_snapshot(&snap).unwrap();
        assert_eq!(
            node.cov_prev_loc(),
            0,
            "in-place restore_snapshot must reset cov_prev_loc identically to reinstantiation"
        );
    }

    #[test]
    fn blueprint_reuses_pooled_tracked_regions_across_instantiations() {
        let wat = r#"
            (module
              (memory (export "memory") 1 4)
              (func (export "init") (param i32 i32 i32)
                (i32.store (i32.const 0) (i32.const 42))
              )
              (func (export "on_tick") (param i64))
              (func (export "on_message") (param i32 i32 i32))
              (func (export "on_client_write") (param i32 i32))
            )
        "#;
        let wasm = wat::parse_str(wat).expect("parse wat");
        let bp = WasmActorBlueprint::compile(&wasm, &DetEngineOptions::default(), false)
            .expect("compile blueprint");
        let pool = bp.region_pool();
        assert_eq!(pool.hits(), 0);

        let first_base = {
            let node = bp
                .instantiate_node(
                    NodeId(0),
                    IncarnationId(0),
                    Seed64(1).derive_node_rng(NodeId(0), IncarnationId(0)),
                    16 * 1024 * 1024,
                )
                .expect("instantiate 1");
            node.tracked_region().base_ptr()
        };
        assert_eq!(
            pool.cached_len(),
            1,
            "dropped node must recycle region into pool"
        );

        let node2 = bp
            .instantiate_node(
                NodeId(0),
                IncarnationId(0),
                Seed64(2).derive_node_rng(NodeId(0), IncarnationId(0)),
                16 * 1024 * 1024,
            )
            .expect("instantiate 2");
        assert_eq!(
            node2.tracked_region().base_ptr(),
            first_base,
            "second instantiation must reuse pooled virtual mapping"
        );
        assert!(pool.hits() >= 1);
    }

    #[test]
    fn a3_wasm_actor_node_new_recycles_regions_into_engine_pool() {
        let wat = r#"
            (module
              (memory (export "memory") 1)
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick"))
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 0))
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let pool = Arc::new(TrackedRegionPool::new(4));
        let opts = DetEngineOptions {
            region_pool: Some(Arc::clone(&pool)),
            ..Default::default()
        };
        let engine = build_deterministic_engine(&opts).unwrap();
        let module = Module::new(&engine, &wasm).unwrap();

        {
            let _n1 = WasmActorNode::new(
                engine.clone(),
                module.clone(),
                NodeId(0),
                IncarnationId(0),
                Seed64(1).derive_node_rng(NodeId(0), IncarnationId(0)),
                4 << 20,
            )
            .unwrap();
            assert_eq!(pool.hits(), 0);
        }
        assert_eq!(pool.cached_len(), 1);

        let _n2 = WasmActorNode::new(
            engine,
            module,
            NodeId(1),
            IncarnationId(0),
            Seed64(2).derive_node_rng(NodeId(1), IncarnationId(0)),
            4 << 20,
        )
        .unwrap();
        assert_eq!(pool.hits(), 1);
    }

    #[test]
    fn a6_probe_fuel_refund_cap_flags_parity_loss() {
        let wat = r#"
            (module
              (import "env" "__detwasm_cov_hit" (func $cov (param i32)))
              (memory (export "memory") 1)
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick")
                (loop $l
                  (call $cov (i32.const 1))
                  (call $cov (i32.const 1))
                  (call $cov (i32.const 1))
                  (call $cov (i32.const 1))
                  (call $cov (i32.const 1))
                  (call $cov (i32.const 1))
                  (call $cov (i32.const 1))
                  (call $cov (i32.const 1))
                  (br $l)
                )
              )
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 0))
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let module = Module::new(&engine, &wasm).unwrap();
        let mut node = WasmActorNode::new(
            engine,
            module,
            NodeId(0),
            IncarnationId(0),
            Seed64(3).derive_node_rng(NodeId(0), IncarnationId(0)),
            4 << 20,
        )
        .unwrap();
        node.store.data_mut().is_instrumented = true;
        let (outcome, _) = node.call_tick(SimTimeNs::from_ms(1), 500).unwrap();
        assert_eq!(outcome, StepOutcome::FuelExhausted { consumed_fuel: 500 });
        assert!(node.step_fuel_refund_capped());
    }

    #[test]
    fn a9_restore_snapshot_rejects_unaligned_memory_growth() {
        let wat = r#"
            (module
              (memory (export "memory") 1)
              (func (export "init") (param i32 i32 i32))
              (func (export "on_tick"))
              (func (export "on_message") (param i32 i32 i32 i32 i32))
              (func (export "on_client_write") (param i32 i32) (result i32) (i32.const 0))
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
        let module = Module::new(&engine, &wasm).unwrap();
        let mut node = WasmActorNode::new(
            engine,
            module,
            NodeId(0),
            IncarnationId(0),
            Seed64(7).derive_node_rng(NodeId(0), IncarnationId(0)),
            4 << 20,
        )
        .unwrap();
        let (mut snap, _) = node.capture_snapshot().unwrap();
        snap.memory = PageTree::empty(65536 + 4096);
        let err = node.restore_snapshot(&snap).unwrap_err();
        assert!(
            err.to_string().contains("64 KiB Wasm-page aligned"),
            "unexpected error: {err}"
        );
    }
}
