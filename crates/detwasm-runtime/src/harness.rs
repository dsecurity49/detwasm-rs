//! Ergonomic `cargo test` harness for running deterministic multi-node WASI clusters.
//!
//! Keeps callers free of `wasmtime` types while providing one-line determinism checks,
//! multi-seed exploration, and shared seed-driven fault injection.

use std::collections::BTreeMap;

use detwasm_types::{DetError, NodeId, Seed64, SimTimeNs};
use wasmtime::component::Component;

use crate::sockets::{
    DetSocketHub, GreyFailureConfig, SwizzleClogConfig, TcpPathologyConfig, UdpPathologyConfig,
};
use crate::vfs::{DetVfs, DiskFaultConfig, DiskLatencyModel};
use crate::wasi_core::{
    DetWasiConfig, WasiClusterFault, WasiClusterReport, WasiPoolConfig, WasiVersion,
    build_wasi_component_engine, build_wasi_component_engine_with_pool_config, sort_cluster_faults,
    synthesize_fuzz_faults,
};
use crate::wasi_p2::DetWasiP2Cluster;
use crate::wasi_p3::DetWasiP3Cluster;

const DEFAULT_HARNESS_FUEL: u64 = 50_000_000;

struct HarnessNode {
    id: NodeId,
    wasm_bytes: Vec<u8>,
    args: Vec<String>,
    env: Vec<(String, String)>,
    stdin: Vec<u8>,
    fuel_override: Option<u64>,
    vfs: DetVfs,
    clock_offset_ns: i64,
    clock_drift_ppm: i32,
}

/// Builder for running deterministic multi-node WASI Preview 2 / Preview 3 tests directly in `cargo test`.
pub struct ClusterTestHarness {
    seed: Seed64,
    wasi_version: WasiVersion,
    default_fuel: u64,
    tcp_delay_ms: u64,
    tcp_recv_buf_bytes: usize,
    max_rounds: usize,
    nodes: Vec<HarnessNode>,
    faults: Vec<WasiClusterFault>,
    fuzz_faults: usize,
    fuzz_window_ms: u64,
    tcp_pathology: TcpPathologyConfig,
    udp_pathology: UdpPathologyConfig,
    grey_failure: GreyFailureConfig,
    swizzle_clog: Option<(SwizzleClogConfig, u64)>,
    isolate_loopback: bool,
    use_pooling_allocator: bool,
    pool_config: Option<WasiPoolConfig>,
    disk_latency: Option<DiskLatencyModel>,
    disk_faults: Option<DiskFaultConfig>,
    config_error: Option<String>,
}

impl ClusterTestHarness {
    /// Creates a new harness seeded with `seed`, defaulting to WASI Preview 2 and 64 KiB TCP buffers.
    pub fn new(seed: Seed64) -> Self {
        Self {
            seed,
            wasi_version: WasiVersion::P2,
            default_fuel: DEFAULT_HARNESS_FUEL,
            tcp_delay_ms: 0,
            tcp_recv_buf_bytes: 64 * 1024,
            max_rounds: 20_000,
            nodes: Vec::new(),
            faults: Vec::new(),
            fuzz_faults: 0,
            fuzz_window_ms: 120,
            tcp_pathology: TcpPathologyConfig::default(),
            udp_pathology: UdpPathologyConfig::default(),
            grey_failure: GreyFailureConfig::default(),
            swizzle_clog: None,
            isolate_loopback: false,
            use_pooling_allocator: false,
            pool_config: None,
            disk_latency: None,
            disk_faults: None,
            config_error: None,
        }
    }

    /// Sets the default per-node fuel budget for all nodes without an explicit per-node override.
    pub fn fuel_budget(mut self, fuel: u64) -> Self {
        self.default_fuel = fuel;
        self
    }

    /// Configures a deterministic fail-slow [`DiskLatencyModel`] applied to all nodes' `DetVfs`.
    pub fn disk_latency(mut self, model: DiskLatencyModel) -> Self {
        self.disk_latency = Some(model);
        self
    }

    /// Configures TigerBeetle/Amnesia [`DiskFaultConfig`] applied to all nodes' `DetVfs`.
    pub fn disk_faults(mut self, cfg: DiskFaultConfig) -> Self {
        self.disk_faults = Some(cfg);
        self
    }

    /// Configures protocol-honest TCP stream pathologies (monotonic jitter, clogging, short reads, RST).
    pub fn tcp_pathology(mut self, cfg: TcpPathologyConfig) -> Self {
        self.tcp_pathology = cfg;
        self
    }

    /// Configures protocol-honest UDP datagram pathologies (loss / duplication).
    pub fn udp_pathology(mut self, cfg: UdpPathologyConfig) -> Self {
        self.udp_pathology = cfg;
        self
    }

    /// Schedules a directed link clog `(src -> dst)` at `at_ms` for `duration_ms`.
    pub fn clog_link(mut self, at_ms: u64, src: NodeId, dst: NodeId, duration_ms: u64) -> Self {
        self.faults.push(WasiClusterFault::ClogLink {
            at_ms,
            src,
            dst,
            duration_ms,
        });
        self
    }

    /// Schedules silent disk bitrot (XOR bitflip) on `node`'s `path` at `byte_offset`.
    pub fn corrupt_disk_sector(
        mut self,
        at_ms: u64,
        node: NodeId,
        path: impl Into<String>,
        byte_offset: u64,
        xor_mask: u8,
    ) -> Self {
        self.faults.push(WasiClusterFault::CorruptDiskSector {
            at_ms,
            node,
            path: path.into(),
            byte_offset,
            xor_mask,
        });
        self
    }

    /// Schedules a permanent disk wipe on `node` at `at_ms`, optionally rebooting with `restart_args`.
    pub fn wipe_disk(
        mut self,
        at_ms: u64,
        node: NodeId,
        restart_args: Option<Vec<String>>,
    ) -> Self {
        self.faults.push(WasiClusterFault::WipeDisk {
            at_ms,
            node,
            restart_args,
        });
        self
    }

    /// Schedules a rolling binary upgrade on `node` at `at_ms` to `new_wasm`.
    pub fn upgrade_node(
        mut self,
        at_ms: u64,
        node: NodeId,
        new_wasm: impl Into<String>,
        restart_args: Option<Vec<String>>,
    ) -> Self {
        self.faults.push(WasiClusterFault::UpgradeNode {
            at_ms,
            node,
            new_wasm: new_wasm.into(),
            restart_args,
        });
        self
    }

    /// Selects the WASI adapter generation ([`WasiVersion::P2`] or [`WasiVersion::P3`]).
    pub fn wasi_version(mut self, version: WasiVersion) -> Self {
        self.wasi_version = version;
        self
    }

    /// Sets the default one-way simulated TCP delivery latency in virtual milliseconds.
    pub fn tcp_delay_ms(mut self, ms: u64) -> Self {
        self.tcp_delay_ms = ms;
        self
    }

    /// Sets the per-socket TCP receive buffer cap in bytes for deterministic backpressure.
    pub fn tcp_recv_buf_bytes(mut self, bytes: usize) -> Self {
        self.tcp_recv_buf_bytes = bytes;
        self
    }

    /// Caps the maximum number of cooperative scheduler rounds executed before returning.
    pub fn max_rounds(mut self, rounds: usize) -> Self {
        self.max_rounds = rounds;
        self
    }

    /// Registers a cluster node with an empty virtual filesystem and no environment variables.
    pub fn node(self, id: NodeId, wasm_bytes: impl Into<Vec<u8>>, args: Vec<String>) -> Self {
        self.node_with_vfs(id, wasm_bytes, args, Vec::new(), DetVfs::new())
    }

    /// Registers a cluster node with custom environment variables and an empty virtual filesystem.
    pub fn node_with_env(
        self,
        id: NodeId,
        wasm_bytes: impl Into<Vec<u8>>,
        args: Vec<String>,
        env: Vec<(String, String)>,
    ) -> Self {
        self.node_with_vfs(id, wasm_bytes, args, env, DetVfs::new())
    }

    /// Registers a cluster node with explicit arguments, environment variables, and pre-populated [`DetVfs`].
    pub fn node_with_vfs(
        mut self,
        id: NodeId,
        wasm_bytes: impl Into<Vec<u8>>,
        args: Vec<String>,
        env: Vec<(String, String)>,
        vfs: DetVfs,
    ) -> Self {
        self.nodes.push(HarnessNode {
            id,
            wasm_bytes: wasm_bytes.into(),
            args,
            env,
            stdin: Vec::new(),
            fuel_override: None,
            vfs,
            clock_offset_ns: 0,
            clock_drift_ppm: 0,
        });
        self
    }

    /// Overrides the fuel budget on the most recently added node.
    /// Records a configuration error surfaced by `run()` if called before any node is added.
    pub fn with_last_node_fuel(mut self, fuel: u64) -> Self {
        if let Some(last) = self.nodes.last_mut() {
            last.fuel_override = Some(fuel);
        } else if self.config_error.is_none() {
            self.config_error =
                Some("with_last_node_fuel called before adding any node".to_string());
        }
        self
    }

    /// Configures deterministic clock skew (`offset_ns`) and linear drift (`drift_ppm`)
    /// on the most recently added node. Records a configuration error surfaced by `run()`
    /// if called before any node is added.
    pub fn with_last_node_clock(mut self, offset_ns: i64, drift_ppm: i32) -> Self {
        if let Some(last) = self.nodes.last_mut() {
            last.clock_offset_ns = offset_ns;
            last.clock_drift_ppm = drift_ppm;
        } else if self.config_error.is_none() {
            self.config_error =
                Some("with_last_node_clock called before adding any node".to_string());
        }
        self
    }

    /// Sets deterministic stdin bytes for the most recently added node.
    pub fn with_last_node_stdin(mut self, stdin: impl Into<Vec<u8>>) -> Self {
        if let Some(last) = self.nodes.last_mut() {
            last.stdin = stdin.into();
        } else if self.config_error.is_none() {
            self.config_error =
                Some("with_last_node_stdin called before adding any node".to_string());
        }
        self
    }

    /// Configures HotOS '17 grey-failure pathologies (asymmetric drops, Pareto tail, slow-loris, bandwidth).
    pub fn grey_failure(mut self, cfg: GreyFailureConfig) -> Self {
        self.grey_failure = cfg;
        self
    }

    /// Enables FoundationDB-style rolling SwizzleClog rotations every `interval_ms` virtual ms.
    pub fn swizzle_clog(mut self, cfg: SwizzleClogConfig, interval_ms: u64) -> Self {
        self.swizzle_clog = Some((cfg, interval_ms));
        self
    }

    /// Enables per-node loopback isolation (`NodeNetNs` + `10.0.<hi>.<lo>` cluster IPs).
    pub fn isolate_loopback(mut self, enabled: bool) -> Self {
        self.isolate_loopback = enabled;
        self
    }

    /// Enables Wasmtime's pre-allocated pooling allocator for component instantiation.
    pub fn use_pooling_allocator(mut self, enabled: bool) -> Self {
        self.use_pooling_allocator = enabled;
        self
    }

    /// Configures explicit Wasmtime pooling allocator limits (implies pooling enabled).
    pub fn pool_config(mut self, cfg: WasiPoolConfig) -> Self {
        self.use_pooling_allocator = true;
        self.pool_config = Some(cfg);
        self
    }

    /// Appends an explicit scheduled [`WasiClusterFault`] to the test run.
    pub fn fault(mut self, fault: WasiClusterFault) -> Self {
        self.faults.push(fault);
        self
    }

    /// Enables deterministic synthesis of `count` random cluster faults within `1..=window_ms`.
    pub fn fuzz_faults(mut self, count: usize, window_ms: u64) -> Self {
        self.fuzz_faults = count;
        self.fuzz_window_ms = window_ms;
        self
    }

    fn validate(&self) -> Result<(), DetError> {
        if let Some(err) = &self.config_error {
            return Err(DetError::Simulation(err.clone()));
        }
        Ok(())
    }

    fn compile_once(&self) -> Result<(wasmtime::Engine, Vec<Component>), DetError> {
        self.validate()?;
        let engine = if self.use_pooling_allocator {
            build_wasi_component_engine_with_pool_config(
                true,
                self.pool_config.unwrap_or_default(),
            )?
        } else {
            build_wasi_component_engine()?
        };
        let mut compiled: BTreeMap<[u8; 32], Component> = BTreeMap::new();
        let mut components = Vec::with_capacity(self.nodes.len());
        for node in &self.nodes {
            let digest = *blake3::hash(&node.wasm_bytes).as_bytes();
            let comp = match compiled.get(&digest) {
                Some(c) => c.clone(),
                None => {
                    let c = Component::new(&engine, &node.wasm_bytes)
                        .map_err(|e| DetError::Runtime(format!("compile component: {e}")))?;
                    compiled.insert(digest, c.clone());
                    c
                }
            };
            components.push(comp);
        }
        Ok((engine, components))
    }

    fn run_with_seed(&self, seed: Seed64) -> Result<WasiClusterReport, DetError> {
        let (engine, components) = self.compile_once()?;
        self.run_with_compiled(seed, &engine, &components)
    }

    fn run_with_compiled(
        &self,
        seed: Seed64,
        engine: &wasmtime::Engine,
        components: &[Component],
    ) -> Result<WasiClusterReport, DetError> {
        let mut sockets = DetSocketHub::new();
        sockets.set_max_recv_buf_bytes(self.tcp_recv_buf_bytes);
        sockets.set_default_delay_ns(self.tcp_delay_ms.saturating_mul(1_000_000));
        sockets.set_pathology_seed(seed);
        sockets.set_tcp_pathology(self.tcp_pathology.clone());
        sockets.set_udp_pathology(self.udp_pathology.clone());
        sockets.set_grey_failure(self.grey_failure.clone());
        sockets.set_loopback_isolated(self.isolate_loopback);
        if self.isolate_loopback {
            for node in &self.nodes {
                sockets.register_node_netns(node.id);
            }
        }

        let mut prepared = Vec::with_capacity(self.nodes.len());
        for (node, comp) in self.nodes.iter().zip(components.iter()) {
            let comp = comp.clone();
            let mut full_args = vec![format!("node_{}.wasm", node.id.0)];
            full_args.extend(node.args.iter().cloned());
            let mut vfs = node.vfs.clone();
            if let Some(model) = self.disk_latency {
                vfs.set_disk_latency(model);
            }
            if let Some(cfg) = self.disk_faults {
                vfs.set_disk_faults(cfg);
            }
            vfs.set_disk_latency_seed(seed, node.id);
            prepared.push((
                DetWasiConfig {
                    seed,
                    node_id: node.id,
                    args: full_args,
                    env: node.env.clone(),
                    stdin: node.stdin.clone(),
                    fuel_budget: node.fuel_override.unwrap_or(self.default_fuel),
                    clock_offset_ns: node.clock_offset_ns,
                    clock_drift_ppm: node.clock_drift_ppm,
                    ..Default::default()
                },
                comp,
                vfs,
            ));
        }

        let mut all_faults = self.faults.clone();
        if self.fuzz_faults > 0 {
            let node_meta: Vec<(NodeId, Vec<String>)> = self
                .nodes
                .iter()
                .map(|n| {
                    let mut full_args = vec![format!("node_{}.wasm", n.id.0)];
                    full_args.extend(n.args.iter().cloned());
                    (n.id, full_args)
                })
                .collect();
            all_faults.extend(synthesize_fuzz_faults(
                seed,
                &node_meta,
                self.fuzz_faults,
                self.fuzz_window_ms,
            ));
        }
        sort_cluster_faults(&mut all_faults);

        let (outcomes, _, final_sockets, prior_assertions) = match self.wasi_version {
            WasiVersion::P2 => {
                let mut cluster = DetWasiP2Cluster::new(engine.clone(), SimTimeNs::ZERO, sockets);
                if let Some((ref sc, interval_ms)) = self.swizzle_clog {
                    cluster.set_swizzle_clog(*sc, interval_ms);
                }
                for (cfg, comp, vfs) in prepared {
                    cluster.add_node(cfg, comp, vfs);
                }
                for f in &all_faults {
                    cluster.schedule_fault(f.clone());
                }
                let prior_handle = cluster.prior_assertions.clone();
                let (o, v, s) = cluster.run(self.max_rounds)?;
                let prior = prior_handle
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                (o, v, s, prior)
            }
            WasiVersion::P3 => {
                let mut cluster = DetWasiP3Cluster::new(engine.clone(), SimTimeNs::ZERO, sockets);
                if let Some((ref sc, interval_ms)) = self.swizzle_clog {
                    cluster.set_swizzle_clog(*sc, interval_ms);
                }
                for (cfg, comp, vfs) in prepared {
                    cluster.add_node(cfg, comp, vfs);
                }
                for f in &all_faults {
                    cluster.schedule_fault(f.clone());
                }
                let prior_handle = cluster.prior_assertions.clone();
                let (o, v, s) = cluster.run(self.max_rounds)?;
                let prior = prior_handle
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                (o, v, s, prior)
            }
        };
        let final_sockets_merkle = final_sockets.merkle_root();
        let trace_entries = crate::wasi_core::build_wasi_cluster_trace(
            &all_faults,
            &outcomes,
            final_sockets_merkle,
        );
        let mut report = WasiClusterReport {
            outcomes,
            final_sockets_merkle,
            trace_entries,
            prior_assertions,
            coverage_summary: None,
            final_vfs_snapshots: Vec::new(),
        };
        report.coverage_summary = crate::wasi_fuzz::aggregate_cluster_coverage(&report);
        Ok(report)
    }

    /// Executes the configured cluster once using `self.seed`.
    pub fn run(&self) -> Result<WasiClusterReport, DetError> {
        self.run_with_seed(self.seed)
    }

    /// Executes the cluster twice from clean state and fails if any output, virtual time,
    /// VFS Merkle root, or socket Merkle root diverges.
    pub fn assert_deterministic(&self) -> Result<WasiClusterReport, DetError> {
        let (engine, components) = self.compile_once()?;
        let r1 = self.run_with_compiled(self.seed, &engine, &components)?;
        let r2 = self.run_with_compiled(self.seed, &engine, &components)?;
        let same_nodes = r1.outcomes.len() == r2.outcomes.len()
            && r1.outcomes.iter().zip(r2.outcomes.iter()).all(|(a, b)| {
                a.node_id == b.node_id
                    && a.exit_code == b.exit_code
                    && a.final_time == b.final_time
                    && a.virtual_sleeps == b.virtual_sleeps
                    && a.fuel_consumed == b.fuel_consumed
                    && a.stdout == b.stdout
                    && a.stderr == b.stderr
                    && a.vfs_merkle_root == b.vfs_merkle_root
                    && a.sockets_merkle_root == b.sockets_merkle_root
            });
        if !same_nodes
            || r1.final_sockets_merkle != r2.final_sockets_merkle
            || r1.trace_entries != r2.trace_entries
            || r1.prior_assertions != r2.prior_assertions
        {
            return Err(DetError::Simulation(format!(
                "cluster non-determinism detected on seed={}",
                self.seed.0
            )));
        }
        Ok(r1)
    }

    /// Runs `seeds` consecutive seeds starting at `self.seed` and invokes `check` on each
    /// report, returning an error tagged with the first failing seed.
    pub fn run_seeds<F>(&self, seeds: u64, mut check: F) -> Result<(), DetError>
    where
        F: FnMut(Seed64, &WasiClusterReport) -> Result<(), String>,
    {
        let (engine, components) = self.compile_once()?;
        for offset in 0..seeds {
            let s = Seed64(self.seed.0.wrapping_add(offset));
            let rep = self.run_with_compiled(s, &engine, &components)?;
            if let Err(msg) = check(s, &rep) {
                return Err(DetError::Simulation(format!("seed {}: {msg}", s.0)));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harness_fuel_budget_and_per_node_override_apply() {
        let h = ClusterTestHarness::new(Seed64(1))
            .fuel_budget(123_456)
            .node(NodeId(0), Vec::new(), Vec::new())
            .node(NodeId(1), Vec::new(), Vec::new())
            .with_last_node_fuel(999)
            .with_last_node_clock(5_000, 250);
        assert_eq!(h.default_fuel, 123_456);
        assert_eq!(h.nodes[0].fuel_override, None);
        assert_eq!(h.nodes[1].fuel_override, Some(999));
        assert_eq!(h.nodes[1].clock_offset_ns, 5_000);
        assert_eq!(h.nodes[1].clock_drift_ppm, 250);
        assert!(h.validate().is_ok());
    }

    #[test]
    fn harness_with_last_node_clock_without_node_reports_error() {
        let h = ClusterTestHarness::new(Seed64(1)).with_last_node_clock(1_000, 50);
        let err = h.run().expect_err("must report missing node error");
        assert!(err.to_string().contains("with_last_node_clock"));
    }

    #[test]
    fn harness_with_last_node_fuel_without_node_reports_error() {
        let h = ClusterTestHarness::new(Seed64(1)).with_last_node_fuel(1_000);
        let err = h.run().expect_err("must report missing node error");
        assert!(err.to_string().contains("with_last_node_fuel"));
    }

    #[test]
    fn harness_with_last_node_stdin_without_node_reports_error() {
        let h = ClusterTestHarness::new(Seed64(1)).with_last_node_stdin(b"hello".to_vec());
        let err = h.run().unwrap_err();
        assert!(err.to_string().contains("with_last_node_stdin"));
    }

    #[test]
    fn harness_builder_wires_grey_failure_swizzle_isolation_and_pooling() {
        let h = ClusterTestHarness::new(Seed64(7))
            .grey_failure(GreyFailureConfig::default())
            .swizzle_clog(SwizzleClogConfig::default(), 250)
            .isolate_loopback(true)
            .use_pooling_allocator(true)
            .pool_config(WasiPoolConfig::default());
        assert!(h.isolate_loopback);
        assert!(h.use_pooling_allocator);
        assert!(h.pool_config.is_some());
        assert!(h.swizzle_clog.is_some());
    }
}
