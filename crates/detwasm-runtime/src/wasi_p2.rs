#![deny(clippy::disallowed_types)]

//! Pure-Rust, zero-Tokio, zero-`cap-std` deterministic WASI Preview 2 virtual host
//! supporting both single-node execution and multi-node cooperative cluster simulation.
//!
//! Runs unmodified `wasm32-wasip2` components (including `std::net::TcpListener`,
//! `std::net::TcpStream`, `std::net::UdpSocket`, `std::fs`, `std::time`, and
//! `std::thread::sleep`) directly against `SimTimeNs`, `DetRng`, `DetVfs`, and `DetSocketHub`.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use detwasm_types::{DetError, DetRng, IncarnationId, NodeId, Seed64, SimTimeNs};
use wasmtime::component::{Component, HasSelf, Linker, Resource};
use wasmtime::{Engine, Store, StoreLimits, StoreLimitsBuilder};

use crate::sockets::{DetSocketHub, SocketErr, SocketId, SwizzleClogConfig, VirtAddr, VirtIp};
use crate::vfs::{CrashDiskReport, DetVfs, VfsDirEntry, VfsError, VfsFileType};

#[cfg(test)]
use crate::wasi_core::MAX_CAPTURED_STDIO_BYTES;
/// Fixed deterministic wall-clock epoch (2023-11-14T22:13:20Z) used as virtual time 0.
pub use crate::wasi_core::{
    ClusterShared, DET_WALL_EPOCH_SECS, DetWasiConfig, DetWasiExit, DetWasiP2Config,
    WasiClusterFault, WasiClusterManifest, WasiClusterReport, WasiNodeSpec, WasiP2RunOutcome,
    WasiPoolConfig, WasiRunOutcome, apply_monotonic_drift, apply_wall_clock_skew,
    build_wasi_component_engine, build_wasi_component_engine_with_options,
    build_wasi_component_engine_with_pool_config, local_monotonic_to_global_ns,
};
use crate::wasi_core::{
    YieldOnce, append_bounded_stdio, noop_waker, resolve_contained_path,
    validate_contained_symlink_target, validate_symlink_target,
};

/// Sentinel value indicating a node is waiting with no timer deadline.
const NO_DEADLINE: u64 = u64::MAX;

/// Marker types for WASI 0.2 component resources managed by `DetWasiP2Host`.
pub struct ResError;
/// Host resource marker for `wasi:io/poll.pollable`.
pub struct ResPollable;
/// Host resource marker for `wasi:io/streams.input-stream`.
pub struct ResInputStream;
/// Host resource marker for `wasi:io/streams.output-stream`.
pub struct ResOutputStream;
/// Host resource marker for `wasi:filesystem/types.descriptor`.
pub struct ResDescriptor;
/// Host resource marker for `wasi:filesystem/types.directory-entry-stream`.
pub struct ResDirStream;
/// Host resource marker for `wasi:sockets/network.network`.
pub struct ResNetwork;
/// Host resource marker for `wasi:sockets/tcp.tcp-socket`.
pub struct ResTcpSocket;
/// Host resource marker for `wasi:sockets/udp.udp-socket`.
pub struct ResUdpSocket;
/// Host resource marker for `wasi:sockets/udp.incoming-datagram-stream`.
pub struct ResIncomingDgram;
/// Host resource marker for `wasi:sockets/udp.outgoing-datagram-stream`.
pub struct ResOutgoingDgram;
/// Host resource marker for `wasi:sockets/ip-name-lookup.resolve-address-stream`.
pub struct ResResolveStream;
/// Host resource marker for `wasi:cli/terminal-input.terminal-input`.
pub struct ResTerminalIn;
/// Host resource marker for `wasi:cli/terminal-output.terminal-output`.
pub struct ResTerminalOut;

/// Generated Wasmtime component bindings for WASI 0.2.12 interfaces.
#[allow(missing_docs)]
pub mod bindings {
    wasmtime::component::bindgen!({
        path: "wit",
        world: "wasi:cli/command",
        with: {
            "wasi:io/error.error": super::ResError,
            "wasi:io/poll.pollable": super::ResPollable,
            "wasi:io/streams.input-stream": super::ResInputStream,
            "wasi:io/streams.output-stream": super::ResOutputStream,
            "wasi:filesystem/types.descriptor": super::ResDescriptor,
            "wasi:filesystem/types.directory-entry-stream": super::ResDirStream,
            "wasi:sockets/network.network": super::ResNetwork,
            "wasi:sockets/tcp.tcp-socket": super::ResTcpSocket,
            "wasi:sockets/udp.udp-socket": super::ResUdpSocket,
            "wasi:sockets/udp.incoming-datagram-stream": super::ResIncomingDgram,
            "wasi:sockets/udp.outgoing-datagram-stream": super::ResOutgoingDgram,
            "wasi:sockets/ip-name-lookup.resolve-address-stream": super::ResResolveStream,
            "wasi:cli/terminal-input.terminal-input": super::ResTerminalIn,
            "wasi:cli/terminal-output.terminal-output": super::ResTerminalOut,
        },
        imports: {
            "wasi:io/poll.poll": async | trappable,
            "wasi:io/poll.[method]pollable.block": async | trappable,
            "wasi:io/streams.[method]input-stream.blocking-read": async | trappable,
            "wasi:io/streams.[method]input-stream.blocking-skip": async | trappable,
            "wasi:io/streams.[method]output-stream.blocking-write-and-flush": async | trappable,
            "wasi:io/streams.[method]output-stream.blocking-write-zeroes-and-flush": async | trappable,
            "wasi:io/streams.[method]output-stream.blocking-splice": async | trappable,
            "wasi:filesystem/types.[method]descriptor.sync-data": async | trappable,
            "wasi:filesystem/types.[method]descriptor.sync": async | trappable,
            "wasi:filesystem/types.[method]descriptor.read": async | trappable,
            "wasi:filesystem/types.[method]descriptor.write": async | trappable,
            default: trappable,
        },
        exports: { default: async },
    });
}

use bindings::wasi::cli;
use bindings::wasi::clocks;
use bindings::wasi::filesystem;
use bindings::wasi::io;
use bindings::wasi::random;
use bindings::wasi::sockets;

#[derive(Debug, Clone)]
enum PollableBacking {
    AlwaysReady,
    Timer { deadline_ns: u64 },
    Socket { sock: SocketId },
    TcpWritable { sock: SocketId },
    FileIn { stream_rep: u32 },
    FileOut { stream_rep: u32 },
}

#[derive(Debug, Clone)]
enum InputStreamBacking {
    Stdin,
    File {
        path: String,
        ino: Option<u64>,
        offset: u64,
        ready_at_ns: u64,
    },
    Socket {
        sock: SocketId,
    },
}

#[derive(Debug, Clone)]
enum OutputStreamBacking {
    Stdout,
    Stderr,
    File {
        path: String,
        ino: Option<u64>,
        offset: u64,
        append: bool,
        ready_at_ns: u64,
    },
    Socket {
        sock: SocketId,
    },
}

#[derive(Debug, Clone)]
struct DescriptorBacking {
    path: String,
    ino: Option<u64>,
    is_dir: bool,
    readable: bool,
    writable: bool,
    mutate_directory: bool,
}

#[derive(Debug, Clone)]
struct DirStreamBacking {
    entries: Vec<VfsDirEntry>,
    cursor: usize,
}

#[derive(Debug, Clone)]
struct ResolveStreamBacking {
    addrs: Vec<sockets::network::IpAddress>,
    cursor: usize,
}

/// Per-node wait metadata read by the deterministic cluster scheduler between yields.
#[derive(Default)]
struct NodeWaitHandle {
    deadline_ns: AtomicU64,
    waiting_io: AtomicBool,
}

enum HostErrorKind {
    Fs(VfsError, String),
    Net(SocketErr, String),
}

impl HostErrorKind {
    fn message(&self) -> &str {
        match self {
            Self::Fs(_, m) | Self::Net(_, m) => m,
        }
    }
}

/// Deterministic WASI Preview 2 host state owned by a `wasmtime::Store`.
pub struct DetWasiP2Host {
    /// Dense cluster node identifier.
    pub node_id: NodeId,
    clock_offset_ns: i64,
    clock_drift_ppm: i32,
    /// Shared cluster-wide virtual clock and simulated socket hub.
    pub shared: Arc<Mutex<ClusterShared>>,
    /// Per-node isolated ChaCha8 PRNG stream (`wasi:random/random`).
    pub rng: DetRng,
    /// Separate ChaCha8 PRNG stream for `wasi:random/insecure`.
    insecure_rng: DetRng,
    /// Per-node deterministic crash-consistent virtual filesystem.
    pub vfs: Arc<Mutex<DetVfs>>,
    /// Guest command-line arguments.
    pub args: Vec<String>,
    /// Guest environment variables.
    pub env: Vec<(String, String)>,
    /// Pre-buffered deterministic stdin bytes.
    pub stdin_buf: Vec<u8>,
    /// Shared cursor across all `wasi:cli/stdin` input streams.
    stdin_pos: usize,
    /// Captured guest stdout bytes.
    pub stdout_buf: Vec<u8>,
    /// Captured guest stderr bytes.
    pub stderr_buf: Vec<u8>,
    /// Guest exit code once `wasi:cli/exit` or `_start` completes.
    pub exit_code: Option<i32>,
    /// Total virtual monotonic sleep operations performed by this node.
    pub virtual_sleeps: u64,

    wait_handle: Arc<NodeWaitHandle>,
    next_rep: u32,
    errors: BTreeMap<u32, HostErrorKind>,
    pollables: BTreeMap<u32, PollableBacking>,
    in_streams: BTreeMap<u32, InputStreamBacking>,
    out_streams: BTreeMap<u32, OutputStreamBacking>,
    descriptors: BTreeMap<u32, DescriptorBacking>,
    dir_streams: BTreeMap<u32, DirStreamBacking>,
    tcp_sockets: BTreeMap<u32, SocketId>,
    tcp_refs: BTreeMap<SocketId, usize>,
    udp_sockets: BTreeMap<u32, SocketId>,
    udp_in_streams: BTreeMap<u32, SocketId>,
    udp_out_streams: BTreeMap<u32, SocketId>,
    resolve_streams: BTreeMap<u32, ResolveStreamBacking>,
    insecure_seed: (u64, u64),
    limits: StoreLimits,
    /// Host-side bytecode edge-coverage & CmpLog accumulator (zero `set_fuel` inside hooks).
    pub cov: crate::wasi_core::ComponentCovState,
}

impl DetWasiP2Host {
    fn new(
        cfg: DetWasiP2Config,
        vfs: Arc<Mutex<DetVfs>>,
        shared: Arc<Mutex<ClusterShared>>,
        wait_handle: Arc<NodeWaitHandle>,
    ) -> Self {
        let rng = cfg
            .seed
            .derive_node_rng(cfg.node_id, IncarnationId(cfg.incarnation));
        let mut insecure_rng = cfg.seed.derive_node_rng(
            NodeId(cfg.node_id.0 ^ 0xA5A5_5A5A),
            IncarnationId(cfg.incarnation),
        );
        let insecure_seed = (insecure_rng.next_u64(), insecure_rng.next_u64());
        let limits = StoreLimitsBuilder::new()
            .memory_size(cfg.max_memory_bytes)
            .tables(32)
            .instances(16)
            .build();
        Self {
            node_id: cfg.node_id,
            clock_offset_ns: cfg.clock_offset_ns,
            clock_drift_ppm: cfg.clock_drift_ppm,
            shared,
            rng,
            insecure_rng,
            vfs,
            args: cfg.args,
            env: cfg.env,
            stdin_buf: cfg.stdin,
            stdin_pos: 0,
            stdout_buf: Vec::new(),
            stderr_buf: Vec::new(),
            exit_code: None,
            virtual_sleeps: 0,
            wait_handle,
            next_rep: 1,
            errors: BTreeMap::new(),
            pollables: BTreeMap::new(),
            in_streams: BTreeMap::new(),
            out_streams: BTreeMap::new(),
            descriptors: BTreeMap::new(),
            dir_streams: BTreeMap::new(),
            tcp_sockets: BTreeMap::new(),
            tcp_refs: BTreeMap::new(),
            udp_sockets: BTreeMap::new(),
            udp_in_streams: BTreeMap::new(),
            udp_out_streams: BTreeMap::new(),
            resolve_streams: BTreeMap::new(),
            insecure_seed,
            limits,
            cov: crate::wasi_core::ComponentCovState::new(cfg.enable_cov_edges, cfg.enable_cmplog),
        }
    }

    fn now_ns(&self) -> u64 {
        self.shared.lock().unwrap().now.0
    }

    fn local_monotonic_ns(&self) -> u64 {
        apply_monotonic_drift(self.now_ns(), self.clock_offset_ns, self.clock_drift_ppm)
    }

    fn wall_clock_ns(&self) -> u64 {
        apply_wall_clock_skew(self.now_ns(), self.clock_offset_ns, self.clock_drift_ppm)
    }

    /// Suspends ONLY this node's cooperative fiber until the cluster clock reaches `now + lat_ns`
    /// without mutating the shared cluster clock synchronously.
    async fn wait_disk_latency(&mut self, lat_ns: u64) {
        if lat_ns == 0 {
            return;
        }
        let target_ns = self.now_ns().saturating_add(lat_ns);
        loop {
            if self.now_ns() >= target_ns {
                self.wait_handle
                    .deadline_ns
                    .store(NO_DEADLINE, Ordering::Release);
                break;
            }
            self.wait_handle
                .deadline_ns
                .store(target_ns, Ordering::Release);
            YieldOnce::new().await;
        }
    }

    fn alloc_rep(&mut self) -> u32 {
        let mut r = self.next_rep.max(1);
        while self.in_streams.contains_key(&r)
            || self.out_streams.contains_key(&r)
            || self.pollables.contains_key(&r)
            || self.descriptors.contains_key(&r)
            || self.dir_streams.contains_key(&r)
            || self.errors.contains_key(&r)
            || self.tcp_sockets.contains_key(&r)
            || self.udp_sockets.contains_key(&r)
            || self.udp_in_streams.contains_key(&r)
            || self.udp_out_streams.contains_key(&r)
            || self.resolve_streams.contains_key(&r)
        {
            r = r.wrapping_add(1).max(1);
        }
        self.next_rep = r.wrapping_add(1).max(1);
        r
    }

    fn push_fs_error(&mut self, err: VfsError, msg: impl Into<String>) -> Resource<ResError> {
        let r = self.alloc_rep();
        self.errors.insert(r, HostErrorKind::Fs(err, msg.into()));
        Resource::new_own(r)
    }

    fn push_net_error(&mut self, err: SocketErr, msg: impl Into<String>) -> Resource<ResError> {
        let r = self.alloc_rep();
        self.errors.insert(r, HostErrorKind::Net(err, msg.into()));
        Resource::new_own(r)
    }

    fn push_pollable(&mut self, b: PollableBacking) -> Resource<ResPollable> {
        let r = self.alloc_rep();
        self.pollables.insert(r, b);
        Resource::new_own(r)
    }

    fn retain_tcp(&mut self, sock: SocketId) {
        *self.tcp_refs.entry(sock).or_insert(0) += 1;
    }

    fn release_tcp(&mut self, sock: SocketId) {
        let should_close = match self.tcp_refs.get_mut(&sock) {
            Some(cnt) if *cnt > 1 => {
                *cnt -= 1;
                false
            }
            Some(_) => {
                self.tcp_refs.remove(&sock);
                true
            }
            None => true,
        };
        if should_close {
            let mut sh = self.shared.lock().unwrap();
            sh.sockets.close(sock);
            sh.sockets.gc_closed_sockets();
            sh.io_progress = true;
        }
    }

    fn push_in_stream(&mut self, b: InputStreamBacking) -> Resource<ResInputStream> {
        let r = self.alloc_rep();
        self.in_streams.insert(r, b);
        Resource::new_own(r)
    }

    fn push_out_stream(&mut self, b: OutputStreamBacking) -> Resource<ResOutputStream> {
        let r = self.alloc_rep();
        self.out_streams.insert(r, b);
        Resource::new_own(r)
    }

    fn push_descriptor(&mut self, b: DescriptorBacking) -> Resource<ResDescriptor> {
        let r = self.alloc_rep();
        self.descriptors.insert(r, b);
        Resource::new_own(r)
    }

    fn is_pollable_ready(&self, rep: u32) -> bool {
        let sh = self.shared.lock().unwrap();
        match self.pollables.get(&rep) {
            Some(PollableBacking::AlwaysReady) | None => true,
            Some(PollableBacking::Timer { deadline_ns }) => sh.now.0 >= *deadline_ns,
            Some(PollableBacking::Socket { sock }) => sh.sockets.is_ready(*sock),
            Some(PollableBacking::TcpWritable { sock }) => {
                let now = sh.now;
                sh.sockets
                    .tcp_send_avail_at(*sock, now)
                    .map_or(true, |a| a > 0)
            }
            Some(PollableBacking::FileIn { stream_rep }) => match self.in_streams.get(stream_rep) {
                Some(InputStreamBacking::File { ready_at_ns, .. }) => sh.now.0 >= *ready_at_ns,
                _ => true,
            },
            Some(PollableBacking::FileOut { stream_rep }) => {
                match self.out_streams.get(stream_rep) {
                    Some(OutputStreamBacking::File { ready_at_ns, .. }) => sh.now.0 >= *ready_at_ns,
                    _ => true,
                }
            }
        }
    }

    fn pollable_deadline(&self, rep: u32) -> Option<u64> {
        match self.pollables.get(&rep) {
            Some(PollableBacking::Timer { deadline_ns }) => Some(*deadline_ns),
            Some(PollableBacking::FileIn { stream_rep }) => match self.in_streams.get(stream_rep) {
                Some(InputStreamBacking::File { ready_at_ns, .. }) if *ready_at_ns > 0 => {
                    Some(*ready_at_ns)
                }
                _ => None,
            },
            Some(PollableBacking::FileOut { stream_rep }) => {
                match self.out_streams.get(stream_rep) {
                    Some(OutputStreamBacking::File { ready_at_ns, .. }) if *ready_at_ns > 0 => {
                        Some(*ready_at_ns)
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn write_file_stream_inner(
        &mut self,
        rep: u32,
        contents: Vec<u8>,
        sample_latency: bool,
    ) -> Result<(), io::streams::StreamError> {
        let Some(OutputStreamBacking::File {
            path,
            ino,
            offset,
            append,
            ready_at_ns,
        }) = self.out_streams.get(&rep).cloned()
        else {
            return Err(io::streams::StreamError::Closed);
        };
        let now = self.now_ns();
        let next_ready = if sample_latency && !contents.is_empty() {
            let lat_ns = self
                .vfs
                .lock()
                .unwrap()
                .sample_io_latency_ns(crate::vfs::DiskOpKind::Write);
            if lat_ns > 0 {
                ready_at_ns.max(now).saturating_add(lat_ns)
            } else {
                0
            }
        } else {
            0
        };
        let wall_ns = self.wall_clock_ns();
        let res = {
            let mut vfs = self.vfs.lock().unwrap();
            vfs.set_clock_ns(wall_ns);
            if let Some(inode) = ino {
                if append {
                    vfs.append_inode(inode, &contents)
                } else {
                    vfs.write_at_inode(inode, offset, &contents)
                }
            } else if append {
                vfs.append(&path, &contents)
            } else {
                vfs.write_at(&path, offset, &contents)
            }
        };
        match res {
            Ok(n) => {
                self.shared.lock().unwrap().record_trace(
                    self.node_id,
                    detwasm_types::trace_kind::DISK_WRITE,
                    n as u32,
                    [0u8; 32],
                );
                let next_offset = if append { offset } else { offset + n as u64 };
                self.out_streams.insert(
                    rep,
                    OutputStreamBacking::File {
                        path,
                        ino,
                        offset: next_offset,
                        append,
                        ready_at_ns: next_ready,
                    },
                );
                Ok(())
            }
            Err(e) => {
                if let Some(OutputStreamBacking::File {
                    ino: Some(inode), ..
                }) = self.out_streams.remove(&rep)
                {
                    self.vfs.lock().unwrap().release_open_inode(inode);
                }
                let err = self.push_fs_error(e, format!("vfs write error: {e:?}"));
                Err(io::streams::StreamError::LastOperationFailed(err))
            }
        }
    }
}

fn map_vfs_err(e: VfsError) -> filesystem::types::ErrorCode {
    use filesystem::types::ErrorCode;
    match e {
        VfsError::NotFound => ErrorCode::NoEntry,
        VfsError::AlreadyExists => ErrorCode::Exist,
        VfsError::IsDirectory => ErrorCode::IsDirectory,
        VfsError::NotDirectory => ErrorCode::NotDirectory,
        VfsError::NotEmpty => ErrorCode::NotEmpty,
        VfsError::InvalidPath | VfsError::InvalidArgument => ErrorCode::Invalid,
        VfsError::NotPermitted => ErrorCode::NotPermitted,
        VfsError::NoSpace => ErrorCode::InsufficientSpace,
        VfsError::Io => ErrorCode::Io,
        VfsError::Loop => ErrorCode::Loop,
    }
}

fn ns_to_p2_datetime(ns: u64) -> clocks::wall_clock::Datetime {
    clocks::wall_clock::Datetime {
        seconds: ns / 1_000_000_000,
        nanoseconds: (ns % 1_000_000_000) as u32,
    }
}

fn resolve_p2_new_ts(ts: filesystem::types::NewTimestamp, wall_ns: u64) -> Option<u64> {
    match ts {
        filesystem::types::NewTimestamp::NoChange => None,
        filesystem::types::NewTimestamp::Now => Some(wall_ns),
        filesystem::types::NewTimestamp::Timestamp(dt) => Some(
            dt.seconds
                .saturating_mul(1_000_000_000)
                .saturating_add(u64::from(dt.nanoseconds)),
        ),
    }
}

fn map_sock_err(e: SocketErr) -> sockets::network::ErrorCode {
    use sockets::network::ErrorCode;
    match e {
        SocketErr::InvalidState => ErrorCode::InvalidState,
        SocketErr::AddressInUse => ErrorCode::AddressInUse,
        SocketErr::ConnectionRefused => ErrorCode::ConnectionRefused,
        SocketErr::ConnectionReset => ErrorCode::ConnectionReset,
        SocketErr::WouldBlock => ErrorCode::WouldBlock,
        SocketErr::NotFound | SocketErr::Closed => ErrorCode::InvalidState,
        SocketErr::InvalidArgument => ErrorCode::InvalidArgument,
    }
}

fn to_virt_addr(
    addr: sockets::network::IpSocketAddress,
) -> Result<VirtAddr, sockets::network::ErrorCode> {
    match addr {
        sockets::network::IpSocketAddress::Ipv4(v4) => Ok(VirtAddr::v4(
            [v4.address.0, v4.address.1, v4.address.2, v4.address.3],
            v4.port,
        )),
        sockets::network::IpSocketAddress::Ipv6(v6) => Ok(VirtAddr::v6(
            [
                v6.address.0,
                v6.address.1,
                v6.address.2,
                v6.address.3,
                v6.address.4,
                v6.address.5,
                v6.address.6,
                v6.address.7,
            ],
            v6.port,
        )),
    }
}

fn from_virt_addr(v: VirtAddr) -> sockets::network::IpSocketAddress {
    match v.ip {
        VirtIp::V4(ip) => {
            sockets::network::IpSocketAddress::Ipv4(sockets::network::Ipv4SocketAddress {
                port: v.port,
                address: (ip[0], ip[1], ip[2], ip[3]),
            })
        }
        VirtIp::V6(ip) => {
            sockets::network::IpSocketAddress::Ipv6(sockets::network::Ipv6SocketAddress {
                port: v.port,
                flow_info: 0,
                address: (ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7]),
                scope_id: 0,
            })
        }
    }
}

// ============================================================================
// wasi:io/{error, poll, streams}
// ============================================================================

impl io::error::Host for DetWasiP2Host {}

impl Drop for DetWasiP2Host {
    fn drop(&mut self) {
        if let Ok(mut sh) = self.shared.lock() {
            for sid in self.tcp_refs.keys() {
                sh.sockets.close_any(*sid);
            }
            for sid in self.tcp_sockets.values() {
                sh.sockets.close_any(*sid);
            }
            for sid in self.udp_sockets.values() {
                sh.sockets.close_any(*sid);
            }
            sh.sockets.gc_closed_sockets();
        }
        if let Ok(mut vfs) = self.vfs.lock() {
            for d in self.descriptors.values() {
                if let Some(ino) = d.ino {
                    vfs.release_open_inode(ino);
                }
            }
            for s in self.in_streams.values() {
                if let InputStreamBacking::File { ino: Some(ino), .. } = s {
                    vfs.release_open_inode(*ino);
                }
            }
            for s in self.out_streams.values() {
                if let OutputStreamBacking::File { ino: Some(ino), .. } = s {
                    vfs.release_open_inode(*ino);
                }
            }
        }
    }
}

impl io::error::HostError for DetWasiP2Host {
    fn to_debug_string(&mut self, self_: Resource<ResError>) -> wasmtime::Result<String> {
        Ok(self
            .errors
            .get(&self_.rep())
            .map(|e| e.message().to_string())
            .unwrap_or_else(|| "unknown error".to_string()))
    }

    fn drop(&mut self, rep: Resource<ResError>) -> wasmtime::Result<()> {
        self.errors.remove(&rep.rep());
        Ok(())
    }
}

impl io::poll::Host for DetWasiP2Host {
    async fn poll(&mut self, in_: Vec<Resource<ResPollable>>) -> wasmtime::Result<Vec<u32>> {
        if in_.is_empty() || u32::try_from(in_.len()).is_err() {
            return Err(wasmtime::Error::msg(
                "wasi:io/poll.poll called with empty or oversized pollable list",
            ));
        }
        let mut waited_timer = false;
        loop {
            let mut ready = Vec::new();
            for (idx, p) in in_.iter().enumerate() {
                if self.is_pollable_ready(p.rep()) {
                    ready.push(idx as u32);
                }
            }
            if !ready.is_empty() {
                self.wait_handle
                    .deadline_ns
                    .store(NO_DEADLINE, Ordering::Release);
                self.wait_handle.waiting_io.store(false, Ordering::Release);
                if waited_timer {
                    self.virtual_sleeps += 1;
                }
                return Ok(ready);
            }
            let earliest = in_
                .iter()
                .filter_map(|p| self.pollable_deadline(p.rep()))
                .min();
            if let Some(d) = earliest {
                waited_timer = true;
                self.wait_handle.deadline_ns.store(d, Ordering::Release);
            } else {
                self.wait_handle
                    .deadline_ns
                    .store(NO_DEADLINE, Ordering::Release);
            }
            self.wait_handle.waiting_io.store(true, Ordering::Release);
            YieldOnce::new().await;
        }
    }
}

impl io::poll::HostPollable for DetWasiP2Host {
    fn ready(&mut self, self_: Resource<ResPollable>) -> wasmtime::Result<bool> {
        Ok(self.is_pollable_ready(self_.rep()))
    }

    async fn block(&mut self, self_: Resource<ResPollable>) -> wasmtime::Result<()> {
        let mut waited_timer = false;
        while !self.is_pollable_ready(self_.rep()) {
            if let Some(d) = self.pollable_deadline(self_.rep()) {
                waited_timer = true;
                self.wait_handle.deadline_ns.store(d, Ordering::Release);
            } else {
                self.wait_handle
                    .deadline_ns
                    .store(NO_DEADLINE, Ordering::Release);
            }
            self.wait_handle.waiting_io.store(true, Ordering::Release);
            YieldOnce::new().await;
        }
        self.wait_handle
            .deadline_ns
            .store(NO_DEADLINE, Ordering::Release);
        self.wait_handle.waiting_io.store(false, Ordering::Release);
        if waited_timer {
            self.virtual_sleeps += 1;
        }
        Ok(())
    }

    fn drop(&mut self, rep: Resource<ResPollable>) -> wasmtime::Result<()> {
        self.pollables.remove(&rep.rep());
        Ok(())
    }
}

impl io::streams::Host for DetWasiP2Host {}

impl io::streams::HostInputStream for DetWasiP2Host {
    fn read(
        &mut self,
        self_: Resource<ResInputStream>,
        len: u64,
    ) -> wasmtime::Result<Result<Vec<u8>, io::streams::StreamError>> {
        let Some(backing) = self.in_streams.get(&self_.rep()).cloned() else {
            return Ok(Err(io::streams::StreamError::Closed));
        };
        if len == 0 {
            return Ok(Ok(Vec::new()));
        }
        let max_len = usize::try_from(len).unwrap_or(65536).min(1024 * 1024);
        match backing {
            InputStreamBacking::Stdin => {
                let pos = self.stdin_pos;
                if pos >= self.stdin_buf.len() {
                    return Ok(Err(io::streams::StreamError::Closed));
                }
                let end = (pos + max_len).min(self.stdin_buf.len());
                let out = self.stdin_buf[pos..end].to_vec();
                self.stdin_pos = end;
                Ok(Ok(out))
            }
            InputStreamBacking::File {
                path,
                ino,
                offset,
                ready_at_ns,
            } => {
                let now = self.now_ns();
                if ready_at_ns > now {
                    return Ok(Ok(Vec::new()));
                }
                if ready_at_ns == 0 {
                    let lat_ns = self
                        .vfs
                        .lock()
                        .unwrap()
                        .sample_io_latency_ns(crate::vfs::DiskOpKind::Read);
                    if lat_ns > 0 {
                        self.in_streams.insert(
                            self_.rep(),
                            InputStreamBacking::File {
                                path,
                                ino,
                                offset,
                                ready_at_ns: now.saturating_add(lat_ns),
                            },
                        );
                        return Ok(Ok(Vec::new()));
                    }
                }
                let res = {
                    let mut vfs = self.vfs.lock().unwrap();
                    if let Some(inode) = ino {
                        vfs.read_at_inode(inode, offset, max_len)
                    } else {
                        vfs.read_at_with_faults(&path, offset, max_len)
                    }
                };
                match res {
                    Ok(bytes) if bytes.is_empty() => {
                        self.in_streams.insert(
                            self_.rep(),
                            InputStreamBacking::File {
                                path,
                                ino,
                                offset,
                                ready_at_ns: 0,
                            },
                        );
                        Ok(Err(io::streams::StreamError::Closed))
                    }
                    Ok(bytes) => {
                        let next_off = offset + bytes.len() as u64;
                        self.in_streams.insert(
                            self_.rep(),
                            InputStreamBacking::File {
                                path,
                                ino,
                                offset: next_off,
                                ready_at_ns: 0,
                            },
                        );
                        Ok(Ok(bytes))
                    }
                    Err(e) => {
                        self.in_streams.insert(
                            self_.rep(),
                            InputStreamBacking::File {
                                path,
                                ino,
                                offset,
                                ready_at_ns: 0,
                            },
                        );
                        let err = self.push_fs_error(e, format!("vfs read error: {e:?}"));
                        Ok(Err(io::streams::StreamError::LastOperationFailed(err)))
                    }
                }
            }
            InputStreamBacking::Socket { sock } => {
                let res = self.shared.lock().unwrap().sockets.recv(sock, max_len);
                match res {
                    Ok(bytes) if bytes.is_empty() => Ok(Err(io::streams::StreamError::Closed)),
                    Ok(bytes) => Ok(Ok(bytes)),
                    Err(SocketErr::WouldBlock) => Ok(Ok(Vec::new())),
                    Err(e) => {
                        let err = self.push_net_error(e, format!("socket recv error: {e:?}"));
                        Ok(Err(io::streams::StreamError::LastOperationFailed(err)))
                    }
                }
            }
        }
    }

    async fn blocking_read(
        &mut self,
        self_: Resource<ResInputStream>,
        len: u64,
    ) -> wasmtime::Result<Result<Vec<u8>, io::streams::StreamError>> {
        if len == 0 {
            return Ok(Ok(Vec::new()));
        }
        loop {
            match self.read(Resource::new_borrow(self_.rep()), len)? {
                Ok(bytes) if bytes.is_empty() => {
                    let deadline = match self.in_streams.get(&self_.rep()) {
                        Some(InputStreamBacking::File { ready_at_ns, .. }) if *ready_at_ns > 0 => {
                            *ready_at_ns
                        }
                        _ => NO_DEADLINE,
                    };
                    self.wait_handle
                        .deadline_ns
                        .store(deadline, Ordering::Release);
                    self.wait_handle.waiting_io.store(true, Ordering::Release);
                    YieldOnce::new().await;
                    self.wait_handle
                        .deadline_ns
                        .store(NO_DEADLINE, Ordering::Release);
                    self.wait_handle.waiting_io.store(false, Ordering::Release);
                }
                other => return Ok(other),
            }
        }
    }

    fn skip(
        &mut self,
        self_: Resource<ResInputStream>,
        len: u64,
    ) -> wasmtime::Result<Result<u64, io::streams::StreamError>> {
        match self.read(self_, len)? {
            Ok(b) => Ok(Ok(b.len() as u64)),
            Err(e) => Ok(Err(e)),
        }
    }

    async fn blocking_skip(
        &mut self,
        self_: Resource<ResInputStream>,
        len: u64,
    ) -> wasmtime::Result<Result<u64, io::streams::StreamError>> {
        match self.blocking_read(self_, len).await? {
            Ok(b) => Ok(Ok(b.len() as u64)),
            Err(e) => Ok(Err(e)),
        }
    }

    fn subscribe(
        &mut self,
        self_: Resource<ResInputStream>,
    ) -> wasmtime::Result<Resource<ResPollable>> {
        let now = self.now_ns();
        let rep = self_.rep();
        let p = match self.in_streams.get_mut(&rep) {
            Some(InputStreamBacking::Socket { sock }) => PollableBacking::Socket { sock: *sock },
            Some(InputStreamBacking::File { ready_at_ns, .. }) => {
                if *ready_at_ns == 0 {
                    let lat_ns = self
                        .vfs
                        .lock()
                        .unwrap()
                        .sample_io_latency_ns(crate::vfs::DiskOpKind::Read);
                    if lat_ns > 0 {
                        *ready_at_ns = now.saturating_add(lat_ns);
                    }
                }
                PollableBacking::FileIn { stream_rep: rep }
            }
            _ => PollableBacking::AlwaysReady,
        };
        Ok(self.push_pollable(p))
    }

    fn drop(&mut self, rep: Resource<ResInputStream>) -> wasmtime::Result<()> {
        match self.in_streams.remove(&rep.rep()) {
            Some(InputStreamBacking::File { ino: Some(ino), .. }) => {
                self.vfs.lock().unwrap().release_open_inode(ino);
            }
            Some(InputStreamBacking::Socket { sock }) => {
                self.release_tcp(sock);
            }
            _ => {}
        }
        Ok(())
    }
}

impl io::streams::HostOutputStream for DetWasiP2Host {
    fn check_write(
        &mut self,
        self_: Resource<ResOutputStream>,
    ) -> wasmtime::Result<Result<u64, io::streams::StreamError>> {
        match self.out_streams.get(&self_.rep()) {
            Some(OutputStreamBacking::Socket { sock }) => {
                let sock = *sock;
                let res = {
                    let sh = self.shared.lock().unwrap();
                    let now = sh.now;
                    sh.sockets.tcp_send_avail_at(sock, now)
                };
                match res {
                    Ok(avail) => Ok(Ok(avail as u64)),
                    Err(SocketErr::Closed | SocketErr::ConnectionReset) => {
                        Ok(Err(io::streams::StreamError::Closed))
                    }
                    Err(e) => {
                        let err =
                            self.push_net_error(e, format!("socket check_write error: {e:?}"));
                        Ok(Err(io::streams::StreamError::LastOperationFailed(err)))
                    }
                }
            }
            Some(OutputStreamBacking::File { ready_at_ns, .. }) => {
                let now = self.now_ns();
                if *ready_at_ns > now {
                    Ok(Ok(0))
                } else {
                    Ok(Ok(65536))
                }
            }
            Some(_) => Ok(Ok(65536)),
            None => Ok(Err(io::streams::StreamError::Closed)),
        }
    }

    fn write(
        &mut self,
        self_: Resource<ResOutputStream>,
        contents: Vec<u8>,
    ) -> wasmtime::Result<Result<(), io::streams::StreamError>> {
        let Some(backing) = self.out_streams.get(&self_.rep()).cloned() else {
            return Ok(Err(io::streams::StreamError::Closed));
        };
        match backing {
            OutputStreamBacking::Stdout => {
                append_bounded_stdio(&mut self.stdout_buf, &contents);
                Ok(Ok(()))
            }
            OutputStreamBacking::Stderr => {
                append_bounded_stdio(&mut self.stderr_buf, &contents);
                Ok(Ok(()))
            }
            OutputStreamBacking::File { .. } => {
                Ok(self.write_file_stream_inner(self_.rep(), contents, true))
            }
            OutputStreamBacking::Socket { sock } => {
                let res = {
                    let mut sh = self.shared.lock().unwrap();
                    let now = sh.now;
                    match sh.sockets.tcp_send_avail_at(sock, now) {
                        Ok(avail) if contents.len() > avail => Err(SocketErr::WouldBlock),
                        Ok(_) => {
                            let r = sh.sockets.send_at(sock, &contents, now);
                            if let Ok(n) = r {
                                if n > 0 {
                                    sh.io_progress = true;
                                }
                                Ok(n)
                            } else {
                                r
                            }
                        }
                        Err(e) => Err(e),
                    }
                };
                match res {
                    Ok(_) => Ok(Ok(())),
                    Err(SocketErr::Closed | SocketErr::ConnectionReset) => {
                        Ok(Err(io::streams::StreamError::Closed))
                    }
                    Err(e) => {
                        if e != SocketErr::WouldBlock
                            && let Some(OutputStreamBacking::Socket { sock }) =
                                self.out_streams.remove(&self_.rep())
                        {
                            self.release_tcp(sock);
                        }
                        let err = self.push_net_error(
                            e,
                            format!(
                                "socket write error (exceeds check-write window or blocked): {e:?}"
                            ),
                        );
                        Ok(Err(io::streams::StreamError::LastOperationFailed(err)))
                    }
                }
            }
        }
    }

    async fn blocking_write_and_flush(
        &mut self,
        self_: Resource<ResOutputStream>,
        contents: Vec<u8>,
    ) -> wasmtime::Result<Result<(), io::streams::StreamError>> {
        let Some(backing) = self.out_streams.get(&self_.rep()).cloned() else {
            return Ok(Err(io::streams::StreamError::Closed));
        };
        if let OutputStreamBacking::Socket { sock } = backing {
            let mut offset = 0usize;
            while offset < contents.len() {
                let res = {
                    let mut sh = self.shared.lock().unwrap();
                    let now = sh.now;
                    let r = sh.sockets.send_at(sock, &contents[offset..], now);
                    if let Ok(n) = r
                        && n > 0
                    {
                        sh.io_progress = true;
                    }
                    r
                };
                match res {
                    Ok(n) if n > 0 => offset += n,
                    Ok(_) | Err(SocketErr::WouldBlock) => {
                        self.wait_handle
                            .deadline_ns
                            .store(NO_DEADLINE, Ordering::Release);
                        self.wait_handle.waiting_io.store(true, Ordering::Release);
                        YieldOnce::new().await;
                        self.wait_handle.waiting_io.store(false, Ordering::Release);
                    }
                    Err(SocketErr::Closed | SocketErr::ConnectionReset) => {
                        return Ok(Err(io::streams::StreamError::Closed));
                    }
                    Err(e) => {
                        if let Some(OutputStreamBacking::Socket { sock }) =
                            self.out_streams.remove(&self_.rep())
                        {
                            self.release_tcp(sock);
                        }
                        let err = self.push_net_error(e, format!("socket send error: {e:?}"));
                        return Ok(Err(io::streams::StreamError::LastOperationFailed(err)));
                    }
                }
            }
            return Ok(Ok(()));
        }
        if let OutputStreamBacking::File { ready_at_ns, .. } = backing {
            let now = self.now_ns();
            if ready_at_ns > now {
                self.wait_disk_latency(ready_at_ns - now).await;
            }
            let lat_ns = self
                .vfs
                .lock()
                .unwrap()
                .sample_io_latency_ns(crate::vfs::DiskOpKind::Write);
            self.wait_disk_latency(lat_ns).await;
            return Ok(self.write_file_stream_inner(self_.rep(), contents, false));
        }
        self.write(self_, contents)
    }

    fn flush(
        &mut self,
        _self_: Resource<ResOutputStream>,
    ) -> wasmtime::Result<Result<(), io::streams::StreamError>> {
        Ok(Ok(()))
    }

    fn blocking_flush(
        &mut self,
        _self_: Resource<ResOutputStream>,
    ) -> wasmtime::Result<Result<(), io::streams::StreamError>> {
        Ok(Ok(()))
    }

    fn subscribe(
        &mut self,
        self_: Resource<ResOutputStream>,
    ) -> wasmtime::Result<Resource<ResPollable>> {
        let rep = self_.rep();
        let backing = match self.out_streams.get(&rep) {
            Some(OutputStreamBacking::Socket { sock }) => {
                PollableBacking::TcpWritable { sock: *sock }
            }
            Some(OutputStreamBacking::File { .. }) => PollableBacking::FileOut { stream_rep: rep },
            _ => PollableBacking::AlwaysReady,
        };
        Ok(self.push_pollable(backing))
    }

    fn write_zeroes(
        &mut self,
        self_: Resource<ResOutputStream>,
        len: u64,
    ) -> wasmtime::Result<Result<(), io::streams::StreamError>> {
        let n = usize::try_from(len).unwrap_or(65536).min(1024 * 1024);
        self.write(self_, vec![0u8; n])
    }

    async fn blocking_write_zeroes_and_flush(
        &mut self,
        self_: Resource<ResOutputStream>,
        len: u64,
    ) -> wasmtime::Result<Result<(), io::streams::StreamError>> {
        let n = usize::try_from(len).unwrap_or(65536).min(1024 * 1024);
        self.blocking_write_and_flush(self_, vec![0u8; n]).await
    }

    fn splice(
        &mut self,
        self_: Resource<ResOutputStream>,
        src: Resource<ResInputStream>,
        len: u64,
    ) -> wasmtime::Result<Result<u64, io::streams::StreamError>> {
        // Clamp source read to destination write budget per wasi:io/streams.splice so bytes are
        // never silently consumed and dropped on destination backpressure.
        let avail = match self.check_write(Resource::new_borrow(self_.rep()))? {
            Ok(n) => n,
            Err(e) => return Ok(Err(e)),
        };
        let to_copy = len.min(avail);
        if to_copy == 0 {
            return Ok(Ok(0));
        }
        match io::streams::HostInputStream::read(self, src, to_copy)? {
            Ok(bytes) => {
                let n = bytes.len() as u64;
                match self.write(self_, bytes)? {
                    Ok(()) => Ok(Ok(n)),
                    Err(e) => Ok(Err(e)),
                }
            }
            Err(e) => Ok(Err(e)),
        }
    }

    async fn blocking_splice(
        &mut self,
        self_: Resource<ResOutputStream>,
        src: Resource<ResInputStream>,
        len: u64,
    ) -> wasmtime::Result<Result<u64, io::streams::StreamError>> {
        if len == 0 {
            return Ok(Ok(0));
        }
        let chunk = match io::streams::HostInputStream::blocking_read(self, src, len).await? {
            Ok(bytes) => bytes,
            Err(e) => return Ok(Err(e)),
        };
        let n = chunk.len() as u64;
        match self.blocking_write_and_flush(self_, chunk).await? {
            Ok(()) => Ok(Ok(n)),
            Err(e) => Ok(Err(e)),
        }
    }

    fn drop(&mut self, rep: Resource<ResOutputStream>) -> wasmtime::Result<()> {
        match self.out_streams.remove(&rep.rep()) {
            Some(OutputStreamBacking::File { ino: Some(ino), .. }) => {
                self.vfs.lock().unwrap().release_open_inode(ino);
            }
            Some(OutputStreamBacking::Socket { sock }) => {
                self.release_tcp(sock);
            }
            _ => {}
        }
        Ok(())
    }
}

// ============================================================================
// wasi:clocks/{monotonic-clock, wall-clock, timezone}
// ============================================================================

impl clocks::monotonic_clock::Host for DetWasiP2Host {
    fn now(&mut self) -> wasmtime::Result<clocks::monotonic_clock::Instant> {
        Ok(self.local_monotonic_ns())
    }

    fn resolution(&mut self) -> wasmtime::Result<clocks::monotonic_clock::Duration> {
        Ok(1_000)
    }

    fn subscribe_instant(
        &mut self,
        when: clocks::monotonic_clock::Instant,
    ) -> wasmtime::Result<Resource<ResPollable>> {
        let global_deadline =
            local_monotonic_to_global_ns(when, self.clock_offset_ns, self.clock_drift_ppm);
        Ok(self.push_pollable(PollableBacking::Timer {
            deadline_ns: global_deadline,
        }))
    }

    fn subscribe_duration(
        &mut self,
        when: clocks::monotonic_clock::Duration,
    ) -> wasmtime::Result<Resource<ResPollable>> {
        let local_target = self.local_monotonic_ns().saturating_add(when);
        let global_deadline =
            local_monotonic_to_global_ns(local_target, self.clock_offset_ns, self.clock_drift_ppm);
        Ok(self.push_pollable(PollableBacking::Timer {
            deadline_ns: global_deadline,
        }))
    }
}

impl clocks::timezone::Host for DetWasiP2Host {
    fn display(
        &mut self,
        _when: clocks::wall_clock::Datetime,
    ) -> wasmtime::Result<clocks::timezone::TimezoneDisplay> {
        Ok(clocks::timezone::TimezoneDisplay {
            utc_offset: 0,
            name: "UTC".to_string(),
            in_daylight_saving_time: false,
        })
    }

    fn utc_offset(&mut self, _when: clocks::wall_clock::Datetime) -> wasmtime::Result<i32> {
        Ok(0)
    }
}

impl clocks::wall_clock::Host for DetWasiP2Host {
    fn now(&mut self) -> wasmtime::Result<clocks::wall_clock::Datetime> {
        let wall_ns = self.wall_clock_ns();
        Ok(clocks::wall_clock::Datetime {
            seconds: wall_ns / 1_000_000_000,
            nanoseconds: (wall_ns % 1_000_000_000) as u32,
        })
    }

    fn resolution(&mut self) -> wasmtime::Result<clocks::wall_clock::Datetime> {
        Ok(clocks::wall_clock::Datetime {
            seconds: 0,
            nanoseconds: 1_000,
        })
    }
}

// ============================================================================
// wasi:random/{random, insecure, insecure-seed}
// ============================================================================

impl random::random::Host for DetWasiP2Host {
    fn get_random_bytes(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
        const MAX_RANDOM_BYTES: u64 = 1024 * 1024;
        if len > MAX_RANDOM_BYTES {
            return Err(wasmtime::Error::msg(format!(
                "wasi:random/random.get-random-bytes length {len} exceeds 1 MiB limit"
            )));
        }
        let mut buf = vec![0u8; len as usize];
        self.rng.fill_bytes(&mut buf);
        Ok(buf)
    }

    fn get_random_u64(&mut self) -> wasmtime::Result<u64> {
        Ok(self.rng.next_u64())
    }
}

impl random::insecure::Host for DetWasiP2Host {
    fn get_insecure_random_bytes(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
        const MAX_RANDOM_BYTES: u64 = 1024 * 1024;
        if len > MAX_RANDOM_BYTES {
            return Err(wasmtime::Error::msg(format!(
                "wasi:random/insecure.get-insecure-random-bytes length {len} exceeds 1 MiB limit"
            )));
        }
        let mut buf = vec![0u8; len as usize];
        self.insecure_rng.fill_bytes(&mut buf);
        Ok(buf)
    }

    fn get_insecure_random_u64(&mut self) -> wasmtime::Result<u64> {
        Ok(self.insecure_rng.next_u64())
    }
}

impl random::insecure_seed::Host for DetWasiP2Host {
    fn insecure_seed(&mut self) -> wasmtime::Result<(u64, u64)> {
        Ok(self.insecure_seed)
    }
}

// ============================================================================
// wasi:cli/*
// ============================================================================

impl cli::environment::Host for DetWasiP2Host {
    fn get_environment(&mut self) -> wasmtime::Result<Vec<(String, String)>> {
        Ok(self.env.clone())
    }

    fn get_arguments(&mut self) -> wasmtime::Result<Vec<String>> {
        Ok(self.args.clone())
    }

    fn initial_cwd(&mut self) -> wasmtime::Result<Option<String>> {
        Ok(Some("/".to_string()))
    }
}

impl cli::exit::Host for DetWasiP2Host {
    fn exit(&mut self, status: Result<(), ()>) -> wasmtime::Result<()> {
        let code = if status.is_ok() { 0 } else { 1 };
        self.exit_code = Some(code);
        Err(wasmtime::Error::new(DetWasiExit(code)))
    }

    fn exit_with_code(&mut self, status_code: u8) -> wasmtime::Result<()> {
        let code = i32::from(status_code);
        self.exit_code = Some(code);
        Err(wasmtime::Error::new(DetWasiExit(code)))
    }
}

impl cli::stdin::Host for DetWasiP2Host {
    fn get_stdin(&mut self) -> wasmtime::Result<Resource<ResInputStream>> {
        Ok(self.push_in_stream(InputStreamBacking::Stdin))
    }
}

impl cli::stdout::Host for DetWasiP2Host {
    fn get_stdout(&mut self) -> wasmtime::Result<Resource<ResOutputStream>> {
        Ok(self.push_out_stream(OutputStreamBacking::Stdout))
    }
}

impl cli::stderr::Host for DetWasiP2Host {
    fn get_stderr(&mut self) -> wasmtime::Result<Resource<ResOutputStream>> {
        Ok(self.push_out_stream(OutputStreamBacking::Stderr))
    }
}

impl cli::terminal_input::Host for DetWasiP2Host {}
impl cli::terminal_input::HostTerminalInput for DetWasiP2Host {
    fn drop(&mut self, _rep: Resource<ResTerminalIn>) -> wasmtime::Result<()> {
        Ok(())
    }
}

impl cli::terminal_output::Host for DetWasiP2Host {}
impl cli::terminal_output::HostTerminalOutput for DetWasiP2Host {
    fn drop(&mut self, _rep: Resource<ResTerminalOut>) -> wasmtime::Result<()> {
        Ok(())
    }
}

impl cli::terminal_stdin::Host for DetWasiP2Host {
    fn get_terminal_stdin(&mut self) -> wasmtime::Result<Option<Resource<ResTerminalIn>>> {
        Ok(None)
    }
}

impl cli::terminal_stdout::Host for DetWasiP2Host {
    fn get_terminal_stdout(&mut self) -> wasmtime::Result<Option<Resource<ResTerminalOut>>> {
        Ok(None)
    }
}

impl cli::terminal_stderr::Host for DetWasiP2Host {
    fn get_terminal_stderr(&mut self) -> wasmtime::Result<Option<Resource<ResTerminalOut>>> {
        Ok(None)
    }
}

// ============================================================================
// wasi:filesystem/{preopens, types}
// ============================================================================

impl filesystem::preopens::Host for DetWasiP2Host {
    fn get_directories(&mut self) -> wasmtime::Result<Vec<(Resource<ResDescriptor>, String)>> {
        let root = self.push_descriptor(DescriptorBacking {
            path: "/".to_string(),
            ino: None,
            is_dir: true,
            readable: true,
            writable: true,
            mutate_directory: true,
        });
        Ok(vec![(root, "/".to_string())])
    }
}

impl filesystem::types::Host for DetWasiP2Host {
    fn filesystem_error_code(
        &mut self,
        err: Resource<ResError>,
    ) -> wasmtime::Result<Option<filesystem::types::ErrorCode>> {
        Ok(match self.errors.get(&err.rep()) {
            Some(HostErrorKind::Fs(e, _)) => Some(map_vfs_err(*e)),
            _ => None,
        })
    }
}

impl filesystem::types::HostDirectoryEntryStream for DetWasiP2Host {
    fn read_directory_entry(
        &mut self,
        self_: Resource<ResDirStream>,
    ) -> wasmtime::Result<
        Result<Option<filesystem::types::DirectoryEntry>, filesystem::types::ErrorCode>,
    > {
        let Some(ds) = self.dir_streams.get_mut(&self_.rep()) else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if ds.cursor >= ds.entries.len() {
            return Ok(Ok(None));
        }
        let e = ds.entries[ds.cursor].clone();
        ds.cursor += 1;
        let ty = match e.file_type {
            VfsFileType::Directory => filesystem::types::DescriptorType::Directory,
            VfsFileType::RegularFile => filesystem::types::DescriptorType::RegularFile,
            VfsFileType::SymbolicLink => filesystem::types::DescriptorType::SymbolicLink,
        };
        Ok(Ok(Some(filesystem::types::DirectoryEntry {
            type_: ty,
            name: e.name,
        })))
    }

    fn drop(&mut self, rep: Resource<ResDirStream>) -> wasmtime::Result<()> {
        self.dir_streams.remove(&rep.rep());
        Ok(())
    }
}

impl filesystem::types::HostDescriptor for DetWasiP2Host {
    fn read_via_stream(
        &mut self,
        self_: Resource<ResDescriptor>,
        offset: filesystem::types::Filesize,
    ) -> wasmtime::Result<Result<Resource<ResInputStream>, filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if d.is_dir {
            return Ok(Err(filesystem::types::ErrorCode::IsDirectory));
        }
        if !d.readable {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        }
        if let Some(ino) = d.ino {
            self.vfs.lock().unwrap().retain_open_inode(ino);
        }
        Ok(Ok(self.push_in_stream(InputStreamBacking::File {
            path: d.path,
            ino: d.ino,
            offset,
            ready_at_ns: 0,
        })))
    }

    fn write_via_stream(
        &mut self,
        self_: Resource<ResDescriptor>,
        offset: filesystem::types::Filesize,
    ) -> wasmtime::Result<Result<Resource<ResOutputStream>, filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if d.is_dir {
            return Ok(Err(filesystem::types::ErrorCode::IsDirectory));
        }
        if !d.writable {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }
        if let Some(ino) = d.ino {
            self.vfs.lock().unwrap().retain_open_inode(ino);
        }
        Ok(Ok(self.push_out_stream(OutputStreamBacking::File {
            path: d.path,
            ino: d.ino,
            offset,
            append: false,
            ready_at_ns: 0,
        })))
    }

    fn append_via_stream(
        &mut self,
        self_: Resource<ResDescriptor>,
    ) -> wasmtime::Result<Result<Resource<ResOutputStream>, filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if d.is_dir {
            return Ok(Err(filesystem::types::ErrorCode::IsDirectory));
        }
        if !d.writable {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }
        if let Some(ino) = d.ino {
            self.vfs.lock().unwrap().retain_open_inode(ino);
        }
        Ok(Ok(self.push_out_stream(OutputStreamBacking::File {
            path: d.path,
            ino: d.ino,
            offset: 0,
            append: true,
            ready_at_ns: 0,
        })))
    }

    fn advise(
        &mut self,
        _self_: Resource<ResDescriptor>,
        _offset: filesystem::types::Filesize,
        _length: filesystem::types::Filesize,
        _advice: filesystem::types::Advice,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(Ok(()))
    }

    async fn sync_data(
        &mut self,
        self_: Resource<ResDescriptor>,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        let lat_ns = self
            .vfs
            .lock()
            .unwrap()
            .sample_io_latency_ns(crate::vfs::DiskOpKind::Sync);
        // Yield BEFORE committing the sync barrier so a mid-fsync crash leaves writes un-flushed
        // and other nodes continue advancing independently on the shared cluster clock.
        self.wait_disk_latency(lat_ns).await;
        let res = {
            let mut vfs = self.vfs.lock().unwrap();
            if d.is_dir {
                vfs.sync_dir(&d.path).map_err(map_vfs_err)
            } else if let Some(ino) = d.ino {
                vfs.sync_inode_data(ino).map_err(map_vfs_err)
            } else {
                vfs.sync_file_data(&d.path).map_err(map_vfs_err)
            }
        };
        if res.is_ok() {
            self.shared.lock().unwrap().record_trace(
                self.node_id,
                detwasm_types::trace_kind::SYNC_COMMIT,
                0,
                [0u8; 32],
            );
        }
        Ok(res)
    }

    fn get_flags(
        &mut self,
        self_: Resource<ResDescriptor>,
    ) -> wasmtime::Result<Result<filesystem::types::DescriptorFlags, filesystem::types::ErrorCode>>
    {
        let Some(d) = self.descriptors.get(&self_.rep()) else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        let mut flags = filesystem::types::DescriptorFlags::empty();
        if d.readable {
            flags |= filesystem::types::DescriptorFlags::READ;
        }
        if d.writable {
            flags |= filesystem::types::DescriptorFlags::WRITE;
        }
        if d.mutate_directory {
            flags |= filesystem::types::DescriptorFlags::MUTATE_DIRECTORY;
        }
        Ok(Ok(flags))
    }

    fn get_type(
        &mut self,
        self_: Resource<ResDescriptor>,
    ) -> wasmtime::Result<Result<filesystem::types::DescriptorType, filesystem::types::ErrorCode>>
    {
        let Some(d) = self.descriptors.get(&self_.rep()) else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        Ok(Ok(if d.is_dir {
            filesystem::types::DescriptorType::Directory
        } else {
            filesystem::types::DescriptorType::RegularFile
        }))
    }

    fn set_size(
        &mut self,
        self_: Resource<ResDescriptor>,
        size: filesystem::types::Filesize,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if d.is_dir {
            return Ok(Err(filesystem::types::ErrorCode::IsDirectory));
        }
        if !d.writable {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }
        let mut vfs = self.vfs.lock().unwrap();
        let res = if let Some(ino) = d.ino {
            vfs.set_size_inode(ino, size)
        } else {
            vfs.set_size(&d.path, size)
        };
        Ok(res.map_err(map_vfs_err))
    }

    fn set_times(
        &mut self,
        self_: Resource<ResDescriptor>,
        data_access_timestamp: filesystem::types::NewTimestamp,
        data_modification_timestamp: filesystem::types::NewTimestamp,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !d.writable && !d.mutate_directory {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }
        let wall_ns = self.wall_clock_ns();
        let atime = resolve_p2_new_ts(data_access_timestamp, wall_ns);
        let mtime = resolve_p2_new_ts(data_modification_timestamp, wall_ns);
        let mut vfs = self.vfs.lock().unwrap();
        vfs.set_clock_ns(wall_ns);
        let res = if let Some(ino) = d.ino {
            vfs.set_times_inode(ino, atime, mtime)
        } else {
            vfs.set_times(&d.path, atime, mtime, true)
        };
        Ok(res.map_err(map_vfs_err))
    }

    async fn read(
        &mut self,
        self_: Resource<ResDescriptor>,
        length: filesystem::types::Filesize,
        offset: filesystem::types::Filesize,
    ) -> wasmtime::Result<Result<(Vec<u8>, bool), filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !d.readable {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        }
        let max_len = usize::try_from(length)
            .unwrap_or(65536)
            .min(4 * 1024 * 1024);
        let lat_ns = self
            .vfs
            .lock()
            .unwrap()
            .sample_io_latency_ns(crate::vfs::DiskOpKind::Read);
        self.wait_disk_latency(lat_ns).await;
        let res = {
            let mut vfs = self.vfs.lock().unwrap();
            let read_res = if let Some(ino) = d.ino {
                vfs.read_at_inode(ino, offset, max_len)
            } else {
                vfs.read_at_with_faults(&d.path, offset, max_len)
            };
            read_res.map(|bytes| {
                let file_size = if let Some(ino) = d.ino {
                    vfs.stat_inode(ino).map(|s| s.size).ok()
                } else {
                    vfs.stat(&d.path).map(|s| s.size).ok()
                };
                // Report EOF against file size so zero-length reads before EOF return eof=false.
                let eof = match file_size {
                    Some(size) => offset >= size || (length > 0 && bytes.is_empty()),
                    None => length > 0 && bytes.is_empty(),
                };
                (bytes, eof)
            })
        };
        match res {
            Ok((bytes, eof)) => Ok(Ok((bytes, eof))),
            Err(e) => Ok(Err(map_vfs_err(e))),
        }
    }

    async fn write(
        &mut self,
        self_: Resource<ResDescriptor>,
        buffer: Vec<u8>,
        offset: filesystem::types::Filesize,
    ) -> wasmtime::Result<Result<filesystem::types::Filesize, filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !d.writable {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }
        let lat_ns = self
            .vfs
            .lock()
            .unwrap()
            .sample_io_latency_ns(crate::vfs::DiskOpKind::Write);
        self.wait_disk_latency(lat_ns).await;
        let wall_ns = self.wall_clock_ns();
        let res = {
            let mut vfs = self.vfs.lock().unwrap();
            vfs.set_clock_ns(wall_ns);
            if let Some(ino) = d.ino {
                vfs.write_at_inode(ino, offset, &buffer)
            } else {
                vfs.write_at(&d.path, offset, &buffer)
            }
        };
        match res {
            Ok(n) => {
                self.shared.lock().unwrap().record_trace(
                    self.node_id,
                    detwasm_types::trace_kind::DISK_WRITE,
                    n as u32,
                    [0u8; 32],
                );
                Ok(Ok(n as u64))
            }
            Err(e) => Ok(Err(map_vfs_err(e))),
        }
    }

    fn read_directory(
        &mut self,
        self_: Resource<ResDescriptor>,
    ) -> wasmtime::Result<Result<Resource<ResDirStream>, filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !d.readable {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        }
        let res = self.vfs.lock().unwrap().readdir(&d.path);
        match res {
            Ok(entries) => {
                let r = self.alloc_rep();
                self.dir_streams
                    .insert(r, DirStreamBacking { entries, cursor: 0 });
                Ok(Ok(Resource::new_own(r)))
            }
            Err(e) => Ok(Err(map_vfs_err(e))),
        }
    }

    async fn sync(
        &mut self,
        self_: Resource<ResDescriptor>,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        let lat_ns = self
            .vfs
            .lock()
            .unwrap()
            .sample_io_latency_ns(crate::vfs::DiskOpKind::Sync);
        // Yield BEFORE committing the sync barrier so a mid-fsync crash leaves writes un-flushed
        // and other nodes continue advancing independently on the shared cluster clock.
        self.wait_disk_latency(lat_ns).await;
        let res = {
            let mut vfs = self.vfs.lock().unwrap();
            if d.is_dir {
                vfs.sync_dir(&d.path).map_err(map_vfs_err)
            } else if let Some(ino) = d.ino {
                vfs.sync_inode(ino).map_err(map_vfs_err)
            } else {
                vfs.sync_file(&d.path).map_err(map_vfs_err)
            }
        };
        if res.is_ok() {
            self.shared.lock().unwrap().record_trace(
                self.node_id,
                detwasm_types::trace_kind::SYNC_COMMIT,
                u32::from(d.is_dir),
                [0u8; 32],
            );
        }
        Ok(res)
    }

    fn create_directory_at(
        &mut self,
        self_: Resource<ResDescriptor>,
        path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !d.is_dir {
            return Ok(Err(filesystem::types::ErrorCode::NotDirectory));
        }
        if !d.mutate_directory {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }
        let mut vfs = self.vfs.lock().unwrap();
        let full = match resolve_contained_path(&vfs, &d.path, &path, false) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        Ok(vfs.mkdir(&full).map_err(map_vfs_err))
    }

    fn stat(
        &mut self,
        self_: Resource<ResDescriptor>,
    ) -> wasmtime::Result<Result<filesystem::types::DescriptorStat, filesystem::types::ErrorCode>>
    {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        let stat_res = {
            let vfs = self.vfs.lock().unwrap();
            if let Some(ino) = d.ino {
                vfs.stat_inode(ino)
            } else {
                vfs.stat(&d.path)
            }
        };
        match stat_res {
            Ok(st) => {
                let ty = match st.file_type {
                    VfsFileType::Directory => filesystem::types::DescriptorType::Directory,
                    VfsFileType::RegularFile => filesystem::types::DescriptorType::RegularFile,
                    VfsFileType::SymbolicLink => filesystem::types::DescriptorType::SymbolicLink,
                };
                Ok(Ok(filesystem::types::DescriptorStat {
                    type_: ty,
                    link_count: st.nlink,
                    size: st.size,
                    data_access_timestamp: Some(ns_to_p2_datetime(st.atime_ns)),
                    data_modification_timestamp: Some(ns_to_p2_datetime(st.mtime_ns)),
                    status_change_timestamp: Some(ns_to_p2_datetime(st.ctime_ns)),
                }))
            }
            Err(e) => Ok(Err(map_vfs_err(e))),
        }
    }

    fn stat_at(
        &mut self,
        self_: Resource<ResDescriptor>,
        path_flags: filesystem::types::PathFlags,
        path: String,
    ) -> wasmtime::Result<Result<filesystem::types::DescriptorStat, filesystem::types::ErrorCode>>
    {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !d.is_dir {
            return Ok(Err(filesystem::types::ErrorCode::NotDirectory));
        }
        let follow = path_flags.contains(filesystem::types::PathFlags::SYMLINK_FOLLOW);
        let stat_res = {
            let vfs = self.vfs.lock().unwrap();
            resolve_contained_path(&vfs, &d.path, &path, follow)
                .and_then(|full| vfs.stat_with_follow(&full, follow))
        };
        match stat_res {
            Ok(st) => {
                let ty = match st.file_type {
                    VfsFileType::Directory => filesystem::types::DescriptorType::Directory,
                    VfsFileType::RegularFile => filesystem::types::DescriptorType::RegularFile,
                    VfsFileType::SymbolicLink => filesystem::types::DescriptorType::SymbolicLink,
                };
                Ok(Ok(filesystem::types::DescriptorStat {
                    type_: ty,
                    link_count: st.nlink,
                    size: st.size,
                    data_access_timestamp: Some(ns_to_p2_datetime(st.atime_ns)),
                    data_modification_timestamp: Some(ns_to_p2_datetime(st.mtime_ns)),
                    status_change_timestamp: Some(ns_to_p2_datetime(st.ctime_ns)),
                }))
            }
            Err(e) => Ok(Err(map_vfs_err(e))),
        }
    }

    fn set_times_at(
        &mut self,
        self_: Resource<ResDescriptor>,
        path_flags: filesystem::types::PathFlags,
        path: String,
        data_access_timestamp: filesystem::types::NewTimestamp,
        data_modification_timestamp: filesystem::types::NewTimestamp,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !d.is_dir {
            return Ok(Err(filesystem::types::ErrorCode::NotDirectory));
        }
        if !d.mutate_directory && !d.writable {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }
        let follow = path_flags.contains(filesystem::types::PathFlags::SYMLINK_FOLLOW);
        let wall_ns = self.wall_clock_ns();
        let atime = resolve_p2_new_ts(data_access_timestamp, wall_ns);
        let mtime = resolve_p2_new_ts(data_modification_timestamp, wall_ns);
        let mut vfs = self.vfs.lock().unwrap();
        let full = match resolve_contained_path(&vfs, &d.path, &path, follow) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        vfs.set_clock_ns(wall_ns);
        Ok(vfs
            .set_times(&full, atime, mtime, follow)
            .map_err(map_vfs_err))
    }

    fn link_at(
        &mut self,
        self_: Resource<ResDescriptor>,
        old_path_flags: filesystem::types::PathFlags,
        old_path: String,
        new_descriptor: Resource<ResDescriptor>,
        new_path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        let (Some(old_d), Some(new_d)) = (
            self.descriptors.get(&self_.rep()).cloned(),
            self.descriptors.get(&new_descriptor.rep()).cloned(),
        ) else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !old_d.is_dir || !new_d.is_dir {
            return Ok(Err(filesystem::types::ErrorCode::NotDirectory));
        }
        if !new_d.mutate_directory {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }
        let follow = old_path_flags.contains(filesystem::types::PathFlags::SYMLINK_FOLLOW);
        let wall_ns = self.wall_clock_ns();
        let mut vfs = self.vfs.lock().unwrap();
        let old_full = match resolve_contained_path(&vfs, &old_d.path, &old_path, follow) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        let new_full = match resolve_contained_path(&vfs, &new_d.path, &new_path, false) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        vfs.set_clock_ns(wall_ns);
        Ok(vfs.link_at(&old_full, &new_full, follow).map_err(|e| {
            if e == VfsError::IsDirectory {
                filesystem::types::ErrorCode::NotPermitted
            } else {
                map_vfs_err(e)
            }
        }))
    }

    fn open_at(
        &mut self,
        self_: Resource<ResDescriptor>,
        path_flags: filesystem::types::PathFlags,
        path: String,
        open_flags: filesystem::types::OpenFlags,
        flags: filesystem::types::DescriptorFlags,
    ) -> wasmtime::Result<Result<Resource<ResDescriptor>, filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !d.is_dir {
            return Ok(Err(filesystem::types::ErrorCode::NotDirectory));
        }
        let follow = path_flags.contains(filesystem::types::PathFlags::SYMLINK_FOLLOW);
        let full = {
            let vfs = self.vfs.lock().unwrap();
            match resolve_contained_path(&vfs, &d.path, &path, follow) {
                Ok(p) => p,
                Err(e) => return Ok(Err(map_vfs_err(e))),
            }
        };
        let req_read = flags.contains(filesystem::types::DescriptorFlags::READ);
        let req_write = flags.contains(filesystem::types::DescriptorFlags::WRITE);
        let req_mutate_dir = flags.contains(filesystem::types::DescriptorFlags::MUTATE_DIRECTORY);
        let create = open_flags.contains(filesystem::types::OpenFlags::CREATE);
        let exclusive = open_flags.contains(filesystem::types::OpenFlags::EXCLUSIVE);
        let truncate = open_flags.contains(filesystem::types::OpenFlags::TRUNCATE);

        // Capability attenuation: child descriptor cannot exceed parent directory authority.
        if (req_read && !d.readable)
            || ((req_write || truncate) && !d.writable)
            || ((req_mutate_dir || create || truncate) && !d.mutate_directory)
        {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }

        let wall_ns = self.wall_clock_ns();
        let want_dir = open_flags.contains(filesystem::types::OpenFlags::DIRECTORY);
        if want_dir {
            let dir_check = {
                let vfs = self.vfs.lock().unwrap();
                vfs.resolve_path_following(&full, follow)
                    .and_then(|resolved| {
                        vfs.stat_with_follow(&resolved, follow)
                            .map(|st| (resolved, st))
                    })
            };
            match dir_check {
                Ok((resolved, st)) if st.file_type == VfsFileType::Directory => {
                    if create && exclusive {
                        return Ok(Err(filesystem::types::ErrorCode::Exist));
                    }
                    if truncate {
                        return Ok(Err(filesystem::types::ErrorCode::IsDirectory));
                    }
                    return Ok(Ok(self.push_descriptor(DescriptorBacking {
                        path: resolved,
                        ino: None,
                        is_dir: true,
                        readable: req_read && d.readable,
                        writable: req_write && d.writable,
                        mutate_directory: req_mutate_dir && d.mutate_directory,
                    })));
                }
                Ok(_) => return Ok(Err(filesystem::types::ErrorCode::NotDirectory)),
                Err(e) => return Ok(Err(map_vfs_err(e))),
            }
        }
        let st_opt = {
            let vfs = self.vfs.lock().unwrap();
            vfs.stat_with_follow(&full, follow).ok().and_then(|st| {
                vfs.resolve_path_following(&full, follow)
                    .ok()
                    .map(|p| (st, p))
            })
        };
        if let Some((st, resolved)) = st_opt
            && st.file_type == VfsFileType::Directory
        {
            if create && exclusive {
                return Ok(Err(filesystem::types::ErrorCode::Exist));
            }
            if truncate {
                return Ok(Err(filesystem::types::ErrorCode::IsDirectory));
            }
            return Ok(Ok(self.push_descriptor(DescriptorBacking {
                path: resolved,
                ino: None,
                is_dir: true,
                readable: req_read && d.readable,
                writable: req_write && d.writable,
                mutate_directory: req_mutate_dir && d.mutate_directory,
            })));
        }
        let open_res = {
            let mut vfs = self.vfs.lock().unwrap();
            vfs.set_clock_ns(wall_ns);
            vfs.open_file_with_follow(&full, create, exclusive, truncate, follow)
                .map(|resolved| {
                    let ino = vfs.stat(&resolved).ok().map(|st| st.ino);
                    if let Some(inode) = ino {
                        vfs.retain_open_inode(inode);
                    }
                    (resolved, ino)
                })
        };
        match open_res {
            Ok((resolved, ino)) => Ok(Ok(self.push_descriptor(DescriptorBacking {
                path: resolved,
                ino,
                is_dir: false,
                readable: req_read && d.readable,
                writable: req_write && d.writable,
                mutate_directory: false,
            }))),
            Err(e) => Ok(Err(map_vfs_err(e))),
        }
    }

    fn readlink_at(
        &mut self,
        self_: Resource<ResDescriptor>,
        path: String,
    ) -> wasmtime::Result<Result<String, filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !d.is_dir {
            return Ok(Err(filesystem::types::ErrorCode::NotDirectory));
        }
        let vfs = self.vfs.lock().unwrap();
        let full = match resolve_contained_path(&vfs, &d.path, &path, false) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        match vfs.readlink(&full) {
            Ok(target) => {
                if let Err(e) = validate_contained_symlink_target(&d.path, &full, &target) {
                    return Ok(Err(map_vfs_err(e)));
                }
                Ok(Ok(target))
            }
            Err(e) => Ok(Err(map_vfs_err(e))),
        }
    }

    fn remove_directory_at(
        &mut self,
        self_: Resource<ResDescriptor>,
        path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !d.is_dir {
            return Ok(Err(filesystem::types::ErrorCode::NotDirectory));
        }
        if !d.mutate_directory {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }
        let mut vfs = self.vfs.lock().unwrap();
        let full = match resolve_contained_path(&vfs, &d.path, &path, false) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        Ok(vfs.rmdir(&full).map_err(map_vfs_err))
    }

    fn rename_at(
        &mut self,
        self_: Resource<ResDescriptor>,
        old_path: String,
        new_descriptor: Resource<ResDescriptor>,
        new_path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        let Some(d_old) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        let Some(d_new) = self.descriptors.get(&new_descriptor.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !d_old.is_dir || !d_new.is_dir {
            return Ok(Err(filesystem::types::ErrorCode::NotDirectory));
        }
        if !d_old.mutate_directory || !d_new.mutate_directory {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }
        let mut vfs = self.vfs.lock().unwrap();
        let old_full = match resolve_contained_path(&vfs, &d_old.path, &old_path, false) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        let new_full = match resolve_contained_path(&vfs, &d_new.path, &new_path, false) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        Ok(vfs.rename(&old_full, &new_full).map_err(map_vfs_err))
    }

    fn symlink_at(
        &mut self,
        self_: Resource<ResDescriptor>,
        old_path: String,
        new_path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !d.is_dir {
            return Ok(Err(filesystem::types::ErrorCode::NotDirectory));
        }
        if !d.mutate_directory {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }
        if let Err(e) = validate_symlink_target(&old_path) {
            return Ok(Err(map_vfs_err(e)));
        }
        let wall_ns = self.wall_clock_ns();
        let mut vfs = self.vfs.lock().unwrap();
        let full = match resolve_contained_path(&vfs, &d.path, &new_path, false) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        vfs.set_clock_ns(wall_ns);
        Ok(vfs.symlink(&old_path, &full).map_err(map_vfs_err))
    }

    fn unlink_file_at(
        &mut self,
        self_: Resource<ResDescriptor>,
        path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !d.is_dir {
            return Ok(Err(filesystem::types::ErrorCode::NotDirectory));
        }
        if !d.mutate_directory {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }
        let mut vfs = self.vfs.lock().unwrap();
        let full = match resolve_contained_path(&vfs, &d.path, &path, false) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        Ok(vfs.unlink(&full).map_err(map_vfs_err))
    }

    fn is_same_object(
        &mut self,
        self_: Resource<ResDescriptor>,
        other: Resource<ResDescriptor>,
    ) -> wasmtime::Result<bool> {
        let (Some(a), Some(b)) = (
            self.descriptors.get(&self_.rep()),
            self.descriptors.get(&other.rep()),
        ) else {
            return Ok(false);
        };
        let vfs = self.vfs.lock().unwrap();
        let ino_a = a.ino.or_else(|| vfs.stat(&a.path).ok().map(|s| s.ino));
        let ino_b = b.ino.or_else(|| vfs.stat(&b.path).ok().map(|s| s.ino));
        match (ino_a, ino_b) {
            (Some(ia), Some(ib)) => Ok(ia == ib),
            _ => Ok(a.path == b.path),
        }
    }

    fn metadata_hash(
        &mut self,
        self_: Resource<ResDescriptor>,
    ) -> wasmtime::Result<Result<filesystem::types::MetadataHashValue, filesystem::types::ErrorCode>>
    {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        let stat_res = {
            let vfs = self.vfs.lock().unwrap();
            if let Some(ino) = d.ino {
                vfs.stat_inode(ino)
            } else {
                vfs.stat(&d.path)
            }
        };
        match stat_res {
            Ok(st) => Ok(Ok(filesystem::types::MetadataHashValue {
                lower: st.ino,
                upper: 0,
            })),
            Err(e) => Ok(Err(map_vfs_err(e))),
        }
    }

    fn metadata_hash_at(
        &mut self,
        self_: Resource<ResDescriptor>,
        path_flags: filesystem::types::PathFlags,
        path: String,
    ) -> wasmtime::Result<Result<filesystem::types::MetadataHashValue, filesystem::types::ErrorCode>>
    {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !d.is_dir {
            return Ok(Err(filesystem::types::ErrorCode::NotDirectory));
        }
        let follow = path_flags.contains(filesystem::types::PathFlags::SYMLINK_FOLLOW);
        let stat_res = {
            let vfs = self.vfs.lock().unwrap();
            resolve_contained_path(&vfs, &d.path, &path, follow)
                .and_then(|full| vfs.stat_with_follow(&full, follow))
        };
        match stat_res {
            Ok(st) => Ok(Ok(filesystem::types::MetadataHashValue {
                lower: st.ino,
                upper: 0,
            })),
            Err(e) => Ok(Err(map_vfs_err(e))),
        }
    }

    fn drop(&mut self, rep: Resource<ResDescriptor>) -> wasmtime::Result<()> {
        if let Some(d) = self.descriptors.remove(&rep.rep())
            && let Some(ino) = d.ino
        {
            self.vfs.lock().unwrap().release_open_inode(ino);
        }
        Ok(())
    }
}

// ============================================================================
// wasi:sockets/* (TCP + UDP wired to shared ClusterShared::sockets)
// ============================================================================

impl sockets::network::Host for DetWasiP2Host {
    fn network_error_code(
        &mut self,
        err: Resource<ResError>,
    ) -> wasmtime::Result<Option<sockets::network::ErrorCode>> {
        Ok(match self.errors.get(&err.rep()) {
            Some(HostErrorKind::Net(e, _)) => Some(map_sock_err(*e)),
            _ => None,
        })
    }
}

impl sockets::network::HostNetwork for DetWasiP2Host {
    fn drop(&mut self, _rep: Resource<ResNetwork>) -> wasmtime::Result<()> {
        Ok(())
    }
}

impl sockets::instance_network::Host for DetWasiP2Host {
    fn instance_network(&mut self) -> wasmtime::Result<Resource<ResNetwork>> {
        let r = self.alloc_rep();
        Ok(Resource::new_own(r))
    }
}

impl sockets::tcp_create_socket::Host for DetWasiP2Host {
    fn create_tcp_socket(
        &mut self,
        address_family: sockets::network::IpAddressFamily,
    ) -> wasmtime::Result<Result<Resource<ResTcpSocket>, sockets::network::ErrorCode>> {
        let is_v6 = matches!(address_family, sockets::network::IpAddressFamily::Ipv6);
        let sock_id = self
            .shared
            .lock()
            .unwrap()
            .sockets
            .create_tcp_with_family(self.node_id, is_v6);
        let r = self.alloc_rep();
        self.tcp_sockets.insert(r, sock_id);
        self.retain_tcp(sock_id);
        Ok(Ok(Resource::new_own(r)))
    }
}

impl sockets::tcp::Host for DetWasiP2Host {}

impl sockets::tcp::HostTcpSocket for DetWasiP2Host {
    fn start_bind(
        &mut self,
        self_: Resource<ResTcpSocket>,
        _network: Resource<ResNetwork>,
        local_address: sockets::network::IpSocketAddress,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&sock_id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        let addr = match to_virt_addr(local_address) {
            Ok(a) => a,
            Err(e) => return Ok(Err(e)),
        };
        let res = self
            .shared
            .lock()
            .unwrap()
            .sockets
            .start_bind(sock_id, addr);
        Ok(res.map_err(map_sock_err))
    }

    fn finish_bind(
        &mut self,
        self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&sock_id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        let res = self.shared.lock().unwrap().sockets.finish_bind(sock_id);
        Ok(res.map(|_| ()).map_err(map_sock_err))
    }

    fn start_connect(
        &mut self,
        self_: Resource<ResTcpSocket>,
        _network: Resource<ResNetwork>,
        remote_address: sockets::network::IpSocketAddress,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&sock_id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        let addr = match to_virt_addr(remote_address) {
            Ok(a) => a,
            Err(e) => return Ok(Err(e)),
        };
        let res = {
            let mut sh = self.shared.lock().unwrap();
            let now = sh.now;
            sh.sockets.start_connect_at(sock_id, addr, now)
        };
        Ok(res.map_err(map_sock_err))
    }

    fn finish_connect(
        &mut self,
        self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<
        Result<(Resource<ResInputStream>, Resource<ResOutputStream>), sockets::network::ErrorCode>,
    > {
        let Some(&sock_id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        let res = {
            let mut sh = self.shared.lock().unwrap();
            let now = sh.now;
            let r = sh.sockets.finish_connect_at(sock_id, now);
            if r.is_ok() {
                sh.io_progress = true;
            }
            r
        };
        match res {
            Ok(_) => {
                self.retain_tcp(sock_id);
                self.retain_tcp(sock_id);
                let rx = self.push_in_stream(InputStreamBacking::Socket { sock: sock_id });
                let tx = self.push_out_stream(OutputStreamBacking::Socket { sock: sock_id });
                Ok(Ok((rx, tx)))
            }
            Err(e) => Ok(Err(map_sock_err(e))),
        }
    }

    fn start_listen(
        &mut self,
        self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&sock_id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        let res = {
            let mut sh = self.shared.lock().unwrap();
            let backlog = sh
                .sockets
                .tcp_options(sock_id)
                .map(|o| (o.listen_backlog_size.clamp(1, 4096)) as usize)
                .unwrap_or(128);
            sh.sockets.start_listen(sock_id, backlog)
        };
        Ok(res.map_err(map_sock_err))
    }

    fn finish_listen(
        &mut self,
        self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&sock_id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        let res = {
            let mut sh = self.shared.lock().unwrap();
            let r = sh.sockets.finish_listen(sock_id);
            if r.is_ok() {
                sh.io_progress = true;
            }
            r
        };
        Ok(res.map_err(map_sock_err))
    }

    fn accept(
        &mut self,
        self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<
        Result<
            (
                Resource<ResTcpSocket>,
                Resource<ResInputStream>,
                Resource<ResOutputStream>,
            ),
            sockets::network::ErrorCode,
        >,
    > {
        let Some(&sock_id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        let res = self.shared.lock().unwrap().sockets.accept(sock_id);
        match res {
            Ok(accepted_id) => {
                let r = self.alloc_rep();
                self.tcp_sockets.insert(r, accepted_id);
                self.retain_tcp(accepted_id);
                self.retain_tcp(accepted_id);
                self.retain_tcp(accepted_id);
                let rx = self.push_in_stream(InputStreamBacking::Socket { sock: accepted_id });
                let tx = self.push_out_stream(OutputStreamBacking::Socket { sock: accepted_id });
                Ok(Ok((Resource::new_own(r), rx, tx)))
            }
            Err(e) => Ok(Err(map_sock_err(e))),
        }
    }

    fn local_address(
        &mut self,
        self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<sockets::network::IpSocketAddress, sockets::network::ErrorCode>>
    {
        let Some(&sock_id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        let res = self.shared.lock().unwrap().sockets.local_addr(sock_id);
        Ok(res.map(from_virt_addr).map_err(map_sock_err))
    }

    fn remote_address(
        &mut self,
        self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<sockets::network::IpSocketAddress, sockets::network::ErrorCode>>
    {
        let Some(&sock_id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        let res = self.shared.lock().unwrap().sockets.remote_addr(sock_id);
        Ok(res.map(from_virt_addr).map_err(map_sock_err))
    }

    fn is_listening(&mut self, self_: Resource<ResTcpSocket>) -> wasmtime::Result<bool> {
        let Some(&sock_id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(false);
        };
        Ok(self.shared.lock().unwrap().sockets.is_listening(sock_id))
    }

    fn address_family(
        &mut self,
        self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<sockets::network::IpAddressFamily> {
        let is_v6 = self
            .tcp_sockets
            .get(&self_.rep())
            .and_then(|&id| self.shared.lock().unwrap().sockets.tcp_is_v6(id))
            .unwrap_or(false);
        Ok(if is_v6 {
            sockets::network::IpAddressFamily::Ipv6
        } else {
            sockets::network::IpAddressFamily::Ipv4
        })
    }

    fn set_listen_backlog_size(
        &mut self,
        self_: Resource<ResTcpSocket>,
        value: u64,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_tcp_listen_backlog_size(id, value)
            .map_err(map_sock_err))
    }

    fn keep_alive_enabled(
        &mut self,
        self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<bool, sockets::network::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .tcp_options(id)
            .map(|o| o.keep_alive_enabled)
            .map_err(map_sock_err))
    }

    fn set_keep_alive_enabled(
        &mut self,
        self_: Resource<ResTcpSocket>,
        value: bool,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_tcp_keep_alive_enabled(id, value)
            .map_err(map_sock_err))
    }

    fn keep_alive_idle_time(
        &mut self,
        self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<clocks::monotonic_clock::Duration, sockets::network::ErrorCode>>
    {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .tcp_options(id)
            .map(|o| o.keep_alive_idle_ns)
            .map_err(map_sock_err))
    }

    fn set_keep_alive_idle_time(
        &mut self,
        self_: Resource<ResTcpSocket>,
        value: clocks::monotonic_clock::Duration,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_tcp_keep_alive_idle_time(id, value)
            .map_err(map_sock_err))
    }

    fn keep_alive_interval(
        &mut self,
        self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<clocks::monotonic_clock::Duration, sockets::network::ErrorCode>>
    {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .tcp_options(id)
            .map(|o| o.keep_alive_interval_ns)
            .map_err(map_sock_err))
    }

    fn set_keep_alive_interval(
        &mut self,
        self_: Resource<ResTcpSocket>,
        value: clocks::monotonic_clock::Duration,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_tcp_keep_alive_interval(id, value)
            .map_err(map_sock_err))
    }

    fn keep_alive_count(
        &mut self,
        self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<u32, sockets::network::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .tcp_options(id)
            .map(|o| o.keep_alive_count)
            .map_err(map_sock_err))
    }

    fn set_keep_alive_count(
        &mut self,
        self_: Resource<ResTcpSocket>,
        value: u32,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_tcp_keep_alive_count(id, value)
            .map_err(map_sock_err))
    }

    fn hop_limit(
        &mut self,
        self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<u8, sockets::network::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .tcp_options(id)
            .map(|o| o.hop_limit)
            .map_err(map_sock_err))
    }

    fn set_hop_limit(
        &mut self,
        self_: Resource<ResTcpSocket>,
        value: u8,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_tcp_hop_limit(id, value)
            .map_err(map_sock_err))
    }

    fn receive_buffer_size(
        &mut self,
        self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<u64, sockets::network::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .tcp_options(id)
            .map(|o| o.recv_buf_size)
            .map_err(map_sock_err))
    }

    fn set_receive_buffer_size(
        &mut self,
        self_: Resource<ResTcpSocket>,
        value: u64,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_tcp_recv_buf_size(id, value)
            .map_err(map_sock_err))
    }

    fn send_buffer_size(
        &mut self,
        self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<u64, sockets::network::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .tcp_options(id)
            .map(|o| o.send_buf_size)
            .map_err(map_sock_err))
    }

    fn set_send_buffer_size(
        &mut self,
        self_: Resource<ResTcpSocket>,
        value: u64,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_tcp_send_buf_size(id, value)
            .map_err(map_sock_err))
    }

    fn subscribe(
        &mut self,
        self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Resource<ResPollable>> {
        let p = match self.tcp_sockets.get(&self_.rep()) {
            Some(&sock) => PollableBacking::Socket { sock },
            None => PollableBacking::AlwaysReady,
        };
        Ok(self.push_pollable(p))
    }

    fn shutdown(
        &mut self,
        self_: Resource<ResTcpSocket>,
        shutdown_type: sockets::tcp::ShutdownType,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&sock_id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        let (r, w) = match shutdown_type {
            sockets::tcp::ShutdownType::Receive => (true, false),
            sockets::tcp::ShutdownType::Send => (false, true),
            sockets::tcp::ShutdownType::Both => (true, true),
        };
        let res = {
            let mut sh = self.shared.lock().unwrap();
            sh.io_progress = true;
            sh.sockets.shutdown(sock_id, r, w)
        };
        Ok(res.map_err(map_sock_err))
    }

    fn drop(&mut self, rep: Resource<ResTcpSocket>) -> wasmtime::Result<()> {
        if let Some(sock_id) = self.tcp_sockets.remove(&rep.rep()) {
            self.release_tcp(sock_id);
        }
        Ok(())
    }
}

impl sockets::udp_create_socket::Host for DetWasiP2Host {
    fn create_udp_socket(
        &mut self,
        address_family: sockets::network::IpAddressFamily,
    ) -> wasmtime::Result<Result<Resource<ResUdpSocket>, sockets::network::ErrorCode>> {
        let is_v6 = matches!(address_family, sockets::network::IpAddressFamily::Ipv6);
        let sock_id = self
            .shared
            .lock()
            .unwrap()
            .sockets
            .create_udp_with_family(self.node_id, is_v6);
        let r = self.alloc_rep();
        self.udp_sockets.insert(r, sock_id);
        Ok(Ok(Resource::new_own(r)))
    }
}

impl sockets::udp::Host for DetWasiP2Host {}

impl sockets::udp::HostUdpSocket for DetWasiP2Host {
    fn start_bind(
        &mut self,
        self_: Resource<ResUdpSocket>,
        _network: Resource<ResNetwork>,
        local_address: sockets::network::IpSocketAddress,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&sock_id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        let addr = match to_virt_addr(local_address) {
            Ok(a) => a,
            Err(e) => return Ok(Err(e)),
        };
        let res = self
            .shared
            .lock()
            .unwrap()
            .sockets
            .udp_start_bind(sock_id, addr);
        Ok(res.map_err(map_sock_err))
    }

    fn finish_bind(
        &mut self,
        self_: Resource<ResUdpSocket>,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&sock_id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        let res = self.shared.lock().unwrap().sockets.udp_finish_bind(sock_id);
        Ok(res.map(|_| ()).map_err(map_sock_err))
    }

    fn stream(
        &mut self,
        self_: Resource<ResUdpSocket>,
        remote_address: Option<sockets::network::IpSocketAddress>,
    ) -> wasmtime::Result<
        Result<
            (Resource<ResIncomingDgram>, Resource<ResOutgoingDgram>),
            sockets::network::ErrorCode,
        >,
    > {
        let Some(&sock_id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        let remote = match remote_address {
            Some(a) => match to_virt_addr(a) {
                Ok(v) => Some(v),
                Err(e) => return Ok(Err(e)),
            },
            None => None,
        };
        let res = self
            .shared
            .lock()
            .unwrap()
            .sockets
            .udp_stream(sock_id, remote);
        if let Err(e) = res {
            return Ok(Err(map_sock_err(e)));
        }
        let r_in = self.alloc_rep();
        let r_out = self.alloc_rep();
        self.udp_in_streams.insert(r_in, sock_id);
        self.udp_out_streams.insert(r_out, sock_id);
        Ok(Ok((Resource::new_own(r_in), Resource::new_own(r_out))))
    }

    fn local_address(
        &mut self,
        self_: Resource<ResUdpSocket>,
    ) -> wasmtime::Result<Result<sockets::network::IpSocketAddress, sockets::network::ErrorCode>>
    {
        let Some(&sock_id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        let res = self.shared.lock().unwrap().sockets.udp_local_addr(sock_id);
        Ok(res.map(from_virt_addr).map_err(map_sock_err))
    }

    fn remote_address(
        &mut self,
        self_: Resource<ResUdpSocket>,
    ) -> wasmtime::Result<Result<sockets::network::IpSocketAddress, sockets::network::ErrorCode>>
    {
        let Some(&sock_id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        let res = self.shared.lock().unwrap().sockets.udp_remote_addr(sock_id);
        Ok(res.map(from_virt_addr).map_err(map_sock_err))
    }

    fn address_family(
        &mut self,
        self_: Resource<ResUdpSocket>,
    ) -> wasmtime::Result<sockets::network::IpAddressFamily> {
        let is_v6 = self
            .udp_sockets
            .get(&self_.rep())
            .and_then(|&id| self.shared.lock().unwrap().sockets.udp_is_v6(id))
            .unwrap_or(false);
        Ok(if is_v6 {
            sockets::network::IpAddressFamily::Ipv6
        } else {
            sockets::network::IpAddressFamily::Ipv4
        })
    }

    fn unicast_hop_limit(
        &mut self,
        self_: Resource<ResUdpSocket>,
    ) -> wasmtime::Result<Result<u8, sockets::network::ErrorCode>> {
        let Some(&id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .udp_options(id)
            .map(|o| o.unicast_hop_limit)
            .map_err(map_sock_err))
    }

    fn set_unicast_hop_limit(
        &mut self,
        self_: Resource<ResUdpSocket>,
        value: u8,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_udp_unicast_hop_limit(id, value)
            .map_err(map_sock_err))
    }

    fn receive_buffer_size(
        &mut self,
        self_: Resource<ResUdpSocket>,
    ) -> wasmtime::Result<Result<u64, sockets::network::ErrorCode>> {
        let Some(&id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .udp_options(id)
            .map(|o| o.recv_buf_size)
            .map_err(map_sock_err))
    }

    fn set_receive_buffer_size(
        &mut self,
        self_: Resource<ResUdpSocket>,
        value: u64,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_udp_recv_buf_size(id, value)
            .map_err(map_sock_err))
    }

    fn send_buffer_size(
        &mut self,
        self_: Resource<ResUdpSocket>,
    ) -> wasmtime::Result<Result<u64, sockets::network::ErrorCode>> {
        let Some(&id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .udp_options(id)
            .map(|o| o.send_buf_size)
            .map_err(map_sock_err))
    }

    fn set_send_buffer_size(
        &mut self,
        self_: Resource<ResUdpSocket>,
        value: u64,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        let Some(&id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_udp_send_buf_size(id, value)
            .map_err(map_sock_err))
    }

    fn subscribe(
        &mut self,
        self_: Resource<ResUdpSocket>,
    ) -> wasmtime::Result<Resource<ResPollable>> {
        let p = match self.udp_sockets.get(&self_.rep()) {
            Some(&sock) => PollableBacking::Socket { sock },
            None => PollableBacking::AlwaysReady,
        };
        Ok(self.push_pollable(p))
    }

    fn drop(&mut self, rep: Resource<ResUdpSocket>) -> wasmtime::Result<()> {
        if let Some(sock_id) = self.udp_sockets.remove(&rep.rep()) {
            let mut sh = self.shared.lock().unwrap();
            sh.sockets.udp_close(sock_id);
            sh.sockets.gc_closed_sockets();
        }
        Ok(())
    }
}

impl sockets::udp::HostIncomingDatagramStream for DetWasiP2Host {
    fn receive(
        &mut self,
        self_: Resource<ResIncomingDgram>,
        max_results: u64,
    ) -> wasmtime::Result<Result<Vec<sockets::udp::IncomingDatagram>, sockets::network::ErrorCode>>
    {
        let Some(&sock_id) = self.udp_in_streams.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        let cap = usize::try_from(max_results).unwrap_or(64).min(1024);
        let res = self.shared.lock().unwrap().sockets.udp_recv(sock_id, cap);
        Ok(res
            .map(|list| {
                list.into_iter()
                    .map(|d| sockets::udp::IncomingDatagram {
                        data: d.data,
                        remote_address: from_virt_addr(d.remote),
                    })
                    .collect()
            })
            .map_err(map_sock_err))
    }

    fn subscribe(
        &mut self,
        self_: Resource<ResIncomingDgram>,
    ) -> wasmtime::Result<Resource<ResPollable>> {
        let p = match self.udp_in_streams.get(&self_.rep()) {
            Some(&sock) => PollableBacking::Socket { sock },
            None => PollableBacking::AlwaysReady,
        };
        Ok(self.push_pollable(p))
    }

    fn drop(&mut self, rep: Resource<ResIncomingDgram>) -> wasmtime::Result<()> {
        self.udp_in_streams.remove(&rep.rep());
        Ok(())
    }
}

impl sockets::udp::HostOutgoingDatagramStream for DetWasiP2Host {
    fn check_send(
        &mut self,
        self_: Resource<ResOutgoingDgram>,
    ) -> wasmtime::Result<Result<u64, sockets::network::ErrorCode>> {
        if self.udp_out_streams.contains_key(&self_.rep()) {
            Ok(Ok(64))
        } else {
            Ok(Err(sockets::network::ErrorCode::InvalidState))
        }
    }

    fn send(
        &mut self,
        self_: Resource<ResOutgoingDgram>,
        datagrams: Vec<sockets::udp::OutgoingDatagram>,
    ) -> wasmtime::Result<Result<u64, sockets::network::ErrorCode>> {
        let Some(&sock_id) = self.udp_out_streams.get(&self_.rep()) else {
            return Ok(Err(sockets::network::ErrorCode::InvalidState));
        };
        let mut sent = 0u64;
        for d in datagrams {
            let dest = match d.remote_address {
                Some(a) => match to_virt_addr(a) {
                    Ok(v) => Some(v),
                    Err(e) => return Ok(Err(e)),
                },
                None => None,
            };
            let res = {
                let mut sh = self.shared.lock().unwrap();
                let now = sh.now;
                let r = sh.sockets.udp_send_at(sock_id, d.data, dest, now);
                if r.is_ok() {
                    sh.io_progress = true;
                }
                r
            };
            if let Err(e) = res {
                if sent > 0 {
                    return Ok(Ok(sent));
                }
                return Ok(Err(map_sock_err(e)));
            }
            sent += 1;
        }
        Ok(Ok(sent))
    }

    fn subscribe(
        &mut self,
        _self_: Resource<ResOutgoingDgram>,
    ) -> wasmtime::Result<Resource<ResPollable>> {
        Ok(self.push_pollable(PollableBacking::AlwaysReady))
    }

    fn drop(&mut self, rep: Resource<ResOutgoingDgram>) -> wasmtime::Result<()> {
        self.udp_out_streams.remove(&rep.rep());
        Ok(())
    }
}

impl sockets::ip_name_lookup::Host for DetWasiP2Host {
    fn resolve_addresses(
        &mut self,
        _network: Resource<ResNetwork>,
        name: String,
    ) -> wasmtime::Result<Result<Resource<ResResolveStream>, sockets::network::ErrorCode>> {
        let node_id = self.node_id;
        let resolved = match self
            .shared
            .lock()
            .unwrap()
            .sockets
            .resolve_dns_for_node(node_id, &name)
        {
            Ok(ips) => ips,
            Err(_) => return Ok(Err(sockets::network::ErrorCode::NameUnresolvable)),
        };
        let addrs = resolved
            .into_iter()
            .map(|ip| match ip {
                VirtIp::V4(o) => sockets::network::IpAddress::Ipv4((o[0], o[1], o[2], o[3])),
                VirtIp::V6(s) => sockets::network::IpAddress::Ipv6((
                    s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                )),
            })
            .collect();
        let r = self.alloc_rep();
        self.resolve_streams
            .insert(r, ResolveStreamBacking { addrs, cursor: 0 });
        Ok(Ok(Resource::new_own(r)))
    }
}

impl sockets::ip_name_lookup::HostResolveAddressStream for DetWasiP2Host {
    fn resolve_next_address(
        &mut self,
        self_: Resource<ResResolveStream>,
    ) -> wasmtime::Result<Result<Option<sockets::network::IpAddress>, sockets::network::ErrorCode>>
    {
        let Some(rs) = self.resolve_streams.get_mut(&self_.rep()) else {
            return Ok(Ok(None));
        };
        if rs.cursor >= rs.addrs.len() {
            return Ok(Ok(None));
        }
        let ip = rs.addrs[rs.cursor];
        rs.cursor += 1;
        Ok(Ok(Some(ip)))
    }

    fn subscribe(
        &mut self,
        _self_: Resource<ResResolveStream>,
    ) -> wasmtime::Result<Resource<ResPollable>> {
        Ok(self.push_pollable(PollableBacking::AlwaysReady))
    }

    fn drop(&mut self, rep: Resource<ResResolveStream>) -> wasmtime::Result<()> {
        self.resolve_streams.remove(&rep.rep());
        Ok(())
    }
}

// ============================================================================
// Deterministic Single-Node & Multi-Node Cooperative WASI Preview 2 Runner
// ============================================================================

/// Build a deterministic `wasmtime::Engine` configured for WASI Preview 2 components.
pub fn build_wasip2_engine() -> Result<Engine, DetError> {
    build_wasi_component_engine()
}

struct NodeTaskOutput {
    outcome: WasiP2RunOutcome,
    vfs: DetVfs,
}

type NodeFuture = Pin<Box<dyn Future<Output = Result<NodeTaskOutput, DetError>>>>;

/// Single-threaded cooperative multi-node WASI Preview 2 cluster runner.
/// Polls N component fibers over a shared `DetSocketHub` and monotonic `SimTimeNs`.
pub struct DetWasiP2Cluster {
    engine: Engine,
    shared: Arc<Mutex<ClusterShared>>,
    nodes: Vec<(DetWasiP2Config, Component, DetVfs)>,
    faults: Vec<WasiClusterFault>,
    swizzle_clog: Option<(SwizzleClogConfig, u64)>,
    /// Disk power-loss reports emitted for each injected `CrashAndRestart` fault.
    pub crash_reports: Vec<(NodeId, CrashDiskReport)>,
    /// Assertion observations preserved across node restarts.
    pub prior_assertions: std::sync::Arc<std::sync::Mutex<detwasm_sim::AssertionMatrix>>,
}

impl DetWasiP2Cluster {
    /// Creates an empty deterministic WASI 0.2.12 multi-node cluster.
    pub fn new(engine: Engine, start_time: SimTimeNs, sockets: DetSocketHub) -> Self {
        Self {
            engine,
            shared: Arc::new(Mutex::new(ClusterShared::new(start_time, sockets))),
            nodes: Vec::new(),
            faults: Vec::new(),
            swizzle_clog: None,
            crash_reports: Vec::new(),
            prior_assertions: std::sync::Arc::new(std::sync::Mutex::new(
                detwasm_sim::AssertionMatrix::default(),
            )),
        }
    }

    /// Enables FoundationDB-style rolling `SwizzleClog` link-clog waves every `interval_ms` virtual milliseconds.
    pub fn set_swizzle_clog(&mut self, cfg: SwizzleClogConfig, interval_ms: u64) {
        let interval_ns = interval_ms.max(1).saturating_mul(1_000_000);
        self.swizzle_clog = Some((cfg, interval_ns));
    }

    /// Registers a WASI 0.2.12 node component and its initial [`DetVfs`] state.
    pub fn add_node(&mut self, cfg: DetWasiP2Config, component: Component, vfs: DetVfs) {
        self.nodes.push((cfg, component, vfs));
    }

    /// Returns a cloned handle to the shared cluster state so callers can inspect live trace entries after [`Self::run`].
    pub fn shared_handle(&self) -> Arc<Mutex<ClusterShared>> {
        Arc::clone(&self.shared)
    }

    /// Schedules a deterministic cluster fault (partition, crash/reboot, ENOSPC, or EIO).
    pub fn schedule_fault(&mut self, fault: WasiClusterFault) {
        self.faults.push(fault);
    }

    /// Returns a handle to the cluster's shared virtual clock and [`DetSocketHub`].
    pub fn shared_sockets(&self) -> Arc<Mutex<ClusterShared>> {
        self.shared.clone()
    }

    fn spawn_node_future(
        engine: Engine,
        linker: Arc<Linker<DetWasiP2Host>>,
        shared: Arc<Mutex<ClusterShared>>,
        cfg: DetWasiP2Config,
        component: Component,
        vfs: Arc<Mutex<DetVfs>>,
        wh: Arc<NodeWaitHandle>,
    ) -> NodeFuture {
        let node_id = cfg.node_id;
        let fuel_budget = cfg.fuel_budget;
        let cov_active = cfg.enable_cov_edges || cfg.enable_cmplog;
        Box::pin(async move {
            let host = DetWasiP2Host::new(cfg, vfs, shared.clone(), wh);
            let total_fuel = if cov_active {
                fuel_budget.saturating_add(host.cov.max_fuel_allowance)
            } else {
                fuel_budget
            };
            let mut store = Store::new(&engine, host);
            store.limiter(|h| &mut h.limits);
            store
                .set_fuel(total_fuel)
                .map_err(|e| DetError::Runtime(format!("set_fuel: {e}")))?;
            store
                .fuel_async_yield_interval(Some(10_000))
                .map_err(|e| DetError::Runtime(format!("fuel_async_yield_interval: {e}")))?;

            let command = bindings::Command::instantiate_async(&mut store, &component, &linker)
                .await
                .map_err(|e| DetError::Runtime(format!("instantiate wasi p2: {e}")))?;

            let call_res = command.wasi_cli_run().call_run(&mut store).await;
            let fuel_left = store.get_fuel().unwrap_or(0);
            let raw_consumed = total_fuel.saturating_sub(fuel_left);
            let fuel_consumed = raw_consumed.saturating_sub(store.data().cov.pending_probe_refund);

            let host_data = store.data_mut();
            let exit_code = match call_res {
                Ok(Ok(())) => host_data.exit_code.unwrap_or(0),
                Ok(Err(())) => host_data.exit_code.unwrap_or(1),
                Err(err) => {
                    if let Some(exit) = err.downcast_ref::<DetWasiExit>() {
                        exit.0
                    } else {
                        let se_raw = String::from_utf8_lossy(&host_data.stderr_buf);
                        let se_trimmed = se_raw.trim();
                        let se_tail = if se_trimmed.len() > 512 {
                            &se_trimmed[se_trimmed.floor_char_boundary(se_trimmed.len() - 512)..]
                        } else {
                            se_trimmed
                        };
                        let detail = if se_tail.is_empty() {
                            format!("node {} wasi p2 trap: {err}", node_id.0)
                        } else {
                            format!("node {} wasi p2 trap: {err} | stderr={se_tail}", node_id.0)
                        };
                        return Err(DetError::Runtime(detail));
                    }
                }
            };

            let (final_time, sockets_merkle_root) = {
                let sh = shared.lock().unwrap();
                (sh.now, sh.sockets.merkle_root())
            };
            let outcome = WasiP2RunOutcome {
                node_id,
                exit_code,
                final_time,
                virtual_sleeps: host_data.virtual_sleeps,
                fuel_consumed,
                stdout: host_data.stdout_buf.clone(),
                stderr: host_data.stderr_buf.clone(),
                vfs_merkle_root: host_data.vfs.lock().unwrap().merkle_root(),
                sockets_merkle_root,
                coverage: host_data.cov.summary(),
                cmplog_sample: host_data.cov.cmplog_sample(),
            };
            let vfs_out = host_data.vfs.lock().unwrap().clone();
            Ok(NodeTaskOutput {
                outcome,
                vfs: vfs_out,
            })
        })
    }

    /// Run all registered WASI P2 nodes cooperatively until completion or `max_rounds`,
    /// firing scheduled network partitions and full process-restart power-loss crashes
    /// at their exact virtual timestamps.
    pub fn run(
        self,
        max_rounds: usize,
    ) -> Result<(Vec<WasiP2RunOutcome>, Vec<DetVfs>, DetSocketHub), DetError> {
        let (res, vfs_vec, sockets) = self.run_preserving_state(max_rounds);
        res.map(|outcomes| (outcomes, vfs_vec, sockets))
    }

    fn run_preserving_state(
        mut self,
        max_rounds: usize,
    ) -> (
        Result<Vec<WasiP2RunOutcome>, DetError>,
        Vec<DetVfs>,
        DetSocketHub,
    ) {
        let mut linker: Linker<DetWasiP2Host> = Linker::new(&self.engine);
        let mut link_opts = bindings::LinkOptions::default();
        link_opts.clocks_timezone(true).network_error_code(true);
        if let Err(e) =
            bindings::Command::add_to_linker::<_, HasSelf<_>>(&mut linker, &link_opts, |state| {
                state
            })
        {
            let vfs_vec = self.nodes.into_iter().map(|(_, _, v)| v).collect();
            let sockets = std::mem::take(&mut self.shared.lock().unwrap().sockets);
            return (
                Err(DetError::Runtime(format!("link wasi p2: {e}"))),
                vfs_vec,
                sockets,
            );
        }
        if let Ok(mut cov_inst) = linker.instance(crate::instrument::DETWASM_COV_HOOKS_INTERFACE) {
            let _ = cov_inst.func_wrap(
                crate::instrument::DETWASM_COMPONENT_COV_HIT,
                |mut store: wasmtime::StoreContextMut<'_, DetWasiP2Host>, (edge,): (u32,)| {
                    store.data_mut().cov.record_edge(edge);
                    Ok(())
                },
            );
            let _ = cov_inst.func_wrap(
                crate::instrument::DETWASM_COMPONENT_CMP_I32,
                |mut store: wasmtime::StoreContextMut<'_, DetWasiP2Host>,
                 (site, lhs, rhs): (u32, u32, u32)| {
                    store
                        .data_mut()
                        .cov
                        .record_cmp(site, u64::from(lhs), u64::from(rhs), false);
                    Ok(())
                },
            );
            let _ = cov_inst.func_wrap(
                crate::instrument::DETWASM_COMPONENT_CMP_I64,
                |mut store: wasmtime::StoreContextMut<'_, DetWasiP2Host>,
                 (site, lhs, rhs): (u32, u64, u64)| {
                    store.data_mut().cov.record_cmp(site, lhs, rhs, false);
                    Ok(())
                },
            );
        }
        let linker = Arc::new(linker);

        self.faults.sort_by_key(WasiClusterFault::at_ns);
        let mut fault_cursor = 0usize;

        let n = self.nodes.len();
        let mut node_cfgs: Vec<DetWasiP2Config> = Vec::with_capacity(n);
        let mut node_comps: Vec<Component> = Vec::with_capacity(n);
        let mut node_vfs: Vec<Arc<Mutex<DetVfs>>> = Vec::with_capacity(n);
        let mut futures: Vec<Option<NodeFuture>> = Vec::with_capacity(n);
        let mut wait_handles: Vec<Arc<NodeWaitHandle>> = Vec::with_capacity(n);
        let mut outcomes: Vec<Option<WasiP2RunOutcome>> = (0..n).map(|_| None).collect();
        let mut final_vfs: Vec<Option<DetVfs>> = (0..n).map(|_| None).collect();

        for (cfg, component, vfs) in self.nodes {
            let wh = Arc::new(NodeWaitHandle {
                deadline_ns: AtomicU64::new(NO_DEADLINE),
                waiting_io: AtomicBool::new(false),
            });
            let vfs_arc = Arc::new(Mutex::new(vfs));
            let fut = Self::spawn_node_future(
                self.engine.clone(),
                linker.clone(),
                self.shared.clone(),
                cfg.clone(),
                component.clone(),
                vfs_arc.clone(),
                wh.clone(),
            );
            node_cfgs.push(cfg);
            node_comps.push(component);
            node_vfs.push(vfs_arc);
            wait_handles.push(wh);
            futures.push(Some(fut));
        }

        let node_ids: Vec<NodeId> = node_cfgs.iter().map(|c| c.node_id).collect();
        let start_ns = self.shared.lock().unwrap().now.0;
        let mut next_swizzle_ns: Option<u64> = self
            .swizzle_clog
            .map(|(_, interval_ns)| start_ns.saturating_add(interval_ns.max(1)));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut remaining = n;
        // Pre-read and compile all UpgradeNode binaries before round 0 so execution never
        // touches the host filesystem mid-simulation and missing binaries fail fast.
        let mut upgrade_cache: BTreeMap<String, Component> = BTreeMap::new();
        for f in &self.faults {
            if let WasiClusterFault::UpgradeNode { new_wasm, .. } = f
                && !upgrade_cache.contains_key(new_wasm)
            {
                let compiled = std::fs::read(new_wasm)
                    .map_err(DetError::from)
                    .and_then(|bytes| {
                        Component::new(&self.engine, &bytes).map_err(|e| {
                            DetError::Runtime(format!("compile upgrade {new_wasm}: {e}"))
                        })
                    });
                match compiled {
                    Ok(c) => {
                        upgrade_cache.insert(new_wasm.clone(), c);
                    }
                    Err(err) => {
                        drop(futures);
                        let vfs_vec = final_vfs
                            .into_iter()
                            .zip(node_vfs)
                            .map(|(f, arc)| {
                                f.unwrap_or_else(|| std::mem::take(&mut *arc.lock().unwrap()))
                            })
                            .collect();
                        let sockets = std::mem::take(&mut self.shared.lock().unwrap().sockets);
                        return (Err(err), vfs_vec, sockets);
                    }
                }
            }
        }

        for _round in 0..max_rounds {
            if remaining == 0 {
                break;
            }

            // Fire any scheduled faults whose timestamp <= current virtual time.
            let now_ns = {
                let mut sh = self.shared.lock().unwrap();
                let now = sh.now;
                if sh.sockets.deliver_ready(now) {
                    sh.io_progress = true;
                    sh.record_trace(
                        NodeId(0),
                        detwasm_types::trace_kind::DELIVER_MSG,
                        0,
                        [0u8; 32],
                    );
                }
                sh.sockets.gc_closed_sockets();
                let expired = sh.sockets.expire_clogs(now);
                if !expired.is_empty() {
                    sh.io_progress = true;
                    for (src, dst) in expired {
                        sh.record_trace(
                            src,
                            detwasm_types::trace_kind::PARTITION_OFF,
                            dst.0,
                            [0u8; 32],
                        );
                    }
                }
                if let (Some((sc, interval_ns)), Some(due_ns)) =
                    (self.swizzle_clog, next_swizzle_ns)
                    && now.0 >= due_ns
                {
                    let clogged = sh.sockets.swizzle_clog_step(&node_ids, now, &sc);
                    for (src, dst) in clogged {
                        sh.record_trace(
                            src,
                            detwasm_types::trace_kind::PARTITION_ON,
                            dst.0,
                            [0u8; 32],
                        );
                    }
                    next_swizzle_ns = Some(now.0.saturating_add(interval_ns.max(1)));
                }
                now.0
            };
            while fault_cursor < self.faults.len() && self.faults[fault_cursor].at_ns() <= now_ns {
                let fault = self.faults[fault_cursor].clone();
                fault_cursor += 1;
                match fault {
                    WasiClusterFault::PartitionNode { node, isolated, .. } => {
                        let mut sh = self.shared.lock().unwrap();
                        sh.sockets.set_node_isolated(node, isolated);
                        sh.record_trace(
                            node,
                            if isolated {
                                detwasm_types::trace_kind::PARTITION_ON
                            } else {
                                detwasm_types::trace_kind::PARTITION_OFF
                            },
                            u32::from(isolated),
                            [0u8; 32],
                        );
                        sh.io_progress = true;
                    }
                    WasiClusterFault::LinkPartition {
                        src,
                        dst,
                        partitioned,
                        ..
                    } => {
                        let mut sh = self.shared.lock().unwrap();
                        sh.sockets.set_link_partition(src, dst, partitioned);
                        sh.record_trace(
                            src,
                            if partitioned {
                                detwasm_types::trace_kind::PARTITION_ON
                            } else {
                                detwasm_types::trace_kind::PARTITION_OFF
                            },
                            dst.0,
                            [0u8; 32],
                        );
                        sh.io_progress = true;
                    }
                    WasiClusterFault::SetDiskQuota {
                        node, max_bytes, ..
                    } => {
                        if let Some(pos) = node_cfgs.iter().position(|c| c.node_id == node) {
                            node_vfs[pos].lock().unwrap().set_max_disk_bytes(max_bytes);
                        }
                        self.shared.lock().unwrap().record_trace(
                            node,
                            detwasm_types::trace_kind::NODE_CRASH,
                            max_bytes.unwrap_or(u64::MAX).min(u64::from(u32::MAX)) as u32,
                            [0u8; 32],
                        );
                    }
                    WasiClusterFault::InjectNextSyncEio { node, .. } => {
                        if let Some(pos) = node_cfgs.iter().position(|c| c.node_id == node) {
                            node_vfs[pos].lock().unwrap().inject_next_sync_eio();
                        }
                        self.shared.lock().unwrap().record_trace(
                            node,
                            detwasm_types::trace_kind::NODE_CRASH,
                            0xE10,
                            [0u8; 32],
                        );
                    }
                    WasiClusterFault::ClogLink {
                        src,
                        dst,
                        duration_ms,
                        ..
                    } => {
                        let mut sh = self.shared.lock().unwrap();
                        let until =
                            SimTimeNs(now_ns.saturating_add(duration_ms.saturating_mul(1_000_000)));
                        sh.sockets.clog_link(src, dst, until);
                        sh.record_trace(
                            src,
                            detwasm_types::trace_kind::PARTITION_ON,
                            dst.0,
                            [0u8; 32],
                        );
                        sh.io_progress = true;
                    }
                    WasiClusterFault::CorruptDiskSector {
                        node,
                        path,
                        byte_offset,
                        xor_mask,
                        ..
                    } => {
                        if let Some(pos) = node_cfgs.iter().position(|c| c.node_id == node) {
                            let _ = node_vfs[pos].lock().unwrap().corrupt_durable_byte(
                                &path,
                                byte_offset,
                                xor_mask,
                            );
                        }
                        self.shared.lock().unwrap().record_trace(
                            node,
                            detwasm_types::trace_kind::NODE_CRASH,
                            0xB170_0000 | u32::from(xor_mask),
                            [0u8; 32],
                        );
                    }
                    WasiClusterFault::PowerLossCrash {
                        node,
                        disk_cfg,
                        restart_args,
                        ..
                    } => {
                        if let Some(pos) = node_cfgs.iter().position(|c| c.node_id == node) {
                            // 1. Wipe volatile TCP/UDP TCBs and send ConnectionReset BEFORE dropping Store
                            // so socket drop destructors cannot turn crash RST into graceful FIN.
                            {
                                let mut sh = self.shared.lock().unwrap();
                                sh.sockets.crash_node(node);
                                sh.io_progress = true;
                            }
                            // 2. Wipe live Store & fiber (all volatile RAM/globals/tables).
                            let was_active = futures[pos].take().is_some();
                            // 3. Roll DetVfs back to durable_disk with deterministic 512B torn writes.
                            let crash_seed = detwasm_types::Seed64(
                                node_cfgs[pos].seed.0.wrapping_add(
                                    node_cfgs[pos]
                                        .incarnation
                                        .wrapping_mul(0x9E37_79B9_7F4A_7C15),
                                ),
                            );
                            let mut disk_rng = crash_seed.derive_disk_rng(node);
                            let rep = node_vfs[pos]
                                .lock()
                                .unwrap()
                                .crash_power_loss(&mut disk_rng, &disk_cfg);
                            self.crash_reports.push((node, rep));
                            self.shared.lock().unwrap().record_trace(
                                node,
                                detwasm_types::trace_kind::NODE_CRASH,
                                node_cfgs[pos].incarnation as u32,
                                [0u8; 32],
                            );

                            // 4. Optional clean process restart (incarnation + 1).
                            if let Some(new_args) = restart_args {
                                crate::wasi_core::preserve_prior_assertions(
                                    &mut self.prior_assertions.lock().unwrap(),
                                    &outcomes[pos],
                                );
                                outcomes[pos] = None;
                                final_vfs[pos] = None;
                                node_cfgs[pos].incarnation += 1;
                                node_cfgs[pos].args = crate::wasi_core::normalize_restart_args(
                                    &node_cfgs[pos].args,
                                    new_args,
                                    None,
                                );
                                wait_handles[pos]
                                    .deadline_ns
                                    .store(NO_DEADLINE, Ordering::Release);
                                wait_handles[pos].waiting_io.store(false, Ordering::Release);
                                futures[pos] = Some(Self::spawn_node_future(
                                    self.engine.clone(),
                                    linker.clone(),
                                    self.shared.clone(),
                                    node_cfgs[pos].clone(),
                                    node_comps[pos].clone(),
                                    node_vfs[pos].clone(),
                                    wait_handles[pos].clone(),
                                ));
                                if !was_active {
                                    remaining += 1;
                                }
                            } else if was_active {
                                let (final_time, sockets_merkle_root) = {
                                    let sh = self.shared.lock().unwrap();
                                    (sh.now, sh.sockets.merkle_root())
                                };
                                let vfs_snap = node_vfs[pos].lock().unwrap().clone();
                                outcomes[pos] = Some(WasiP2RunOutcome {
                                    node_id: node,
                                    exit_code: -1,
                                    final_time,
                                    virtual_sleeps: 0,
                                    fuel_consumed: 0,
                                    stdout: Vec::new(),
                                    stderr: Vec::new(),
                                    vfs_merkle_root: vfs_snap.merkle_root(),
                                    sockets_merkle_root,
                                    coverage: None,
                                    cmplog_sample: Vec::new(),
                                });
                                final_vfs[pos] = Some(vfs_snap);
                                remaining -= 1;
                            } else {
                                let vfs_snap = node_vfs[pos].lock().unwrap().clone();
                                if let Some(out) = outcomes[pos].as_mut() {
                                    out.vfs_merkle_root = vfs_snap.merkle_root();
                                }
                                final_vfs[pos] = Some(vfs_snap);
                            }
                        }
                    }
                    WasiClusterFault::WipeDisk {
                        node, restart_args, ..
                    } => {
                        if let Some(pos) = node_cfgs.iter().position(|c| c.node_id == node) {
                            {
                                let mut sh = self.shared.lock().unwrap();
                                sh.sockets.crash_node(node);
                                sh.io_progress = true;
                            }
                            let was_active = futures[pos].take().is_some();
                            node_vfs[pos].lock().unwrap().wipe_disk();
                            self.shared.lock().unwrap().record_trace(
                                node,
                                detwasm_types::trace_kind::NODE_CRASH,
                                0xD15C_0000 | (node_cfgs[pos].incarnation as u32 & 0xFFFF),
                                [0u8; 32],
                            );
                            if let Some(new_args) = restart_args {
                                crate::wasi_core::preserve_prior_assertions(
                                    &mut self.prior_assertions.lock().unwrap(),
                                    &outcomes[pos],
                                );
                                outcomes[pos] = None;
                                final_vfs[pos] = None;
                                node_cfgs[pos].incarnation += 1;
                                node_cfgs[pos].args = crate::wasi_core::normalize_restart_args(
                                    &node_cfgs[pos].args,
                                    new_args,
                                    None,
                                );
                                wait_handles[pos]
                                    .deadline_ns
                                    .store(NO_DEADLINE, Ordering::Release);
                                wait_handles[pos].waiting_io.store(false, Ordering::Release);
                                futures[pos] = Some(Self::spawn_node_future(
                                    self.engine.clone(),
                                    linker.clone(),
                                    self.shared.clone(),
                                    node_cfgs[pos].clone(),
                                    node_comps[pos].clone(),
                                    node_vfs[pos].clone(),
                                    wait_handles[pos].clone(),
                                ));
                                if !was_active {
                                    remaining += 1;
                                }
                            } else if was_active {
                                let (final_time, sockets_merkle_root) = {
                                    let sh = self.shared.lock().unwrap();
                                    (sh.now, sh.sockets.merkle_root())
                                };
                                let vfs_snap = node_vfs[pos].lock().unwrap().clone();
                                outcomes[pos] = Some(WasiP2RunOutcome {
                                    node_id: node,
                                    exit_code: -1,
                                    final_time,
                                    virtual_sleeps: 0,
                                    fuel_consumed: 0,
                                    stdout: Vec::new(),
                                    stderr: Vec::new(),
                                    vfs_merkle_root: vfs_snap.merkle_root(),
                                    sockets_merkle_root,
                                    coverage: None,
                                    cmplog_sample: Vec::new(),
                                });
                                final_vfs[pos] = Some(vfs_snap);
                                remaining -= 1;
                            } else {
                                let vfs_snap = node_vfs[pos].lock().unwrap().clone();
                                if let Some(out) = outcomes[pos].as_mut() {
                                    out.vfs_merkle_root = vfs_snap.merkle_root();
                                }
                                final_vfs[pos] = Some(vfs_snap);
                            }
                        }
                    }
                    WasiClusterFault::UpgradeNode {
                        node,
                        new_wasm,
                        restart_args,
                        ..
                    } => {
                        if let Some(pos) = node_cfgs.iter().position(|c| c.node_id == node) {
                            let Some(new_comp) = upgrade_cache.get(&new_wasm).cloned() else {
                                drop(futures);
                                let vfs_vec = final_vfs
                                    .into_iter()
                                    .zip(node_vfs)
                                    .map(|(f, arc)| {
                                        f.unwrap_or_else(|| {
                                            std::mem::take(&mut *arc.lock().unwrap())
                                        })
                                    })
                                    .collect();
                                let sockets =
                                    std::mem::take(&mut self.shared.lock().unwrap().sockets);
                                return (
                                    Err(DetError::Runtime(format!(
                                        "UpgradeNode component missing from precompile cache: {new_wasm}"
                                    ))),
                                    vfs_vec,
                                    sockets,
                                );
                            };
                            {
                                let mut sh = self.shared.lock().unwrap();
                                sh.sockets.crash_node(node);
                                sh.io_progress = true;
                            }
                            let was_active = futures[pos].take().is_some();
                            crate::wasi_core::preserve_prior_assertions(
                                &mut self.prior_assertions.lock().unwrap(),
                                &outcomes[pos],
                            );
                            outcomes[pos] = None;
                            final_vfs[pos] = None;
                            let crash_seed = detwasm_types::Seed64(
                                node_cfgs[pos].seed.0.wrapping_add(
                                    node_cfgs[pos]
                                        .incarnation
                                        .wrapping_mul(0x9E37_79B9_7F4A_7C15),
                                ),
                            );
                            let mut disk_rng = crash_seed.derive_disk_rng(node);
                            let rep = node_vfs[pos].lock().unwrap().crash_power_loss(
                                &mut disk_rng,
                                &crate::vfs::DiskFaultConfig {
                                    torn_write_prob_ppm: 0,
                                    ..Default::default()
                                },
                            );
                            self.crash_reports.push((node, rep));
                            self.shared.lock().unwrap().record_trace(
                                node,
                                detwasm_types::trace_kind::NODE_CRASH,
                                0x0B6D_0000 | (node_cfgs[pos].incarnation as u32 & 0xFFFF),
                                [0u8; 32],
                            );
                            node_comps[pos] = new_comp;
                            node_cfgs[pos].incarnation += 1;
                            if let Some(new_args) = restart_args {
                                let new_argv0 = std::path::Path::new(&new_wasm)
                                    .file_name()
                                    .map(|n| n.to_string_lossy().to_string());
                                node_cfgs[pos].args = crate::wasi_core::normalize_restart_args(
                                    &node_cfgs[pos].args,
                                    new_args,
                                    new_argv0.as_deref(),
                                );
                            } else if let Some(fname) = std::path::Path::new(&new_wasm)
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                && !node_cfgs[pos].args.is_empty()
                            {
                                node_cfgs[pos].args[0] = fname;
                            }
                            self.shared.lock().unwrap().record_trace(
                                node,
                                detwasm_types::trace_kind::NODE_RESTART,
                                0x0B6D_0000 | (node_cfgs[pos].incarnation as u32 & 0xFFFF),
                                [0u8; 32],
                            );
                            wait_handles[pos]
                                .deadline_ns
                                .store(NO_DEADLINE, Ordering::Release);
                            wait_handles[pos].waiting_io.store(false, Ordering::Release);
                            futures[pos] = Some(Self::spawn_node_future(
                                self.engine.clone(),
                                linker.clone(),
                                self.shared.clone(),
                                node_cfgs[pos].clone(),
                                node_comps[pos].clone(),
                                node_vfs[pos].clone(),
                                wait_handles[pos].clone(),
                            ));
                            if !was_active {
                                remaining += 1;
                            }
                        }
                    }
                }
            }

            if remaining == 0 {
                break;
            }

            self.shared.lock().unwrap().io_progress = false;
            let mut completed_this_round = false;

            for i in 0..n {
                let Some(fut) = futures[i].as_mut() else {
                    continue;
                };
                match fut.as_mut().poll(&mut cx) {
                    Poll::Ready(Ok(done)) => {
                        futures[i] = None;
                        outcomes[i] = Some(done.outcome);
                        final_vfs[i] = Some(done.vfs);
                        remaining -= 1;
                        completed_this_round = true;
                    }
                    Poll::Ready(Err(e)) => {
                        drop(futures);
                        let vfs_vec = final_vfs
                            .into_iter()
                            .zip(node_vfs)
                            .map(|(f, arc)| {
                                f.unwrap_or_else(|| std::mem::take(&mut *arc.lock().unwrap()))
                            })
                            .collect();
                        let sockets = std::mem::take(&mut self.shared.lock().unwrap().sockets);
                        return (Err(e), vfs_vec, sockets);
                    }
                    Poll::Pending => {}
                }
            }

            if remaining == 0 {
                break;
            }

            // If any node completed, made socket I/O progress, or yielded cooperatively
            // via fuel_async_yield_interval (neither waiting on a timer nor on socket I/O),
            // poll again at the same virtual timestamp.
            let io_prog = self.shared.lock().unwrap().io_progress;
            let any_cpu_runnable = (0..n).any(|i| {
                futures[i].is_some()
                    && wait_handles[i].deadline_ns.load(Ordering::Acquire) == NO_DEADLINE
                    && !wait_handles[i].waiting_io.load(Ordering::Acquire)
            });
            if completed_this_round || io_prog || any_cpu_runnable {
                continue;
            }

            // Advance virtual clock to the earliest of (node timer deadline, next scheduled fault).
            let mut earliest = NO_DEADLINE;
            for i in 0..n {
                if futures[i].is_some() {
                    let d = wait_handles[i].deadline_ns.load(Ordering::Acquire);
                    if d < earliest {
                        earliest = d;
                    }
                }
            }
            if fault_cursor < self.faults.len() {
                earliest = earliest.min(self.faults[fault_cursor].at_ns());
            }
            {
                let sh = self.shared.lock().unwrap();
                let now = sh.now;
                if let Some(net_at) = sh.sockets.next_wakeup_ns(now) {
                    earliest = earliest.min(net_at);
                }
            }
            let has_clogs = {
                let sh = self.shared.lock().unwrap();
                sh.sockets.has_active_clogs(sh.now)
            };
            if (earliest != NO_DEADLINE || has_clogs)
                && let Some(swizzle_at) = next_swizzle_ns
            {
                earliest = earliest.min(swizzle_at);
            }
            if earliest == NO_DEADLINE {
                drop(futures);
                let vfs_vec = final_vfs
                    .into_iter()
                    .zip(node_vfs)
                    .map(|(f, arc)| f.unwrap_or_else(|| std::mem::take(&mut *arc.lock().unwrap())))
                    .collect();
                let sockets = std::mem::take(&mut self.shared.lock().unwrap().sockets);
                return (
                    Err(DetError::Simulation(
                        "wasip2 cluster deadlock: all active nodes blocked with no pending timers or I/O"
                            .to_string(),
                    )),
                    vfs_vec,
                    sockets,
                );
            }
            let mut sh = self.shared.lock().unwrap();
            if earliest > sh.now.0 {
                sh.now = SimTimeNs(earliest);
            }
        }

        if remaining > 0 {
            drop(futures);
            let vfs_vec = final_vfs
                .into_iter()
                .zip(node_vfs)
                .map(|(f, arc)| f.unwrap_or_else(|| std::mem::take(&mut *arc.lock().unwrap())))
                .collect();
            let sockets = std::mem::take(&mut self.shared.lock().unwrap().sockets);
            return (
                Err(DetError::Simulation(format!(
                    "wasip2 cluster exceeded max_rounds={max_rounds} with {remaining} active nodes"
                ))),
                vfs_vec,
                sockets,
            );
        }

        let out_vec: Vec<WasiP2RunOutcome> = outcomes.into_iter().map(Option::unwrap).collect();
        let vfs_vec: Vec<DetVfs> = final_vfs.into_iter().map(Option::unwrap).collect();
        let sockets = std::mem::take(&mut self.shared.lock().unwrap().sockets);
        (Ok(out_vec), vfs_vec, sockets)
    }
}

/// Execute a single unmodified `wasm32-wasip2` component to completion under full determinism.
///
/// Mutates `vfs` and `sockets` in place so callers can inject crashes, take snapshots, or
/// restart a second incarnation against the persisted `DetVfs` state.
pub fn run_wasip2_component(
    engine: &Engine,
    component: &Component,
    cfg: DetWasiP2Config,
    vfs: &mut DetVfs,
    sockets: &mut DetSocketHub,
) -> Result<WasiP2RunOutcome, DetError> {
    let start_time = cfg.start_time;
    let mut cluster = DetWasiP2Cluster::new(engine.clone(), start_time, std::mem::take(sockets));
    cluster.add_node(cfg, component.clone(), std::mem::take(vfs));
    let (res, mut vfs_list, final_socks) = cluster.run_preserving_state(100_000);
    // Restore caller state unconditionally so errors never leave vfs/sockets cleared.
    if let Some(restored_vfs) = vfs_list.pop() {
        *vfs = restored_vfs;
    }
    *sockets = final_socks;
    res.map(|mut outcomes| outcomes.pop().unwrap())
}

/// Convenience wrapper compiling and executing raw `wasm32-wasip2` component bytes so
/// downstream crates (such as `detwasm-cli`) do not need a direct `wasmtime` dependency.
pub fn run_wasip2_bytes(
    wasm_bytes: &[u8],
    cfg: DetWasiP2Config,
    vfs: &mut DetVfs,
    sockets: &mut DetSocketHub,
) -> Result<WasiP2RunOutcome, DetError> {
    let engine = build_wasip2_engine()?;
    let component = Component::new(&engine, wasm_bytes)
        .map_err(|e| DetError::Runtime(format!("compile wasi p2 component: {e}")))?;
    run_wasip2_component(&engine, &component, cfg, vfs, sockets)
}

/// Execute a declarative multi-node `WasiClusterManifest` cleanly without requiring
/// callers (such as `detwasm-cli`) to depend on `wasmtime` directly.
pub fn run_wasip2_manifest(
    base_dir: &std::path::Path,
    manifest: &WasiClusterManifest,
) -> Result<WasiClusterReport, DetError> {
    let pool_cfg = manifest.pool_config.unwrap_or_default();
    let engine =
        build_wasi_component_engine_with_pool_config(manifest.use_pooling_allocator, pool_cfg)?;
    let mut sockets = DetSocketHub::new();
    sockets.set_max_recv_buf_bytes(manifest.tcp_recv_buf_bytes);
    sockets.set_default_delay_ns(manifest.tcp_delay_ms.saturating_mul(1_000_000));
    sockets.set_pathology_seed(Seed64(manifest.seed));
    sockets.set_tcp_pathology(manifest.tcp_pathology.clone());
    sockets.set_udp_pathology(manifest.udp_pathology.clone());
    sockets.set_grey_failure(manifest.grey_failure.clone());
    if manifest.isolate_loopback {
        sockets.set_loopback_isolated(true);
        for node in &manifest.nodes {
            sockets.register_node_netns(NodeId(node.id));
        }
    }

    let mut cluster = DetWasiP2Cluster::new(engine.clone(), SimTimeNs::ZERO, sockets);
    if let Some(sc) = manifest.swizzle_clog {
        cluster.set_swizzle_clog(sc, manifest.swizzle_clog_interval_ms);
    }
    let mut compiled_cache: BTreeMap<String, Component> = BTreeMap::new();

    for node in &manifest.nodes {
        let comp_path = {
            let p = std::path::Path::new(&node.component);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                base_dir.join(p)
            }
        };
        let key = comp_path.to_string_lossy().to_string();
        let component = if let Some(c) = compiled_cache.get(&key) {
            c.clone()
        } else {
            let raw_bytes = std::fs::read(&comp_path)?;
            let bytes = if manifest.enable_cov_edges || manifest.enable_cmplog {
                let opts = crate::instrument::CoverageInstrumentOptions {
                    enable_cmplog: manifest.enable_cmplog,
                    max_cmplog_sites: manifest.max_cmplog_sites,
                };
                crate::instrument::instrument_wasi_component_with_options(&raw_bytes, opts)?.wasm
            } else {
                raw_bytes
            };
            let c = Component::new(&engine, &bytes)
                .map_err(|e| DetError::Runtime(format!("compile {}: {e}", comp_path.display())))?;
            compiled_cache.insert(key, c.clone());
            c
        };

        let mut full_args = vec![
            comp_path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "guest.wasm".to_string()),
        ];
        full_args.extend(node.args.iter().cloned());

        cluster.add_node(
            DetWasiP2Config {
                seed: Seed64(manifest.seed),
                node_id: NodeId(node.id),
                incarnation: 0,
                start_time: SimTimeNs::ZERO,
                args: full_args,
                env: node.env.clone(),
                stdin: Vec::new(),
                fuel_budget: node.fuel,
                max_memory_bytes: pool_cfg.max_memory_bytes,
                clock_offset_ns: node.clock_offset_ns,
                clock_drift_ppm: node.clock_drift_ppm,
                enable_cov_edges: manifest.enable_cov_edges,
                enable_cmplog: manifest.enable_cmplog,
            },
            component,
            {
                let mut v = DetVfs::new();
                v.set_disk_latency(manifest.disk_latency);
                v.set_disk_faults(manifest.disk_faults);
                v.set_disk_latency_seed(Seed64(manifest.seed), NodeId(node.id));
                v
            },
        );
    }

    for f in &manifest.faults {
        let mut fault = f.clone();
        if let WasiClusterFault::UpgradeNode { new_wasm, .. } = &mut fault {
            let p = std::path::Path::new(new_wasm.as_str());
            if p.is_relative() {
                *new_wasm = base_dir.join(p).to_string_lossy().to_string();
            }
        }
        cluster.schedule_fault(fault);
    }

    let shared_handle = cluster.shared_handle();
    let prior_assertions_handle = cluster.prior_assertions.clone();
    let (outcomes, final_vfs_vec, final_socks) = cluster.run(manifest.max_rounds)?;
    let final_vfs_snapshots: Vec<(NodeId, crate::vfs::DetVfsSnapshot)> = outcomes
        .iter()
        .zip(final_vfs_vec.iter())
        .map(|(o, v)| (o.node_id, v.snapshot()))
        .collect();
    let final_sockets_merkle = final_socks.merkle_root();
    let mut trace_entries = std::mem::take(&mut shared_handle.lock().unwrap().trace_events);
    if trace_entries.is_empty() {
        trace_entries = crate::wasi_core::build_wasi_cluster_trace(
            &manifest.faults,
            &outcomes,
            final_sockets_merkle,
        );
    } else {
        let tail = crate::wasi_core::build_wasi_cluster_trace(&[], &outcomes, final_sockets_merkle);
        for mut e in tail {
            e.seq_id = trace_entries.len() as u64;
            trace_entries.push(e);
        }
    }
    let mut report = WasiClusterReport {
        outcomes,
        final_sockets_merkle,
        trace_entries,
        prior_assertions: prior_assertions_handle.lock().unwrap().clone(),
        coverage_summary: None,
        final_vfs_snapshots,
    };
    report.coverage_summary = crate::wasi_fuzz::aggregate_cluster_coverage(&report);
    Ok(report)
}

/// Per-cut result from [`run_wasip2_pathfinder`] (single-crash or double-crash recovery).
#[derive(Debug, Clone)]
pub struct PathfinderCutOutcome {
    /// Crash pass (`1` for initial power loss, `2` for double-crash during recovery).
    pub pass: u8,
    /// Human-readable crash-cut label (e.g. `clean_power_loss`, `alice_strict_dir_sync`).
    pub label: String,
    /// Post-crash VFS Merkle root before recovery booted.
    pub crash_vfs_merkle: detwasm_types::PageHash,
    /// Guest recovery execution outcome.
    pub outcome: WasiP2RunOutcome,
    /// Violation reason if recovery exited non-zero or emitted `DETWASM_ALWAYS <id> 0` / `DETWASM_UNREACHABLE`.
    pub violation: Option<String>,
}

/// Complete report from [`run_wasip2_pathfinder`].
#[derive(Debug, Clone)]
pub struct PathfinderReport {
    /// Initial workload run outcome prior to crash enumeration.
    pub workload_outcome: WasiP2RunOutcome,
    /// Number of persistence ops recorded during the initial workload.
    pub persistence_ops: usize,
    /// Recovery outcomes for all enumerated single-crash images.
    pub single_crash_cuts: Vec<PathfinderCutOutcome>,
    /// Recovery outcomes for all enumerated double-crash (`crash-during-recovery`) images.
    pub double_crash_cuts: Vec<PathfinderCutOutcome>,
    /// Number of failing cuts across all passes.
    pub total_failures: usize,
}

/// Runs Offline Pathfinder crash-consistency & Double-Crash (`crash-during-recovery`) verification
/// on a compiled WASI Preview 2 component with the default 64 MiB linear-memory ceiling.
pub fn run_wasip2_pathfinder(
    wasm_bytes: &[u8],
    seed: Seed64,
    workload_args: Vec<String>,
    recover_args: Vec<String>,
    max_cuts: usize,
    double_crash: bool,
    fuel_budget: u64,
) -> Result<PathfinderReport, DetError> {
    run_wasip2_pathfinder_with_mem_limit(
        wasm_bytes,
        seed,
        workload_args,
        recover_args,
        max_cuts,
        double_crash,
        fuel_budget,
        64 * 1024 * 1024,
    )
}

/// Runs Offline Pathfinder crash-consistency & Double-Crash (`crash-during-recovery`) verification
/// on a compiled WASI Preview 2 component with an explicit linear-memory limit in bytes.
#[allow(clippy::too_many_arguments)]
pub fn run_wasip2_pathfinder_with_mem_limit(
    wasm_bytes: &[u8],
    seed: Seed64,
    workload_args: Vec<String>,
    recover_args: Vec<String>,
    max_cuts: usize,
    double_crash: bool,
    fuel_budget: u64,
    max_memory_bytes: usize,
) -> Result<PathfinderReport, DetError> {
    let engine = build_wasip2_engine()?;
    let component = Component::new(&engine, wasm_bytes)
        .map_err(|e| DetError::Runtime(format!("compile wasi p2 component: {e}")))?;

    let mut base_vfs = DetVfs::new();
    base_vfs.enable_persistence_log(true);
    let workload_cfg = DetWasiP2Config {
        seed,
        node_id: NodeId(0),
        incarnation: 0,
        start_time: SimTimeNs::ZERO,
        args: workload_args,
        env: Vec::new(),
        stdin: Vec::new(),
        fuel_budget,
        max_memory_bytes,
        clock_offset_ns: 0,
        clock_drift_ppm: 0,
        enable_cov_edges: false,
        enable_cmplog: false,
    };
    let mut socks = DetSocketHub::new();
    let workload_outcome =
        run_wasip2_component(&engine, &component, workload_cfg, &mut base_vfs, &mut socks)?;
    let persistence_ops = base_vfs.persistence_log().len();

    let cuts1 = base_vfs.enumerate_crash_images(max_cuts.max(1), seed);
    let mut single_crash_cuts = Vec::with_capacity(cuts1.len());
    let mut double_crash_cuts = Vec::new();
    let mut total_failures = 0usize;

    let check_violation = |out: &WasiP2RunOutcome| -> Option<String> {
        let props = crate::wasi_core::parse_wasi_property_markers(&out.stdout, &out.stderr);
        if let Some(id) = props.always_violations.first() {
            return Some(format!("ALWAYS_VIOLATION:{id}"));
        }
        if let Some(id) = props.unreachable_hits.first() {
            return Some(format!("UNREACHABLE_HIT:{id}"));
        }
        if out.exit_code != 0 {
            return Some(format!("NON_ZERO_EXIT:{}", out.exit_code));
        }
        None
    };

    for (idx, cut) in cuts1.into_iter().enumerate() {
        let rec_cfg = DetWasiP2Config {
            seed,
            node_id: NodeId(0),
            incarnation: 1 + idx as u64,
            start_time: SimTimeNs::ZERO,
            args: recover_args.clone(),
            env: Vec::new(),
            stdin: Vec::new(),
            fuel_budget,
            max_memory_bytes,
            clock_offset_ns: 0,
            clock_drift_ppm: 0,
            enable_cov_edges: false,
            enable_cmplog: false,
        };
        let mut post_rec_vfs = cut.vfs;
        let mut rec_socks = DetSocketHub::new();
        let rec_out = run_wasip2_component(
            &engine,
            &component,
            rec_cfg,
            &mut post_rec_vfs,
            &mut rec_socks,
        )?;
        let viol = check_violation(&rec_out);
        if viol.is_some() {
            total_failures += 1;
        }
        single_crash_cuts.push(PathfinderCutOutcome {
            pass: 1,
            label: cut.label.clone(),
            crash_vfs_merkle: cut.merkle_root,
            outcome: rec_out,
            violation: viol,
        });

        if double_crash {
            let cuts2 = post_rec_vfs.enumerate_crash_images(
                max_cuts.clamp(1, 4),
                Seed64(seed.0 ^ 0xD00B_1E00 ^ (idx as u64)),
            );
            for (j, cut2) in cuts2.into_iter().enumerate() {
                let rec2_cfg = DetWasiP2Config {
                    seed,
                    node_id: NodeId(0),
                    incarnation: 1000 + (idx as u64) * 16 + j as u64,
                    start_time: SimTimeNs::ZERO,
                    args: recover_args.clone(),
                    env: Vec::new(),
                    stdin: Vec::new(),
                    fuel_budget,
                    max_memory_bytes,
                    clock_offset_ns: 0,
                    clock_drift_ppm: 0,
                    enable_cov_edges: false,
                    enable_cmplog: false,
                };
                let mut cut2_vfs = cut2.vfs;
                let mut rec2_socks = DetSocketHub::new();
                let rec2_out = run_wasip2_component(
                    &engine,
                    &component,
                    rec2_cfg,
                    &mut cut2_vfs,
                    &mut rec2_socks,
                )?;
                let viol2 = check_violation(&rec2_out);
                if viol2.is_some() {
                    total_failures += 1;
                }
                double_crash_cuts.push(PathfinderCutOutcome {
                    pass: 2,
                    label: format!("{} -> {}", cut.label, cut2.label),
                    crash_vfs_merkle: cut2.merkle_root,
                    outcome: rec2_out,
                    violation: viol2,
                });
            }
        }
    }

    Ok(PathfinderReport {
        workload_outcome,
        persistence_ops,
        single_crash_cuts,
        double_crash_cuts,
        total_failures,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bindings::wasi::filesystem::preopens::Host as PreopensHost;
    use bindings::wasi::filesystem::types::{
        DescriptorFlags, ErrorCode, HostDescriptor, OpenFlags, PathFlags,
    };

    fn poll_now<F: Future>(fut: F) -> F::Output {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut fut = std::pin::pin!(fut);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("expected future to resolve immediately"),
        }
    }

    #[test]
    fn wasi_filesystem_enforces_read_only_write_only_and_dir_permissions() {
        let mut vfs = DetVfs::new();
        vfs.mkdir("/sub").unwrap();
        vfs.open_file("/sub/data.txt", true, false, true).unwrap();
        vfs.write_at("/sub/data.txt", 0, b"hello").unwrap();

        let shared = Arc::new(Mutex::new(ClusterShared::new(
            SimTimeNs::ZERO,
            DetSocketHub::new(),
        )));
        let wh = Arc::new(NodeWaitHandle::default());
        let mut host = DetWasiP2Host::new(
            DetWasiP2Config::default(),
            Arc::new(Mutex::new(vfs)),
            shared,
            wh,
        );

        let root = host.get_directories().unwrap().remove(0).0;

        // 1. Open file READ-only -> writes & set_size MUST fail with NotPermitted.
        let ro = host
            .open_at(
                Resource::new_borrow(root.rep()),
                PathFlags::empty(),
                "sub/data.txt".into(),
                OpenFlags::empty(),
                DescriptorFlags::READ,
            )
            .unwrap()
            .expect("open ro");
        assert_eq!(
            poll_now(host.read(Resource::new_borrow(ro.rep()), 16, 0))
                .unwrap()
                .unwrap()
                .0,
            b"hello"
        );
        assert_eq!(
            poll_now(host.write(Resource::new_borrow(ro.rep()), b"x".to_vec(), 0)).unwrap(),
            Err(ErrorCode::NotPermitted)
        );
        assert_eq!(
            host.set_size(Resource::new_borrow(ro.rep()), 0).unwrap(),
            Err(ErrorCode::NotPermitted)
        );
        assert!(matches!(
            host.write_via_stream(Resource::new_borrow(ro.rep()), 0)
                .unwrap(),
            Err(ErrorCode::NotPermitted)
        ));
        assert!(matches!(
            host.append_via_stream(Resource::new_borrow(ro.rep()))
                .unwrap(),
            Err(ErrorCode::NotPermitted)
        ));

        // 2. Open file WRITE-only -> reads MUST fail with BadDescriptor.
        let wo = host
            .open_at(
                Resource::new_borrow(root.rep()),
                PathFlags::empty(),
                "sub/data.txt".into(),
                OpenFlags::empty(),
                DescriptorFlags::WRITE,
            )
            .unwrap()
            .expect("open wo");
        assert_eq!(
            poll_now(host.read(Resource::new_borrow(wo.rep()), 16, 0)).unwrap(),
            Err(ErrorCode::BadDescriptor)
        );
        assert!(matches!(
            host.read_via_stream(Resource::new_borrow(wo.rep()), 0)
                .unwrap(),
            Err(ErrorCode::BadDescriptor)
        ));
        assert_eq!(
            poll_now(host.write(Resource::new_borrow(wo.rep()), b"world".to_vec(), 0)).unwrap(),
            Ok(5)
        );

        // 3. Open directory READ-only -> mkdir/unlink/create/privilege escalation MUST fail.
        let ro_dir = host
            .open_at(
                Resource::new_borrow(root.rep()),
                PathFlags::empty(),
                "sub".into(),
                OpenFlags::DIRECTORY,
                DescriptorFlags::READ,
            )
            .unwrap()
            .expect("open ro dir");
        assert_eq!(
            host.create_directory_at(Resource::new_borrow(ro_dir.rep()), "child".into())
                .unwrap(),
            Err(ErrorCode::NotPermitted)
        );
        assert_eq!(
            host.unlink_file_at(Resource::new_borrow(ro_dir.rep()), "data.txt".into())
                .unwrap(),
            Err(ErrorCode::NotPermitted)
        );
        assert!(matches!(
            host.open_at(
                Resource::new_borrow(ro_dir.rep()),
                PathFlags::empty(),
                "data.txt".into(),
                OpenFlags::empty(),
                DescriptorFlags::WRITE,
            )
            .unwrap(),
            Err(ErrorCode::NotPermitted)
        ));
    }

    #[test]
    fn tcp_output_stream_write_rejects_overflow_instead_of_dropping_bytes() {
        use bindings::wasi::io::streams::HostOutputStream;

        let mut hub = DetSocketHub::new();
        hub.set_max_recv_buf_bytes(16);
        let addr = VirtAddr::v4([127, 0, 0, 1], 9000);
        let listen = hub.create_tcp(NodeId(0));
        hub.start_bind(listen, addr).unwrap();
        hub.finish_bind(listen).unwrap();
        hub.start_listen(listen, 4).unwrap();
        hub.finish_listen(listen).unwrap();
        let client = hub.create_tcp(NodeId(1));
        hub.start_connect(client, addr).unwrap();
        hub.finish_connect(client).unwrap();
        let server = hub.accept(listen).unwrap();

        let shared = Arc::new(Mutex::new(ClusterShared::new(SimTimeNs::ZERO, hub)));
        let wh = Arc::new(NodeWaitHandle::default());
        let mut host = DetWasiP2Host::new(
            DetWasiP2Config::default(),
            Arc::new(Mutex::new(DetVfs::new())),
            shared.clone(),
            wh,
        );
        let out_stream = host.push_out_stream(OutputStreamBacking::Socket { sock: client });

        // Window is 16 bytes: check_write reports exact 16 bytes.
        assert_eq!(
            HostOutputStream::check_write(&mut host, Resource::new_borrow(out_stream.rep()))
                .unwrap()
                .unwrap(),
            16
        );
        // Writing 20 bytes (> 16) MUST fail rather than silently truncating 4 bytes.
        assert!(
            HostOutputStream::write(
                &mut host,
                Resource::new_borrow(out_stream.rep()),
                vec![0xAA; 20],
            )
            .unwrap()
            .is_err()
        );
        // Zero bytes leaked into peer buffer after rejected overflow write.
        assert_eq!(
            shared.lock().unwrap().sockets.recv(server, 64),
            Err(SocketErr::WouldBlock)
        );
        // Writing exact 16 bytes succeeds and delivers all 16 bytes intact.
        HostOutputStream::write(
            &mut host,
            Resource::new_borrow(out_stream.rep()),
            vec![0xBB; 16],
        )
        .unwrap()
        .expect("16-byte write within window succeeds");
        assert_eq!(
            shared.lock().unwrap().sockets.recv(server, 64).unwrap(),
            vec![0xBB; 16]
        );
    }

    #[test]
    fn wasip2_sync_data_yields_per_node_deadline_and_defers_commit_until_wakeup() {
        let mut vfs = DetVfs::new();
        vfs.set_disk_latency(crate::vfs::DiskLatencyModel {
            base_read_ns: 0,
            base_write_ns: 0,
            base_sync_ns: 5_000_000,
            slow_prob_ppm: 0,
            slow_multiplier: 1,
        });
        vfs.open_file("/wal", true, false, true).unwrap();
        vfs.write_at("/wal", 0, b"PENDING_FSYNC").unwrap();

        let shared = Arc::new(Mutex::new(ClusterShared::new(
            SimTimeNs(1_000_000),
            DetSocketHub::new(),
        )));
        let wh = Arc::new(NodeWaitHandle::default());
        let vfs_arc = Arc::new(Mutex::new(vfs));
        let mut host = DetWasiP2Host::new(
            DetWasiP2Config::default(),
            vfs_arc.clone(),
            shared.clone(),
            wh.clone(),
        );
        let root = host.get_directories().unwrap().remove(0).0;
        let wal = host
            .open_at(
                Resource::new_borrow(root.rep()),
                PathFlags::empty(),
                "wal".into(),
                OpenFlags::empty(),
                DescriptorFlags::READ | DescriptorFlags::WRITE,
            )
            .unwrap()
            .expect("open wal");

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut fut = std::pin::pin!(host.sync_data(Resource::new_borrow(wal.rep())));

        // First poll MUST yield Poll::Pending with per-node deadline = 6_000_000,
        // without teleporting shared.now AND without committing to durable disk yet!
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        assert_eq!(shared.lock().unwrap().now, SimTimeNs(1_000_000));
        assert_eq!(wh.deadline_ns.load(Ordering::Acquire), 6_000_000);
        {
            let mut probe = vfs_arc.lock().unwrap().clone();
            let mut rng = Seed64(1).derive_disk_rng(NodeId(0));
            probe.crash_power_loss(&mut rng, &crate::vfs::DiskFaultConfig::default());
            assert_eq!(
                probe.read_at("/wal", 0, 32),
                Err(VfsError::NotFound),
                "mid-fsync crash before deadline MUST NOT observe committed bytes"
            );
        }

        // Advance cluster clock to deadline -> second poll commits sync_data cleanly.
        shared.lock().unwrap().now = SimTimeNs(6_000_000);
        assert!(matches!(
            fut.as_mut().poll(&mut cx),
            Poll::Ready(Ok(Ok(())))
        ));
        assert_eq!(wh.deadline_ns.load(Ordering::Acquire), NO_DEADLINE);
        let mut probe = vfs_arc.lock().unwrap().clone();
        let mut rng = Seed64(1).derive_disk_rng(NodeId(0));
        probe.crash_power_loss(
            &mut rng,
            &crate::vfs::DiskFaultConfig {
                require_parent_dir_sync: false,
                ..Default::default()
            },
        );
        assert_eq!(probe.read_at("/wal", 0, 32).unwrap(), b"PENDING_FSYNC");
        assert!(
            shared
                .lock()
                .unwrap()
                .trace_events
                .iter()
                .any(|e| e.event_kind == detwasm_types::trace_kind::SYNC_COMMIT),
            "sync_data commit must emit trace_kind::SYNC_COMMIT"
        );
    }

    #[test]
    fn tcp_output_stream_write_is_atomic_under_bandwidth_limit() {
        use bindings::wasi::io::streams::HostOutputStream;

        let mut hub = DetSocketHub::new();
        hub.set_grey_failure(crate::sockets::GreyFailureConfig {
            bandwidth_bytes_per_sec: 1000,
            burst_bytes: 8,
            ..Default::default()
        });
        let addr = VirtAddr::v4([127, 0, 0, 1], 9001);
        let listen = hub.create_tcp(NodeId(0));
        hub.start_bind(listen, addr).unwrap();
        hub.finish_bind(listen).unwrap();
        hub.start_listen(listen, 4).unwrap();
        hub.finish_listen(listen).unwrap();
        let client = hub.create_tcp(NodeId(1));
        hub.start_connect(client, addr).unwrap();
        hub.finish_connect(client).unwrap();
        let server = hub.accept(listen).unwrap();

        let shared = Arc::new(Mutex::new(ClusterShared::new(SimTimeNs::ZERO, hub)));
        let wh = Arc::new(NodeWaitHandle::default());
        let mut host = DetWasiP2Host::new(
            DetWasiP2Config::default(),
            Arc::new(Mutex::new(DetVfs::new())),
            shared.clone(),
            wh,
        );
        let out_stream = host.push_out_stream(OutputStreamBacking::Socket { sock: client });

        // Bandwidth burst is 8 bytes even though recv buffer is 64 KiB.
        assert_eq!(
            HostOutputStream::check_write(&mut host, Resource::new_borrow(out_stream.rep()))
                .unwrap()
                .unwrap(),
            8
        );
        // Writing 12 bytes (> 8 burst) MUST fail atomically with ZERO bytes leaked to peer.
        assert!(
            HostOutputStream::write(
                &mut host,
                Resource::new_borrow(out_stream.rep()),
                vec![0x55; 12],
            )
            .unwrap()
            .is_err()
        );
        assert_eq!(
            shared.lock().unwrap().sockets.recv(server, 64),
            Err(SocketErr::WouldBlock)
        );
        // Writing exact 8 bytes succeeds completely.
        HostOutputStream::write(
            &mut host,
            Resource::new_borrow(out_stream.rep()),
            vec![0x77; 8],
        )
        .unwrap()
        .expect("8-byte write within bandwidth burst succeeds");
        assert_eq!(
            shared.lock().unwrap().sockets.recv(server, 64).unwrap(),
            vec![0x77; 8]
        );
    }

    #[test]
    fn wasip2_unlink_while_open_keeps_inode_readable_writable_until_drop() {
        use bindings::wasi::io::streams::{HostInputStream, HostOutputStream};

        let mut vfs = DetVfs::new();
        vfs.open_file("/tmp.dat", true, false, true).unwrap();
        vfs.write_at("/tmp.dat", 0, b"initial").unwrap();
        let vfs_arc = Arc::new(Mutex::new(vfs));
        let shared = Arc::new(Mutex::new(ClusterShared::new(
            SimTimeNs::ZERO,
            DetSocketHub::new(),
        )));
        let wh = Arc::new(NodeWaitHandle::default());
        let mut host = DetWasiP2Host::new(DetWasiP2Config::default(), vfs_arc.clone(), shared, wh);
        let root = host.get_directories().unwrap().remove(0).0;
        let fd = host
            .open_at(
                Resource::new_borrow(root.rep()),
                PathFlags::empty(),
                "tmp.dat".into(),
                OpenFlags::empty(),
                DescriptorFlags::READ | DescriptorFlags::WRITE,
            )
            .unwrap()
            .expect("open tmp.dat");
        let in_stream = host
            .read_via_stream(Resource::new_borrow(fd.rep()), 0)
            .unwrap()
            .expect("read_via_stream");
        let out_stream = host
            .append_via_stream(Resource::new_borrow(fd.rep()))
            .unwrap()
            .expect("append_via_stream");

        let ino = host
            .metadata_hash(Resource::new_borrow(fd.rep()))
            .unwrap()
            .expect("metadata_hash")
            .lower;

        // Unlink directory entry while descriptor & streams remain open.
        host.unlink_file_at(Resource::new_borrow(root.rep()), "tmp.dat".into())
            .unwrap()
            .expect("unlink while open");
        assert_eq!(
            vfs_arc.lock().unwrap().stat("/tmp.dat"),
            Err(VfsError::NotFound)
        );

        // Append via open stream & read via open descriptor + stream still succeed.
        HostOutputStream::write(
            &mut host,
            Resource::new_borrow(out_stream.rep()),
            b"-more".to_vec(),
        )
        .unwrap()
        .expect("append to unlinked inode");
        let (buf, _) = poll_now(HostDescriptor::read(
            &mut host,
            Resource::new_borrow(fd.rep()),
            32,
            0,
        ))
        .unwrap()
        .expect("read unlinked fd");
        assert_eq!(buf, b"initial-more");
        let stream_bytes =
            HostInputStream::read(&mut host, Resource::new_borrow(in_stream.rep()), 32)
                .unwrap()
                .expect("read unlinked stream");
        assert_eq!(stream_bytes, b"initial-more");
        assert_eq!(
            host.stat(Resource::new_borrow(fd.rep()))
                .unwrap()
                .expect("stat unlinked fd")
                .size,
            12
        );

        // Drop all handles -> orphan inode reclaimed cleanly.
        HostInputStream::drop(&mut host, in_stream).unwrap();
        HostOutputStream::drop(&mut host, out_stream).unwrap();
        HostDescriptor::drop(&mut host, fd).unwrap();
        assert_eq!(
            vfs_arc.lock().unwrap().stat_inode(ino),
            Err(VfsError::NotFound)
        );
    }

    #[test]
    fn wasip2_file_input_stream_latency_does_not_teleport_cluster_clock() {
        use bindings::wasi::io::streams::HostInputStream;

        let mut vfs = DetVfs::new();
        vfs.set_disk_latency(crate::vfs::DiskLatencyModel {
            base_read_ns: 3_000_000,
            base_write_ns: 0,
            base_sync_ns: 0,
            slow_prob_ppm: 0,
            slow_multiplier: 1,
        });
        vfs.open_file("/f.bin", true, false, true).unwrap();
        vfs.write_at("/f.bin", 0, b"hello-io").unwrap();

        let shared = Arc::new(Mutex::new(ClusterShared::new(
            SimTimeNs(1_000_000),
            DetSocketHub::new(),
        )));
        let wh = Arc::new(NodeWaitHandle::default());
        let mut host = DetWasiP2Host::new(
            DetWasiP2Config::default(),
            Arc::new(Mutex::new(vfs)),
            shared.clone(),
            wh.clone(),
        );
        let root = host.get_directories().unwrap().remove(0).0;
        let fd = host
            .open_at(
                Resource::new_borrow(root.rep()),
                PathFlags::empty(),
                "f.bin".into(),
                OpenFlags::empty(),
                DescriptorFlags::READ,
            )
            .unwrap()
            .expect("open f.bin");
        let stream = host
            .read_via_stream(Resource::new_borrow(fd.rep()), 0)
            .unwrap()
            .expect("read_via_stream");

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut fut = std::pin::pin!(host.blocking_read(Resource::new_borrow(stream.rep()), 16));
        // Must yield with per-node deadline 4_000_000 without teleporting shared.now!
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        assert_eq!(shared.lock().unwrap().now, SimTimeNs(1_000_000));
        assert_eq!(wh.deadline_ns.load(Ordering::Acquire), 4_000_000);

        shared.lock().unwrap().now = SimTimeNs(4_000_000);
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(Ok(Ok(bytes))) => assert_eq!(bytes, b"hello-io"),
            other => panic!("expected Ready(Ok(Ok(bytes))), got {other:?}"),
        }
    }

    #[test]
    fn wasip2_capability_containment_blocks_escape_and_absolute_symlinks() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/secret.txt", true, false, true).unwrap();
        vfs.write_at("/secret.txt", 0, b"top-secret").unwrap();
        vfs.mkdir("/sandbox").unwrap();
        vfs.mkdir("/sandbox/sub").unwrap();
        vfs.open_file("/sandbox/sub/ok.txt", true, false, true)
            .unwrap();
        vfs.write_at("/sandbox/sub/ok.txt", 0, b"allowed").unwrap();
        vfs.symlink("../secret.txt", "/sandbox/escape_rel").unwrap();
        vfs.symlink("/secret.txt", "/sandbox/escape_abs").unwrap();
        vfs.symlink("sub/ok.txt", "/sandbox/ok_link").unwrap();

        let shared = Arc::new(Mutex::new(ClusterShared::new(
            SimTimeNs::ZERO,
            DetSocketHub::new(),
        )));
        let mut host = DetWasiP2Host::new(
            DetWasiP2Config::default(),
            Arc::new(Mutex::new(vfs)),
            shared,
            Arc::new(NodeWaitHandle::default()),
        );
        let root = host.get_directories().unwrap().remove(0).0;
        let sandbox = host
            .open_at(
                Resource::new_borrow(root.rep()),
                PathFlags::empty(),
                "sandbox".into(),
                OpenFlags::DIRECTORY,
                DescriptorFlags::READ | DescriptorFlags::WRITE | DescriptorFlags::MUTATE_DIRECTORY,
            )
            .unwrap()
            .expect("open sandbox dir");

        // Leading `/` and escaping `..` must be rejected across *_at operations.
        for bad in ["/secret.txt", "../secret.txt", "sub/../../secret.txt"] {
            assert_eq!(
                host.open_at(
                    Resource::new_borrow(sandbox.rep()),
                    PathFlags::empty(),
                    bad.into(),
                    OpenFlags::empty(),
                    DescriptorFlags::READ,
                )
                .unwrap()
                .unwrap_err(),
                ErrorCode::NotPermitted,
                "open_at must reject {bad}"
            );
            assert_eq!(
                host.stat_at(
                    Resource::new_borrow(sandbox.rep()),
                    PathFlags::empty(),
                    bad.into(),
                )
                .unwrap()
                .unwrap_err(),
                ErrorCode::NotPermitted,
                "stat_at must reject {bad}"
            );
            assert_eq!(
                host.unlink_file_at(Resource::new_borrow(sandbox.rep()), bad.into())
                    .unwrap()
                    .unwrap_err(),
                ErrorCode::NotPermitted,
                "unlink_file_at must reject {bad}"
            );
            assert_eq!(
                host.create_directory_at(Resource::new_borrow(sandbox.rep()), bad.into())
                    .unwrap()
                    .unwrap_err(),
                ErrorCode::NotPermitted,
                "create_directory_at must reject {bad}"
            );
        }

        // Symlinks resolving outside the capability root must be rejected when followed.
        for link in ["escape_rel", "escape_abs"] {
            assert_eq!(
                host.open_at(
                    Resource::new_borrow(sandbox.rep()),
                    PathFlags::SYMLINK_FOLLOW,
                    link.into(),
                    OpenFlags::empty(),
                    DescriptorFlags::READ,
                )
                .unwrap()
                .unwrap_err(),
                ErrorCode::NotPermitted,
                "following {link} must fail"
            );
            assert_eq!(
                host.stat_at(
                    Resource::new_borrow(sandbox.rep()),
                    PathFlags::SYMLINK_FOLLOW,
                    link.into(),
                )
                .unwrap()
                .unwrap_err(),
                ErrorCode::NotPermitted,
                "stat_at following {link} must fail"
            );
        }

        // symlink_at must reject leading `/` in target path.
        assert_eq!(
            host.symlink_at(
                Resource::new_borrow(sandbox.rep()),
                "/secret.txt".into(),
                "bad_link".into(),
            )
            .unwrap()
            .unwrap_err(),
            ErrorCode::NotPermitted
        );

        // In-bounds relative paths and in-bounds symlinks must succeed.
        assert!(
            host.open_at(
                Resource::new_borrow(sandbox.rep()),
                PathFlags::SYMLINK_FOLLOW,
                "ok_link".into(),
                OpenFlags::empty(),
                DescriptorFlags::READ,
            )
            .unwrap()
            .is_ok()
        );
        assert!(
            host.stat_at(
                Resource::new_borrow(sandbox.rep()),
                PathFlags::empty(),
                "sub/../sub/ok.txt".into(),
            )
            .unwrap()
            .is_ok()
        );
        assert!(
            host.symlink_at(
                Resource::new_borrow(sandbox.rep()),
                "sub/ok.txt".into(),
                "good_link".into(),
            )
            .unwrap()
            .is_ok()
        );
    }

    #[test]
    fn wasip2_dns_per_node_isolation_and_udp_send_at_timestamp() {
        use bindings::wasi::sockets::ip_name_lookup::Host as HostDns;
        use bindings::wasi::sockets::network::{
            ErrorCode as NetErr, IpAddress, IpAddressFamily, IpSocketAddress, Ipv4SocketAddress,
        };
        use bindings::wasi::sockets::udp::{
            HostOutgoingDatagramStream, HostUdpSocket, OutgoingDatagram,
        };

        let mut hub = DetSocketHub::new();
        hub.set_default_delay_ns(5_000_000);
        hub.register_dns_host("db.internal", vec![VirtIp::V4([10, 0, 0, 5])]);
        hub.set_node_isolated(NodeId(0), true);

        let shared = Arc::new(Mutex::new(ClusterShared::new(SimTimeNs(10_000_000), hub)));

        let cfg0 = DetWasiP2Config {
            node_id: NodeId(0),
            ..Default::default()
        };
        let mut host0 = DetWasiP2Host::new(
            cfg0,
            Arc::new(Mutex::new(DetVfs::new())),
            shared.clone(),
            Arc::new(NodeWaitHandle::default()),
        );
        let cfg1 = DetWasiP2Config {
            node_id: NodeId(1),
            ..Default::default()
        };
        let mut host1 = DetWasiP2Host::new(
            cfg1,
            Arc::new(Mutex::new(DetVfs::new())),
            shared.clone(),
            Arc::new(NodeWaitHandle::default()),
        );

        // Node 0 is isolated -> non-local DNS fails, localhost still resolves.
        assert_eq!(
            HostDns::resolve_addresses(&mut host0, Resource::new_own(1), "db.internal".into())
                .unwrap()
                .unwrap_err(),
            NetErr::NameUnresolvable
        );
        assert!(
            HostDns::resolve_addresses(&mut host0, Resource::new_own(1), "localhost".into())
                .unwrap()
                .is_ok()
        );
        // Node 1 is not isolated -> resolves db.internal.
        assert!(
            HostDns::resolve_addresses(&mut host1, Resource::new_own(1), "db.internal".into())
                .unwrap()
                .is_ok()
        );

        // Bind a UDP receiver on Node 1 and sender on Node 1; verify udp_send_at uses shared.now (10ms + 5ms = 15ms).
        let srv_sock = shared
            .lock()
            .unwrap()
            .sockets
            .create_udp_with_family(NodeId(1), false);
        let srv_addr = VirtAddr::v4([127, 0, 0, 1], 9200);
        shared
            .lock()
            .unwrap()
            .sockets
            .udp_start_bind(srv_sock, srv_addr)
            .unwrap();
        shared
            .lock()
            .unwrap()
            .sockets
            .udp_finish_bind(srv_sock)
            .unwrap();

        let cli_sock_id = shared
            .lock()
            .unwrap()
            .sockets
            .create_udp_with_family(NodeId(1), false);
        let cli_rep = host1.alloc_rep();
        host1.udp_sockets.insert(cli_rep, cli_sock_id);
        let cli_res = Resource::new_borrow(cli_rep);
        HostUdpSocket::start_bind(
            &mut host1,
            Resource::new_borrow(cli_res.rep()),
            Resource::new_own(1),
            IpSocketAddress::Ipv4(Ipv4SocketAddress {
                port: 0,
                address: (127, 0, 0, 1),
            }),
        )
        .unwrap()
        .expect("start_bind");
        HostUdpSocket::finish_bind(&mut host1, Resource::new_borrow(cli_res.rep()))
            .unwrap()
            .expect("finish_bind");
        let (_in_s, out_s) = HostUdpSocket::stream(&mut host1, cli_res, None)
            .unwrap()
            .expect("udp stream");
        let sent = HostOutgoingDatagramStream::send(
            &mut host1,
            out_s,
            vec![OutgoingDatagram {
                data: b"ping".to_vec(),
                remote_address: Some(IpSocketAddress::Ipv4(Ipv4SocketAddress {
                    port: 9200,
                    address: (127, 0, 0, 1),
                })),
            }],
        )
        .unwrap()
        .expect("udp send");
        assert_eq!(sent, 1);
        assert_eq!(
            shared.lock().unwrap().sockets.next_delivery_ns(),
            Some(15_000_000)
        );
        let _ = (IpAddress::Ipv4((127, 0, 0, 1)), IpAddressFamily::Ipv4);
    }

    #[test]
    fn wasip2_file_stream_subscribe_and_write_honor_disk_latency_without_spin() {
        use bindings::wasi::io::poll::HostPollable;
        use bindings::wasi::io::streams::{HostInputStream, HostOutputStream};

        let mut vfs = DetVfs::new();
        vfs.set_disk_latency(crate::vfs::DiskLatencyModel {
            base_read_ns: 2_000_000,
            base_write_ns: 3_000_000,
            base_sync_ns: 0,
            slow_prob_ppm: 0,
            slow_multiplier: 1,
        });
        vfs.open_file("/lat.bin", true, false, true).unwrap();
        vfs.write_at("/lat.bin", 0, b"abcdef").unwrap();

        let shared = Arc::new(Mutex::new(ClusterShared::new(
            SimTimeNs(1_000_000),
            DetSocketHub::new(),
        )));
        let mut host = DetWasiP2Host::new(
            DetWasiP2Config::default(),
            Arc::new(Mutex::new(vfs)),
            shared.clone(),
            Arc::new(NodeWaitHandle::default()),
        );
        let root = host.get_directories().unwrap().remove(0).0;
        let fd = host
            .open_at(
                Resource::new_borrow(root.rep()),
                PathFlags::empty(),
                "lat.bin".into(),
                OpenFlags::empty(),
                DescriptorFlags::READ | DescriptorFlags::WRITE,
            )
            .unwrap()
            .expect("open lat.bin");

        // Input stream subscribe() must schedule readiness at now + base_read_ns (3ms) without spinning.
        let in_stream = host
            .read_via_stream(Resource::new_borrow(fd.rep()), 0)
            .unwrap()
            .expect("read_via_stream");
        let in_poll =
            HostInputStream::subscribe(&mut host, Resource::new_borrow(in_stream.rep())).unwrap();
        assert!(!HostPollable::ready(&mut host, Resource::new_borrow(in_poll.rep())).unwrap());
        assert_eq!(host.pollable_deadline(in_poll.rep()), Some(3_000_000));

        shared.lock().unwrap().now = SimTimeNs(3_000_000);
        assert!(HostPollable::ready(&mut host, Resource::new_borrow(in_poll.rep())).unwrap());
        let data = HostInputStream::read(&mut host, Resource::new_borrow(in_stream.rep()), 16)
            .unwrap()
            .expect("read after deadline");
        assert_eq!(data, b"abcdef");

        // Output stream write() must honor DiskLatencyModel: check_write returns 0 and subscribe schedules now + base_write_ns (6ms).
        let out_stream = host
            .write_via_stream(Resource::new_borrow(fd.rep()), 0)
            .unwrap()
            .expect("write_via_stream");
        assert_eq!(
            HostOutputStream::check_write(&mut host, Resource::new_borrow(out_stream.rep()))
                .unwrap()
                .unwrap(),
            65536
        );
        HostOutputStream::write(
            &mut host,
            Resource::new_borrow(out_stream.rep()),
            b"xyz".to_vec(),
        )
        .unwrap()
        .expect("write");
        assert_eq!(
            HostOutputStream::check_write(&mut host, Resource::new_borrow(out_stream.rep()))
                .unwrap()
                .unwrap(),
            0
        );
        let out_poll =
            HostOutputStream::subscribe(&mut host, Resource::new_borrow(out_stream.rep())).unwrap();
        assert!(!HostPollable::ready(&mut host, Resource::new_borrow(out_poll.rep())).unwrap());
        assert_eq!(host.pollable_deadline(out_poll.rep()), Some(6_000_000));

        shared.lock().unwrap().now = SimTimeNs(6_000_000);
        assert!(HostPollable::ready(&mut host, Resource::new_borrow(out_poll.rep())).unwrap());
        assert_eq!(
            HostOutputStream::check_write(&mut host, Resource::new_borrow(out_stream.rep()))
                .unwrap()
                .unwrap(),
            65536
        );
    }

    #[test]
    fn wasip2_cluster_wakes_idle_partitioned_keep_alive_socket_without_deadlock() {
        let mut hub = DetSocketHub::new();
        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([127, 0, 0, 1], 9300);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect_at(cli, addr, SimTimeNs(1_000_000))
            .unwrap();
        hub.finish_connect_at(cli, SimTimeNs(1_000_000)).unwrap();
        let _acc = hub.accept(srv).unwrap();

        hub.set_tcp_keep_alive_enabled(cli, true).unwrap();
        hub.set_tcp_keep_alive_idle_time(cli, 5_000_000).unwrap();
        hub.set_tcp_keep_alive_interval(cli, 1_000_000).unwrap();
        hub.set_tcp_keep_alive_count(cli, 2).unwrap();
        hub.set_link_partition(NodeId(1), NodeId(0), true);

        // Idle partitioned keep-alive socket must produce a concrete wakeup at 1ms + 5ms + 2*1ms = 8ms.
        let wake = hub.next_wakeup_ns(SimTimeNs(1_000_000));
        assert_eq!(wake, Some(8_000_000));
        assert!(hub.deliver_ready(SimTimeNs(8_000_000)));
        assert_eq!(hub.recv(cli, 16), Err(SocketErr::ConnectionReset));
    }

    #[test]
    fn wasip2_descriptor_set_times_updates_open_inode_after_rename_and_unlink() {
        use bindings::wasi::clocks::wall_clock::Datetime;
        use bindings::wasi::filesystem::types::NewTimestamp;

        let mut vfs = DetVfs::new();
        vfs.set_clock_ns(1_000_000_000);
        vfs.open_file("/orig.txt", true, false, true).unwrap();
        vfs.write_at("/orig.txt", 0, b"original").unwrap();

        let vfs_arc = Arc::new(Mutex::new(vfs));
        let shared = Arc::new(Mutex::new(ClusterShared::new(
            SimTimeNs::ZERO,
            DetSocketHub::new(),
        )));
        let mut host = DetWasiP2Host::new(
            DetWasiP2Config::default(),
            vfs_arc.clone(),
            shared,
            Arc::new(NodeWaitHandle::default()),
        );
        let root = host.get_directories().unwrap().remove(0).0;
        let fd = host
            .open_at(
                Resource::new_borrow(root.rep()),
                PathFlags::empty(),
                "orig.txt".into(),
                OpenFlags::empty(),
                DescriptorFlags::READ | DescriptorFlags::WRITE,
            )
            .unwrap()
            .expect("open orig.txt");

        // Rename open file and place a distinct file at the old path.
        {
            let mut v = vfs_arc.lock().unwrap();
            v.rename("/orig.txt", "/moved.txt").unwrap();
            v.set_clock_ns(5_000_000_000);
            v.open_file("/orig.txt", true, false, true).unwrap();
            v.write_at("/orig.txt", 0, b"replacement").unwrap();
        }

        host.set_times(
            Resource::new_borrow(fd.rep()),
            NewTimestamp::Timestamp(Datetime {
                seconds: 100,
                nanoseconds: 25,
            }),
            NewTimestamp::Timestamp(Datetime {
                seconds: 200,
                nanoseconds: 50,
            }),
        )
        .unwrap()
        .expect("set_times on renamed open fd");

        let st_fd = host
            .stat(Resource::new_borrow(fd.rep()))
            .unwrap()
            .expect("stat open fd");
        assert_eq!(st_fd.data_access_timestamp.unwrap().seconds, 100);
        assert_eq!(st_fd.data_access_timestamp.unwrap().nanoseconds, 25);
        assert_eq!(st_fd.data_modification_timestamp.unwrap().seconds, 200);
        assert_eq!(st_fd.data_modification_timestamp.unwrap().nanoseconds, 50);

        // Replacement file at old path must not be mutated.
        let st_rep = vfs_arc.lock().unwrap().stat("/orig.txt").unwrap();
        assert_eq!(st_rep.mtime_ns, 5_000_000_000);

        // Unlink the renamed path; set_times on the still-open fd must still succeed.
        vfs_arc.lock().unwrap().unlink("/moved.txt").unwrap();
        host.set_times(
            Resource::new_borrow(fd.rep()),
            NewTimestamp::Timestamp(Datetime {
                seconds: 300,
                nanoseconds: 75,
            }),
            NewTimestamp::Timestamp(Datetime {
                seconds: 400,
                nanoseconds: 99,
            }),
        )
        .unwrap()
        .expect("set_times on unlinked open fd");
        let st_unlinked = host
            .stat(Resource::new_borrow(fd.rep()))
            .unwrap()
            .expect("stat unlinked open fd");
        assert_eq!(st_unlinked.data_access_timestamp.unwrap().seconds, 300);
        assert_eq!(
            st_unlinked.data_modification_timestamp.unwrap().seconds,
            400
        );
    }

    #[test]
    fn wasip2_descriptor_read_zero_length_before_eof_reports_eof_false() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/data.txt", true, false, true).unwrap();
        vfs.write_at("/data.txt", 0, b"hello").unwrap();

        let shared = Arc::new(Mutex::new(ClusterShared::new(
            SimTimeNs::ZERO,
            DetSocketHub::new(),
        )));
        let mut host = DetWasiP2Host::new(
            DetWasiP2Config::default(),
            Arc::new(Mutex::new(vfs)),
            shared,
            Arc::new(NodeWaitHandle::default()),
        );
        let root = host.get_directories().unwrap().remove(0).0;
        let fd = host
            .open_at(
                Resource::new_borrow(root.rep()),
                PathFlags::empty(),
                "data.txt".into(),
                OpenFlags::empty(),
                DescriptorFlags::READ,
            )
            .unwrap()
            .expect("open data.txt");

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut poll_read = |len: u64, off: u64| -> (Vec<u8>, bool) {
            let mut fut = std::pin::pin!(host.read(Resource::new_borrow(fd.rep()), len, off));
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(Ok(Ok(pair))) => pair,
                other => panic!("unexpected poll result: {other:?}"),
            }
        };

        assert_eq!(poll_read(0, 0), (Vec::new(), false));
        assert_eq!(poll_read(0, 3), (Vec::new(), false));
        assert_eq!(poll_read(0, 5), (Vec::new(), true));
        assert_eq!(poll_read(10, 5), (Vec::new(), true));
        assert_eq!(poll_read(3, 0), (b"hel".to_vec(), false));
    }

    #[test]
    fn wasip2_run_component_restores_vfs_and_sockets_on_error() {
        let engine = build_wasip2_engine().expect("p2 engine");
        let bad_component =
            Component::new(&engine, b"\x00asm\x0d\x00\x01\x00").expect("empty component");

        let mut vfs = DetVfs::new();
        vfs.open_file("/keep.txt", true, false, true).unwrap();
        vfs.write_at("/keep.txt", 0, b"preserved").unwrap();

        let mut sockets = DetSocketHub::new();
        sockets.register_dns_host("keep.local", vec![VirtIp::V4([10, 0, 0, 42])]);

        let err = run_wasip2_component(
            &engine,
            &bad_component,
            DetWasiP2Config::default(),
            &mut vfs,
            &mut sockets,
        );
        assert!(err.is_err());
        assert_eq!(vfs.read_at("/keep.txt", 0, 32).unwrap(), b"preserved");
        assert!(
            sockets
                .resolve_dns_for_node(NodeId(0), "keep.local")
                .is_ok()
        );
    }

    #[test]
    fn readlink_containment_and_bounded_stdio_enforce_limits() {
        assert!(validate_contained_symlink_target("/app", "/app/sub/link", "../ok.txt").is_ok());
        // Relative targets (including multi-hop `s/../../keep`) are preserved by readlink_at;
        // actual escape containment is enforced when following links via `resolve_contained_path`.
        assert!(validate_contained_symlink_target("/app", "/app/sub/link", "s/../../keep").is_ok());
        assert!(validate_contained_symlink_target("/app", "/app/link", "/etc/passwd").is_err());

        let mut buf = vec![b'x'; MAX_CAPTURED_STDIO_BYTES - 4];
        append_bounded_stdio(&mut buf, b"abcdefgh");
        assert_eq!(buf.len(), MAX_CAPTURED_STDIO_BYTES);
        assert_eq!(&buf[MAX_CAPTURED_STDIO_BYTES - 4..], b"abcd");
    }

    #[test]
    fn wasip2_random_bytes_traps_above_1mib_instead_of_truncating() {
        let mut host = DetWasiP2Host::new(
            DetWasiConfig::default(),
            Arc::new(Mutex::new(DetVfs::new())),
            Arc::new(Mutex::new(ClusterShared::new(
                SimTimeNs::ZERO,
                DetSocketHub::new(),
            ))),
            Arc::new(NodeWaitHandle::default()),
        );
        use random::insecure::Host as InsecureHost;
        use random::random::Host as RandomHost;
        assert_eq!(host.get_random_bytes(32).unwrap().len(), 32);
        assert!(host.get_random_bytes(1024 * 1024 + 1).is_err());
        assert!(host.get_random_bytes(u64::MAX).is_err());
        assert_eq!(host.get_insecure_random_bytes(16).unwrap().len(), 16);
        assert!(host.get_insecure_random_bytes(1024 * 1024 + 1).is_err());
        assert!(host.get_insecure_random_bytes(u64::MAX).is_err());
    }

    #[test]
    fn wasip2_component_coverage_hooks_collect_edges_cmplog_and_stay_deterministic() {
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
        let comp_path = workspace_root.join(
            "target/guest_builds/wasip2_tokio_cluster/wasm32-wasip2/release/wasip2-tokio-cluster.wasm",
        );
        if !comp_path.exists() {
            return;
        }
        let raw_bytes = std::fs::read(&comp_path).expect("read p2 component");
        let inst = crate::instrument::instrument_wasi_component(&raw_bytes)
            .expect("instrument p2 component");
        let engine = build_wasi_component_engine().expect("engine");
        let raw_comp = Component::new(&engine, &raw_bytes).expect("compile raw p2");
        let inst_comp = Component::new(&engine, &inst.wasm).expect("compile instrumented p2");

        let run_cluster = |comp: &Component, cov: bool| {
            let mut cluster =
                DetWasiP2Cluster::new(engine.clone(), SimTimeNs(0), DetSocketHub::new());
            let server_cfg = DetWasiP2Config {
                seed: Seed64(77),
                node_id: NodeId(0),
                args: vec!["node".into(), "server".into(), "127.0.0.1:8181".into()],
                fuel_budget: 50_000_000,
                enable_cov_edges: cov,
                enable_cmplog: cov,
                ..DetWasiP2Config::default()
            };
            let client_cfg = DetWasiP2Config {
                seed: Seed64(77),
                node_id: NodeId(1),
                args: vec!["node".into(), "client".into(), "127.0.0.1:8181".into()],
                fuel_budget: 50_000_000,
                enable_cov_edges: cov,
                enable_cmplog: cov,
                ..DetWasiP2Config::default()
            };
            cluster.add_node(server_cfg, comp.clone(), DetVfs::new());
            cluster.add_node(client_cfg, comp.clone(), DetVfs::new());
            let (outcomes, _, _) = cluster.run(500).expect("run 2-node tokio cluster");
            outcomes
        };

        let raw_out = run_cluster(&raw_comp, false);
        let inst_out1 = run_cluster(&inst_comp, true);
        let inst_out2 = run_cluster(&inst_comp, true);

        for i in 0..2 {
            assert_eq!(raw_out[i].exit_code, 0);
            assert_eq!(inst_out1[i].exit_code, 0);
            // ON-vs-OFF functional + VFS parity!
            assert_eq!(
                inst_out1[i].stdout, raw_out[i].stdout,
                "node {i} stdout parity"
            );
            assert_eq!(
                inst_out1[i].vfs_merkle_root, raw_out[i].vfs_merkle_root,
                "node {i} vfs_merkle_root parity"
            );
            // Bit-exact reproducibility across instrumented runs!
            assert_eq!(inst_out1[i].stdout, inst_out2[i].stdout);
            assert_eq!(inst_out1[i].vfs_merkle_root, inst_out2[i].vfs_merkle_root);
            let cov1 = inst_out1[i]
                .coverage
                .as_ref()
                .expect("coverage summary present");
            let cov2 = inst_out2[i]
                .coverage
                .as_ref()
                .expect("coverage summary present");
            assert!(
                cov1.unique_edges > 50,
                "node {i}: expected >50 edges, got {}",
                cov1.unique_edges
            );
            assert!(cov1.total_hits >= cov1.unique_edges);
            assert!(
                cov1.cmplog_entries > 0,
                "node {i}: expected >0 cmplog entries"
            );
            assert!(cov1.chao1_estimated_edges >= cov1.unique_edges as f64);
            assert_eq!(cov1, cov2, "node {i}: coverage summary must be bit-exact");
        }
    }
}
