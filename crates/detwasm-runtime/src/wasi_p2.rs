#![deny(clippy::disallowed_types)]

//! Pure-Rust, zero-Tokio, zero-`cap-std` deterministic WASI Preview 2 virtual host
//! supporting both single-node execution and multi-node cooperative cluster simulation.
//!
//! Runs unmodified `wasm32-wasip2` components (including `std::net::TcpListener`,
//! `std::net::TcpStream`, `std::net::UdpSocket`, `std::fs`, `std::time`, and
//! `std::thread::sleep`) directly against `SimTimeNs`, `DetRng`, `DetVfs`, and `DetSocketHub`.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use detwasm_types::{DetError, DetRng, IncarnationId, NodeId, PageHash, Seed64, SimTimeNs};
use serde::{Deserialize, Serialize};
use wasmtime::component::{Component, HasSelf, Linker, Resource};
use wasmtime::{Config, Engine, Store, StoreLimits, StoreLimitsBuilder};

use crate::sockets::{DetSocketHub, SocketErr, SocketId, VirtAddr};
use crate::vfs::{CrashDiskReport, DetVfs, DiskFaultConfig, VfsDirEntry, VfsError, VfsFileType};

/// Fixed deterministic wall-clock epoch (2023-11-14T22:13:20Z) used as virtual time 0.
pub const DET_WALL_EPOCH_SECS: u64 = 1_700_000_000;

/// Sentinel value indicating a node is waiting with no timer deadline.
const NO_DEADLINE: u64 = u64::MAX;

/// Marker types for WASI 0.2 component resources managed by `DetWasiP2Host`.
pub struct ResError;
pub struct ResPollable;
pub struct ResInputStream;
pub struct ResOutputStream;
pub struct ResDescriptor;
pub struct ResDirStream;
pub struct ResNetwork;
pub struct ResTcpSocket;
pub struct ResUdpSocket;
pub struct ResIncomingDgram;
pub struct ResOutgoingDgram;
pub struct ResResolveStream;
pub struct ResTerminalIn;
pub struct ResTerminalOut;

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

/// Shared single-threaded deterministic cluster state (protected by uncontended `Mutex` for `Send`).
pub struct ClusterShared {
    pub now: SimTimeNs,
    pub sockets: DetSocketHub,
    pub io_progress: bool,
}

impl ClusterShared {
    pub fn new(start_time: SimTimeNs, sockets: DetSocketHub) -> Self {
        Self {
            now: start_time,
            sockets,
            io_progress: false,
        }
    }
}

/// Future that yields `Poll::Pending` exactly once to hand control back to `DetWasiP2Cluster`.
struct YieldOnce(bool);

impl YieldOnce {
    fn new() -> Self {
        Self(false)
    }
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            Poll::Pending
        }
    }
}

fn noop_waker() -> Waker {
    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    // SAFETY: vtable functions are pure no-ops operating on a null data pointer.
    unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
}

#[derive(Debug, Clone)]
enum PollableBacking {
    AlwaysReady,
    Timer { deadline_ns: u64 },
    Socket { sock: SocketId },
}

#[derive(Debug, Clone)]
enum InputStreamBacking {
    Stdin { pos: usize },
    File { path: String, offset: u64 },
    Socket { sock: SocketId },
}

#[derive(Debug, Clone)]
enum OutputStreamBacking {
    Stdout,
    Stderr,
    File {
        path: String,
        offset: u64,
        append: bool,
    },
    Socket {
        sock: SocketId,
    },
}

#[derive(Debug, Clone)]
struct DescriptorBacking {
    path: String,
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

/// Structured host trap signaling `wasi:cli/exit.exit(...)`.
#[derive(Debug, Clone, Copy)]
pub struct DetWasiExit(pub i32);

impl fmt::Display for DetWasiExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "wasi:cli/exit({})", self.0)
    }
}

impl std::error::Error for DetWasiExit {}

/// Configuration for a deterministic WASI Preview 2 virtual host instance.
#[derive(Debug, Clone)]
pub struct DetWasiP2Config {
    pub seed: Seed64,
    pub node_id: NodeId,
    pub incarnation: u64,
    pub start_time: SimTimeNs,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub stdin: Vec<u8>,
    pub fuel_budget: u64,
    pub max_memory_bytes: usize,
}

impl Default for DetWasiP2Config {
    fn default() -> Self {
        Self {
            seed: Seed64(1),
            node_id: NodeId(0),
            incarnation: 0,
            start_time: SimTimeNs(0),
            args: vec!["guest.wasm".to_string()],
            env: Vec::new(),
            stdin: Vec::new(),
            fuel_budget: 50_000_000,
            max_memory_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Per-node wait metadata read by the deterministic cluster scheduler between yields.
#[derive(Default)]
struct NodeWaitHandle {
    deadline_ns: AtomicU64,
    waiting_io: AtomicBool,
}

/// Deterministic WASI Preview 2 host state owned by a `wasmtime::Store`.
pub struct DetWasiP2Host {
    pub node_id: NodeId,
    pub shared: Arc<Mutex<ClusterShared>>,
    pub rng: DetRng,
    pub vfs: Arc<Mutex<DetVfs>>,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub stdin_buf: Vec<u8>,
    pub stdout_buf: Vec<u8>,
    pub stderr_buf: Vec<u8>,
    pub exit_code: Option<i32>,
    pub virtual_sleeps: u64,

    wait_handle: Arc<NodeWaitHandle>,
    next_rep: u32,
    errors: BTreeMap<u32, String>,
    pollables: BTreeMap<u32, PollableBacking>,
    in_streams: BTreeMap<u32, InputStreamBacking>,
    out_streams: BTreeMap<u32, OutputStreamBacking>,
    descriptors: BTreeMap<u32, DescriptorBacking>,
    dir_streams: BTreeMap<u32, DirStreamBacking>,
    tcp_sockets: BTreeMap<u32, SocketId>,
    udp_sockets: BTreeMap<u32, SocketId>,
    udp_in_streams: BTreeMap<u32, SocketId>,
    udp_out_streams: BTreeMap<u32, SocketId>,
    resolve_streams: BTreeMap<u32, ResolveStreamBacking>,
    insecure_seed: (u64, u64),
    limits: StoreLimits,
}

impl DetWasiP2Host {
    fn new(
        cfg: DetWasiP2Config,
        vfs: Arc<Mutex<DetVfs>>,
        shared: Arc<Mutex<ClusterShared>>,
        wait_handle: Arc<NodeWaitHandle>,
    ) -> Self {
        let mut rng = cfg
            .seed
            .derive_node_rng(cfg.node_id, IncarnationId(cfg.incarnation));
        let insecure_seed = (rng.next_u64(), rng.next_u64());
        let limits = StoreLimitsBuilder::new()
            .memory_size(cfg.max_memory_bytes)
            .tables(32)
            .instances(16)
            .build();
        Self {
            node_id: cfg.node_id,
            shared,
            rng,
            vfs,
            args: cfg.args,
            env: cfg.env,
            stdin_buf: cfg.stdin,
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
            udp_sockets: BTreeMap::new(),
            udp_in_streams: BTreeMap::new(),
            udp_out_streams: BTreeMap::new(),
            resolve_streams: BTreeMap::new(),
            insecure_seed,
            limits,
        }
    }

    fn now_ns(&self) -> u64 {
        self.shared.lock().unwrap().now.0
    }

    fn alloc_rep(&mut self) -> u32 {
        let r = self.next_rep;
        self.next_rep = self.next_rep.wrapping_add(1).max(1);
        r
    }

    fn push_error(&mut self, msg: impl Into<String>) -> Resource<ResError> {
        let r = self.alloc_rep();
        self.errors.insert(r, msg.into());
        Resource::new_own(r)
    }

    fn push_pollable(&mut self, b: PollableBacking) -> Resource<ResPollable> {
        let r = self.alloc_rep();
        self.pollables.insert(r, b);
        Resource::new_own(r)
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
        }
    }

    fn pollable_deadline(&self, rep: u32) -> Option<u64> {
        match self.pollables.get(&rep) {
            Some(PollableBacking::Timer { deadline_ns }) => Some(*deadline_ns),
            _ => None,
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
        sockets::network::IpSocketAddress::Ipv4(v4) => Ok(VirtAddr {
            ip: [v4.address.0, v4.address.1, v4.address.2, v4.address.3],
            port: v4.port,
        }),
        sockets::network::IpSocketAddress::Ipv6(_) => {
            Err(sockets::network::ErrorCode::NotSupported)
        }
    }
}

fn from_virt_addr(v: VirtAddr) -> sockets::network::IpSocketAddress {
    sockets::network::IpSocketAddress::Ipv4(sockets::network::Ipv4SocketAddress {
        port: v.port,
        address: (v.ip[0], v.ip[1], v.ip[2], v.ip[3]),
    })
}

// ============================================================================
// wasi:io/{error, poll, streams}
// ============================================================================

impl io::error::Host for DetWasiP2Host {}

impl io::error::HostError for DetWasiP2Host {
    fn to_debug_string(&mut self, self_: Resource<ResError>) -> wasmtime::Result<String> {
        Ok(self
            .errors
            .get(&self_.rep())
            .cloned()
            .unwrap_or_else(|| "unknown error".to_string()))
    }

    fn drop(&mut self, rep: Resource<ResError>) -> wasmtime::Result<()> {
        self.errors.remove(&rep.rep());
        Ok(())
    }
}

impl io::poll::Host for DetWasiP2Host {
    async fn poll(&mut self, in_: Vec<Resource<ResPollable>>) -> wasmtime::Result<Vec<u32>> {
        if in_.is_empty() {
            return Ok(Vec::new());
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
        let max_len = usize::try_from(len).unwrap_or(65536).min(1024 * 1024);
        let Some(backing) = self.in_streams.get(&self_.rep()).cloned() else {
            return Ok(Err(io::streams::StreamError::Closed));
        };
        match backing {
            InputStreamBacking::Stdin { pos } => {
                if pos >= self.stdin_buf.len() {
                    return Ok(Err(io::streams::StreamError::Closed));
                }
                let end = (pos + max_len).min(self.stdin_buf.len());
                let out = self.stdin_buf[pos..end].to_vec();
                self.in_streams
                    .insert(self_.rep(), InputStreamBacking::Stdin { pos: end });
                Ok(Ok(out))
            }
            InputStreamBacking::File { path, offset } => {
                let res = self.vfs.lock().unwrap().read_at(&path, offset, max_len);
                match res {
                    Ok(bytes) if bytes.is_empty() => Ok(Err(io::streams::StreamError::Closed)),
                    Ok(bytes) => {
                        let next_off = offset + bytes.len() as u64;
                        self.in_streams.insert(
                            self_.rep(),
                            InputStreamBacking::File {
                                path,
                                offset: next_off,
                            },
                        );
                        Ok(Ok(bytes))
                    }
                    Err(e) => {
                        let err = self.push_error(format!("vfs read error: {e:?}"));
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
                        let err = self.push_error(format!("socket recv error: {e:?}"));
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
        loop {
            match self.read(Resource::new_borrow(self_.rep()), len)? {
                Ok(bytes) if bytes.is_empty() => {
                    // Socket stream has no bytes yet; yield to peer node.
                    self.wait_handle
                        .deadline_ns
                        .store(NO_DEADLINE, Ordering::Release);
                    self.wait_handle.waiting_io.store(true, Ordering::Release);
                    YieldOnce::new().await;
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
        let p = match self.in_streams.get(&self_.rep()) {
            Some(InputStreamBacking::Socket { sock }) => PollableBacking::Socket { sock: *sock },
            _ => PollableBacking::AlwaysReady,
        };
        Ok(self.push_pollable(p))
    }

    fn drop(&mut self, rep: Resource<ResInputStream>) -> wasmtime::Result<()> {
        self.in_streams.remove(&rep.rep());
        Ok(())
    }
}

impl io::streams::HostOutputStream for DetWasiP2Host {
    fn check_write(
        &mut self,
        self_: Resource<ResOutputStream>,
    ) -> wasmtime::Result<Result<u64, io::streams::StreamError>> {
        if self.out_streams.contains_key(&self_.rep()) {
            Ok(Ok(65536))
        } else {
            Ok(Err(io::streams::StreamError::Closed))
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
                self.stdout_buf.extend_from_slice(&contents);
                Ok(Ok(()))
            }
            OutputStreamBacking::Stderr => {
                self.stderr_buf.extend_from_slice(&contents);
                Ok(Ok(()))
            }
            OutputStreamBacking::File {
                path,
                offset,
                append,
            } => {
                let res = if append {
                    self.vfs.lock().unwrap().append(&path, &contents)
                } else {
                    self.vfs.lock().unwrap().write_at(&path, offset, &contents)
                };
                match res {
                    Ok(n) => {
                        if !append {
                            self.out_streams.insert(
                                self_.rep(),
                                OutputStreamBacking::File {
                                    path,
                                    offset: offset + n as u64,
                                    append: false,
                                },
                            );
                        }
                        Ok(Ok(()))
                    }
                    Err(e) => {
                        let err = self.push_error(format!("vfs write error: {e:?}"));
                        Ok(Err(io::streams::StreamError::LastOperationFailed(err)))
                    }
                }
            }
            OutputStreamBacking::Socket { sock } => {
                let res = {
                    let mut sh = self.shared.lock().unwrap();
                    let now = sh.now;
                    let r = sh.sockets.send_at(sock, &contents, now);
                    if r.is_ok() {
                        sh.io_progress = true;
                    }
                    r
                };
                match res {
                    Ok(_) => Ok(Ok(())),
                    Err(e) => {
                        let err = self.push_error(format!("socket send error: {e:?}"));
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
        _self_: Resource<ResOutputStream>,
    ) -> wasmtime::Result<Resource<ResPollable>> {
        Ok(self.push_pollable(PollableBacking::AlwaysReady))
    }

    fn write_zeroes(
        &mut self,
        self_: Resource<ResOutputStream>,
        len: u64,
    ) -> wasmtime::Result<Result<(), io::streams::StreamError>> {
        let n = usize::try_from(len).unwrap_or(65536).min(1024 * 1024);
        self.write(self_, vec![0u8; n])
    }

    fn blocking_write_zeroes_and_flush(
        &mut self,
        self_: Resource<ResOutputStream>,
        len: u64,
    ) -> wasmtime::Result<Result<(), io::streams::StreamError>> {
        self.write_zeroes(self_, len)
    }

    fn splice(
        &mut self,
        self_: Resource<ResOutputStream>,
        src: Resource<ResInputStream>,
        len: u64,
    ) -> wasmtime::Result<Result<u64, io::streams::StreamError>> {
        match io::streams::HostInputStream::read(self, src, len)? {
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

    fn blocking_splice(
        &mut self,
        self_: Resource<ResOutputStream>,
        src: Resource<ResInputStream>,
        len: u64,
    ) -> wasmtime::Result<Result<u64, io::streams::StreamError>> {
        self.splice(self_, src, len)
    }

    fn drop(&mut self, rep: Resource<ResOutputStream>) -> wasmtime::Result<()> {
        self.out_streams.remove(&rep.rep());
        Ok(())
    }
}

// ============================================================================
// wasi:clocks/{monotonic-clock, wall-clock, timezone}
// ============================================================================

impl clocks::monotonic_clock::Host for DetWasiP2Host {
    fn now(&mut self) -> wasmtime::Result<clocks::monotonic_clock::Instant> {
        Ok(self.now_ns())
    }

    fn resolution(&mut self) -> wasmtime::Result<clocks::monotonic_clock::Duration> {
        Ok(1_000)
    }

    fn subscribe_instant(
        &mut self,
        when: clocks::monotonic_clock::Instant,
    ) -> wasmtime::Result<Resource<ResPollable>> {
        Ok(self.push_pollable(PollableBacking::Timer { deadline_ns: when }))
    }

    fn subscribe_duration(
        &mut self,
        when: clocks::monotonic_clock::Duration,
    ) -> wasmtime::Result<Resource<ResPollable>> {
        let deadline_ns = self.now_ns().saturating_add(when);
        Ok(self.push_pollable(PollableBacking::Timer { deadline_ns }))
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
        let ns = self.now_ns();
        Ok(clocks::wall_clock::Datetime {
            seconds: DET_WALL_EPOCH_SECS + (ns / 1_000_000_000),
            nanoseconds: (ns % 1_000_000_000) as u32,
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
        let n = usize::try_from(len).unwrap_or(0).min(1024 * 1024);
        let mut buf = vec![0u8; n];
        self.rng.fill_bytes(&mut buf);
        Ok(buf)
    }

    fn get_random_u64(&mut self) -> wasmtime::Result<u64> {
        Ok(self.rng.next_u64())
    }
}

impl random::insecure::Host for DetWasiP2Host {
    fn get_insecure_random_bytes(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
        let n = usize::try_from(len).unwrap_or(0).min(1024 * 1024);
        let mut buf = vec![0u8; n];
        self.rng.fill_bytes(&mut buf);
        Ok(buf)
    }

    fn get_insecure_random_u64(&mut self) -> wasmtime::Result<u64> {
        Ok(self.rng.next_u64())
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
        Ok(self.push_in_stream(InputStreamBacking::Stdin { pos: 0 }))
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
        _err: Resource<ResError>,
    ) -> wasmtime::Result<Option<filesystem::types::ErrorCode>> {
        Ok(Some(filesystem::types::ErrorCode::Io))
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
        Ok(Ok(self.push_in_stream(InputStreamBacking::File {
            path: d.path,
            offset,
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
        Ok(Ok(self.push_out_stream(OutputStreamBacking::File {
            path: d.path,
            offset,
            append: false,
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
        Ok(Ok(self.push_out_stream(OutputStreamBacking::File {
            path: d.path,
            offset: 0,
            append: true,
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

    fn sync_data(
        &mut self,
        self_: Resource<ResDescriptor>,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        Ok(self
            .vfs
            .lock()
            .unwrap()
            .sync_file(&d.path)
            .map_err(map_vfs_err))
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
        if !d.writable {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }
        Ok(self
            .vfs
            .lock()
            .unwrap()
            .set_size(&d.path, size)
            .map_err(map_vfs_err))
    }

    fn set_times(
        &mut self,
        _self_: Resource<ResDescriptor>,
        _data_access_timestamp: filesystem::types::NewTimestamp,
        _data_modification_timestamp: filesystem::types::NewTimestamp,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(Ok(()))
    }

    fn read(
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
        match self.vfs.lock().unwrap().read_at(&d.path, offset, max_len) {
            Ok(bytes) => {
                let eof = bytes.is_empty();
                Ok(Ok((bytes, eof)))
            }
            Err(e) => Ok(Err(map_vfs_err(e))),
        }
    }

    fn write(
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
        match self.vfs.lock().unwrap().write_at(&d.path, offset, &buffer) {
            Ok(n) => Ok(Ok(n as u64)),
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

    fn sync(
        &mut self,
        self_: Resource<ResDescriptor>,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if d.is_dir {
            Ok(self
                .vfs
                .lock()
                .unwrap()
                .sync_dir(&d.path)
                .map_err(map_vfs_err))
        } else {
            Ok(self
                .vfs
                .lock()
                .unwrap()
                .sync_file(&d.path)
                .map_err(map_vfs_err))
        }
    }

    fn create_directory_at(
        &mut self,
        self_: Resource<ResDescriptor>,
        path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !d.mutate_directory {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }
        let full = match DetVfs::resolve_path(&d.path, &path) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        Ok(self.vfs.lock().unwrap().mkdir(&full).map_err(map_vfs_err))
    }

    fn stat(
        &mut self,
        self_: Resource<ResDescriptor>,
    ) -> wasmtime::Result<Result<filesystem::types::DescriptorStat, filesystem::types::ErrorCode>>
    {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        let ns = self.now_ns();
        match self.vfs.lock().unwrap().stat(&d.path) {
            Ok(st) => {
                let ty = match st.file_type {
                    VfsFileType::Directory => filesystem::types::DescriptorType::Directory,
                    VfsFileType::RegularFile => filesystem::types::DescriptorType::RegularFile,
                };
                let ts = clocks::wall_clock::Datetime {
                    seconds: DET_WALL_EPOCH_SECS + (ns / 1_000_000_000),
                    nanoseconds: (ns % 1_000_000_000) as u32,
                };
                Ok(Ok(filesystem::types::DescriptorStat {
                    type_: ty,
                    link_count: 1,
                    size: st.size,
                    data_access_timestamp: Some(ts),
                    data_modification_timestamp: Some(ts),
                    status_change_timestamp: Some(ts),
                }))
            }
            Err(e) => Ok(Err(map_vfs_err(e))),
        }
    }

    fn stat_at(
        &mut self,
        self_: Resource<ResDescriptor>,
        _path_flags: filesystem::types::PathFlags,
        path: String,
    ) -> wasmtime::Result<Result<filesystem::types::DescriptorStat, filesystem::types::ErrorCode>>
    {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        let full = match DetVfs::resolve_path(&d.path, &path) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        let ns = self.now_ns();
        let stat_res = self.vfs.lock().unwrap().stat(&full);
        match stat_res {
            Ok(st) => {
                let ty = match st.file_type {
                    VfsFileType::Directory => filesystem::types::DescriptorType::Directory,
                    VfsFileType::RegularFile => filesystem::types::DescriptorType::RegularFile,
                };
                let ts = clocks::wall_clock::Datetime {
                    seconds: DET_WALL_EPOCH_SECS + (ns / 1_000_000_000),
                    nanoseconds: (ns % 1_000_000_000) as u32,
                };
                Ok(Ok(filesystem::types::DescriptorStat {
                    type_: ty,
                    link_count: 1,
                    size: st.size,
                    data_access_timestamp: Some(ts),
                    data_modification_timestamp: Some(ts),
                    status_change_timestamp: Some(ts),
                }))
            }
            Err(e) => Ok(Err(map_vfs_err(e))),
        }
    }

    fn set_times_at(
        &mut self,
        _self_: Resource<ResDescriptor>,
        _path_flags: filesystem::types::PathFlags,
        _path: String,
        _data_access_timestamp: filesystem::types::NewTimestamp,
        _data_modification_timestamp: filesystem::types::NewTimestamp,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(Ok(()))
    }

    fn link_at(
        &mut self,
        _self_: Resource<ResDescriptor>,
        _old_path_flags: filesystem::types::PathFlags,
        _old_path: String,
        _new_descriptor: Resource<ResDescriptor>,
        _new_path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(Err(filesystem::types::ErrorCode::Unsupported))
    }

    fn open_at(
        &mut self,
        self_: Resource<ResDescriptor>,
        _path_flags: filesystem::types::PathFlags,
        path: String,
        open_flags: filesystem::types::OpenFlags,
        flags: filesystem::types::DescriptorFlags,
    ) -> wasmtime::Result<Result<Resource<ResDescriptor>, filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        let full = match DetVfs::resolve_path(&d.path, &path) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        let req_read = flags.contains(filesystem::types::DescriptorFlags::READ);
        let req_write = flags.contains(filesystem::types::DescriptorFlags::WRITE);
        let req_mutate_dir = flags.contains(filesystem::types::DescriptorFlags::MUTATE_DIRECTORY);
        let create = open_flags.contains(filesystem::types::OpenFlags::CREATE);
        let exclusive = open_flags.contains(filesystem::types::OpenFlags::EXCLUSIVE);
        let truncate = open_flags.contains(filesystem::types::OpenFlags::TRUNCATE);

        // Capability attenuation: child descriptor cannot exceed parent directory authority.
        if (req_write && !d.writable)
            || (req_mutate_dir && !d.mutate_directory)
            || ((create || truncate) && !d.mutate_directory)
        {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }

        let want_dir = open_flags.contains(filesystem::types::OpenFlags::DIRECTORY);
        if want_dir {
            let stat_res = self.vfs.lock().unwrap().stat(&full);
            match stat_res {
                Ok(st) if st.file_type == VfsFileType::Directory => {
                    return Ok(Ok(self.push_descriptor(DescriptorBacking {
                        path: full,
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
        let st_opt = self.vfs.lock().unwrap().stat(&full).ok();
        if let Some(st) = st_opt {
            if st.file_type == VfsFileType::Directory {
                return Ok(Ok(self.push_descriptor(DescriptorBacking {
                    path: full,
                    is_dir: true,
                    readable: req_read && d.readable,
                    writable: req_write && d.writable,
                    mutate_directory: req_mutate_dir && d.mutate_directory,
                })));
            }
        }
        let open_res = self
            .vfs
            .lock()
            .unwrap()
            .open_file(&full, create, exclusive, truncate);
        match open_res {
            Ok(resolved) => Ok(Ok(self.push_descriptor(DescriptorBacking {
                path: resolved,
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
        _self_: Resource<ResDescriptor>,
        _path: String,
    ) -> wasmtime::Result<Result<String, filesystem::types::ErrorCode>> {
        Ok(Err(filesystem::types::ErrorCode::Unsupported))
    }

    fn remove_directory_at(
        &mut self,
        self_: Resource<ResDescriptor>,
        path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !d.mutate_directory {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }
        let full = match DetVfs::resolve_path(&d.path, &path) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        Ok(self.vfs.lock().unwrap().rmdir(&full).map_err(map_vfs_err))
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
        if !d_old.mutate_directory || !d_new.mutate_directory {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }
        let old_full = match DetVfs::resolve_path(&d_old.path, &old_path) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        let new_full = match DetVfs::resolve_path(&d_new.path, &new_path) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        Ok(self
            .vfs
            .lock()
            .unwrap()
            .rename(&old_full, &new_full)
            .map_err(map_vfs_err))
    }

    fn symlink_at(
        &mut self,
        _self_: Resource<ResDescriptor>,
        _old_path: String,
        _new_path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(Err(filesystem::types::ErrorCode::Unsupported))
    }

    fn unlink_file_at(
        &mut self,
        self_: Resource<ResDescriptor>,
        path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        if !d.mutate_directory {
            return Ok(Err(filesystem::types::ErrorCode::NotPermitted));
        }
        let full = match DetVfs::resolve_path(&d.path, &path) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        Ok(self.vfs.lock().unwrap().unlink(&full).map_err(map_vfs_err))
    }

    fn is_same_object(
        &mut self,
        self_: Resource<ResDescriptor>,
        other: Resource<ResDescriptor>,
    ) -> wasmtime::Result<bool> {
        let a = self.descriptors.get(&self_.rep()).map(|d| d.path.as_str());
        let b = self.descriptors.get(&other.rep()).map(|d| d.path.as_str());
        Ok(a.is_some() && a == b)
    }

    fn metadata_hash(
        &mut self,
        self_: Resource<ResDescriptor>,
    ) -> wasmtime::Result<Result<filesystem::types::MetadataHashValue, filesystem::types::ErrorCode>>
    {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        match self.vfs.lock().unwrap().stat(&d.path) {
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
        _path_flags: filesystem::types::PathFlags,
        path: String,
    ) -> wasmtime::Result<Result<filesystem::types::MetadataHashValue, filesystem::types::ErrorCode>>
    {
        let Some(d) = self.descriptors.get(&self_.rep()).cloned() else {
            return Ok(Err(filesystem::types::ErrorCode::BadDescriptor));
        };
        let full = match DetVfs::resolve_path(&d.path, &path) {
            Ok(p) => p,
            Err(e) => return Ok(Err(map_vfs_err(e))),
        };
        let stat_res = self.vfs.lock().unwrap().stat(&full);
        match stat_res {
            Ok(st) => Ok(Ok(filesystem::types::MetadataHashValue {
                lower: st.ino,
                upper: 0,
            })),
            Err(e) => Ok(Err(map_vfs_err(e))),
        }
    }

    fn drop(&mut self, rep: Resource<ResDescriptor>) -> wasmtime::Result<()> {
        self.descriptors.remove(&rep.rep());
        Ok(())
    }
}

// ============================================================================
// wasi:sockets/* (TCP + UDP wired to shared ClusterShared::sockets)
// ============================================================================

impl sockets::network::Host for DetWasiP2Host {
    fn network_error_code(
        &mut self,
        _err: Resource<ResError>,
    ) -> wasmtime::Result<Option<sockets::network::ErrorCode>> {
        Ok(Some(sockets::network::ErrorCode::Unknown))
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
        if address_family != sockets::network::IpAddressFamily::Ipv4 {
            return Ok(Err(sockets::network::ErrorCode::NotSupported));
        }
        let sock_id = self.shared.lock().unwrap().sockets.create_tcp(self.node_id);
        let r = self.alloc_rep();
        self.tcp_sockets.insert(r, sock_id);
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
        let res = self
            .shared
            .lock()
            .unwrap()
            .sockets
            .start_connect(sock_id, addr);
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
            let r = sh.sockets.finish_connect(sock_id);
            if r.is_ok() {
                sh.io_progress = true;
            }
            r
        };
        match res {
            Ok(_) => {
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
        let res = self
            .shared
            .lock()
            .unwrap()
            .sockets
            .start_listen(sock_id, 128);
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
        let sh = self.shared.lock().unwrap();
        Ok(sh.sockets.local_addr(sock_id).is_ok() && sh.sockets.remote_addr(sock_id).is_err())
    }

    fn address_family(
        &mut self,
        _self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<sockets::network::IpAddressFamily> {
        Ok(sockets::network::IpAddressFamily::Ipv4)
    }

    fn set_listen_backlog_size(
        &mut self,
        _self_: Resource<ResTcpSocket>,
        _value: u64,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        Ok(Ok(()))
    }

    fn keep_alive_enabled(
        &mut self,
        _self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<bool, sockets::network::ErrorCode>> {
        Ok(Ok(false))
    }

    fn set_keep_alive_enabled(
        &mut self,
        _self_: Resource<ResTcpSocket>,
        _value: bool,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        Ok(Ok(()))
    }

    fn keep_alive_idle_time(
        &mut self,
        _self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<clocks::monotonic_clock::Duration, sockets::network::ErrorCode>>
    {
        Ok(Ok(60_000_000_000))
    }

    fn set_keep_alive_idle_time(
        &mut self,
        _self_: Resource<ResTcpSocket>,
        _value: clocks::monotonic_clock::Duration,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        Ok(Ok(()))
    }

    fn keep_alive_interval(
        &mut self,
        _self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<clocks::monotonic_clock::Duration, sockets::network::ErrorCode>>
    {
        Ok(Ok(10_000_000_000))
    }

    fn set_keep_alive_interval(
        &mut self,
        _self_: Resource<ResTcpSocket>,
        _value: clocks::monotonic_clock::Duration,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        Ok(Ok(()))
    }

    fn keep_alive_count(
        &mut self,
        _self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<u32, sockets::network::ErrorCode>> {
        Ok(Ok(5))
    }

    fn set_keep_alive_count(
        &mut self,
        _self_: Resource<ResTcpSocket>,
        _value: u32,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        Ok(Ok(()))
    }

    fn hop_limit(
        &mut self,
        _self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<u8, sockets::network::ErrorCode>> {
        Ok(Ok(64))
    }

    fn set_hop_limit(
        &mut self,
        _self_: Resource<ResTcpSocket>,
        _value: u8,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        Ok(Ok(()))
    }

    fn receive_buffer_size(
        &mut self,
        _self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<u64, sockets::network::ErrorCode>> {
        Ok(Ok(65536))
    }

    fn set_receive_buffer_size(
        &mut self,
        _self_: Resource<ResTcpSocket>,
        _value: u64,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        Ok(Ok(()))
    }

    fn send_buffer_size(
        &mut self,
        _self_: Resource<ResTcpSocket>,
    ) -> wasmtime::Result<Result<u64, sockets::network::ErrorCode>> {
        Ok(Ok(65536))
    }

    fn set_send_buffer_size(
        &mut self,
        _self_: Resource<ResTcpSocket>,
        _value: u64,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        Ok(Ok(()))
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
            let mut sh = self.shared.lock().unwrap();
            sh.sockets.close(sock_id);
            sh.io_progress = true;
        }
        Ok(())
    }
}

impl sockets::udp_create_socket::Host for DetWasiP2Host {
    fn create_udp_socket(
        &mut self,
        address_family: sockets::network::IpAddressFamily,
    ) -> wasmtime::Result<Result<Resource<ResUdpSocket>, sockets::network::ErrorCode>> {
        if address_family != sockets::network::IpAddressFamily::Ipv4 {
            return Ok(Err(sockets::network::ErrorCode::NotSupported));
        }
        let sock_id = self.shared.lock().unwrap().sockets.create_udp(self.node_id);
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
        _self_: Resource<ResUdpSocket>,
    ) -> wasmtime::Result<sockets::network::IpAddressFamily> {
        Ok(sockets::network::IpAddressFamily::Ipv4)
    }

    fn unicast_hop_limit(
        &mut self,
        _self_: Resource<ResUdpSocket>,
    ) -> wasmtime::Result<Result<u8, sockets::network::ErrorCode>> {
        Ok(Ok(64))
    }

    fn set_unicast_hop_limit(
        &mut self,
        _self_: Resource<ResUdpSocket>,
        _value: u8,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        Ok(Ok(()))
    }

    fn receive_buffer_size(
        &mut self,
        _self_: Resource<ResUdpSocket>,
    ) -> wasmtime::Result<Result<u64, sockets::network::ErrorCode>> {
        Ok(Ok(65536))
    }

    fn set_receive_buffer_size(
        &mut self,
        _self_: Resource<ResUdpSocket>,
        _value: u64,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        Ok(Ok(()))
    }

    fn send_buffer_size(
        &mut self,
        _self_: Resource<ResUdpSocket>,
    ) -> wasmtime::Result<Result<u64, sockets::network::ErrorCode>> {
        Ok(Ok(65536))
    }

    fn set_send_buffer_size(
        &mut self,
        _self_: Resource<ResUdpSocket>,
        _value: u64,
    ) -> wasmtime::Result<Result<(), sockets::network::ErrorCode>> {
        Ok(Ok(()))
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
            self.shared.lock().unwrap().sockets.udp_close(sock_id);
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
                let r = sh.sockets.udp_send(sock_id, d.data, dest);
                if r.is_ok() {
                    sh.io_progress = true;
                }
                r
            };
            if let Err(e) = res {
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
        let addrs = if name == "localhost" || name == "127.0.0.1" {
            vec![sockets::network::IpAddress::Ipv4((127, 0, 0, 1))]
        } else {
            return Ok(Err(sockets::network::ErrorCode::NameUnresolvable));
        };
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

/// Outcome of running an unmodified `wasm32-wasip2` command component.
#[derive(Debug, Clone)]
pub struct WasiP2RunOutcome {
    pub node_id: NodeId,
    pub exit_code: i32,
    pub final_time: SimTimeNs,
    pub virtual_sleeps: u64,
    pub fuel_consumed: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub vfs_merkle_root: PageHash,
    pub sockets_merkle_root: PageHash,
}

/// Build a deterministic `wasmtime::Engine` configured for WASI Preview 2 components.
pub fn build_wasip2_engine() -> Result<Engine, DetError> {
    let mut cfg = Config::new();
    cfg.wasm_component_model(true);
    cfg.cranelift_nan_canonicalization(true);
    cfg.wasm_relaxed_simd(false);
    cfg.consume_fuel(true);
    cfg.epoch_interruption(false);
    cfg.memory_init_cow(false);
    cfg.memory_guard_size(64 * 1024);
    cfg.max_wasm_stack(1024 * 1024);
    cfg.async_stack_zeroing(true);
    cfg.macos_use_mach_ports(false);
    Engine::new(&cfg).map_err(|e| DetError::Runtime(e.to_string()))
}

struct NodeTaskOutput {
    outcome: WasiP2RunOutcome,
    vfs: DetVfs,
}

type NodeFuture = Pin<Box<dyn Future<Output = Result<NodeTaskOutput, DetError>>>>;

/// Single-threaded cooperative multi-node WASI Preview 2 cluster runner (`Mode B`).
///
/// Drives N unmodified `wasm32-wasip2` components over a shared `DetSocketHub` and shared
/// monotonic virtual clock (`SimTimeNs`) using Wasmtime fibers + a deterministic no-op-waker
/// poll loop (zero Tokio, zero OS threads, zero OS sockets).
/// Scheduled fault injected by `DetWasiP2Cluster` at an exact virtual timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WasiClusterFault {
    PartitionNode {
        at_ms: u64,
        node: NodeId,
        isolated: bool,
    },
    LinkPartition {
        at_ms: u64,
        src: NodeId,
        dst: NodeId,
        partitioned: bool,
    },
    /// Full process power-loss crash: drops the node's live Wasmtime Store & fiber (wiping
    /// all volatile RAM/globals/tables), resets its TCP/UDP sockets, rolls `DetVfs` back to
    /// durable storage with deterministic 512 B torn writes, and optionally restarts a fresh
    /// `incarnation + 1` component instance against the surviving durable VFS.
    PowerLossCrash {
        at_ms: u64,
        node: NodeId,
        disk_cfg: DiskFaultConfig,
        restart_args: Option<Vec<String>>,
    },
}

impl WasiClusterFault {
    fn at_ns(&self) -> u64 {
        let ms = match self {
            WasiClusterFault::PartitionNode { at_ms, .. }
            | WasiClusterFault::LinkPartition { at_ms, .. }
            | WasiClusterFault::PowerLossCrash { at_ms, .. } => *at_ms,
        };
        ms.saturating_mul(1_000_000)
    }
}

pub struct DetWasiP2Cluster {
    engine: Engine,
    shared: Arc<Mutex<ClusterShared>>,
    nodes: Vec<(DetWasiP2Config, Component, DetVfs)>,
    faults: Vec<WasiClusterFault>,
    pub crash_reports: Vec<(NodeId, CrashDiskReport)>,
}

impl DetWasiP2Cluster {
    pub fn new(engine: Engine, start_time: SimTimeNs, sockets: DetSocketHub) -> Self {
        Self {
            engine,
            shared: Arc::new(Mutex::new(ClusterShared::new(start_time, sockets))),
            nodes: Vec::new(),
            faults: Vec::new(),
            crash_reports: Vec::new(),
        }
    }

    pub fn add_node(&mut self, cfg: DetWasiP2Config, component: Component, vfs: DetVfs) {
        self.nodes.push((cfg, component, vfs));
    }

    pub fn schedule_fault(&mut self, fault: WasiClusterFault) {
        self.faults.push(fault);
    }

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
        Box::pin(async move {
            let host = DetWasiP2Host::new(cfg, vfs, shared.clone(), wh);
            let mut store = Store::new(&engine, host);
            store.limiter(|h| &mut h.limits);
            store
                .set_fuel(fuel_budget)
                .map_err(|e| DetError::Runtime(format!("set_fuel: {e}")))?;

            let command = bindings::Command::instantiate_async(&mut store, &component, &linker)
                .await
                .map_err(|e| DetError::Runtime(format!("instantiate wasi p2: {e}")))?;

            let call_res = command.wasi_cli_run().call_run(&mut store).await;
            let fuel_left = store.get_fuel().unwrap_or(0);
            let fuel_consumed = fuel_budget.saturating_sub(fuel_left);

            let host_data = store.data_mut();
            let exit_code = match call_res {
                Ok(Ok(())) => host_data.exit_code.unwrap_or(0),
                Ok(Err(())) => host_data.exit_code.unwrap_or(1),
                Err(err) => {
                    if let Some(exit) = err.downcast_ref::<DetWasiExit>() {
                        exit.0
                    } else {
                        return Err(DetError::Runtime(format!(
                            "node {} wasi p2 trap: {err}",
                            node_id.0
                        )));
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
        mut self,
        max_rounds: usize,
    ) -> Result<(Vec<WasiP2RunOutcome>, Vec<DetVfs>, DetSocketHub), DetError> {
        let mut linker: Linker<DetWasiP2Host> = Linker::new(&self.engine);
        bindings::Command::add_to_linker::<_, HasSelf<_>>(
            &mut linker,
            &bindings::LinkOptions::default(),
            |state| state,
        )
        .map_err(|e| DetError::Runtime(format!("link wasi p2: {e}")))?;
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

        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut remaining = n;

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
                        sh.io_progress = true;
                    }
                    WasiClusterFault::PowerLossCrash {
                        node,
                        disk_cfg,
                        restart_args,
                        ..
                    } => {
                        if let Some(pos) = node_cfgs.iter().position(|c| c.node_id == node) {
                            // 1. Wipe live Store & fiber (all volatile RAM/globals/tables).
                            let was_active = futures[pos].take().is_some();
                            // 2. Wipe volatile TCP/UDP TCBs and send ConnectionReset to peers.
                            {
                                let mut sh = self.shared.lock().unwrap();
                                sh.sockets.crash_node(node);
                                sh.io_progress = true;
                            }
                            // 3. Roll DetVfs back to durable_disk with deterministic 512B torn writes.
                            let mut disk_rng = node_cfgs[pos].seed.derive_disk_rng(node);
                            let rep = node_vfs[pos]
                                .lock()
                                .unwrap()
                                .crash_power_loss(&mut disk_rng, &disk_cfg);
                            self.crash_reports.push((node, rep));

                            // 4. Optional clean process restart (incarnation + 1).
                            if let Some(new_args) = restart_args {
                                node_cfgs[pos].incarnation += 1;
                                node_cfgs[pos].args = new_args;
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
                                });
                                final_vfs[pos] = Some(vfs_snap);
                                remaining -= 1;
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
                    Poll::Ready(Err(e)) => return Err(e),
                    Poll::Pending => {}
                }
            }

            if remaining == 0 {
                break;
            }

            // If any node completed or made socket I/O progress, poll again at the same timestamp.
            let io_prog = self.shared.lock().unwrap().io_progress;
            if completed_this_round || io_prog {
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
            if let Some(net_at) = self.shared.lock().unwrap().sockets.next_delivery_ns() {
                earliest = earliest.min(net_at);
            }
            if earliest == NO_DEADLINE {
                return Err(DetError::Simulation(
                    "wasip2 cluster deadlock: all active nodes blocked with no pending timers or I/O"
                        .to_string(),
                ));
            }
            let mut sh = self.shared.lock().unwrap();
            if earliest > sh.now.0 {
                sh.now = SimTimeNs(earliest);
            }
        }

        if remaining > 0 {
            return Err(DetError::Simulation(format!(
                "wasip2 cluster exceeded max_rounds={max_rounds} with {remaining} active nodes"
            )));
        }

        let out_vec: Vec<WasiP2RunOutcome> = outcomes.into_iter().map(Option::unwrap).collect();
        let vfs_vec: Vec<DetVfs> = final_vfs.into_iter().map(Option::unwrap).collect();
        let sockets = std::mem::take(&mut self.shared.lock().unwrap().sockets);
        Ok((out_vec, vfs_vec, sockets))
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
    let (mut outcomes, mut vfs_list, final_socks) = cluster.run(100_000)?;
    *vfs = vfs_list.pop().unwrap_or_default();
    *sockets = final_socks;
    Ok(outcomes.pop().unwrap())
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

fn default_tcp_recv_buf() -> usize {
    65536
}

fn default_max_rounds() -> usize {
    10_000
}

fn default_fuel() -> u64 {
    50_000_000
}

/// Declarative per-node specification inside a `WasiClusterManifest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasiNodeSpec {
    pub id: u32,
    pub component: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    #[serde(default = "default_fuel")]
    pub fuel: u64,
}

/// Declarative multi-node WASI Preview 2 cluster test manifest (`cluster.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasiClusterManifest {
    pub seed: u64,
    #[serde(default)]
    pub tcp_delay_ms: u64,
    #[serde(default = "default_tcp_recv_buf")]
    pub tcp_recv_buf_bytes: usize,
    #[serde(default = "default_max_rounds")]
    pub max_rounds: usize,
    #[serde(default)]
    pub check_kv_linearizability: bool,
    pub nodes: Vec<WasiNodeSpec>,
    #[serde(default)]
    pub faults: Vec<WasiClusterFault>,
}

/// Result of executing a `WasiClusterManifest`.
#[derive(Debug, Clone)]
pub struct WasiClusterReport {
    pub outcomes: Vec<WasiP2RunOutcome>,
    pub final_sockets_merkle: PageHash,
}

/// Execute a declarative multi-node `WasiClusterManifest` cleanly without requiring
/// callers (such as `detwasm-cli`) to depend on `wasmtime` directly.
pub fn run_wasip2_manifest(
    base_dir: &std::path::Path,
    manifest: &WasiClusterManifest,
) -> Result<WasiClusterReport, DetError> {
    let engine = build_wasip2_engine()?;
    let mut sockets = DetSocketHub::new();
    sockets.set_max_recv_buf_bytes(manifest.tcp_recv_buf_bytes);
    sockets.set_default_delay_ns(manifest.tcp_delay_ms.saturating_mul(1_000_000));

    let mut cluster = DetWasiP2Cluster::new(engine.clone(), SimTimeNs::ZERO, sockets);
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
            let bytes = std::fs::read(&comp_path)?;
            let c = Component::new(&engine, &bytes)
                .map_err(|e| DetError::Runtime(format!("compile {}: {e}", comp_path.display())))?;
            compiled_cache.insert(key, c.clone());
            c
        };

        let mut full_args = vec![comp_path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "guest.wasm".to_string())];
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
                max_memory_bytes: 64 * 1024 * 1024,
            },
            component,
            DetVfs::new(),
        );
    }

    for f in &manifest.faults {
        cluster.schedule_fault(f.clone());
    }

    let (outcomes, _, final_socks) = cluster.run(manifest.max_rounds)?;
    Ok(WasiClusterReport {
        outcomes,
        final_sockets_merkle: final_socks.merkle_root(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bindings::wasi::filesystem::preopens::Host as PreopensHost;
    use bindings::wasi::filesystem::types::{
        DescriptorFlags, ErrorCode, HostDescriptor, OpenFlags, PathFlags,
    };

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
            host.read(Resource::new_borrow(ro.rep()), 16, 0)
                .unwrap()
                .unwrap()
                .0,
            b"hello"
        );
        assert_eq!(
            host.write(Resource::new_borrow(ro.rep()), b"x".to_vec(), 0)
                .unwrap(),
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
            host.read(Resource::new_borrow(wo.rep()), 16, 0).unwrap(),
            Err(ErrorCode::BadDescriptor)
        );
        assert!(matches!(
            host.read_via_stream(Resource::new_borrow(wo.rep()), 0)
                .unwrap(),
            Err(ErrorCode::BadDescriptor)
        ));
        assert_eq!(
            host.write(Resource::new_borrow(wo.rep()), b"world".to_vec(), 0)
                .unwrap(),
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
}
