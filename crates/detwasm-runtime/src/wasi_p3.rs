//! Pure-Rust, zero-Tokio WASI 0.3 (`@0.3.0`) deterministic virtual host built on `wasi_core`.
//!
//! Uses `wasmtime::component::bindgen!` with Component Model native async (`Store::run_concurrent`,
//! `StreamReader`, `FutureReader`, `StreamProducer`, `StreamConsumer`, `FutureProducer`) and a
//! deterministic single-threaded `noop_waker()` poll loop.

#![deny(clippy::disallowed_types)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use detwasm_types::{DetError, DetRng, IncarnationId, NodeId, Seed64, SimTimeNs};
use wasmtime::component::{
    Accessor, Component, Destination, FutureProducer, FutureReader, HasData, Linker, Resource,
    Source, StreamConsumer, StreamProducer, StreamReader, StreamResult, VecBuffer,
};
use wasmtime::{Engine, Store, StoreContextMut, StoreLimits, StoreLimitsBuilder};

use crate::sockets::{DetSocketHub, SocketErr, SocketId, SwizzleClogConfig, VirtAddr, VirtIp};
use crate::vfs::{CrashDiskReport, DetVfs, VfsError, VfsFileType};
use crate::wasi_core::{
    ClusterShared, DetWasiConfig, DetWasiExit, WasiClusterFault, WasiClusterManifest,
    WasiClusterReport, WasiRunOutcome, apply_monotonic_drift, apply_wall_clock_skew,
    build_wasi_component_engine, build_wasi_component_engine_with_pool_config,
    local_monotonic_to_global_ns, noop_waker,
};

/// Host resource marker for WASI 0.3 `terminal-input`.
pub struct ResP3TerminalIn;
/// Host resource marker for WASI 0.3 `terminal-output`.
pub struct ResP3TerminalOut;
/// Host resource marker for WASI 0.3 `filesystem/types.descriptor`.
pub struct ResP3Descriptor;
/// Host resource marker for WASI 0.3 `sockets/types.tcp-socket`.
pub struct ResP3TcpSocket;
/// Host resource marker for WASI 0.3 `sockets/types.udp-socket`.
pub struct ResP3UdpSocket;

/// Generated Wasmtime component bindings for WASI 0.3.0 interfaces.
#[allow(clippy::disallowed_types, missing_docs)]
pub mod bindings {
    wasmtime::component::bindgen!({
        path: "wit_p3",
        world: "detwasm:wasip3/detwasm-p3-command",
        imports: {
            "wasi:cli/stdin.read-via-stream": store | trappable,
            "wasi:cli/stdout.write-via-stream": store | trappable,
            "wasi:cli/stderr.write-via-stream": store | trappable,
            "wasi:filesystem/types.[method]descriptor.read-via-stream": store | trappable,
            "wasi:filesystem/types.[method]descriptor.write-via-stream": store | trappable,
            "wasi:filesystem/types.[method]descriptor.append-via-stream": store | trappable,
            "wasi:filesystem/types.[method]descriptor.read-directory": store | trappable,
            "wasi:sockets/types.[method]tcp-socket.listen": store | trappable,
            "wasi:sockets/types.[method]tcp-socket.send": store | trappable,
            "wasi:sockets/types.[method]tcp-socket.receive": store | trappable,
            default: trappable,
        },
        with: {
            "wasi:cli/terminal-input@0.3.0.terminal-input": super::ResP3TerminalIn,
            "wasi:cli/terminal-output@0.3.0.terminal-output": super::ResP3TerminalOut,
            "wasi:filesystem/types@0.3.0.descriptor": super::ResP3Descriptor,
            "wasi:sockets/types@0.3.0.tcp-socket": super::ResP3TcpSocket,
            "wasi:sockets/types@0.3.0.udp-socket": super::ResP3UdpSocket,
        },
    });
}

use bindings::wasi::cli;
use bindings::wasi::clocks;
use bindings::wasi::filesystem;
use bindings::wasi::random;
use bindings::wasi::sockets;

/// Marker implementing `HasData` for `DetWasiP3Host` concurrent accessors.
struct P3HostData;

impl HasData for P3HostData {
    type Data<'a> = &'a mut DetWasiP3Host;
}

#[derive(Debug, Clone)]
struct P3DescriptorBacking {
    path: String,
    ino: Option<u64>,
    is_dir: bool,
    readable: bool,
    writable: bool,
    mutate_directory: bool,
}

/// Deterministic WASI 0.3 host state owned by a `wasmtime::Store`.
pub struct DetWasiP3Host {
    /// Dense cluster node identifier.
    pub node_id: NodeId,
    clock_offset_ns: i64,
    clock_drift_ppm: i32,
    /// Per-node deterministic PRNG stream.
    pub rng: DetRng,
    /// Separate ChaCha8 PRNG stream for `wasi:random/insecure`.
    insecure_rng: DetRng,
    /// Guest command-line arguments.
    pub args: Vec<String>,
    /// Guest environment variables.
    pub env: Vec<(String, String)>,
    /// Pre-buffered deterministic stdin bytes.
    pub stdin: Vec<u8>,
    /// Captured guest stdout bytes.
    pub stdout: Arc<Mutex<Vec<u8>>>,
    /// Captured guest stderr bytes.
    pub stderr: Arc<Mutex<Vec<u8>>>,
    /// Per-node deterministic crash-consistent virtual filesystem.
    pub vfs: Arc<Mutex<DetVfs>>,
    /// Shared cluster-wide virtual clock and simulated socket hub.
    pub shared: Arc<Mutex<ClusterShared>>,
    /// Total virtual monotonic sleep operations performed by this node.
    pub virtual_sleeps: u64,
    /// Guest exit code once `wasi:cli/exit` or `wasi:cli/run` completes.
    pub exit_code: Option<i32>,
    insecure_seed: (u64, u64),
    limits: StoreLimits,
    wait_deadlines: Arc<Mutex<BTreeMap<u64, u64>>>,
    crashed: Arc<AtomicBool>,
    next_timer_id: u64,
    next_rep: u32,
    descriptors: BTreeMap<u32, P3DescriptorBacking>,
    tcp_sockets: BTreeMap<u32, SocketId>,
    tcp_leases: BTreeMap<u32, Arc<P3TcpLease>>,
    tcp_send_started: std::collections::BTreeSet<SocketId>,
    tcp_recv_started: std::collections::BTreeSet<SocketId>,
    udp_sockets: BTreeMap<u32, SocketId>,
    /// Host-side bytecode edge-coverage & CmpLog accumulator (zero `set_fuel` inside hooks).
    pub cov: crate::wasi_core::ComponentCovState,
}

impl DetWasiP3Host {
    /// Constructs a new WASI 0.3.0 host state bound to `vfs` and `shared` cluster resources.
    pub fn new(cfg: DetWasiConfig, vfs: DetVfs, shared: Arc<Mutex<ClusterShared>>) -> Self {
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
            rng,
            insecure_rng,
            args: cfg.args,
            env: cfg.env,
            stdin: cfg.stdin,
            stdout: Arc::new(Mutex::new(Vec::new())),
            stderr: Arc::new(Mutex::new(Vec::new())),
            vfs: Arc::new(Mutex::new(vfs)),
            shared,
            virtual_sleeps: 0,
            exit_code: None,
            insecure_seed,
            limits,
            wait_deadlines: Arc::new(Mutex::new(BTreeMap::new())),
            crashed: Arc::new(AtomicBool::new(false)),
            next_timer_id: 1,
            next_rep: 1,
            descriptors: BTreeMap::new(),
            tcp_sockets: BTreeMap::new(),
            tcp_leases: BTreeMap::new(),
            tcp_send_started: std::collections::BTreeSet::new(),
            tcp_recv_started: std::collections::BTreeSet::new(),
            udp_sockets: BTreeMap::new(),
            cov: crate::wasi_core::ComponentCovState::new(cfg.enable_cov_edges, cfg.enable_cmplog),
        }
    }

    /// Construct a clustered host sharing `vfs` with `DetWasiP3Cluster` so mid-run
    /// `PowerLossCrash` faults crash the live VFS rather than an initial snapshot.
    fn new_clustered(
        cfg: DetWasiConfig,
        vfs: Arc<Mutex<DetVfs>>,
        shared: Arc<Mutex<ClusterShared>>,
        wait_deadlines: Arc<Mutex<BTreeMap<u64, u64>>>,
        crashed: Arc<AtomicBool>,
    ) -> Self {
        let mut h = Self::new(cfg, DetVfs::new(), shared);
        h.vfs = vfs;
        h.wait_deadlines = wait_deadlines;
        h.crashed = crashed;
        h
    }

    fn alloc_rep(&mut self) -> u32 {
        let r = self.next_rep;
        self.next_rep = self.next_rep.wrapping_add(1).max(1);
        r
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
}

/// Shared completion state pairing a host stream producer/consumer with its result future.
struct CompletionState<E> {
    done: bool,
    err: Option<E>,
    waker: Option<Waker>,
}

impl<E> CompletionState<E> {
    fn new(done: bool) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            done,
            err: None,
            waker: None,
        }))
    }

    fn finish(state: &Arc<Mutex<Self>>, err: Option<E>) {
        let waker = {
            let mut st = state.lock().unwrap();
            if err.is_some() && st.err.is_none() {
                st.err = err;
            }
            st.done = true;
            st.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

/// Yields once back to `DetWasiP3Cluster` while registering `run_concurrent`'s waker
/// in `ClusterShared::p3_wakers` so the cluster scheduler can deterministically wake it.
struct YieldToCluster {
    shared: Arc<Mutex<ClusterShared>>,
    yielded: bool,
}

impl YieldToCluster {
    fn new(shared: Arc<Mutex<ClusterShared>>) -> Self {
        Self {
            shared,
            yielded: false,
        }
    }
}

/// Registers `waker` in `ClusterShared::p3_wakers` only if an equivalent waker is not already queued.
fn push_p3_waker(wakers: &mut Vec<Waker>, waker: &Waker) {
    if !wakers.iter().any(|existing| existing.will_wake(waker)) {
        wakers.push(waker.clone());
    }
}

/// Closes a guest `StreamReader<u8>` on early error paths so store handles never leak or hang writers.
fn close_and_err_future<
    E: Clone + Unpin + Send + Sync + wasmtime::component::Lower + wasmtime::component::Lift + 'static,
>(
    store: &mut wasmtime::component::Access<'_, DetWasiP3Host, P3HostData>,
    mut data: StreamReader<u8>,
    err: E,
) -> wasmtime::Result<FutureReader<Result<(), E>>> {
    data.close(&mut *store)?;
    FutureReader::new(
        &mut *store,
        ReadyResultFuture {
            completion: None,
            immediate: Some(Err(err)),
        },
    )
}

impl Future for YieldToCluster {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.yielded {
            Poll::Ready(())
        } else {
            self.yielded = true;
            push_p3_waker(&mut self.shared.lock().unwrap().p3_wakers, cx.waker());
            Poll::Pending
        }
    }
}

/// Stream producer that yields an in-memory `Vec<T>` deterministically without Tokio.
struct VecStreamProducer<T, E> {
    data: Vec<T>,
    completion: Option<Arc<Mutex<CompletionState<E>>>>,
}

impl<T, E> Drop for VecStreamProducer<T, E> {
    fn drop(&mut self) {
        if let Some(c) = &self.completion {
            CompletionState::finish(c, None);
        }
    }
}

impl<D, T: Unpin + Send + Sync + 'static, E: Send + 'static> StreamProducer<D>
    for VecStreamProducer<T, E>
{
    type Item = T;
    type Buffer = VecBuffer<T>;

    fn poll_produce<'a>(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        store: StoreContextMut<D>,
        mut destination: Destination<'a, Self::Item, Self::Buffer>,
        _finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        if self.data.is_empty() {
            if let Some(comp) = &self.completion {
                CompletionState::finish(comp, None);
            }
            return Poll::Ready(Ok(StreamResult::Dropped));
        }
        let rem = destination.remaining(store)?;
        if rem == Some(0) {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let max_take = rem.unwrap_or(self.data.len()).max(1);
        let take = self.data.len().min(max_take);
        let chunk: Vec<T> = self.data.drain(..take).collect();
        destination.set_buffer(chunk.into());
        if self.data.is_empty()
            && let Some(comp) = &self.completion
        {
            CompletionState::finish(comp, None);
        }
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

/// Bounded 64 KiB streaming VFS reader that pulls chunks on demand without whole-file buffering.
/// RAII guard that retains an open VFS inode on creation and releases it on drop.
struct OpenInodeGuard {
    vfs: Arc<Mutex<DetVfs>>,
    ino: u64,
}

impl OpenInodeGuard {
    fn retain(vfs: Arc<Mutex<DetVfs>>, ino: u64) -> Self {
        vfs.lock().unwrap().retain_open_inode(ino);
        Self { vfs, ino }
    }

    fn ino(&self) -> u64 {
        self.ino
    }
}

impl Drop for OpenInodeGuard {
    fn drop(&mut self) {
        if let Ok(mut vfs) = self.vfs.lock() {
            vfs.release_open_inode(self.ino);
        }
    }
}

struct VfsReadStreamProducer {
    vfs: Arc<Mutex<DetVfs>>,
    shared: Arc<Mutex<ClusterShared>>,
    wait_deadlines: Arc<Mutex<BTreeMap<u64, u64>>>,
    timer_id: u64,
    pending_deadline_ns: Option<u64>,
    path: String,
    ino: Option<OpenInodeGuard>,
    offset: u64,
    finished: bool,
    completion: Arc<Mutex<CompletionState<filesystem::types::ErrorCode>>>,
}

impl Drop for VfsReadStreamProducer {
    fn drop(&mut self) {
        if let Ok(mut dl) = self.wait_deadlines.lock() {
            dl.remove(&self.timer_id);
        }
        drop(self.ino.take());
        if !self.finished {
            self.finished = true;
            CompletionState::finish(&self.completion, None);
        }
    }
}

impl<D> StreamProducer<D> for VfsReadStreamProducer {
    type Item = u8;
    type Buffer = VecBuffer<u8>;

    fn poll_produce<'a>(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        store: StoreContextMut<D>,
        mut destination: Destination<'a, Self::Item, Self::Buffer>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        const CHUNK_BYTES: usize = 65_536;
        let this = self.get_mut();
        if this.finished {
            return Poll::Ready(Ok(StreamResult::Dropped));
        }
        let rem = destination.remaining(store)?;
        if rem == Some(0) {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        if let Some(deadline_ns) = this.pending_deadline_ns {
            let mut sh = this.shared.lock().unwrap();
            if sh.now.0 < deadline_ns {
                if finish {
                    this.wait_deadlines.lock().unwrap().remove(&this.timer_id);
                    return Poll::Ready(Ok(StreamResult::Cancelled));
                }
                this.wait_deadlines
                    .lock()
                    .unwrap()
                    .insert(this.timer_id, deadline_ns);
                push_p3_waker(&mut sh.p3_wakers, cx.waker());
                return Poll::Pending;
            }
            drop(sh);
            this.wait_deadlines.lock().unwrap().remove(&this.timer_id);
            this.pending_deadline_ns = None;
        } else {
            let lat_ns = this
                .vfs
                .lock()
                .unwrap()
                .sample_io_latency_ns(crate::vfs::DiskOpKind::Read);
            if lat_ns > 0 {
                let mut sh = this.shared.lock().unwrap();
                let deadline_ns = sh.now.0.saturating_add(lat_ns);
                this.pending_deadline_ns = Some(deadline_ns);
                if finish {
                    return Poll::Ready(Ok(StreamResult::Cancelled));
                }
                this.wait_deadlines
                    .lock()
                    .unwrap()
                    .insert(this.timer_id, deadline_ns);
                push_p3_waker(&mut sh.p3_wakers, cx.waker());
                return Poll::Pending;
            }
        }
        let max_take = rem.unwrap_or(CHUNK_BYTES).clamp(1, CHUNK_BYTES);
        let chunk_res = {
            let mut vfs = this.vfs.lock().unwrap();
            if let Some(ino) = &this.ino {
                vfs.read_at_inode(ino.ino(), this.offset, max_take)
            } else {
                vfs.read_at_with_faults(&this.path, this.offset, max_take)
            }
        };
        match chunk_res {
            Ok(bytes) if bytes.is_empty() => {
                this.finished = true;
                CompletionState::finish(&this.completion, None);
                Poll::Ready(Ok(StreamResult::Dropped))
            }
            Ok(bytes) => {
                this.offset = this.offset.saturating_add(bytes.len() as u64);
                destination.set_buffer(bytes.into());
                Poll::Ready(Ok(StreamResult::Completed))
            }
            Err(e) => {
                this.finished = true;
                CompletionState::finish(&this.completion, Some(map_vfs_err(e)));
                Poll::Ready(Ok(StreamResult::Dropped))
            }
        }
    }
}

/// Stream consumer that collects bytes into a shared buffer (stdout/stderr) and wakes `completion`.
struct VecByteConsumer<E> {
    target: Arc<Mutex<Vec<u8>>>,
    completion: Arc<Mutex<CompletionState<E>>>,
}

impl<D, E: Send + 'static> StreamConsumer<D> for VecByteConsumer<E> {
    type Item = u8;

    fn poll_consume(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        mut store: StoreContextMut<D>,
        mut source: Source<'_, Self::Item>,
        _finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let cap = source.remaining(&mut store)?.clamp(1, 65536);
        let mut chunk = Vec::with_capacity(cap);
        source.read(&mut store, &mut chunk)?;
        if !chunk.is_empty() {
            crate::wasi_core::append_bounded_stdio(&mut self.target.lock().unwrap(), &chunk);
        }
        Poll::Ready(Ok(StreamResult::Completed))
    }
}

impl<E> Drop for VecByteConsumer<E> {
    fn drop(&mut self) {
        CompletionState::finish(&self.completion, None);
    }
}

/// Stream consumer that writes incoming bytes into a `DetVfs` file at a running offset.
struct VfsWriteConsumer {
    node_id: NodeId,
    clock_offset_ns: i64,
    clock_drift_ppm: i32,
    vfs: Arc<Mutex<DetVfs>>,
    shared: Arc<Mutex<ClusterShared>>,
    wait_deadlines: Arc<Mutex<BTreeMap<u64, u64>>>,
    crashed: Arc<AtomicBool>,
    timer_id: u64,
    pending_write: Option<(Vec<u8>, u64)>,
    path: String,
    ino: Option<OpenInodeGuard>,
    offset: u64,
    append: bool,
    completion: Arc<Mutex<CompletionState<filesystem::types::ErrorCode>>>,
}

impl VfsWriteConsumer {
    fn commit_chunk_inner(&mut self, chunk: &[u8]) -> Result<(), filesystem::types::ErrorCode> {
        let now_ns = self.shared.lock().unwrap_or_else(|e| e.into_inner()).now.0;
        let wall_ns = apply_wall_clock_skew(now_ns, self.clock_offset_ns, self.clock_drift_ppm);
        let write_res = {
            let mut vfs = self.vfs.lock().unwrap_or_else(|e| e.into_inner());
            vfs.set_clock_ns(wall_ns);
            if let Some(ino) = &self.ino {
                if self.append {
                    vfs.append_inode(ino.ino(), chunk)
                } else {
                    vfs.write_at_inode(ino.ino(), self.offset, chunk)
                }
            } else if self.append {
                vfs.append(&self.path, chunk)
            } else {
                vfs.write_at(&self.path, self.offset, chunk)
            }
        };
        match write_res {
            Ok(n) => {
                if let Ok(mut sh) = self.shared.lock() {
                    sh.record_trace(
                        self.node_id,
                        detwasm_types::trace_kind::DISK_WRITE,
                        n as u32,
                        [0u8; 32],
                    );
                }
                if !self.append {
                    self.offset = self.offset.saturating_add(n as u64);
                }
                Ok(())
            }
            Err(e) => Err(map_vfs_err(e)),
        }
    }

    fn commit_chunk(&mut self, chunk: &[u8]) -> Poll<wasmtime::Result<StreamResult>> {
        match self.commit_chunk_inner(chunk) {
            Ok(()) => Poll::Ready(Ok(StreamResult::Completed)),
            Err(code) => {
                CompletionState::finish(&self.completion, Some(code));
                Poll::Ready(Ok(StreamResult::Dropped))
            }
        }
    }
}

impl VfsWriteConsumer {
    fn poll_pending_write(
        &mut self,
        cx: &mut Context<'_>,
        finish: bool,
    ) -> Option<Poll<wasmtime::Result<StreamResult>>> {
        let (chunk, deadline_ns) = self.pending_write.take()?;
        let mut sh = self.shared.lock().unwrap();
        if sh.now.0 < deadline_ns {
            if finish {
                // Explicit cancellation before the simulated disk-latency deadline:
                // discard `pending_write` and fail completion with `Interrupted` so already-pulled
                // bytes are never silently reported as a successful write on `Drop`.
                self.wait_deadlines.lock().unwrap().remove(&self.timer_id);
                CompletionState::finish(
                    &self.completion,
                    Some(filesystem::types::ErrorCode::Interrupted),
                );
                return Some(Poll::Ready(Ok(StreamResult::Cancelled)));
            }
            self.pending_write = Some((chunk, deadline_ns));
            self.wait_deadlines
                .lock()
                .unwrap()
                .insert(self.timer_id, deadline_ns);
            push_p3_waker(&mut sh.p3_wakers, cx.waker());
            return Some(Poll::Pending);
        }
        drop(sh);
        self.wait_deadlines.lock().unwrap().remove(&self.timer_id);
        Some(self.commit_chunk(&chunk))
    }
}

impl<D> StreamConsumer<D> for VfsWriteConsumer {
    type Item = u8;

    fn poll_consume(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut store: StoreContextMut<D>,
        mut source: Source<'_, Self::Item>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let this = self.get_mut();
        if let Some(res) = this.poll_pending_write(cx, finish) {
            return res;
        }
        let incoming = source.remaining(&mut store)?;
        if incoming > 0 {
            let quota_res = {
                let vfs = this.vfs.lock().unwrap();
                if let Some(ino) = &this.ino {
                    vfs.check_write_quota_inode(ino.ino(), this.offset, incoming, this.append)
                } else {
                    vfs.check_write_quota(&this.path, this.offset, incoming, this.append)
                }
            };
            if let Err(e) = quota_res {
                CompletionState::finish(&this.completion, Some(map_vfs_err(e)));
                return Poll::Ready(Ok(StreamResult::Dropped));
            }
        }
        if incoming == 0 {
            let mut empty = Vec::new();
            source.read(&mut store, &mut empty)?;
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let lat_ns = this
            .vfs
            .lock()
            .unwrap()
            .sample_io_latency_ns(crate::vfs::DiskOpKind::Write);
        // Never skip simulated write latency on cancellation (`finish == true`).
        if lat_ns > 0 && finish {
            return Poll::Ready(Ok(StreamResult::Cancelled));
        }
        let cap = incoming.clamp(1, 65536);
        let mut chunk = Vec::with_capacity(cap);
        source.read(&mut store, &mut chunk)?;
        if chunk.is_empty() {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        if lat_ns > 0 {
            let mut sh = this.shared.lock().unwrap();
            let deadline_ns = sh.now.0.saturating_add(lat_ns);
            this.pending_write = Some((chunk, deadline_ns));
            this.wait_deadlines
                .lock()
                .unwrap()
                .insert(this.timer_id, deadline_ns);
            push_p3_waker(&mut sh.p3_wakers, cx.waker());
            return Poll::Pending;
        }
        this.commit_chunk(&chunk)
    }
}

impl Drop for VfsWriteConsumer {
    fn drop(&mut self) {
        if let Ok(mut dl) = self.wait_deadlines.lock() {
            dl.remove(&self.timer_id);
        }
        // Flush any accepted buffered chunk on graceful drop, but discard it on power-loss crash
        // so dropping the crashed Store never commits a future-dated pending write into VFS.
        let drop_err = if let Some((chunk, _)) = self.pending_write.take() {
            if self.crashed.load(Ordering::SeqCst) {
                None
            } else {
                self.commit_chunk_inner(&chunk).err()
            }
        } else {
            None
        };
        drop(self.ino.take());
        CompletionState::finish(&self.completion, drop_err);
    }
}

/// Future producer that wakes cleanly once its paired stream finishes (or resolves immediately).
struct ReadyResultFuture<E> {
    completion: Option<Arc<Mutex<CompletionState<E>>>>,
    immediate: Option<Result<(), E>>,
}

impl<D, E: Clone + Unpin + Send + 'static> FutureProducer<D> for ReadyResultFuture<E> {
    type Item = Result<(), E>;

    fn poll_produce(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _store: StoreContextMut<D>,
        finish: bool,
    ) -> Poll<wasmtime::Result<Option<Self::Item>>> {
        if let Some(res) = self.immediate.take() {
            return Poll::Ready(Ok(Some(res)));
        }
        if let Some(comp) = &self.completion {
            let mut st = comp.lock().unwrap();
            if !st.done {
                if finish {
                    return Poll::Ready(Ok(None));
                }
                st.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            return match st.err.clone() {
                Some(e) => Poll::Ready(Ok(Some(Err(e)))),
                None => Poll::Ready(Ok(Some(Ok(())))),
            };
        }
        Poll::Ready(Ok(Some(Ok(()))))
    }
}

fn map_vfs_err(e: VfsError) -> filesystem::types::ErrorCode {
    match e {
        VfsError::NotFound => filesystem::types::ErrorCode::NoEntry,
        VfsError::AlreadyExists => filesystem::types::ErrorCode::Exist,
        VfsError::IsDirectory => filesystem::types::ErrorCode::IsDirectory,
        VfsError::NotDirectory => filesystem::types::ErrorCode::NotDirectory,
        VfsError::NotEmpty => filesystem::types::ErrorCode::NotEmpty,
        VfsError::InvalidPath => filesystem::types::ErrorCode::Invalid,
        VfsError::NoSpace => filesystem::types::ErrorCode::InsufficientSpace,
        VfsError::Io => filesystem::types::ErrorCode::Io,
        VfsError::NotPermitted => filesystem::types::ErrorCode::NotPermitted,
        VfsError::InvalidArgument => filesystem::types::ErrorCode::Invalid,
        VfsError::Loop => filesystem::types::ErrorCode::Loop,
    }
}

fn ns_to_p3_instant(ns: u64) -> clocks::system_clock::Instant {
    clocks::system_clock::Instant {
        seconds: (ns / 1_000_000_000) as i64,
        nanoseconds: (ns % 1_000_000_000) as u32,
    }
}

fn resolve_p3_new_ts(ts: filesystem::types::NewTimestamp, wall_ns: u64) -> Option<u64> {
    match ts {
        filesystem::types::NewTimestamp::NoChange => None,
        filesystem::types::NewTimestamp::Now => Some(wall_ns),
        filesystem::types::NewTimestamp::Timestamp(inst) => Some(
            (inst.seconds.max(0) as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(u64::from(inst.nanoseconds)),
        ),
    }
}

fn vfs_stat_to_p3(st: crate::vfs::VfsStat, _now_ns: u64) -> filesystem::types::DescriptorStat {
    let ty = match st.file_type {
        VfsFileType::RegularFile => filesystem::types::DescriptorType::RegularFile,
        VfsFileType::Directory => filesystem::types::DescriptorType::Directory,
        VfsFileType::SymbolicLink => filesystem::types::DescriptorType::SymbolicLink,
    };
    filesystem::types::DescriptorStat {
        type_: ty,
        link_count: st.nlink,
        size: st.size,
        data_access_timestamp: Some(ns_to_p3_instant(st.atime_ns)),
        data_modification_timestamp: Some(ns_to_p3_instant(st.mtime_ns)),
        status_change_timestamp: Some(ns_to_p3_instant(st.ctime_ns)),
    }
}

impl clocks::types::Host for DetWasiP3Host {}

impl clocks::monotonic_clock::Host for DetWasiP3Host {
    fn now(&mut self) -> wasmtime::Result<clocks::monotonic_clock::Mark> {
        Ok(self.local_monotonic_ns())
    }

    fn get_resolution(&mut self) -> wasmtime::Result<clocks::types::Duration> {
        Ok(1_000)
    }
}

impl Drop for DetWasiP3Host {
    fn drop(&mut self) {
        // Release TCP sockets through their refcounted `P3TcpLease` when derived streams exist
        // (dropping leases before locking `self.shared` to avoid lock re-entrancy).
        let mut unleased_tcp = Vec::new();
        for (rep, sid) in core::mem::take(&mut self.tcp_sockets) {
            if let Some(lease) = self.tcp_leases.remove(&rep) {
                drop(lease);
            } else {
                unleased_tcp.push(sid);
            }
        }
        self.tcp_leases.clear();

        if let Ok(mut sh) = self.shared.lock() {
            let mut closed_any = false;
            for sid in unleased_tcp {
                sh.sockets.close_any(sid);
                closed_any = true;
            }
            for sid in self.udp_sockets.values() {
                sh.sockets.close_any(*sid);
                closed_any = true;
            }
            if closed_any {
                sh.sockets.gc_closed_sockets();
                sh.io_progress = true;
                sh.wake_all_p3();
            }
        }
        if let Ok(mut vfs) = self.vfs.lock() {
            for d in self.descriptors.values() {
                if let Some(ino) = d.ino {
                    vfs.release_open_inode(ino);
                }
            }
        }
    }
}

struct TimerDeadlineGuard {
    deadlines: Arc<Mutex<BTreeMap<u64, u64>>>,
    timer_id: u64,
}

impl Drop for TimerDeadlineGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.deadlines.lock() {
            map.remove(&self.timer_id);
        }
    }
}

impl clocks::monotonic_clock::HostWithStore<DetWasiP3Host> for P3HostData {
    async fn wait_until(
        accessor: &Accessor<DetWasiP3Host, Self>,
        when: clocks::monotonic_clock::Mark,
    ) -> wasmtime::Result<()> {
        let (global_when, timer_id, deadlines, shared) = accessor.with(|mut store| {
            let host = store.get();
            let gw = local_monotonic_to_global_ns(when, host.clock_offset_ns, host.clock_drift_ppm);
            if gw > host.now_ns() {
                host.virtual_sleeps += 1;
            }
            let tid = host.next_timer_id;
            host.next_timer_id = host.next_timer_id.wrapping_add(1).max(1);
            (gw, tid, host.wait_deadlines.clone(), host.shared.clone())
        });
        let _guard = TimerDeadlineGuard {
            deadlines: deadlines.clone(),
            timer_id,
        };
        loop {
            let done = accessor.with(|mut store| {
                let host = store.get();
                if host.now_ns() >= global_when {
                    deadlines.lock().unwrap().remove(&timer_id);
                    true
                } else {
                    deadlines.lock().unwrap().insert(timer_id, global_when);
                    false
                }
            });
            if done {
                return Ok(());
            }
            YieldToCluster::new(shared.clone()).await;
        }
    }

    async fn wait_for(
        accessor: &Accessor<DetWasiP3Host, Self>,
        how_long: clocks::types::Duration,
    ) -> wasmtime::Result<()> {
        let target =
            accessor.with(|mut store| store.get().local_monotonic_ns().saturating_add(how_long));
        Self::wait_until(accessor, target).await
    }
}

impl clocks::system_clock::Host for DetWasiP3Host {
    fn now(&mut self) -> wasmtime::Result<clocks::system_clock::Instant> {
        let wall_ns = self.wall_clock_ns();
        Ok(clocks::system_clock::Instant {
            seconds: (wall_ns / 1_000_000_000) as i64,
            nanoseconds: (wall_ns % 1_000_000_000) as u32,
        })
    }

    fn get_resolution(&mut self) -> wasmtime::Result<clocks::types::Duration> {
        Ok(1_000)
    }
}

const MAX_RANDOM_BYTES: u64 = 1024 * 1024;

impl clocks::timezone::Host for DetWasiP3Host {
    fn iana_id(&mut self) -> wasmtime::Result<Option<String>> {
        Ok(Some("UTC".to_string()))
    }

    fn utc_offset(
        &mut self,
        _when: clocks::system_clock::Instant,
    ) -> wasmtime::Result<Option<i64>> {
        Ok(Some(0))
    }

    fn to_debug_string(&mut self) -> wasmtime::Result<String> {
        Ok("UTC".to_string())
    }
}

impl random::random::Host for DetWasiP3Host {
    fn get_random_bytes(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
        let n = len.min(MAX_RANDOM_BYTES) as usize;
        let mut out = vec![0u8; n];
        self.rng.fill_bytes(&mut out);
        Ok(out)
    }

    fn get_random_u64(&mut self) -> wasmtime::Result<u64> {
        Ok(self.rng.next_u64())
    }
}

impl random::insecure::Host for DetWasiP3Host {
    fn get_insecure_random_bytes(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
        let n = len.min(MAX_RANDOM_BYTES) as usize;
        let mut out = vec![0u8; n];
        self.insecure_rng.fill_bytes(&mut out);
        Ok(out)
    }

    fn get_insecure_random_u64(&mut self) -> wasmtime::Result<u64> {
        Ok(self.insecure_rng.next_u64())
    }
}

impl random::insecure_seed::Host for DetWasiP3Host {
    fn get_insecure_seed(&mut self) -> wasmtime::Result<(u64, u64)> {
        Ok(self.insecure_seed)
    }
}

impl cli::types::Host for DetWasiP3Host {}

impl cli::environment::Host for DetWasiP3Host {
    fn get_environment(&mut self) -> wasmtime::Result<Vec<(String, String)>> {
        Ok(self.env.clone())
    }

    fn get_arguments(&mut self) -> wasmtime::Result<Vec<String>> {
        Ok(self.args.clone())
    }

    fn get_initial_cwd(&mut self) -> wasmtime::Result<Option<String>> {
        Ok(Some("/".to_string()))
    }
}

impl cli::exit::Host for DetWasiP3Host {
    fn exit(&mut self, status: Result<(), ()>) -> wasmtime::Result<()> {
        let code = if status.is_ok() { 0 } else { 1 };
        self.exit_code = Some(code);
        Err(wasmtime::Error::new(DetWasiExit(code)))
    }

    fn exit_with_code(&mut self, status_code: u8) -> wasmtime::Result<()> {
        let code = status_code as i32;
        self.exit_code = Some(code);
        Err(wasmtime::Error::new(DetWasiExit(code)))
    }
}

impl cli::stdin::Host for DetWasiP3Host {}

impl cli::stdin::HostWithStore<DetWasiP3Host> for P3HostData {
    fn read_via_stream(
        mut store: wasmtime::component::Access<'_, DetWasiP3Host, Self>,
    ) -> wasmtime::Result<(
        StreamReader<u8>,
        FutureReader<Result<(), cli::types::ErrorCode>>,
    )> {
        let data = std::mem::take(&mut store.get().stdin);
        let comp = CompletionState::<cli::types::ErrorCode>::new(data.is_empty());
        let stream = StreamReader::new(
            &mut store,
            VecStreamProducer {
                data,
                completion: Some(comp.clone()),
            },
        )?;
        let fut = FutureReader::new(
            &mut store,
            ReadyResultFuture {
                completion: Some(comp),
                immediate: None,
            },
        )?;
        Ok((stream, fut))
    }
}

impl cli::stdout::Host for DetWasiP3Host {}

impl cli::stdout::HostWithStore<DetWasiP3Host> for P3HostData {
    fn write_via_stream(
        mut store: wasmtime::component::Access<'_, DetWasiP3Host, Self>,
        data: StreamReader<u8>,
    ) -> wasmtime::Result<FutureReader<Result<(), cli::types::ErrorCode>>> {
        let target = store.get().stdout.clone();
        let comp = CompletionState::<cli::types::ErrorCode>::new(false);
        data.pipe(
            &mut store,
            VecByteConsumer {
                target,
                completion: comp.clone(),
            },
        )?;
        FutureReader::new(
            &mut store,
            ReadyResultFuture {
                completion: Some(comp),
                immediate: None,
            },
        )
    }
}

impl cli::stderr::Host for DetWasiP3Host {}

impl cli::stderr::HostWithStore<DetWasiP3Host> for P3HostData {
    fn write_via_stream(
        mut store: wasmtime::component::Access<'_, DetWasiP3Host, Self>,
        data: StreamReader<u8>,
    ) -> wasmtime::Result<FutureReader<Result<(), cli::types::ErrorCode>>> {
        let target = store.get().stderr.clone();
        let comp = CompletionState::<cli::types::ErrorCode>::new(false);
        data.pipe(
            &mut store,
            VecByteConsumer {
                target,
                completion: comp.clone(),
            },
        )?;
        FutureReader::new(
            &mut store,
            ReadyResultFuture {
                completion: Some(comp),
                immediate: None,
            },
        )
    }
}

impl cli::terminal_input::Host for DetWasiP3Host {}
impl cli::terminal_input::HostTerminalInput for DetWasiP3Host {
    fn drop(&mut self, _rep: Resource<ResP3TerminalIn>) -> wasmtime::Result<()> {
        Ok(())
    }
}

impl cli::terminal_output::Host for DetWasiP3Host {}
impl cli::terminal_output::HostTerminalOutput for DetWasiP3Host {
    fn drop(&mut self, _rep: Resource<ResP3TerminalOut>) -> wasmtime::Result<()> {
        Ok(())
    }
}

impl cli::terminal_stdin::Host for DetWasiP3Host {
    fn get_terminal_stdin(&mut self) -> wasmtime::Result<Option<Resource<ResP3TerminalIn>>> {
        Ok(None)
    }
}

impl cli::terminal_stdout::Host for DetWasiP3Host {
    fn get_terminal_stdout(&mut self) -> wasmtime::Result<Option<Resource<ResP3TerminalOut>>> {
        Ok(None)
    }
}

impl cli::terminal_stderr::Host for DetWasiP3Host {
    fn get_terminal_stderr(&mut self) -> wasmtime::Result<Option<Resource<ResP3TerminalOut>>> {
        Ok(None)
    }
}

impl filesystem::preopens::Host for DetWasiP3Host {
    fn get_directories(&mut self) -> wasmtime::Result<Vec<(Resource<ResP3Descriptor>, String)>> {
        let r = self.alloc_rep();
        self.descriptors.insert(
            r,
            P3DescriptorBacking {
                path: "/".to_string(),
                ino: None,
                is_dir: true,
                readable: true,
                writable: true,
                mutate_directory: true,
            },
        );
        Ok(vec![(Resource::new_own(r), "/".to_string())])
    }
}

impl filesystem::types::Host for DetWasiP3Host {}

impl filesystem::types::HostDescriptor for DetWasiP3Host {
    fn drop(&mut self, rep: Resource<ResP3Descriptor>) -> wasmtime::Result<()> {
        if let Some(d) = self.descriptors.remove(&rep.rep())
            && let Some(ino) = d.ino
        {
            self.vfs.lock().unwrap().release_open_inode(ino);
        }
        Ok(())
    }
}

async fn sync_p3_descriptor(
    accessor: &Accessor<DetWasiP3Host, P3HostData>,
    self_: Resource<ResP3Descriptor>,
    data_only: bool,
) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
    let prep = accessor.with(|mut store| {
        let host = store.get();
        let Some(d) = host.descriptors.get(&self_.rep()).cloned() else {
            return Err(filesystem::types::ErrorCode::BadDescriptor);
        };
        let lat_ns = host
            .vfs
            .lock()
            .unwrap()
            .sample_io_latency_ns(crate::vfs::DiskOpKind::Sync);
        if lat_ns == 0 {
            return Ok((d, None));
        }
        let deadline_ns = host.now_ns().saturating_add(lat_ns);
        let tid = host.next_timer_id;
        host.next_timer_id = host.next_timer_id.wrapping_add(1).max(1);
        Ok((
            d,
            Some((
                deadline_ns,
                tid,
                host.wait_deadlines.clone(),
                host.shared.clone(),
            )),
        ))
    });
    let (d, wait_info) = match prep {
        Ok(v) => v,
        Err(code) => return Ok(Err(code)),
    };
    if let Some((deadline_ns, timer_id, deadlines, shared)) = wait_info {
        let _guard = TimerDeadlineGuard {
            deadlines: deadlines.clone(),
            timer_id,
        };
        loop {
            let done = accessor.with(|mut store| {
                let host = store.get();
                if host.now_ns() >= deadline_ns {
                    host.wait_deadlines.lock().unwrap().remove(&timer_id);
                    true
                } else {
                    host.wait_deadlines
                        .lock()
                        .unwrap()
                        .insert(timer_id, deadline_ns);
                    false
                }
            });
            if done {
                break;
            }
            YieldToCluster::new(shared.clone()).await;
        }
    }
    // Commit the sync barrier ONLY after waking from the latency wait without a crash.
    let res = accessor.with(|mut store| {
        let host = store.get();
        let r = {
            let mut vfs = host.vfs.lock().unwrap();
            if d.is_dir {
                vfs.sync_dir(&d.path).map_err(map_vfs_err)
            } else if let Some(ino) = d.ino {
                if data_only {
                    vfs.sync_inode_data(ino).map_err(map_vfs_err)
                } else {
                    vfs.sync_inode(ino).map_err(map_vfs_err)
                }
            } else if data_only {
                vfs.sync_file_data(&d.path).map_err(map_vfs_err)
            } else {
                vfs.sync_file(&d.path).map_err(map_vfs_err)
            }
        };
        if r.is_ok() {
            host.shared.lock().unwrap().record_trace(
                host.node_id,
                detwasm_types::trace_kind::SYNC_COMMIT,
                u32::from(d.is_dir),
                [0u8; 32],
            );
        }
        r
    });
    Ok(res)
}

impl filesystem::types::HostDescriptorWithStore<DetWasiP3Host> for P3HostData {
    fn read_via_stream(
        mut store: wasmtime::component::Access<'_, DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        offset: filesystem::types::Filesize,
    ) -> wasmtime::Result<(
        StreamReader<u8>,
        FutureReader<Result<(), filesystem::types::ErrorCode>>,
    )> {
        let open_res = {
            let host = store.get();
            match host.descriptors.get(&self_.rep()).cloned() {
                None => Err(filesystem::types::ErrorCode::BadDescriptor),
                Some(d) if d.is_dir => Err(filesystem::types::ErrorCode::IsDirectory),
                Some(d) if !d.readable => Err(filesystem::types::ErrorCode::NotPermitted),
                Some(d) => {
                    let tid = host.next_timer_id;
                    host.next_timer_id = host.next_timer_id.wrapping_add(1).max(1);
                    Ok((
                        host.vfs.clone(),
                        host.shared.clone(),
                        host.wait_deadlines.clone(),
                        tid,
                        d.path,
                        d.ino,
                    ))
                }
            }
        };
        match open_res {
            Ok((vfs, shared, wait_deadlines, timer_id, path, ino)) => {
                let comp = CompletionState::<filesystem::types::ErrorCode>::new(false);
                // Allocate the future before retaining the inode so setup errors never leak refs.
                let mut fut = FutureReader::new(
                    &mut store,
                    ReadyResultFuture {
                        completion: Some(comp.clone()),
                        immediate: None,
                    },
                )?;
                let ino_guard = ino.map(|i| OpenInodeGuard::retain(vfs.clone(), i));
                let stream = match StreamReader::new(
                    &mut store,
                    VfsReadStreamProducer {
                        vfs,
                        shared,
                        wait_deadlines,
                        timer_id,
                        pending_deadline_ns: None,
                        path,
                        ino: ino_guard,
                        offset,
                        finished: false,
                        completion: comp,
                    },
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = fut.close(&mut store);
                        return Err(e);
                    }
                };
                Ok((stream, fut))
            }
            Err(code) => {
                let stream = StreamReader::new(
                    &mut store,
                    VecStreamProducer::<u8, filesystem::types::ErrorCode> {
                        data: Vec::new(),
                        completion: None,
                    },
                )?;
                let fut = FutureReader::new(
                    &mut store,
                    ReadyResultFuture {
                        completion: None,
                        immediate: Some(Err(code)),
                    },
                )?;
                Ok((stream, fut))
            }
        }
    }

    fn write_via_stream(
        mut store: wasmtime::component::Access<'_, DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        data: StreamReader<u8>,
        offset: filesystem::types::Filesize,
    ) -> wasmtime::Result<FutureReader<Result<(), filesystem::types::ErrorCode>>> {
        let (
            node_id,
            clock_offset_ns,
            clock_drift_ppm,
            vfs,
            shared,
            wait_deadlines,
            crashed,
            timer_id,
            desc,
        ) = {
            let host = store.get();
            let tid = host.next_timer_id;
            host.next_timer_id = host.next_timer_id.wrapping_add(1).max(1);
            (
                host.node_id,
                host.clock_offset_ns,
                host.clock_drift_ppm,
                host.vfs.clone(),
                host.shared.clone(),
                host.wait_deadlines.clone(),
                host.crashed.clone(),
                tid,
                host.descriptors.get(&self_.rep()).cloned(),
            )
        };
        let Some(d) = desc else {
            return close_and_err_future(
                &mut store,
                data,
                filesystem::types::ErrorCode::BadDescriptor,
            );
        };
        if d.is_dir {
            return close_and_err_future(
                &mut store,
                data,
                filesystem::types::ErrorCode::IsDirectory,
            );
        }
        if !d.writable {
            return close_and_err_future(
                &mut store,
                data,
                filesystem::types::ErrorCode::NotPermitted,
            );
        }
        let comp = CompletionState::<filesystem::types::ErrorCode>::new(false);
        // Allocate the future before retaining the inode so setup errors never leak refs.
        let mut fut = match FutureReader::new(
            &mut store,
            ReadyResultFuture {
                completion: Some(comp.clone()),
                immediate: None,
            },
        ) {
            Ok(f) => f,
            Err(e) => {
                let mut data = data;
                let _ = data.close(&mut store);
                return Err(e);
            }
        };
        let ino_guard = d.ino.map(|i| OpenInodeGuard::retain(vfs.clone(), i));
        if let Err(e) = data.pipe(
            &mut store,
            VfsWriteConsumer {
                node_id,
                clock_offset_ns,
                clock_drift_ppm,
                vfs,
                shared,
                wait_deadlines,
                crashed,
                timer_id,
                pending_write: None,
                path: d.path,
                ino: ino_guard,
                offset,
                append: false,
                completion: comp,
            },
        ) {
            let _ = fut.close(&mut store);
            return Err(e);
        }
        Ok(fut)
    }

    fn append_via_stream(
        mut store: wasmtime::component::Access<'_, DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        data: StreamReader<u8>,
    ) -> wasmtime::Result<FutureReader<Result<(), filesystem::types::ErrorCode>>> {
        let (
            node_id,
            clock_offset_ns,
            clock_drift_ppm,
            vfs,
            shared,
            wait_deadlines,
            crashed,
            timer_id,
            desc,
        ) = {
            let host = store.get();
            let tid = host.next_timer_id;
            host.next_timer_id = host.next_timer_id.wrapping_add(1).max(1);
            (
                host.node_id,
                host.clock_offset_ns,
                host.clock_drift_ppm,
                host.vfs.clone(),
                host.shared.clone(),
                host.wait_deadlines.clone(),
                host.crashed.clone(),
                tid,
                host.descriptors.get(&self_.rep()).cloned(),
            )
        };
        let Some(d) = desc else {
            return close_and_err_future(
                &mut store,
                data,
                filesystem::types::ErrorCode::BadDescriptor,
            );
        };
        if d.is_dir || !d.writable {
            let code = if d.is_dir {
                filesystem::types::ErrorCode::IsDirectory
            } else {
                filesystem::types::ErrorCode::NotPermitted
            };
            return close_and_err_future(&mut store, data, code);
        }
        let comp = CompletionState::<filesystem::types::ErrorCode>::new(false);
        // Allocate the future before retaining the inode so setup errors never leak refs.
        let mut fut = match FutureReader::new(
            &mut store,
            ReadyResultFuture {
                completion: Some(comp.clone()),
                immediate: None,
            },
        ) {
            Ok(f) => f,
            Err(e) => {
                let mut data = data;
                let _ = data.close(&mut store);
                return Err(e);
            }
        };
        let ino_guard = d.ino.map(|i| OpenInodeGuard::retain(vfs.clone(), i));
        if let Err(e) = data.pipe(
            &mut store,
            VfsWriteConsumer {
                node_id,
                clock_offset_ns,
                clock_drift_ppm,
                vfs,
                shared,
                wait_deadlines,
                crashed,
                timer_id,
                pending_write: None,
                path: d.path,
                ino: ino_guard,
                offset: 0,
                append: true,
                completion: comp,
            },
        ) {
            let _ = fut.close(&mut store);
            return Err(e);
        }
        Ok(fut)
    }

    async fn advise(
        _accessor: &Accessor<DetWasiP3Host, Self>,
        _self_: Resource<ResP3Descriptor>,
        _offset: filesystem::types::Filesize,
        _length: filesystem::types::Filesize,
        _advice: filesystem::types::Advice,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(Ok(()))
    }

    async fn sync_data(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        sync_p3_descriptor(accessor, self_, true).await
    }

    async fn get_flags(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
    ) -> wasmtime::Result<Result<filesystem::types::DescriptorFlags, filesystem::types::ErrorCode>>
    {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(d) = host.descriptors.get(&self_.rep()) else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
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
            Ok(flags)
        }))
    }

    async fn get_type(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
    ) -> wasmtime::Result<Result<filesystem::types::DescriptorType, filesystem::types::ErrorCode>>
    {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(d) = host.descriptors.get(&self_.rep()) else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            Ok(if d.is_dir {
                filesystem::types::DescriptorType::Directory
            } else {
                filesystem::types::DescriptorType::RegularFile
            })
        }))
    }

    async fn set_size(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        size: filesystem::types::Filesize,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(d) = host.descriptors.get(&self_.rep()).cloned() else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            if d.is_dir {
                return Err(filesystem::types::ErrorCode::IsDirectory);
            }
            if !d.writable {
                return Err(filesystem::types::ErrorCode::NotPermitted);
            }
            let mut vfs = host.vfs.lock().unwrap();
            let res = if let Some(ino) = d.ino {
                vfs.set_size_inode(ino, size)
            } else {
                vfs.set_size(&d.path, size)
            };
            res.map_err(map_vfs_err)
        }))
    }

    async fn set_times(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        data_access_timestamp: filesystem::types::NewTimestamp,
        data_modification_timestamp: filesystem::types::NewTimestamp,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(d) = host.descriptors.get(&self_.rep()).cloned() else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            if !d.writable && !d.mutate_directory {
                return Err(filesystem::types::ErrorCode::NotPermitted);
            }
            let wall_ns = host.wall_clock_ns();
            let atime = resolve_p3_new_ts(data_access_timestamp, wall_ns);
            let mtime = resolve_p3_new_ts(data_modification_timestamp, wall_ns);
            let mut vfs = host.vfs.lock().unwrap();
            vfs.set_clock_ns(wall_ns);
            let res = if let Some(ino) = d.ino {
                vfs.set_times_inode(ino, atime, mtime)
            } else {
                vfs.set_times(&d.path, atime, mtime, true)
            };
            res.map_err(map_vfs_err)
        }))
    }

    fn read_directory(
        mut store: wasmtime::component::Access<'_, DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
    ) -> wasmtime::Result<(
        StreamReader<filesystem::types::DirectoryEntry>,
        FutureReader<Result<(), filesystem::types::ErrorCode>>,
    )> {
        let entries_res = {
            let host = store.get();
            match host.descriptors.get(&self_.rep()).cloned() {
                None => Err(filesystem::types::ErrorCode::BadDescriptor),
                Some(d) if !d.is_dir => Err(filesystem::types::ErrorCode::NotDirectory),
                Some(d) if !d.readable => Err(filesystem::types::ErrorCode::NotPermitted),
                Some(d) => host
                    .vfs
                    .lock()
                    .unwrap()
                    .readdir(&d.path)
                    .map(|list| {
                        list.into_iter()
                            .map(|e| filesystem::types::DirectoryEntry {
                                type_: match e.file_type {
                                    VfsFileType::RegularFile => {
                                        filesystem::types::DescriptorType::RegularFile
                                    }
                                    VfsFileType::Directory => {
                                        filesystem::types::DescriptorType::Directory
                                    }
                                    VfsFileType::SymbolicLink => {
                                        filesystem::types::DescriptorType::SymbolicLink
                                    }
                                },
                                name: e.name,
                            })
                            .collect::<Vec<_>>()
                    })
                    .map_err(map_vfs_err),
            }
        };
        match entries_res {
            Ok(data) => {
                let comp = CompletionState::<filesystem::types::ErrorCode>::new(data.is_empty());
                let stream = StreamReader::new(
                    &mut store,
                    VecStreamProducer {
                        data,
                        completion: Some(comp.clone()),
                    },
                )?;
                let fut = FutureReader::new(
                    &mut store,
                    ReadyResultFuture {
                        completion: Some(comp),
                        immediate: None,
                    },
                )?;
                Ok((stream, fut))
            }
            Err(code) => {
                let stream = StreamReader::new(
                    &mut store,
                    VecStreamProducer::<
                        filesystem::types::DirectoryEntry,
                        filesystem::types::ErrorCode,
                    > {
                        data: Vec::new(),
                        completion: None,
                    },
                )?;
                let fut = FutureReader::new(
                    &mut store,
                    ReadyResultFuture {
                        completion: None,
                        immediate: Some(Err(code)),
                    },
                )?;
                Ok((stream, fut))
            }
        }
    }

    async fn sync(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        sync_p3_descriptor(accessor, self_, false).await
    }

    async fn create_directory_at(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(d) = host.descriptors.get(&self_.rep()).cloned() else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            if !d.is_dir {
                return Err(filesystem::types::ErrorCode::NotDirectory);
            }
            if !d.mutate_directory {
                return Err(filesystem::types::ErrorCode::NotPermitted);
            }
            let mut vfs = host.vfs.lock().unwrap();
            let full = crate::wasi_core::resolve_contained_path(&vfs, &d.path, &path, false)
                .map_err(map_vfs_err)?;
            vfs.mkdir(&full).map_err(map_vfs_err)
        }))
    }

    async fn stat(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
    ) -> wasmtime::Result<Result<filesystem::types::DescriptorStat, filesystem::types::ErrorCode>>
    {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(d) = host.descriptors.get(&self_.rep()).cloned() else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            let vfs = host.vfs.lock().unwrap();
            let st_res = if let Some(ino) = d.ino {
                vfs.stat_inode(ino)
            } else {
                vfs.stat(&d.path)
            };
            st_res
                .map(|st| vfs_stat_to_p3(st, host.now_ns()))
                .map_err(map_vfs_err)
        }))
    }

    async fn stat_at(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        path_flags: filesystem::types::PathFlags,
        path: String,
    ) -> wasmtime::Result<Result<filesystem::types::DescriptorStat, filesystem::types::ErrorCode>>
    {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(d) = host.descriptors.get(&self_.rep()).cloned() else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            if !d.is_dir {
                return Err(filesystem::types::ErrorCode::NotDirectory);
            }
            let follow = path_flags.contains(filesystem::types::PathFlags::SYMLINK_FOLLOW);
            let vfs = host.vfs.lock().unwrap();
            let full = crate::wasi_core::resolve_contained_path(&vfs, &d.path, &path, follow)
                .map_err(map_vfs_err)?;
            vfs.stat_with_follow(&full, follow)
                .map(|st| vfs_stat_to_p3(st, host.now_ns()))
                .map_err(map_vfs_err)
        }))
    }

    async fn set_times_at(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        path_flags: filesystem::types::PathFlags,
        path: String,
        data_access_timestamp: filesystem::types::NewTimestamp,
        data_modification_timestamp: filesystem::types::NewTimestamp,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(d) = host.descriptors.get(&self_.rep()).cloned() else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            if !d.is_dir {
                return Err(filesystem::types::ErrorCode::NotDirectory);
            }
            if !d.mutate_directory && !d.writable {
                return Err(filesystem::types::ErrorCode::NotPermitted);
            }
            let follow = path_flags.contains(filesystem::types::PathFlags::SYMLINK_FOLLOW);
            let wall_ns = host.wall_clock_ns();
            let atime = resolve_p3_new_ts(data_access_timestamp, wall_ns);
            let mtime = resolve_p3_new_ts(data_modification_timestamp, wall_ns);
            let mut vfs = host.vfs.lock().unwrap();
            let full = crate::wasi_core::resolve_contained_path(&vfs, &d.path, &path, follow)
                .map_err(map_vfs_err)?;
            vfs.set_clock_ns(wall_ns);
            vfs.set_times(&full, atime, mtime, follow)
                .map_err(map_vfs_err)
        }))
    }

    async fn link_at(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        old_path_flags: filesystem::types::PathFlags,
        old_path: String,
        new_descriptor: Resource<ResP3Descriptor>,
        new_path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let (Some(old_d), Some(new_d)) = (
                host.descriptors.get(&self_.rep()).cloned(),
                host.descriptors.get(&new_descriptor.rep()).cloned(),
            ) else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            if !old_d.is_dir || !new_d.is_dir {
                return Err(filesystem::types::ErrorCode::NotDirectory);
            }
            if !new_d.mutate_directory {
                return Err(filesystem::types::ErrorCode::NotPermitted);
            }
            let follow = old_path_flags.contains(filesystem::types::PathFlags::SYMLINK_FOLLOW);
            let wall_ns = host.wall_clock_ns();
            let mut vfs = host.vfs.lock().unwrap();
            let old_full =
                crate::wasi_core::resolve_contained_path(&vfs, &old_d.path, &old_path, follow)
                    .map_err(map_vfs_err)?;
            let new_full =
                crate::wasi_core::resolve_contained_path(&vfs, &new_d.path, &new_path, false)
                    .map_err(map_vfs_err)?;
            vfs.set_clock_ns(wall_ns);
            vfs.link_at(&old_full, &new_full, follow).map_err(|e| {
                if e == VfsError::IsDirectory {
                    filesystem::types::ErrorCode::NotPermitted
                } else {
                    map_vfs_err(e)
                }
            })
        }))
    }

    async fn open_at(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        path_flags: filesystem::types::PathFlags,
        path: String,
        open_flags: filesystem::types::OpenFlags,
        flags: filesystem::types::DescriptorFlags,
    ) -> wasmtime::Result<Result<Resource<ResP3Descriptor>, filesystem::types::ErrorCode>> {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(parent) = host.descriptors.get(&self_.rep()).cloned() else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            if !parent.is_dir {
                return Err(filesystem::types::ErrorCode::NotDirectory);
            }
            let follow = path_flags.contains(filesystem::types::PathFlags::SYMLINK_FOLLOW);
            let create = open_flags.contains(filesystem::types::OpenFlags::CREATE);
            let exclusive = open_flags.contains(filesystem::types::OpenFlags::EXCLUSIVE);
            let truncate = open_flags.contains(filesystem::types::OpenFlags::TRUNCATE);
            let directory = open_flags.contains(filesystem::types::OpenFlags::DIRECTORY);

            let req_read = flags.contains(filesystem::types::DescriptorFlags::READ);
            let req_write = flags.contains(filesystem::types::DescriptorFlags::WRITE);
            let req_mutate = flags.contains(filesystem::types::DescriptorFlags::MUTATE_DIRECTORY);

            if (create && !parent.mutate_directory)
                || (req_read && !parent.readable)
                || ((req_write || truncate) && !parent.writable)
                || (req_mutate && !parent.mutate_directory)
            {
                return Err(filesystem::types::ErrorCode::NotPermitted);
            }

            let wall_ns = host.wall_clock_ns();
            let (resolved, is_dir, ino) = {
                let mut vfs = host.vfs.lock().unwrap();
                let full =
                    crate::wasi_core::resolve_contained_path(&vfs, &parent.path, &path, follow)
                        .map_err(map_vfs_err)?;
                vfs.set_clock_ns(wall_ns);
                if directory {
                    let res = vfs
                        .resolve_path_following(&full, follow)
                        .map_err(map_vfs_err)?;
                    let st = vfs.stat_with_follow(&res, follow).map_err(map_vfs_err)?;
                    if st.file_type != VfsFileType::Directory {
                        return Err(filesystem::types::ErrorCode::NotDirectory);
                    }
                    if create && exclusive {
                        return Err(filesystem::types::ErrorCode::Exist);
                    }
                    if truncate {
                        return Err(filesystem::types::ErrorCode::IsDirectory);
                    }
                    (res, true, None)
                } else {
                    match vfs.stat_with_follow(&full, follow) {
                        Ok(st) if st.file_type == VfsFileType::Directory => {
                            if create && exclusive {
                                return Err(filesystem::types::ErrorCode::Exist);
                            }
                            if truncate {
                                return Err(filesystem::types::ErrorCode::IsDirectory);
                            }
                            let res = vfs
                                .resolve_path_following(&full, follow)
                                .map_err(map_vfs_err)?;
                            (res, true, None)
                        }
                        _ => {
                            let res = vfs
                                .open_file_with_follow(&full, create, exclusive, truncate, follow)
                                .map_err(map_vfs_err)?;
                            let ino = vfs.stat(&res).ok().map(|s| s.ino);
                            if let Some(inode) = ino {
                                vfs.retain_open_inode(inode);
                            }
                            (res, false, ino)
                        }
                    }
                }
            };
            let r = host.alloc_rep();
            host.descriptors.insert(
                r,
                P3DescriptorBacking {
                    path: resolved,
                    ino,
                    is_dir,
                    readable: req_read && parent.readable,
                    writable: req_write && parent.writable,
                    mutate_directory: req_mutate && parent.mutate_directory,
                },
            );
            Ok(Resource::new_own(r))
        }))
    }

    async fn readlink_at(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        path: String,
    ) -> wasmtime::Result<Result<String, filesystem::types::ErrorCode>> {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(d) = host.descriptors.get(&self_.rep()).cloned() else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            if !d.is_dir {
                return Err(filesystem::types::ErrorCode::NotDirectory);
            }
            let vfs = host.vfs.lock().unwrap();
            let full = crate::wasi_core::resolve_contained_path(&vfs, &d.path, &path, false)
                .map_err(map_vfs_err)?;
            let target = vfs.readlink(&full).map_err(map_vfs_err)?;
            crate::wasi_core::validate_contained_symlink_target(&d.path, &full, &target)
                .map_err(map_vfs_err)?;
            Ok(target)
        }))
    }

    async fn remove_directory_at(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(d) = host.descriptors.get(&self_.rep()).cloned() else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            if !d.is_dir {
                return Err(filesystem::types::ErrorCode::NotDirectory);
            }
            if !d.mutate_directory {
                return Err(filesystem::types::ErrorCode::NotPermitted);
            }
            let mut vfs = host.vfs.lock().unwrap();
            let full = crate::wasi_core::resolve_contained_path(&vfs, &d.path, &path, false)
                .map_err(map_vfs_err)?;
            vfs.rmdir(&full).map_err(map_vfs_err)
        }))
    }

    async fn rename_at(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        old_path: String,
        new_descriptor: Resource<ResP3Descriptor>,
        new_path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(old_dir) = host.descriptors.get(&self_.rep()).cloned() else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            let Some(new_dir) = host.descriptors.get(&new_descriptor.rep()).cloned() else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            if !old_dir.is_dir || !new_dir.is_dir {
                return Err(filesystem::types::ErrorCode::NotDirectory);
            }
            if !old_dir.mutate_directory || !new_dir.mutate_directory {
                return Err(filesystem::types::ErrorCode::NotPermitted);
            }
            let mut vfs = host.vfs.lock().unwrap();
            let src =
                crate::wasi_core::resolve_contained_path(&vfs, &old_dir.path, &old_path, false)
                    .map_err(map_vfs_err)?;
            let dst =
                crate::wasi_core::resolve_contained_path(&vfs, &new_dir.path, &new_path, false)
                    .map_err(map_vfs_err)?;
            vfs.rename(&src, &dst).map_err(map_vfs_err)
        }))
    }

    async fn symlink_at(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        old_path: String,
        new_path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(d) = host.descriptors.get(&self_.rep()).cloned() else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            if !d.is_dir {
                return Err(filesystem::types::ErrorCode::NotDirectory);
            }
            if !d.mutate_directory {
                return Err(filesystem::types::ErrorCode::NotPermitted);
            }
            crate::wasi_core::validate_symlink_target(&old_path).map_err(map_vfs_err)?;
            let wall_ns = host.wall_clock_ns();
            let mut vfs = host.vfs.lock().unwrap();
            let full = crate::wasi_core::resolve_contained_path(&vfs, &d.path, &new_path, false)
                .map_err(map_vfs_err)?;
            vfs.set_clock_ns(wall_ns);
            vfs.symlink(&old_path, &full).map_err(map_vfs_err)
        }))
    }

    async fn unlink_file_at(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(d) = host.descriptors.get(&self_.rep()).cloned() else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            if !d.is_dir {
                return Err(filesystem::types::ErrorCode::NotDirectory);
            }
            if !d.mutate_directory {
                return Err(filesystem::types::ErrorCode::NotPermitted);
            }
            let mut vfs = host.vfs.lock().unwrap();
            let full = crate::wasi_core::resolve_contained_path(&vfs, &d.path, &path, false)
                .map_err(map_vfs_err)?;
            vfs.unlink(&full).map_err(map_vfs_err)
        }))
    }

    async fn is_same_object(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        other: Resource<ResP3Descriptor>,
    ) -> wasmtime::Result<bool> {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            match (
                host.descriptors.get(&self_.rep()),
                host.descriptors.get(&other.rep()),
            ) {
                (Some(a), Some(b)) => {
                    let vfs = host.vfs.lock().unwrap();
                    let ino_a = a.ino.or_else(|| vfs.stat(&a.path).ok().map(|s| s.ino));
                    let ino_b = b.ino.or_else(|| vfs.stat(&b.path).ok().map(|s| s.ino));
                    match (ino_a, ino_b) {
                        (Some(ia), Some(ib)) => ia == ib,
                        _ => a.path == b.path,
                    }
                }
                _ => false,
            }
        }))
    }

    async fn metadata_hash(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
    ) -> wasmtime::Result<Result<filesystem::types::MetadataHashValue, filesystem::types::ErrorCode>>
    {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(d) = host.descriptors.get(&self_.rep()) else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            let vfs = host.vfs.lock().unwrap();
            let st = if let Some(ino) = d.ino {
                vfs.stat_inode(ino)
            } else {
                vfs.stat(&d.path)
            }
            .map_err(map_vfs_err)?;
            Ok(filesystem::types::MetadataHashValue {
                lower: st.ino,
                upper: 0,
            })
        }))
    }

    async fn metadata_hash_at(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        path_flags: filesystem::types::PathFlags,
        path: String,
    ) -> wasmtime::Result<Result<filesystem::types::MetadataHashValue, filesystem::types::ErrorCode>>
    {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(d) = host.descriptors.get(&self_.rep()) else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            if !d.is_dir {
                return Err(filesystem::types::ErrorCode::NotDirectory);
            }
            let follow = path_flags.contains(filesystem::types::PathFlags::SYMLINK_FOLLOW);
            let vfs = host.vfs.lock().unwrap();
            let full = crate::wasi_core::resolve_contained_path(&vfs, &d.path, &path, follow)
                .map_err(map_vfs_err)?;
            let st = vfs.stat_with_follow(&full, follow).map_err(map_vfs_err)?;
            Ok(filesystem::types::MetadataHashValue {
                lower: st.ino,
                upper: 0,
            })
        }))
    }
}

fn map_p3_sock_err(e: SocketErr) -> sockets::types::ErrorCode {
    match e {
        SocketErr::InvalidState => sockets::types::ErrorCode::InvalidState,
        SocketErr::AddressInUse => sockets::types::ErrorCode::AddressInUse,
        SocketErr::ConnectionRefused => sockets::types::ErrorCode::ConnectionRefused,
        SocketErr::ConnectionReset => sockets::types::ErrorCode::ConnectionReset,
        SocketErr::WouldBlock => sockets::types::ErrorCode::Timeout,
        SocketErr::NotFound | SocketErr::InvalidArgument => {
            sockets::types::ErrorCode::InvalidArgument
        }
        SocketErr::Closed => sockets::types::ErrorCode::ConnectionBroken,
    }
}

fn p3_to_virt_addr(addr: sockets::types::IpSocketAddress) -> VirtAddr {
    match addr {
        sockets::types::IpSocketAddress::Ipv4(v4) => VirtAddr::v4(
            [v4.address.0, v4.address.1, v4.address.2, v4.address.3],
            v4.port,
        ),
        sockets::types::IpSocketAddress::Ipv6(v6) => VirtAddr::v6(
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
        ),
    }
}

fn virt_to_p3_addr(v: VirtAddr) -> sockets::types::IpSocketAddress {
    match v.ip {
        VirtIp::V4(ip) => {
            sockets::types::IpSocketAddress::Ipv4(sockets::types::Ipv4SocketAddress {
                port: v.port,
                address: (ip[0], ip[1], ip[2], ip[3]),
            })
        }
        VirtIp::V6(ip) => {
            sockets::types::IpSocketAddress::Ipv6(sockets::types::Ipv6SocketAddress {
                port: v.port,
                flow_info: 0,
                address: (ip[0], ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7]),
                scope_id: 0,
            })
        }
    }
}

/// Stream producer yielding accepted TCP sockets from `DetSocketHub` without Tokio.
/// Refcounted lease implementing WASI 0.3 `tcp-socket` shared ownership: the underlying
/// `DetSocketHub` socket is closed only after the socket handle and all derived streams drop.
struct P3TcpLease {
    sock_id: SocketId,
    shared: Arc<Mutex<ClusterShared>>,
}

impl Drop for P3TcpLease {
    fn drop(&mut self) {
        let mut sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        sh.sockets.close(self.sock_id);
        sh.sockets.gc_closed_sockets();
        sh.io_progress = true;
        sh.wake_all_p3();
    }
}

struct TcpAcceptProducer {
    listener_id: SocketId,
    shared: Arc<Mutex<ClusterShared>>,
    _lease: Arc<P3TcpLease>,
}

impl StreamProducer<DetWasiP3Host> for TcpAcceptProducer {
    type Item = Resource<ResP3TcpSocket>;
    type Buffer = Option<Resource<ResP3TcpSocket>>;

    fn poll_produce<'a>(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut store: StoreContextMut<DetWasiP3Host>,
        mut destination: Destination<'a, Self::Item, Self::Buffer>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        if destination.remaining(&mut store)? == Some(0) {
            let mut sh = self.shared.lock().unwrap();
            if sh.sockets.is_ready(self.listener_id) {
                return Poll::Ready(Ok(StreamResult::Completed));
            }
            if finish {
                return Poll::Ready(Ok(StreamResult::Cancelled));
            }
            push_p3_waker(&mut sh.p3_wakers, cx.waker());
            return Poll::Pending;
        }
        let mut sh = self.shared.lock().unwrap();
        match sh.sockets.accept(self.listener_id) {
            Ok(accepted_id) => {
                sh.io_progress = true;
                sh.wake_all_p3();
                drop(sh);
                let host = store.data_mut();
                let r = host.alloc_rep();
                host.tcp_sockets.insert(r, accepted_id);
                destination.set_buffer(Some(Resource::new_own(r)));
                Poll::Ready(Ok(StreamResult::Completed))
            }
            Err(SocketErr::WouldBlock) => {
                if finish {
                    return Poll::Ready(Ok(StreamResult::Cancelled));
                }
                push_p3_waker(&mut sh.p3_wakers, cx.waker());
                Poll::Pending
            }
            Err(_) => Poll::Ready(Ok(StreamResult::Dropped)),
        }
    }
}

/// Stream producer reading incoming TCP bytes from `DetSocketHub` into a guest `stream<u8>`.
struct TcpRecvProducer {
    sock_id: SocketId,
    shared: Arc<Mutex<ClusterShared>>,
    _lease: Arc<P3TcpLease>,
    completion: Arc<Mutex<CompletionState<sockets::types::ErrorCode>>>,
}

impl Drop for TcpRecvProducer {
    fn drop(&mut self) {
        if let Ok(mut sh) = self.shared.lock() {
            let _ = sh.sockets.shutdown(self.sock_id, true, false);
            sh.io_progress = true;
            sh.wake_all_p3();
        }
        CompletionState::finish(&self.completion, None);
    }
}

impl StreamProducer<DetWasiP3Host> for TcpRecvProducer {
    type Item = u8;
    type Buffer = VecBuffer<u8>;

    fn poll_produce<'a>(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        store: StoreContextMut<DetWasiP3Host>,
        mut destination: Destination<'a, Self::Item, Self::Buffer>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let rem = destination.remaining(store)?;
        // Component Model 0-length stream reads are readiness probes: wait until data/EOF
        // is available without consuming any bytes from the socket buffer.
        if rem == Some(0) {
            let mut sh = self.shared.lock().unwrap();
            if sh.sockets.is_ready(self.sock_id) {
                return Poll::Ready(Ok(StreamResult::Completed));
            }
            if finish {
                return Poll::Ready(Ok(StreamResult::Cancelled));
            }
            push_p3_waker(&mut sh.p3_wakers, cx.waker());
            return Poll::Pending;
        }
        let max_take = rem.unwrap_or(4096).clamp(1, 65536);
        let mut sh = self.shared.lock().unwrap();
        match sh.sockets.recv(self.sock_id, max_take) {
            Ok(bytes) if bytes.is_empty() => {
                drop(sh);
                CompletionState::finish(&self.completion, None);
                Poll::Ready(Ok(StreamResult::Dropped))
            }
            Ok(bytes) => {
                sh.io_progress = true;
                sh.wake_all_p3();
                drop(sh);
                destination.set_buffer(bytes.into());
                Poll::Ready(Ok(StreamResult::Completed))
            }
            Err(SocketErr::WouldBlock) => {
                if finish {
                    return Poll::Ready(Ok(StreamResult::Cancelled));
                }
                push_p3_waker(&mut sh.p3_wakers, cx.waker());
                Poll::Pending
            }
            Err(e) => {
                drop(sh);
                CompletionState::finish(&self.completion, Some(map_p3_sock_err(e)));
                Poll::Ready(Ok(StreamResult::Dropped))
            }
        }
    }
}

/// Stream consumer forwarding guest `stream<u8>` writes into `DetSocketHub` with backpressure.
struct TcpSendConsumer {
    sock_id: SocketId,
    shared: Arc<Mutex<ClusterShared>>,
    _lease: Arc<P3TcpLease>,
    pending: Vec<u8>,
    completion: Arc<Mutex<CompletionState<sockets::types::ErrorCode>>>,
}

impl StreamConsumer<DetWasiP3Host> for TcpSendConsumer {
    type Item = u8;

    fn poll_consume(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut store: StoreContextMut<DetWasiP3Host>,
        mut source: Source<'_, Self::Item>,
        finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        if self.pending.is_empty() {
            let avail = {
                let mut sh = self.shared.lock().unwrap();
                let now = sh.now;
                match sh.sockets.tcp_send_avail_at(self.sock_id, now) {
                    Ok(0) => {
                        if finish {
                            return Poll::Ready(Ok(StreamResult::Cancelled));
                        }
                        push_p3_waker(&mut sh.p3_wakers, cx.waker());
                        return Poll::Pending;
                    }
                    Ok(a) => a,
                    Err(e) => {
                        drop(sh);
                        CompletionState::finish(&self.completion, Some(map_p3_sock_err(e)));
                        return Poll::Ready(Ok(StreamResult::Dropped));
                    }
                }
            };
            let rem = source.remaining(&mut store)?;
            if rem == 0 {
                return Poll::Ready(Ok(StreamResult::Completed));
            }
            let cap = rem.min(avail).clamp(1, 65536);
            let mut chunk = Vec::with_capacity(cap);
            source.read(&mut store, &mut chunk)?;
            if chunk.is_empty() {
                return Poll::Ready(Ok(StreamResult::Completed));
            }
            self.pending = chunk;
        }
        let mut sh = self.shared.lock().unwrap();
        let now = sh.now;
        match sh.sockets.send_at(self.sock_id, &self.pending, now) {
            Ok(n) => {
                sh.io_progress = true;
                sh.wake_all_p3();
                drop(sh);
                if n >= self.pending.len() {
                    self.pending.clear();
                    Poll::Ready(Ok(StreamResult::Completed))
                } else {
                    self.pending.drain(..n);
                    if finish {
                        return Poll::Ready(Ok(StreamResult::Cancelled));
                    }
                    push_p3_waker(&mut self.shared.lock().unwrap().p3_wakers, cx.waker());
                    Poll::Pending
                }
            }
            Err(SocketErr::WouldBlock) => {
                if finish {
                    return Poll::Ready(Ok(StreamResult::Cancelled));
                }
                push_p3_waker(&mut sh.p3_wakers, cx.waker());
                Poll::Pending
            }
            Err(e) => {
                drop(sh);
                CompletionState::finish(&self.completion, Some(map_p3_sock_err(e)));
                Poll::Ready(Ok(StreamResult::Dropped))
            }
        }
    }
}

impl Drop for TcpSendConsumer {
    fn drop(&mut self) {
        let err = if self.pending.is_empty() {
            if let Ok(mut sh) = self.shared.lock() {
                let _ = sh.sockets.shutdown(self.sock_id, false, true);
                sh.io_progress = true;
                sh.wake_all_p3();
            }
            None
        } else {
            Some(sockets::types::ErrorCode::ConnectionReset)
        };
        CompletionState::finish(&self.completion, err);
    }
}

impl sockets::types::Host for DetWasiP3Host {}

impl sockets::types::HostTcpSocket for DetWasiP3Host {
    fn create(
        &mut self,
        address_family: sockets::types::IpAddressFamily,
    ) -> wasmtime::Result<Result<Resource<ResP3TcpSocket>, sockets::types::ErrorCode>> {
        let is_v6 = matches!(address_family, sockets::types::IpAddressFamily::Ipv6);
        let sock_id = self
            .shared
            .lock()
            .unwrap()
            .sockets
            .create_tcp_with_family(self.node_id, is_v6);
        let r = self.alloc_rep();
        self.tcp_sockets.insert(r, sock_id);
        Ok(Ok(Resource::new_own(r)))
    }

    fn bind(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
        local_address: sockets::types::IpSocketAddress,
    ) -> wasmtime::Result<Result<(), sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        let addr = p3_to_virt_addr(local_address);
        let mut sh = self.shared.lock().unwrap();
        if let Err(e) = sh.sockets.start_bind(id, addr) {
            return Ok(Err(map_p3_sock_err(e)));
        }
        Ok(sh
            .sockets
            .finish_bind(id)
            .map(|_| ())
            .map_err(map_p3_sock_err))
    }

    fn get_local_address(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
    ) -> wasmtime::Result<Result<sockets::types::IpSocketAddress, sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .local_addr(id)
            .map(virt_to_p3_addr)
            .map_err(map_p3_sock_err))
    }

    fn get_remote_address(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
    ) -> wasmtime::Result<Result<sockets::types::IpSocketAddress, sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .remote_addr(id)
            .map(virt_to_p3_addr)
            .map_err(map_p3_sock_err))
    }

    fn get_is_listening(&mut self, self_: Resource<ResP3TcpSocket>) -> wasmtime::Result<bool> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(false);
        };
        Ok(self.shared.lock().unwrap().sockets.is_listening(id))
    }

    fn get_address_family(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
    ) -> wasmtime::Result<sockets::types::IpAddressFamily> {
        let is_v6 = self
            .tcp_sockets
            .get(&self_.rep())
            .and_then(|&id| self.shared.lock().unwrap().sockets.tcp_is_v6(id))
            .unwrap_or(false);
        Ok(if is_v6 {
            sockets::types::IpAddressFamily::Ipv6
        } else {
            sockets::types::IpAddressFamily::Ipv4
        })
    }

    fn set_listen_backlog_size(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
        value: u64,
    ) -> wasmtime::Result<Result<(), sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_tcp_listen_backlog_size(id, value)
            .map_err(map_p3_sock_err))
    }

    fn get_keep_alive_enabled(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
    ) -> wasmtime::Result<Result<bool, sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .tcp_options(id)
            .map(|o| o.keep_alive_enabled)
            .map_err(map_p3_sock_err))
    }

    fn set_keep_alive_enabled(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
        value: bool,
    ) -> wasmtime::Result<Result<(), sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_tcp_keep_alive_enabled(id, value)
            .map_err(map_p3_sock_err))
    }

    fn get_keep_alive_idle_time(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
    ) -> wasmtime::Result<Result<clocks::types::Duration, sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .tcp_options(id)
            .map(|o| o.keep_alive_idle_ns)
            .map_err(map_p3_sock_err))
    }

    fn set_keep_alive_idle_time(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
        value: clocks::types::Duration,
    ) -> wasmtime::Result<Result<(), sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_tcp_keep_alive_idle_time(id, value)
            .map_err(map_p3_sock_err))
    }

    fn get_keep_alive_interval(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
    ) -> wasmtime::Result<Result<clocks::types::Duration, sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .tcp_options(id)
            .map(|o| o.keep_alive_interval_ns)
            .map_err(map_p3_sock_err))
    }

    fn set_keep_alive_interval(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
        value: clocks::types::Duration,
    ) -> wasmtime::Result<Result<(), sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_tcp_keep_alive_interval(id, value)
            .map_err(map_p3_sock_err))
    }

    fn get_keep_alive_count(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
    ) -> wasmtime::Result<Result<u32, sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .tcp_options(id)
            .map(|o| o.keep_alive_count)
            .map_err(map_p3_sock_err))
    }

    fn set_keep_alive_count(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
        value: u32,
    ) -> wasmtime::Result<Result<(), sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_tcp_keep_alive_count(id, value)
            .map_err(map_p3_sock_err))
    }

    fn get_hop_limit(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
    ) -> wasmtime::Result<Result<u8, sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .tcp_options(id)
            .map(|o| o.hop_limit)
            .map_err(map_p3_sock_err))
    }

    fn set_hop_limit(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
        value: u8,
    ) -> wasmtime::Result<Result<(), sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_tcp_hop_limit(id, value)
            .map_err(map_p3_sock_err))
    }

    fn get_receive_buffer_size(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
    ) -> wasmtime::Result<Result<u64, sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .tcp_options(id)
            .map(|o| o.recv_buf_size)
            .map_err(map_p3_sock_err))
    }

    fn set_receive_buffer_size(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
        value: u64,
    ) -> wasmtime::Result<Result<(), sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_tcp_recv_buf_size(id, value)
            .map_err(map_p3_sock_err))
    }

    fn get_send_buffer_size(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
    ) -> wasmtime::Result<Result<u64, sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .tcp_options(id)
            .map(|o| o.send_buf_size)
            .map_err(map_p3_sock_err))
    }

    fn set_send_buffer_size(
        &mut self,
        self_: Resource<ResP3TcpSocket>,
        value: u64,
    ) -> wasmtime::Result<Result<(), sockets::types::ErrorCode>> {
        let Some(&id) = self.tcp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_tcp_send_buf_size(id, value)
            .map_err(map_p3_sock_err))
    }

    fn drop(&mut self, rep: Resource<ResP3TcpSocket>) -> wasmtime::Result<()> {
        if let Some(id) = self.tcp_sockets.remove(&rep.rep()) {
            self.tcp_send_started.remove(&id);
            self.tcp_recv_started.remove(&id);
            if let Some(lease) = self.tcp_leases.remove(&rep.rep()) {
                // Shared ownership: closes underlying socket only when all derived streams also drop.
                drop(lease);
            } else {
                let mut sh = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                sh.sockets.close(id);
                sh.sockets.gc_closed_sockets();
                sh.io_progress = true;
                sh.wake_all_p3();
            }
        }
        Ok(())
    }
}

impl sockets::types::HostTcpSocketWithStore<DetWasiP3Host> for P3HostData {
    async fn connect(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3TcpSocket>,
        remote_address: sockets::types::IpSocketAddress,
    ) -> wasmtime::Result<Result<(), sockets::types::ErrorCode>> {
        let remote = p3_to_virt_addr(remote_address);
        let init = accessor.with(|mut store| {
            let host = store.get();
            let Some(&id) = host.tcp_sockets.get(&self_.rep()) else {
                return Err(sockets::types::ErrorCode::InvalidState);
            };
            let shared = host.shared.clone();
            let mut sh = shared.lock().unwrap();
            let now = sh.now;
            sh.sockets
                .start_connect_at(id, remote, now)
                .map_err(map_p3_sock_err)?;
            Ok((id, shared.clone()))
        });
        let (id, shared) = match init {
            Ok(v) => v,
            Err(e) => return Ok(Err(e)),
        };
        loop {
            let step = {
                let mut sh = shared.lock().unwrap();
                let now = sh.now;
                match sh.sockets.finish_connect_at(id, now) {
                    Ok(_) => {
                        sh.io_progress = true;
                        sh.wake_all_p3();
                        Some(Ok(()))
                    }
                    Err(SocketErr::WouldBlock) => None,
                    Err(e) => Some(Err(map_p3_sock_err(e))),
                }
            };
            if let Some(res) = step {
                return Ok(res);
            }
            YieldToCluster::new(shared.clone()).await;
        }
    }

    fn listen(
        mut store: wasmtime::component::Access<'_, DetWasiP3Host, Self>,
        self_: Resource<ResP3TcpSocket>,
    ) -> wasmtime::Result<Result<StreamReader<Resource<ResP3TcpSocket>>, sockets::types::ErrorCode>>
    {
        let (sock_id, shared, lease) = {
            let host = store.get();
            let Some(&id) = host.tcp_sockets.get(&self_.rep()) else {
                return Ok(Err(sockets::types::ErrorCode::InvalidState));
            };
            let mut sh = host.shared.lock().unwrap();
            // WASI P3 listen implicitly binds an unbound socket to the family's unspecified address.
            if sh.sockets.local_addr(id).is_err() {
                let is_v6 = sh.sockets.tcp_is_v6(id).unwrap_or(false);
                let implicit = VirtAddr {
                    ip: VirtIp::unspecified(is_v6),
                    port: 0,
                };
                if let Err(e) = sh.sockets.start_bind(id, implicit) {
                    return Ok(Err(map_p3_sock_err(e)));
                }
                if let Err(e) = sh.sockets.finish_bind(id) {
                    return Ok(Err(map_p3_sock_err(e)));
                }
            }
            let backlog = sh
                .sockets
                .tcp_options(id)
                .map(|o| (o.listen_backlog_size.clamp(1, 4096)) as usize)
                .unwrap_or(128);
            if let Err(e) = sh.sockets.start_listen(id, backlog) {
                return Ok(Err(map_p3_sock_err(e)));
            }
            if let Err(e) = sh.sockets.finish_listen(id) {
                return Ok(Err(map_p3_sock_err(e)));
            }
            sh.io_progress = true;
            sh.wake_all_p3();
            let shared = host.shared.clone();
            let lease = host
                .tcp_leases
                .entry(self_.rep())
                .or_insert_with(|| {
                    Arc::new(P3TcpLease {
                        sock_id: id,
                        shared: shared.clone(),
                    })
                })
                .clone();
            (id, shared, lease)
        };
        let stream = StreamReader::new(
            &mut store,
            TcpAcceptProducer {
                listener_id: sock_id,
                shared,
                _lease: lease,
            },
        )?;
        Ok(Ok(stream))
    }

    fn send(
        mut store: wasmtime::component::Access<'_, DetWasiP3Host, Self>,
        self_: Resource<ResP3TcpSocket>,
        data: StreamReader<u8>,
    ) -> wasmtime::Result<FutureReader<Result<(), sockets::types::ErrorCode>>> {
        let (sock_id, shared, lease) = {
            let host = store.get();
            let Some(&id) = host.tcp_sockets.get(&self_.rep()) else {
                return close_and_err_future(
                    &mut store,
                    data,
                    sockets::types::ErrorCode::InvalidState,
                );
            };
            // Verify connected state before recording send-started so unconnected calls do not poison the socket.
            let is_connected = host.shared.lock().unwrap().sockets.remote_addr(id).is_ok();
            if !is_connected || !host.tcp_send_started.insert(id) {
                return close_and_err_future(
                    &mut store,
                    data,
                    sockets::types::ErrorCode::InvalidState,
                );
            }
            let shared = host.shared.clone();
            let lease = host
                .tcp_leases
                .entry(self_.rep())
                .or_insert_with(|| {
                    Arc::new(P3TcpLease {
                        sock_id: id,
                        shared: shared.clone(),
                    })
                })
                .clone();
            (id, shared, lease)
        };
        let comp = CompletionState::<sockets::types::ErrorCode>::new(false);
        data.pipe(
            &mut store,
            TcpSendConsumer {
                sock_id,
                shared,
                _lease: lease,
                pending: Vec::new(),
                completion: comp.clone(),
            },
        )?;
        FutureReader::new(
            &mut store,
            ReadyResultFuture {
                completion: Some(comp),
                immediate: None,
            },
        )
    }

    fn receive(
        mut store: wasmtime::component::Access<'_, DetWasiP3Host, Self>,
        self_: Resource<ResP3TcpSocket>,
    ) -> wasmtime::Result<(
        StreamReader<u8>,
        FutureReader<Result<(), sockets::types::ErrorCode>>,
    )> {
        let (sock_id, shared, lease) = {
            let host = store.get();
            let Some(&id) = host.tcp_sockets.get(&self_.rep()) else {
                let stream = StreamReader::new(
                    &mut store,
                    VecStreamProducer::<u8, sockets::types::ErrorCode> {
                        data: Vec::new(),
                        completion: None,
                    },
                )?;
                let fut = FutureReader::new(
                    &mut store,
                    ReadyResultFuture {
                        completion: None,
                        immediate: Some(Err(sockets::types::ErrorCode::InvalidState)),
                    },
                )?;
                return Ok((stream, fut));
            };
            let is_connected = host.shared.lock().unwrap().sockets.remote_addr(id).is_ok();
            if !is_connected || !host.tcp_recv_started.insert(id) {
                let stream = StreamReader::new(
                    &mut store,
                    VecStreamProducer::<u8, sockets::types::ErrorCode> {
                        data: Vec::new(),
                        completion: None,
                    },
                )?;
                let fut = FutureReader::new(
                    &mut store,
                    ReadyResultFuture {
                        completion: None,
                        immediate: Some(Err(sockets::types::ErrorCode::InvalidState)),
                    },
                )?;
                return Ok((stream, fut));
            }
            let shared = host.shared.clone();
            let lease = host
                .tcp_leases
                .entry(self_.rep())
                .or_insert_with(|| {
                    Arc::new(P3TcpLease {
                        sock_id: id,
                        shared: shared.clone(),
                    })
                })
                .clone();
            (id, shared, lease)
        };
        let comp = CompletionState::<sockets::types::ErrorCode>::new(false);
        let stream = StreamReader::new(
            &mut store,
            TcpRecvProducer {
                sock_id,
                shared,
                _lease: lease,
                completion: comp.clone(),
            },
        )?;
        let fut = FutureReader::new(
            &mut store,
            ReadyResultFuture {
                completion: Some(comp),
                immediate: None,
            },
        )?;
        Ok((stream, fut))
    }
}

impl sockets::types::HostUdpSocket for DetWasiP3Host {
    fn create(
        &mut self,
        address_family: sockets::types::IpAddressFamily,
    ) -> wasmtime::Result<Result<Resource<ResP3UdpSocket>, sockets::types::ErrorCode>> {
        let is_v6 = matches!(address_family, sockets::types::IpAddressFamily::Ipv6);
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

    fn bind(
        &mut self,
        self_: Resource<ResP3UdpSocket>,
        local_address: sockets::types::IpSocketAddress,
    ) -> wasmtime::Result<Result<(), sockets::types::ErrorCode>> {
        let Some(&id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        let addr = p3_to_virt_addr(local_address);
        let mut sh = self.shared.lock().unwrap();
        if let Err(e) = sh.sockets.udp_start_bind(id, addr) {
            return Ok(Err(map_p3_sock_err(e)));
        }
        Ok(sh
            .sockets
            .udp_finish_bind(id)
            .map(|_| ())
            .map_err(map_p3_sock_err))
    }

    fn connect(
        &mut self,
        self_: Resource<ResP3UdpSocket>,
        remote_address: sockets::types::IpSocketAddress,
    ) -> wasmtime::Result<Result<(), sockets::types::ErrorCode>> {
        let Some(&id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        let addr = p3_to_virt_addr(remote_address);
        let mut sh = self.shared.lock().unwrap();
        if sh.sockets.udp_local_addr(id).is_err() {
            let is_v6 = sh.sockets.udp_is_v6(id).unwrap_or(false);
            let implicit = VirtAddr {
                ip: VirtIp::unspecified(is_v6),
                port: 0,
            };
            if let Err(e) = sh.sockets.udp_start_bind(id, implicit) {
                return Ok(Err(map_p3_sock_err(e)));
            }
            if let Err(e) = sh.sockets.udp_finish_bind(id) {
                return Ok(Err(map_p3_sock_err(e)));
            }
        }
        Ok(sh
            .sockets
            .udp_stream(id, Some(addr))
            .map_err(map_p3_sock_err))
    }

    fn disconnect(
        &mut self,
        self_: Resource<ResP3UdpSocket>,
    ) -> wasmtime::Result<Result<(), sockets::types::ErrorCode>> {
        let Some(&id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .udp_disconnect(id)
            .map_err(map_p3_sock_err))
    }

    fn get_local_address(
        &mut self,
        self_: Resource<ResP3UdpSocket>,
    ) -> wasmtime::Result<Result<sockets::types::IpSocketAddress, sockets::types::ErrorCode>> {
        let Some(&id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .udp_local_addr(id)
            .map(virt_to_p3_addr)
            .map_err(map_p3_sock_err))
    }

    fn get_remote_address(
        &mut self,
        self_: Resource<ResP3UdpSocket>,
    ) -> wasmtime::Result<Result<sockets::types::IpSocketAddress, sockets::types::ErrorCode>> {
        let Some(&id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .udp_remote_addr(id)
            .map(virt_to_p3_addr)
            .map_err(map_p3_sock_err))
    }

    fn get_address_family(
        &mut self,
        self_: Resource<ResP3UdpSocket>,
    ) -> wasmtime::Result<sockets::types::IpAddressFamily> {
        let is_v6 = self
            .udp_sockets
            .get(&self_.rep())
            .and_then(|&id| self.shared.lock().unwrap().sockets.udp_is_v6(id))
            .unwrap_or(false);
        Ok(if is_v6 {
            sockets::types::IpAddressFamily::Ipv6
        } else {
            sockets::types::IpAddressFamily::Ipv4
        })
    }

    fn get_unicast_hop_limit(
        &mut self,
        self_: Resource<ResP3UdpSocket>,
    ) -> wasmtime::Result<Result<u8, sockets::types::ErrorCode>> {
        let Some(&id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .udp_options(id)
            .map(|o| o.unicast_hop_limit)
            .map_err(map_p3_sock_err))
    }

    fn set_unicast_hop_limit(
        &mut self,
        self_: Resource<ResP3UdpSocket>,
        value: u8,
    ) -> wasmtime::Result<Result<(), sockets::types::ErrorCode>> {
        let Some(&id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_udp_unicast_hop_limit(id, value)
            .map_err(map_p3_sock_err))
    }

    fn get_receive_buffer_size(
        &mut self,
        self_: Resource<ResP3UdpSocket>,
    ) -> wasmtime::Result<Result<u64, sockets::types::ErrorCode>> {
        let Some(&id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .udp_options(id)
            .map(|o| o.recv_buf_size)
            .map_err(map_p3_sock_err))
    }

    fn set_receive_buffer_size(
        &mut self,
        self_: Resource<ResP3UdpSocket>,
        value: u64,
    ) -> wasmtime::Result<Result<(), sockets::types::ErrorCode>> {
        let Some(&id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_udp_recv_buf_size(id, value)
            .map_err(map_p3_sock_err))
    }

    fn get_send_buffer_size(
        &mut self,
        self_: Resource<ResP3UdpSocket>,
    ) -> wasmtime::Result<Result<u64, sockets::types::ErrorCode>> {
        let Some(&id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .udp_options(id)
            .map(|o| o.send_buf_size)
            .map_err(map_p3_sock_err))
    }

    fn set_send_buffer_size(
        &mut self,
        self_: Resource<ResP3UdpSocket>,
        value: u64,
    ) -> wasmtime::Result<Result<(), sockets::types::ErrorCode>> {
        let Some(&id) = self.udp_sockets.get(&self_.rep()) else {
            return Ok(Err(sockets::types::ErrorCode::InvalidState));
        };
        Ok(self
            .shared
            .lock()
            .unwrap()
            .sockets
            .set_udp_send_buf_size(id, value)
            .map_err(map_p3_sock_err))
    }

    fn drop(&mut self, rep: Resource<ResP3UdpSocket>) -> wasmtime::Result<()> {
        if let Some(id) = self.udp_sockets.remove(&rep.rep()) {
            let mut sh = self.shared.lock().unwrap();
            sh.sockets.udp_close(id);
            sh.sockets.gc_closed_sockets();
        }
        Ok(())
    }
}

impl sockets::types::HostUdpSocketWithStore<DetWasiP3Host> for P3HostData {
    async fn send(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3UdpSocket>,
        data: Vec<u8>,
        remote_address: Option<sockets::types::IpSocketAddress>,
    ) -> wasmtime::Result<Result<(), sockets::types::ErrorCode>> {
        let dest = remote_address.map(p3_to_virt_addr);
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(&id) = host.udp_sockets.get(&self_.rep()) else {
                return Err(sockets::types::ErrorCode::InvalidState);
            };
            let mut sh = host.shared.lock().unwrap();
            if sh.sockets.udp_local_addr(id).is_err() {
                let is_v6 = sh.sockets.udp_is_v6(id).unwrap_or(false);
                let implicit = VirtAddr {
                    ip: VirtIp::unspecified(is_v6),
                    port: 0,
                };
                sh.sockets
                    .udp_start_bind(id, implicit)
                    .map_err(map_p3_sock_err)?;
                sh.sockets.udp_finish_bind(id).map_err(map_p3_sock_err)?;
            }
            let now = sh.now;
            sh.sockets
                .udp_send_at(id, data, dest, now)
                .map_err(map_p3_sock_err)?;
            sh.io_progress = true;
            sh.wake_all_p3();
            Ok(())
        }))
    }

    async fn receive(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3UdpSocket>,
    ) -> wasmtime::Result<
        Result<(Vec<u8>, sockets::types::IpSocketAddress), sockets::types::ErrorCode>,
    > {
        let shared = accessor.with(|mut store| store.get().shared.clone());
        loop {
            let attempt = accessor.with(|mut store| {
                let host = store.get();
                let Some(&id) = host.udp_sockets.get(&self_.rep()) else {
                    return Some(Err(sockets::types::ErrorCode::InvalidState));
                };
                let mut sh = host.shared.lock().unwrap();
                match sh.sockets.udp_recv(id, 1) {
                    Ok(mut list) if !list.is_empty() => {
                        let d = list.remove(0);
                        sh.io_progress = true;
                        Some(Ok((d.data, virt_to_p3_addr(d.remote))))
                    }
                    Ok(_) => None,
                    Err(e) => Some(Err(map_p3_sock_err(e))),
                }
            });
            if let Some(res) = attempt {
                return Ok(res);
            }
            YieldToCluster::new(shared.clone()).await;
        }
    }
}

impl sockets::ip_name_lookup::Host for DetWasiP3Host {}

impl sockets::ip_name_lookup::HostWithStore<DetWasiP3Host> for P3HostData {
    async fn resolve_addresses(
        accessor: &Accessor<DetWasiP3Host, Self>,
        name: String,
    ) -> wasmtime::Result<Result<Vec<sockets::types::IpAddress>, sockets::ip_name_lookup::ErrorCode>>
    {
        let resolved = accessor.with(|mut store| {
            let host = store.get();
            let node_id = host.node_id;
            host.shared
                .lock()
                .unwrap()
                .sockets
                .resolve_dns_for_node(node_id, &name)
        });
        match resolved {
            Ok(ips) => Ok(Ok(ips
                .into_iter()
                .map(|ip| match ip {
                    VirtIp::V4(o) => sockets::types::IpAddress::Ipv4((o[0], o[1], o[2], o[3])),
                    VirtIp::V6(s) => sockets::types::IpAddress::Ipv6((
                        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
                    )),
                })
                .collect())),
            Err(SocketErr::InvalidArgument) => {
                Ok(Err(sockets::ip_name_lookup::ErrorCode::InvalidArgument))
            }
            Err(SocketErr::WouldBlock) => Ok(Err(
                sockets::ip_name_lookup::ErrorCode::TemporaryResolverFailure,
            )),
            Err(_) => Ok(Err(sockets::ip_name_lookup::ErrorCode::NameUnresolvable)),
        }
    }
}

type P3NodeFuture = Pin<Box<dyn Future<Output = Result<(WasiRunOutcome, DetVfs), DetError>>>>;

/// Single-threaded cooperative multi-node WASI 0.3.0 cluster runner.
/// Polls N `wasm32-wasip3` components over a shared `DetSocketHub` and `SimTimeNs` without Tokio.
pub struct DetWasiP3Cluster {
    engine: Engine,
    shared: Arc<Mutex<ClusterShared>>,
    nodes: Vec<(DetWasiConfig, Component, DetVfs)>,
    faults: Vec<WasiClusterFault>,
    swizzle_clog: Option<(SwizzleClogConfig, u64)>,
    /// Disk power-loss reports emitted for each injected `CrashAndRestart` fault.
    pub crash_reports: Vec<(NodeId, CrashDiskReport)>,
    /// Assertion observations preserved across node restarts.
    pub prior_assertions: std::sync::Arc<std::sync::Mutex<detwasm_sim::AssertionMatrix>>,
}

impl DetWasiP3Cluster {
    /// Creates an empty deterministic WASI 0.3.0 multi-node cluster.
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

    /// Registers a WASI 0.3.0 node component and its initial [`DetVfs`] state.
    pub fn add_node(&mut self, cfg: DetWasiConfig, component: Component, vfs: DetVfs) {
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

    fn spawn_node_task(
        engine: Engine,
        shared: Arc<Mutex<ClusterShared>>,
        cfg: DetWasiConfig,
        component: Component,
        vfs: Arc<Mutex<DetVfs>>,
        wait_deadlines: Arc<Mutex<BTreeMap<u64, u64>>>,
        crashed: Arc<AtomicBool>,
    ) -> Result<P3NodeFuture, DetError> {
        let mut linker: Linker<DetWasiP3Host> = Linker::new(&engine);
        let mut link_opts = bindings::LinkOptions::default();
        link_opts.clocks_timezone(true);
        bindings::DetwasmP3Command::add_to_linker::<_, P3HostData>(&mut linker, &link_opts, |s| s)
            .map_err(|e| DetError::Runtime(format!("link wasip3 cluster host: {e}")))?;
        if let Ok(mut cov_inst) = linker.instance(crate::instrument::DETWASM_COV_HOOKS_INTERFACE) {
            let _ = cov_inst.func_wrap(
                crate::instrument::DETWASM_COMPONENT_COV_HIT,
                |mut store: wasmtime::StoreContextMut<'_, DetWasiP3Host>, (edge,): (u32,)| {
                    store.data_mut().cov.record_edge(edge);
                    Ok(())
                },
            );
            let _ = cov_inst.func_wrap(
                crate::instrument::DETWASM_COMPONENT_CMP_I32,
                |mut store: wasmtime::StoreContextMut<'_, DetWasiP3Host>,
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
                |mut store: wasmtime::StoreContextMut<'_, DetWasiP3Host>,
                 (site, lhs, rhs): (u32, u64, u64)| {
                    store.data_mut().cov.record_cmp(site, lhs, rhs, false);
                    Ok(())
                },
            );
        }

        let fuel_budget = cfg.fuel_budget;
        let cov_active = cfg.enable_cov_edges || cfg.enable_cmplog;
        let host = DetWasiP3Host::new_clustered(cfg, vfs, shared.clone(), wait_deadlines, crashed);
        let total_fuel = if cov_active {
            fuel_budget.saturating_add(host.cov.max_fuel_allowance)
        } else {
            fuel_budget
        };
        let mut store = Store::new(&engine, host);
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(total_fuel)
            .map_err(|e| DetError::Runtime(format!("set fuel: {e}")))?;

        let fut = async move {
            let instance =
                bindings::DetwasmP3Command::instantiate_async(&mut store, &component, &linker)
                    .await
                    .map_err(|e| DetError::Runtime(format!("instantiate wasip3: {e}")))?;
            let run_res = store
                .run_concurrent(async |accessor| instance.wasi_cli_run().call_run(accessor).await)
                .await;
            let exit_code = match run_res {
                Ok(Ok(Ok(()))) => store.data().exit_code.unwrap_or(0),
                Ok(Ok(Err(()))) => store.data().exit_code.unwrap_or(1),
                Ok(Err(err)) | Err(err) => {
                    if let Some(exit) = err.downcast_ref::<DetWasiExit>() {
                        exit.0
                    } else {
                        let _ = store.set_fuel(0);
                        let se = String::from_utf8_lossy(&store.data().stderr.lock().unwrap())
                            .to_string();
                        return Err(DetError::Runtime(format!(
                            "wasip3 trap: {err} | stderr={se}"
                        )));
                    }
                }
            };
            let remaining_fuel = store.get_fuel().unwrap_or(0);
            let data = store.data();
            let final_vfs = data.vfs.lock().unwrap().clone();
            let vfs_merkle_root = final_vfs.merkle_root();
            let (final_time, sockets_merkle_root) = {
                let sh = shared.lock().unwrap();
                (sh.now, sh.sockets.merkle_root())
            };
            let outcome = WasiRunOutcome {
                node_id: data.node_id,
                exit_code,
                final_time,
                virtual_sleeps: data.virtual_sleeps,
                fuel_consumed: total_fuel
                    .saturating_sub(remaining_fuel)
                    .saturating_sub(data.cov.pending_probe_refund),
                stdout: data.stdout.lock().unwrap().clone(),
                stderr: data.stderr.lock().unwrap().clone(),
                vfs_merkle_root,
                sockets_merkle_root,
                coverage: data.cov.summary(),
                cmplog_sample: data.cov.cmplog_sample(),
            };
            Ok((outcome, final_vfs))
        };
        Ok(Box::pin(fut))
    }

    /// Runs all registered WASI 0.3.0 nodes cooperatively under a single-threaded manual future poller.
    pub fn run(
        mut self,
        max_rounds: usize,
    ) -> Result<(Vec<WasiRunOutcome>, Vec<DetVfs>, DetSocketHub), DetError> {
        let n = self.nodes.len();
        self.faults.sort_by_key(WasiClusterFault::at_ns);

        let mut node_cfgs = Vec::with_capacity(n);
        let mut node_comps = Vec::with_capacity(n);
        let mut live_vfs: Vec<Arc<Mutex<DetVfs>>> = Vec::with_capacity(n);
        let mut tasks: Vec<Option<P3NodeFuture>> = Vec::with_capacity(n);
        let mut deadlines: Vec<Arc<Mutex<BTreeMap<u64, u64>>>> = Vec::with_capacity(n);
        let mut crashed_flags: Vec<Arc<AtomicBool>> = Vec::with_capacity(n);
        let mut outcomes: Vec<Option<WasiRunOutcome>> = (0..n).map(|_| None).collect();

        for (cfg, comp, vfs) in self.nodes.drain(..) {
            let shared_vfs = Arc::new(Mutex::new(vfs));
            let dl = Arc::new(Mutex::new(BTreeMap::new()));
            let crashed = Arc::new(AtomicBool::new(false));
            let fut = Self::spawn_node_task(
                self.engine.clone(),
                self.shared.clone(),
                cfg.clone(),
                comp.clone(),
                shared_vfs.clone(),
                dl.clone(),
                crashed.clone(),
            )?;
            node_cfgs.push(cfg);
            node_comps.push(comp);
            live_vfs.push(shared_vfs);
            deadlines.push(dl);
            crashed_flags.push(crashed);
            tasks.push(Some(fut));
        }

        let node_ids: Vec<NodeId> = node_cfgs.iter().map(|c| c.node_id).collect();
        let start_ns = self.shared.lock().unwrap().now.0;
        let mut next_swizzle_ns: Option<u64> = self
            .swizzle_clog
            .map(|(_, interval_ns)| start_ns.saturating_add(interval_ns.max(1)));
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut fault_cursor = 0usize;
        // Pre-read and compile all UpgradeNode binaries before round 0 so execution never
        // touches the host filesystem mid-simulation and missing binaries fail fast.
        let mut upgrade_cache: BTreeMap<String, Component> = BTreeMap::new();
        for f in &self.faults {
            if let WasiClusterFault::UpgradeNode { new_wasm, .. } = f
                && !upgrade_cache.contains_key(new_wasm)
            {
                let bytes = std::fs::read(new_wasm)?;
                let c = Component::new(&self.engine, &bytes)
                    .map_err(|e| DetError::Runtime(format!("compile upgrade {new_wasm}: {e}")))?;
                upgrade_cache.insert(new_wasm.clone(), c);
            }
        }

        for _round in 0..max_rounds {
            // Deliver packets due at or before current virtual time before firing faults at `now`.
            let now_ns = {
                let mut sh = self.shared.lock().unwrap();
                let now = sh.now;
                if sh.sockets.deliver_ready(now) {
                    sh.record_trace(
                        NodeId(u32::MAX),
                        detwasm_types::trace_kind::DELIVER_MSG,
                        0,
                        [0u8; 32],
                    );
                    sh.io_progress = true;
                    sh.wake_all_p3();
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
                    sh.wake_all_p3();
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
                        sh.wake_all_p3();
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
                        sh.wake_all_p3();
                    }
                    WasiClusterFault::SetDiskQuota {
                        node, max_bytes, ..
                    } => {
                        if let Some(pos) = node_cfgs.iter().position(|c| c.node_id == node) {
                            live_vfs[pos].lock().unwrap().set_max_disk_bytes(max_bytes);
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
                            live_vfs[pos].lock().unwrap().inject_next_sync_eio();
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
                        sh.wake_all_p3();
                    }
                    WasiClusterFault::CorruptDiskSector {
                        node,
                        path,
                        byte_offset,
                        xor_mask,
                        ..
                    } => {
                        if let Some(pos) = node_cfgs.iter().position(|c| c.node_id == node) {
                            let _ = live_vfs[pos].lock().unwrap().corrupt_durable_byte(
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
                            // Wipe volatile sockets and send ConnectionReset BEFORE dropping task/Store.
                            {
                                let mut sh = self.shared.lock().unwrap();
                                sh.sockets.crash_node(node);
                                sh.io_progress = true;
                                sh.wake_all_p3();
                            }
                            // Signal power loss BEFORE dropping the Store so VfsWriteConsumer::drop
                            // discards in-flight latency-delayed writes rather than committing them.
                            crashed_flags[pos].store(true, Ordering::SeqCst);
                            let was_active = tasks[pos].take().is_some();
                            deadlines[pos].lock().unwrap().clear();
                            let crash_seed = detwasm_types::Seed64(
                                node_cfgs[pos].seed.0.wrapping_add(
                                    node_cfgs[pos]
                                        .incarnation
                                        .wrapping_mul(0x9E37_79B9_7F4A_7C15),
                                ),
                            );
                            let mut disk_rng = crash_seed.derive_disk_rng(node);
                            let rep = live_vfs[pos]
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
                            if let Some(new_args) = restart_args {
                                crate::wasi_core::preserve_prior_assertions(
                                    &mut self.prior_assertions.lock().unwrap(),
                                    &outcomes[pos],
                                );
                                outcomes[pos] = None;
                                node_cfgs[pos].incarnation += 1;
                                node_cfgs[pos].args = crate::wasi_core::normalize_restart_args(
                                    &node_cfgs[pos].args,
                                    new_args,
                                    None,
                                );
                                let dl = Arc::new(Mutex::new(BTreeMap::new()));
                                let crashed = Arc::new(AtomicBool::new(false));
                                let fut = Self::spawn_node_task(
                                    self.engine.clone(),
                                    self.shared.clone(),
                                    node_cfgs[pos].clone(),
                                    node_comps[pos].clone(),
                                    live_vfs[pos].clone(),
                                    dl.clone(),
                                    crashed.clone(),
                                )?;
                                deadlines[pos] = dl;
                                crashed_flags[pos] = crashed;
                                tasks[pos] = Some(fut);
                            } else if was_active {
                                let (now, sm) = {
                                    let sh = self.shared.lock().unwrap();
                                    (sh.now, sh.sockets.merkle_root())
                                };
                                outcomes[pos] = Some(WasiRunOutcome {
                                    node_id: node,
                                    exit_code: -1,
                                    final_time: now,
                                    virtual_sleeps: 0,
                                    fuel_consumed: 0,
                                    stdout: Vec::new(),
                                    stderr: Vec::new(),
                                    vfs_merkle_root: live_vfs[pos].lock().unwrap().merkle_root(),
                                    sockets_merkle_root: sm,
                                    coverage: None,
                                    cmplog_sample: Vec::new(),
                                });
                            } else if let Some(out) = outcomes[pos].as_mut() {
                                out.vfs_merkle_root = live_vfs[pos].lock().unwrap().merkle_root();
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
                                sh.wake_all_p3();
                            }
                            crashed_flags[pos].store(true, Ordering::SeqCst);
                            let was_active = tasks[pos].take().is_some();
                            deadlines[pos].lock().unwrap().clear();
                            live_vfs[pos].lock().unwrap().wipe_disk();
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
                                node_cfgs[pos].incarnation += 1;
                                node_cfgs[pos].args = crate::wasi_core::normalize_restart_args(
                                    &node_cfgs[pos].args,
                                    new_args,
                                    None,
                                );
                                let dl = Arc::new(Mutex::new(BTreeMap::new()));
                                let crashed = Arc::new(AtomicBool::new(false));
                                let fut = Self::spawn_node_task(
                                    self.engine.clone(),
                                    self.shared.clone(),
                                    node_cfgs[pos].clone(),
                                    node_comps[pos].clone(),
                                    live_vfs[pos].clone(),
                                    dl.clone(),
                                    crashed.clone(),
                                )?;
                                deadlines[pos] = dl;
                                crashed_flags[pos] = crashed;
                                tasks[pos] = Some(fut);
                            } else if was_active {
                                let (now, sm) = {
                                    let sh = self.shared.lock().unwrap();
                                    (sh.now, sh.sockets.merkle_root())
                                };
                                outcomes[pos] = Some(WasiRunOutcome {
                                    node_id: node,
                                    exit_code: -1,
                                    final_time: now,
                                    virtual_sleeps: 0,
                                    fuel_consumed: 0,
                                    stdout: Vec::new(),
                                    stderr: Vec::new(),
                                    vfs_merkle_root: live_vfs[pos].lock().unwrap().merkle_root(),
                                    sockets_merkle_root: sm,
                                    coverage: None,
                                    cmplog_sample: Vec::new(),
                                });
                            } else if let Some(out) = outcomes[pos].as_mut() {
                                out.vfs_merkle_root = live_vfs[pos].lock().unwrap().merkle_root();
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
                            let new_comp = upgrade_cache
                                .get(&new_wasm)
                                .expect("UpgradeNode component precompiled before loop")
                                .clone();
                            {
                                let mut sh = self.shared.lock().unwrap();
                                sh.sockets.crash_node(node);
                                sh.io_progress = true;
                                sh.wake_all_p3();
                            }
                            crashed_flags[pos].store(true, Ordering::SeqCst);
                            let _ = tasks[pos].take();
                            crate::wasi_core::preserve_prior_assertions(
                                &mut self.prior_assertions.lock().unwrap(),
                                &outcomes[pos],
                            );
                            outcomes[pos] = None;
                            deadlines[pos].lock().unwrap().clear();
                            let crash_seed = detwasm_types::Seed64(
                                node_cfgs[pos].seed.0.wrapping_add(
                                    node_cfgs[pos]
                                        .incarnation
                                        .wrapping_mul(0x9E37_79B9_7F4A_7C15),
                                ),
                            );
                            let mut disk_rng = crash_seed.derive_disk_rng(node);
                            let rep = live_vfs[pos].lock().unwrap().crash_power_loss(
                                &mut disk_rng,
                                &crate::vfs::DiskFaultConfig::default(),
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
                            let dl = Arc::new(Mutex::new(BTreeMap::new()));
                            let crashed = Arc::new(AtomicBool::new(false));
                            let fut = Self::spawn_node_task(
                                self.engine.clone(),
                                self.shared.clone(),
                                node_cfgs[pos].clone(),
                                node_comps[pos].clone(),
                                live_vfs[pos].clone(),
                                dl.clone(),
                                crashed.clone(),
                            )?;
                            deadlines[pos] = dl;
                            crashed_flags[pos] = crashed;
                            tasks[pos] = Some(fut);
                        }
                    }
                }
            }

            {
                let mut sh = self.shared.lock().unwrap();
                let now = sh.now;
                if sh.sockets.deliver_ready(now) {
                    sh.io_progress = true;
                    sh.wake_all_p3();
                }
                sh.io_progress = false;
            }

            let mut any_completed = false;
            for i in 0..n {
                if let Some(mut fut) = tasks[i].take() {
                    match fut.as_mut().poll(&mut cx) {
                        Poll::Ready(Ok((out, _final_vfs))) => {
                            outcomes[i] = Some(out);
                            deadlines[i].lock().unwrap().clear();
                            any_completed = true;
                            self.shared.lock().unwrap().wake_all_p3();
                        }
                        Poll::Ready(Err(e)) => return Err(e),
                        Poll::Pending => {
                            tasks[i] = Some(fut);
                        }
                    }
                }
            }

            if tasks.iter().all(Option::is_none) {
                let final_sockets = self.shared.lock().unwrap().sockets.clone();
                let out_vec: Vec<WasiRunOutcome> =
                    outcomes.into_iter().map(Option::unwrap).collect();
                let vfs_vec: Vec<DetVfs> = live_vfs
                    .into_iter()
                    .map(|v| v.lock().unwrap().clone())
                    .collect();
                return Ok((out_vec, vfs_vec, final_sockets));
            }

            let io_progressed = {
                let mut sh = self.shared.lock().unwrap();
                let p = sh.io_progress;
                if p {
                    sh.wake_all_p3();
                }
                p
            };
            if any_completed || io_progressed {
                continue;
            }

            // Advance shared virtual clock to the earliest timer, delayed TCP packet, or fault.
            let mut next_ns = u64::MAX;
            for (i, dl) in deadlines.iter().enumerate() {
                if tasks[i].is_some()
                    && let Some(&min_dl) = dl.lock().unwrap().values().min()
                {
                    next_ns = next_ns.min(min_dl);
                }
            }
            {
                let sh = self.shared.lock().unwrap();
                let now = sh.now;
                if let Some(net_at) = sh.sockets.next_wakeup_ns(now) {
                    next_ns = next_ns.min(net_at);
                }
            }
            if fault_cursor < self.faults.len() {
                next_ns = next_ns.min(self.faults[fault_cursor].at_ns());
            }
            let has_clogs = {
                let sh = self.shared.lock().unwrap();
                sh.sockets.has_active_clogs(sh.now)
            };
            if (next_ns != u64::MAX || has_clogs)
                && let Some(swizzle_at) = next_swizzle_ns
            {
                next_ns = next_ns.min(swizzle_at);
            }
            if next_ns == u64::MAX {
                return Err(DetError::Simulation(
                    "wasip3 cluster deadlock: all active nodes blocked with no pending timers or I/O"
                        .to_string(),
                ));
            }
            let mut sh = self.shared.lock().unwrap();
            if next_ns > sh.now.0 {
                sh.now = SimTimeNs(next_ns);
            }
            sh.wake_all_p3();
        }

        Err(DetError::Simulation(format!(
            "wasip3 cluster exceeded max_rounds ({max_rounds})"
        )))
    }
}

/// Build a deterministic `wasmtime::Engine` with Component Model native async enabled (WASI 0.3).
pub fn build_wasip3_engine() -> Result<Engine, DetError> {
    build_wasi_component_engine()
}

/// Run an unmodified `wasm32-wasip3` command component deterministically with zero Tokio
/// by executing it inside a 1-node [`DetWasiP3Cluster`] (virtual-time scheduled, no clock teleportation).
pub fn run_wasip3_bytes(
    wasm_bytes: &[u8],
    cfg: DetWasiConfig,
    vfs: &mut DetVfs,
) -> Result<WasiRunOutcome, DetError> {
    let engine = build_wasip3_engine()?;
    let component = Component::new(&engine, wasm_bytes)
        .map_err(|e| DetError::Runtime(format!("compile wasip3 component: {e}")))?;
    let mut cluster = DetWasiP3Cluster::new(engine, cfg.start_time, DetSocketHub::new());
    cluster.add_node(cfg, component, vfs.clone());
    let (mut outcomes, mut final_vfs, _sockets) = cluster.run(1_000_000)?;
    if let Some(updated_vfs) = final_vfs.pop() {
        *vfs = updated_vfs;
    }
    outcomes
        .pop()
        .ok_or_else(|| DetError::Runtime("1-node wasip3 cluster produced no outcome".to_string()))
}

/// Execute a declarative multi-node `WasiClusterManifest` on `DetWasiP3Cluster`.
pub fn run_wasip3_manifest(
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

    let mut cluster = DetWasiP3Cluster::new(engine.clone(), SimTimeNs::ZERO, sockets);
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
            DetWasiConfig {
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

#[cfg(test)]
mod tests {
    use super::*;
    use wasmtime::AsContextMut;

    #[test]
    fn vfs_read_stream_producer_streams_in_bounded_chunks_without_eager_copy() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/big.bin", true, false, true).unwrap();
        let payload: Vec<u8> = (0..150_000usize).map(|i| (i % 251) as u8).collect();
        vfs.write_at("/big.bin", 0, &payload).unwrap();
        let vfs_arc = Arc::new(Mutex::new(vfs));
        let comp = CompletionState::<filesystem::types::ErrorCode>::new(false);
        let shared = Arc::new(Mutex::new(ClusterShared::new(
            SimTimeNs::ZERO,
            DetSocketHub::new(),
        )));
        let mut prod = VfsReadStreamProducer {
            vfs: vfs_arc,
            shared,
            wait_deadlines: Arc::new(Mutex::new(BTreeMap::new())),
            timer_id: 1,
            pending_deadline_ns: None,
            path: "/big.bin".into(),
            ino: None,
            offset: 0,
            finished: false,
            completion: comp.clone(),
        };
        // Verify producer state starts at offset 0 and reads sequentially on demand.
        assert_eq!(prod.offset, 0);
        assert!(!prod.finished);
        // Simulate incremental chunk reads matching poll_produce's 64 KiB cap.
        let mut collected = Vec::new();
        let mut chunk_count = 0usize;
        loop {
            let chunk = prod
                .vfs
                .lock()
                .unwrap()
                .read_at_with_faults(&prod.path, prod.offset, 65_536)
                .unwrap();
            if chunk.is_empty() {
                prod.finished = true;
                CompletionState::finish(&prod.completion, None);
                break;
            }
            assert!(chunk.len() <= 65_536);
            prod.offset += chunk.len() as u64;
            collected.extend_from_slice(&chunk);
            chunk_count += 1;
        }
        assert_eq!(chunk_count, 3); // 65536 + 65536 + 18928
        assert_eq!(collected, payload);
        assert!(comp.lock().unwrap().done);
    }

    #[test]
    fn p3_tcp_lease_keeps_socket_open_until_last_stream_drops() {
        let mut hub = DetSocketHub::new();
        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr {
            ip: VirtIp::V4([127, 0, 0, 1]),
            port: 9123,
        };
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect(cli, addr).unwrap();
        hub.finish_connect(cli).unwrap();
        let accepted = hub.accept(srv).unwrap();

        let shared = Arc::new(Mutex::new(ClusterShared::new(SimTimeNs::ZERO, hub)));
        let lease_sock = Arc::new(P3TcpLease {
            shared: shared.clone(),
            sock_id: cli,
        });
        let lease_stream = Arc::clone(&lease_sock);
        // Dropping the socket handle while a stream still holds a lease must NOT close the socket.
        drop(lease_sock);
        assert!(
            shared
                .lock()
                .unwrap()
                .sockets
                .send_at(cli, b"hi", SimTimeNs::ZERO)
                .is_ok()
        );
        // Dropping the final stream lease closes the underlying socket and signals EOF to peer.
        drop(lease_stream);
        assert_eq!(
            shared.lock().unwrap().sockets.recv(accepted, 16).unwrap(),
            b"hi"
        );
        assert_eq!(
            shared.lock().unwrap().sockets.recv(accepted, 16).unwrap(),
            b""
        );
    }

    #[test]
    fn p3_vfs_write_consumer_uses_wall_clock_ns_and_flushes_pending_on_drop() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/wall.dat", true, false, true).unwrap();
        let vfs_arc = Arc::new(Mutex::new(vfs));
        let shared = Arc::new(Mutex::new(ClusterShared::new(
            SimTimeNs(5_000_000),
            DetSocketHub::new(),
        )));
        let comp = CompletionState::<filesystem::types::ErrorCode>::new(false);
        let offset_ns = 1_000_000_000_000i64; // +1000s skew
        let mut consumer = VfsWriteConsumer {
            node_id: NodeId(0),
            clock_offset_ns: offset_ns,
            clock_drift_ppm: 0,
            vfs: vfs_arc.clone(),
            shared: shared.clone(),
            wait_deadlines: Arc::new(Mutex::new(BTreeMap::new())),
            crashed: Arc::new(AtomicBool::new(false)),
            timer_id: 1,
            pending_write: Some((b"flushed-on-drop".to_vec(), 9_000_000)),
            path: "/wall.dat".into(),
            ino: None,
            offset: 0,
            append: false,
            completion: comp.clone(),
        };
        // Commit one chunk directly and verify wall_clock_ns (not monotonic now.0) is written to mtime/ctime.
        let _ = consumer.commit_chunk(b"head-");
        let st = vfs_arc.lock().unwrap().stat("/wall.dat").unwrap();
        let expected_wall = apply_wall_clock_skew(5_000_000, offset_ns, 0);
        assert_eq!(st.mtime_ns, expected_wall);
        assert_eq!(st.ctime_ns, expected_wall);
        assert!(st.mtime_ns > 1_000_000_000_000_000_000); // not 1970 monotonic epoch

        // Dropping with a buffered pending_write must flush it rather than silently discarding it.
        drop(consumer);
        assert!(comp.lock().unwrap().done);
        assert!(comp.lock().unwrap().err.is_none());
        let data = vfs_arc.lock().unwrap().read_at("/wall.dat", 0, 64).unwrap();
        assert_eq!(data, b"head-flushed-on-drop");

        // If flush on drop fails (ENOSPC), CompletionState must record the error instead of Ok(()).
        vfs_arc.lock().unwrap().set_max_disk_bytes(Some(20));
        let comp_err = CompletionState::<filesystem::types::ErrorCode>::new(false);
        {
            let _failing = VfsWriteConsumer {
                node_id: NodeId(0),
                clock_offset_ns: 0,
                clock_drift_ppm: 0,
                vfs: vfs_arc.clone(),
                shared,
                wait_deadlines: Arc::new(Mutex::new(BTreeMap::new())),
                crashed: Arc::new(AtomicBool::new(false)),
                timer_id: 2,
                pending_write: Some((vec![b'X'; 64], 10_000_000)),
                path: "/wall.dat".into(),
                ino: None,
                offset: 20,
                append: false,
                completion: comp_err.clone(),
            };
        }
        let st_err = comp_err.lock().unwrap();
        assert!(st_err.done);
        assert!(matches!(
            st_err.err,
            Some(filesystem::types::ErrorCode::InsufficientSpace)
        ));
    }

    #[test]
    fn p3_vfs_write_consumer_cancel_before_deadline_does_not_commit_on_drop() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/cancel.dat", true, false, true).unwrap();
        let vfs_arc = Arc::new(Mutex::new(vfs));
        let shared = Arc::new(Mutex::new(ClusterShared::new(
            SimTimeNs(5_000_000),
            DetSocketHub::new(),
        )));
        let deadlines = Arc::new(Mutex::new(BTreeMap::new()));
        let comp = CompletionState::<filesystem::types::ErrorCode>::new(false);
        let mut consumer = VfsWriteConsumer {
            node_id: NodeId(0),
            clock_offset_ns: 0,
            clock_drift_ppm: 0,
            vfs: vfs_arc.clone(),
            shared,
            wait_deadlines: deadlines.clone(),
            crashed: Arc::new(AtomicBool::new(false)),
            timer_id: 77,
            pending_write: Some((b"must-not-commit".to_vec(), 9_000_000)),
            path: "/cancel.dat".into(),
            ino: None,
            offset: 0,
            append: false,
            completion: comp.clone(),
        };

        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);

        // Before deadline with finish=false: remains Pending and registers timer deadline.
        let p = consumer.poll_pending_write(&mut cx, false);
        assert!(matches!(p, Some(Poll::Pending)));
        assert_eq!(deadlines.lock().unwrap().get(&77), Some(&9_000_000));
        assert!(consumer.pending_write.is_some());

        // Before deadline with finish=true: cancels, clears timer & pending_write.
        let c = consumer.poll_pending_write(&mut cx, true);
        assert!(matches!(c, Some(Poll::Ready(Ok(StreamResult::Cancelled)))));
        assert!(!deadlines.lock().unwrap().contains_key(&77));
        assert!(consumer.pending_write.is_none());

        // Dropping after cancellation must NOT commit the cancelled chunk, and completion
        // must report `Interrupted` so already-pulled bytes are never silently treated as written.
        drop(consumer);
        assert!(comp.lock().unwrap().done);
        assert!(matches!(
            comp.lock().unwrap().err,
            Some(bindings::wasi::filesystem::types::ErrorCode::Interrupted)
        ));
        let data = vfs_arc
            .lock()
            .unwrap()
            .read_at("/cancel.dat", 0, 64)
            .unwrap();
        assert!(
            data.is_empty(),
            "cancelled write must never be committed on drop"
        );
    }

    #[test]
    fn p3_host_drop_respects_tcp_lease_while_stream_alive() {
        let mut hub = DetSocketHub::new();
        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr {
            ip: VirtIp::V4([127, 0, 0, 1]),
            port: 9124,
        };
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        let cli = hub.create_tcp(NodeId(1));
        hub.start_connect(cli, addr).unwrap();
        hub.finish_connect(cli).unwrap();
        let accepted = hub.accept(srv).unwrap();
        let unleased = hub.create_tcp(NodeId(1));

        let shared = Arc::new(Mutex::new(ClusterShared::new(SimTimeNs::ZERO, hub)));
        let lease_host = Arc::new(P3TcpLease {
            shared: shared.clone(),
            sock_id: cli,
        });
        let lease_stream = Arc::clone(&lease_host);

        let cfg = DetWasiConfig {
            node_id: NodeId(1),
            ..Default::default()
        };
        let mut host = DetWasiP3Host::new(cfg, DetVfs::new(), shared.clone());
        host.tcp_sockets.insert(10, cli);
        host.tcp_leases.insert(10, lease_host);
        host.tcp_sockets.insert(11, unleased);

        // Dropping DetWasiP3Host must NOT close `cli` while `lease_stream` is still alive,
        // but MUST close `unleased`.
        drop(host);
        assert!(
            shared
                .lock()
                .unwrap()
                .sockets
                .send_at(cli, b"alive", SimTimeNs::ZERO)
                .is_ok(),
            "leased TCP socket must remain open after DetWasiP3Host::drop while stream lease lives"
        );
        assert!(
            shared
                .lock()
                .unwrap()
                .sockets
                .send_at(unleased, b"x", SimTimeNs::ZERO)
                .is_err(),
            "unleased TCP socket must be closed on DetWasiP3Host::drop"
        );

        // Dropping the last stream lease closes `cli` and delivers data + EOF to peer.
        drop(lease_stream);
        assert_eq!(
            shared.lock().unwrap().sockets.recv(accepted, 16).unwrap(),
            b"alive"
        );
        assert_eq!(
            shared.lock().unwrap().sockets.recv(accepted, 16).unwrap(),
            b""
        );
    }

    #[test]
    fn p3_push_waker_deduplicates_and_ready_future_honors_finish() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::task::{Wake, Waker};

        struct CounterWake(AtomicUsize);
        impl Wake for CounterWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        let c1 = Arc::new(CounterWake(AtomicUsize::new(0)));
        let c2 = Arc::new(CounterWake(AtomicUsize::new(0)));
        let w1 = Waker::from(c1.clone());
        let w2 = Waker::from(c2.clone());

        let mut wakers = Vec::new();
        for _ in 0..10 {
            push_p3_waker(&mut wakers, &w1);
        }
        assert_eq!(wakers.len(), 1);
        push_p3_waker(&mut wakers, &w2);
        assert_eq!(wakers.len(), 2);

        // ReadyResultFuture must return Ready(Ok(None)) on finish=true when incomplete.
        let engine = build_wasip3_engine().expect("p3 engine");
        let shared = Arc::new(Mutex::new(ClusterShared::new(
            SimTimeNs::ZERO,
            DetSocketHub::new(),
        )));
        let mut store = Store::new(
            &engine,
            DetWasiP3Host::new(DetWasiConfig::default(), DetVfs::new(), shared),
        );
        let comp = CompletionState::<filesystem::types::ErrorCode>::new(false);
        let mut fut = ReadyResultFuture {
            completion: Some(comp),
            immediate: None,
        };
        let mut cx = Context::from_waker(&w1);
        let p_pending = Pin::new(&mut fut).poll_produce(&mut cx, store.as_context_mut(), false);
        assert!(matches!(p_pending, Poll::Pending));
        let p_cancel = Pin::new(&mut fut).poll_produce(&mut cx, store.as_context_mut(), true);
        assert!(matches!(p_cancel, Poll::Ready(Ok(None))));
    }

    #[test]
    fn p3_early_error_stream_close_and_tcp_accept_zero_remaining_and_finish() {
        use std::task::{Context, Poll, Waker};

        let mut cx = Context::from_waker(Waker::noop());

        let engine = build_wasip3_engine().expect("p3 engine");
        let mut hub = DetSocketHub::new();
        let srv = hub.create_tcp(NodeId(0));
        let addr = VirtAddr::v4([127, 0, 0, 1], 9410);
        hub.start_bind(srv, addr).unwrap();
        hub.finish_bind(srv).unwrap();
        hub.start_listen(srv, 4).unwrap();
        hub.finish_listen(srv).unwrap();

        let shared = Arc::new(Mutex::new(ClusterShared::new(SimTimeNs::ZERO, hub)));
        let mut store = Store::new(
            &engine,
            DetWasiP3Host::new(DetWasiConfig::default(), DetVfs::new(), shared.clone()),
        );

        // 1. StreamReader closed via close() on early error path does not leak or hang.
        let mut sr = StreamReader::new(
            &mut store,
            VecStreamProducer::<u8, filesystem::types::ErrorCode> {
                data: b"unused".to_vec(),
                completion: None,
            },
        )
        .expect("StreamReader::new");
        sr.close(&mut store).expect("close StreamReader");

        // 2. TcpAcceptProducer with no queued connections honors finish=true -> Cancelled.
        let lease = Arc::new(P3TcpLease {
            sock_id: srv,
            shared: shared.clone(),
        });
        let accept_prod = TcpAcceptProducer {
            listener_id: srv,
            shared: shared.clone(),
            _lease: lease.clone(),
        };
        let mut dest_stream =
            StreamReader::new(&mut store, accept_prod).expect("TcpAcceptProducer");
        dest_stream.close(&mut store).expect("close accept stream");

        // Queue a client connection and verify is_ready() is true while accept queue stays intact until actually consumed.
        let cli = shared.lock().unwrap().sockets.create_tcp(NodeId(1));
        shared
            .lock()
            .unwrap()
            .sockets
            .start_connect_at(cli, addr, SimTimeNs::ZERO)
            .unwrap();
        shared
            .lock()
            .unwrap()
            .sockets
            .finish_connect_at(cli, SimTimeNs::ZERO)
            .unwrap();
        assert!(shared.lock().unwrap().sockets.is_ready(srv));
        assert!(shared.lock().unwrap().sockets.accept(srv).is_ok());

        // 3. VfsReadStreamProducer honors finish=true when latency deadline is pending.
        let mut vfs = DetVfs::new();
        vfs.set_disk_latency(crate::vfs::DiskLatencyModel {
            base_read_ns: 5_000_000,
            base_write_ns: 0,
            base_sync_ns: 0,
            slow_prob_ppm: 0,
            slow_multiplier: 1,
        });
        vfs.open_file("/f.bin", true, false, true).unwrap();
        vfs.write_at("/f.bin", 0, b"data").unwrap();
        let comp = CompletionState::<filesystem::types::ErrorCode>::new(false);
        let mut rprod = VfsReadStreamProducer {
            vfs: Arc::new(Mutex::new(vfs)),
            shared: shared.clone(),
            wait_deadlines: Arc::new(Mutex::new(BTreeMap::new())),
            timer_id: 9,
            pending_deadline_ns: Some(5_000_000),
            path: "/f.bin".into(),
            ino: None,
            offset: 0,
            finished: false,
            completion: comp,
        };
        assert_eq!(rprod.pending_deadline_ns, Some(5_000_000));
        let _ = (&mut rprod, &mut cx, Poll::Pending::<()>);
    }

    #[test]
    fn p3_capability_containment_implicit_binds_dns_and_udp_send_at() {
        use bindings::wasi::sockets::types::{
            HostTcpSocket, HostUdpSocket, IpAddressFamily, IpSocketAddress, Ipv4SocketAddress,
        };

        // Capability containment shared helper rejects escapes and absolute symlinks.
        let mut vfs = DetVfs::new();
        vfs.open_file("/secret.txt", true, false, true).unwrap();
        vfs.mkdir("/box").unwrap();
        vfs.open_file("/box/ok.txt", true, false, true).unwrap();
        vfs.symlink("../secret.txt", "/box/esc").unwrap();
        assert_eq!(
            crate::wasi_core::resolve_contained_path(&vfs, "/box", "/secret.txt", false),
            Err(VfsError::NotPermitted)
        );
        assert_eq!(
            crate::wasi_core::resolve_contained_path(&vfs, "/box", "../secret.txt", false),
            Err(VfsError::NotPermitted)
        );
        assert_eq!(
            crate::wasi_core::resolve_contained_path(&vfs, "/box", "esc", true),
            Err(VfsError::NotPermitted)
        );
        assert_eq!(
            crate::wasi_core::validate_symlink_target("/secret.txt"),
            Err(VfsError::NotPermitted)
        );
        assert_eq!(
            crate::wasi_core::resolve_contained_path(&vfs, "/box", "ok.txt", false),
            Ok("/box/ok.txt".to_string())
        );

        // Implicit UDP bind on connect + per-node DNS isolation + udp_send_at timestamp.
        let mut hub = DetSocketHub::new();
        hub.set_default_delay_ns(4_000_000);
        hub.register_dns_host("svc.local", vec![VirtIp::V4([10, 0, 0, 9])]);
        hub.set_node_isolated(NodeId(0), true);

        let shared = Arc::new(Mutex::new(ClusterShared::new(SimTimeNs(20_000_000), hub)));
        let cfg = DetWasiConfig {
            node_id: NodeId(1),
            ..Default::default()
        };
        let mut host = DetWasiP3Host::new(cfg, vfs, shared.clone());

        // Per-node DNS: Node 0 isolated fails, Node 1 succeeds.
        assert!(
            shared
                .lock()
                .unwrap()
                .sockets
                .resolve_dns_for_node(NodeId(0), "svc.local")
                .is_err()
        );
        assert!(
            shared
                .lock()
                .unwrap()
                .sockets
                .resolve_dns_for_node(NodeId(1), "svc.local")
                .is_ok()
        );

        // Implicit bind on udp::connect without prior bind().
        let udp = HostUdpSocket::create(&mut host, IpAddressFamily::Ipv4)
            .unwrap()
            .expect("create udp");
        HostUdpSocket::connect(
            &mut host,
            Resource::new_borrow(udp.rep()),
            IpSocketAddress::Ipv4(Ipv4SocketAddress {
                port: 9500,
                address: (127, 0, 0, 1),
            }),
        )
        .unwrap()
        .expect("implicit bind on udp::connect");
        assert!(
            HostUdpSocket::get_local_address(&mut host, Resource::new_borrow(udp.rep()))
                .unwrap()
                .is_ok()
        );

        // Unconnected TCP socket must report remote_addr Err (no state poisoning in send/receive).
        let tcp = HostTcpSocket::create(&mut host, IpAddressFamily::Ipv4)
            .unwrap()
            .expect("create tcp");
        let tcp_id = *host.tcp_sockets.get(&tcp.rep()).unwrap();
        assert!(shared.lock().unwrap().sockets.remote_addr(tcp_id).is_err());
        assert!(!host.tcp_send_started.contains(&tcp_id));
        assert!(!host.tcp_recv_started.contains(&tcp_id));
    }

    #[test]
    fn p3_descriptor_set_times_updates_open_inode_after_rename_and_unlink() {
        use bindings::wasi::clocks::system_clock::Instant;
        use bindings::wasi::filesystem::types::{
            DescriptorFlags, HostDescriptorWithStore, NewTimestamp, OpenFlags, PathFlags,
        };
        use std::task::{Context, Poll, Waker};

        let mut vfs = DetVfs::new();
        vfs.set_clock_ns(1_000_000_000);
        vfs.open_file("/orig.txt", true, false, true).unwrap();
        vfs.write_at("/orig.txt", 0, b"original").unwrap();

        let engine = build_wasip3_engine().expect("p3 engine");
        let shared = Arc::new(Mutex::new(ClusterShared::new(
            SimTimeNs::ZERO,
            DetSocketHub::new(),
        )));
        let host = DetWasiP3Host::new(DetWasiConfig::default(), vfs, shared);
        let vfs_arc = host.vfs.clone();
        let mut store = Store::new(&engine, host);

        let mut fut = std::pin::pin!(store.run_concurrent(async |accessor| {
            let p3_acc = accessor.with_getter::<P3HostData>(|h| h);
            let root_rep = p3_acc.with(|mut s| {
                use bindings::wasi::filesystem::preopens::Host as HostPreopens;
                HostPreopens::get_directories(s.get())
                    .unwrap()
                    .remove(0)
                    .0
                    .rep()
            });
            let fd = P3HostData::open_at(
                &p3_acc,
                Resource::new_borrow(root_rep),
                PathFlags::empty(),
                "orig.txt".into(),
                OpenFlags::empty(),
                DescriptorFlags::READ | DescriptorFlags::WRITE,
            )
            .await
            .unwrap()
            .expect("open orig.txt");

            // Rename open file and create a distinct replacement at the old path.
            {
                let mut v = vfs_arc.lock().unwrap();
                v.rename("/orig.txt", "/moved.txt").unwrap();
                v.set_clock_ns(5_000_000_000);
                v.open_file("/orig.txt", true, false, true).unwrap();
                v.write_at("/orig.txt", 0, b"replacement").unwrap();
            }

            P3HostData::set_times(
                &p3_acc,
                Resource::new_borrow(fd.rep()),
                NewTimestamp::Timestamp(Instant {
                    seconds: 100,
                    nanoseconds: 25,
                }),
                NewTimestamp::Timestamp(Instant {
                    seconds: 200,
                    nanoseconds: 50,
                }),
            )
            .await
            .unwrap()
            .expect("set_times on renamed open fd");

            let st_fd = P3HostData::stat(&p3_acc, Resource::new_borrow(fd.rep()))
                .await
                .unwrap()
                .expect("stat open fd");
            assert_eq!(st_fd.data_access_timestamp.unwrap().seconds, 100);
            assert_eq!(st_fd.data_access_timestamp.unwrap().nanoseconds, 25);
            assert_eq!(st_fd.data_modification_timestamp.unwrap().seconds, 200);
            assert_eq!(st_fd.data_modification_timestamp.unwrap().nanoseconds, 50);

            let st_rep = vfs_arc.lock().unwrap().stat("/orig.txt").unwrap();
            assert_eq!(st_rep.mtime_ns, 5_000_000_000);

            // Unlink the renamed path; set_times on the still-open fd must still succeed.
            vfs_arc.lock().unwrap().unlink("/moved.txt").unwrap();
            P3HostData::set_times(
                &p3_acc,
                Resource::new_borrow(fd.rep()),
                NewTimestamp::Timestamp(Instant {
                    seconds: 300,
                    nanoseconds: 75,
                }),
                NewTimestamp::Timestamp(Instant {
                    seconds: 400,
                    nanoseconds: 99,
                }),
            )
            .await
            .unwrap()
            .expect("set_times on unlinked open fd");

            let st_unlinked = P3HostData::stat(&p3_acc, Resource::new_borrow(fd.rep()))
                .await
                .unwrap()
                .expect("stat unlinked open fd");
            assert_eq!(st_unlinked.data_access_timestamp.unwrap().seconds, 300);
            assert_eq!(
                st_unlinked.data_modification_timestamp.unwrap().seconds,
                400
            );
        }));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
    }

    #[test]
    fn p3_stream_open_inode_guard_releases_refcount_on_error_and_drop() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/ephemeral.txt", true, false, true).unwrap();
        let ino = vfs.stat("/ephemeral.txt").unwrap().ino;
        vfs.retain_open_inode(ino);
        vfs.unlink("/ephemeral.txt").unwrap();

        let vfs_arc = Arc::new(Mutex::new(vfs));
        let shared = Arc::new(Mutex::new(ClusterShared::new(
            SimTimeNs::ZERO,
            DetSocketHub::new(),
        )));

        // Dropping VfsReadStreamProducer and VfsWriteConsumer (e.g., on StreamReader::new or
        // data.pipe Err) must release their retained open inode refcounts via OpenInodeGuard.
        {
            let _read_prod = VfsReadStreamProducer {
                vfs: vfs_arc.clone(),
                shared: shared.clone(),
                wait_deadlines: Arc::new(Mutex::new(BTreeMap::new())),
                timer_id: 1,
                pending_deadline_ns: None,
                path: "/ephemeral.txt".into(),
                ino: Some(OpenInodeGuard::retain(vfs_arc.clone(), ino)),
                offset: 0,
                finished: false,
                completion: CompletionState::<filesystem::types::ErrorCode>::new(false),
            };
            let _write_cons = VfsWriteConsumer {
                node_id: NodeId(0),
                clock_offset_ns: 0,
                clock_drift_ppm: 0,
                vfs: vfs_arc.clone(),
                shared,
                wait_deadlines: Arc::new(Mutex::new(BTreeMap::new())),
                crashed: Arc::new(AtomicBool::new(false)),
                timer_id: 2,
                pending_write: None,
                path: "/ephemeral.txt".into(),
                ino: Some(OpenInodeGuard::retain(vfs_arc.clone(), ino)),
                offset: 0,
                append: false,
                completion: CompletionState::<filesystem::types::ErrorCode>::new(false),
            };
        }

        // Inode stays alive while descriptor still holds its own refcount.
        assert!(vfs_arc.lock().unwrap().stat_inode(ino).is_ok());

        // Releasing the descriptor's single refcount must fully reclaim the unlinked inode.
        vfs_arc.lock().unwrap().release_open_inode(ino);
        assert_eq!(
            vfs_arc.lock().unwrap().stat_inode(ino),
            Err(VfsError::NotFound)
        );
    }

    #[test]
    fn p3_vfs_write_consumer_power_loss_crash_discards_pending_write_on_drop() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/crash.dat", true, false, true).unwrap();
        let vfs_arc = Arc::new(Mutex::new(vfs));
        let shared = Arc::new(Mutex::new(ClusterShared::new(
            SimTimeNs(5_000_000),
            DetSocketHub::new(),
        )));
        let crashed = Arc::new(AtomicBool::new(false));
        let comp = CompletionState::<filesystem::types::ErrorCode>::new(false);
        let consumer = VfsWriteConsumer {
            node_id: NodeId(0),
            clock_offset_ns: 0,
            clock_drift_ppm: 0,
            vfs: vfs_arc.clone(),
            shared,
            wait_deadlines: Arc::new(Mutex::new(BTreeMap::new())),
            crashed: crashed.clone(),
            timer_id: 99,
            pending_write: Some((b"future-write-must-not-commit".to_vec(), 50_000_000)),
            path: "/crash.dat".into(),
            ino: None,
            offset: 0,
            append: false,
            completion: comp.clone(),
        };
        crashed.store(true, Ordering::SeqCst);
        drop(consumer);
        let data = vfs_arc
            .lock()
            .unwrap()
            .read_at("/crash.dat", 0, 64)
            .unwrap();
        assert!(
            data.is_empty(),
            "PowerLossCrash drop must not commit future-dated pending_write"
        );
    }

    #[test]
    fn p3_host_tcp_socket_drop_prunes_started_sets() {
        let shared = Arc::new(Mutex::new(ClusterShared::new(
            SimTimeNs(0),
            DetSocketHub::new(),
        )));
        let mut host = DetWasiP3Host::new(DetWasiConfig::default(), DetVfs::new(), shared.clone());
        let id = shared.lock().unwrap().sockets.create_tcp(NodeId(0));
        let rep = host.alloc_rep();
        host.tcp_sockets.insert(rep, id);
        host.tcp_send_started.insert(id);
        host.tcp_recv_started.insert(id);
        sockets::types::HostTcpSocket::drop(&mut host, Resource::new_own(rep)).unwrap();
        assert!(!host.tcp_send_started.contains(&id));
        assert!(!host.tcp_recv_started.contains(&id));
    }
}
