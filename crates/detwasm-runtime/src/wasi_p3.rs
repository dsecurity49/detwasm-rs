//! Pure-Rust, zero-Tokio WASI 0.3 (`@0.3.0`) deterministic virtual host built on `wasi_core`.
//!
//! Uses `wasmtime::component::bindgen!` with Component Model native async (`Store::run_concurrent`,
//! `StreamReader`, `FutureReader`, `StreamProducer`, `StreamConsumer`, `FutureProducer`) and a
//! deterministic single-threaded `noop_waker()` poll loop.

#![allow(clippy::disallowed_types)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use detwasm_types::{DetError, DetRng, IncarnationId, NodeId, PageHash, SimTimeNs};
use wasmtime::component::{
    Accessor, Component, Destination, FutureProducer, FutureReader, HasData, Linker, Resource,
    Source, StreamConsumer, StreamProducer, StreamReader, StreamResult, VecBuffer,
};
use wasmtime::{Engine, Store, StoreContextMut, StoreLimits, StoreLimitsBuilder};

use crate::sockets::DetSocketHub;
use crate::vfs::{DetVfs, VfsError, VfsFileType};
use crate::wasi_core::{
    build_wasi_component_engine, noop_waker, ClusterShared, DetWasiConfig, DetWasiExit,
    WasiRunOutcome, DET_WALL_EPOCH_SECS,
};

pub struct ResP3TerminalIn;
pub struct ResP3TerminalOut;
pub struct ResP3Descriptor;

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
            default: trappable,
        },
        with: {
            "wasi:cli/terminal-input@0.3.0.terminal-input": super::ResP3TerminalIn,
            "wasi:cli/terminal-output@0.3.0.terminal-output": super::ResP3TerminalOut,
            "wasi:filesystem/types@0.3.0.descriptor": super::ResP3Descriptor,
        },
    });
}

use bindings::wasi::cli;
use bindings::wasi::clocks;
use bindings::wasi::filesystem;
use bindings::wasi::random;

/// Marker implementing `HasData` for `DetWasiP3Host` concurrent accessors.
struct P3HostData;

impl HasData for P3HostData {
    type Data<'a> = &'a mut DetWasiP3Host;
}

#[derive(Debug, Clone)]
struct P3DescriptorBacking {
    path: String,
    is_dir: bool,
    readable: bool,
    writable: bool,
    mutate_directory: bool,
}

/// Deterministic WASI 0.3 host state owned by a `wasmtime::Store`.
pub struct DetWasiP3Host {
    pub node_id: NodeId,
    pub rng: DetRng,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub stdin: Vec<u8>,
    pub stdout: Arc<Mutex<Vec<u8>>>,
    pub stderr: Arc<Mutex<Vec<u8>>>,
    pub vfs: Arc<Mutex<DetVfs>>,
    pub shared: Arc<Mutex<ClusterShared>>,
    pub virtual_sleeps: u64,
    pub exit_code: Option<i32>,
    limits: StoreLimits,
    next_rep: u32,
    descriptors: BTreeMap<u32, P3DescriptorBacking>,
}

impl DetWasiP3Host {
    pub fn new(cfg: DetWasiConfig, vfs: DetVfs, shared: Arc<Mutex<ClusterShared>>) -> Self {
        let rng = cfg
            .seed
            .derive_node_rng(cfg.node_id, IncarnationId(cfg.incarnation));
        let limits = StoreLimitsBuilder::new()
            .memory_size(cfg.max_memory_bytes)
            .build();
        Self {
            node_id: cfg.node_id,
            rng,
            args: cfg.args,
            env: cfg.env,
            stdin: cfg.stdin,
            stdout: Arc::new(Mutex::new(Vec::new())),
            stderr: Arc::new(Mutex::new(Vec::new())),
            vfs: Arc::new(Mutex::new(vfs)),
            shared,
            virtual_sleeps: 0,
            exit_code: None,
            limits,
            next_rep: 1,
            descriptors: BTreeMap::new(),
        }
    }

    fn alloc_rep(&mut self) -> u32 {
        let r = self.next_rep;
        self.next_rep = self.next_rep.wrapping_add(1).max(1);
        r
    }

    fn now_ns(&self) -> u64 {
        self.shared.lock().unwrap().now.0
    }

    fn advance_time_to(&mut self, target_ns: u64) {
        let mut sh = self.shared.lock().unwrap();
        if target_ns > sh.now.0 {
            sh.now = SimTimeNs(target_ns);
        }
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

/// Stream producer that yields an in-memory `Vec<T>` deterministically without Tokio.
struct VecStreamProducer<T, E> {
    data: Vec<T>,
    completion: Option<Arc<Mutex<CompletionState<E>>>>,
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
        let max_take = destination
            .remaining(store)
            .unwrap_or(self.data.len())
            .max(1);
        let take = self.data.len().min(max_take);
        let chunk: Vec<T> = self.data.drain(..take).collect();
        destination.set_buffer(chunk.into());
        if self.data.is_empty() {
            if let Some(comp) = &self.completion {
                CompletionState::finish(comp, None);
            }
        }
        Poll::Ready(Ok(StreamResult::Completed))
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
        let cap = source.remaining(&mut store).clamp(1, 65536);
        let mut chunk = Vec::with_capacity(cap);
        source.read(&mut store, &mut chunk)?;
        if !chunk.is_empty() {
            self.target.lock().unwrap().extend_from_slice(&chunk);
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
    vfs: Arc<Mutex<DetVfs>>,
    path: String,
    offset: u64,
    append: bool,
    completion: Arc<Mutex<CompletionState<filesystem::types::ErrorCode>>>,
}

impl<D> StreamConsumer<D> for VfsWriteConsumer {
    type Item = u8;

    fn poll_consume(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        mut store: StoreContextMut<D>,
        mut source: Source<'_, Self::Item>,
        _finish: bool,
    ) -> Poll<wasmtime::Result<StreamResult>> {
        let cap = source.remaining(&mut store).clamp(1, 65536);
        let mut chunk = Vec::with_capacity(cap);
        source.read(&mut store, &mut chunk)?;
        if chunk.is_empty() {
            return Poll::Ready(Ok(StreamResult::Completed));
        }
        let write_res = {
            let mut vfs = self.vfs.lock().unwrap();
            if self.append {
                vfs.append(&self.path, &chunk)
            } else {
                vfs.write_at(&self.path, self.offset, &chunk)
            }
        };
        match write_res {
            Ok(n) => {
                if !self.append {
                    self.offset = self.offset.saturating_add(n as u64);
                }
                Poll::Ready(Ok(StreamResult::Completed))
            }
            Err(e) => {
                CompletionState::finish(&self.completion, Some(map_vfs_err(e)));
                Poll::Ready(Ok(StreamResult::Dropped))
            }
        }
    }
}

impl Drop for VfsWriteConsumer {
    fn drop(&mut self) {
        CompletionState::finish(&self.completion, None);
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
        _finish: bool,
    ) -> Poll<wasmtime::Result<Option<Self::Item>>> {
        if let Some(res) = self.immediate.take() {
            return Poll::Ready(Ok(Some(res)));
        }
        if let Some(comp) = &self.completion {
            let mut st = comp.lock().unwrap();
            if !st.done {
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
    }
}

fn vfs_stat_to_p3(st: crate::vfs::VfsStat, now_ns: u64) -> filesystem::types::DescriptorStat {
    let ty = match st.file_type {
        VfsFileType::RegularFile => filesystem::types::DescriptorType::RegularFile,
        VfsFileType::Directory => filesystem::types::DescriptorType::Directory,
    };
    let ts = clocks::system_clock::Instant {
        seconds: (DET_WALL_EPOCH_SECS + now_ns / 1_000_000_000) as i64,
        nanoseconds: (now_ns % 1_000_000_000) as u32,
    };
    filesystem::types::DescriptorStat {
        type_: ty,
        link_count: 1,
        size: st.size,
        data_access_timestamp: Some(ts),
        data_modification_timestamp: Some(ts),
        status_change_timestamp: Some(ts),
    }
}

impl clocks::types::Host for DetWasiP3Host {}

impl clocks::monotonic_clock::Host for DetWasiP3Host {
    fn now(&mut self) -> wasmtime::Result<clocks::monotonic_clock::Mark> {
        Ok(self.now_ns())
    }

    fn get_resolution(&mut self) -> wasmtime::Result<clocks::types::Duration> {
        Ok(1_000)
    }
}

impl clocks::monotonic_clock::HostWithStore<DetWasiP3Host> for P3HostData {
    async fn wait_until(
        accessor: &Accessor<DetWasiP3Host, Self>,
        when: clocks::monotonic_clock::Mark,
    ) -> wasmtime::Result<()> {
        accessor.with(|mut store| {
            let host = store.get();
            host.virtual_sleeps += 1;
            host.advance_time_to(when);
        });
        Ok(())
    }

    async fn wait_for(
        accessor: &Accessor<DetWasiP3Host, Self>,
        how_long: clocks::types::Duration,
    ) -> wasmtime::Result<()> {
        accessor.with(|mut store| {
            let host = store.get();
            host.virtual_sleeps += 1;
            let target = host.now_ns().saturating_add(how_long);
            host.advance_time_to(target);
        });
        Ok(())
    }
}

impl clocks::system_clock::Host for DetWasiP3Host {
    fn now(&mut self) -> wasmtime::Result<clocks::system_clock::Instant> {
        let ns = self.now_ns();
        Ok(clocks::system_clock::Instant {
            seconds: (DET_WALL_EPOCH_SECS + ns / 1_000_000_000) as i64,
            nanoseconds: (ns % 1_000_000_000) as u32,
        })
    }

    fn get_resolution(&mut self) -> wasmtime::Result<clocks::types::Duration> {
        Ok(1_000)
    }
}

impl random::random::Host for DetWasiP3Host {
    fn get_random_bytes(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
        let mut out = vec![0u8; len as usize];
        self.rng.fill_bytes(&mut out);
        Ok(out)
    }

    fn get_random_u64(&mut self) -> wasmtime::Result<u64> {
        Ok(self.rng.next_u64())
    }
}

impl random::insecure::Host for DetWasiP3Host {
    fn get_insecure_random_bytes(&mut self, len: u64) -> wasmtime::Result<Vec<u8>> {
        let mut out = vec![0u8; len as usize];
        self.rng.fill_bytes(&mut out);
        Ok(out)
    }

    fn get_insecure_random_u64(&mut self) -> wasmtime::Result<u64> {
        Ok(self.rng.next_u64())
    }
}

impl random::insecure_seed::Host for DetWasiP3Host {
    fn get_insecure_seed(&mut self) -> wasmtime::Result<(u64, u64)> {
        Ok((self.rng.next_u64(), self.rng.next_u64()))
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
        self.descriptors.remove(&rep.rep());
        Ok(())
    }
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
        let read_res = {
            let host = store.get();
            match host.descriptors.get(&self_.rep()).cloned() {
                None => Err(filesystem::types::ErrorCode::BadDescriptor),
                Some(d) if d.is_dir => Err(filesystem::types::ErrorCode::IsDirectory),
                Some(d) if !d.readable => Err(filesystem::types::ErrorCode::NotPermitted),
                Some(d) => {
                    let vfs = host.vfs.lock().unwrap();
                    vfs.read_at(&d.path, offset, usize::MAX)
                        .map_err(map_vfs_err)
                }
            }
        };
        match read_res {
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
        let (vfs, desc) = {
            let host = store.get();
            (
                host.vfs.clone(),
                host.descriptors.get(&self_.rep()).cloned(),
            )
        };
        let Some(d) = desc else {
            return FutureReader::new(
                &mut store,
                ReadyResultFuture {
                    completion: None,
                    immediate: Some(Err(filesystem::types::ErrorCode::BadDescriptor)),
                },
            );
        };
        if d.is_dir {
            return FutureReader::new(
                &mut store,
                ReadyResultFuture {
                    completion: None,
                    immediate: Some(Err(filesystem::types::ErrorCode::IsDirectory)),
                },
            );
        }
        if !d.writable {
            return FutureReader::new(
                &mut store,
                ReadyResultFuture {
                    completion: None,
                    immediate: Some(Err(filesystem::types::ErrorCode::NotPermitted)),
                },
            );
        }
        let comp = CompletionState::<filesystem::types::ErrorCode>::new(false);
        data.pipe(
            &mut store,
            VfsWriteConsumer {
                vfs,
                path: d.path,
                offset,
                append: false,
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

    fn append_via_stream(
        mut store: wasmtime::component::Access<'_, DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        data: StreamReader<u8>,
    ) -> wasmtime::Result<FutureReader<Result<(), filesystem::types::ErrorCode>>> {
        let (vfs, desc) = {
            let host = store.get();
            (
                host.vfs.clone(),
                host.descriptors.get(&self_.rep()).cloned(),
            )
        };
        let Some(d) = desc else {
            return FutureReader::new(
                &mut store,
                ReadyResultFuture {
                    completion: None,
                    immediate: Some(Err(filesystem::types::ErrorCode::BadDescriptor)),
                },
            );
        };
        if d.is_dir || !d.writable {
            let code = if d.is_dir {
                filesystem::types::ErrorCode::IsDirectory
            } else {
                filesystem::types::ErrorCode::NotPermitted
            };
            return FutureReader::new(
                &mut store,
                ReadyResultFuture {
                    completion: None,
                    immediate: Some(Err(code)),
                },
            );
        }
        let comp = CompletionState::<filesystem::types::ErrorCode>::new(false);
        data.pipe(
            &mut store,
            VfsWriteConsumer {
                vfs,
                path: d.path,
                offset: 0,
                append: true,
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
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(d) = host.descriptors.get(&self_.rep()).cloned() else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            let mut vfs = host.vfs.lock().unwrap();
            if d.is_dir {
                vfs.sync_dir(&d.path).map_err(map_vfs_err)
            } else {
                vfs.sync_file(&d.path).map_err(map_vfs_err)
            }
        }))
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
            host.vfs
                .lock()
                .unwrap()
                .set_size(&d.path, size)
                .map_err(map_vfs_err)
        }))
    }

    async fn set_times(
        _accessor: &Accessor<DetWasiP3Host, Self>,
        _self_: Resource<ResP3Descriptor>,
        _data_access_timestamp: filesystem::types::NewTimestamp,
        _data_modification_timestamp: filesystem::types::NewTimestamp,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(Ok(()))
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
        Self::sync_data(accessor, self_).await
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
            let full = DetVfs::resolve_path(&d.path, &path).map_err(map_vfs_err)?;
            host.vfs.lock().unwrap().mkdir(&full).map_err(map_vfs_err)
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
            host.vfs
                .lock()
                .unwrap()
                .stat(&d.path)
                .map(|st| vfs_stat_to_p3(st, host.now_ns()))
                .map_err(map_vfs_err)
        }))
    }

    async fn stat_at(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        _path_flags: filesystem::types::PathFlags,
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
            let full = DetVfs::resolve_path(&d.path, &path).map_err(map_vfs_err)?;
            host.vfs
                .lock()
                .unwrap()
                .stat(&full)
                .map(|st| vfs_stat_to_p3(st, host.now_ns()))
                .map_err(map_vfs_err)
        }))
    }

    async fn set_times_at(
        _accessor: &Accessor<DetWasiP3Host, Self>,
        _self_: Resource<ResP3Descriptor>,
        _path_flags: filesystem::types::PathFlags,
        _path: String,
        _data_access_timestamp: filesystem::types::NewTimestamp,
        _data_modification_timestamp: filesystem::types::NewTimestamp,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(Ok(()))
    }

    async fn link_at(
        _accessor: &Accessor<DetWasiP3Host, Self>,
        _self_: Resource<ResP3Descriptor>,
        _old_path_flags: filesystem::types::PathFlags,
        _old_path: String,
        _new_descriptor: Resource<ResP3Descriptor>,
        _new_path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(Err(filesystem::types::ErrorCode::Unsupported))
    }

    async fn open_at(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        _path_flags: filesystem::types::PathFlags,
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

            let full = DetVfs::resolve_path(&parent.path, &path).map_err(map_vfs_err)?;
            let is_dir = {
                let mut vfs = host.vfs.lock().unwrap();
                if directory {
                    let st = vfs.stat(&full).map_err(map_vfs_err)?;
                    if st.file_type != VfsFileType::Directory {
                        return Err(filesystem::types::ErrorCode::NotDirectory);
                    }
                    true
                } else {
                    match vfs.stat(&full) {
                        Ok(st) if st.file_type == VfsFileType::Directory => true,
                        _ => {
                            vfs.open_file(&full, create, exclusive, truncate)
                                .map_err(map_vfs_err)?;
                            false
                        }
                    }
                }
            };
            let r = host.alloc_rep();
            host.descriptors.insert(
                r,
                P3DescriptorBacking {
                    path: full,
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
        _accessor: &Accessor<DetWasiP3Host, Self>,
        _self_: Resource<ResP3Descriptor>,
        _path: String,
    ) -> wasmtime::Result<Result<String, filesystem::types::ErrorCode>> {
        Ok(Err(filesystem::types::ErrorCode::Unsupported))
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
            let full = DetVfs::resolve_path(&d.path, &path).map_err(map_vfs_err)?;
            host.vfs.lock().unwrap().rmdir(&full).map_err(map_vfs_err)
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
            let src = DetVfs::resolve_path(&old_dir.path, &old_path).map_err(map_vfs_err)?;
            let dst = DetVfs::resolve_path(&new_dir.path, &new_path).map_err(map_vfs_err)?;
            host.vfs
                .lock()
                .unwrap()
                .rename(&src, &dst)
                .map_err(map_vfs_err)
        }))
    }

    async fn symlink_at(
        _accessor: &Accessor<DetWasiP3Host, Self>,
        _self_: Resource<ResP3Descriptor>,
        _old_path: String,
        _new_path: String,
    ) -> wasmtime::Result<Result<(), filesystem::types::ErrorCode>> {
        Ok(Err(filesystem::types::ErrorCode::Unsupported))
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
            let full = DetVfs::resolve_path(&d.path, &path).map_err(map_vfs_err)?;
            host.vfs.lock().unwrap().unlink(&full).map_err(map_vfs_err)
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
                (Some(a), Some(b)) => a.path == b.path,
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
            let h = blake3::hash(d.path.as_bytes());
            let b = h.as_bytes();
            Ok(filesystem::types::MetadataHashValue {
                lower: u64::from_le_bytes(b[0..8].try_into().unwrap()),
                upper: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            })
        }))
    }

    async fn metadata_hash_at(
        accessor: &Accessor<DetWasiP3Host, Self>,
        self_: Resource<ResP3Descriptor>,
        _path_flags: filesystem::types::PathFlags,
        path: String,
    ) -> wasmtime::Result<Result<filesystem::types::MetadataHashValue, filesystem::types::ErrorCode>>
    {
        Ok(accessor.with(|mut store| {
            let host = store.get();
            let Some(d) = host.descriptors.get(&self_.rep()) else {
                return Err(filesystem::types::ErrorCode::BadDescriptor);
            };
            let full = DetVfs::resolve_path(&d.path, &path).map_err(map_vfs_err)?;
            let h = blake3::hash(full.as_bytes());
            let b = h.as_bytes();
            Ok(filesystem::types::MetadataHashValue {
                lower: u64::from_le_bytes(b[0..8].try_into().unwrap()),
                upper: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            })
        }))
    }
}

/// Build a deterministic `wasmtime::Engine` with Component Model native async enabled (WASI 0.3).
pub fn build_wasip3_engine() -> Result<Engine, DetError> {
    build_wasi_component_engine()
}

/// Run an unmodified `wasm32-wasip3` command component deterministically with zero Tokio.
pub fn run_wasip3_bytes(
    wasm_bytes: &[u8],
    cfg: DetWasiConfig,
    vfs: &mut DetVfs,
) -> Result<WasiRunOutcome, DetError> {
    let engine = build_wasip3_engine()?;
    let component = Component::new(&engine, wasm_bytes)
        .map_err(|e| DetError::Runtime(format!("compile wasip3 component: {e}")))?;

    let mut linker: Linker<DetWasiP3Host> = Linker::new(&engine);
    bindings::DetwasmP3Command::add_to_linker::<_, P3HostData>(&mut linker, |s| s)
        .map_err(|e| DetError::Runtime(format!("link wasip3 host: {e}")))?;

    let shared = Arc::new(Mutex::new(ClusterShared::new(
        cfg.start_time,
        DetSocketHub::new(),
    )));
    let fuel_budget = cfg.fuel_budget;
    let host = DetWasiP3Host::new(cfg, vfs.clone(), shared.clone());
    let mut store = Store::new(&engine, host);
    store.limiter(|s| &mut s.limits);
    store
        .set_fuel(fuel_budget)
        .map_err(|e| DetError::Runtime(format!("set fuel: {e}")))?;

    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);

    let run_fut = async {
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
                    let se =
                        String::from_utf8_lossy(&store.data().stderr.lock().unwrap()).to_string();
                    return Err(DetError::Runtime(format!(
                        "wasip3 trap: {err} | stderr={se}"
                    )));
                }
            }
        };
        Ok(exit_code)
    };

    let mut pinned = Box::pin(run_fut);
    let mut rounds = 0usize;
    let exit_code = loop {
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(res) => break res?,
            Poll::Pending => {
                rounds += 1;
                if rounds > 100_000 {
                    return Err(DetError::Runtime(
                        "wasip3 component exceeded cooperative poll limit".to_string(),
                    ));
                }
            }
        }
    };

    drop(pinned);
    let remaining_fuel = store.get_fuel().unwrap_or(0);
    let data = store.data();
    let final_vfs = data.vfs.lock().unwrap().clone();
    *vfs = final_vfs;
    let vfs_merkle_root = vfs.merkle_root();
    let final_time = shared.lock().unwrap().now;
    let stdout = data.stdout.lock().unwrap().clone();
    let stderr = data.stderr.lock().unwrap().clone();

    Ok(WasiRunOutcome {
        node_id: data.node_id,
        exit_code,
        final_time,
        virtual_sleeps: data.virtual_sleeps,
        fuel_consumed: fuel_budget.saturating_sub(remaining_fuel),
        stdout,
        stderr,
        vfs_merkle_root,
        sockets_merkle_root: PageHash::ZERO,
    })
}
