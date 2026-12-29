#![deny(clippy::disallowed_types)]
//! Pure-Rust deterministic WASI Preview 1 (`wasi_snapshot_preview1`) virtual host.
//!
//! Runs unmodified `wasm32-wasip1` core modules with zero host OS I/O:
//! - Virtual monotonic and realtime clocks advancing exclusively via `poll_oneoff`.
//! - Domain-separated ChaCha8 `random_get` seeded from `DetWasiConfig::seed`.
//! - Virtual filesystem backed by [`crate::vfs::DetVfs`] with preopened root fd `3`, POSIX file/dir
//!   operations, symlinks, `fd_sync`/`fd_datasync`, and checked guest-memory bounds.
//! - Captured `stdin`/`stdout`/`stderr` (bounded by `MAX_CAPTURED_STDIO_BYTES`), deterministic `args`/`environ`, and `proc_exit`.
//! - Note: `sock_*` Preview 1 syscalls are intentionally unimplemented; deterministic TCP/UDP networking is provided via WASI Preview 2 and Preview 3 (`DetSocketHub`).

use std::collections::BTreeMap;

use detwasm_types::{DetError, DetRng, PageHash, SimTimeNs, TraceEntry, trace_kind};
use wasmtime::{
    AsContext, AsContextMut, Caller, Engine, Linker, Memory, Module, OptLevel, Store, StoreLimits,
    StoreLimitsBuilder,
};

use crate::vfs::{DetVfs, VfsError, VfsFileType};
use crate::wasi_core::{
    DET_WALL_EPOCH_SECS, DetWasiConfig, WasiRunOutcome, append_bounded_stdio,
    apply_monotonic_drift, apply_wall_clock_skew, local_monotonic_to_global_ns,
    parse_wasi_property_markers, resolve_contained_path, validate_contained_symlink_target,
    validate_symlink_target,
};

// WASI Preview 1 errno values (standard `wasi_snapshot_preview1` ABI).
const ERRNO_SUCCESS: u16 = 0;
const ERRNO_BADF: u16 = 8;
const ERRNO_EXIST: u16 = 20;
const ERRNO_FAULT: u16 = 21;
const ERRNO_FBIG: u16 = 22;
const ERRNO_INVAL: u16 = 28;
const ERRNO_IO: u16 = 29;
const ERRNO_ISDIR: u16 = 31;
const ERRNO_LOOP: u16 = 32;
const ERRNO_NOENT: u16 = 44;
const ERRNO_NOSPC: u16 = 51;
const ERRNO_NOTDIR: u16 = 54;
const ERRNO_NOTEMPTY: u16 = 55;
const ERRNO_PERM: u16 = 63;
const ERRNO_NOTCAPABLE: u16 = 76;

// WASI Preview 1 rights bitflags (`wasi_snapshot_preview1` ABI).
const RIGHTS_FD_DATASYNC: u64 = 1 << 0;
const RIGHTS_FD_READ: u64 = 1 << 1;
const RIGHTS_FD_SEEK: u64 = 1 << 2;
const RIGHTS_FD_FDSTAT_SET_FLAGS: u64 = 1 << 3;
const RIGHTS_FD_SYNC: u64 = 1 << 4;
const RIGHTS_FD_TELL: u64 = 1 << 5;
const RIGHTS_FD_WRITE: u64 = 1 << 6;
const RIGHTS_FD_ADVISE: u64 = 1 << 7;
const RIGHTS_FD_ALLOCATE: u64 = 1 << 8;
const RIGHTS_PATH_CREATE_DIRECTORY: u64 = 1 << 9;
const RIGHTS_PATH_CREATE_FILE: u64 = 1 << 10;
const RIGHTS_PATH_LINK_SOURCE: u64 = 1 << 11;
const RIGHTS_PATH_LINK_TARGET: u64 = 1 << 12;
const RIGHTS_PATH_OPEN: u64 = 1 << 13;
const RIGHTS_FD_READDIR: u64 = 1 << 14;
const RIGHTS_PATH_READLINK: u64 = 1 << 15;
const RIGHTS_PATH_RENAME_SOURCE: u64 = 1 << 16;
const RIGHTS_PATH_RENAME_TARGET: u64 = 1 << 17;
const RIGHTS_PATH_FILESTAT_GET: u64 = 1 << 18;
const RIGHTS_PATH_FILESTAT_SET_SIZE: u64 = 1 << 19;
const RIGHTS_PATH_FILESTAT_SET_TIMES: u64 = 1 << 20;
const RIGHTS_FD_FILESTAT_GET: u64 = 1 << 21;
const RIGHTS_FD_FILESTAT_SET_SIZE: u64 = 1 << 22;
const RIGHTS_FD_FILESTAT_SET_TIMES: u64 = 1 << 23;
const RIGHTS_PATH_SYMLINK: u64 = 1 << 24;
const RIGHTS_PATH_REMOVE_DIRECTORY: u64 = 1 << 25;
const RIGHTS_PATH_UNLINK_FILE: u64 = 1 << 26;
const RIGHTS_POLL_FD_READWRITE: u64 = 1 << 27;

const RIGHTS_PREOPEN_BASE: u64 = RIGHTS_FD_DATASYNC
    | RIGHTS_FD_SYNC
    | RIGHTS_FD_ADVISE
    | RIGHTS_PATH_CREATE_DIRECTORY
    | RIGHTS_PATH_CREATE_FILE
    | RIGHTS_PATH_LINK_SOURCE
    | RIGHTS_PATH_LINK_TARGET
    | RIGHTS_PATH_OPEN
    | RIGHTS_FD_READDIR
    | RIGHTS_PATH_READLINK
    | RIGHTS_PATH_RENAME_SOURCE
    | RIGHTS_PATH_RENAME_TARGET
    | RIGHTS_PATH_FILESTAT_GET
    | RIGHTS_PATH_FILESTAT_SET_SIZE
    | RIGHTS_PATH_FILESTAT_SET_TIMES
    | RIGHTS_FD_FILESTAT_GET
    | RIGHTS_FD_FILESTAT_SET_TIMES
    | RIGHTS_PATH_SYMLINK
    | RIGHTS_PATH_REMOVE_DIRECTORY
    | RIGHTS_PATH_UNLINK_FILE
    | RIGHTS_POLL_FD_READWRITE;

const RIGHTS_PREOPEN_INHERITING: u64 = RIGHTS_PREOPEN_BASE
    | RIGHTS_FD_READ
    | RIGHTS_FD_SEEK
    | RIGHTS_FD_FDSTAT_SET_FLAGS
    | RIGHTS_FD_TELL
    | RIGHTS_FD_WRITE
    | RIGHTS_FD_ALLOCATE
    | RIGHTS_FD_FILESTAT_SET_SIZE;

const RIGHTS_STDIN: u64 = RIGHTS_FD_READ | RIGHTS_FD_FILESTAT_GET | RIGHTS_POLL_FD_READWRITE;
const RIGHTS_STDOUT_STDERR: u64 =
    RIGHTS_FD_WRITE | RIGHTS_FD_FILESTAT_GET | RIGHTS_POLL_FD_READWRITE;

// WASI Preview 1 filetypes.
const FILETYPE_CHARACTER_DEVICE: u8 = 2;
const FILETYPE_DIRECTORY: u8 = 3;
const FILETYPE_REGULAR_FILE: u8 = 4;
const FILETYPE_SYMBOLIC_LINK: u8 = 7;

// Preopen root directory FD (standard WASI P1 convention: 0=stdin, 1=stdout, 2=stderr, 3=preopen "/").
const PREOPEN_ROOT_FD: u32 = 3;

#[derive(Debug)]
struct WasiP1Exit(i32);

impl std::fmt::Display for WasiP1Exit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "wasi_p1 proc_exit({})", self.0)
    }
}

impl std::error::Error for WasiP1Exit {}

#[derive(Debug, Clone)]
struct P1Fd {
    path: String,
    ino: Option<u64>,
    is_dir: bool,
    is_preopen: bool,
    offset: u64,
    append: bool,
    readable: bool,
    writable: bool,
    rights_base: u64,
    rights_inheriting: u64,
}

/// Deterministic WASI Preview 1 (`wasi_snapshot_preview1`) host state for a single core module.
pub struct DetWasiP1Host {
    cfg: DetWasiConfig,
    rng: DetRng,
    now_ns: u64,
    virtual_sleeps: u64,
    stdin_pos: usize,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
    stderr_truncated: bool,
    vfs: DetVfs,
    fds: BTreeMap<u32, P1Fd>,
    next_fd: u32,
    limits: StoreLimits,
    trace_enabled: bool,
    trace_events: Vec<TraceEntry>,
}

impl Drop for DetWasiP1Host {
    fn drop(&mut self) {
        self.release_all_open_inodes();
    }
}

impl DetWasiP1Host {
    fn release_all_open_inodes(&mut self) {
        let open_inodes: Vec<u64> = self
            .fds
            .values_mut()
            .filter_map(|fd| fd.ino.take())
            .collect();
        for ino in open_inodes {
            self.vfs.release_open_inode(ino);
        }
    }

    fn new(cfg: DetWasiConfig, vfs: DetVfs) -> Self {
        let rng = cfg
            .seed
            .derive_node_rng(cfg.node_id, detwasm_types::IncarnationId(cfg.incarnation));
        let mut fds = BTreeMap::new();
        fds.insert(
            PREOPEN_ROOT_FD,
            P1Fd {
                path: "/".to_string(),
                ino: None,
                is_dir: true,
                is_preopen: true,
                offset: 0,
                append: false,
                readable: true,
                writable: true,
                rights_base: RIGHTS_PREOPEN_BASE,
                rights_inheriting: RIGHTS_PREOPEN_INHERITING,
            },
        );
        let limits = StoreLimitsBuilder::new()
            .memory_size(cfg.max_memory_bytes)
            .tables(32)
            .instances(16)
            .build();
        let start_ns = cfg.start_time.0;
        let mut host = Self {
            cfg,
            rng,
            now_ns: start_ns,
            virtual_sleeps: 0,
            stdin_pos: 0,
            stdout: Vec::new(),
            stderr: Vec::new(),
            stdout_truncated: false,
            stderr_truncated: false,
            vfs,
            fds,
            next_fd: PREOPEN_ROOT_FD + 1,
            limits,
            trace_enabled: false,
            trace_events: Vec::new(),
        };
        host.sync_vfs_clock();
        host
    }

    fn record_trace(&mut self, event_kind: u16, flags: u32, state_merkle_root: [u8; 32]) {
        if !self.trace_enabled {
            return;
        }
        let seq_id = self.trace_events.len() as u64;
        self.trace_events.push(TraceEntry {
            seq_id,
            sim_time_ns: self.now_ns,
            node_id: detwasm_types::node_sentinel::to_legacy_u16(self.cfg.node_id.0),
            event_kind,
            flags,
            payload_hash: [0u8; 16],
            payload_ref: 0,
            state_merkle_root,
        });
    }

    fn local_monotonic_ns(&self) -> u64 {
        apply_monotonic_drift(
            self.now_ns,
            self.cfg.clock_offset_ns,
            self.cfg.clock_drift_ppm,
        )
    }

    fn wall_clock_ns(&self) -> u64 {
        apply_wall_clock_skew(
            self.now_ns,
            self.cfg.clock_offset_ns,
            self.cfg.clock_drift_ppm,
        )
    }

    fn sync_vfs_clock(&mut self) {
        let wall = self.wall_clock_ns();
        self.vfs.set_clock_ns(wall);
    }

    fn charge_disk_latency(&mut self, op: crate::vfs::DiskOpKind) {
        let lat = self.vfs.sample_io_latency_ns(op);
        if lat > 0 {
            self.now_ns = self.now_ns.saturating_add(lat);
        }
    }

    fn alloc_fd(&mut self, fd: P1Fd) -> u32 {
        let mut id = self.next_fd.max(PREOPEN_ROOT_FD + 1);
        while self.fds.contains_key(&id) {
            id = id.wrapping_add(1).max(PREOPEN_ROOT_FD + 1);
        }
        self.next_fd = id.wrapping_add(1).max(PREOPEN_ROOT_FD + 1);
        self.fds.insert(id, fd);
        id
    }
}

fn map_vfs_err(e: VfsError) -> u16 {
    match e {
        VfsError::NotFound => ERRNO_NOENT,
        VfsError::AlreadyExists => ERRNO_EXIST,
        VfsError::IsDirectory => ERRNO_ISDIR,
        VfsError::NotDirectory => ERRNO_NOTDIR,
        VfsError::NotEmpty => ERRNO_NOTEMPTY,
        VfsError::InvalidPath | VfsError::InvalidArgument => ERRNO_INVAL,
        VfsError::NotPermitted => ERRNO_PERM,
        VfsError::NoSpace => ERRNO_NOSPC,
        VfsError::Io => ERRNO_IO,
        VfsError::Loop => ERRNO_LOOP,
    }
}

fn get_mem(caller: &mut Caller<'_, DetWasiP1Host>) -> Option<Memory> {
    caller.get_export("memory").and_then(|e| e.into_memory())
}

fn read_u32(
    mem: &Memory,
    store: impl AsContext<Data = DetWasiP1Host>,
    ptr: u32,
) -> Result<u32, u16> {
    let mut buf = [0u8; 4];
    mem.read(store, ptr as usize, &mut buf)
        .map_err(|_| ERRNO_FAULT)?;
    Ok(u32::from_le_bytes(buf))
}

fn read_u64(
    mem: &Memory,
    store: impl AsContext<Data = DetWasiP1Host>,
    ptr: u32,
) -> Result<u64, u16> {
    let mut buf = [0u8; 8];
    mem.read(store, ptr as usize, &mut buf)
        .map_err(|_| ERRNO_FAULT)?;
    Ok(u64::from_le_bytes(buf))
}

fn write_u32(
    mem: &Memory,
    store: impl AsContextMut<Data = DetWasiP1Host>,
    ptr: u32,
    v: u32,
) -> Result<(), u16> {
    mem.write(store, ptr as usize, &v.to_le_bytes())
        .map_err(|_| ERRNO_FAULT)
}

fn write_u64(
    mem: &Memory,
    store: impl AsContextMut<Data = DetWasiP1Host>,
    ptr: u32,
    v: u64,
) -> Result<(), u16> {
    mem.write(store, ptr as usize, &v.to_le_bytes())
        .map_err(|_| ERRNO_FAULT)
}

const MAX_P1_PATH_BYTES: usize = 64 * 1024;
const MAX_P1_IO_BYTES: usize = 16 * 1024 * 1024;
const MAX_P1_POLL_SUBS: u32 = 4096;
const MAX_P1_IOVS: u32 = 1024;

fn check_mem_range(
    mem: &Memory,
    store: impl AsContext<Data = DetWasiP1Host>,
    ptr: u32,
    len: u32,
) -> Result<std::ops::Range<usize>, u16> {
    let start = ptr as usize;
    let end = start.checked_add(len as usize).ok_or(ERRNO_FAULT)?;
    if end > mem.data_size(store) {
        return Err(ERRNO_FAULT);
    }
    Ok(start..end)
}

fn read_str(
    mem: &Memory,
    store: impl AsContext<Data = DetWasiP1Host>,
    ptr: u32,
    len: u32,
) -> Result<String, u16> {
    if (len as usize) > MAX_P1_PATH_BYTES {
        return Err(ERRNO_INVAL);
    }
    let range = check_mem_range(mem, store.as_context(), ptr, len)?;
    let slice = mem.data(store.as_context()).get(range).ok_or(ERRNO_FAULT)?;
    std::str::from_utf8(slice)
        .map(ToString::to_string)
        .map_err(|_| ERRNO_INVAL)
}

fn write_filestat(
    mem: &Memory,
    store: impl AsContextMut<Data = DetWasiP1Host>,
    ptr: u32,
    st: crate::vfs::VfsStat,
) -> Result<(), u16> {
    // WASI P1 filestat layout (64 bytes):
    // 0..8 dev, 8..16 ino, 16 filetype, 24..32 nlink, 32..40 size,
    // 40..48 atim, 48..56 mtim, 56..64 ctim
    let mut buf = [0u8; 64];
    buf[8..16].copy_from_slice(&st.ino.to_le_bytes());
    buf[16] = match st.file_type {
        VfsFileType::Directory => FILETYPE_DIRECTORY,
        VfsFileType::RegularFile => FILETYPE_REGULAR_FILE,
        VfsFileType::SymbolicLink => FILETYPE_SYMBOLIC_LINK,
    };
    buf[24..32].copy_from_slice(&st.nlink.to_le_bytes());
    buf[32..40].copy_from_slice(&st.size.to_le_bytes());
    buf[40..48].copy_from_slice(&st.atime_ns.to_le_bytes());
    buf[48..56].copy_from_slice(&st.mtime_ns.to_le_bytes());
    buf[56..64].copy_from_slice(&st.ctime_ns.to_le_bytes());
    mem.write(store, ptr as usize, &buf)
        .map_err(|_| ERRNO_FAULT)
}

fn build_wasip1_engine() -> Result<Engine, DetError> {
    let mut cfg =
        crate::engine::deterministic_core_config(&crate::engine::DetEngineOptions::default());
    cfg.cranelift_opt_level(OptLevel::Speed);
    Engine::new(&cfg).map_err(|e| DetError::Simulation(e.to_string()))
}

fn link_wasip1(linker: &mut Linker<DetWasiP1Host>) -> Result<(), DetError> {
    const MOD: &str = "wasi_snapshot_preview1";

    linker
        .func_wrap(
            MOD,
            "args_sizes_get",
            |mut caller: Caller<'_, DetWasiP1Host>, argc_ptr: u32, argv_buf_size_ptr: u32| -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let Ok(argc) = u32::try_from(caller.data().cfg.args.len()) else {
                    return ERRNO_INVAL as u32;
                };
                let mut buf_len: u32 = 0;
                for a in &caller.data().cfg.args {
                    let Some(sz) = u32::try_from(a.len()).ok().and_then(|l| l.checked_add(1))
                    else {
                        return ERRNO_INVAL as u32;
                    };
                    let Some(next) = buf_len.checked_add(sz) else {
                        return ERRNO_INVAL as u32;
                    };
                    buf_len = next;
                }
                if let Err(e) = check_mem_range(&mem, caller.as_context(), argc_ptr, 4) {
                    return e as u32;
                }
                if let Err(e) = check_mem_range(&mem, caller.as_context(), argv_buf_size_ptr, 4) {
                    return e as u32;
                }
                if let Err(e) = write_u32(&mem, caller.as_context_mut(), argc_ptr, argc) {
                    return e as u32;
                }
                if let Err(e) = write_u32(&mem, caller.as_context_mut(), argv_buf_size_ptr, buf_len)
                {
                    return e as u32;
                }
                ERRNO_SUCCESS as u32
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "args_get",
            |mut caller: Caller<'_, DetWasiP1Host>, argv_ptr: u32, mut argv_buf_ptr: u32| -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let args = caller.data().cfg.args.clone();
                let Some(table_bytes) = u32::try_from(args.len())
                    .ok()
                    .and_then(|n| n.checked_mul(4))
                else {
                    return ERRNO_FAULT as u32;
                };
                let mut total_buf_bytes: u32 = 0;
                for a in &args {
                    let Some(sz) = u32::try_from(a.len()).ok().and_then(|l| l.checked_add(1))
                    else {
                        return ERRNO_FAULT as u32;
                    };
                    let Some(next) = total_buf_bytes.checked_add(sz) else {
                        return ERRNO_FAULT as u32;
                    };
                    total_buf_bytes = next;
                }
                if let Err(e) = check_mem_range(&mem, caller.as_context(), argv_ptr, table_bytes) {
                    return e as u32;
                }
                if let Err(e) =
                    check_mem_range(&mem, caller.as_context(), argv_buf_ptr, total_buf_bytes)
                {
                    return e as u32;
                }
                for (i, a) in args.iter().enumerate() {
                    let slot_ptr = argv_ptr + (i as u32) * 4;
                    if let Err(e) = write_u32(&mem, caller.as_context_mut(), slot_ptr, argv_buf_ptr)
                    {
                        return e as u32;
                    }
                    let mut bytes = a.as_bytes().to_vec();
                    bytes.push(0);
                    let byte_len = bytes.len() as u32;
                    if mem
                        .write(caller.as_context_mut(), argv_buf_ptr as usize, &bytes)
                        .is_err()
                    {
                        return ERRNO_FAULT as u32;
                    }
                    let Some(next_buf_ptr) = argv_buf_ptr.checked_add(byte_len) else {
                        return ERRNO_FAULT as u32;
                    };
                    argv_buf_ptr = next_buf_ptr;
                }
                ERRNO_SUCCESS as u32
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "environ_sizes_get",
            |mut caller: Caller<'_, DetWasiP1Host>, count_ptr: u32, buf_size_ptr: u32| -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let Ok(count) = u32::try_from(caller.data().cfg.env.len()) else {
                    return ERRNO_INVAL as u32;
                };
                let mut buf_len: u32 = 0;
                for (k, v) in &caller.data().cfg.env {
                    let Some(sz) = k
                        .len()
                        .checked_add(1)
                        .and_then(|n| n.checked_add(v.len()))
                        .and_then(|n| n.checked_add(1))
                        .and_then(|n| u32::try_from(n).ok())
                    else {
                        return ERRNO_INVAL as u32;
                    };
                    let Some(next) = buf_len.checked_add(sz) else {
                        return ERRNO_INVAL as u32;
                    };
                    buf_len = next;
                }
                if let Err(e) = check_mem_range(&mem, caller.as_context(), count_ptr, 4) {
                    return e as u32;
                }
                if let Err(e) = check_mem_range(&mem, caller.as_context(), buf_size_ptr, 4) {
                    return e as u32;
                }
                if let Err(e) = write_u32(&mem, caller.as_context_mut(), count_ptr, count) {
                    return e as u32;
                }
                if let Err(e) = write_u32(&mem, caller.as_context_mut(), buf_size_ptr, buf_len) {
                    return e as u32;
                }
                ERRNO_SUCCESS as u32
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "environ_get",
            |mut caller: Caller<'_, DetWasiP1Host>, env_ptr: u32, mut env_buf_ptr: u32| -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let env = caller.data().cfg.env.clone();
                let Some(table_bytes) =
                    u32::try_from(env.len()).ok().and_then(|n| n.checked_mul(4))
                else {
                    return ERRNO_FAULT as u32;
                };
                let mut total_buf_bytes: u32 = 0;
                for (k, v) in &env {
                    let Some(sz) = k
                        .len()
                        .checked_add(1)
                        .and_then(|n| n.checked_add(v.len()))
                        .and_then(|n| n.checked_add(1))
                        .and_then(|n| u32::try_from(n).ok())
                    else {
                        return ERRNO_FAULT as u32;
                    };
                    let Some(next) = total_buf_bytes.checked_add(sz) else {
                        return ERRNO_FAULT as u32;
                    };
                    total_buf_bytes = next;
                }
                if let Err(e) = check_mem_range(&mem, caller.as_context(), env_ptr, table_bytes) {
                    return e as u32;
                }
                if let Err(e) =
                    check_mem_range(&mem, caller.as_context(), env_buf_ptr, total_buf_bytes)
                {
                    return e as u32;
                }
                for (i, (k, v)) in env.iter().enumerate() {
                    let slot_ptr = env_ptr + (i as u32) * 4;
                    if let Err(e) = write_u32(&mem, caller.as_context_mut(), slot_ptr, env_buf_ptr)
                    {
                        return e as u32;
                    }
                    let mut entry = format!("{k}={v}").into_bytes();
                    entry.push(0);
                    let entry_len = entry.len() as u32;
                    if mem
                        .write(caller.as_context_mut(), env_buf_ptr as usize, &entry)
                        .is_err()
                    {
                        return ERRNO_FAULT as u32;
                    }
                    let Some(next_buf_ptr) = env_buf_ptr.checked_add(entry_len) else {
                        return ERRNO_FAULT as u32;
                    };
                    env_buf_ptr = next_buf_ptr;
                }
                ERRNO_SUCCESS as u32
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "clock_res_get",
            |mut caller: Caller<'_, DetWasiP1Host>, clock_id: u32, res_ptr: u32| -> u32 {
                if clock_id > 3 {
                    return ERRNO_INVAL as u32;
                }
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                match write_u64(&mem, caller.as_context_mut(), res_ptr, 1_000) {
                    Ok(()) => ERRNO_SUCCESS as u32,
                    Err(e) => e as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "clock_time_get",
            |mut caller: Caller<'_, DetWasiP1Host>,
             clock_id: u32,
             _precision: u64,
             time_ptr: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let t = match clock_id {
                    0 => caller.data().wall_clock_ns(),          // CLOCKID_REALTIME
                    1..=3 => caller.data().local_monotonic_ns(), // MONOTONIC / PROCESS / THREAD
                    _ => return ERRNO_INVAL as u32,
                };
                match write_u64(&mem, caller.as_context_mut(), time_ptr, t) {
                    Ok(()) => ERRNO_SUCCESS as u32,
                    Err(e) => e as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "random_get",
            |mut caller: Caller<'_, DetWasiP1Host>, buf_ptr: u32, buf_len: u32| -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let range = match check_mem_range(&mem, caller.as_context(), buf_ptr, buf_len) {
                    Ok(r) => r,
                    Err(e) => return e as u32,
                };
                let mut offset = range.start;
                let end = range.end;
                let mut chunk = [0u8; 4096];
                while offset < end {
                    let take = (end - offset).min(chunk.len());
                    caller.data_mut().rng.fill_bytes(&mut chunk[..take]);
                    if mem
                        .write(caller.as_context_mut(), offset, &chunk[..take])
                        .is_err()
                    {
                        return ERRNO_FAULT as u32;
                    }
                    offset += take;
                }
                caller
                    .data_mut()
                    .record_trace(trace_kind::TICK, buf_len, [0u8; 32]);
                ERRNO_SUCCESS as u32
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "proc_exit",
            |mut caller: Caller<'_, DetWasiP1Host>, code: u32| -> wasmtime::Result<()> {
                let vfs_root = if caller.data().trace_enabled {
                    caller.data().vfs.merkle_root().0
                } else {
                    [0u8; 32]
                };
                let kind = if code == 0 {
                    trace_kind::COMMIT
                } else {
                    trace_kind::NODE_CRASH
                };
                caller.data_mut().record_trace(kind, code, vfs_root);
                Err(wasmtime::Error::new(WasiP1Exit(code as i32)))
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "sched_yield",
            |_caller: Caller<'_, DetWasiP1Host>| -> u32 { ERRNO_SUCCESS as u32 },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "poll_oneoff",
            |mut caller: Caller<'_, DetWasiP1Host>,
             in_ptr: u32,
             out_ptr: u32,
             nsubscriptions: u32,
             nevents_ptr: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                if nsubscriptions == 0 || nsubscriptions > MAX_P1_POLL_SUBS {
                    return ERRNO_INVAL as u32;
                }
                let Some(in_bytes) = nsubscriptions.checked_mul(48) else {
                    return ERRNO_INVAL as u32;
                };
                let Some(out_bytes) = nsubscriptions.checked_mul(32) else {
                    return ERRNO_INVAL as u32;
                };
                if let Err(e) = check_mem_range(&mem, caller.as_context(), in_ptr, in_bytes) {
                    return e as u32;
                }
                if let Err(e) = check_mem_range(&mem, caller.as_context(), out_ptr, out_bytes) {
                    return e as u32;
                }
                if let Err(e) = check_mem_range(&mem, caller.as_context(), nevents_ptr, 4) {
                    return e as u32;
                }
                let mut min_wake: Option<u64> = None;
                let mut has_ready_fd = false;
                let mut subs: Vec<(u64, u8, Option<u64>, u16, u64)> =
                    Vec::with_capacity(nsubscriptions as usize);
                let epoch_ns = DET_WALL_EPOCH_SECS.saturating_mul(1_000_000_000);
                for i in 0..nsubscriptions {
                    let base = in_ptr + i * 48;
                    let Ok(userdata) = read_u64(&mem, caller.as_context(), base) else {
                        return ERRNO_FAULT as u32;
                    };
                    let mut tag = [0u8; 1];
                    if mem
                        .read(caller.as_context(), (base + 8) as usize, &mut tag)
                        .is_err()
                    {
                        return ERRNO_FAULT as u32;
                    }
                    if tag[0] == 0 {
                        let Ok(clock_id) = read_u32(&mem, caller.as_context(), base + 16) else {
                            return ERRNO_FAULT as u32;
                        };

                        let Ok(timeout) = read_u64(&mem, caller.as_context(), base + 24) else {
                            return ERRNO_FAULT as u32;
                        };
                        let mut flags_b = [0u8; 2];
                        if mem
                            .read(caller.as_context(), (base + 40) as usize, &mut flags_b)
                            .is_err()
                        {
                            return ERRNO_FAULT as u32;
                        }
                        if clock_id > 1 {
                            return ERRNO_INVAL as u32;
                        }
                        let flags = u16::from_le_bytes(flags_b);
                        let host = caller.data();
                        let local_now = host.local_monotonic_ns();
                        let wake = if (flags & 1) != 0 && clock_id == 0 {
                            let wall_off = i128::from(timeout)
                                - i128::from(epoch_ns)
                                - i128::from(host.cfg.clock_offset_ns);
                            if wall_off <= 0 {
                                0
                            } else {
                                local_monotonic_to_global_ns(
                                    wall_off as u64,
                                    0,
                                    host.cfg.clock_drift_ppm,
                                )
                            }
                        } else {
                            let local_wake = if (flags & 1) != 0 {
                                timeout
                            } else {
                                local_now.saturating_add(timeout)
                            };
                            local_monotonic_to_global_ns(
                                local_wake,
                                host.cfg.clock_offset_ns,
                                host.cfg.clock_drift_ppm,
                            )
                        };
                        min_wake = Some(min_wake.map_or(wake, |m| m.min(wake)));
                        subs.push((userdata, 0, Some(wake), ERRNO_SUCCESS, 0u64));
                    } else if tag[0] == 1 || tag[0] == 2 {
                        let Ok(fd) = read_u32(&mem, caller.as_context(), base + 16) else {
                            return ERRNO_FAULT as u32;
                        };
                        let (err, nbytes) = if fd <= 2 {
                            has_ready_fd = true;
                            let avail = if tag[0] == 1 && fd == 0 {
                                let host = caller.data();
                                host.cfg.stdin.len().saturating_sub(host.stdin_pos) as u64
                            } else if tag[0] == 2 && (fd == 1 || fd == 2) {
                                MAX_P1_IO_BYTES as u64
                            } else {
                                0
                            };
                            (ERRNO_SUCCESS, avail)
                        } else if let Some(entry) = caller.data().fds.get(&fd) {
                            has_ready_fd = true;
                            if (entry.rights_base & RIGHTS_POLL_FD_READWRITE) == 0 {
                                (ERRNO_NOTCAPABLE, 0)
                            } else {
                                let avail = if tag[0] == 1 {
                                    let st = entry
                                        .ino
                                        .map_or_else(
                                            || caller.data().vfs.stat(&entry.path),
                                            |ino| caller.data().vfs.stat_inode(ino),
                                        )
                                        .ok();
                                    st.map_or(0, |s| s.size.saturating_sub(entry.offset))
                                } else {
                                    MAX_P1_IO_BYTES as u64
                                };
                                (ERRNO_SUCCESS, avail)
                            }
                        } else {
                            has_ready_fd = true;
                            (ERRNO_BADF, 0)
                        };
                        subs.push((userdata, tag[0], None, err, nbytes));
                    } else {
                        return ERRNO_INVAL as u32;
                    }
                }
                if !has_ready_fd && let Some(wake) = min_wake {
                    let host = caller.data_mut();
                    if wake > host.now_ns {
                        host.now_ns = wake;
                        host.virtual_sleeps += 1;
                        host.sync_vfs_clock();
                        host.record_trace(trace_kind::TICK, nsubscriptions, [0u8; 32]);
                    }
                }
                let now_after = caller.data().now_ns;
                let mut emitted: u32 = 0;
                for &(userdata, ev_type, wake_opt, ev_err, nbytes) in &subs {
                    if let Some(wake) = wake_opt
                        && wake > now_after
                    {
                        continue;
                    }
                    let mut ev = [0u8; 32];
                    ev[0..8].copy_from_slice(&userdata.to_le_bytes());
                    ev[8..10].copy_from_slice(&ev_err.to_le_bytes());
                    ev[10] = ev_type;
                    if ev_type == 1 || ev_type == 2 {
                        ev[16..24].copy_from_slice(&nbytes.to_le_bytes());
                    }
                    if mem
                        .write(
                            caller.as_context_mut(),
                            (out_ptr + emitted * 32) as usize,
                            &ev,
                        )
                        .is_err()
                    {
                        return ERRNO_FAULT as u32;
                    }
                    emitted += 1;
                }
                if write_u32(&mem, caller.as_context_mut(), nevents_ptr, emitted).is_err() {
                    return ERRNO_FAULT as u32;
                }
                ERRNO_SUCCESS as u32
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_prestat_get",
            |mut caller: Caller<'_, DetWasiP1Host>, fd: u32, buf_ptr: u32| -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                if !caller.data().fds.get(&fd).is_some_and(|e| e.is_preopen) {
                    return ERRNO_BADF as u32;
                }
                let mut prestat = [0u8; 8];
                prestat[0] = 0; // PREOPENTYPE_DIR
                prestat[4..8].copy_from_slice(&1u32.to_le_bytes()); // len("/") == 1
                if mem
                    .write(caller.as_context_mut(), buf_ptr as usize, &prestat)
                    .is_err()
                {
                    return ERRNO_FAULT as u32;
                }
                ERRNO_SUCCESS as u32
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_prestat_dir_name",
            |mut caller: Caller<'_, DetWasiP1Host>, fd: u32, path_ptr: u32, path_len: u32| -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                if !caller.data().fds.get(&fd).is_some_and(|e| e.is_preopen) {
                    return ERRNO_BADF as u32;
                }
                if path_len < 1 {
                    return ERRNO_INVAL as u32;
                }
                if mem
                    .write(caller.as_context_mut(), path_ptr as usize, b"/")
                    .is_err()
                {
                    return ERRNO_FAULT as u32;
                }
                ERRNO_SUCCESS as u32
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_fdstat_get",
            |mut caller: Caller<'_, DetWasiP1Host>, fd: u32, stat_ptr: u32| -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let (ft, flags, rights_base, rights_inheriting): (u8, u16, u64, u64) = if fd == 0 {
                    (FILETYPE_CHARACTER_DEVICE, 0, RIGHTS_STDIN, 0)
                } else if fd == 1 || fd == 2 {
                    (FILETYPE_CHARACTER_DEVICE, 0, RIGHTS_STDOUT_STDERR, 0)
                } else if let Some(entry) = caller.data().fds.get(&fd) {
                    (
                        if entry.is_dir {
                            FILETYPE_DIRECTORY
                        } else {
                            FILETYPE_REGULAR_FILE
                        },
                        if entry.append { 1 } else { 0 },
                        entry.rights_base,
                        entry.rights_inheriting,
                    )
                } else {
                    return ERRNO_BADF as u32;
                };
                // fdstat is 24 bytes: filetype(1), pad(1), flags(2), pad(4), rights_base(8), rights_inheriting(8)
                let mut buf = [0u8; 24];
                buf[0] = ft;
                buf[2..4].copy_from_slice(&flags.to_le_bytes());
                buf[8..16].copy_from_slice(&rights_base.to_le_bytes());
                buf[16..24].copy_from_slice(&rights_inheriting.to_le_bytes());
                if mem
                    .write(caller.as_context_mut(), stat_ptr as usize, &buf)
                    .is_err()
                {
                    return ERRNO_FAULT as u32;
                }
                ERRNO_SUCCESS as u32
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_fdstat_set_flags",
            |mut caller: Caller<'_, DetWasiP1Host>, fd: u32, flags: u32| -> u32 {
                if let Some(entry) = caller.data_mut().fds.get_mut(&fd) {
                    if (entry.rights_base & RIGHTS_FD_FDSTAT_SET_FLAGS) == 0 {
                        return ERRNO_NOTCAPABLE as u32;
                    }
                    entry.append = (flags & 1) != 0;
                    ERRNO_SUCCESS as u32
                } else {
                    ERRNO_BADF as u32
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_fdstat_set_rights",
            |mut caller: Caller<'_, DetWasiP1Host>,
             fd: u32,
             fs_rights_base: u64,
             fs_rights_inheriting: u64|
             -> u32 {
                let Some(entry) = caller.data_mut().fds.get_mut(&fd) else {
                    return ERRNO_BADF as u32;
                };
                if (fs_rights_base & !entry.rights_base) != 0
                    || (fs_rights_inheriting & !entry.rights_inheriting) != 0
                {
                    return ERRNO_NOTCAPABLE as u32;
                }
                entry.rights_base = fs_rights_base;
                entry.rights_inheriting = fs_rights_inheriting;
                entry.readable = (fs_rights_base & RIGHTS_FD_READ) != 0;
                entry.writable = (fs_rights_base & RIGHTS_FD_WRITE) != 0;
                ERRNO_SUCCESS as u32
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_write",
            |mut caller: Caller<'_, DetWasiP1Host>,
             fd: u32,
             iovs_ptr: u32,
             iovs_len: u32,
             nwritten_ptr: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                // Validate fd, output pointer, and iovs BEFORE mutating stdout/stderr/VFS or latency.
                let file_entry = match fd {
                    1 | 2 => None,
                    _ => {
                        let Some(entry) = caller.data().fds.get(&fd).cloned() else {
                            return ERRNO_BADF as u32;
                        };
                        if entry.is_dir {
                            return ERRNO_ISDIR as u32;
                        }
                        if !entry.writable {
                            return ERRNO_NOTCAPABLE as u32;
                        }
                        Some(entry)
                    }
                };
                if let Err(e) = check_mem_range(&mem, caller.as_context(), nwritten_ptr, 4) {
                    return e as u32;
                }
                if iovs_len > MAX_P1_IOVS {
                    return ERRNO_INVAL as u32;
                }
                let Some(iovs_bytes) = iovs_len.checked_mul(8) else {
                    return ERRNO_FAULT as u32;
                };
                if let Err(e) = check_mem_range(&mem, caller.as_context(), iovs_ptr, iovs_bytes) {
                    return e as u32;
                }
                let mut payload = Vec::new();
                for i in 0..iovs_len {
                    let base = iovs_ptr + i * 8;
                    let buf_ptr = match read_u32(&mem, caller.as_context(), base) {
                        Ok(v) => v,
                        Err(e) => return e as u32,
                    };
                    let buf_len = match read_u32(&mem, caller.as_context(), base + 4) {
                        Ok(v) => v,
                        Err(e) => return e as u32,
                    };
                    if payload.len().saturating_add(buf_len as usize) > MAX_P1_IO_BYTES {
                        return ERRNO_INVAL as u32;
                    }
                    let range = match check_mem_range(&mem, caller.as_context(), buf_ptr, buf_len) {
                        Ok(r) => r,
                        Err(e) => return e as u32,
                    };
                    let Some(slice) = mem.data(caller.as_context()).get(range) else {
                        return ERRNO_FAULT as u32;
                    };
                    payload.extend_from_slice(slice);
                }
                let written = match fd {
                    1 => {
                        let data = caller.data_mut();
                        if append_bounded_stdio(&mut data.stdout, &payload) {
                            data.stdout_truncated = true;
                        }
                        payload.len()
                    }
                    2 => {
                        let data = caller.data_mut();
                        if append_bounded_stdio(&mut data.stderr, &payload) {
                            data.stderr_truncated = true;
                        }
                        payload.len()
                    }
                    _ => {
                        let entry = file_entry.expect("validated above");
                        caller.data_mut().sync_vfs_clock();
                        let res = if let Some(ino) = entry.ino {
                            if entry.append {
                                caller.data_mut().vfs.append_inode(ino, &payload)
                            } else {
                                caller
                                    .data_mut()
                                    .vfs
                                    .write_at_inode(ino, entry.offset, &payload)
                            }
                        } else if entry.append {
                            caller.data_mut().vfs.append(&entry.path, &payload)
                        } else {
                            caller
                                .data_mut()
                                .vfs
                                .write_at(&entry.path, entry.offset, &payload)
                        };
                        caller
                            .data_mut()
                            .charge_disk_latency(crate::vfs::DiskOpKind::Write);
                        match res {
                            Ok(n) => {
                                let new_end = entry
                                    .ino
                                    .map_or_else(
                                        || caller.data().vfs.stat(&entry.path),
                                        |ino| caller.data().vfs.stat_inode(ino),
                                    )
                                    .map(|s| s.size)
                                    .ok();
                                if let Some(e) = caller.data_mut().fds.get_mut(&fd) {
                                    if e.append {
                                        if let Some(sz) = new_end {
                                            e.offset = sz;
                                        }
                                    } else {
                                        e.offset = e.offset.saturating_add(n as u64);
                                    }
                                }
                                n
                            }
                            Err(e) => return map_vfs_err(e) as u32,
                        }
                    }
                };
                match write_u32(&mem, caller.as_context_mut(), nwritten_ptr, written as u32) {
                    Ok(()) => {
                        if caller.data().trace_enabled {
                            let (kind, merkle) = if fd <= 2 {
                                (trace_kind::COMMIT, [0u8; 32])
                            } else {
                                (trace_kind::DISK_WRITE, caller.data().vfs.merkle_root().0)
                            };
                            caller.data_mut().record_trace(kind, written as u32, merkle);
                        }
                        ERRNO_SUCCESS as u32
                    }
                    Err(e) => e as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_pwrite",
            |mut caller: Caller<'_, DetWasiP1Host>,
             fd: u32,
             iovs_ptr: u32,
             iovs_len: u32,
             offset: u64,
             nwritten_ptr: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let Some(entry) = caller.data().fds.get(&fd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if entry.is_dir {
                    return ERRNO_ISDIR as u32;
                }
                if !entry.writable {
                    return ERRNO_NOTCAPABLE as u32;
                }
                if (entry.rights_base & RIGHTS_FD_SEEK) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                if let Err(e) = check_mem_range(&mem, caller.as_context(), nwritten_ptr, 4) {
                    return e as u32;
                }
                if iovs_len > MAX_P1_IOVS {
                    return ERRNO_INVAL as u32;
                }
                let Some(iovs_bytes) = iovs_len.checked_mul(8) else {
                    return ERRNO_FAULT as u32;
                };
                if let Err(e) = check_mem_range(&mem, caller.as_context(), iovs_ptr, iovs_bytes) {
                    return e as u32;
                }
                let mut payload = Vec::new();
                for i in 0..iovs_len {
                    let base = iovs_ptr + i * 8;
                    let buf_ptr = match read_u32(&mem, caller.as_context(), base) {
                        Ok(v) => v,
                        Err(e) => return e as u32,
                    };
                    let buf_len = match read_u32(&mem, caller.as_context(), base + 4) {
                        Ok(v) => v,
                        Err(e) => return e as u32,
                    };
                    if payload.len().saturating_add(buf_len as usize) > MAX_P1_IO_BYTES {
                        return ERRNO_INVAL as u32;
                    }
                    let range = match check_mem_range(&mem, caller.as_context(), buf_ptr, buf_len) {
                        Ok(r) => r,
                        Err(e) => return e as u32,
                    };
                    let Some(slice) = mem.data(caller.as_context()).get(range) else {
                        return ERRNO_FAULT as u32;
                    };
                    payload.extend_from_slice(slice);
                }
                caller.data_mut().sync_vfs_clock();
                let res = if let Some(ino) = entry.ino {
                    caller.data_mut().vfs.write_at_inode(ino, offset, &payload)
                } else {
                    caller
                        .data_mut()
                        .vfs
                        .write_at(&entry.path, offset, &payload)
                };
                caller
                    .data_mut()
                    .charge_disk_latency(crate::vfs::DiskOpKind::Write);
                match res {
                    Ok(n) => match write_u32(&mem, caller.as_context_mut(), nwritten_ptr, n as u32)
                    {
                        Ok(()) => ERRNO_SUCCESS as u32,
                        Err(e) => e as u32,
                    },
                    Err(e) => map_vfs_err(e) as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_read",
            |mut caller: Caller<'_, DetWasiP1Host>,
             fd: u32,
             iovs_ptr: u32,
             iovs_len: u32,
             nread_ptr: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                // Validate fd even when iovs_len == 0, and validate all output pointers before
                // mutating stdin_pos, file offset, or charging disk latency.
                let file_entry = if fd == 0 {
                    None
                } else {
                    let Some(entry) = caller.data().fds.get(&fd).cloned() else {
                        return ERRNO_BADF as u32;
                    };
                    if entry.is_dir {
                        return ERRNO_ISDIR as u32;
                    }
                    if !entry.readable {
                        return ERRNO_NOTCAPABLE as u32;
                    }
                    Some(entry)
                };
                if let Err(e) = check_mem_range(&mem, caller.as_context(), nread_ptr, 4) {
                    return e as u32;
                }
                if iovs_len > MAX_P1_IOVS {
                    return ERRNO_INVAL as u32;
                }
                let Some(iovs_bytes) = iovs_len.checked_mul(8) else {
                    return ERRNO_FAULT as u32;
                };
                if let Err(e) = check_mem_range(&mem, caller.as_context(), iovs_ptr, iovs_bytes) {
                    return e as u32;
                }
                let mut iovs = Vec::with_capacity(iovs_len as usize);
                for i in 0..iovs_len {
                    let iov_off = iovs_ptr + i * 8;
                    let buf_ptr = match read_u32(&mem, caller.as_context(), iov_off) {
                        Ok(v) => v,
                        Err(e) => return e as u32,
                    };
                    let buf_len = match read_u32(&mem, caller.as_context(), iov_off + 4) {
                        Ok(v) => v,
                        Err(e) => return e as u32,
                    };
                    if buf_len > 0
                        && let Err(e) = check_mem_range(&mem, caller.as_context(), buf_ptr, buf_len)
                    {
                        return e as u32;
                    }
                    iovs.push((buf_ptr, buf_len));
                }
                let mut total = 0usize;
                for (buf_ptr, buf_len) in iovs {
                    if buf_len == 0 {
                        continue;
                    }
                    let budget = MAX_P1_IO_BYTES.saturating_sub(total);
                    if budget == 0 {
                        break;
                    }
                    let want = (buf_len as usize).min(budget);
                    let bytes = if let Some(ref entry) = file_entry {
                        let cur_off = caller
                            .data()
                            .fds
                            .get(&fd)
                            .map_or(entry.offset, |e| e.offset);
                        let r = if let Some(ino) = entry.ino {
                            caller.data_mut().vfs.read_at_inode(ino, cur_off, want)
                        } else {
                            caller
                                .data_mut()
                                .vfs
                                .read_at_with_faults(&entry.path, cur_off, want)
                        };
                        caller
                            .data_mut()
                            .charge_disk_latency(crate::vfs::DiskOpKind::Read);
                        match r {
                            Ok(b) => {
                                if let Some(e) = caller.data_mut().fds.get_mut(&fd) {
                                    e.offset = e.offset.saturating_add(b.len() as u64);
                                }
                                b
                            }
                            Err(e) => return map_vfs_err(e) as u32,
                        }
                    } else {
                        let host = caller.data_mut();
                        let rem = host.cfg.stdin.len().saturating_sub(host.stdin_pos);
                        let take = rem.min(want);
                        let slice = host.cfg.stdin[host.stdin_pos..host.stdin_pos + take].to_vec();
                        host.stdin_pos += take;
                        slice
                    };
                    if !bytes.is_empty()
                        && mem
                            .write(caller.as_context_mut(), buf_ptr as usize, &bytes)
                            .is_err()
                    {
                        return ERRNO_FAULT as u32;
                    }
                    total += bytes.len();
                    if bytes.len() < want {
                        break;
                    }
                }
                if let Err(e) = write_u32(&mem, caller.as_context_mut(), nread_ptr, total as u32) {
                    return e as u32;
                }
                ERRNO_SUCCESS as u32
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_pread",
            |mut caller: Caller<'_, DetWasiP1Host>,
             fd: u32,
             iovs_ptr: u32,
             iovs_len: u32,
             mut offset: u64,
             nread_ptr: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let Some(entry) = caller.data().fds.get(&fd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if entry.is_dir {
                    return ERRNO_ISDIR as u32;
                }
                if !entry.readable {
                    return ERRNO_NOTCAPABLE as u32;
                }
                if (entry.rights_base & RIGHTS_FD_SEEK) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                // Validate output pointers before issuing VFS reads or charging disk latency.
                if let Err(e) = check_mem_range(&mem, caller.as_context(), nread_ptr, 4) {
                    return e as u32;
                }
                if iovs_len > MAX_P1_IOVS {
                    return ERRNO_INVAL as u32;
                }
                let Some(iovs_bytes) = iovs_len.checked_mul(8) else {
                    return ERRNO_FAULT as u32;
                };
                if let Err(e) = check_mem_range(&mem, caller.as_context(), iovs_ptr, iovs_bytes) {
                    return e as u32;
                }
                let mut iovs = Vec::with_capacity(iovs_len as usize);
                for i in 0..iovs_len {
                    let iov_off = iovs_ptr + i * 8;
                    let buf_ptr = match read_u32(&mem, caller.as_context(), iov_off) {
                        Ok(v) => v,
                        Err(e) => return e as u32,
                    };
                    let buf_len = match read_u32(&mem, caller.as_context(), iov_off + 4) {
                        Ok(v) => v,
                        Err(e) => return e as u32,
                    };
                    if buf_len > 0
                        && let Err(e) = check_mem_range(&mem, caller.as_context(), buf_ptr, buf_len)
                    {
                        return e as u32;
                    }
                    iovs.push((buf_ptr, buf_len));
                }
                let mut total = 0usize;
                for (buf_ptr, buf_len) in iovs {
                    if buf_len == 0 {
                        continue;
                    }
                    let budget = MAX_P1_IO_BYTES.saturating_sub(total);
                    if budget == 0 {
                        break;
                    }
                    let want = (buf_len as usize).min(budget);
                    let r = if let Some(ino) = entry.ino {
                        caller.data_mut().vfs.read_at_inode(ino, offset, want)
                    } else {
                        caller
                            .data_mut()
                            .vfs
                            .read_at_with_faults(&entry.path, offset, want)
                    };
                    caller
                        .data_mut()
                        .charge_disk_latency(crate::vfs::DiskOpKind::Read);
                    let bytes = match r {
                        Ok(b) => b,
                        Err(e) => return map_vfs_err(e) as u32,
                    };
                    if !bytes.is_empty()
                        && mem
                            .write(caller.as_context_mut(), buf_ptr as usize, &bytes)
                            .is_err()
                    {
                        return ERRNO_FAULT as u32;
                    }
                    offset = offset.saturating_add(bytes.len() as u64);
                    total += bytes.len();
                    if bytes.len() < want {
                        break;
                    }
                }
                if let Err(e) = write_u32(&mem, caller.as_context_mut(), nread_ptr, total as u32) {
                    return e as u32;
                }
                ERRNO_SUCCESS as u32
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_seek",
            |mut caller: Caller<'_, DetWasiP1Host>,
             fd: u32,
             delta: i64,
             whence: u32,
             newoffset_ptr: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let Some(entry) = caller.data().fds.get(&fd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if entry.is_dir {
                    return ERRNO_ISDIR as u32;
                }
                let required_right = if whence == 1 && delta == 0 {
                    RIGHTS_FD_SEEK | RIGHTS_FD_TELL
                } else {
                    RIGHTS_FD_SEEK
                };
                if (entry.rights_base & required_right) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                let base: i128 = match whence {
                    0 => 0,
                    1 => entry.offset as i128,
                    2 => match entry.ino.map_or_else(
                        || caller.data().vfs.stat(&entry.path),
                        |ino| caller.data().vfs.stat_inode(ino),
                    ) {
                        Ok(st) => st.size as i128,
                        Err(e) => return map_vfs_err(e) as u32,
                    },
                    _ => return ERRNO_INVAL as u32,
                };
                let next = base + (delta as i128);
                if next < 0 || next > u64::MAX as i128 {
                    return ERRNO_INVAL as u32;
                }
                if let Err(e) = check_mem_range(&mem, caller.as_context(), newoffset_ptr, 8) {
                    return e as u32;
                }
                let new_off = next as u64;
                if let Some(e) = caller.data_mut().fds.get_mut(&fd) {
                    e.offset = new_off;
                }
                match write_u64(&mem, caller.as_context_mut(), newoffset_ptr, new_off) {
                    Ok(()) => ERRNO_SUCCESS as u32,
                    Err(e) => e as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_tell",
            |mut caller: Caller<'_, DetWasiP1Host>, fd: u32, offset_ptr: u32| -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let Some(entry) = caller.data().fds.get(&fd) else {
                    return ERRNO_BADF as u32;
                };
                if (entry.rights_base & (RIGHTS_FD_TELL | RIGHTS_FD_SEEK)) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                let off = entry.offset;
                match write_u64(&mem, caller.as_context_mut(), offset_ptr, off) {
                    Ok(()) => ERRNO_SUCCESS as u32,
                    Err(e) => e as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    for (name, required_right, data_only) in [
        ("fd_sync", RIGHTS_FD_SYNC, false),
        ("fd_datasync", RIGHTS_FD_DATASYNC, true),
    ] {
        linker
            .func_wrap(
                MOD,
                name,
                move |mut caller: Caller<'_, DetWasiP1Host>, fd: u32| -> u32 {
                    let Some(entry) = caller.data().fds.get(&fd).cloned() else {
                        return ERRNO_BADF as u32;
                    };
                    if (entry.rights_base & required_right) == 0 {
                        return ERRNO_NOTCAPABLE as u32;
                    }
                    let r = if let Some(ino) = entry.ino {
                        if data_only {
                            caller.data_mut().vfs.sync_inode_data(ino)
                        } else {
                            caller.data_mut().vfs.sync_inode(ino)
                        }
                    } else if data_only {
                        caller.data_mut().vfs.sync_file_data(&entry.path)
                    } else {
                        caller.data_mut().vfs.sync_file(&entry.path)
                    };
                    caller
                        .data_mut()
                        .charge_disk_latency(crate::vfs::DiskOpKind::Sync);
                    match r {
                        Ok(()) => {
                            if caller.data().trace_enabled {
                                let merkle = caller.data().vfs.merkle_root().0;
                                caller.data_mut().record_trace(
                                    trace_kind::SYNC_COMMIT,
                                    u32::from(data_only),
                                    merkle,
                                );
                            }
                            ERRNO_SUCCESS as u32
                        }
                        Err(e) => map_vfs_err(e) as u32,
                    }
                },
            )
            .map_err(|e| DetError::Simulation(e.to_string()))?;
    }

    linker
        .func_wrap(
            MOD,
            "fd_close",
            |mut caller: Caller<'_, DetWasiP1Host>, fd: u32| -> u32 {
                if fd <= 2 {
                    return ERRNO_SUCCESS as u32;
                }
                if let Some(removed) = caller.data_mut().fds.remove(&fd) {
                    if let Some(ino) = removed.ino {
                        caller.data_mut().vfs.release_open_inode(ino);
                    }
                    ERRNO_SUCCESS as u32
                } else {
                    ERRNO_BADF as u32
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_filestat_get",
            |mut caller: Caller<'_, DetWasiP1Host>, fd: u32, buf_ptr: u32| -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                if fd <= 2 {
                    let mut buf = [0u8; 64];
                    buf[16] = FILETYPE_CHARACTER_DEVICE;
                    buf[24..32].copy_from_slice(&1u64.to_le_bytes());
                    return if mem
                        .write(caller.as_context_mut(), buf_ptr as usize, &buf)
                        .is_ok()
                    {
                        ERRNO_SUCCESS as u32
                    } else {
                        ERRNO_FAULT as u32
                    };
                }
                let Some(entry) = caller.data().fds.get(&fd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if (entry.rights_base & RIGHTS_FD_FILESTAT_GET) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                let st_res = entry.ino.map_or_else(
                    || caller.data().vfs.stat(&entry.path),
                    |ino| caller.data().vfs.stat_inode(ino),
                );
                match st_res {
                    Ok(st) => match write_filestat(&mem, caller.as_context_mut(), buf_ptr, st) {
                        Ok(()) => ERRNO_SUCCESS as u32,
                        Err(e) => e as u32,
                    },
                    Err(e) => map_vfs_err(e) as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_filestat_set_size",
            |mut caller: Caller<'_, DetWasiP1Host>, fd: u32, size: u64| -> u32 {
                let Some(entry) = caller.data().fds.get(&fd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if entry.is_dir {
                    return ERRNO_ISDIR as u32;
                }
                if (entry.rights_base & RIGHTS_FD_FILESTAT_SET_SIZE) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                if !entry.writable {
                    return ERRNO_NOTCAPABLE as u32;
                }
                caller.data_mut().sync_vfs_clock();
                let sz_res = if let Some(ino) = entry.ino {
                    caller.data_mut().vfs.set_size_inode(ino, size)
                } else {
                    caller.data_mut().vfs.set_size(&entry.path, size)
                };
                match sz_res {
                    Ok(()) => ERRNO_SUCCESS as u32,
                    Err(e) => map_vfs_err(e) as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_filestat_set_times",
            |mut caller: Caller<'_, DetWasiP1Host>,
             fd: u32,
             atim: u64,
             mtim: u64,
             fst_flags: u32|
             -> u32 {
                let Some(entry) = caller.data().fds.get(&fd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if (entry.rights_base & RIGHTS_FD_FILESTAT_SET_TIMES) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                if (fst_flags & !0x0F) != 0 || (fst_flags & 3) == 3 || (fst_flags & 12) == 12 {
                    return ERRNO_INVAL as u32;
                }
                let now = caller.data().wall_clock_ns();
                let a = if (fst_flags & 2) != 0 {
                    Some(now)
                } else if (fst_flags & 1) != 0 {
                    Some(atim)
                } else {
                    None
                };
                let m = if (fst_flags & 8) != 0 {
                    Some(now)
                } else if (fst_flags & 4) != 0 {
                    Some(mtim)
                } else {
                    None
                };
                caller.data_mut().sync_vfs_clock();
                let tm_res = if let Some(ino) = entry.ino {
                    caller.data_mut().vfs.set_times_inode(ino, a, m)
                } else {
                    caller.data_mut().vfs.set_times(&entry.path, a, m, true)
                };
                match tm_res {
                    Ok(()) => ERRNO_SUCCESS as u32,
                    Err(e) => map_vfs_err(e) as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_readdir",
            |mut caller: Caller<'_, DetWasiP1Host>,
             fd: u32,
             buf_ptr: u32,
             buf_len: u32,
             cookie: u64,
             bufused_ptr: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let Some(entry) = caller.data().fds.get(&fd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if !entry.is_dir {
                    return ERRNO_NOTDIR as u32;
                }
                if (entry.rights_base & RIGHTS_FD_READDIR) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                if let Err(e) = check_mem_range(&mem, caller.as_context(), bufused_ptr, 4) {
                    return e as u32;
                }
                if buf_len > 0
                    && let Err(e) = check_mem_range(&mem, caller.as_context(), buf_ptr, buf_len)
                {
                    return e as u32;
                }
                let entries = match caller.data().vfs.readdir(&entry.path) {
                    Ok(e) => e,
                    Err(e) => return map_vfs_err(e) as u32,
                };
                let mut out = Vec::new();
                for (idx, item) in entries.into_iter().enumerate().skip(cookie as usize) {
                    let next_cookie = (idx + 1) as u64;
                    let name_bytes = item.name.as_bytes();
                    let mut hdr = [0u8; 24];
                    let child_path = if entry.path == "/" {
                        format!("/{}", item.name)
                    } else {
                        format!("{}/{}", entry.path, item.name)
                    };
                    let ino = caller
                        .data()
                        .vfs
                        .stat_with_follow(&child_path, false)
                        .map(|s| s.ino)
                        .unwrap_or(next_cookie);
                    hdr[0..8].copy_from_slice(&next_cookie.to_le_bytes());
                    hdr[8..16].copy_from_slice(&ino.to_le_bytes());
                    hdr[16..20].copy_from_slice(&(name_bytes.len() as u32).to_le_bytes());
                    hdr[20] = match item.file_type {
                        VfsFileType::Directory => FILETYPE_DIRECTORY,
                        VfsFileType::RegularFile => FILETYPE_REGULAR_FILE,
                        VfsFileType::SymbolicLink => FILETYPE_SYMBOLIC_LINK,
                    };
                    if out.len() + 24 + name_bytes.len() > buf_len as usize {
                        let rem = (buf_len as usize).saturating_sub(out.len());
                        let mut full = Vec::with_capacity(24 + name_bytes.len());
                        full.extend_from_slice(&hdr);
                        full.extend_from_slice(name_bytes);
                        out.extend_from_slice(&full[..rem]);
                        break;
                    }
                    out.extend_from_slice(&hdr);
                    out.extend_from_slice(name_bytes);
                }
                if !out.is_empty()
                    && mem
                        .write(caller.as_context_mut(), buf_ptr as usize, &out)
                        .is_err()
                {
                    return ERRNO_FAULT as u32;
                }
                match write_u32(&mem, caller.as_context_mut(), bufused_ptr, out.len() as u32) {
                    Ok(()) => ERRNO_SUCCESS as u32,
                    Err(e) => e as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "path_open",
            |mut caller: Caller<'_, DetWasiP1Host>,
             dirfd: u32,
             dirflags: u32,
             path_ptr: u32,
             path_len: u32,
             oflags: u32,
             fs_rights_base: u64,
             fs_rights_inheriting: u64,
             fdflags: u32,
             opened_fd_ptr: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let Some(dir) = caller.data().fds.get(&dirfd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if !dir.is_dir {
                    return ERRNO_NOTDIR as u32;
                }
                if (dir.rights_base & RIGHTS_PATH_OPEN) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                let follow = (dirflags & 1) != 0;
                let create = (oflags & 1) != 0;
                let directory = (oflags & 2) != 0;
                let excl = (oflags & 4) != 0;
                let trunc = (oflags & 8) != 0;
                if (fdflags & !0x1F) != 0 {
                    return ERRNO_INVAL as u32;
                }
                let append = (fdflags & 1) != 0;
                if directory && (create || trunc) {
                    return ERRNO_ISDIR as u32;
                }
                if create && (dir.rights_base & RIGHTS_PATH_CREATE_FILE) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                if trunc && (dir.rights_base & RIGHTS_PATH_FILESTAT_SET_SIZE) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                if let Err(e) = check_mem_range(&mem, caller.as_context(), opened_fd_ptr, 4) {
                    return e as u32;
                }
                let rel = match read_str(&mem, caller.as_context(), path_ptr, path_len) {
                    Ok(s) => s,
                    Err(e) => return e as u32,
                };
                let full = match resolve_contained_path(&caller.data().vfs, &dir.path, &rel, follow)
                {
                    Ok(p) => p,
                    Err(e) => return map_vfs_err(e) as u32,
                };
                caller.data_mut().sync_vfs_clock();
                let (resolved, is_dir) = if directory {
                    match caller.data().vfs.stat_with_follow(&full, follow) {
                        Ok(st) if st.file_type == VfsFileType::Directory => (full, true),
                        Ok(_) => return ERRNO_NOTDIR as u32,
                        Err(e) => return map_vfs_err(e) as u32,
                    }
                } else {
                    match caller.data().vfs.stat_with_follow(&full, follow) {
                        Ok(st) if st.file_type == VfsFileType::Directory && !create && !trunc => {
                            (full, true)
                        }
                        _ => match caller
                            .data_mut()
                            .vfs
                            .open_file_with_follow(&full, create, excl, trunc, follow)
                        {
                            Ok(p) => (p, false),
                            Err(e) => return map_vfs_err(e) as u32,
                        },
                    }
                };
                let rights_base = fs_rights_base & dir.rights_inheriting;
                if is_dir && (rights_base & RIGHTS_FD_WRITE) != 0 {
                    return ERRNO_ISDIR as u32;
                }
                let rights_inheriting = fs_rights_inheriting & dir.rights_inheriting;
                let readable = (rights_base & RIGHTS_FD_READ) != 0;
                let writable = (rights_base & RIGHTS_FD_WRITE) != 0;
                let ino = if is_dir {
                    None
                } else {
                    caller.data().vfs.stat(&resolved).ok().map(|s| s.ino)
                };
                if let Some(ino) = ino {
                    caller.data_mut().vfs.retain_open_inode(ino);
                }
                let new_fd = caller.data_mut().alloc_fd(P1Fd {
                    path: resolved,
                    ino,
                    is_dir,
                    is_preopen: false,
                    offset: 0,
                    append,
                    readable,
                    writable,
                    rights_base,
                    rights_inheriting,
                });
                if write_u32(&mem, caller.as_context_mut(), opened_fd_ptr, new_fd).is_err() {
                    if let Some(removed) = caller.data_mut().fds.remove(&new_fd)
                        && let Some(ino) = removed.ino
                    {
                        caller.data_mut().vfs.release_open_inode(ino);
                    }
                    return ERRNO_FAULT as u32;
                }
                ERRNO_SUCCESS as u32
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "path_create_directory",
            |mut caller: Caller<'_, DetWasiP1Host>,
             dirfd: u32,
             path_ptr: u32,
             path_len: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let Some(dir) = caller.data().fds.get(&dirfd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if !dir.is_dir {
                    return ERRNO_NOTDIR as u32;
                }
                if (dir.rights_base & RIGHTS_PATH_CREATE_DIRECTORY) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                let rel = match read_str(&mem, caller.as_context(), path_ptr, path_len) {
                    Ok(s) => s,
                    Err(e) => return e as u32,
                };
                let full = match resolve_contained_path(&caller.data().vfs, &dir.path, &rel, false)
                {
                    Ok(p) => p,
                    Err(e) => return map_vfs_err(e) as u32,
                };
                caller.data_mut().sync_vfs_clock();
                match caller.data_mut().vfs.mkdir(&full) {
                    Ok(()) => ERRNO_SUCCESS as u32,
                    Err(e) => map_vfs_err(e) as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "path_remove_directory",
            |mut caller: Caller<'_, DetWasiP1Host>,
             dirfd: u32,
             path_ptr: u32,
             path_len: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let Some(dir) = caller.data().fds.get(&dirfd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if !dir.is_dir {
                    return ERRNO_NOTDIR as u32;
                }
                if (dir.rights_base & RIGHTS_PATH_REMOVE_DIRECTORY) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                let rel = match read_str(&mem, caller.as_context(), path_ptr, path_len) {
                    Ok(s) => s,
                    Err(e) => return e as u32,
                };
                let full = match resolve_contained_path(&caller.data().vfs, &dir.path, &rel, false)
                {
                    Ok(p) => p,
                    Err(e) => return map_vfs_err(e) as u32,
                };
                caller.data_mut().sync_vfs_clock();
                match caller.data_mut().vfs.rmdir(&full) {
                    Ok(()) => ERRNO_SUCCESS as u32,
                    Err(e) => map_vfs_err(e) as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "path_unlink_file",
            |mut caller: Caller<'_, DetWasiP1Host>,
             dirfd: u32,
             path_ptr: u32,
             path_len: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let Some(dir) = caller.data().fds.get(&dirfd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if !dir.is_dir {
                    return ERRNO_NOTDIR as u32;
                }
                if (dir.rights_base & RIGHTS_PATH_UNLINK_FILE) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                let rel = match read_str(&mem, caller.as_context(), path_ptr, path_len) {
                    Ok(s) => s,
                    Err(e) => return e as u32,
                };
                let full = match resolve_contained_path(&caller.data().vfs, &dir.path, &rel, false)
                {
                    Ok(p) => p,
                    Err(e) => return map_vfs_err(e) as u32,
                };
                caller.data_mut().sync_vfs_clock();
                match caller.data_mut().vfs.unlink(&full) {
                    Ok(()) => ERRNO_SUCCESS as u32,
                    Err(e) => map_vfs_err(e) as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "path_rename",
            |mut caller: Caller<'_, DetWasiP1Host>,
             old_fd: u32,
             old_ptr: u32,
             old_len: u32,
             new_fd: u32,
             new_ptr: u32,
             new_len: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let Some(d1) = caller.data().fds.get(&old_fd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                let Some(d2) = caller.data().fds.get(&new_fd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if !d1.is_dir || !d2.is_dir {
                    return ERRNO_NOTDIR as u32;
                }
                if (d1.rights_base & RIGHTS_PATH_RENAME_SOURCE) == 0
                    || (d2.rights_base & RIGHTS_PATH_RENAME_TARGET) == 0
                {
                    return ERRNO_NOTCAPABLE as u32;
                }
                let r1 = match read_str(&mem, caller.as_context(), old_ptr, old_len) {
                    Ok(s) => s,
                    Err(e) => return e as u32,
                };
                let r2 = match read_str(&mem, caller.as_context(), new_ptr, new_len) {
                    Ok(s) => s,
                    Err(e) => return e as u32,
                };
                let p1 = match resolve_contained_path(&caller.data().vfs, &d1.path, &r1, false) {
                    Ok(p) => p,
                    Err(e) => return map_vfs_err(e) as u32,
                };
                let p2 = match resolve_contained_path(&caller.data().vfs, &d2.path, &r2, false) {
                    Ok(p) => p,
                    Err(e) => return map_vfs_err(e) as u32,
                };
                caller.data_mut().sync_vfs_clock();
                match caller.data_mut().vfs.rename(&p1, &p2) {
                    Ok(()) => ERRNO_SUCCESS as u32,
                    Err(e) => map_vfs_err(e) as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "path_filestat_get",
            |mut caller: Caller<'_, DetWasiP1Host>,
             dirfd: u32,
             flags: u32,
             path_ptr: u32,
             path_len: u32,
             buf_ptr: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let Some(dir) = caller.data().fds.get(&dirfd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if !dir.is_dir {
                    return ERRNO_NOTDIR as u32;
                }
                if (dir.rights_base & RIGHTS_PATH_FILESTAT_GET) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                let rel = match read_str(&mem, caller.as_context(), path_ptr, path_len) {
                    Ok(s) => s,
                    Err(e) => return e as u32,
                };
                let follow = (flags & 1) != 0;
                let full = match resolve_contained_path(&caller.data().vfs, &dir.path, &rel, follow)
                {
                    Ok(p) => p,
                    Err(e) => return map_vfs_err(e) as u32,
                };
                match caller.data().vfs.stat_with_follow(&full, follow) {
                    Ok(st) => match write_filestat(&mem, caller.as_context_mut(), buf_ptr, st) {
                        Ok(()) => ERRNO_SUCCESS as u32,
                        Err(e) => e as u32,
                    },
                    Err(e) => map_vfs_err(e) as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "path_filestat_set_times",
            |mut caller: Caller<'_, DetWasiP1Host>,
             dirfd: u32,
             flags: u32,
             path_ptr: u32,
             path_len: u32,
             atim: u64,
             mtim: u64,
             fst_flags: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let Some(dir) = caller.data().fds.get(&dirfd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if !dir.is_dir {
                    return ERRNO_NOTDIR as u32;
                }
                if (dir.rights_base & RIGHTS_PATH_FILESTAT_SET_TIMES) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                let rel = match read_str(&mem, caller.as_context(), path_ptr, path_len) {
                    Ok(s) => s,
                    Err(e) => return e as u32,
                };
                let follow = (flags & 1) != 0;
                let full = match resolve_contained_path(&caller.data().vfs, &dir.path, &rel, follow)
                {
                    Ok(p) => p,
                    Err(e) => return map_vfs_err(e) as u32,
                };
                if (fst_flags & !0x0F) != 0 || (fst_flags & 3) == 3 || (fst_flags & 12) == 12 {
                    return ERRNO_INVAL as u32;
                }
                let now = caller.data().wall_clock_ns();
                let a = if (fst_flags & 2) != 0 {
                    Some(now)
                } else if (fst_flags & 1) != 0 {
                    Some(atim)
                } else {
                    None
                };
                let m = if (fst_flags & 8) != 0 {
                    Some(now)
                } else if (fst_flags & 4) != 0 {
                    Some(mtim)
                } else {
                    None
                };
                caller.data_mut().sync_vfs_clock();
                match caller.data_mut().vfs.set_times(&full, a, m, follow) {
                    Ok(()) => ERRNO_SUCCESS as u32,
                    Err(e) => map_vfs_err(e) as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "path_symlink",
            |mut caller: Caller<'_, DetWasiP1Host>,
             old_ptr: u32,
             old_len: u32,
             dirfd: u32,
             new_ptr: u32,
             new_len: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let Some(dir) = caller.data().fds.get(&dirfd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if !dir.is_dir {
                    return ERRNO_NOTDIR as u32;
                }
                if (dir.rights_base & RIGHTS_PATH_SYMLINK) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                let target = match read_str(&mem, caller.as_context(), old_ptr, old_len) {
                    Ok(s) => s,
                    Err(e) => return e as u32,
                };
                let rel = match read_str(&mem, caller.as_context(), new_ptr, new_len) {
                    Ok(s) => s,
                    Err(e) => return e as u32,
                };
                if let Err(e) = validate_symlink_target(&target) {
                    return map_vfs_err(e) as u32;
                }
                let full = match resolve_contained_path(&caller.data().vfs, &dir.path, &rel, false)
                {
                    Ok(p) => p,
                    Err(e) => return map_vfs_err(e) as u32,
                };
                caller.data_mut().sync_vfs_clock();
                match caller.data_mut().vfs.symlink(&target, &full) {
                    Ok(()) => ERRNO_SUCCESS as u32,
                    Err(e) => map_vfs_err(e) as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "path_readlink",
            |mut caller: Caller<'_, DetWasiP1Host>,
             dirfd: u32,
             path_ptr: u32,
             path_len: u32,
             buf_ptr: u32,
             buf_len: u32,
             bufused_ptr: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let Some(dir) = caller.data().fds.get(&dirfd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if !dir.is_dir {
                    return ERRNO_NOTDIR as u32;
                }
                if (dir.rights_base & RIGHTS_PATH_READLINK) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                if let Err(e) = check_mem_range(&mem, caller.as_context(), bufused_ptr, 4) {
                    return e as u32;
                }
                if buf_len > 0
                    && let Err(e) = check_mem_range(&mem, caller.as_context(), buf_ptr, buf_len)
                {
                    return e as u32;
                }
                let rel = match read_str(&mem, caller.as_context(), path_ptr, path_len) {
                    Ok(s) => s,
                    Err(e) => return e as u32,
                };
                let full = match resolve_contained_path(&caller.data().vfs, &dir.path, &rel, false)
                {
                    Ok(p) => p,
                    Err(e) => return map_vfs_err(e) as u32,
                };
                match caller.data().vfs.readlink(&full) {
                    Ok(target) => {
                        if let Err(e) = validate_contained_symlink_target(&dir.path, &full, &target)
                        {
                            return map_vfs_err(e) as u32;
                        }
                        let bytes = target.as_bytes();
                        let take = bytes.len().min(buf_len as usize);
                        if mem
                            .write(caller.as_context_mut(), buf_ptr as usize, &bytes[..take])
                            .is_err()
                        {
                            return ERRNO_FAULT as u32;
                        }
                        match write_u32(&mem, caller.as_context_mut(), bufused_ptr, take as u32) {
                            Ok(()) => ERRNO_SUCCESS as u32,
                            Err(e) => e as u32,
                        }
                    }
                    Err(e) => map_vfs_err(e) as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_advise",
            |caller: Caller<'_, DetWasiP1Host>, fd: u32, _off: u64, _len: u64, _adv: u32| -> u32 {
                if fd <= 2 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                let Some(entry) = caller.data().fds.get(&fd) else {
                    return ERRNO_BADF as u32;
                };
                if (entry.rights_base & RIGHTS_FD_ADVISE) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                ERRNO_SUCCESS as u32
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_allocate",
            |mut caller: Caller<'_, DetWasiP1Host>, fd: u32, offset: u64, len: u64| -> u32 {
                let Some(entry) = caller.data().fds.get(&fd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if entry.is_dir {
                    return ERRNO_ISDIR as u32;
                }
                if (entry.rights_base & RIGHTS_FD_ALLOCATE) == 0 {
                    return ERRNO_NOTCAPABLE as u32;
                }
                if !entry.writable {
                    return ERRNO_NOTCAPABLE as u32;
                }
                let cur = match entry.ino.map_or_else(
                    || caller.data().vfs.stat(&entry.path),
                    |ino| caller.data().vfs.stat_inode(ino),
                ) {
                    Ok(st) => st.size,
                    Err(e) => return map_vfs_err(e) as u32,
                };
                let Some(target) = offset.checked_add(len) else {
                    return ERRNO_FBIG as u32;
                };
                if target > cur {
                    caller.data_mut().sync_vfs_clock();
                    let res = if let Some(ino) = entry.ino {
                        caller.data_mut().vfs.set_size_inode(ino, target)
                    } else {
                        caller.data_mut().vfs.set_size(&entry.path, target)
                    };
                    caller
                        .data_mut()
                        .charge_disk_latency(crate::vfs::DiskOpKind::Write);
                    if let Err(e) = res {
                        return map_vfs_err(e) as u32;
                    }
                }
                ERRNO_SUCCESS as u32
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "path_link",
            |mut caller: Caller<'_, DetWasiP1Host>,
             old_fd: u32,
             old_flags: u32,
             old_ptr: u32,
             old_len: u32,
             new_fd: u32,
             new_ptr: u32,
             new_len: u32|
             -> u32 {
                let Some(mem) = get_mem(&mut caller) else {
                    return ERRNO_INVAL as u32;
                };
                let Some(old_entry) = caller.data().fds.get(&old_fd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                let Some(new_entry) = caller.data().fds.get(&new_fd).cloned() else {
                    return ERRNO_BADF as u32;
                };
                if !old_entry.is_dir || !new_entry.is_dir {
                    return ERRNO_NOTDIR as u32;
                }
                if (old_entry.rights_base & RIGHTS_PATH_LINK_SOURCE) == 0
                    || (new_entry.rights_base & RIGHTS_PATH_LINK_TARGET) == 0
                {
                    return ERRNO_NOTCAPABLE as u32;
                }
                let (old_base, new_base) = (old_entry.path, new_entry.path);
                let old_rel = match read_str(&mem, caller.as_context(), old_ptr, old_len) {
                    Ok(s) => s,
                    Err(e) => return e as u32,
                };
                let new_rel = match read_str(&mem, caller.as_context(), new_ptr, new_len) {
                    Ok(s) => s,
                    Err(e) => return e as u32,
                };
                let follow = (old_flags & 1) != 0;
                let old_full =
                    match resolve_contained_path(&caller.data().vfs, &old_base, &old_rel, follow) {
                        Ok(p) => p,
                        Err(e) => return map_vfs_err(e) as u32,
                    };
                let new_full =
                    match resolve_contained_path(&caller.data().vfs, &new_base, &new_rel, false) {
                        Ok(p) => p,
                        Err(e) => return map_vfs_err(e) as u32,
                    };
                caller.data_mut().sync_vfs_clock();
                match caller.data_mut().vfs.link_at(&old_full, &new_full, follow) {
                    Ok(()) => ERRNO_SUCCESS as u32,
                    Err(e) => map_vfs_err(e) as u32,
                }
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    linker
        .func_wrap(
            MOD,
            "fd_renumber",
            |mut caller: Caller<'_, DetWasiP1Host>, from: u32, to: u32| -> u32 {
                if from <= 2 || to <= 2 {
                    return ERRNO_BADF as u32;
                }
                if !caller.data().fds.contains_key(&from) || !caller.data().fds.contains_key(&to) {
                    return ERRNO_BADF as u32;
                }
                if from == to {
                    return ERRNO_SUCCESS as u32;
                }
                if let Some(entry) = caller.data_mut().fds.remove(&from)
                    && let Some(replaced) = caller.data_mut().fds.insert(to, entry)
                    && let Some(ino) = replaced.ino
                {
                    caller.data_mut().vfs.release_open_inode(ino);
                }
                ERRNO_SUCCESS as u32
            },
        )
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    Ok(())
}

/// Result of a traced WASI Preview 1 execution, pairing [`WasiRunOutcome`] with its deterministic
/// syscall/event timeline for Studio scrubbing and audit exports.
#[derive(Debug, Clone)]
pub struct WasiP1TracedOutcome {
    /// Final execution outcome (identical to [`run_wasip1_bytes`]).
    pub outcome: WasiRunOutcome,
    /// Ordered deterministic event timeline recorded without perturbing guest fuel, RNG, or clock.
    pub trace_entries: Vec<TraceEntry>,
}

fn run_wasip1_bytes_inner(
    wasm_bytes: &[u8],
    cfg: DetWasiConfig,
    vfs: &mut DetVfs,
    trace_enabled: bool,
) -> Result<(WasiRunOutcome, Vec<TraceEntry>), DetError> {
    let engine = build_wasip1_engine()?;
    let module = Module::new(&engine, wasm_bytes)
        .map_err(|e| DetError::Simulation(format!("compile wasip1 module: {e}")))?;
    let mut linker: Linker<DetWasiP1Host> = Linker::new(&engine);
    link_wasip1(&mut linker)?;

    let fuel_budget = cfg.fuel_budget;
    let node_id = cfg.node_id;
    let mut host = DetWasiP1Host::new(cfg, vfs.clone());
    host.trace_enabled = trace_enabled;
    let mut store = Store::new(&engine, host);
    store.limiter(|h| &mut h.limits);
    store
        .set_fuel(fuel_budget)
        .map_err(|e| DetError::Simulation(e.to_string()))?;

    let instance = linker
        .instantiate(&mut store, &module)
        .map_err(|e| DetError::Simulation(format!("instantiate wasip1 module: {e}")))?;
    let start = instance
        .get_typed_func::<(), ()>(&mut store, "_start")
        .map_err(|e| DetError::Simulation(format!("missing _start export: {e}")))?;

    let exit_code = match start.call(&mut store, ()) {
        Ok(()) => 0,
        Err(err) => {
            if let Some(exit) = err.downcast_ref::<WasiP1Exit>() {
                exit.0
            } else {
                return Err(DetError::Simulation(format!("wasip1 _start trap: {err}")));
            }
        }
    };

    let remaining_fuel = store.get_fuel().unwrap_or(0);
    let data = store.data_mut();
    data.release_all_open_inodes();
    *vfs = data.vfs.clone();
    let vfs_merkle_root = vfs.merkle_root();
    let mut trace_entries = std::mem::take(&mut data.trace_events);
    let outcome = WasiRunOutcome {
        node_id,
        exit_code,
        final_time: SimTimeNs(data.now_ns),
        virtual_sleeps: data.virtual_sleeps,
        fuel_consumed: fuel_budget.saturating_sub(remaining_fuel),
        stdout: data.stdout.clone(),
        stderr: data.stderr.clone(),
        vfs_merkle_root,
        sockets_merkle_root: PageHash::ZERO,
        coverage: None,
        cmplog_sample: Vec::new(),
    };
    if trace_enabled {
        let markers = parse_wasi_property_markers(&outcome.stdout, &outcome.stderr);
        let truncation_violation = usize::from(data.stdout_truncated || data.stderr_truncated);
        let violation_count =
            markers.always_violations.len() + markers.unreachable_hits.len() + truncation_violation;
        for _ in 0..violation_count {
            let seq_id = trace_entries.len() as u64;
            trace_entries.push(TraceEntry {
                seq_id,
                sim_time_ns: outcome.final_time.0,
                node_id: detwasm_types::node_sentinel::to_legacy_u16(node_id.0),
                event_kind: trace_kind::VIOLATION,
                flags: 0,
                payload_hash: [0u8; 16],
                payload_ref: 0,
                state_merkle_root: vfs_merkle_root.0,
            });
        }
        if trace_entries.is_empty() {
            trace_entries.push(TraceEntry {
                seq_id: 0,
                sim_time_ns: outcome.final_time.0,
                node_id: detwasm_types::node_sentinel::to_legacy_u16(node_id.0),
                event_kind: if exit_code == 0 {
                    trace_kind::COMMIT
                } else {
                    trace_kind::NODE_CRASH
                },
                flags: exit_code as u32,
                payload_hash: [0u8; 16],
                payload_ref: 0,
                state_merkle_root: vfs_merkle_root.0,
            });
        }
    }
    Ok((outcome, trace_entries))
}

/// Run an unmodified `wasm32-wasip1` core module (`_start`) deterministically.
pub fn run_wasip1_bytes(
    wasm_bytes: &[u8],
    cfg: DetWasiConfig,
    vfs: &mut DetVfs,
) -> Result<WasiRunOutcome, DetError> {
    let (outcome, _) = run_wasip1_bytes_inner(wasm_bytes, cfg, vfs, false)?;
    Ok(outcome)
}

/// Run an unmodified `wasm32-wasip1` core module (`_start`) deterministically while recording an
/// event-level [`TraceEntry`] timeline for Studio scrubbing and inspection.
pub fn run_wasip1_bytes_traced(
    wasm_bytes: &[u8],
    cfg: DetWasiConfig,
    vfs: &mut DetVfs,
) -> Result<WasiP1TracedOutcome, DetError> {
    let (outcome, trace_entries) = run_wasip1_bytes_inner(wasm_bytes, cfg, vfs, true)?;
    Ok(WasiP1TracedOutcome {
        outcome,
        trace_entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use detwasm_types::{NodeId, Seed64};

    #[test]
    fn wasip1_core_module_clock_rng_sleep_and_stdout_are_deterministic() {
        // Minimal WASI Preview 1 core module: reads 8 random bytes, sleeps 5ms via poll_oneoff,
        // reads monotonic clock, and writes "ok\n" to stdout.
        let wat = r#"
            (module
              (import "wasi_snapshot_preview1" "random_get" (func $rand (param i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "clock_time_get" (func $clock (param i32 i64 i32) (result i32)))
              (import "wasi_snapshot_preview1" "poll_oneoff" (func $poll (param i32 i32 i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 16) "ok\n")
              (func (export "_start")
                ;; random_get(64, 8)
                (drop (call $rand (i32.const 64) (i32.const 8)))
                ;; poll_oneoff subscription at 128: clock_id=1 (monotonic), timeout=5_000_000ns at +24
                (i32.store (i32.const 144) (i32.const 1))
                (i64.store (i32.const 152) (i64.const 5000000))
                (drop (call $poll (i32.const 128) (i32.const 256) (i32.const 1) (i32.const 300)))
                ;; clock_time_get(monotonic=1, 0, 80)
                (drop (call $clock (i32.const 1) (i64.const 0) (i32.const 80)))
                ;; fd_write(1, iov@0 -> {ptr:16, len:3}, 1, 32)
                (i32.store (i32.const 0) (i32.const 16))
                (i32.store (i32.const 4) (i32.const 3))
                (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 32)))
              )
            )
        "#;
        let wasm = wat::parse_str(wat).expect("parse wasip1 wat");
        let cfg = DetWasiConfig {
            seed: Seed64(42),
            node_id: NodeId(0),
            ..DetWasiConfig::default()
        };
        let mut vfs1 = DetVfs::new();
        let mut vfs2 = DetVfs::new();
        let r1 = run_wasip1_bytes(&wasm, cfg.clone(), &mut vfs1).expect("run 1");
        let r2 = run_wasip1_bytes(&wasm, cfg, &mut vfs2).expect("run 2");
        assert_eq!(r1.exit_code, 0);
        assert_eq!(r1.stdout, b"ok\n");
        assert_eq!(r1.final_time, SimTimeNs(5_000_000));
        assert_eq!(r1.virtual_sleeps, 1);
        assert_eq!(r1.fuel_consumed, r2.fuel_consumed);
        assert_eq!(r1.vfs_merkle_root, r2.vfs_merkle_root);
    }

    #[test]
    fn wasip1_proc_exit_captures_exit_code_and_stderr() {
        let wat = r#"
            (module
              (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
              (memory (export "memory") 1)
              (data (i32.const 16) "err!\n")
              (func (export "_start")
                (i32.store (i32.const 0) (i32.const 16))
                (i32.store (i32.const 4) (i32.const 5))
                (drop (call $write (i32.const 2) (i32.const 0) (i32.const 1) (i32.const 32)))
                (call $exit (i32.const 42))
              )
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let mut vfs = DetVfs::new();
        let out = run_wasip1_bytes(&wasm, DetWasiConfig::default(), &mut vfs).unwrap();
        assert_eq!(out.exit_code, 42);
        assert_eq!(out.stderr, b"err!\n");
    }

    #[test]
    fn wasip1_stdin_read_echoes_to_stdout() {
        let wat = r#"
            (module
              (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (func (export "_start")
                ;; iov at 0 -> {ptr: 64, len: 32}
                (i32.store (i32.const 0) (i32.const 64))
                (i32.store (i32.const 4) (i32.const 32))
                (drop (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 16)))
                ;; write back exact nread stored at 16
                (i32.store (i32.const 4) (i32.load (i32.const 16)))
                (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 20)))
              )
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let cfg = DetWasiConfig {
            stdin: b"hello-stdin".to_vec(),
            ..DetWasiConfig::default()
        };
        let mut vfs = DetVfs::new();
        let out = run_wasip1_bytes(&wasm, cfg, &mut vfs).unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, b"hello-stdin");
    }

    #[test]
    fn wasip1_args_and_environ_sizes_and_get_roundtrip() {
        let wat = r#"
            (module
              (import "wasi_snapshot_preview1" "args_sizes_get" (func $as (param i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "args_get" (func $ag (param i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "environ_sizes_get" (func $es (param i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "environ_get" (func $eg (param i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
              (memory (export "memory") 1)
              (func (export "_start")
                (drop (call $as (i32.const 0) (i32.const 4)))
                (drop (call $ag (i32.const 64) (i32.const 128)))
                (drop (call $es (i32.const 8) (i32.const 12)))
                (drop (call $eg (i32.const 256) (i32.const 320)))
                ;; Exit with argc * 10 + envc so host can assert both counts.
                (call $exit
                  (i32.add
                    (i32.mul (i32.load (i32.const 0)) (i32.const 10))
                    (i32.load (i32.const 8))
                  )
                )
              )
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let cfg = DetWasiConfig {
            args: vec!["prog".into(), "--flag".into()],
            env: vec![
                ("K1".into(), "V1".into()),
                ("K2".into(), "V2".into()),
                ("K3".into(), "V3".into()),
            ],
            ..DetWasiConfig::default()
        };
        let mut vfs = DetVfs::new();
        let out = run_wasip1_bytes(&wasm, cfg, &mut vfs).unwrap();
        assert_eq!(out.exit_code, 23); // 2 args * 10 + 3 env vars
    }

    #[test]
    fn wasip1_vfs_open_write_sync_and_read_persists_in_detvfs() {
        let wat = r#"
            (module
              (import "wasi_snapshot_preview1" "path_open"
                (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "fd_sync" (func $sync (param i32) (result i32)))
              (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
              (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
              (memory (export "memory") 1)
              (data (i32.const 16) "wal.dat")
              (data (i32.const 32) "durable-bytes")
              (func (export "_start") (local $fd i32) (local $rc i32)
                ;; path_open(preopen=3, dirflags=0, "wal.dat"@16 len 7, oflags=CREAT|TRUNC=9, rights=all, fdflags=0, out_fd@64)
                (local.set $rc
                  (call $open
                    (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 7)
                    (i32.const 9) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 64)))
                (if (local.get $rc) (then (call $exit (local.get $rc))))
                (local.set $fd (i32.load (i32.const 64)))
                ;; write "durable-bytes" (13 bytes)
                (i32.store (i32.const 80) (i32.const 32))
                (i32.store (i32.const 84) (i32.const 13))
                (drop (call $write (local.get $fd) (i32.const 80) (i32.const 1) (i32.const 96)))
                (drop (call $sync (local.get $fd)))
                (drop (call $close (local.get $fd)))
              )
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let mut vfs = DetVfs::new();
        let out = run_wasip1_bytes(&wasm, DetWasiConfig::default(), &mut vfs).unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(vfs.read_at("/wal.dat", 0, 64).unwrap(), b"durable-bytes");
    }

    #[test]
    fn wasip1_bad_fd_and_oob_pointer_return_errno_without_trapping() {
        let wat = r#"
            (module
              (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
              (import "wasi_snapshot_preview1" "random_get" (func $rand (param i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
              (memory (export "memory") 1)
              (func (export "_start") (local $e1 i32) (local $e2 i32)
                ;; Closing unknown fd 999 must return EBADF (8).
                (local.set $e1 (call $close (i32.const 999)))
                ;; random_get pointing past 64 KiB memory must return EFAULT (21), not trap.
                (local.set $e2 (call $rand (i32.const 65530) (i32.const 32)))
                (if (i32.and (i32.eq (local.get $e1) (i32.const 8)) (i32.eq (local.get $e2) (i32.const 21)))
                  (then (call $exit (i32.const 0)))
                  (else (call $exit (i32.const 1)))
                )
              )
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let mut vfs = DetVfs::new();
        let out = run_wasip1_bytes(&wasm, DetWasiConfig::default(), &mut vfs).unwrap();
        assert_eq!(out.exit_code, 0);
    }

    #[test]
    fn wasip1_infinite_loop_exhausts_fuel_cleanly() {
        let wat = r#"
            (module
              (memory (export "memory") 1)
              (func (export "_start")
                (loop $l (br $l))
              )
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let cfg = DetWasiConfig {
            fuel_budget: 5_000,
            ..DetWasiConfig::default()
        };
        let mut vfs = DetVfs::new();
        let err = run_wasip1_bytes(&wasm, cfg, &mut vfs).expect_err("must trap on out-of-fuel");
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("fuel") || msg.contains("trap"),
            "unexpected err: {msg}"
        );
    }

    #[test]
    fn wasip1_path_link_creates_shared_hard_link() {
        let wat = r#"
            (module
              (import "wasi_snapshot_preview1" "path_open"
                (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
              (import "wasi_snapshot_preview1" "path_link"
                (func $link (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "path_unlink_file"
                (func $unlink (param i32 i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
              (memory (export "memory") 1)
              (data (i32.const 16) "a.txt")
              (data (i32.const 32) "b.txt")
              (data (i32.const 48) "hardlinked")
              (func (export "_start") (local $fd i32) (local $rc i32)
                (local.set $rc
                  (call $open
                    (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 5)
                    (i32.const 9) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 64)))
                (if (local.get $rc) (then (call $exit (local.get $rc))))
                (local.set $fd (i32.load (i32.const 64)))
                (i32.store (i32.const 80) (i32.const 48))
                (i32.store (i32.const 84) (i32.const 10))
                (drop (call $write (local.get $fd) (i32.const 80) (i32.const 1) (i32.const 96)))
                (drop (call $close (local.get $fd)))
                (local.set $rc
                  (call $link
                    (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 5)
                    (i32.const 3) (i32.const 32) (i32.const 5)))
                (if (local.get $rc) (then (call $exit (local.get $rc))))
                (local.set $rc (call $unlink (i32.const 3) (i32.const 16) (i32.const 5)))
                (if (local.get $rc) (then (call $exit (local.get $rc))))
              )
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let mut vfs = DetVfs::new();
        let out = run_wasip1_bytes(&wasm, DetWasiConfig::default(), &mut vfs).unwrap();
        assert_eq!(out.exit_code, 0);
        assert!(vfs.stat("/a.txt").is_err());
        assert_eq!(vfs.read_at("/b.txt", 0, 64).unwrap(), b"hardlinked");
        assert_eq!(vfs.stat("/b.txt").unwrap().nlink, 1);
    }

    #[test]
    fn wasip1_clock_skew_and_drift_affect_wall_and_monotonic_clocks() {
        let wat = r#"
            (module
              (import "wasi_snapshot_preview1" "clock_time_get" (func $clock (param i32 i64 i32) (result i32)))
              (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (func (export "_start")
                ;; realtime (clock_id=0) -> mem[0..8]
                (drop (call $clock (i32.const 0) (i64.const 0) (i32.const 0)))
                ;; monotonic (clock_id=1) -> mem[8..16]
                (drop (call $clock (i32.const 1) (i64.const 0) (i32.const 8)))
                ;; write both 8-byte little-endian timestamps to stdout (fd=1)
                (i32.store (i32.const 32) (i32.const 0))
                (i32.store (i32.const 36) (i32.const 16))
                (drop (call $write (i32.const 1) (i32.const 32) (i32.const 1) (i32.const 48)))
              )
            )
        "#;
        let wasm = wat::parse_str(wat).unwrap();
        let mut vfs = DetVfs::new();
        let base_cfg = DetWasiConfig {
            start_time: SimTimeNs(1_000_000_000),
            ..DetWasiConfig::default()
        };
        let out_base = run_wasip1_bytes(&wasm, base_cfg.clone(), &mut vfs).unwrap();
        let skewed_cfg = DetWasiConfig {
            clock_offset_ns: 5_000_000_000,
            clock_drift_ppm: 100_000, // +10%
            ..base_cfg
        };
        let out_skewed = run_wasip1_bytes(&wasm, skewed_cfg, &mut vfs).unwrap();

        let base_wall = u64::from_le_bytes(out_base.stdout[0..8].try_into().unwrap());
        let base_mono = u64::from_le_bytes(out_base.stdout[8..16].try_into().unwrap());
        let skewed_wall = u64::from_le_bytes(out_skewed.stdout[0..8].try_into().unwrap());
        let skewed_mono = u64::from_le_bytes(out_skewed.stdout[8..16].try_into().unwrap());

        assert_eq!(base_mono, 1_000_000_000);
        assert_eq!(skewed_mono, 6_100_000_000);
        assert_eq!(skewed_wall - base_wall, 5_100_000_000);
    }

    #[test]
    fn wasip1_fd_renumber_rejects_stdio_and_closed_target_and_enforces_open_rights() {
        let wat = r#"(module
            (import "wasi_snapshot_preview1" "fd_renumber" (func $renum (param i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 16) "ro.txt")
            (data (i32.const 32) "hi")
            (func (export "_start")
                ;; 1) renumber stdio must fail (EBADF=8)
                (if (i32.ne (call $renum (i32.const 0) (i32.const 3)) (i32.const 8)) (then (unreachable)))
                ;; 2) renumber to closed fd 99 must fail (EBADF=8)
                (if (i32.ne (call $renum (i32.const 3) (i32.const 99)) (i32.const 8)) (then (unreachable)))
                ;; 3) open ro.txt with read-only right (RIGHTS_FD_READ = 2), then fd_write must fail (EACCES=2)
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 6) (i32.const 1) (i64.const 2) (i64.const 2) (i32.const 0) (i32.const 64)) (i32.const 0)) (then (unreachable)))
                (i32.store (i32.const 80) (i32.const 32))
                (i32.store (i32.const 84) (i32.const 2))
                (if (i32.ne (call $write (i32.load (i32.const 64)) (i32.const 80) (i32.const 1) (i32.const 96)) (i32.const 76)) (then (unreachable)))
            )
        )"#;
        let wasm = wat::parse_str(wat).unwrap();
        let mut vfs = DetVfs::new();
        let out = run_wasip1_bytes(&wasm, DetWasiConfig::default(), &mut vfs).unwrap();
        assert_eq!(out.exit_code, 0);
    }

    #[test]
    fn wasip1_path_open_rights_zero_and_dir_flag_validation() {
        let wat = r#"(module
            (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 16) "zero.txt")
            (data (i32.const 32) "sub")
            (func (export "_start") (local $fd i32)
                ;; Create directory "sub"
                (if (i32.ne (call $mkdir (i32.const 3) (i32.const 32) (i32.const 3)) (i32.const 0)) (then (unreachable)))
                ;; 1) O_DIRECTORY | O_CREAT (3) and O_DIRECTORY | O_TRUNC (10) must fail with EISDIR (31)
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 32) (i32.const 3) (i32.const 3) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 64)) (i32.const 31)) (then (unreachable)))
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 32) (i32.const 3) (i32.const 10) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 64)) (i32.const 31)) (then (unreachable)))
                ;; 2) Opening directory with RIGHTS_FD_WRITE (1<<6 = 64) must fail with EISDIR (31)
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 32) (i32.const 3) (i32.const 2) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 64)) (i32.const 31)) (then (unreachable)))
                ;; 3) Opening file with fs_rights_base == 0 must grant neither read nor write (EACCES=2)
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 8) (i32.const 1) (i64.const 0) (i64.const 0) (i32.const 0) (i32.const 64)) (i32.const 0)) (then (unreachable)))
                (local.set $fd (i32.load (i32.const 64)))
                (i32.store (i32.const 80) (i32.const 128))
                (i32.store (i32.const 84) (i32.const 4))
                (if (i32.ne (call $read (local.get $fd) (i32.const 80) (i32.const 1) (i32.const 96)) (i32.const 76)) (then (unreachable)))
                (if (i32.ne (call $write (local.get $fd) (i32.const 80) (i32.const 1) (i32.const 96)) (i32.const 76)) (then (unreachable)))
            )
        )"#;
        let wasm = wat::parse_str(wat).unwrap();
        let mut vfs = DetVfs::new();
        let out = run_wasip1_bytes(&wasm, DetWasiConfig::default(), &mut vfs).unwrap();
        assert_eq!(out.exit_code, 0);
    }

    #[test]
    fn wasip1_path_syscalls_reject_regular_file_fd_with_enotdir() {
        let wat = r#"(module
            (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_remove_directory" (func $rmdir (param i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_unlink_file" (func $unlink (param i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_rename" (func $rename (param i32 i32 i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_filestat_set_times" (func $times (param i32 i32 i32 i32 i64 i64 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_symlink" (func $symlink (param i32 i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_readlink" (func $readlink (param i32 i32 i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_link" (func $link (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 16) "f.txt")
            (data (i32.const 32) "x")
            (func (export "_start") (local $ffd i32)
                ;; Open regular file f.txt -> $ffd
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 5) (i32.const 1) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 64)) (i32.const 0)) (then (unreachable)))
                (local.set $ffd (i32.load (i32.const 64)))
                ;; All 9 path_* syscalls must return ENOTDIR (54) on a regular-file base fd
                (if (i32.ne (call $mkdir (local.get $ffd) (i32.const 32) (i32.const 1)) (i32.const 54)) (then (unreachable)))
                (if (i32.ne (call $rmdir (local.get $ffd) (i32.const 32) (i32.const 1)) (i32.const 54)) (then (unreachable)))
                (if (i32.ne (call $unlink (local.get $ffd) (i32.const 32) (i32.const 1)) (i32.const 54)) (then (unreachable)))
                (if (i32.ne (call $rename (local.get $ffd) (i32.const 32) (i32.const 1) (i32.const 3) (i32.const 32) (i32.const 1)) (i32.const 54)) (then (unreachable)))
                (if (i32.ne (call $rename (i32.const 3) (i32.const 32) (i32.const 1) (local.get $ffd) (i32.const 32) (i32.const 1)) (i32.const 54)) (then (unreachable)))
                (if (i32.ne (call $stat (local.get $ffd) (i32.const 0) (i32.const 32) (i32.const 1) (i32.const 128)) (i32.const 54)) (then (unreachable)))
                (if (i32.ne (call $times (local.get $ffd) (i32.const 0) (i32.const 32) (i32.const 1) (i64.const 0) (i64.const 0) (i32.const 0)) (i32.const 54)) (then (unreachable)))
                (if (i32.ne (call $symlink (i32.const 32) (i32.const 1) (local.get $ffd) (i32.const 32) (i32.const 1)) (i32.const 54)) (then (unreachable)))
                (if (i32.ne (call $readlink (local.get $ffd) (i32.const 32) (i32.const 1) (i32.const 128) (i32.const 16) (i32.const 200)) (i32.const 54)) (then (unreachable)))
                (if (i32.ne (call $link (local.get $ffd) (i32.const 0) (i32.const 32) (i32.const 1) (i32.const 3) (i32.const 32) (i32.const 1)) (i32.const 54)) (then (unreachable)))
                (if (i32.ne (call $link (i32.const 3) (i32.const 0) (i32.const 32) (i32.const 1) (local.get $ffd) (i32.const 32) (i32.const 1)) (i32.const 54)) (then (unreachable)))
            )
        )"#;
        let wasm = wat::parse_str(wat).unwrap();
        let mut vfs = DetVfs::new();
        let out = run_wasip1_bytes(&wasm, DetWasiConfig::default(), &mut vfs).unwrap();
        assert_eq!(out.exit_code, 0);
    }

    #[test]
    fn wasip1_propagates_output_pointer_faults_and_prevalidates_reads() {
        let wat = r#"(module
            (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_symlink" (func $symlink (param i32 i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_readlink" (func $readlink (param i32 i32 i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_pwrite" (func $pwrite (param i32 i32 i32 i64 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_seek" (func $seek (param i32 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_tell" (func $tell (param i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_readdir" (func $readdir (param i32 i32 i32 i64 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_pread" (func $pread (param i32 i32 i32 i64 i32) (result i32)))
            (import "wasi_snapshot_preview1" "args_get" (func $args_get (param i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "environ_get" (func $env_get (param i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 16) "d.txt")
            (data (i32.const 32) "lnk")
            (data (i32.const 48) "hello")
            (func (export "_start") (local $fd i32)
                ;; Open d.txt rw + seek + tell (2 | 64 | 4 | 32 = 102) and write "hello"
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 5) (i32.const 1) (i64.const 102) (i64.const 0) (i32.const 0) (i32.const 64)) (i32.const 0)) (then (unreachable)))
                (local.set $fd (i32.load (i32.const 64)))
                (i32.store (i32.const 80) (i32.const 48))
                (i32.store (i32.const 84) (i32.const 5))
                ;; OOB nwritten_ptr on fd_pwrite -> EFAULT (21)
                (if (i32.ne (call $pwrite (local.get $fd) (i32.const 80) (i32.const 1) (i64.const 0) (i32.const 65534)) (i32.const 21)) (then (unreachable)))
                ;; Valid pwrite
                (if (i32.ne (call $pwrite (local.get $fd) (i32.const 80) (i32.const 1) (i64.const 0) (i32.const 96)) (i32.const 0)) (then (unreachable)))
                ;; OOB newoffset_ptr on fd_seek -> EFAULT (21), and fd offset stays 0
                (if (i32.ne (call $seek (local.get $fd) (i64.const 3) (i32.const 0) (i32.const 65532)) (i32.const 21)) (then (unreachable)))
                ;; OOB offset_ptr on fd_tell -> EFAULT (21)
                (if (i32.ne (call $tell (local.get $fd) (i32.const 65532)) (i32.const 21)) (then (unreachable)))
                ;; Valid fd_tell confirms offset is still 0
                (if (i32.ne (call $tell (local.get $fd) (i32.const 104)) (i32.const 0)) (then (unreachable)))
                (if (i64.ne (i64.load (i32.const 104)) (i64.const 0)) (then (unreachable)))
                ;; OOB bufused_ptr on fd_readdir -> EFAULT (21)
                (if (i32.ne (call $readdir (i32.const 3) (i32.const 200) (i32.const 128) (i64.const 0) (i32.const 65534)) (i32.const 21)) (then (unreachable)))
                ;; Create symlink and test OOB bufused_ptr on path_readlink -> EFAULT (21)
                (if (i32.ne (call $symlink (i32.const 16) (i32.const 5) (i32.const 3) (i32.const 32) (i32.const 3)) (i32.const 0)) (then (unreachable)))
                (if (i32.ne (call $readlink (i32.const 3) (i32.const 32) (i32.const 3) (i32.const 200) (i32.const 16) (i32.const 65534)) (i32.const 21)) (then (unreachable)))
                ;; fd_read with iovs_len == 0 still validates bad fd -> EBADF (8)
                (if (i32.ne (call $read (i32.const 999) (i32.const 80) (i32.const 0) (i32.const 96)) (i32.const 8)) (then (unreachable)))
                ;; fd_read on stdin with OOB nread_ptr must fail EFAULT (21) WITHOUT advancing stdin_pos
                (i32.store (i32.const 80) (i32.const 300))
                (i32.store (i32.const 84) (i32.const 4))
                (if (i32.ne (call $read (i32.const 0) (i32.const 80) (i32.const 1) (i32.const 65534)) (i32.const 21)) (then (unreachable)))
                ;; Subsequent valid stdin read must still read from offset 0 ("abcd")
                (if (i32.ne (call $read (i32.const 0) (i32.const 80) (i32.const 1) (i32.const 96)) (i32.const 0)) (then (unreachable)))
                (if (i32.ne (i32.load (i32.const 96)) (i32.const 4)) (then (unreachable)))
                (if (i32.ne (i32.load8_u (i32.const 300)) (i32.const 97)) (then (unreachable)))
                ;; fd_pread with OOB buf_ptr must fail EFAULT (21)
                (i32.store (i32.const 80) (i32.const 65530))
                (i32.store (i32.const 84) (i32.const 16))
                (if (i32.ne (call $pread (local.get $fd) (i32.const 80) (i32.const 1) (i64.const 0) (i32.const 96)) (i32.const 21)) (then (unreachable)))
                ;; args_get / environ_get with wrapping u32 pointer must return EFAULT (21), not panic
                (if (i32.ne (call $args_get (i32.const -2) (i32.const 400)) (i32.const 21)) (then (unreachable)))
                (if (i32.ne (call $env_get (i32.const -2) (i32.const 400)) (i32.const 21)) (then (unreachable)))
            )
        )"#;
        let wasm = wat::parse_str(wat).unwrap();
        let cfg = DetWasiConfig {
            stdin: b"abcd".to_vec(),
            args: vec!["prog".into(), "arg1".into()],
            env: vec![("A".into(), "1".into()), ("B".into(), "2".into())],
            ..DetWasiConfig::default()
        };
        let mut vfs = DetVfs::new();
        let out = run_wasip1_bytes(&wasm, cfg, &mut vfs).unwrap();
        assert_eq!(out.exit_code, 0);
    }

    #[test]
    fn wasip1_engine_disables_multi_memory_via_shared_config() {
        let engine = build_wasip1_engine().expect("build wasip1 engine");
        let wasm = wat::parse_str(
            r#"(module
                (memory 1)
                (memory 1)
                (func (export "_start"))
            )"#,
        )
        .unwrap();
        assert!(
            Module::new(&engine, &wasm).is_err(),
            "shared deterministic config must reject multi-memory modules in wasip1"
        );
    }

    #[test]
    fn wasip1_path_rights_attenuation_and_fdstat_get() {
        let wat = r#"(module
            (import "wasi_snapshot_preview1" "fd_fdstat_get" (func $fdstat (param i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_create_directory" (func $mkdir (param i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_remove_directory" (func $rmdir (param i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_unlink_file" (func $unlink (param i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_rename" (func $rename (param i32 i32 i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_filestat_get" (func $stat (param i32 i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_filestat_set_times" (func $times (param i32 i32 i32 i32 i64 i64 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_symlink" (func $symlink (param i32 i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_readlink" (func $readlink (param i32 i32 i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_link" (func $link (param i32 i32 i32 i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 16) "sub")
            (data (i32.const 32) "a.txt")
            (data (i32.const 48) "x")
            (func (export "_start") (local $dfd i32) (local $zdfd i32) (local $ffd i32)
                ;; Check fd_fdstat_get on stdin(0), stdout(1), preopen(3) reports real rights (not u64::MAX).
                (if (i32.ne (call $fdstat (i32.const 0) (i32.const 256)) (i32.const 0)) (then (unreachable)))
                (if (i64.eq (i64.load (i32.const 264)) (i64.const -1)) (then (unreachable)))
                (if (i64.ne (i64.load (i32.const 272)) (i64.const 0)) (then (unreachable)))
                (if (i32.ne (call $fdstat (i32.const 1) (i32.const 256)) (i32.const 0)) (then (unreachable)))
                (if (i64.eq (i64.load (i32.const 264)) (i64.const -1)) (then (unreachable)))
                (if (i32.ne (call $fdstat (i32.const 3) (i32.const 256)) (i32.const 0)) (then (unreachable)))
                (if (i64.eq (i64.load (i32.const 264)) (i64.const -1)) (then (unreachable)))

                ;; Open "sub" with rights_base = RIGHTS_PATH_OPEN (8192), rights_inheriting = RIGHTS_FD_READ (2).
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 3) (i32.const 2) (i64.const 8192) (i64.const 2) (i32.const 0) (i32.const 64)) (i32.const 0)) (then (unreachable)))
                (local.set $dfd (i32.load (i32.const 64)))
                ;; Verify fd_fdstat_get reports attenuated rights (8192, 2).
                (if (i32.ne (call $fdstat (local.get $dfd) (i32.const 256)) (i32.const 0)) (then (unreachable)))
                (if (i64.ne (i64.load (i32.const 264)) (i64.const 8192)) (then (unreachable)))
                (if (i64.ne (i64.load (i32.const 272)) (i64.const 2)) (then (unreachable)))

                ;; All unauthorized path_* syscalls must fail with ENOTCAPABLE (76).
                (if (i32.ne (call $mkdir (local.get $dfd) (i32.const 48) (i32.const 1)) (i32.const 76)) (then (unreachable)))
                (if (i32.ne (call $rmdir (local.get $dfd) (i32.const 48) (i32.const 1)) (i32.const 76)) (then (unreachable)))
                (if (i32.ne (call $unlink (local.get $dfd) (i32.const 32) (i32.const 5)) (i32.const 76)) (then (unreachable)))
                (if (i32.ne (call $rename (local.get $dfd) (i32.const 32) (i32.const 5) (i32.const 3) (i32.const 48) (i32.const 1)) (i32.const 76)) (then (unreachable)))
                (if (i32.ne (call $rename (i32.const 3) (i32.const 48) (i32.const 1) (local.get $dfd) (i32.const 48) (i32.const 1)) (i32.const 76)) (then (unreachable)))
                (if (i32.ne (call $stat (local.get $dfd) (i32.const 0) (i32.const 32) (i32.const 5) (i32.const 320)) (i32.const 76)) (then (unreachable)))
                (if (i32.ne (call $times (local.get $dfd) (i32.const 0) (i32.const 32) (i32.const 5) (i64.const 0) (i64.const 0) (i32.const 0)) (i32.const 76)) (then (unreachable)))
                (if (i32.ne (call $symlink (i32.const 32) (i32.const 5) (local.get $dfd) (i32.const 48) (i32.const 1)) (i32.const 76)) (then (unreachable)))
                (if (i32.ne (call $readlink (local.get $dfd) (i32.const 48) (i32.const 1) (i32.const 320) (i32.const 16) (i32.const 352)) (i32.const 76)) (then (unreachable)))
                (if (i32.ne (call $link (local.get $dfd) (i32.const 0) (i32.const 32) (i32.const 5) (i32.const 3) (i32.const 48) (i32.const 1)) (i32.const 76)) (then (unreachable)))
                (if (i32.ne (call $link (i32.const 3) (i32.const 0) (i32.const 48) (i32.const 1) (local.get $dfd) (i32.const 48) (i32.const 1)) (i32.const 76)) (then (unreachable)))
                ;; path_open with O_CREAT (1) or O_TRUNC (8) must fail with ENOTCAPABLE (76).
                (if (i32.ne (call $open (local.get $dfd) (i32.const 0) (i32.const 48) (i32.const 1) (i32.const 1) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 68)) (i32.const 76)) (then (unreachable)))
                (if (i32.ne (call $open (local.get $dfd) (i32.const 0) (i32.const 32) (i32.const 5) (i32.const 8) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 68)) (i32.const 76)) (then (unreachable)))

                ;; Open existing "a.txt" requesting READ|WRITE (66): attenuated to READ (2) by dir.rights_inheriting.
                (if (i32.ne (call $open (local.get $dfd) (i32.const 0) (i32.const 32) (i32.const 5) (i32.const 0) (i64.const 66) (i64.const 66) (i32.const 0) (i32.const 68)) (i32.const 0)) (then (unreachable)))
                (local.set $ffd (i32.load (i32.const 68)))
                (if (i32.ne (call $fdstat (local.get $ffd) (i32.const 256)) (i32.const 0)) (then (unreachable)))
                (if (i64.ne (i64.load (i32.const 264)) (i64.const 2)) (then (unreachable)))
                (if (i64.ne (i64.load (i32.const 272)) (i64.const 2)) (then (unreachable)))
                (i32.store (i32.const 80) (i32.const 128))
                (i32.store (i32.const 84) (i32.const 4))
                ;; fd_read succeeds, fd_write fails with EACCES (2).
                (if (i32.ne (call $read (local.get $ffd) (i32.const 80) (i32.const 1) (i32.const 96)) (i32.const 0)) (then (unreachable)))
                (if (i32.ne (call $write (local.get $ffd) (i32.const 80) (i32.const 1) (i32.const 96)) (i32.const 76)) (then (unreachable)))

                ;; Open "sub" with rights_base = 0: path_open on it must return ENOTCAPABLE (76).
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 3) (i32.const 2) (i64.const 0) (i64.const 0) (i32.const 0) (i32.const 72)) (i32.const 0)) (then (unreachable)))
                (local.set $zdfd (i32.load (i32.const 72)))
                (if (i32.ne (call $open (local.get $zdfd) (i32.const 0) (i32.const 32) (i32.const 5) (i32.const 0) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 76)) (i32.const 76)) (then (unreachable)))
            )
        )"#;
        let wasm = wat::parse_str(wat).unwrap();
        let mut vfs = DetVfs::new();
        vfs.mkdir("/sub").unwrap();
        vfs.open_file_with_follow("/sub/a.txt", true, false, true, true)
            .unwrap();
        vfs.write_at("/sub/a.txt", 0, b"data").unwrap();
        let out = run_wasip1_bytes(&wasm, DetWasiConfig::default(), &mut vfs).unwrap();
        assert_eq!(out.exit_code, 0);
    }

    #[test]
    fn wasip1_fd_close_preopen_root_invalidates_fd() {
        let wat = r#"(module
            (import "wasi_snapshot_preview1" "fd_prestat_get" (func $prestat (param i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_prestat_dir_name" (func $prestat_name (param i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_fdstat_get" (func $fdstat (param i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 16) "a.txt")
            (func (export "_start")
                ;; Preopen fd 3 is valid before closing.
                (if (i32.ne (call $prestat (i32.const 3) (i32.const 64)) (i32.const 0)) (then (unreachable)))
                ;; Closing preopen fd 3 succeeds once, then invalidates all subsequent uses (EBADF=8).
                (if (i32.ne (call $close (i32.const 3)) (i32.const 0)) (then (unreachable)))
                (if (i32.ne (call $close (i32.const 3)) (i32.const 8)) (then (unreachable)))
                (if (i32.ne (call $prestat (i32.const 3) (i32.const 64)) (i32.const 8)) (then (unreachable)))
                (if (i32.ne (call $prestat_name (i32.const 3) (i32.const 64) (i32.const 4)) (i32.const 8)) (then (unreachable)))
                (if (i32.ne (call $fdstat (i32.const 3) (i32.const 64)) (i32.const 8)) (then (unreachable)))
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 5) (i32.const 1) (i64.const 2) (i64.const 0) (i32.const 0) (i32.const 96)) (i32.const 8)) (then (unreachable)))
            )
        )"#;
        let wasm = wat::parse_str(wat).unwrap();
        let mut vfs = DetVfs::new();
        let out = run_wasip1_bytes(&wasm, DetWasiConfig::default(), &mut vfs).unwrap();
        assert_eq!(out.exit_code, 0);
    }

    #[test]
    fn wasip1_fd_write_prevalidates_nwritten_and_enforces_fd_rights_and_set_rights() {
        let wat_src = r#"
            (module
              (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "fd_filestat_get" (func $fstat (param i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "fd_seek" (func $seek (param i32 i64 i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "fd_tell" (func $tell (param i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "fd_sync" (func $sync (param i32) (result i32)))
              (import "wasi_snapshot_preview1" "fd_datasync" (func $dsync (param i32) (result i32)))
              (import "wasi_snapshot_preview1" "fd_fdstat_set_flags" (func $setflags (param i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "fd_fdstat_set_rights" (func $setrights (param i32 i64 i64) (result i32)))
              (import "wasi_snapshot_preview1" "fd_advise" (func $advise (param i32 i64 i64 i32) (result i32)))
              (import "wasi_snapshot_preview1" "fd_allocate" (func $alloc (param i32 i64 i64) (result i32)))
              (import "wasi_snapshot_preview1" "fd_filestat_set_size" (func $setsize (param i32 i64) (result i32)))
              (import "wasi_snapshot_preview1" "fd_filestat_set_times" (func $settimes (param i32 i64 i64 i32) (result i32)))
              (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "\10\00\00\00\03\00\00\00")
              (data (i32.const 16) "abc")
              (data (i32.const 32) "f.txt")
              (func (export "_start")
                (local $fd i32)
                ;; 1) OOB nwritten_ptr on stdout fd_write must return EFAULT (21) and NOT write stdout.
                (if (i32.ne (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 70000)) (i32.const 21))
                  (then (call $exit (i32.const 10))))
                ;; 2) OOB buf_ptr on fd_filestat_get(1) must return EFAULT (21).
                (if (i32.ne (call $fstat (i32.const 1) (i32.const 70000)) (i32.const 21))
                  (then (call $exit (i32.const 11))))
                ;; 3) Open f.txt with ONLY RIGHTS_FD_READ (2) | RIGHTS_FD_WRITE (64) = 66.
                (if (i32.ne (call $open (i32.const 3) (i32.const 0) (i32.const 32) (i32.const 5) (i32.const 1) (i64.const 66) (i64.const 0) (i32.const 0) (i32.const 100)) (i32.const 0))
                  (then (call $exit (i32.const 12))))
                (local.set $fd (i32.load (i32.const 100)))
                ;; All unenforced RIGHTS_FD_* syscalls must fail with ENOTCAPABLE (76).
                (if (i32.ne (call $seek (local.get $fd) (i64.const 0) (i32.const 0) (i32.const 128)) (i32.const 76))
                  (then (call $exit (i32.const 13))))
                (if (i32.ne (call $tell (local.get $fd) (i32.const 128)) (i32.const 76))
                  (then (call $exit (i32.const 14))))
                (if (i32.ne (call $sync (local.get $fd)) (i32.const 76))
                  (then (call $exit (i32.const 15))))
                (if (i32.ne (call $dsync (local.get $fd)) (i32.const 76))
                  (then (call $exit (i32.const 16))))
                (if (i32.ne (call $setflags (local.get $fd) (i32.const 1)) (i32.const 76))
                  (then (call $exit (i32.const 17))))
                (if (i32.ne (call $advise (local.get $fd) (i64.const 0) (i64.const 1) (i32.const 0)) (i32.const 76))
                  (then (call $exit (i32.const 18))))
                (if (i32.ne (call $alloc (local.get $fd) (i64.const 0) (i64.const 4)) (i32.const 76))
                  (then (call $exit (i32.const 19))))
                (if (i32.ne (call $fstat (local.get $fd) (i32.const 200)) (i32.const 76))
                  (then (call $exit (i32.const 20))))
                (if (i32.ne (call $setsize (local.get $fd) (i64.const 0)) (i32.const 76))
                  (then (call $exit (i32.const 21))))
                (if (i32.ne (call $settimes (local.get $fd) (i64.const 0) (i64.const 0) (i32.const 0)) (i32.const 76))
                  (then (call $exit (i32.const 22))))
                ;; 4) fd_fdstat_set_rights rejects escalation (ENOTCAPABLE=76) and allows attenuation.
                (if (i32.ne (call $setrights (local.get $fd) (i64.const 70) (i64.const 0)) (i32.const 76))
                  (then (call $exit (i32.const 23))))
                (if (i32.ne (call $setrights (local.get $fd) (i64.const 2) (i64.const 0)) (i32.const 0))
                  (then (call $exit (i32.const 24))))
                ;; After dropping RIGHTS_FD_WRITE, fd_write must fail with EACCES (2).
                (if (i32.ne (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 128)) (i32.const 76))
                  (then (call $exit (i32.const 25))))
              )
            )
        "#;
        let wasm = wat::parse_str(wat_src).unwrap();
        let mut vfs = DetVfs::new();
        let out = run_wasip1_bytes(&wasm, DetWasiConfig::default(), &mut vfs).unwrap();
        assert_eq!(out.exit_code, 0, "unexpected exit_code={}", out.exit_code);
        assert!(
            out.stdout.is_empty(),
            "failed fd_write with OOB nwritten_ptr must not mutate stdout, got {:?}",
            out.stdout
        );
    }

    #[test]
    fn wasip1_path_open_and_poll_oneoff_prevalidate_outputs_and_iovs_cap() {
        let wasm = wat::parse_str(
            r#"(module
                (import "wasi_snapshot_preview1" "path_open"
                    (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "poll_oneoff"
                    (func $poll_oneoff (param i32 i32 i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "fd_write"
                    (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "fd_filestat_set_times"
                    (func $set_times (param i32 i64 i64 i32) (result i32)))
                (memory (export "memory") 1)
                (data (i32.const 16) "should_not_exist.txt")
                (func (export "_start")
                    ;; 1. path_open with OOB opened_fd_ptr (0xFFFF0) must return EFAULT=21 and NOT create file
                    (i32.store (i32.const 200)
                        (call $path_open (i32.const 3) (i32.const 0) (i32.const 16) (i32.const 20)
                            (i32.const 1) (i64.const 64) (i64.const 0) (i32.const 0) (i32.const 0xFFFF0)))
                    ;; 2. poll_oneoff with 1 clock sub (sleep 5s) but OOB nevents_ptr (0xFFFF0) -> EFAULT=21
                    (i64.store (i32.const 64) (i64.const 1))   ;; userdata
                    (i32.store8 (i32.const 72) (i32.const 0))  ;; clock tag
                    (i32.store (i32.const 80) (i32.const 1))   ;; monotonic
                    (i64.store (i32.const 88) (i64.const 5000000000))
                    (i32.store (i32.const 204)
                        (call $poll_oneoff (i32.const 64) (i32.const 128) (i32.const 1) (i32.const 0xFFFF0)))
                    ;; 3. fd_write with iovs_len = 2000 (> MAX_P1_IOVS) -> EINVAL=28
                    (i32.store (i32.const 208)
                        (call $fd_write (i32.const 1) (i32.const 0) (i32.const 2000) (i32.const 256)))
                    ;; 4. fd_filestat_set_times with unknown upper fst_flags bit 0x10 -> EINVAL=28
                    (i32.store (i32.const 212)
                        (call $set_times (i32.const 3) (i64.const 0) (i64.const 0) (i32.const 0x10)))
                    ;; Write 16-byte result block to stdout
                    (i32.store (i32.const 300) (i32.const 200))
                    (i32.store (i32.const 304) (i32.const 16))
                    (drop (call $fd_write (i32.const 1) (i32.const 300) (i32.const 1) (i32.const 308)))
                )
            )"#,
        )
        .unwrap();
        let mut vfs = DetVfs::new();
        let out = run_wasip1_bytes(&wasm, DetWasiConfig::default(), &mut vfs).unwrap();
        assert_eq!(out.stdout.len(), 16);
        let e_open = u32::from_le_bytes(out.stdout[0..4].try_into().unwrap());
        let e_poll = u32::from_le_bytes(out.stdout[4..8].try_into().unwrap());
        let e_iovs = u32::from_le_bytes(out.stdout[8..12].try_into().unwrap());
        let e_times = u32::from_le_bytes(out.stdout[12..16].try_into().unwrap());
        assert_eq!(e_open, u32::from(ERRNO_FAULT));
        assert_eq!(e_poll, u32::from(ERRNO_FAULT));
        assert_eq!(e_iovs, u32::from(ERRNO_INVAL));
        assert_eq!(e_times, u32::from(ERRNO_INVAL));
        assert_eq!(
            out.virtual_sleeps, 0,
            "poll_oneoff OOB must not advance clock"
        );
        assert!(
            vfs.stat("/should_not_exist.txt").is_err(),
            "path_open with OOB opened_fd_ptr must not create file in VFS"
        );
    }

    #[test]
    fn wasip1_traced_execution_has_zero_perturbation_and_captures_events() {
        let wat = r#"
            (module
              (import "wasi_snapshot_preview1" "random_get" (func $rand (param i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
              (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
              (memory (export "memory") 1)
              (data (i32.const 16) "hello-p1\n")
              (func (export "_start")
                (drop (call $rand (i32.const 64) (i32.const 8)))
                (i32.store (i32.const 0) (i32.const 16))
                (i32.store (i32.const 4) (i32.const 9))
                (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
                (call $exit (i32.const 0))
              )
            )
        "#;
        let wasm = wat::parse_str(wat).expect("parse wat");
        let cfg = DetWasiConfig {
            seed: Seed64(77),
            node_id: NodeId(0),
            ..DetWasiConfig::default()
        };
        let mut vfs_plain = DetVfs::new();
        let plain = run_wasip1_bytes(&wasm, cfg.clone(), &mut vfs_plain).expect("plain run");
        let mut vfs_traced = DetVfs::new();
        let traced = run_wasip1_bytes_traced(&wasm, cfg, &mut vfs_traced).expect("traced run");

        assert_eq!(plain.exit_code, traced.outcome.exit_code);
        assert_eq!(plain.final_time, traced.outcome.final_time);
        assert_eq!(plain.fuel_consumed, traced.outcome.fuel_consumed);
        assert_eq!(plain.stdout, traced.outcome.stdout);
        assert_eq!(plain.vfs_merkle_root, traced.outcome.vfs_merkle_root);
        assert!(traced.trace_entries.len() >= 3);
        assert_eq!(traced.trace_entries[0].event_kind, trace_kind::TICK);
        assert_eq!(traced.trace_entries[1].event_kind, trace_kind::COMMIT);
        assert_eq!(traced.trace_entries[2].event_kind, trace_kind::COMMIT);
    }

    #[test]
    fn wasip1_subdirectory_capability_blocks_absolute_and_dotdot_escape() {
        // Open subdir "sub", then attempt to open "/secret.txt" and "../secret.txt" via subdir fd.
        let wat = r#"(module
            (import "wasi_snapshot_preview1" "path_open"
                (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write"
                (func $fd_write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 100) "sub")
            (data (i32.const 110) "/secret.txt")
            (data (i32.const 130) "../secret.txt")
            (func (export "_start")
                (local $e1 i32) (local $e2 i32) (local $subfd i32)
                ;; Open directory "sub" from preopen fd 3 (oflags = 2 = DIR, rights = RIGHTS_PATH_OPEN = 8192)
                (if (call $path_open (i32.const 3) (i32.const 1) (i32.const 100) (i32.const 3)
                    (i32.const 2) (i64.const 8192) (i64.const 8192) (i32.const 0) (i32.const 200))
                    (then (unreachable)))
                (local.set $subfd (i32.load (i32.const 200)))
                ;; Attempt absolute escape "/secret.txt" from subdir fd -> must fail with ERRNO_PERM (63)
                (local.set $e1 (call $path_open (local.get $subfd) (i32.const 1) (i32.const 110) (i32.const 11)
                    (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 204)))
                ;; Attempt relative escape "../secret.txt" from subdir fd -> must fail with ERRNO_PERM (63)
                (local.set $e2 (call $path_open (local.get $subfd) (i32.const 1) (i32.const 130) (i32.const 13)
                    (i32.const 0) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 208)))
                ;; Write [e1, e2] as 2 bytes to stdout
                (i32.store8 (i32.const 300) (local.get $e1))
                (i32.store8 (i32.const 301) (local.get $e2))
                (i32.store (i32.const 320) (i32.const 300))
                (i32.store (i32.const 324) (i32.const 2))
                (drop (call $fd_write (i32.const 1) (i32.const 320) (i32.const 1) (i32.const 328)))
            )
        )"#;
        let wasm = wat::parse_str(wat).unwrap();
        let mut vfs = DetVfs::new();
        vfs.mkdir("/sub").unwrap();
        vfs.open_file("/secret.txt", true, false, true).unwrap();
        vfs.write_at("/secret.txt", 0, b"top-secret").unwrap();
        let cfg = DetWasiConfig::default();
        let out = run_wasip1_bytes(&wasm, cfg, &mut vfs).unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(
            out.stdout,
            vec![ERRNO_PERM as u8, ERRNO_PERM as u8],
            "both absolute and .. escape from subdir fd must be rejected with ERRNO_PERM"
        );
    }

    #[test]
    fn wasip1_open_fd_inode_survives_unlink_and_supports_write_read_stat_allocate() {
        let wat = r#"(module
            (import "wasi_snapshot_preview1" "path_open"
                (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "path_unlink_file"
                (func $path_unlink_file (param i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write"
                (func $fd_write (param i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_pread"
                (func $fd_pread (param i32 i32 i32 i64 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_allocate"
                (func $fd_allocate (param i32 i64 i64) (result i32)))
            (import "wasi_snapshot_preview1" "fd_close"
                (func $fd_close (param i32) (result i32)))
            (memory (export "memory") 1)
            (data (i32.const 100) "ephemeral.bin")
            (data (i32.const 140) "hello")
            (func (export "_start")
                (local $fd i32) (local $ovf i32)
                ;; Create & open ephemeral.bin (oflags = 1 = CREAT)
                (drop (call $path_open (i32.const 3) (i32.const 1) (i32.const 100) (i32.const 13)
                    (i32.const 1) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 200)))
                (local.set $fd (i32.load (i32.const 200)))
                ;; Unlink while open
                (drop (call $path_unlink_file (i32.const 3) (i32.const 100) (i32.const 13)))
                ;; Write "hello" to unlinked open fd
                (i32.store (i32.const 220) (i32.const 140))
                (i32.store (i32.const 224) (i32.const 5))
                (drop (call $fd_write (local.get $fd) (i32.const 220) (i32.const 1) (i32.const 228)))
                ;; Overflowing fd_allocate must return ERRNO_FBIG (22)
                (local.set $ovf (call $fd_allocate (local.get $fd) (i64.const -1) (i64.const 10)))
                ;; Read back 5 bytes at offset 0 into 300..305
                (i32.store (i32.const 240) (i32.const 300))
                (i32.store (i32.const 244) (i32.const 5))
                (drop (call $fd_pread (local.get $fd) (i32.const 240) (i32.const 1) (i64.const 0) (i32.const 248)))
                (i32.store8 (i32.const 305) (local.get $ovf))
                ;; Echo 6 bytes ("hello" + ovf_errno) to stdout
                (i32.store (i32.const 260) (i32.const 300))
                (i32.store (i32.const 264) (i32.const 6))
                (drop (call $fd_write (i32.const 1) (i32.const 260) (i32.const 1) (i32.const 268)))
                (drop (call $fd_close (local.get $fd)))
            )
        )"#;
        let wasm = wat::parse_str(wat).unwrap();
        let mut vfs = DetVfs::new();
        let out = run_wasip1_bytes(&wasm, DetWasiConfig::default(), &mut vfs).unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(&out.stdout[..5], b"hello");
        assert_eq!(out.stdout[5], ERRNO_FBIG as u8);
        assert!(
            vfs.stat("/ephemeral.bin").is_err(),
            "unlinked file must stay gone after close"
        );
    }

    #[test]
    fn wasip1_poll_oneoff_rejects_cpu_clock_and_reports_stdin_nbytes() {
        let wat = r#"(module
            (import "wasi_snapshot_preview1" "poll_oneoff"
                (func $poll_oneoff (param i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write"
                (func $fd_write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (func (export "_start")
                (local $bad_clk i32)
                ;; Sub 1: clock subscription with invalid clock_id = 2 (CPU clock) -> ERRNO_INVAL (28)
                (i64.store (i32.const 0) (i64.const 11))
                (i32.store8 (i32.const 8) (i32.const 0))
                (i32.store (i32.const 16) (i32.const 2))
                (local.set $bad_clk (call $poll_oneoff (i32.const 0) (i32.const 64) (i32.const 1) (i32.const 128)))
                ;; Sub 2: FD_READ (tag=1) on stdin (fd=0) -> event.fd_readwrite.nbytes at ev+16 == 7
                (i64.store (i32.const 0) (i64.const 22))
                (i32.store8 (i32.const 8) (i32.const 1))
                (i32.store (i32.const 16) (i32.const 0))
                (drop (call $poll_oneoff (i32.const 0) (i32.const 64) (i32.const 1) (i32.const 128)))
                ;; Output [bad_clk, nbytes_low_byte]
                (i32.store8 (i32.const 200) (local.get $bad_clk))
                (i32.store8 (i32.const 201) (i32.wrap_i64 (i64.load (i32.const 80))))
                (i32.store (i32.const 220) (i32.const 200))
                (i32.store (i32.const 224) (i32.const 2))
                (drop (call $fd_write (i32.const 1) (i32.const 220) (i32.const 1) (i32.const 228)))
            )
        )"#;
        let wasm = wat::parse_str(wat).unwrap();
        let cfg = DetWasiConfig {
            stdin: b"1234567".to_vec(),
            ..Default::default()
        };
        let mut vfs = DetVfs::new();
        let out = run_wasip1_bytes(&wasm, cfg, &mut vfs).unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout, vec![ERRNO_INVAL as u8, 7]);
    }

    #[test]
    fn wasip1_exit_with_unclosed_unlinked_fd_releases_open_inodes_before_vfs_export() {
        let make_wat = |close_fd: bool| {
            let close_op = if close_fd {
                "(drop (call $fd_close (local.get $fd)))"
            } else {
                ""
            };
            format!(
                r#"(module
                (import "wasi_snapshot_preview1" "path_open"
                    (func $path_open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "path_unlink_file"
                    (func $path_unlink_file (param i32 i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "fd_write"
                    (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "fd_close"
                    (func $fd_close (param i32) (result i32)))
                (memory (export "memory") 1)
                (data (i32.const 100) "leak.bin")
                (data (i32.const 120) "payload")
                (func (export "_start")
                    (local $fd i32)
                    (drop (call $path_open (i32.const 3) (i32.const 1) (i32.const 100) (i32.const 8)
                        (i32.const 1) (i64.const -1) (i64.const -1) (i32.const 0) (i32.const 200)))
                    (local.set $fd (i32.load (i32.const 200)))
                    (drop (call $path_unlink_file (i32.const 3) (i32.const 100) (i32.const 8)))
                    (i32.store (i32.const 220) (i32.const 120))
                    (i32.store (i32.const 224) (i32.const 7))
                    (drop (call $fd_write (local.get $fd) (i32.const 220) (i32.const 1) (i32.const 228)))
                    {close_op}
                )
            )"#
            )
        };
        let wasm_closed = wat::parse_str(make_wat(true)).unwrap();
        let wasm_unclosed = wat::parse_str(make_wat(false)).unwrap();
        let mut vfs_closed = DetVfs::new();
        let mut vfs_unclosed = DetVfs::new();
        let out_closed =
            run_wasip1_bytes(&wasm_closed, DetWasiConfig::default(), &mut vfs_closed).unwrap();
        let out_unclosed =
            run_wasip1_bytes(&wasm_unclosed, DetWasiConfig::default(), &mut vfs_unclosed).unwrap();
        assert_eq!(
            out_unclosed.vfs_merkle_root, out_closed.vfs_merkle_root,
            "exiting without fd_close must release open inodes before cloning VFS and hashing merkle root"
        );
        assert_eq!(vfs_unclosed.merkle_root(), vfs_closed.merkle_root());
    }
}
