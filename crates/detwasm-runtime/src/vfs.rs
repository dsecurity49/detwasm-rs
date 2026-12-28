#![deny(clippy::disallowed_types)]
//! Deterministic in-memory virtual filesystem (`DetVfs`) with crash-consistency modeling.
//!
//! Models Linux page-cache vs. durable-storage separation at 512-byte sector granularity:
//! - Writes land in the volatile page cache until `sync_file` / `sync_dir` flushes them.
//! - `crash_power_loss` deterministically drops unsynced data, tears partial sectors using
//!   the node's isolated disk PRNG, and enforces ALICE-style parent-directory `fsync` rules.
//! - Supports symlinks with `ELOOP` cycle detection, deterministic `atime`/`mtime`/`ctime`,
//!   byte quotas (`ENOSPC`), Linux `errseq_t` clean-page `EIO` injection, and BLAKE3 Merkle hashing.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use detwasm_types::{DetRng, NodeId, PageHash, Seed64};
use serde::{Deserialize, Serialize};

/// Canonical disk sector size (512 bytes) for deterministic torn-write modeling.
pub const SECTOR_SIZE: usize = 512;

/// Default deterministic VFS epoch (matches WASI virtual wall clock `1_700_000_000` s).
pub const DET_VFS_EPOCH_NS: u64 = 1_700_000_000_000_000_000;

/// Maximum symlink indirection hops before returning `VfsError::Loop` (POSIX `SYMLOOP_MAX`).
const MAX_SYMLINK_HOPS: usize = 40;

/// Default virtual disk capacity ceiling (64 MiB) to bound guest-driven host allocations.
pub const DEFAULT_MAX_DISK_BYTES: u64 = 64 * 1024 * 1024;

/// Hard single-file allocation ceiling (256 MiB) enforced even when `max_disk_bytes` is `None`.
pub const MAX_SINGLE_FILE_BYTES: usize = 256 * 1024 * 1024;

/// Maximum cumulative payload bytes retained in `persistence_write_bytes`.
pub const MAX_PERSISTENCE_WRITE_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Deterministic POSIX-style error codes returned by [`DetVfs`] operations.
pub enum VfsError {
    /// Path or file descriptor does not exist (`ENOENT`).
    NotFound,
    /// Destination path already exists (`EEXIST`).
    AlreadyExists,
    /// Target path is a directory where a file was expected (`EISDIR`).
    IsDirectory,
    /// Parent or target path is not a directory (`ENOTDIR`).
    NotDirectory,
    /// Directory is not empty and cannot be removed (`ENOTEMPTY`).
    NotEmpty,
    /// Path syntax is invalid or attempts to escape the VFS root (`EINVAL`).
    InvalidPath,
    /// Operation is forbidden by descriptor permissions or VFS rules (`EACCES`/`EPERM`).
    NotPermitted,
    /// Caller supplied an invalid offset, length, or flag (`EINVAL`).
    InvalidArgument,
    /// Virtual disk quota or injected `ENOSPC` fault exceeded (`ENOSPC`).
    NoSpace,
    /// Injected storage I/O error (`EIO`).
    Io,
    /// Too many levels of symbolic links encountered (`ELOOP`).
    Loop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Kind of inode stored inside [`DetVfs`].
pub enum VfsFileType {
    /// Regular byte-addressed file.
    RegularFile,
    /// Directory containing child entries.
    Directory,
    /// Symbolic link pointing to a target path string.
    SymbolicLink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Deterministic nanosecond timestamps (`atime`, `mtime`, `ctime`) for a VFS inode.
pub struct VfsTimes {
    /// Last access timestamp (virtual wall-clock nanoseconds).
    pub atime_ns: u64,
    /// Last content modification timestamp (virtual wall-clock nanoseconds).
    pub mtime_ns: u64,
    /// Last metadata change timestamp (virtual wall-clock nanoseconds).
    pub ctime_ns: u64,
}

impl VfsTimes {
    /// Initializes all three timestamps (`atime`, `mtime`, `ctime`) to `now_ns`.
    pub fn at(now_ns: u64) -> Self {
        Self {
            atime_ns: now_ns,
            mtime_ns: now_ns,
            ctime_ns: now_ns,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
/// Metadata returned by [`DetVfs::stat`] and [`DetVfs::stat_with_follow`].
pub struct VfsStat {
    /// Deterministic inode number (shared across hard links).
    pub ino: u64,
    /// Inode type (regular file, directory, or symbolic link).
    pub file_type: VfsFileType,
    /// Logical byte length (`0` for directories, target length for symlinks).
    pub size: u64,
    /// Active hard-link reference count (`1` for directories and symlinks).
    pub nlink: u64,
    /// Last access timestamp in nanoseconds.
    pub atime_ns: u64,
    /// Last modification timestamp in nanoseconds.
    pub mtime_ns: u64,
    /// Last metadata change timestamp in nanoseconds.
    pub ctime_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// Single sorted directory entry returned by [`DetVfs::readdir`].
pub struct VfsDirEntry {
    /// Entry basename within its parent directory.
    pub name: String,
    /// Kind of VFS node referenced by this directory entry.
    pub file_type: VfsFileType,
}

/// Crash-consistency filesystem profile modeled during [`DetVfs::crash_power_loss`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PersistenceProfile {
    /// Strict POSIX durability: only explicitly synced files/dirs survive; unsynced dirty sectors
    /// follow `torn_write_prob_ppm`.
    #[default]
    StrictPosix,
    /// Linux `ext4` `data=ordered`: flushes data blocks before committing metadata transactions,
    /// preventing un-fsynced appends from exposing zero-filled extents on power loss.
    Ext4Ordered,
    /// Linux `ext4` `data=writeback`: file size extensions (appends) can persist metadata while
    /// un-fsynced appended data blocks revert to zero-filled extents on crash.
    Ext4Writeback,
    /// `XFS`-style aggressive writeback reordering: a deterministic seed-sampled subset of dirty
    /// 512-byte sectors across un-fsynced writes may persist out of write order before `fsync`.
    XfsReorder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
/// Parameters controlling torn writes and unfsynced-file loss during [`DetVfs::crash_power_loss`].
pub struct DiskFaultConfig {
    /// Probability (in parts-per-million) that an individual dirty 512 B sector from the
    /// volatile page cache makes it to durable storage during an abrupt power-loss crash.
    /// `0` means clean rollback to last `fsync`; `500_000` means 50% torn-sector persistence.
    pub torn_write_prob_ppm: u32,
    /// When true, files created without `sync_file`/`sync_dir` vanish on power loss.
    pub drop_unfsynced_creates: bool,
    /// ALICE/ext4 strict durability mode: newly created or renamed directory entries vanish on
    /// power loss unless `sync_dir(parent)` was explicitly called — even if `sync_file()` ran.
    pub require_parent_dir_sync: bool,
    /// TigerBeetle VOPR-style probabilistic silent read bitrot (`0..=1_000_000`).
    /// When triggered on a 512-byte sector, flips 1 deterministic bit seeded from the sector's
    /// identity and contents so read retries observe the exact same persistent corruption until
    /// overwritten.
    #[serde(default)]
    pub read_bitrot_prob_ppm: u32,
    /// TigerBeetle VOPR-style misdirected write probability (`0..=1_000_000`).
    /// On a multi-sector file, redirects a write to a different 512-byte sector offset within the
    /// same file, leaving the target sector stale while overwriting the victim sector with valid
    /// payload bytes.
    #[serde(default)]
    pub write_misdirect_prob_ppm: u32,
    /// TigerBeetle VOPR-style crash-target corruption probability (`0..=1_000_000`).
    /// During `crash_power_loss`, probabilistically corrupts an in-flight dirty target sector
    /// with a deterministic single-bit flip.
    #[serde(default)]
    pub crash_corrupt_prob_ppm: u32,
    /// Antithesis Amnesia `fsyncgate` probability (`0..=1_000_000`).
    /// Probabilistically fails `sync_file()` with `VfsError::Io` while clearing page-cache dirty
    /// bits (modeling Linux `errseq_t` so naive retries succeed while power loss drops the data).
    #[serde(default)]
    pub fsync_eio_prob_ppm: u32,
    /// Crash-consistency filesystem profile (`StrictPosix`, `Ext4Ordered`, or `XfsReorder`).
    #[serde(default)]
    pub persistence_profile: PersistenceProfile,
    /// Phantom-write (lying disk write-cache) probability (`0..=1_000_000`).
    /// When triggered on `sync_file()`, returns `Ok(())` and marks pages clean in page cache
    /// while leaving durable storage stale so a subsequent power loss silently reverts the write.
    #[serde(default)]
    pub phantom_write_prob_ppm: u32,
}

impl Default for DiskFaultConfig {
    fn default() -> Self {
        Self {
            torn_write_prob_ppm: 500_000,
            drop_unfsynced_creates: true,
            require_parent_dir_sync: false,
            read_bitrot_prob_ppm: 0,
            write_misdirect_prob_ppm: 0,
            crash_corrupt_prob_ppm: 0,
            fsync_eio_prob_ppm: 0,
            persistence_profile: PersistenceProfile::StrictPosix,
            phantom_write_prob_ppm: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
/// Diagnostic summary of data loss and torn sectors from a simulated power loss.
pub struct CrashDiskReport {
    /// Number of un-synced files discarded because their parent directory was never `sync_dir`'d.
    pub files_dropped: usize,
    /// Number of un-fsynced 512-byte sectors rolled back to their last durable image.
    pub dirty_sectors_lost: usize,
    /// Number of un-fsynced 512-byte sectors probabilistically persisted as torn writes.
    pub torn_sectors_persisted: usize,
    /// Number of durable 512-byte sectors corrupted by crash-target bit-flips.
    #[serde(default)]
    pub corrupted_sectors: usize,
    /// Number of appended 512-byte sectors zero-filled under [`PersistenceProfile::Ext4Writeback`].
    #[serde(default)]
    pub zero_filled_append_sectors: usize,
    /// Number of files whose lying-fsync phantom writes vanished on power loss.
    #[serde(default)]
    pub phantom_writes_dropped: usize,
}

/// Kind of virtual storage operation for deterministic latency modeling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DiskOpKind {
    /// File or directory read operation.
    Read,
    /// Page-cache write or truncate operation.
    Write,
    /// Durable flush (`sync_file` / `sync_dir`).
    Sync,
    /// Directory metadata mutation (`mkdir`, `rename`, `unlink`).
    Metadata,
}

/// Deterministic fail-slow / gray-failure disk latency model (inspired by TigerBeetle VOPR &
/// Turmoil-FS). Models baseline I/O latency plus sporadic tail-latency spikes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskLatencyModel {
    /// Baseline read latency in virtual nanoseconds.
    pub base_read_ns: u64,
    /// Baseline write latency in virtual nanoseconds.
    pub base_write_ns: u64,
    /// Baseline `fsync`/`sync_dir` latency in virtual nanoseconds.
    pub base_sync_ns: u64,
    /// Probability (`0..=1_000_000`) that an operation experiences a fail-slow tail spike.
    pub slow_prob_ppm: u32,
    /// Multiplier applied to the baseline latency during a fail-slow spike (e.g. `50` = 50x).
    pub slow_multiplier: u64,
}

impl Default for DiskLatencyModel {
    fn default() -> Self {
        Self {
            base_read_ns: 0,
            base_write_ns: 0,
            base_sync_ns: 0,
            slow_prob_ppm: 0,
            slow_multiplier: 1,
        }
    }
}

impl DiskLatencyModel {
    /// Realistic NVMe preset with 5% fail-slow 40x tail-latency spikes (40ms fsync stalls).
    pub fn nvme_fail_slow() -> Self {
        Self {
            base_read_ns: 50_000,
            base_write_ns: 100_000,
            base_sync_ns: 1_000_000,
            slow_prob_ppm: 50_000,
            slow_multiplier: 40,
        }
    }
}

impl DiskLatencyModel {
    /// Samples a deterministic virtual latency in nanoseconds for `op` using `rng`.
    pub fn sample_latency_ns(&self, op: DiskOpKind, rng: &mut DetRng) -> u64 {
        let base = match op {
            DiskOpKind::Read => self.base_read_ns,
            DiskOpKind::Write => self.base_write_ns,
            DiskOpKind::Sync => self.base_sync_ns,
            DiskOpKind::Metadata => self.base_write_ns,
        };
        if self.slow_prob_ppm > 0 && rng.chance_ppm(self.slow_prob_ppm) {
            base.saturating_mul(self.slow_multiplier.max(1))
        } else {
            base
        }
    }
}

/// Recorded persistence-graph operation for offline Pathfinder crash-image analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PersistenceOp {
    /// Byte write to `path` at `offset` of length `len`.
    Write {
        /// Canonical VFS path.
        path: String,
        /// Byte offset.
        offset: u64,
        /// Number of bytes written.
        len: usize,
    },
    /// File size change on `path`.
    SetSize {
        /// Canonical VFS path.
        path: String,
        /// New logical file size.
        new_size: u64,
    },
    /// Explicit `fsync` on `path`.
    SyncFile {
        /// Canonical VFS path.
        path: String,
    },
    /// Explicit directory `fsync` on `path`.
    SyncDir {
        /// Canonical VFS directory path.
        path: String,
    },
    /// Atomic rename from `from` to `to`.
    Rename {
        /// Source canonical path.
        from: String,
        /// Destination canonical path.
        to: String,
    },
    /// File or symlink unlink.
    Unlink {
        /// Canonical path removed.
        path: String,
    },
    /// Directory creation.
    Mkdir {
        /// Canonical directory path.
        path: String,
    },
    /// Directory removal.
    Rmdir {
        /// Canonical directory path.
        path: String,
    },
    /// Regular file creation.
    Create {
        /// Canonical file path.
        path: String,
    },
    /// Hard-link creation.
    Link {
        /// Existing target canonical path.
        existing: String,
        /// New link canonical path.
        new_path: String,
    },
    /// Symbolic-link creation.
    Symlink {
        /// Raw symlink target.
        target: String,
        /// Canonical symlink path.
        link_path: String,
    },
}

#[inline]
fn hash_str(h: &mut blake3::Hasher, s: &str) {
    h.update(&(s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

impl PersistenceOp {
    fn hash_into(&self, h: &mut blake3::Hasher) {
        match self {
            PersistenceOp::Write { path, offset, len } => {
                h.update(&[1]);
                hash_str(h, path);
                h.update(&offset.to_le_bytes());
                h.update(&(*len as u64).to_le_bytes());
            }
            PersistenceOp::SetSize { path, new_size } => {
                h.update(&[2]);
                hash_str(h, path);
                h.update(&new_size.to_le_bytes());
            }
            PersistenceOp::SyncFile { path } => {
                h.update(&[3]);
                hash_str(h, path);
            }
            PersistenceOp::SyncDir { path } => {
                h.update(&[4]);
                hash_str(h, path);
            }
            PersistenceOp::Rename { from, to } => {
                h.update(&[5]);
                hash_str(h, from);
                hash_str(h, to);
            }
            PersistenceOp::Unlink { path } => {
                h.update(&[6]);
                hash_str(h, path);
            }
            PersistenceOp::Mkdir { path } => {
                h.update(&[7]);
                hash_str(h, path);
            }
            PersistenceOp::Rmdir { path } => {
                h.update(&[8]);
                hash_str(h, path);
            }
            PersistenceOp::Create { path } => {
                h.update(&[9]);
                hash_str(h, path);
            }
            PersistenceOp::Link { existing, new_path } => {
                h.update(&[10]);
                hash_str(h, existing);
                hash_str(h, new_path);
            }
            PersistenceOp::Symlink { target, link_path } => {
                h.update(&[11]);
                hash_str(h, target);
                hash_str(h, link_path);
            }
        }
    }
}

/// Single deduplicated post-crash filesystem image produced by [`DetVfs::enumerate_crash_images`].
#[derive(Debug, Clone)]
pub struct CrashCutImage {
    /// Human-readable crash cut strategy label (e.g. `clean_power_loss`, `alice_strict_dir_sync`).
    pub label: String,
    /// Materialized post-crash [`DetVfs`] ready for cold-boot recovery or a second-pass double-crash.
    pub vfs: DetVfs,
    /// Canonical BLAKE3 Merkle root of `vfs` (used for deduplication across cuts).
    pub merkle_root: PageHash,
    /// Diagnostic report of dropped files and lost/torn sectors for this cut.
    pub report: CrashDiskReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CachedFile {
    data: Vec<u8>,
    dirty_sectors: BTreeSet<usize>,
    created_unfsynced: bool,
    dir_entry_synced: bool,
    unlinked_unfsynced: bool,
    size_dirty: bool,
    #[serde(default)]
    fsyncgate_discarded: bool,
    #[serde(default)]
    replaced_durable: bool,
    #[serde(default)]
    phantom_discarded: bool,
    #[serde(default)]
    fsyncgate_lost_sectors: BTreeSet<usize>,
    #[serde(default)]
    phantom_lost_sectors: BTreeSet<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// Serializable deep snapshot of [`DetVfs`] for time-travel rollback.
pub struct DetVfsSnapshot {
    durable_files: BTreeMap<String, Vec<u8>>,
    durable_dirs: BTreeSet<String>,
    durable_symlinks: BTreeMap<String, String>,
    cache_files: BTreeMap<String, CachedFile>,
    pending_dirs: BTreeSet<String>,
    pending_rmdirs: BTreeSet<String>,
    pending_symlinks: BTreeMap<String, String>,
    pending_unlink_symlinks: BTreeSet<String>,
    inodes: BTreeMap<String, u64>,
    times: BTreeMap<String, VfsTimes>,
    clock_ns: u64,
    next_ino: u64,
    max_disk_bytes: Option<u64>,
    fail_next_sync_eio: bool,
    persistence_log_enabled: bool,
    persistence_log: Vec<PersistenceOp>,
    disk_latency: DiskLatencyModel,
    latency_rng: detwasm_types::DetRngState,
    disk_faults: DiskFaultConfig,
    fault_rng: detwasm_types::DetRngState,
    corrupted_sectors: BTreeMap<(u64, usize), (usize, u8)>,
    misdirected_writes: u64,
    fsyncgate_eios: u64,
    #[serde(default)]
    phantom_syncs: u64,
    #[serde(default)]
    durable_inodes: BTreeMap<u64, Vec<u8>>,
    #[serde(default)]
    orphan_inodes: BTreeMap<u64, CachedFile>,
    #[serde(default)]
    orphan_times: BTreeMap<u64, VfsTimes>,
    #[serde(default)]
    open_inode_refs: BTreeMap<u64, usize>,
    #[serde(default)]
    durable_path_inodes: BTreeMap<String, u64>,
    #[serde(default)]
    pending_dir_renames: BTreeMap<String, String>,
    #[serde(default)]
    volatile_healed_sectors: BTreeSet<(u64, usize)>,
    #[serde(default)]
    persistence_write_bytes: BTreeMap<usize, Vec<u8>>,
    #[serde(default)]
    persistence_op_inodes: BTreeMap<usize, u64>,
    #[serde(default)]
    persistence_discarded_ops: BTreeSet<usize>,
    #[serde(default)]
    durable_times: BTreeMap<String, VfsTimes>,
    #[serde(default)]
    inode_errseq: BTreeMap<u64, u64>,
}

/// Default maximum number of VFS diff entries returned in a single diff response.
pub const DEFAULT_VFS_DIFF_MAX_NODES: usize = 256;

/// Default maximum approximate serialized byte budget for a single VFS diff response (512 KiB).
pub const DEFAULT_VFS_DIFF_MAX_BYTES: usize = 512 * 1024;

/// Kind of filesystem object represented in a [`VfsDiffEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VfsNodeKind {
    /// Regular file.
    File,
    /// Directory.
    Dir,
    /// Symbolic link.
    Symlink,
}

/// Classification of how a VFS path changed between two [`DetVfsSnapshot`]s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VfsChangeKind {
    /// Present only in the `after` snapshot.
    Added,
    /// Present only in the `before` snapshot.
    Removed,
    /// Present in both snapshots with changed bytes, size, durability, or fault flags.
    Modified,
}

/// Per-file 512-byte sector fault and dirty-cache flags in a [`DetVfsSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VfsSectorFlags {
    /// Sectors written to page cache that have not yet been flushed via `fsync`/`fdatasync`.
    pub dirty_sectors: Vec<usize>,
    /// Sectors dropped by an injected fsyncgate `EIO` error.
    pub fsyncgate_lost_sectors: Vec<usize>,
    /// Sectors silently discarded by a phantom `fsync` fault.
    pub phantom_lost_sectors: Vec<usize>,
    /// Sectors currently carrying unhealed silent bit-rot corruption.
    pub bitrot_sectors: Vec<usize>,
}

impl VfsSectorFlags {
    fn is_empty(&self) -> bool {
        self.dirty_sectors.is_empty()
            && self.fsyncgate_lost_sectors.is_empty()
            && self.phantom_lost_sectors.is_empty()
            && self.bitrot_sectors.is_empty()
    }

    fn approx_bytes(&self) -> usize {
        (self.dirty_sectors.len()
            + self.fsyncgate_lost_sectors.len()
            + self.phantom_lost_sectors.len()
            + self.bitrot_sectors.len())
            * 10
    }
}

/// Single path-level difference between two [`DetVfsSnapshot`] instances.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VfsDiffEntry {
    /// Canonical absolute VFS path (e.g. `"/data/wal.log"`).
    pub path: String,
    /// Filesystem node kind (`file`, `dir`, `symlink`).
    pub node_kind: VfsNodeKind,
    /// Change classification (`added`, `removed`, `modified`).
    pub change: VfsChangeKind,
    /// Visible byte length in `before` (files only).
    pub before_size: Option<u64>,
    /// Visible byte length in `after` (files only).
    pub after_size: Option<u64>,
    /// Whether the durable (post-`fsync`) representation changed between snapshots.
    pub durable_changed: bool,
    /// Whether the volatile page-cache representation changed between snapshots.
    pub page_cache_changed: bool,
    /// Hex-encoded BLAKE3 digest of visible file bytes in `before` (files only).
    pub before_hash: Option<String>,
    /// Hex-encoded BLAKE3 digest of visible file bytes in `after` (files only).
    pub after_hash: Option<String>,
    /// Sector-level dirty and fault flags in the `after` snapshot.
    pub after_flags: VfsSectorFlags,
    /// Symlink target in `before` (symlinks only).
    pub symlink_before: Option<String>,
    /// Symlink target in `after` (symlinks only).
    pub symlink_after: Option<String>,
}

impl VfsDiffEntry {
    fn approx_bytes(&self) -> usize {
        192 + self.path.len()
            + self.before_hash.as_ref().map_or(0, String::len)
            + self.after_hash.as_ref().map_or(0, String::len)
            + self.symlink_before.as_ref().map_or(0, String::len)
            + self.symlink_after.as_ref().map_or(0, String::len)
            + self.after_flags.approx_bytes()
    }
}

/// Bounded deterministic diff between two [`DetVfsSnapshot`] instances.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetVfsDiff {
    /// Path-level diff entries in deterministic lexicographical order.
    pub entries: Vec<VfsDiffEntry>,
    /// Total number of changed paths detected before truncation.
    pub total_changes: usize,
    /// `true` when `entries` was truncated by `max_nodes` or `max_bytes`.
    pub truncated: bool,
    /// Virtual filesystem clock (ns) in the `before` snapshot.
    pub before_clock_ns: u64,
    /// Virtual filesystem clock (ns) in the `after` snapshot.
    pub after_clock_ns: u64,
    /// Change in misdirected-write fault counter (`after - before`).
    pub misdirected_writes_delta: i64,
    /// Change in fsyncgate `EIO` counter (`after - before`).
    pub fsyncgate_eios_delta: i64,
    /// Change in phantom `fsync` counter (`after - before`).
    pub phantom_syncs_delta: i64,
}

impl DetVfsSnapshot {
    fn visible_file_bytes<'a>(&'a self, path: &str) -> Option<&'a [u8]> {
        if let Some(cf) = self.cache_files.get(path) {
            if cf.unlinked_unfsynced {
                return None;
            }
            return Some(cf.data.as_slice());
        }
        self.durable_files.get(path).map(Vec::as_slice)
    }

    fn durable_file_bytes<'a>(&'a self, path: &str) -> Option<&'a [u8]> {
        self.durable_files.get(path).map(Vec::as_slice)
    }

    fn sector_flags_for_file(&self, path: &str) -> VfsSectorFlags {
        let mut flags = VfsSectorFlags::default();
        if let Some(cf) = self.cache_files.get(path)
            && !cf.unlinked_unfsynced
        {
            flags.dirty_sectors = cf.dirty_sectors.iter().copied().collect();
            flags.fsyncgate_lost_sectors = cf.fsyncgate_lost_sectors.iter().copied().collect();
            flags.phantom_lost_sectors = cf.phantom_lost_sectors.iter().copied().collect();
        }
        if let Some(&ino) = self.inodes.get(path) {
            for &(c_ino, sector) in self.corrupted_sectors.keys() {
                if c_ino == ino && !self.volatile_healed_sectors.contains(&(ino, sector)) {
                    flags.bitrot_sectors.push(sector);
                }
            }
        }
        flags
    }

    fn visible_dirs(&self) -> BTreeSet<String> {
        let mut dirs: BTreeSet<String> = self
            .durable_dirs
            .union(&self.pending_dirs)
            .cloned()
            .collect();
        for rm in &self.pending_rmdirs {
            dirs.remove(rm);
        }
        dirs
    }

    fn visible_symlinks(&self) -> BTreeMap<String, String> {
        let mut out = self.durable_symlinks.clone();
        for (k, v) in &self.pending_symlinks {
            out.insert(k.clone(), v.clone());
        }
        for rm in &self.pending_unlink_symlinks {
            out.remove(rm);
        }
        out
    }

    /// Computes a deterministic VFS diff from `self` (`before`) to `other` (`after`) using
    /// default caps ([`DEFAULT_VFS_DIFF_MAX_NODES`] and [`DEFAULT_VFS_DIFF_MAX_BYTES`]).
    pub fn diff(&self, other: &DetVfsSnapshot) -> DetVfsDiff {
        self.diff_bounded(
            other,
            DEFAULT_VFS_DIFF_MAX_NODES,
            DEFAULT_VFS_DIFF_MAX_BYTES,
        )
    }

    /// Computes a deterministic VFS diff from `self` (`before`) to `other` (`after`),
    /// enforcing explicit `max_nodes` and `max_bytes` response caps.
    pub fn diff_bounded(
        &self,
        other: &DetVfsSnapshot,
        max_nodes: usize,
        max_bytes: usize,
    ) -> DetVfsDiff {
        let mut entries = Vec::new();
        let mut total_changes = 0usize;
        let mut used_bytes = 0usize;
        let mut truncated = false;

        let mut push_entry = |entry: VfsDiffEntry| {
            total_changes = total_changes.saturating_add(1);
            let cost = entry.approx_bytes();
            if entries.len() < max_nodes && used_bytes.saturating_add(cost) <= max_bytes {
                used_bytes = used_bytes.saturating_add(cost);
                entries.push(entry);
            } else {
                truncated = true;
            }
        };

        // 1. Regular files
        let mut all_file_paths = BTreeSet::new();
        for k in self.durable_files.keys().chain(self.cache_files.keys()) {
            all_file_paths.insert(k.as_str());
        }
        for k in other.durable_files.keys().chain(other.cache_files.keys()) {
            all_file_paths.insert(k.as_str());
        }
        for path in all_file_paths {
            let b_vis = self.visible_file_bytes(path);
            let a_vis = other.visible_file_bytes(path);
            let b_dur = self.durable_file_bytes(path);
            let a_dur = other.durable_file_bytes(path);
            let b_flags = self.sector_flags_for_file(path);
            let a_flags = other.sector_flags_for_file(path);

            let durable_changed = b_dur != a_dur;
            let page_cache_changed = b_vis != a_vis || b_flags != a_flags;
            if !durable_changed && !page_cache_changed {
                continue;
            }

            let change = match (b_vis, a_vis) {
                (None, Some(_)) => VfsChangeKind::Added,
                (Some(_), None) => VfsChangeKind::Removed,
                (Some(_), Some(_)) => VfsChangeKind::Modified,
                (None, None) => {
                    // Durable-only transition for a currently unlinked path.
                    if b_dur.is_none() && a_dur.is_some() {
                        VfsChangeKind::Added
                    } else if b_dur.is_some() && a_dur.is_none() {
                        VfsChangeKind::Removed
                    } else {
                        VfsChangeKind::Modified
                    }
                }
            };

            let before_hash = b_vis.map(|b| blake3::hash(b).to_hex().to_string());
            let after_hash = a_vis.map(|b| blake3::hash(b).to_hex().to_string());
            push_entry(VfsDiffEntry {
                path: path.to_string(),
                node_kind: VfsNodeKind::File,
                change,
                before_size: b_vis.map(|b| b.len() as u64),
                after_size: a_vis.map(|b| b.len() as u64),
                durable_changed,
                page_cache_changed,
                before_hash,
                after_hash,
                after_flags: if a_flags.is_empty() {
                    VfsSectorFlags::default()
                } else {
                    a_flags
                },
                symlink_before: None,
                symlink_after: None,
            });
        }

        // 2. Directories
        let b_dirs = self.visible_dirs();
        let a_dirs = other.visible_dirs();
        let all_dirs: BTreeSet<&str> = b_dirs
            .iter()
            .chain(a_dirs.iter())
            .map(String::as_str)
            .collect();
        for dir in all_dirs {
            let in_b = b_dirs.contains(dir);
            let in_a = a_dirs.contains(dir);
            let dur_b = self.durable_dirs.contains(dir);
            let dur_a = other.durable_dirs.contains(dir);
            if in_b == in_a && dur_b == dur_a {
                continue;
            }
            let change = match (in_b, in_a) {
                (false, true) => VfsChangeKind::Added,
                (true, false) => VfsChangeKind::Removed,
                (true, true) | (false, false) => VfsChangeKind::Modified,
            };
            push_entry(VfsDiffEntry {
                path: dir.to_string(),
                node_kind: VfsNodeKind::Dir,
                change,
                before_size: None,
                after_size: None,
                durable_changed: dur_b != dur_a,
                page_cache_changed: in_b != in_a,
                before_hash: None,
                after_hash: None,
                after_flags: VfsSectorFlags::default(),
                symlink_before: None,
                symlink_after: None,
            });
        }

        // 3. Symlinks
        let b_syms = self.visible_symlinks();
        let a_syms = other.visible_symlinks();
        let all_syms: BTreeSet<&str> = b_syms
            .keys()
            .chain(a_syms.keys())
            .map(String::as_str)
            .collect();
        for sym in all_syms {
            let bv = b_syms.get(sym);
            let av = a_syms.get(sym);
            let dur_b = self.durable_symlinks.get(sym);
            let dur_a = other.durable_symlinks.get(sym);
            if bv == av && dur_b == dur_a {
                continue;
            }
            let change = match (bv, av) {
                (None, Some(_)) => VfsChangeKind::Added,
                (Some(_), None) => VfsChangeKind::Removed,
                (Some(_), Some(_)) | (None, None) => VfsChangeKind::Modified,
            };
            push_entry(VfsDiffEntry {
                path: sym.to_string(),
                node_kind: VfsNodeKind::Symlink,
                change,
                before_size: None,
                after_size: None,
                durable_changed: dur_b != dur_a,
                page_cache_changed: bv != av,
                before_hash: None,
                after_hash: None,
                after_flags: VfsSectorFlags::default(),
                symlink_before: bv.cloned(),
                symlink_after: av.cloned(),
            });
        }

        DetVfsDiff {
            entries,
            total_changes,
            truncated,
            before_clock_ns: self.clock_ns,
            after_clock_ns: other.clock_ns,
            misdirected_writes_delta: (other.misdirected_writes as i64)
                .saturating_sub(self.misdirected_writes as i64),
            fsyncgate_eios_delta: (other.fsyncgate_eios as i64)
                .saturating_sub(self.fsyncgate_eios as i64),
            phantom_syncs_delta: (other.phantom_syncs as i64)
                .saturating_sub(self.phantom_syncs as i64),
        }
    }
}

/// Two-tier crash-consistent virtual filesystem (`durable_disk` + `page_cache`).
///
/// All reads/writes operate on `page_cache` until `sync_file` (`fsync`) or `sync_dir` flushes
/// dirty 512-byte sectors to `durable_disk`. On `crash_power_loss`, un-fsynced writes are
/// deterministically dropped or partially torn at 512-byte sector granularity using `disk_rng`.
#[derive(Debug, Clone)]
pub struct DetVfs {
    durable_files: BTreeMap<String, Vec<u8>>,
    durable_dirs: BTreeSet<String>,
    durable_symlinks: BTreeMap<String, String>,
    cache_files: BTreeMap<String, CachedFile>,
    pending_dirs: BTreeSet<String>,
    pending_rmdirs: BTreeSet<String>,
    pending_symlinks: BTreeMap<String, String>,
    pending_unlink_symlinks: BTreeSet<String>,
    inodes: BTreeMap<String, u64>,
    times: BTreeMap<String, VfsTimes>,
    clock_ns: u64,
    next_ino: u64,
    max_disk_bytes: Option<u64>,
    fail_next_sync_eio: bool,
    persistence_log_enabled: bool,
    persistence_log: Vec<PersistenceOp>,
    disk_latency: DiskLatencyModel,
    latency_rng: DetRng,
    disk_faults: DiskFaultConfig,
    fault_rng: DetRng,
    /// Persistent TigerBeetle-style sector bitrot keyed by inode: `(ino, sector_idx) -> (byte_in_sec, bit_mask)`.
    corrupted_sectors: BTreeMap<(u64, usize), (usize, u8)>,
    misdirected_writes: u64,
    fsyncgate_eios: u64,
    phantom_syncs: u64,
    /// Durable flushed payload keyed by inode so `sync_file(tmp) + rename(tmp, dst) + sync_dir`
    /// atomically promotes `tmp`'s durable inode onto `dst` without losing data.
    durable_inodes: BTreeMap<u64, Vec<u8>>,
    /// Unlinked-but-still-open regular file inodes kept alive until the last open descriptor closes.
    orphan_inodes: BTreeMap<u64, CachedFile>,
    /// Timestamps preserved for unlinked-but-still-open orphan inodes.
    orphan_times: BTreeMap<u64, VfsTimes>,
    /// Open file-descriptor reference count per inode for POSIX unlink-while-open semantics.
    open_inode_refs: BTreeMap<u64, usize>,
    /// Durable path-to-inode mapping separated from volatile `inodes` so un-synced renames
    /// never alias surviving durable paths to the same inode after power loss.
    durable_path_inodes: BTreeMap<String, u64>,
    /// Pending durable directory renames (`new_dir -> original_durable_dir`) awaiting parent sync.
    pending_dir_renames: BTreeMap<String, String>,
    /// Sectors overwritten/truncated in volatile page cache whose durable bitrot persists until `sync_file`.
    volatile_healed_sectors: BTreeSet<(u64, usize)>,
    /// Operation-time write payloads keyed by `persistence_log` index for exact Pathfinder replay.
    persistence_write_bytes: BTreeMap<usize, Vec<u8>>,
    persistence_write_bytes_total: usize,
    /// Operation-time inode IDs keyed by `persistence_log` index for exact SyncFile barrier matching.
    persistence_op_inodes: BTreeMap<usize, u64>,
    /// `persistence_log` indices of writes discarded by phantom sync or fsyncgate EIO.
    persistence_discarded_ops: BTreeSet<usize>,
    /// Durable file/directory timestamps persisted by `fsync`/`sync_dir` (not `fdatasync`).
    durable_times: BTreeMap<String, VfsTimes>,
    /// Linux `errseq_t`-style monotonic writeback error sequence per inode for per-fd EIO reporting.
    inode_errseq: BTreeMap<u64, u64>,
}

impl Default for DetVfs {
    fn default() -> Self {
        Self::new()
    }
}

impl DetVfs {
    /// Creates a fresh virtual filesystem containing only the synced root directory `/`.
    pub fn new() -> Self {
        let mut durable_dirs = BTreeSet::new();
        durable_dirs.insert("/".to_string());
        let mut inodes = BTreeMap::new();
        inodes.insert("/".to_string(), 1);
        let mut durable_path_inodes = BTreeMap::new();
        durable_path_inodes.insert("/".to_string(), 1);
        let mut times = BTreeMap::new();
        times.insert("/".to_string(), VfsTimes::at(DET_VFS_EPOCH_NS));
        Self {
            durable_files: BTreeMap::new(),
            durable_dirs,
            durable_symlinks: BTreeMap::new(),
            cache_files: BTreeMap::new(),
            pending_dirs: BTreeSet::new(),
            pending_rmdirs: BTreeSet::new(),
            pending_symlinks: BTreeMap::new(),
            pending_unlink_symlinks: BTreeSet::new(),
            inodes,
            times,
            clock_ns: DET_VFS_EPOCH_NS,
            next_ino: 2,
            max_disk_bytes: Some(DEFAULT_MAX_DISK_BYTES),
            fail_next_sync_eio: false,
            persistence_log_enabled: false,
            persistence_log: Vec::new(),
            disk_latency: DiskLatencyModel::default(),
            latency_rng: Seed64(1).derive_disk_rng(NodeId(0)),
            disk_faults: DiskFaultConfig::default(),
            fault_rng: Seed64(0xD15C_FA01).derive_disk_rng(NodeId(0)),
            corrupted_sectors: BTreeMap::new(),
            misdirected_writes: 0,
            fsyncgate_eios: 0,
            phantom_syncs: 0,
            durable_inodes: BTreeMap::new(),
            orphan_inodes: BTreeMap::new(),
            orphan_times: BTreeMap::new(),
            open_inode_refs: BTreeMap::new(),
            durable_path_inodes,
            pending_dir_renames: BTreeMap::new(),
            volatile_healed_sectors: BTreeSet::new(),
            persistence_write_bytes: BTreeMap::new(),
            persistence_write_bytes_total: 0,
            persistence_op_inodes: BTreeMap::new(),
            persistence_discarded_ops: BTreeSet::new(),
            durable_times: BTreeMap::new(),
            inode_errseq: BTreeMap::new(),
        }
    }

    /// Re-seeds the isolated PRNGs used by [`Self::sample_io_latency_ns`] and storage faults.
    pub fn set_disk_latency_seed(&mut self, seed: Seed64, node: NodeId) {
        self.latency_rng = seed.derive_disk_rng(node);
        self.fault_rng = Seed64(seed.0 ^ 0xD15C_FA01_9E37_79B9).derive_disk_rng(node);
    }

    /// Configures TigerBeetle/Amnesia storage faults (`read_bitrot_prob_ppm`,
    /// `write_misdirect_prob_ppm`, `crash_corrupt_prob_ppm`, `fsync_eio_prob_ppm`,
    /// `phantom_write_prob_ppm`, and `persistence_profile`).
    pub fn set_disk_faults(&mut self, cfg: DiskFaultConfig) {
        self.disk_faults = cfg;
    }

    /// Returns the active [`DiskFaultConfig`] for this virtual filesystem.
    pub fn disk_faults(&self) -> DiskFaultConfig {
        self.disk_faults
    }

    /// Total number of TigerBeetle-style misdirected writes injected on this VFS.
    pub fn misdirected_writes(&self) -> u64 {
        self.misdirected_writes
    }

    /// Total number of lying-fsync phantom writes injected on this VFS.
    pub fn phantom_syncs(&self) -> u64 {
        self.phantom_syncs
    }

    /// Total number of Antithesis Amnesia `fsyncgate` EIOs injected on this VFS.
    pub fn fsyncgate_eios(&self) -> u64 {
        self.fsyncgate_eios
    }

    /// Returns the current Linux `errseq_t`-style writeback error sequence for `ino` (`0` if none).
    pub fn current_errseq(&self, ino: u64) -> u64 {
        self.inode_errseq.get(&ino).copied().unwrap_or(0)
    }

    /// Checks whether a new writeback EIO occurred on `ino` since an open fd's `since` cursor,
    /// advancing `*since` to the latest sequence and returning `true` exactly once per error.
    pub fn check_and_advance_errseq(&self, ino: u64, since: &mut u64) -> bool {
        let cur = self.current_errseq(ino);
        if cur > *since {
            *since = cur;
            true
        } else {
            false
        }
    }

    /// Number of currently observable bitrotted 512-byte sectors tracked on this VFS.
    pub fn corrupted_sector_count(&self) -> usize {
        self.corrupted_sectors
            .keys()
            .filter(|k| !self.volatile_healed_sectors.contains(*k))
            .count()
    }

    /// Samples deterministic virtual I/O latency (ns) for `op` using the configured [`DiskLatencyModel`].
    pub fn sample_io_latency_ns(&mut self, op: DiskOpKind) -> u64 {
        self.disk_latency
            .sample_latency_ns(op, &mut self.latency_rng)
    }

    /// Configures a deterministic fail-slow [`DiskLatencyModel`] for this virtual filesystem.
    pub fn set_disk_latency(&mut self, model: DiskLatencyModel) {
        self.disk_latency = model;
    }

    /// Returns the active [`DiskLatencyModel`] configured for this virtual filesystem.
    pub fn disk_latency(&self) -> DiskLatencyModel {
        self.disk_latency
    }

    /// Injects deterministic silent data corruption (bitrot) by XOR-flipping `xor_mask` at
    /// `offset` in both durable storage and the volatile page cache (TigerBeetle VOPR-style
    /// latent sector corruption to catch missing storage checksums).
    pub fn corrupt_durable_byte(
        &mut self,
        path: &str,
        offset: u64,
        xor_mask: u8,
    ) -> Result<(), VfsError> {
        let p = self.resolve_path_following(path, true)?;
        let idx = usize::try_from(offset).map_err(|_| VfsError::InvalidArgument)?;
        let ino_opt = self.inodes.get(&p).copied();
        let targets: Vec<String> = if let Some(ino) = ino_opt {
            self.inodes
                .iter()
                .filter(|(_, o_ino)| **o_ino == ino)
                .map(|(other, _)| other.clone())
                .collect()
        } else {
            vec![p]
        };
        let mut hit = false;
        if let Some(ino) = ino_opt
            && let Some(durable) = self.durable_inodes.get_mut(&ino)
            && idx < durable.len()
        {
            durable[idx] ^= xor_mask;
            hit = true;
        }
        for target in targets {
            if let Some(durable) = self.durable_files.get_mut(&target)
                && idx < durable.len()
            {
                durable[idx] ^= xor_mask;
                hit = true;
            }
            if let Some(cf) = self.cache_files.get_mut(&target)
                && !cf.unlinked_unfsynced
                && idx < cf.data.len()
            {
                cf.data[idx] ^= xor_mask;
                hit = true;
            }
        }
        if hit { Ok(()) } else { Err(VfsError::NotFound) }
    }

    /// Enables or disables recording of [`PersistenceOp`] entries for offline Pathfinder analysis.
    pub fn enable_persistence_log(&mut self, enabled: bool) {
        self.persistence_log_enabled = enabled;
    }

    /// Returns the recorded persistence-graph operations since logging was enabled or cleared.
    pub fn persistence_log(&self) -> &[PersistenceOp] {
        &self.persistence_log
    }

    /// Clears all recorded persistence-graph operations.
    pub fn clear_persistence_log(&mut self) {
        self.persistence_log.clear();
        self.persistence_write_bytes.clear();
        self.persistence_write_bytes_total = 0;
        self.persistence_op_inodes.clear();
        self.persistence_discarded_ops.clear();
    }

    fn record_op(&mut self, op: PersistenceOp) {
        if self.persistence_log_enabled {
            let idx = self.persistence_log.len();
            let op_ino = match &op {
                PersistenceOp::Write { path, .. }
                | PersistenceOp::SetSize { path, .. }
                | PersistenceOp::SyncFile { path } => self.inodes.get(path).copied(),
                _ => None,
            };
            if let Some(ino) = op_ino {
                self.persistence_op_inodes.insert(idx, ino);
            }
            self.persistence_log.push(op);
        }
    }

    fn mark_persistence_writes_discarded(&mut self, path: &str, ino_opt: Option<u64>) {
        if self.persistence_log.is_empty() {
            return;
        }
        for (idx, op) in self.persistence_log.iter().enumerate() {
            let matches_target = match op {
                PersistenceOp::Write { path: p, .. } | PersistenceOp::SetSize { path: p, .. } => {
                    match (ino_opt, self.persistence_op_inodes.get(&idx).copied()) {
                        (Some(a), Some(b)) => a == b,
                        _ => p == path,
                    }
                }
                _ => false,
            };
            if matches_target {
                self.persistence_discarded_ops.insert(idx);
            }
        }
    }

    /// Update the virtual wall-clock timestamp (nanoseconds) stamped on VFS mutations.
    pub fn set_clock_ns(&mut self, wall_ns: u64) {
        self.clock_ns = wall_ns;
    }

    /// Current deterministic wall-clock timestamp (nanoseconds).
    pub fn clock_ns(&self) -> u64 {
        self.clock_ns
    }

    /// Enforce a deterministic capacity ceiling (`VfsError::NoSpace` on overflow).
    pub fn set_max_disk_bytes(&mut self, limit: Option<u64>) {
        self.max_disk_bytes = limit;
    }

    /// Inject a one-shot `EIO` on the next `sync_file` call (modeling Linux `errseq_t` clean-page trap).
    pub fn inject_next_sync_eio(&mut self) {
        self.fail_next_sync_eio = true;
    }

    fn total_cached_bytes(&self) -> u64 {
        let mut seen_inos = BTreeSet::new();
        let mut total = 0u64;
        for (path, f) in &self.cache_files {
            if f.unlinked_unfsynced {
                continue;
            }
            let ino = self.inodes.get(path).copied().unwrap_or(0);
            if ino == 0 || seen_inos.insert(ino) {
                total = total.saturating_add(f.data.len() as u64);
            }
        }
        for (&ino, orphan) in &self.orphan_inodes {
            if seen_inos.insert(ino) {
                total = total.saturating_add(orphan.data.len() as u64);
            }
        }
        total
    }

    fn grow_file_buf(buf: &mut Vec<u8>, new_len: usize) -> Result<(), VfsError> {
        if new_len > MAX_SINGLE_FILE_BYTES {
            return Err(VfsError::NoSpace);
        }
        if new_len > buf.len() {
            buf.try_reserve(new_len - buf.len())
                .map_err(|_| VfsError::NoSpace)?;
        }
        buf.resize(new_len, 0);
        Ok(())
    }

    fn live_nlink(&self, ino: u64) -> u64 {
        self.cache_files
            .iter()
            .filter(|(p, f)| !f.unlinked_unfsynced && self.inodes.get(*p).copied() == Some(ino))
            .count() as u64
    }

    /// Propagates page-cache data, dirty sectors, and timestamps to all live hard-link peers sharing `ino`.
    fn propagate_hardlink_peers(&mut self, source_path: &str) {
        let Some(&ino) = self.inodes.get(source_path) else {
            return;
        };
        let peers: Vec<String> = self
            .cache_files
            .iter()
            .filter(|(p, f)| {
                p.as_str() != source_path
                    && !f.unlinked_unfsynced
                    && self.inodes.get(*p).copied() == Some(ino)
            })
            .map(|(p, _)| p.clone())
            .collect();
        if peers.is_empty() {
            return;
        }
        let Some(src_cf) = self.cache_files.get(source_path).cloned() else {
            return;
        };
        let src_times = self.times.get(source_path).copied();
        for peer in peers {
            if let Some(pf) = self.cache_files.get_mut(&peer) {
                pf.data = src_cf.data.clone();
                pf.dirty_sectors = src_cf.dirty_sectors.clone();
                pf.size_dirty = src_cf.size_dirty;
                pf.fsyncgate_discarded = src_cf.fsyncgate_discarded;
                pf.phantom_discarded = src_cf.phantom_discarded;
                pf.fsyncgate_lost_sectors = src_cf.fsyncgate_lost_sectors.clone();
                pf.phantom_lost_sectors = src_cf.phantom_lost_sectors.clone();
            }
            if let Some(t) = src_times {
                self.times.insert(peer, t);
            }
        }
    }

    /// Captures a complete, deterministic snapshot of both page-cache and durable layers.
    pub fn snapshot(&self) -> DetVfsSnapshot {
        DetVfsSnapshot {
            durable_files: self.durable_files.clone(),
            durable_dirs: self.durable_dirs.clone(),
            durable_symlinks: self.durable_symlinks.clone(),
            cache_files: self.cache_files.clone(),
            pending_dirs: self.pending_dirs.clone(),
            pending_rmdirs: self.pending_rmdirs.clone(),
            pending_symlinks: self.pending_symlinks.clone(),
            pending_unlink_symlinks: self.pending_unlink_symlinks.clone(),
            inodes: self.inodes.clone(),
            times: self.times.clone(),
            clock_ns: self.clock_ns,
            next_ino: self.next_ino,
            max_disk_bytes: self.max_disk_bytes,
            fail_next_sync_eio: self.fail_next_sync_eio,
            persistence_log_enabled: self.persistence_log_enabled,
            persistence_log: self.persistence_log.clone(),
            disk_latency: self.disk_latency,
            latency_rng: self.latency_rng.snapshot(),
            disk_faults: self.disk_faults,
            fault_rng: self.fault_rng.snapshot(),
            corrupted_sectors: self.corrupted_sectors.clone(),
            misdirected_writes: self.misdirected_writes,
            fsyncgate_eios: self.fsyncgate_eios,
            phantom_syncs: self.phantom_syncs,
            durable_inodes: self.durable_inodes.clone(),
            orphan_inodes: self.orphan_inodes.clone(),
            orphan_times: self.orphan_times.clone(),
            open_inode_refs: self.open_inode_refs.clone(),
            durable_path_inodes: self.durable_path_inodes.clone(),
            pending_dir_renames: self.pending_dir_renames.clone(),
            volatile_healed_sectors: self.volatile_healed_sectors.clone(),
            persistence_write_bytes: self.persistence_write_bytes.clone(),
            persistence_op_inodes: self.persistence_op_inodes.clone(),
            persistence_discarded_ops: self.persistence_discarded_ops.clone(),
            durable_times: self.durable_times.clone(),
            inode_errseq: self.inode_errseq.clone(),
        }
    }

    /// Restores [`DetVfs`] bit-for-bit from a previously captured [`DetVfsSnapshot`].
    pub fn restore(&mut self, snap: &DetVfsSnapshot) {
        self.durable_files = snap.durable_files.clone();
        self.durable_dirs = snap.durable_dirs.clone();
        self.durable_symlinks = snap.durable_symlinks.clone();
        self.cache_files = snap.cache_files.clone();
        self.pending_dirs = snap.pending_dirs.clone();
        self.pending_rmdirs = snap.pending_rmdirs.clone();
        self.pending_symlinks = snap.pending_symlinks.clone();
        self.pending_unlink_symlinks = snap.pending_unlink_symlinks.clone();
        self.inodes = snap.inodes.clone();
        self.times = snap.times.clone();
        self.clock_ns = snap.clock_ns;
        self.next_ino = snap.next_ino;
        self.max_disk_bytes = snap.max_disk_bytes;
        self.fail_next_sync_eio = snap.fail_next_sync_eio;
        self.persistence_log_enabled = snap.persistence_log_enabled;
        self.persistence_log = snap.persistence_log.clone();
        self.disk_latency = snap.disk_latency;
        self.latency_rng = DetRng::restore(&snap.latency_rng);
        self.disk_faults = snap.disk_faults;
        self.fault_rng = DetRng::restore(&snap.fault_rng);
        self.corrupted_sectors = snap.corrupted_sectors.clone();
        self.misdirected_writes = snap.misdirected_writes;
        self.fsyncgate_eios = snap.fsyncgate_eios;
        self.phantom_syncs = snap.phantom_syncs;
        self.durable_inodes = snap.durable_inodes.clone();
        self.orphan_inodes = snap.orphan_inodes.clone();
        self.orphan_times = snap.orphan_times.clone();
        self.open_inode_refs = snap.open_inode_refs.clone();
        self.durable_path_inodes = if snap.durable_path_inodes.is_empty() {
            snap.inodes
                .iter()
                .filter(|(p, _)| {
                    snap.durable_files.contains_key(*p)
                        || snap.durable_dirs.contains(*p)
                        || snap.durable_symlinks.contains_key(*p)
                })
                .map(|(p, &ino)| (p.clone(), ino))
                .collect()
        } else {
            snap.durable_path_inodes.clone()
        };
        self.pending_dir_renames = snap.pending_dir_renames.clone();
        self.volatile_healed_sectors = snap.volatile_healed_sectors.clone();
        self.persistence_write_bytes = snap.persistence_write_bytes.clone();
        self.persistence_write_bytes_total =
            self.persistence_write_bytes.values().map(Vec::len).sum();
        self.persistence_op_inodes = snap.persistence_op_inodes.clone();
        self.persistence_discarded_ops = snap.persistence_discarded_ops.clone();
        self.durable_times = snap.durable_times.clone();
        self.inode_errseq = snap.inode_errseq.clone();
    }

    /// Increments the open descriptor reference count for `ino` so POSIX unlink-while-open
    /// keeps the inode alive until the last descriptor closes.
    pub fn retain_open_inode(&mut self, ino: u64) {
        *self.open_inode_refs.entry(ino).or_insert(0) += 1;
    }

    /// Decrements the open descriptor reference count for `ino`, reclaiming any unlinked
    /// orphan inode payload once the last open descriptor closes.
    pub fn release_open_inode(&mut self, ino: u64) {
        if let Some(cnt) = self.open_inode_refs.get_mut(&ino) {
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.open_inode_refs.remove(&ino);
                if self.orphan_inodes.remove(&ino).is_some() {
                    let has_durable_ref = self.durable_path_inodes.values().any(|&i| i == ino)
                        || self.inodes.values().any(|&i| i == ino);
                    if !has_durable_ref {
                        self.corrupted_sectors.retain(|&(i, _), _| i != ino);
                        self.volatile_healed_sectors.retain(|&(i, _)| i != ino);
                    }
                }
                self.orphan_times.remove(&ino);
            }
        }
    }

    /// Returns any currently linked canonical path for `ino`, if the inode is still linked.
    pub fn path_for_inode(&self, ino: u64) -> Option<String> {
        self.cache_files
            .iter()
            .find(|(p, cf)| !cf.unlinked_unfsynced && self.inodes.get(*p).copied() == Some(ino))
            .map(|(p, _)| p.clone())
    }

    /// Reads bytes from an open file by inode number, transparently serving unlinked-but-open
    /// orphan inodes until the last descriptor closes.
    pub fn read_at_inode(
        &mut self,
        ino: u64,
        offset: u64,
        max_len: usize,
    ) -> Result<Vec<u8>, VfsError> {
        if let Some(live_path) = self.path_for_inode(ino) {
            return self.read_at_with_faults(&live_path, offset, max_len);
        }
        let orphan_len = self
            .orphan_inodes
            .get(&ino)
            .ok_or(VfsError::NotFound)?
            .data
            .len();
        let start = usize::try_from(offset).unwrap_or(usize::MAX);
        if start >= orphan_len || max_len == 0 {
            return Ok(Vec::new());
        }
        let end = start.saturating_add(max_len).min(orphan_len);
        if self.disk_faults.read_bitrot_prob_ppm > 0 {
            let first_sec = start / SECTOR_SIZE;
            let last_sec = (end - 1) / SECTOR_SIZE;
            let prob = self.disk_faults.read_bitrot_prob_ppm;
            let mut to_corrupt = Vec::new();
            if let Some(orphan) = self.orphan_inodes.get(&ino) {
                for sec in first_sec..=last_sec {
                    let key = (ino, sec);
                    let already_corrupt = self.corrupted_sectors.contains_key(&key)
                        && !self.volatile_healed_sectors.contains(&key);
                    if !already_corrupt && self.fault_rng.chance_ppm(prob) {
                        let sec_start = sec * SECTOR_SIZE;
                        let sec_end = (sec_start + SECTOR_SIZE).min(orphan.data.len());
                        let sec_len = sec_end - sec_start;
                        if sec_len > 0 {
                            let mut h = blake3::Hasher::new();
                            h.update(&ino.to_le_bytes());
                            h.update(&(sec as u64).to_le_bytes());
                            h.update(&orphan.data[sec_start..sec_end]);
                            let digest = h.finalize();
                            let b = digest.as_bytes();
                            let byte_in_sec = (u16::from_le_bytes([b[0], b[1]]) as usize) % sec_len;
                            let bit_mask = 1u8 << (b[2] & 7);
                            to_corrupt.push((key, (byte_in_sec, bit_mask)));
                        }
                    }
                }
            }
            for (k, v) in to_corrupt {
                self.volatile_healed_sectors.remove(&k);
                self.corrupted_sectors.insert(k, v);
            }
        }
        let orphan = self.orphan_inodes.get(&ino).ok_or(VfsError::NotFound)?;
        let mut out = orphan.data[start..end].to_vec();
        let first_sec = start / SECTOR_SIZE;
        let last_sec = (end - 1) / SECTOR_SIZE;
        for sec in first_sec..=last_sec {
            let key = (ino, sec);
            if !self.volatile_healed_sectors.contains(&key)
                && let Some(&(byte_in_sec, bit_mask)) = self.corrupted_sectors.get(&key)
            {
                let abs_pos = sec * SECTOR_SIZE + byte_in_sec;
                if abs_pos >= start && abs_pos < end {
                    out[abs_pos - start] ^= bit_mask;
                }
            }
        }
        Ok(out)
    }

    /// Writes bytes to an open file by inode number, transparently serving unlinked-but-open
    /// orphan inodes until the last descriptor closes.
    pub fn write_at_inode(
        &mut self,
        ino: u64,
        offset: u64,
        bytes: &[u8],
    ) -> Result<usize, VfsError> {
        if let Some(live_path) = self.path_for_inode(ino) {
            return self.write_at(&live_path, offset, bytes);
        }
        let old_len = self
            .orphan_inodes
            .get(&ino)
            .ok_or(VfsError::NotFound)?
            .data
            .len();
        let start = usize::try_from(offset).map_err(|_| VfsError::InvalidArgument)?;
        let end = start
            .checked_add(bytes.len())
            .ok_or(VfsError::InvalidArgument)?;
        if end > MAX_SINGLE_FILE_BYTES {
            return Err(VfsError::NoSpace);
        }
        if end > old_len
            && let Some(limit) = self.max_disk_bytes
        {
            let needed = self
                .total_cached_bytes()
                .saturating_add((end - old_len) as u64);
            if needed > limit {
                return Err(VfsError::NoSpace);
            }
        }
        let orphan = self.orphan_inodes.get_mut(&ino).ok_or(VfsError::NotFound)?;
        if end > orphan.data.len() {
            Self::grow_file_buf(&mut orphan.data, end)?;
            orphan.size_dirty = true;
        }
        orphan.data[start..end].copy_from_slice(bytes);
        if !bytes.is_empty() {
            let first_sec = start / SECTOR_SIZE;
            let last_sec = (end - 1) / SECTOR_SIZE;
            for s in first_sec..=last_sec {
                orphan.dirty_sectors.insert(s);
                if self.corrupted_sectors.contains_key(&(ino, s)) {
                    self.volatile_healed_sectors.insert((ino, s));
                }
            }
        }
        let now = self.clock_ns;
        let t = self
            .orphan_times
            .entry(ino)
            .or_insert_with(|| VfsTimes::at(now));
        t.mtime_ns = now;
        t.ctime_ns = now;
        Ok(bytes.len())
    }

    /// Returns file metadata for an open regular file by inode number (including unlinked orphans).
    pub fn stat_inode(&self, ino: u64) -> Result<VfsStat, VfsError> {
        if let Some(live_path) = self.path_for_inode(ino) {
            return self.stat(&live_path);
        }
        let orphan = self.orphan_inodes.get(&ino).ok_or(VfsError::NotFound)?;
        let t = self
            .orphan_times
            .get(&ino)
            .copied()
            .unwrap_or_else(|| VfsTimes::at(self.clock_ns));
        Ok(VfsStat {
            file_type: VfsFileType::RegularFile,
            size: orphan.data.len() as u64,
            ino,
            nlink: 0,
            atime_ns: t.atime_ns,
            mtime_ns: t.mtime_ns,
            ctime_ns: t.ctime_ns,
        })
    }

    /// Appends bytes to an open file by inode number (including unlinked-but-open orphans).
    pub fn append_inode(&mut self, ino: u64, bytes: &[u8]) -> Result<usize, VfsError> {
        if let Some(live_path) = self.path_for_inode(ino) {
            return self.append(&live_path, bytes);
        }
        let cur_len = self
            .orphan_inodes
            .get(&ino)
            .ok_or(VfsError::NotFound)?
            .data
            .len() as u64;
        self.write_at_inode(ino, cur_len, bytes)
    }

    /// Resizes an open file by inode number (including unlinked-but-open orphans).
    pub fn set_size_inode(&mut self, ino: u64, new_size: u64) -> Result<(), VfsError> {
        if let Some(live_path) = self.path_for_inode(ino) {
            return self.set_size(&live_path, new_size);
        }
        let sz = usize::try_from(new_size).map_err(|_| VfsError::InvalidArgument)?;
        if sz > MAX_SINGLE_FILE_BYTES {
            return Err(VfsError::NoSpace);
        }
        let old_len = self
            .orphan_inodes
            .get(&ino)
            .ok_or(VfsError::NotFound)?
            .data
            .len();
        if sz > old_len
            && let Some(limit) = self.max_disk_bytes
        {
            let needed = self
                .total_cached_bytes()
                .saturating_add((sz - old_len) as u64);
            if needed > limit {
                return Err(VfsError::NoSpace);
            }
        }
        let orphan = self.orphan_inodes.get_mut(&ino).ok_or(VfsError::NotFound)?;
        Self::grow_file_buf(&mut orphan.data, sz)?;
        orphan.size_dirty = true;
        if sz > old_len {
            let start_sec = old_len / SECTOR_SIZE;
            let end_sec = (sz - 1) / SECTOR_SIZE;
            for s in start_sec..=end_sec {
                orphan.dirty_sectors.insert(s);
            }
        } else {
            orphan.dirty_sectors.retain(|&s| s * SECTOR_SIZE < sz);
        }
        Ok(())
    }

    /// Updates access and/or modification timestamps by inode number (including unlinked-but-open orphans).
    pub fn set_times_inode(
        &mut self,
        ino: u64,
        atime_ns: Option<u64>,
        mtime_ns: Option<u64>,
    ) -> Result<(), VfsError> {
        if let Some(live_path) = self.path_for_inode(ino) {
            return self.set_times(&live_path, atime_ns, mtime_ns, false);
        }
        if let Some(live_path) = self
            .inodes
            .iter()
            .find(|(p, i)| **i == ino && self.entry_exists(p))
            .map(|(p, _)| p.clone())
        {
            return self.set_times(&live_path, atime_ns, mtime_ns, false);
        }
        if !self.orphan_inodes.contains_key(&ino) {
            return Err(VfsError::NotFound);
        }
        let now = self.clock_ns;
        let entry = self
            .orphan_times
            .entry(ino)
            .or_insert_with(|| VfsTimes::at(now));
        if let Some(a) = atime_ns {
            entry.atime_ns = a;
        }
        if let Some(m) = mtime_ns {
            entry.mtime_ns = m;
        }
        entry.ctime_ns = now;
        Ok(())
    }

    /// Flushes an open file by inode number (no-op for unlinked orphans since no directory entry remains).
    pub fn sync_inode(&mut self, ino: u64) -> Result<(), VfsError> {
        self.sync_inode_inner(ino, true)
    }

    /// Flushes dirty data and size for an open file by inode (`fdatasync`), leaving non-essential
    /// timestamps (`atime`/`mtime`) un-persisted across a power-loss crash.
    pub fn sync_inode_data(&mut self, ino: u64) -> Result<(), VfsError> {
        self.sync_inode_inner(ino, false)
    }

    fn sync_inode_inner(&mut self, ino: u64, sync_metadata: bool) -> Result<(), VfsError> {
        if let Some(live_path) = self.path_for_inode(ino) {
            return self.sync_file_inner(&live_path, sync_metadata);
        }
        if let Some(orphan) = self.orphan_inodes.get_mut(&ino) {
            orphan.dirty_sectors.clear();
            orphan.size_dirty = false;
            return Ok(());
        }
        Err(VfsError::NotFound)
    }

    /// Checks disk quota for an open file by inode number (including unlinked-but-open orphans).
    pub fn check_write_quota_inode(
        &self,
        ino: u64,
        offset: u64,
        len: usize,
        append: bool,
    ) -> Result<(), VfsError> {
        if let Some(live_path) = self.path_for_inode(ino) {
            return self.check_write_quota(&live_path, offset, len, append);
        }
        let orphan = self.orphan_inodes.get(&ino).ok_or(VfsError::NotFound)?;
        let old_len = orphan.data.len();
        let end = if append {
            old_len.checked_add(len).ok_or(VfsError::InvalidArgument)?
        } else {
            let off = usize::try_from(offset).map_err(|_| VfsError::InvalidArgument)?;
            off.checked_add(len).ok_or(VfsError::InvalidArgument)?
        };
        if end > MAX_SINGLE_FILE_BYTES {
            return Err(VfsError::NoSpace);
        }
        if end > old_len
            && let Some(limit) = self.max_disk_bytes
        {
            let needed = self
                .total_cached_bytes()
                .saturating_add((end - old_len) as u64);
            if needed > limit {
                return Err(VfsError::NoSpace);
            }
        }
        Ok(())
    }

    /// Canonical BLAKE3 hash over all durable and cached VFS state (order-invariant via BTreeMap).
    pub fn merkle_root(&self) -> PageHash {
        let mut h = blake3::Hasher::new();
        h.update(b"detwasm-vfs-v4");
        h.update(&self.next_ino.to_le_bytes());
        h.update(&self.clock_ns.to_le_bytes());
        match self.max_disk_bytes {
            Some(lim) => {
                h.update(&[1]);
                h.update(&lim.to_le_bytes());
            }
            None => {
                h.update(&[0]);
            }
        }
        h.update(&[u8::from(self.fail_next_sync_eio)]);
        h.update(&(self.inodes.len() as u64).to_le_bytes());
        for (p, &ino) in &self.inodes {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p.as_bytes());
            h.update(&ino.to_le_bytes());
        }
        h.update(&(self.times.len() as u64).to_le_bytes());
        for (p, t) in &self.times {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p.as_bytes());
            h.update(&t.atime_ns.to_le_bytes());
            h.update(&t.mtime_ns.to_le_bytes());
            h.update(&t.ctime_ns.to_le_bytes());
        }
        h.update(&(self.pending_dirs.len() as u64).to_le_bytes());
        for d in &self.pending_dirs {
            h.update(&(d.len() as u64).to_le_bytes());
            h.update(d.as_bytes());
        }
        h.update(&(self.pending_rmdirs.len() as u64).to_le_bytes());
        for d in &self.pending_rmdirs {
            h.update(&(d.len() as u64).to_le_bytes());
            h.update(d.as_bytes());
        }
        h.update(&(self.durable_dirs.len() as u64).to_le_bytes());
        for d in &self.durable_dirs {
            h.update(&(d.len() as u64).to_le_bytes());
            h.update(d.as_bytes());
        }
        h.update(&(self.durable_symlinks.len() as u64).to_le_bytes());
        for (p, target) in &self.durable_symlinks {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p.as_bytes());
            h.update(&(target.len() as u64).to_le_bytes());
            h.update(target.as_bytes());
        }
        h.update(&(self.pending_symlinks.len() as u64).to_le_bytes());
        for (p, target) in &self.pending_symlinks {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p.as_bytes());
            h.update(&(target.len() as u64).to_le_bytes());
            h.update(target.as_bytes());
        }
        h.update(&(self.pending_unlink_symlinks.len() as u64).to_le_bytes());
        for p in &self.pending_unlink_symlinks {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p.as_bytes());
        }
        h.update(&(self.durable_files.len() as u64).to_le_bytes());
        for (p, bytes) in &self.durable_files {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p.as_bytes());
            h.update(&(bytes.len() as u64).to_le_bytes());
            h.update(bytes);
        }
        h.update(&(self.cache_files.len() as u64).to_le_bytes());
        for (p, cf) in &self.cache_files {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p.as_bytes());
            h.update(&[
                u8::from(cf.created_unfsynced),
                u8::from(cf.dir_entry_synced),
                u8::from(cf.unlinked_unfsynced),
                u8::from(cf.size_dirty),
                u8::from(cf.fsyncgate_discarded),
                u8::from(cf.replaced_durable),
                u8::from(cf.phantom_discarded),
            ]);
            h.update(&(cf.data.len() as u64).to_le_bytes());
            h.update(&cf.data);
            h.update(&(cf.dirty_sectors.len() as u64).to_le_bytes());
            for &sec in &cf.dirty_sectors {
                h.update(&(sec as u64).to_le_bytes());
            }
            h.update(&(cf.fsyncgate_lost_sectors.len() as u64).to_le_bytes());
            for &sec in &cf.fsyncgate_lost_sectors {
                h.update(&(sec as u64).to_le_bytes());
            }
            h.update(&(cf.phantom_lost_sectors.len() as u64).to_le_bytes());
            for &sec in &cf.phantom_lost_sectors {
                h.update(&(sec as u64).to_le_bytes());
            }
        }
        h.update(&(self.durable_path_inodes.len() as u64).to_le_bytes());
        for (p, &ino) in &self.durable_path_inodes {
            h.update(&(p.len() as u64).to_le_bytes());
            h.update(p.as_bytes());
            h.update(&ino.to_le_bytes());
        }
        h.update(&(self.pending_dir_renames.len() as u64).to_le_bytes());
        for (new_d, old_d) in &self.pending_dir_renames {
            h.update(&(new_d.len() as u64).to_le_bytes());
            h.update(new_d.as_bytes());
            h.update(&(old_d.len() as u64).to_le_bytes());
            h.update(old_d.as_bytes());
        }
        h.update(&(self.volatile_healed_sectors.len() as u64).to_le_bytes());
        for &(ino, sec) in &self.volatile_healed_sectors {
            h.update(&ino.to_le_bytes());
            h.update(&(sec as u64).to_le_bytes());
        }
        h.update(&(self.durable_inodes.len() as u64).to_le_bytes());
        for (&ino, bytes) in &self.durable_inodes {
            h.update(&ino.to_le_bytes());
            h.update(&(bytes.len() as u64).to_le_bytes());
            h.update(bytes);
        }
        h.update(&(self.orphan_inodes.len() as u64).to_le_bytes());
        for (&ino, cf) in &self.orphan_inodes {
            h.update(&ino.to_le_bytes());
            h.update(&[
                u8::from(cf.created_unfsynced),
                u8::from(cf.dir_entry_synced),
                u8::from(cf.unlinked_unfsynced),
                u8::from(cf.size_dirty),
                u8::from(cf.fsyncgate_discarded),
                u8::from(cf.replaced_durable),
                u8::from(cf.phantom_discarded),
            ]);
            h.update(&(cf.data.len() as u64).to_le_bytes());
            h.update(&cf.data);
            h.update(&(cf.dirty_sectors.len() as u64).to_le_bytes());
            for &sec in &cf.dirty_sectors {
                h.update(&(sec as u64).to_le_bytes());
            }
            h.update(&(cf.fsyncgate_lost_sectors.len() as u64).to_le_bytes());
            for &sec in &cf.fsyncgate_lost_sectors {
                h.update(&(sec as u64).to_le_bytes());
            }
            h.update(&(cf.phantom_lost_sectors.len() as u64).to_le_bytes());
            for &sec in &cf.phantom_lost_sectors {
                h.update(&(sec as u64).to_le_bytes());
            }
        }
        h.update(&(self.orphan_times.len() as u64).to_le_bytes());
        for (&ino, t) in &self.orphan_times {
            h.update(&ino.to_le_bytes());
            h.update(&t.atime_ns.to_le_bytes());
            h.update(&t.mtime_ns.to_le_bytes());
            h.update(&t.ctime_ns.to_le_bytes());
        }
        h.update(&(self.open_inode_refs.len() as u64).to_le_bytes());
        for (&ino, &refs) in &self.open_inode_refs {
            h.update(&ino.to_le_bytes());
            h.update(&(refs as u64).to_le_bytes());
        }
        h.update(&(self.corrupted_sectors.len() as u64).to_le_bytes());
        for (&(ino, sec), &(byte_in_sec, bit_mask)) in &self.corrupted_sectors {
            h.update(&ino.to_le_bytes());
            h.update(&(sec as u64).to_le_bytes());
            h.update(&(byte_in_sec as u64).to_le_bytes());
            h.update(&[bit_mask]);
        }
        h.update(&self.misdirected_writes.to_le_bytes());
        h.update(&self.fsyncgate_eios.to_le_bytes());
        h.update(&self.phantom_syncs.to_le_bytes());
        h.update(&self.disk_faults.torn_write_prob_ppm.to_le_bytes());
        h.update(&[
            u8::from(self.disk_faults.drop_unfsynced_creates),
            u8::from(self.disk_faults.require_parent_dir_sync),
            match self.disk_faults.persistence_profile {
                PersistenceProfile::StrictPosix => 0,
                PersistenceProfile::Ext4Ordered => 1,
                PersistenceProfile::XfsReorder => 2,
                PersistenceProfile::Ext4Writeback => 3,
            },
        ]);
        h.update(&self.disk_faults.read_bitrot_prob_ppm.to_le_bytes());
        h.update(&self.disk_faults.write_misdirect_prob_ppm.to_le_bytes());
        h.update(&self.disk_faults.crash_corrupt_prob_ppm.to_le_bytes());
        h.update(&self.disk_faults.fsync_eio_prob_ppm.to_le_bytes());
        h.update(&self.disk_faults.phantom_write_prob_ppm.to_le_bytes());
        let fr = self.fault_rng.snapshot();
        h.update(&fr.seed);
        h.update(&fr.word_pos.to_le_bytes());
        h.update(&fr.stream.to_le_bytes());
        h.update(&[match fr.version {
            detwasm_types::RngVersion::V1LegacyModulo => 1,
            detwasm_types::RngVersion::V2LemireUnbiased => 2,
        }]);
        h.update(&self.disk_latency.base_read_ns.to_le_bytes());
        h.update(&self.disk_latency.base_write_ns.to_le_bytes());
        h.update(&self.disk_latency.base_sync_ns.to_le_bytes());
        h.update(&self.disk_latency.slow_prob_ppm.to_le_bytes());
        h.update(&self.disk_latency.slow_multiplier.to_le_bytes());
        let lr = self.latency_rng.snapshot();
        h.update(&lr.seed);
        h.update(&lr.word_pos.to_le_bytes());
        h.update(&lr.stream.to_le_bytes());
        h.update(&[match lr.version {
            detwasm_types::RngVersion::V1LegacyModulo => 1,
            detwasm_types::RngVersion::V2LemireUnbiased => 2,
        }]);
        h.update(&[u8::from(self.persistence_log_enabled)]);
        h.update(&(self.persistence_log.len() as u64).to_le_bytes());
        for op in &self.persistence_log {
            op.hash_into(&mut h);
        }
        h.update(&(self.persistence_write_bytes.len() as u64).to_le_bytes());
        for (&idx, bytes) in &self.persistence_write_bytes {
            h.update(&(idx as u64).to_le_bytes());
            h.update(&(bytes.len() as u64).to_le_bytes());
            h.update(bytes);
        }
        h.update(&(self.persistence_op_inodes.len() as u64).to_le_bytes());
        for (&idx, &ino) in &self.persistence_op_inodes {
            h.update(&(idx as u64).to_le_bytes());
            h.update(&ino.to_le_bytes());
        }
        h.update(&(self.persistence_discarded_ops.len() as u64).to_le_bytes());
        for &idx in &self.persistence_discarded_ops {
            h.update(&(idx as u64).to_le_bytes());
        }
        h.update(&(self.durable_times.len() as u64).to_le_bytes());
        for (p, t) in &self.durable_times {
            hash_str(&mut h, p);
            h.update(&t.atime_ns.to_le_bytes());
            h.update(&t.mtime_ns.to_le_bytes());
            h.update(&t.ctime_ns.to_le_bytes());
        }
        h.update(&(self.inode_errseq.len() as u64).to_le_bytes());
        for (&ino, &seq) in &self.inode_errseq {
            h.update(&ino.to_le_bytes());
            h.update(&seq.to_le_bytes());
        }
        PageHash(*h.finalize().as_bytes())
    }

    /// Resolve `rel` relative to `base_dir` lexically, preventing escapes above `/`.
    pub fn resolve_path(base_dir: &str, rel: &str) -> Result<String, VfsError> {
        if rel.contains('\0') {
            return Err(VfsError::InvalidPath);
        }
        let mut parts: Vec<&str> = Vec::new();
        if !rel.starts_with('/') {
            for seg in base_dir.split('/') {
                if !seg.is_empty() && seg != "." {
                    parts.push(seg);
                }
            }
        }
        for seg in rel.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    if parts.pop().is_none() {
                        return Err(VfsError::NotPermitted);
                    }
                }
                s => parts.push(s),
            }
        }
        if parts.is_empty() {
            Ok("/".to_string())
        } else {
            Ok(format!("/{}", parts.join("/")))
        }
    }

    /// Resolve `path` component-by-component, expanding intermediate symlinks (and the final
    /// component when `follow_final` is true) with loop detection (`VfsError::Loop`).
    pub fn resolve_path_following(
        &self,
        path: &str,
        follow_final: bool,
    ) -> Result<String, VfsError> {
        if path.is_empty() {
            return Err(VfsError::NotFound);
        }
        if path.contains('\0') {
            return Err(VfsError::InvalidPath);
        }
        let has_trailing_slash = path.len() > 1 && path.ends_with('/');
        let mut parts: Vec<String> = Vec::new();
        let mut remaining: VecDeque<String> = path
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .map(ToString::to_string)
            .collect();
        let mut hops = 0usize;

        while let Some(seg) = remaining.pop_front() {
            if seg == ".." {
                if parts.pop().is_none() {
                    return Err(VfsError::NotPermitted);
                }
                continue;
            }
            parts.push(seg);
            let cur = format!("/{}", parts.join("/"));
            let should_follow = !remaining.is_empty() || follow_final || has_trailing_slash;
            if should_follow && let Some(target) = self.symlink_target(&cur) {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err(VfsError::Loop);
                }
                if target.starts_with('/') {
                    parts.clear();
                } else {
                    parts.pop();
                }
                let target_segs: Vec<String> = target
                    .split('/')
                    .filter(|s| !s.is_empty() && *s != ".")
                    .map(ToString::to_string)
                    .collect();
                for s in target_segs.into_iter().rev() {
                    remaining.push_front(s);
                }
            } else if !remaining.is_empty() {
                if self.file_exists(&cur) {
                    return Err(VfsError::NotDirectory);
                }
                if !self.dir_exists(&cur) {
                    return Err(VfsError::NotFound);
                }
            }
        }
        let resolved = if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        };
        if has_trailing_slash && self.file_exists(&resolved) {
            return Err(VfsError::NotDirectory);
        }
        Ok(resolved)
    }

    fn parent_dir(path: &str) -> &str {
        if path == "/" {
            return "/";
        }
        match path.rfind('/') {
            Some(0) | None => "/",
            Some(idx) => &path[..idx],
        }
    }

    fn dir_exists(&self, path: &str) -> bool {
        if self.pending_rmdirs.contains(path) {
            return false;
        }
        self.durable_dirs.contains(path) || self.pending_dirs.contains(path)
    }

    fn file_exists(&self, path: &str) -> bool {
        self.cache_files
            .get(path)
            .is_some_and(|f| !f.unlinked_unfsynced)
    }

    fn symlink_target(&self, path: &str) -> Option<&str> {
        if self.pending_unlink_symlinks.contains(path) {
            return None;
        }
        self.pending_symlinks
            .get(path)
            .or_else(|| self.durable_symlinks.get(path))
            .map(String::as_str)
    }

    fn entry_exists(&self, path: &str) -> bool {
        self.dir_exists(path) || self.file_exists(path) || self.symlink_target(path).is_some()
    }

    fn alloc_ino(&mut self, path: &str) -> u64 {
        let ino = self.next_ino;
        self.next_ino += 1;
        self.inodes.insert(path.to_string(), ino);
        ino
    }

    fn stamp_created(&mut self, path: &str) {
        self.times
            .insert(path.to_string(), VfsTimes::at(self.clock_ns));
    }

    fn stamp_modified(&mut self, path: &str) {
        let now = self.clock_ns;
        let entry = self
            .times
            .entry(path.to_string())
            .or_insert_with(|| VfsTimes::at(now));
        entry.mtime_ns = now;
        entry.ctime_ns = now;
    }

    fn times_for(&self, path: &str) -> VfsTimes {
        self.times
            .get(path)
            .copied()
            .unwrap_or_else(|| VfsTimes::at(DET_VFS_EPOCH_NS))
    }

    /// Creates a new unsynced directory at `path` (parent must exist).
    pub fn mkdir(&mut self, path: &str) -> Result<(), VfsError> {
        let p = self.resolve_path_following(path, false)?;
        if self.entry_exists(&p) {
            return Err(VfsError::AlreadyExists);
        }
        let parent = Self::parent_dir(&p).to_string();
        if !self.dir_exists(&parent) {
            return Err(VfsError::NotFound);
        }
        self.pending_rmdirs.remove(&p);
        self.pending_dirs.insert(p.clone());
        self.alloc_ino(&p);
        self.stamp_created(&p);
        self.stamp_modified(&parent);
        self.record_op(PersistenceOp::Mkdir { path: p });
        Ok(())
    }

    /// Removes an empty directory at `path` (cannot remove `/`).
    pub fn rmdir(&mut self, path: &str) -> Result<(), VfsError> {
        let p = self.resolve_path_following(path, false)?;
        if p == "/" {
            return Err(VfsError::NotPermitted);
        }
        if !self.dir_exists(&p) {
            return Err(
                if self.file_exists(&p) || self.symlink_target(&p).is_some() {
                    VfsError::NotDirectory
                } else {
                    VfsError::NotFound
                },
            );
        }
        if !self.readdir(&p)?.is_empty() {
            return Err(VfsError::NotEmpty);
        }
        let parent = Self::parent_dir(&p).to_string();
        self.pending_dirs.remove(&p);
        if self.durable_dirs.contains(&p) {
            self.pending_rmdirs.insert(p.clone());
        }
        self.inodes.remove(&p);
        self.times.remove(&p);
        self.stamp_modified(&parent);
        self.record_op(PersistenceOp::Rmdir { path: p });
        Ok(())
    }

    /// Create a symbolic link at `link_path` pointing to `target`.
    pub fn symlink(&mut self, target: &str, link_path: &str) -> Result<(), VfsError> {
        if target.is_empty() || target.contains('\0') {
            return Err(VfsError::InvalidPath);
        }
        let p = self.resolve_path_following(link_path, false)?;
        if self.entry_exists(&p) {
            return Err(VfsError::AlreadyExists);
        }
        let parent = Self::parent_dir(&p).to_string();
        if !self.dir_exists(&parent) {
            return Err(VfsError::NotFound);
        }
        self.pending_unlink_symlinks.remove(&p);
        self.pending_symlinks.insert(p.clone(), target.to_string());
        self.alloc_ino(&p);
        self.stamp_created(&p);
        self.stamp_modified(&parent);
        self.record_op(PersistenceOp::Symlink {
            target: target.to_string(),
            link_path: p,
        });
        Ok(())
    }

    /// Read the raw target string of a symbolic link at `path`.
    pub fn readlink(&self, path: &str) -> Result<String, VfsError> {
        let p = self.resolve_path_following(path, false)?;
        if let Some(target) = self.symlink_target(&p) {
            return Ok(target.to_string());
        }
        if self.dir_exists(&p) || self.file_exists(&p) {
            return Err(VfsError::InvalidArgument);
        }
        Err(VfsError::NotFound)
    }

    /// Update access and/or modification timestamps on `path`.
    /// Creates a POSIX hard link at `new_path` referencing the same inode as `old_path`.
    ///
    /// Rejects directories (`IsDirectory`), existing destinations (`AlreadyExists`), and
    /// missing parent directories (`NotFound`). Hard-linked paths share data, `mtime`, `size`,
    /// and `ino`, and increment [`VfsStat::nlink`].
    pub fn link_at(
        &mut self,
        old_path: &str,
        new_path: &str,
        follow_symlinks: bool,
    ) -> Result<(), VfsError> {
        let old_p = self.resolve_path_following(old_path, follow_symlinks)?;
        if self.dir_exists(&old_p) {
            return Err(VfsError::IsDirectory);
        }
        if self.symlink_target(&old_p).is_some() {
            return Err(VfsError::NotPermitted);
        }
        let src_cf = self
            .cache_files
            .get(&old_p)
            .filter(|f| !f.unlinked_unfsynced)
            .cloned()
            .ok_or(VfsError::NotFound)?;

        let new_p = self.resolve_path_following(new_path, false)?;
        if self.entry_exists(&new_p) {
            return Err(VfsError::AlreadyExists);
        }
        let new_parent = Self::parent_dir(&new_p).to_string();
        if !self.dir_exists(&new_parent) {
            return Err(VfsError::NotFound);
        }

        let ino = self
            .inodes
            .get(&old_p)
            .copied()
            .unwrap_or_else(|| self.alloc_ino(&old_p));
        self.inodes.insert(new_p.clone(), ino);
        let mut t = self.times_for(&old_p);
        t.ctime_ns = self.clock_ns;
        self.times.insert(old_p.clone(), t);
        self.times.insert(new_p.clone(), t);

        let mut linked = src_cf;
        linked.created_unfsynced = true;
        linked.dir_entry_synced = false;
        linked.unlinked_unfsynced = false;
        linked.replaced_durable = false;
        self.cache_files.insert(new_p.clone(), linked);
        self.stamp_modified(&new_parent);
        self.record_op(PersistenceOp::Link {
            existing: old_p,
            new_path: new_p,
        });
        Ok(())
    }

    /// Updates a path's access and/or modification timestamps deterministically.
    pub fn set_times(
        &mut self,
        path: &str,
        atime_ns: Option<u64>,
        mtime_ns: Option<u64>,
        follow_symlinks: bool,
    ) -> Result<(), VfsError> {
        let p = self.resolve_path_following(path, follow_symlinks)?;
        if !self.entry_exists(&p) {
            return Err(VfsError::NotFound);
        }
        let now = self.clock_ns;
        let updated = {
            let entry = self
                .times
                .entry(p.clone())
                .or_insert_with(|| VfsTimes::at(now));
            if let Some(a) = atime_ns {
                entry.atime_ns = a;
            }
            if let Some(m) = mtime_ns {
                entry.mtime_ns = m;
            }
            entry.ctime_ns = now;
            *entry
        };
        if let Some(&ino) = self.inodes.get(&p) {
            let peers: Vec<String> = self
                .inodes
                .iter()
                .filter(|(other, o_ino)| **o_ino == ino && *other != &p)
                .map(|(other, _)| other.clone())
                .collect();
            for peer in peers {
                self.times.insert(peer, updated);
            }
        }
        Ok(())
    }

    /// Opens or creates a regular file at `path`, following trailing symlinks.
    pub fn open_file(
        &mut self,
        path: &str,
        create: bool,
        exclusive: bool,
        truncate: bool,
    ) -> Result<String, VfsError> {
        self.open_file_with_follow(path, create, exclusive, truncate, true)
    }

    /// Opens or creates a regular file with explicit symlink-follow control.
    pub fn open_file_with_follow(
        &mut self,
        path: &str,
        create: bool,
        exclusive: bool,
        truncate: bool,
        follow_symlinks: bool,
    ) -> Result<String, VfsError> {
        if create && exclusive {
            let p_no_follow = self.resolve_path_following(path, false)?;
            if self.entry_exists(&p_no_follow) {
                return Err(VfsError::AlreadyExists);
            }
        }
        let p = self.resolve_path_following(path, follow_symlinks)?;
        if !follow_symlinks && self.symlink_target(&p).is_some() {
            return Err(VfsError::Loop);
        }
        if self.dir_exists(&p) || (path.len() > 1 && path.ends_with('/')) {
            return Err(VfsError::IsDirectory);
        }
        let exists = self.file_exists(&p);
        if exists {
            if create && exclusive {
                return Err(VfsError::AlreadyExists);
            }
            if truncate {
                self.set_size(&p, 0)?;
            }
            return Ok(p);
        }
        if !create {
            return Err(VfsError::NotFound);
        }
        let parent = Self::parent_dir(&p).to_string();
        if !self.dir_exists(&parent) {
            return Err(VfsError::NotFound);
        }
        self.alloc_ino(&p);
        self.stamp_created(&p);
        self.stamp_modified(&parent);
        self.cache_files.insert(
            p.clone(),
            CachedFile {
                data: Vec::new(),
                dirty_sectors: BTreeSet::new(),
                created_unfsynced: true,
                dir_entry_synced: false,
                unlinked_unfsynced: false,
                size_dirty: true,
                fsyncgate_discarded: false,
                replaced_durable: false,
                phantom_discarded: false,
                fsyncgate_lost_sectors: BTreeSet::new(),
                phantom_lost_sectors: BTreeSet::new(),
            },
        );
        self.record_op(PersistenceOp::Create { path: p.clone() });
        Ok(p)
    }

    /// Reads up to `max_len` bytes starting at `offset` from the file's page-cache view.
    pub fn read_at(&self, path: &str, offset: u64, max_len: usize) -> Result<Vec<u8>, VfsError> {
        let p = self.resolve_path_following(path, true)?;
        if self.dir_exists(&p) {
            return Err(VfsError::IsDirectory);
        }
        let f = self
            .cache_files
            .get(&p)
            .filter(|f| !f.unlinked_unfsynced)
            .ok_or(VfsError::NotFound)?;
        let off = usize::try_from(offset).map_err(|_| VfsError::InvalidArgument)?;
        if off >= f.data.len() || max_len == 0 {
            return Ok(Vec::new());
        }
        let end = off.saturating_add(max_len).min(f.data.len());
        let mut out = f.data[off..end].to_vec();
        // Apply any persistent sector bitrot deterministically so retries observe identical corruption.
        let ino = self.inodes.get(&p).copied().unwrap_or(0);
        let first_sec = off / SECTOR_SIZE;
        let last_sec = (end - 1) / SECTOR_SIZE;
        for sec in first_sec..=last_sec {
            if !self.volatile_healed_sectors.contains(&(ino, sec))
                && let Some(&(byte_in_sec, bit_mask)) = self.corrupted_sectors.get(&(ino, sec))
            {
                let abs_idx = sec * SECTOR_SIZE + byte_in_sec;
                if abs_idx >= off && abs_idx < end {
                    out[abs_idx - off] ^= bit_mask;
                }
            }
        }
        Ok(out)
    }

    /// Reads bytes like [`Self::read_at`] while also evaluating TigerBeetle-style probabilistic
    /// persistent sector bitrot (`disk_faults.read_bitrot_prob_ppm`). Newly triggered bitrot is
    /// seeded deterministically from the inode's sector identity and bytes and persisted until the
    /// sector is overwritten.
    pub fn read_at_with_faults(
        &mut self,
        path: &str,
        offset: u64,
        max_len: usize,
    ) -> Result<Vec<u8>, VfsError> {
        if self.disk_faults.read_bitrot_prob_ppm > 0 {
            let p = self.resolve_path_following(path, true)?;
            if !self.dir_exists(&p)
                && let Some(f) = self.cache_files.get(&p).filter(|f| !f.unlinked_unfsynced)
            {
                let ino = self.inodes.get(&p).copied().unwrap_or(0);
                let off = usize::try_from(offset).map_err(|_| VfsError::InvalidArgument)?;
                if off < f.data.len() && max_len > 0 {
                    let end = off.saturating_add(max_len).min(f.data.len());
                    let first_sec = off / SECTOR_SIZE;
                    let last_sec = (end - 1) / SECTOR_SIZE;
                    let prob = self.disk_faults.read_bitrot_prob_ppm;
                    let mut to_corrupt = Vec::new();
                    for sec in first_sec..=last_sec {
                        let key = (ino, sec);
                        let already_corrupt = self.corrupted_sectors.contains_key(&key)
                            && !self.volatile_healed_sectors.contains(&key);
                        if !already_corrupt && self.fault_rng.chance_ppm(prob) {
                            let sec_start = sec * SECTOR_SIZE;
                            let sec_end = (sec_start + SECTOR_SIZE).min(f.data.len());
                            let sec_len = sec_end - sec_start;
                            if sec_len > 0 {
                                let mut h = blake3::Hasher::new();
                                h.update(&ino.to_le_bytes());
                                h.update(&(sec as u64).to_le_bytes());
                                h.update(&f.data[sec_start..sec_end]);
                                let digest = h.finalize();
                                let b = digest.as_bytes();
                                let byte_in_sec =
                                    (u16::from_le_bytes([b[0], b[1]]) as usize) % sec_len;
                                let bit_mask = 1u8 << (b[2] & 7);
                                to_corrupt.push((key, (byte_in_sec, bit_mask)));
                            }
                        }
                    }
                    for (k, v) in to_corrupt {
                        self.volatile_healed_sectors.remove(&k);
                        self.corrupted_sectors.insert(k, v);
                    }
                }
            }
        }
        self.read_at(path, offset, max_len)
    }

    /// Pre-check whether writing `len` bytes at `offset` (or appending) fits within `max_disk_bytes`
    /// without mutating VFS state (used by WASI 0.3 stream consumers before draining guest bytes).
    pub fn check_write_quota(
        &self,
        path: &str,
        offset: u64,
        len: usize,
        append: bool,
    ) -> Result<(), VfsError> {
        let p = self.resolve_path_following(path, true)?;
        let cur_len = self
            .cache_files
            .get(&p)
            .filter(|f| !f.unlinked_unfsynced)
            .map(|f| f.data.len() as u64)
            .unwrap_or(0);
        let new_end = if append {
            cur_len.saturating_add(len as u64)
        } else {
            offset.saturating_add(len as u64).max(cur_len)
        };
        if new_end > MAX_SINGLE_FILE_BYTES as u64 {
            return Err(VfsError::NoSpace);
        }
        if let Some(limit) = self.max_disk_bytes {
            let delta = new_end.saturating_sub(cur_len);
            let total_used = self.total_cached_bytes();
            if total_used.saturating_add(delta) > limit {
                return Err(VfsError::NoSpace);
            }
        }
        Ok(())
    }

    /// Writes `bytes` at `offset` into the volatile page cache, zero-filling sparse gaps.
    pub fn write_at(&mut self, path: &str, offset: u64, bytes: &[u8]) -> Result<usize, VfsError> {
        let p = self.resolve_path_following(path, true)?;
        if self.dir_exists(&p) {
            return Err(VfsError::IsDirectory);
        }
        let off = usize::try_from(offset).map_err(|_| VfsError::InvalidArgument)?;
        let old_len = self
            .cache_files
            .get(&p)
            .filter(|f| !f.unlinked_unfsynced)
            .ok_or(VfsError::NotFound)?
            .data
            .len();
        if bytes.is_empty() {
            return Ok(0);
        }
        let end = off
            .checked_add(bytes.len())
            .ok_or(VfsError::InvalidArgument)?;
        if end > MAX_SINGLE_FILE_BYTES {
            return Err(VfsError::NoSpace);
        }
        if end > old_len
            && let Some(limit) = self.max_disk_bytes
        {
            let needed = self
                .total_cached_bytes()
                .saturating_add((end - old_len) as u64);
            if needed > limit {
                return Err(VfsError::NoSpace);
            }
        }
        // TigerBeetle VOPR-style misdirected write: when an in-place overwrite targets an
        // existing sector of a file spanning >= 2 sectors, probabilistically redirect the
        // write to a different 512-byte sector within the same file.
        let num_existing_sectors = old_len.div_ceil(SECTOR_SIZE);
        let target_sec = off / SECTOR_SIZE;
        let intra_off = off % SECTOR_SIZE;
        let full_sectors_eligible = old_len / SECTOR_SIZE;
        let misdirect_victim = if self.disk_faults.write_misdirect_prob_ppm > 0
            && end <= old_len
            && num_existing_sectors >= 2
            && target_sec < num_existing_sectors
            && self
                .fault_rng
                .chance_ppm(self.disk_faults.write_misdirect_prob_ppm)
        {
            let candidates: Vec<usize> = (0..num_existing_sectors)
                .filter(|&s| {
                    s != target_sec
                        && s.saturating_mul(SECTOR_SIZE)
                            .saturating_add(intra_off)
                            .saturating_add(bytes.len())
                            <= old_len
                })
                .collect();
            if !candidates.is_empty() {
                let pick = (self.fault_rng.next_u64() as usize) % candidates.len();
                Some(candidates[pick])
            } else if full_sectors_eligible >= 2 {
                let pick = (self.fault_rng.next_u64() as usize) % (num_existing_sectors - 1);
                let victim = if pick >= target_sec { pick + 1 } else { pick };
                Some(victim)
            } else {
                None
            }
        } else {
            None
        };

        let ino = self.inodes.get(&p).copied().unwrap_or(0);
        let f = self
            .cache_files
            .get_mut(&p)
            .filter(|f| !f.unlinked_unfsynced)
            .ok_or(VfsError::NotFound)?;
        let mut effective_offset = offset;
        let mut effective_len = bytes.len();
        if let Some(victim_sec) = misdirect_victim {
            let v_off = victim_sec * SECTOR_SIZE + intra_off;
            let v_end = v_off.saturating_add(bytes.len()).min(f.data.len());
            if v_off < v_end {
                effective_offset = v_off as u64;
                effective_len = v_end - v_off;
                f.data[v_off..v_end].copy_from_slice(&bytes[..effective_len]);
                let first_v = v_off / SECTOR_SIZE;
                let last_v = (v_end - 1) / SECTOR_SIZE;
                for s in first_v..=last_v {
                    f.dirty_sectors.insert(s);
                    f.fsyncgate_lost_sectors.remove(&s);
                    f.phantom_lost_sectors.remove(&s);
                    if self.corrupted_sectors.contains_key(&(ino, s)) {
                        self.volatile_healed_sectors.insert((ino, s));
                    }
                }
            }
            self.misdirected_writes = self.misdirected_writes.saturating_add(1);
        } else {
            if end > old_len {
                Self::grow_file_buf(&mut f.data, end)?;
                f.size_dirty = true;
                // Mark any zero-extended gap sectors dirty as well.
                let gap_start = old_len / SECTOR_SIZE;
                let gap_end = (end - 1) / SECTOR_SIZE;
                for s in gap_start..=gap_end {
                    f.dirty_sectors.insert(s);
                    f.fsyncgate_lost_sectors.remove(&s);
                    f.phantom_lost_sectors.remove(&s);
                }
            }
            f.data[off..end].copy_from_slice(bytes);
            let first_sec = off / SECTOR_SIZE;
            let last_sec = (end - 1) / SECTOR_SIZE;
            for s in first_sec..=last_sec {
                f.dirty_sectors.insert(s);
                f.fsyncgate_lost_sectors.remove(&s);
                f.phantom_lost_sectors.remove(&s);
                // Mark sector healed in volatile page cache; durable bitrot clears only on sync_file.
                if self.corrupted_sectors.contains_key(&(ino, s)) {
                    self.volatile_healed_sectors.insert((ino, s));
                }
            }
        }
        f.fsyncgate_discarded = !f.fsyncgate_lost_sectors.is_empty();
        f.phantom_discarded = !f.phantom_lost_sectors.is_empty();
        self.stamp_modified(&p);
        self.propagate_hardlink_peers(&p);
        if self.persistence_log_enabled {
            if self.persistence_write_bytes_total == 0 && !self.persistence_write_bytes.is_empty() {
                self.persistence_write_bytes_total =
                    self.persistence_write_bytes.values().map(Vec::len).sum();
            }
            if self
                .persistence_write_bytes_total
                .saturating_add(effective_len)
                <= MAX_PERSISTENCE_WRITE_BYTES
            {
                let log_idx = self.persistence_log.len();
                self.persistence_write_bytes
                    .insert(log_idx, bytes[..effective_len].to_vec());
                self.persistence_write_bytes_total = self
                    .persistence_write_bytes_total
                    .saturating_add(effective_len);
            }
        }
        self.record_op(PersistenceOp::Write {
            path: p,
            offset: effective_offset,
            len: effective_len,
        });
        Ok(bytes.len())
    }

    /// Appends `bytes` to the end of the file's volatile page cache.
    pub fn append(&mut self, path: &str, bytes: &[u8]) -> Result<usize, VfsError> {
        let p = self.resolve_path_following(path, true)?;
        let cur_len = self.stat(&p)?.size;
        self.write_at(&p, cur_len, bytes)
    }

    /// Truncates or zero-extends a file to `new_size` bytes while enforcing disk quotas.
    pub fn set_size(&mut self, path: &str, new_size: u64) -> Result<(), VfsError> {
        let p = self.resolve_path_following(path, true)?;
        if self.dir_exists(&p) {
            return Err(VfsError::IsDirectory);
        }
        let sz = usize::try_from(new_size).map_err(|_| VfsError::InvalidArgument)?;
        if sz > MAX_SINGLE_FILE_BYTES {
            return Err(VfsError::NoSpace);
        }
        let old_len = self
            .cache_files
            .get(&p)
            .filter(|f| !f.unlinked_unfsynced)
            .ok_or(VfsError::NotFound)?
            .data
            .len();
        if sz > old_len
            && let Some(limit) = self.max_disk_bytes
        {
            let needed = self
                .total_cached_bytes()
                .saturating_add((sz - old_len) as u64);
            if needed > limit {
                return Err(VfsError::NoSpace);
            }
        }
        let ino = self.inodes.get(&p).copied().unwrap_or(0);
        let f = self
            .cache_files
            .get_mut(&p)
            .filter(|f| !f.unlinked_unfsynced)
            .ok_or(VfsError::NotFound)?;
        Self::grow_file_buf(&mut f.data, sz)?;
        f.size_dirty = true;
        if sz > old_len {
            let start_sec = old_len / SECTOR_SIZE;
            let end_sec = (sz - 1) / SECTOR_SIZE;
            for s in start_sec..=end_sec {
                f.dirty_sectors.insert(s);
                f.fsyncgate_lost_sectors.remove(&s);
                f.phantom_lost_sectors.remove(&s);
            }
        } else {
            f.dirty_sectors.retain(|&s| s * SECTOR_SIZE < sz);
            f.fsyncgate_lost_sectors.retain(|&s| s * SECTOR_SIZE < sz);
            f.phantom_lost_sectors.retain(|&s| s * SECTOR_SIZE < sz);
            for &(c_ino, s) in self.corrupted_sectors.keys() {
                if c_ino == ino && s * SECTOR_SIZE >= sz {
                    self.volatile_healed_sectors.insert((c_ino, s));
                }
            }
        }
        f.fsyncgate_discarded = !f.fsyncgate_lost_sectors.is_empty();
        f.phantom_discarded = !f.phantom_lost_sectors.is_empty();
        self.stamp_modified(&p);
        self.propagate_hardlink_peers(&p);
        self.record_op(PersistenceOp::SetSize { path: p, new_size });
        Ok(())
    }

    /// Returns [`VfsStat`] metadata for `path`, following symlinks.
    pub fn stat(&self, path: &str) -> Result<VfsStat, VfsError> {
        self.stat_with_follow(path, true)
    }

    /// Returns [`VfsStat`] metadata with explicit symlink-follow control.
    pub fn stat_with_follow(&self, path: &str, follow_symlinks: bool) -> Result<VfsStat, VfsError> {
        let p = self.resolve_path_following(path, follow_symlinks)?;
        let ino = self.inodes.get(&p).copied().unwrap_or(1);
        let t = self.times_for(&p);
        if let Some(target) = self.symlink_target(&p) {
            return Ok(VfsStat {
                ino,
                file_type: VfsFileType::SymbolicLink,
                size: target.len() as u64,
                nlink: 1,
                atime_ns: t.atime_ns,
                mtime_ns: t.mtime_ns,
                ctime_ns: t.ctime_ns,
            });
        }
        if self.dir_exists(&p) {
            return Ok(VfsStat {
                ino,
                file_type: VfsFileType::Directory,
                size: 0,
                nlink: 1,
                atime_ns: t.atime_ns,
                mtime_ns: t.mtime_ns,
                ctime_ns: t.ctime_ns,
            });
        }
        let f = self
            .cache_files
            .get(&p)
            .filter(|f| !f.unlinked_unfsynced)
            .ok_or(VfsError::NotFound)?;
        Ok(VfsStat {
            ino,
            file_type: VfsFileType::RegularFile,
            size: f.data.len() as u64,
            nlink: self.live_nlink(ino).max(1),
            atime_ns: t.atime_ns,
            mtime_ns: t.mtime_ns,
            ctime_ns: t.ctime_ns,
        })
    }

    /// Lists direct children of directory `path` in deterministic lexicographical order.
    pub fn readdir(&self, path: &str) -> Result<Vec<VfsDirEntry>, VfsError> {
        let dir = self.resolve_path_following(path, true)?;
        if !self.dir_exists(&dir) {
            return Err(if self.file_exists(&dir) {
                VfsError::NotDirectory
            } else {
                VfsError::NotFound
            });
        }
        let prefix = if dir == "/" {
            "/".to_string()
        } else {
            format!("{dir}/")
        };

        let mut entries: BTreeMap<String, VfsFileType> = BTreeMap::new();
        for d in self.durable_dirs.iter().chain(self.pending_dirs.iter()) {
            if self.pending_rmdirs.contains(d) || d == "/" {
                continue;
            }
            if let Some(rest) = d.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                entries.insert(rest.to_string(), VfsFileType::Directory);
            }
        }
        for (p, cf) in &self.cache_files {
            if cf.unlinked_unfsynced {
                continue;
            }
            if let Some(rest) = p.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                entries.insert(rest.to_string(), VfsFileType::RegularFile);
            }
        }
        for p in self
            .durable_symlinks
            .keys()
            .chain(self.pending_symlinks.keys())
        {
            if self.pending_unlink_symlinks.contains(p) {
                continue;
            }
            if let Some(rest) = p.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                entries.insert(rest.to_string(), VfsFileType::SymbolicLink);
            }
        }
        Ok(entries
            .into_iter()
            .map(|(name, file_type)| VfsDirEntry { name, file_type })
            .collect())
    }

    /// Removes a regular file or symbolic link (rejects directories with `IsDirectory`).
    pub fn unlink(&mut self, path: &str) -> Result<(), VfsError> {
        self.unlink_inner(path, true)
    }

    fn unlink_inner(&mut self, path: &str, record_log: bool) -> Result<(), VfsError> {
        let p = self.resolve_path_following(path, false)?;
        let parent = Self::parent_dir(&p).to_string();
        if self.symlink_target(&p).is_some() {
            self.pending_symlinks.remove(&p);
            if self.durable_symlinks.contains_key(&p) {
                self.pending_unlink_symlinks.insert(p.clone());
            }
            self.inodes.remove(&p);
            self.times.remove(&p);
            self.stamp_modified(&parent);
            if record_log {
                self.record_op(PersistenceOp::Unlink { path: p });
            }
            return Ok(());
        }
        if self.dir_exists(&p) {
            return Err(VfsError::IsDirectory);
        }
        let maybe_ino = self.inodes.get(&p).copied();
        let orphan_times_snap = self.times_for(&p);
        let orphan_snapshot = maybe_ino.and_then(|ino| {
            if self.open_inode_refs.get(&ino).copied().unwrap_or(0) > 0 && self.live_nlink(ino) == 1
            {
                self.cache_files
                    .get(&p)
                    .filter(|f| !f.unlinked_unfsynced)
                    .cloned()
                    .map(|cf| (ino, cf))
            } else {
                None
            }
        });
        let f = self
            .cache_files
            .get_mut(&p)
            .filter(|f| !f.unlinked_unfsynced)
            .ok_or(VfsError::NotFound)?;
        if f.created_unfsynced && !self.durable_files.contains_key(&p) {
            self.cache_files.remove(&p);
            if let Some(removed_ino) = self.inodes.remove(&p)
                && !self.inodes.values().any(|&i| i == removed_ino)
            {
                self.corrupted_sectors
                    .retain(|&(c_ino, _), _| c_ino != removed_ino);
            }
            self.times.remove(&p);
        } else {
            f.unlinked_unfsynced = true;
        }
        if let Some((ino, cf)) = orphan_snapshot {
            self.orphan_inodes.insert(ino, cf);
            self.orphan_times.insert(ino, orphan_times_snap);
        }
        self.stamp_modified(&parent);
        if record_log {
            self.record_op(PersistenceOp::Unlink { path: p });
        }
        Ok(())
    }

    /// Atomically renames a file, symlink, or directory subtree within [`DetVfs`].
    pub fn rename(&mut self, old_path: &str, new_path: &str) -> Result<(), VfsError> {
        let old_p = self.resolve_path_following(old_path, false)?;
        let new_p = self.resolve_path_following(new_path, false)?;
        if !self.entry_exists(&old_p) {
            return Err(VfsError::NotFound);
        }
        if old_p == new_p {
            return Ok(());
        }
        if let (Some(&o_ino), Some(&n_ino)) = (self.inodes.get(&old_p), self.inodes.get(&new_p))
            && o_ino == n_ino
            && self
                .cache_files
                .get(&old_p)
                .is_some_and(|c| !c.unlinked_unfsynced)
            && self
                .cache_files
                .get(&new_p)
                .is_some_and(|c| !c.unlinked_unfsynced)
        {
            return Ok(());
        }
        let old_parent = Self::parent_dir(&old_p).to_string();
        let new_parent = Self::parent_dir(&new_p).to_string();
        if !self.dir_exists(&new_parent) {
            return Err(VfsError::NotFound);
        }
        if self.dir_exists(&old_p) {
            if old_p == "/" || new_p == "/" {
                return Err(VfsError::NotPermitted);
            }
            let old_prefix = format!("{old_p}/");
            if new_p.starts_with(&old_prefix) {
                return Err(VfsError::InvalidArgument);
            }
            if self.entry_exists(&new_p) {
                if !self.dir_exists(&new_p) {
                    return Err(VfsError::NotDirectory);
                }
                if !self.readdir(&new_p)?.is_empty() {
                    return Err(VfsError::NotEmpty);
                }
                self.rmdir(&new_p)?;
            }
            let remap = |p: &str| -> Option<String> {
                if p == old_p {
                    Some(new_p.clone())
                } else {
                    p.strip_prefix(&old_prefix)
                        .map(|rest| format!("{new_p}/{rest}"))
                }
            };
            let dirs_to_move: Vec<String> = self
                .durable_dirs
                .iter()
                .chain(self.pending_dirs.iter())
                .filter(|d| {
                    !self.pending_rmdirs.contains(*d)
                        && (*d == &old_p || d.starts_with(&old_prefix))
                })
                .cloned()
                .collect();
            for d in dirs_to_move {
                if let Some(dst) = remap(&d) {
                    self.pending_dirs.remove(&d);
                    if self.durable_dirs.contains(&d) {
                        self.pending_rmdirs.insert(d.clone());
                    }
                    self.pending_rmdirs.remove(&dst);
                    self.pending_dirs.insert(dst.clone());
                    if let Some(ino) = self.inodes.remove(&d) {
                        self.inodes.insert(dst.clone(), ino);
                    }
                    if let Some(mut t) = self.times.remove(&d) {
                        t.ctime_ns = self.clock_ns;
                        self.times.insert(dst, t);
                    }
                }
            }
            // Record pending durable directory rename so `sync_dir(new_parent)` atomically
            // relocates the entire durable subtree instead of orphaning descendants.
            if let Some(orig_durable) = self.pending_dir_renames.remove(&old_p) {
                if new_p != orig_durable {
                    self.pending_dir_renames.insert(new_p.clone(), orig_durable);
                }
            } else if self.durable_dirs.contains(&old_p) {
                self.pending_dir_renames
                    .insert(new_p.clone(), old_p.clone());
            }
            let child_renames: Vec<(String, String)> = self
                .pending_dir_renames
                .iter()
                .filter(|(k, _)| k.starts_with(&old_prefix))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (k, v) in child_renames {
                self.pending_dir_renames.remove(&k);
                if let Some(dst_k) = remap(&k) {
                    self.pending_dir_renames.insert(dst_k, v);
                }
            }
            let files_to_move: Vec<(String, CachedFile)> = self
                .cache_files
                .iter()
                .filter(|(p, cf)| !cf.unlinked_unfsynced && p.starts_with(&old_prefix))
                .map(|(p, cf)| (p.clone(), cf.clone()))
                .collect();
            for (src, cf) in files_to_move {
                if let Some(dst) = remap(&src) {
                    let ino = self.inodes.remove(&src);
                    let times = self.times.remove(&src);
                    if self.durable_files.contains_key(&src) {
                        if let Some(old_cf) = self.cache_files.get_mut(&src) {
                            old_cf.unlinked_unfsynced = true;
                        }
                    } else {
                        self.cache_files.remove(&src);
                    }
                    let mut moved = cf;
                    // POSIX directory rename does not unsync descendant entries inside moved subdirs.
                    moved.unlinked_unfsynced = false;
                    if let Some(i) = ino {
                        self.inodes.insert(dst.clone(), i);
                    } else {
                        self.alloc_ino(&dst);
                    }
                    if let Some(mut t) = times {
                        t.ctime_ns = self.clock_ns;
                        self.times.insert(dst.clone(), t);
                    }
                    self.cache_files.insert(dst, moved);
                }
            }
            let syms_to_move: Vec<(String, String)> = self
                .durable_symlinks
                .iter()
                .chain(self.pending_symlinks.iter())
                .filter(|(p, _)| {
                    !self.pending_unlink_symlinks.contains(*p) && p.starts_with(&old_prefix)
                })
                .map(|(p, t)| (p.clone(), t.clone()))
                .collect();
            for (src, target) in syms_to_move {
                if let Some(dst) = remap(&src) {
                    let ino = self.inodes.remove(&src);
                    let times = self.times.remove(&src);
                    self.pending_symlinks.remove(&src);
                    if self.durable_symlinks.contains_key(&src) {
                        self.pending_unlink_symlinks.insert(src);
                    }
                    self.pending_unlink_symlinks.remove(&dst);
                    self.pending_symlinks.insert(dst.clone(), target);
                    if let Some(i) = ino {
                        self.inodes.insert(dst.clone(), i);
                    } else {
                        self.alloc_ino(&dst);
                    }
                    if let Some(mut t) = times {
                        t.ctime_ns = self.clock_ns;
                        self.times.insert(dst, t);
                    }
                }
            }
            self.stamp_modified(&old_parent);
            self.stamp_modified(&new_parent);
            self.record_op(PersistenceOp::Rename {
                from: old_p,
                to: new_p,
            });
            return Ok(());
        }
        if let Some(target) = self.symlink_target(&old_p).map(ToString::to_string) {
            if self.dir_exists(&new_p) {
                return Err(VfsError::IsDirectory);
            }
            let old_ino = self.inodes.get(&old_p).copied();
            let old_times = self.times_for(&old_p);
            if self.entry_exists(&new_p) {
                self.unlink_inner(&new_p, false)?;
            }
            self.unlink_inner(&old_p, false)?;
            self.pending_unlink_symlinks.remove(&new_p);
            self.pending_symlinks.insert(new_p.clone(), target);
            if let Some(ino) = old_ino {
                self.inodes.insert(new_p.clone(), ino);
            } else {
                self.alloc_ino(&new_p);
            }
            self.times.insert(
                new_p.clone(),
                VfsTimes {
                    atime_ns: old_times.atime_ns,
                    mtime_ns: old_times.mtime_ns,
                    ctime_ns: self.clock_ns,
                },
            );
            self.stamp_modified(&old_parent);
            self.stamp_modified(&new_parent);
            self.record_op(PersistenceOp::Rename {
                from: old_p,
                to: new_p,
            });
            return Ok(());
        }
        if self.dir_exists(&new_p) {
            return Err(VfsError::IsDirectory);
        }
        let cf = self
            .cache_files
            .get(&old_p)
            .filter(|f| !f.unlinked_unfsynced)
            .cloned()
            .ok_or(VfsError::NotFound)?;
        let old_ino = self.inodes.get(&old_p).copied();
        let old_times = self.times_for(&old_p);
        let src_was_durable = self.durable_files.contains_key(&old_p)
            || old_ino.is_some_and(|i| self.durable_inodes.contains_key(&i));
        if self.symlink_target(&new_p).is_some() {
            self.unlink_inner(&new_p, false)?;
        } else if let Some(&dst_ino) = self.inodes.get(&new_p)
            && Some(dst_ino) != old_ino
            && self.open_inode_refs.get(&dst_ino).copied().unwrap_or(0) > 0
            && self.live_nlink(dst_ino) == 1
            && let Some(dst_cf) = self
                .cache_files
                .get(&new_p)
                .filter(|f| !f.unlinked_unfsynced)
                .cloned()
        {
            self.orphan_inodes.insert(dst_ino, dst_cf);
            self.orphan_times.insert(dst_ino, self.times_for(&new_p));
        }
        let saved_corrupt: Vec<((u64, usize), (usize, u8))> = old_ino
            .map(|ino| {
                self.corrupted_sectors
                    .iter()
                    .filter(|((c_ino, _), _)| *c_ino == ino)
                    .map(|(&k, &v)| (k, v))
                    .collect()
            })
            .unwrap_or_default();
        self.unlink_inner(&old_p, false)?;
        if let Some(ino) = old_ino {
            // `old_ino` is being re-linked at `new_p`, not orphaned; restore latent bitrot.
            self.orphan_inodes.remove(&ino);
            for (k, v) in saved_corrupt {
                self.corrupted_sectors.insert(k, v);
            }
        }
        let dst_was_durable = self.durable_files.contains_key(&new_p);
        let mut moved = cf;
        moved.dir_entry_synced = false;
        moved.unlinked_unfsynced = false;
        moved.replaced_durable = dst_was_durable;
        if src_was_durable {
            moved.created_unfsynced = false;
        } else {
            moved.created_unfsynced = true;
            moved.size_dirty = true;
            let num_secs = moved.data.len().div_ceil(SECTOR_SIZE);
            for s in 0..num_secs {
                moved.dirty_sectors.insert(s);
            }
        }
        if let Some(ino) = old_ino {
            self.inodes.insert(new_p.clone(), ino);
        } else {
            self.alloc_ino(&new_p);
        }
        self.times.insert(
            new_p.clone(),
            VfsTimes {
                atime_ns: old_times.atime_ns,
                mtime_ns: old_times.mtime_ns,
                ctime_ns: self.clock_ns,
            },
        );
        self.cache_files.insert(new_p.clone(), moved);
        self.stamp_modified(&old_parent);
        self.stamp_modified(&new_parent);
        self.record_op(PersistenceOp::Rename {
            from: old_p,
            to: new_p,
        });
        Ok(())
    }

    /// Flush file data & metadata from volatile `page_cache` to `durable_disk` (`fsync`).
    pub fn sync_file(&mut self, path: &str) -> Result<(), VfsError> {
        self.sync_file_inner(path, true)
    }

    /// Flush dirty 512B sectors and file-size metadata of `path` (`fdatasync`) without persisting
    /// non-essential timestamps (`atime`/`mtime`) across a power-loss crash.
    pub fn sync_file_data(&mut self, path: &str) -> Result<(), VfsError> {
        self.sync_file_inner(path, false)
    }

    fn sync_file_inner(&mut self, path: &str, sync_metadata: bool) -> Result<(), VfsError> {
        let p = self.resolve_path_following(path, true)?;
        if self.dir_exists(&p) {
            return self.sync_dir(&p);
        }
        let f = self
            .cache_files
            .get_mut(&p)
            .filter(|f| !f.unlinked_unfsynced)
            .ok_or(VfsError::NotFound)?;
        let prob_eio = self.disk_faults.fsync_eio_prob_ppm > 0
            && (!f.dirty_sectors.is_empty() || f.size_dirty)
            && self
                .fault_rng
                .chance_ppm(self.disk_faults.fsync_eio_prob_ppm);
        if self.fail_next_sync_eio || prob_eio {
            self.fail_next_sync_eio = false;
            self.fsyncgate_eios = self.fsyncgate_eios.saturating_add(1);
            // Model Linux errseq_t / Amnesia fsyncgate trap: pages marked clean in cache despite failed durable flush.
            let lost: BTreeSet<usize> = std::mem::take(&mut f.dirty_sectors);
            f.fsyncgate_lost_sectors.extend(lost);
            f.size_dirty = false;
            f.fsyncgate_discarded = true;
            let lost_snapshot = f.fsyncgate_lost_sectors.clone();
            if let Some(&ino) = self.inodes.get(&p) {
                let peers: Vec<String> = self
                    .inodes
                    .iter()
                    .filter(|(other, o_ino)| **o_ino == ino && *other != &p)
                    .map(|(other, _)| other.clone())
                    .collect();
                for peer in peers {
                    if let Some(pf) = self.cache_files.get_mut(&peer) {
                        pf.dirty_sectors.clear();
                        pf.size_dirty = false;
                        pf.fsyncgate_discarded = true;
                        pf.fsyncgate_lost_sectors = lost_snapshot.clone();
                    }
                }
            }
            let ino_opt = self.inodes.get(&p).copied();
            if let Some(ino) = ino_opt {
                let entry = self.inode_errseq.entry(ino).or_insert(0);
                *entry = entry.saturating_add(1);
            }
            self.mark_persistence_writes_discarded(&p, ino_opt);
            return Err(VfsError::Io);
        }
        // Phantom-write fault (lying SSD/NVMe volatile write cache): returns Ok(()) and clears
        // dirty page-cache bits while leaving durable storage stale so power loss drops the write.
        let prob_phantom = self.disk_faults.phantom_write_prob_ppm > 0
            && (!f.dirty_sectors.is_empty() || f.size_dirty)
            && self
                .fault_rng
                .chance_ppm(self.disk_faults.phantom_write_prob_ppm);
        if prob_phantom {
            self.phantom_syncs = self.phantom_syncs.saturating_add(1);
            let lost: BTreeSet<usize> = std::mem::take(&mut f.dirty_sectors);
            f.phantom_lost_sectors.extend(lost);
            f.size_dirty = false;
            f.phantom_discarded = true;
            let lost_snapshot = f.phantom_lost_sectors.clone();
            if let Some(&ino) = self.inodes.get(&p) {
                let peers: Vec<String> = self
                    .inodes
                    .iter()
                    .filter(|(other, o_ino)| **o_ino == ino && *other != &p)
                    .map(|(other, _)| other.clone())
                    .collect();
                for peer in peers {
                    if let Some(pf) = self.cache_files.get_mut(&peer) {
                        pf.dirty_sectors.clear();
                        pf.size_dirty = false;
                        pf.phantom_discarded = true;
                        pf.phantom_lost_sectors = lost_snapshot.clone();
                    }
                }
            }
            // Phantom sync dropped dirty sectors without persisting them; exclude them from
            // prefix replay and do NOT record a SyncFile barrier.
            let ino_opt = self.inodes.get(&p).copied();
            self.mark_persistence_writes_discarded(&p, ino_opt);
            return Ok(());
        }
        // Real Linux page-cache semantics: if no sectors or size are marked dirty (including after
        // an fsyncgate EIO or phantom sync cleared dirty bits!), data flush is a no-op; full `fsync`
        // still persists non-essential timestamps (`durable_times`) when clean.
        let cur_ino = self.inodes.get(&p).copied();
        let has_durable_inode = cur_ino.is_some_and(|i| self.durable_inodes.contains_key(&i));
        if f.dirty_sectors.is_empty()
            && !f.size_dirty
            && (f.fsyncgate_discarded
                || f.phantom_discarded
                || (self.durable_files.contains_key(&p)
                    && !f.created_unfsynced
                    && (f.dir_entry_synced || has_durable_inode)))
        {
            let clean = !f.fsyncgate_discarded && !f.phantom_discarded;
            if clean {
                if sync_metadata && let Some(&t) = self.times.get(&p) {
                    self.durable_times.insert(p.clone(), t);
                    if let Some(&ino) = self.inodes.get(&p) {
                        let peers: Vec<String> = self
                            .durable_files
                            .keys()
                            .filter(|peer| {
                                peer.as_str() != p && self.inodes.get(*peer).copied() == Some(ino)
                            })
                            .cloned()
                            .collect();
                        for peer in peers {
                            self.durable_times.insert(peer, t);
                        }
                    }
                }
                self.record_op(PersistenceOp::SyncFile { path: p });
            }
            return Ok(());
        }
        let ino_opt = self.inodes.get(&p).copied();
        let flushed_sectors: BTreeSet<usize> = std::mem::take(&mut f.dirty_sectors);
        let was_size_dirty = f.size_dirty;
        let was_created_unfsynced = f.created_unfsynced;
        let was_replaced_durable = f.replaced_durable;
        let was_dir_entry_synced = f.dir_entry_synced;
        let cache_data = f.data.clone();
        f.created_unfsynced = false;
        f.size_dirty = false;
        let remaining_fsyncgate_lost = f.fsyncgate_lost_sectors.clone();
        let remaining_phantom_lost = f.phantom_lost_sectors.clone();
        f.fsyncgate_discarded = !remaining_fsyncgate_lost.is_empty();
        f.phantom_discarded = !remaining_phantom_lost.is_empty();

        // Flush only currently dirty sectors onto the existing durable image so sectors whose
        // dirty bits were cleared by an earlier fsyncgate EIO or phantom sync are never resurrected.
        let base_durable = if was_replaced_durable && !was_dir_entry_synced {
            ino_opt.and_then(|ino| self.durable_inodes.get(&ino).cloned())
        } else {
            self.durable_files
                .get(&p)
                .cloned()
                .or_else(|| ino_opt.and_then(|ino| self.durable_inodes.get(&ino).cloned()))
        };
        let mut durable_img = base_durable.unwrap_or_default();
        if was_size_dirty || (was_created_unfsynced && durable_img.is_empty()) {
            durable_img.resize(cache_data.len(), 0);
        }
        for &sec in &flushed_sectors {
            let start = sec * SECTOR_SIZE;
            let end = (start + SECTOR_SIZE).min(cache_data.len());
            if end > durable_img.len() {
                durable_img.resize(end, 0);
            }
            if start < end {
                durable_img[start..end].copy_from_slice(&cache_data[start..end]);
            }
        }
        if let Some(ino) = ino_opt {
            for &sec in &flushed_sectors {
                self.corrupted_sectors.remove(&(ino, sec));
                self.volatile_healed_sectors.remove(&(ino, sec));
            }
            if was_size_dirty {
                let dur_len = durable_img.len();
                self.corrupted_sectors
                    .retain(|&(c_ino, s), _| c_ino != ino || s * SECTOR_SIZE < dur_len);
                self.volatile_healed_sectors
                    .retain(|&(c_ino, s)| c_ino != ino || s * SECTOR_SIZE < dur_len);
            }
            self.durable_inodes.insert(ino, durable_img.clone());
        }
        if !(was_replaced_durable && !was_dir_entry_synced) {
            self.durable_files.insert(p.clone(), durable_img.clone());
            if let Some(ino) = ino_opt {
                self.durable_path_inodes.insert(p.clone(), ino);
            }
            if sync_metadata && let Some(&t) = self.times.get(&p) {
                self.durable_times.insert(p.clone(), t);
            }
        }
        if let Some(ino) = ino_opt {
            let peers: Vec<String> = self
                .cache_files
                .iter()
                .filter(|(peer, cf)| {
                    peer.as_str() != p
                        && !cf.unlinked_unfsynced
                        && self.inodes.get(*peer).copied() == Some(ino)
                })
                .map(|(peer, _)| peer.clone())
                .collect();
            for peer in peers {
                let mut should_persist_peer = self.durable_files.contains_key(&peer);
                if let Some(pf) = self.cache_files.get_mut(&peer) {
                    pf.dirty_sectors.clear();
                    pf.size_dirty = false;
                    pf.fsyncgate_lost_sectors = remaining_fsyncgate_lost.clone();
                    pf.phantom_lost_sectors = remaining_phantom_lost.clone();
                    pf.fsyncgate_discarded = !pf.fsyncgate_lost_sectors.is_empty();
                    pf.phantom_discarded = !pf.phantom_lost_sectors.is_empty();
                    if pf.dir_entry_synced || should_persist_peer {
                        pf.created_unfsynced = false;
                        should_persist_peer = true;
                    }
                }
                if should_persist_peer {
                    self.durable_files.insert(peer.clone(), durable_img.clone());
                    if sync_metadata && let Some(&t) = self.times.get(&peer) {
                        self.durable_times.insert(peer.clone(), t);
                    }
                    self.durable_path_inodes.insert(peer, ino);
                }
            }
        }
        self.record_op(PersistenceOp::SyncFile { path: p });
        Ok(())
    }

    /// Flush directory metadata (direct child mkdir/rmdir/unlink/symlinks/creates in `dir`) to `durable_disk`.
    pub fn sync_dir(&mut self, path: &str) -> Result<(), VfsError> {
        let dir = self.resolve_path_following(path, true)?;
        if !self.dir_exists(&dir) {
            return Err(VfsError::NotFound);
        }
        let prob_eio = self.disk_faults.fsync_eio_prob_ppm > 0
            && self
                .fault_rng
                .chance_ppm(self.disk_faults.fsync_eio_prob_ppm);
        if self.fail_next_sync_eio || prob_eio {
            self.fail_next_sync_eio = false;
            self.fsyncgate_eios = self.fsyncgate_eios.saturating_add(1);
            return Err(VfsError::Io);
        }

        let has_pending_dir_work = self
            .pending_dirs
            .iter()
            .any(|d| d == &dir || Self::parent_dir(d) == dir)
            || self
                .pending_rmdirs
                .iter()
                .any(|d| Self::parent_dir(d) == dir)
            || self
                .pending_symlinks
                .keys()
                .any(|p| Self::parent_dir(p) == dir)
            || self
                .pending_unlink_symlinks
                .iter()
                .any(|p| Self::parent_dir(p) == dir)
            || self.cache_files.iter().any(|(p, cf)| {
                Self::parent_dir(p) == dir
                    && (!cf.dir_entry_synced || cf.unlinked_unfsynced || cf.created_unfsynced)
            });
        let prob_phantom = has_pending_dir_work
            && self.disk_faults.phantom_write_prob_ppm > 0
            && self
                .fault_rng
                .chance_ppm(self.disk_faults.phantom_write_prob_ppm);
        if prob_phantom {
            self.phantom_syncs = self.phantom_syncs.saturating_add(1);
            return Ok(());
        }

        let to_add: Vec<String> = self
            .pending_dirs
            .iter()
            .filter(|d| *d == &dir || Self::parent_dir(d) == dir)
            .cloned()
            .collect();
        // Phase 1: relocate renamed durable subtrees before inserting newly created directories
        // so `rename("/a", "/b") + mkdir("/a") + sync_dir("/")` never deletes the newly synced `/a`.
        let mut renamed_dirs = Vec::new();
        let mut new_dirs = Vec::new();
        for d in to_add {
            if self.pending_dir_renames.contains_key(&d) {
                renamed_dirs.push(d);
            } else {
                new_dirs.push(d);
            }
        }
        // Include any chained descendant renames relocated under `dir` so no dangling entry remains.
        let extra_chained: Vec<String> = self
            .pending_dir_renames
            .keys()
            .filter(|k| {
                !renamed_dirs.contains(*k)
                    && (Self::parent_dir(k) == dir
                        || (dir == "/" && !self.pending_dirs.contains(*k)))
            })
            .cloned()
            .collect();
        renamed_dirs.extend(extra_chained);
        for d in renamed_dirs {
            self.pending_dirs.remove(&d);
            self.durable_dirs.insert(d.clone());
            if let Some(&ino) = self.inodes.get(&d) {
                self.durable_path_inodes.insert(d.clone(), ino);
            }
            if let Some(orig_old) = self.pending_dir_renames.remove(&d) {
                let old_pfx = format!("{orig_old}/");
                self.pending_rmdirs.remove(&orig_old);
                self.durable_dirs.remove(&orig_old);
                let moved_dirs: Vec<String> = self
                    .durable_dirs
                    .iter()
                    .filter(|p| p.starts_with(&old_pfx))
                    .cloned()
                    .collect();
                for old_sub in moved_dirs {
                    self.durable_dirs.remove(&old_sub);
                    self.pending_rmdirs.remove(&old_sub);
                    let new_sub = format!("{d}/{}", &old_sub[old_pfx.len()..]);
                    self.pending_dirs.remove(&new_sub);
                    self.durable_dirs.insert(new_sub);
                }
                // Skip only children that were already recreated AND durably synced under `orig_old`;
                // unsynced recreations still have old durable bytes/inodes that belong to the moved subtree.
                let newly_synced_children: BTreeSet<String> = self
                    .cache_files
                    .iter()
                    .filter(|(p, cf)| {
                        p.starts_with(&old_pfx)
                            && !cf.unlinked_unfsynced
                            && !cf.created_unfsynced
                            && self.durable_path_inodes.contains_key(*p)
                            && self.durable_path_inodes.get(*p) == self.inodes.get(*p)
                    })
                    .map(|(p, _)| p.clone())
                    .collect();
                let moved_files: Vec<(String, Vec<u8>)> = self
                    .durable_files
                    .iter()
                    .filter(|(p, _)| p.starts_with(&old_pfx) && !newly_synced_children.contains(*p))
                    .map(|(p, b)| (p.clone(), b.clone()))
                    .collect();
                for (old_sub, bytes) in moved_files {
                    self.durable_files.remove(&old_sub);
                    if self
                        .cache_files
                        .get(&old_sub)
                        .is_some_and(|cf| cf.unlinked_unfsynced)
                    {
                        self.cache_files.remove(&old_sub);
                    }
                    let new_sub = format!("{d}/{}", &old_sub[old_pfx.len()..]);
                    self.durable_files.entry(new_sub).or_insert(bytes);
                }
                let moved_syms: Vec<(String, String)> = self
                    .durable_symlinks
                    .iter()
                    .filter(|(p, _)| p.starts_with(&old_pfx))
                    .map(|(p, t)| (p.clone(), t.clone()))
                    .collect();
                for (old_sub, target) in moved_syms {
                    self.durable_symlinks.remove(&old_sub);
                    self.pending_unlink_symlinks.remove(&old_sub);
                    let new_sub = format!("{d}/{}", &old_sub[old_pfx.len()..]);
                    self.pending_symlinks.remove(&new_sub);
                    self.durable_symlinks.entry(new_sub).or_insert(target);
                }
                let moved_inos: Vec<(String, u64)> = self
                    .durable_path_inodes
                    .iter()
                    .filter(|(p, _)| {
                        *p == &orig_old
                            || (p.starts_with(&old_pfx) && !newly_synced_children.contains(*p))
                    })
                    .map(|(p, &i)| (p.clone(), i))
                    .collect();
                for (old_sub, ino) in moved_inos {
                    self.durable_path_inodes.remove(&old_sub);
                    let new_sub = if old_sub == orig_old {
                        d.clone()
                    } else {
                        format!("{d}/{}", &old_sub[old_pfx.len()..])
                    };
                    self.durable_path_inodes.entry(new_sub).or_insert(ino);
                }
                let moved_times: Vec<(String, VfsTimes)> = self
                    .durable_times
                    .iter()
                    .filter(|(p, _)| {
                        *p == &orig_old
                            || (p.starts_with(&old_pfx) && !newly_synced_children.contains(*p))
                    })
                    .map(|(p, &t)| (p.clone(), t))
                    .collect();
                for (old_sub, t) in moved_times {
                    self.durable_times.remove(&old_sub);
                    let new_sub = if old_sub == orig_old {
                        d.clone()
                    } else {
                        format!("{d}/{}", &old_sub[old_pfx.len()..])
                    };
                    self.durable_times.entry(new_sub).or_insert(t);
                }
            }
        }
        // Phase 2: commit newly created directories (including any path recreated at `orig_old`).
        for d in new_dirs {
            self.pending_dirs.remove(&d);
            self.durable_dirs.insert(d.clone());
            if let Some(&ino) = self.inodes.get(&d) {
                self.durable_path_inodes.insert(d.clone(), ino);
            }
            if let Some(&t) = self.times.get(&d) {
                self.durable_times.insert(d.clone(), t);
            }
        }

        let to_rm: Vec<String> = self
            .pending_rmdirs
            .iter()
            .filter(|d| Self::parent_dir(d) == dir)
            .cloned()
            .collect();
        for d in to_rm {
            self.pending_rmdirs.remove(&d);
            self.durable_dirs.remove(&d);
            self.durable_path_inodes.remove(&d);
            self.durable_times.remove(&d);
        }

        let sym_add: Vec<(String, String)> = self
            .pending_symlinks
            .iter()
            .filter(|(p, _)| Self::parent_dir(p) == dir)
            .map(|(p, t)| (p.clone(), t.clone()))
            .collect();
        for (p, t) in sym_add {
            self.pending_symlinks.remove(&p);
            if let Some(&ino) = self.inodes.get(&p) {
                self.durable_path_inodes.insert(p.clone(), ino);
            }
            if let Some(&ts) = self.times.get(&p) {
                self.durable_times.insert(p.clone(), ts);
            }
            self.durable_symlinks.insert(p, t);
        }

        let sym_rm: Vec<String> = self
            .pending_unlink_symlinks
            .iter()
            .filter(|p| Self::parent_dir(p) == dir)
            .cloned()
            .collect();
        for p in sym_rm {
            self.pending_unlink_symlinks.remove(&p);
            self.durable_symlinks.remove(&p);
            self.durable_path_inodes.remove(&p);
            self.durable_times.remove(&p);
        }

        let live_in_dir: Vec<(String, bool, bool, bool)> = self
            .cache_files
            .iter()
            .filter(|(p, cf)| !cf.unlinked_unfsynced && Self::parent_dir(p) == dir)
            .map(|(p, cf)| {
                (
                    p.clone(),
                    cf.dir_entry_synced,
                    cf.replaced_durable,
                    cf.fsyncgate_discarded,
                )
            })
            .collect();
        let durable_snapshot_keys: BTreeSet<String> = self.durable_files.keys().cloned().collect();
        for (p, cf) in &mut self.cache_files {
            if !cf.unlinked_unfsynced
                && (!cf.fsyncgate_discarded || durable_snapshot_keys.contains(p))
                && Self::parent_dir(p) == dir
            {
                cf.dir_entry_synced = true;
                cf.replaced_durable = false;
            }
        }
        for (p, was_dir_entry_synced, was_replaced_durable, was_fsyncgate_discarded) in live_in_dir
        {
            if let Some(&ino) = self.inodes.get(&p) {
                let inode_durable = self.durable_inodes.get(&ino).cloned().or_else(|| {
                    self.inodes.iter().find_map(|(other, &o_ino)| {
                        if o_ino == ino && other != &p {
                            self.durable_files.get(other).cloned()
                        } else {
                            None
                        }
                    })
                });
                let mut promoted_rename = false;
                if !was_fsyncgate_discarded
                    && let Some(durable_bytes) = inode_durable
                    && (!was_dir_entry_synced || !self.durable_files.contains_key(&p))
                {
                    // Atomic dentry promotion: overwrite any prior durable payload at `p`
                    // with the synced inode's durable bytes (POSIX sync_file + rename + sync_dir).
                    self.durable_files.insert(p.clone(), durable_bytes);
                    self.durable_path_inodes.insert(p.clone(), ino);
                    if let Some(&t) = self.times.get(&p) {
                        self.durable_times.insert(p.clone(), t);
                    }
                    if let Some(cf) = self.cache_files.get_mut(&p) {
                        cf.created_unfsynced = false;
                        cf.replaced_durable = false;
                    }
                    promoted_rename = true;
                } else if !was_fsyncgate_discarded
                    && (!self.durable_files.contains_key(&p)
                        || (!was_dir_entry_synced && was_replaced_durable))
                {
                    // Under Ext4Ordered, replacing an existing durable file flushes the new inode's
                    // data blocks before committing the dentry instead of truncating to 0 bytes.
                    let payload = if was_replaced_durable
                        && self.disk_faults.persistence_profile == PersistenceProfile::Ext4Ordered
                    {
                        if let Some(cf) = self.cache_files.get(&p) {
                            let mut buf = cf.data.clone();
                            if !cf.phantom_lost_sectors.is_empty() {
                                let base = self.durable_inodes.get(&ino);
                                for &sec in &cf.phantom_lost_sectors {
                                    let s = sec.saturating_mul(SECTOR_SIZE);
                                    if s >= buf.len() {
                                        continue;
                                    }
                                    let e = s.saturating_add(SECTOR_SIZE).min(buf.len());
                                    if let Some(b) = base
                                        && s < b.len()
                                    {
                                        let be = e.min(b.len());
                                        let copy_len = be - s;
                                        buf[s..s + copy_len].copy_from_slice(&b[s..be]);
                                        if copy_len < e - s {
                                            buf[s + copy_len..e].fill(0);
                                        }
                                    } else {
                                        buf[s..e].fill(0);
                                    }
                                }
                            }
                            buf
                        } else {
                            Vec::new()
                        }
                    } else {
                        Vec::new()
                    };
                    self.durable_files.insert(p.clone(), payload.clone());
                    self.durable_path_inodes.insert(p.clone(), ino);
                    if payload.is_empty() {
                        self.durable_inodes.entry(ino).or_default();
                    } else {
                        self.durable_inodes.insert(ino, payload);
                    }
                    if let Some(&t) = self.times.get(&p) {
                        self.durable_times.insert(p.clone(), t);
                    }
                    if let Some(cf) = self.cache_files.get_mut(&p) {
                        cf.created_unfsynced = false;
                        cf.replaced_durable = false;
                        if was_replaced_durable
                            && self.disk_faults.persistence_profile
                                == PersistenceProfile::Ext4Ordered
                        {
                            cf.dirty_sectors
                                .retain(|s| cf.phantom_lost_sectors.contains(s));
                            cf.size_dirty = !cf.phantom_lost_sectors.is_empty();
                        }
                    }
                    promoted_rename = true;
                } else if self.durable_files.contains_key(&p) {
                    self.durable_path_inodes.insert(p.clone(), ino);
                }
                // Cross-directory atomic rename: once `p` commits durably for `ino`, retire any
                // unlinked source dentry for `ino` in another directory so crash never duplicates it.
                if promoted_rename {
                    let stale_rename_srcs: Vec<String> = self
                        .durable_path_inodes
                        .iter()
                        .filter(|(other, o_ino)| {
                            other.as_str() != p
                                && **o_ino == ino
                                && self
                                    .cache_files
                                    .get(*other)
                                    .is_some_and(|ocf| ocf.unlinked_unfsynced)
                        })
                        .map(|(other, _)| other.clone())
                        .collect();
                    for src_p in stale_rename_srcs {
                        self.cache_files.remove(&src_p);
                        self.durable_files.remove(&src_p);
                        self.durable_path_inodes.remove(&src_p);
                        self.durable_times.remove(&src_p);
                        self.inodes.remove(&src_p);
                        self.times.remove(&src_p);
                    }
                }
            }
        }

        let unlinked: Vec<String> = self
            .cache_files
            .iter()
            .filter(|(p, cf)| cf.unlinked_unfsynced && Self::parent_dir(p) == dir)
            .map(|(p, _)| p.clone())
            .collect();
        for p in unlinked {
            self.cache_files.remove(&p);
            self.durable_files.remove(&p);
            self.durable_path_inodes.remove(&p);
            self.durable_times.remove(&p);
            if let Some(removed_ino) = self.inodes.remove(&p)
                && !self.inodes.values().any(|&i| i == removed_ino)
            {
                self.durable_inodes.remove(&removed_ino);
                self.corrupted_sectors
                    .retain(|&(c_ino, _), _| c_ino != removed_ino);
                self.volatile_healed_sectors
                    .retain(|&(c_ino, _)| c_ino != removed_ino);
            }
            self.times.remove(&p);
        }
        if let Some(&t) = self.times.get(&dir) {
            self.durable_times.insert(dir.clone(), t);
        }
        self.record_op(PersistenceOp::SyncDir { path: dir });
        Ok(())
    }

    /// Simulate an abrupt power-loss crash.
    ///
    /// Drops volatile `page_cache` writes, deterministically injects 512-byte sector torn writes
    /// for in-flight dirty sectors using `disk_rng`, and remounts `page_cache` from `durable_disk`.
    pub fn crash_power_loss(
        &mut self,
        disk_rng: &mut DetRng,
        cfg: &DiskFaultConfig,
    ) -> CrashDiskReport {
        let mut report = CrashDiskReport::default();

        let mut inode_torn_decisions: BTreeMap<u64, BTreeMap<usize, bool>> = BTreeMap::new();
        let mut inode_corrupt_decisions: BTreeMap<(u64, usize), Option<(usize, u8)>> =
            BTreeMap::new();
        let mut inode_counted: BTreeSet<u64> = BTreeSet::new();

        let mut live_paths: Vec<String> = self
            .cache_files
            .iter()
            .filter(|(_, cf)| !cf.unlinked_unfsynced)
            .map(|(p, _)| p.clone())
            .collect();
        // XfsReorder evaluates files in a deterministic PRNG-shuffled order to model cross-file reordering.
        if cfg.persistence_profile == PersistenceProfile::XfsReorder && live_paths.len() > 1 {
            for i in (1..live_paths.len()).rev() {
                let j = disk_rng.gen_range_u64(0, i as u64) as usize;
                live_paths.swap(i, j);
            }
        }
        let effective_torn_ppm = match cfg.persistence_profile {
            PersistenceProfile::XfsReorder if cfg.torn_write_prob_ppm == 0 => 500_000,
            _ => cfg.torn_write_prob_ppm,
        };
        let mut inode_size_dirty_persist: BTreeMap<u64, bool> = BTreeMap::new();

        for path in &live_paths {
            let cf = &self.cache_files[path];
            if cfg.require_parent_dir_sync && !cf.dir_entry_synced {
                if !cf.replaced_durable {
                    self.durable_files.remove(path);
                    self.durable_path_inodes.remove(path);
                }
                report.files_dropped += 1;
                report.dirty_sectors_lost += cf.dirty_sectors.len();
                continue;
            }
            if cf.created_unfsynced
                && cfg.drop_unfsynced_creates
                && !self.durable_files.contains_key(path)
            {
                // XfsReorder allows un-fsynced file creates to reorder ahead of other writes.
                let xfs_reordered_create = cfg.persistence_profile
                    == PersistenceProfile::XfsReorder
                    && disk_rng.chance_ppm(effective_torn_ppm);
                if !xfs_reordered_create {
                    report.files_dropped += 1;
                    report.dirty_sectors_lost += cf.dirty_sectors.len();
                    continue;
                }
                self.durable_files.entry(path.clone()).or_default();
                if let Some(&ino) = self.inodes.get(path) {
                    self.durable_path_inodes.insert(path.clone(), ino);
                }
            }
            if cf.phantom_discarded {
                report.phantom_writes_dropped += 1;
            }
            // Prevent cross-inode Frankenfile splicing when `path` was replaced by an un-synced inode.
            if let (Some(&dur_ino), Some(&cur_ino)) =
                (self.durable_path_inodes.get(path), self.inodes.get(path))
                && dur_ino != cur_ino
            {
                report.dirty_sectors_lost += cf.dirty_sectors.len();
                continue;
            }
            if cf.created_unfsynced
                && self.durable_files.contains_key(path)
                && let Some(&cur_ino) = self.inodes.get(path)
                && !self.durable_inodes.contains_key(&cur_ino)
            {
                report.dirty_sectors_lost += cf.dirty_sectors.len();
                continue;
            }
            // Prevent impossible rename-duplicate crash images: if `path` came from an un-synced
            // rename of a durable source that still survives in `durable_files`, do not materialize it.
            let unsynced_rename_from_durable = !cf.dir_entry_synced
                && !self.durable_files.contains_key(path)
                && self.inodes.get(path).is_some_and(|&cur_ino| {
                    self.durable_path_inodes.iter().any(|(other, &dur_ino)| {
                        other != path
                            && dur_ino == cur_ino
                            && self.durable_files.contains_key(other)
                            && (self
                                .cache_files
                                .get(other)
                                .is_none_or(|o| o.unlinked_unfsynced)
                                || self.inodes.get(other) != Some(&cur_ino))
                    })
                });
            if unsynced_rename_from_durable {
                report.dirty_sectors_lost += cf.dirty_sectors.len();
                continue;
            }

            let orig_durable_len = self.durable_files.get(path).map_or(0, Vec::len);
            let mut durable_mutated = false;
            // Under Ext4Writeback, metadata/size growth can persist before appended data blocks,
            // leaving zero-filled tail extents on crash without fsync.
            if cfg.persistence_profile == PersistenceProfile::Ext4Writeback
                && cf.size_dirty
                && cf.data.len() > orig_durable_len
            {
                let durable = self.durable_files.entry(path.clone()).or_default();
                durable.resize(cf.data.len(), 0u8);
                durable_mutated = true;
            }
            // Model un-fsynced `size_dirty` metadata updates keyed by inode so hard-link peers
            // never diverge in file size on crash.
            let size_ino = self.inodes.get(path).copied().unwrap_or(0);
            let should_persist_size = if cf.size_dirty
                && effective_torn_ppm > 0
                && self
                    .durable_files
                    .get(path)
                    .is_some_and(|d| cf.data.len() != d.len())
            {
                if size_ino != 0 {
                    *inode_size_dirty_persist
                        .entry(size_ino)
                        .or_insert_with(|| disk_rng.chance_ppm(effective_torn_ppm))
                } else {
                    disk_rng.chance_ppm(effective_torn_ppm)
                }
            } else {
                false
            };
            if should_persist_size && let Some(durable) = self.durable_files.get_mut(path) {
                if cf.data.len() < durable.len() {
                    durable.truncate(cf.data.len());
                    durable_mutated = true;
                } else if cf.dirty_sectors.is_empty()
                    && cfg.persistence_profile != PersistenceProfile::Ext4Ordered
                {
                    durable.resize(cf.data.len(), 0);
                    durable_mutated = true;
                }
            }
            if durable_mutated
                && let Some(&ino) = self.inodes.get(path)
                && let Some(durable) = self.durable_files.get(path)
            {
                self.durable_inodes.insert(ino, durable.clone());
                durable_mutated = false;
            }
            if cf.dirty_sectors.is_empty() {
                if cfg.persistence_profile == PersistenceProfile::Ext4Writeback
                    && cf.size_dirty
                    && cf.data.len() > orig_durable_len
                {
                    let first_new_sec = orig_durable_len / SECTOR_SIZE;
                    let last_new_sec = (cf.data.len() - 1) / SECTOR_SIZE;
                    report.zero_filled_append_sectors +=
                        last_new_sec.saturating_sub(first_new_sec) + 1;
                }
                continue;
            }
            let ino = self.inodes.get(path).copied().unwrap_or(0);
            let first_for_inode = ino == 0 || inode_counted.insert(ino);
            if effective_torn_ppm == 0 && cfg.crash_corrupt_prob_ppm == 0 {
                if first_for_inode {
                    report.dirty_sectors_lost += cf.dirty_sectors.len();
                    if cfg.persistence_profile == PersistenceProfile::Ext4Writeback
                        && cf.size_dirty
                        && cf.data.len() > orig_durable_len
                    {
                        let first_new_sec = orig_durable_len / SECTOR_SIZE;
                        let last_new_sec = (cf.data.len() - 1) / SECTOR_SIZE;
                        report.zero_filled_append_sectors +=
                            last_new_sec.saturating_sub(first_new_sec) + 1;
                    }
                }
                continue;
            }
            let mut sectors: Vec<usize> = cf.dirty_sectors.iter().copied().collect();
            if cfg.persistence_profile == PersistenceProfile::XfsReorder && sectors.len() > 1 {
                for i in (1..sectors.len()).rev() {
                    let j = disk_rng.gen_range_u64(0, i as u64) as usize;
                    sectors.swap(i, j);
                }
            }
            let decisions = inode_torn_decisions.entry(ino).or_default();
            let mut ordered_append_stopped = false;
            for sec in sectors {
                let is_append_sec = sec * SECTOR_SIZE >= orig_durable_len;
                let persist = if cfg.persistence_profile == PersistenceProfile::Ext4Ordered
                    && is_append_sec
                    && ordered_append_stopped
                {
                    false
                } else if effective_torn_ppm > 0 {
                    *decisions
                        .entry(sec)
                        .or_insert_with(|| disk_rng.chance_ppm(effective_torn_ppm))
                } else {
                    false
                };
                if !persist
                    && cfg.persistence_profile == PersistenceProfile::Ext4Ordered
                    && is_append_sec
                {
                    // Ext4Ordered flushes data blocks contiguously before committing size growth.
                    ordered_append_stopped = true;
                }
                if persist {
                    durable_mutated = true;
                    let durable = self.durable_files.entry(path.clone()).or_default();
                    let start = sec * SECTOR_SIZE;
                    let end = (start + SECTOR_SIZE).min(cf.data.len());
                    if end > durable.len() {
                        durable.resize(end, 0);
                    }
                    if start < end {
                        durable[start..end].copy_from_slice(&cf.data[start..end]);
                        if self.volatile_healed_sectors.contains(&(ino, sec)) {
                            self.corrupted_sectors.remove(&(ino, sec));
                        }
                        if cfg.crash_corrupt_prob_ppm > 0 {
                            let sec_len = end - start;
                            let flip =
                                *inode_corrupt_decisions
                                    .entry((ino, sec))
                                    .or_insert_with(|| {
                                        if disk_rng.chance_ppm(cfg.crash_corrupt_prob_ppm) {
                                            let byte_in_sec = disk_rng.gen_range_u64(
                                                0,
                                                (sec_len as u64).saturating_sub(1),
                                            )
                                                as usize;
                                            let bit_mask = 1u8 << ((disk_rng.next_u64() as u8) & 7);
                                            Some((byte_in_sec, bit_mask))
                                        } else {
                                            None
                                        }
                                    });
                            if let Some((byte_in_sec, bit_mask)) = flip {
                                durable[start + (byte_in_sec % sec_len)] ^= bit_mask;
                                if first_for_inode {
                                    report.corrupted_sectors += 1;
                                }
                            }
                        }
                    }
                    if first_for_inode {
                        report.torn_sectors_persisted += 1;
                    }
                } else {
                    if cfg.persistence_profile == PersistenceProfile::Ext4Writeback
                        && is_append_sec
                        && first_for_inode
                    {
                        report.zero_filled_append_sectors += 1;
                    }
                    if cfg.crash_corrupt_prob_ppm > 0
                        && let Some(durable) = self.durable_files.get_mut(path)
                    {
                        let start = sec * SECTOR_SIZE;
                        let end = (start + SECTOR_SIZE).min(durable.len());
                        if start < end {
                            let sec_len = end - start;
                            let flip =
                                *inode_corrupt_decisions
                                    .entry((ino, sec))
                                    .or_insert_with(|| {
                                        if disk_rng.chance_ppm(cfg.crash_corrupt_prob_ppm) {
                                            let byte_in_sec = disk_rng.gen_range_u64(
                                                0,
                                                (sec_len as u64).saturating_sub(1),
                                            )
                                                as usize;
                                            let bit_mask = 1u8 << ((disk_rng.next_u64() as u8) & 7);
                                            Some((byte_in_sec, bit_mask))
                                        } else {
                                            None
                                        }
                                    });
                            if let Some((byte_in_sec, bit_mask)) = flip {
                                durable[start + (byte_in_sec % sec_len)] ^= bit_mask;
                                durable_mutated = true;
                                if first_for_inode {
                                    report.corrupted_sectors += 1;
                                }
                            }
                        }
                    }
                    if first_for_inode {
                        report.dirty_sectors_lost += 1;
                    }
                }
            }
            if durable_mutated
                && let Some(&ino) = self.inodes.get(path)
                && let Some(durable) = self.durable_files.get(path)
            {
                self.durable_inodes.insert(ino, durable.clone());
            }
        }

        self.pending_dirs.clear();
        self.pending_rmdirs.clear();
        self.pending_symlinks.clear();
        self.pending_unlink_symlinks.clear();
        self.pending_dir_renames.clear();
        self.volatile_healed_sectors.clear();
        self.persistence_log.clear();
        self.persistence_write_bytes.clear();
        self.persistence_write_bytes_total = 0;
        self.persistence_op_inodes.clear();
        self.persistence_discarded_ops.clear();

        let durable_dirs_snapshot = self.durable_dirs.clone();
        let has_durable_ancestors = |path: &str| -> bool {
            let mut cur = Self::parent_dir(path);
            loop {
                if !durable_dirs_snapshot.contains(cur) {
                    return false;
                }
                if cur == "/" {
                    return true;
                }
                cur = Self::parent_dir(cur);
            }
        };
        let orphan_dirs: Vec<String> = self
            .durable_dirs
            .iter()
            .filter(|d| d.as_str() != "/" && !has_durable_ancestors(d))
            .cloned()
            .collect();
        for d in orphan_dirs {
            self.durable_dirs.remove(&d);
        }
        let durable_dirs_after = self.durable_dirs.clone();
        self.durable_files.retain(|p, _| {
            let mut cur = Self::parent_dir(p);
            loop {
                if !durable_dirs_after.contains(cur) {
                    return false;
                }
                if cur == "/" {
                    return true;
                }
                cur = Self::parent_dir(cur);
            }
        });
        self.durable_symlinks.retain(|p, _| {
            let mut cur = Self::parent_dir(p);
            loop {
                if !durable_dirs_after.contains(cur) {
                    return false;
                }
                if cur == "/" {
                    return true;
                }
                cur = Self::parent_dir(cur);
            }
        });

        self.cache_files.clear();
        for (path, bytes) in &self.durable_files {
            self.cache_files.insert(
                path.clone(),
                CachedFile {
                    data: bytes.clone(),
                    dirty_sectors: BTreeSet::new(),
                    created_unfsynced: false,
                    dir_entry_synced: true,
                    unlinked_unfsynced: false,
                    size_dirty: false,
                    fsyncgate_discarded: false,
                    replaced_durable: false,
                    phantom_discarded: false,
                    fsyncgate_lost_sectors: BTreeSet::new(),
                    phantom_lost_sectors: BTreeSet::new(),
                },
            );
        }
        self.durable_path_inodes.retain(|p, _| {
            self.durable_files.contains_key(p)
                || self.durable_dirs.contains(p)
                || self.durable_symlinks.contains_key(p)
        });
        let missing_durable_inos: Vec<String> = self
            .durable_files
            .keys()
            .chain(self.durable_dirs.iter())
            .chain(self.durable_symlinks.keys())
            .filter(|p| !self.durable_path_inodes.contains_key(*p))
            .cloned()
            .collect();
        for p in missing_durable_inos {
            let ino = self.inodes.get(&p).copied().unwrap_or_else(|| {
                let next = self.next_ino;
                self.next_ino += 1;
                next
            });
            self.durable_path_inodes.insert(p, ino);
        }
        self.inodes = self.durable_path_inodes.clone();
        self.durable_times.retain(|p, _| {
            self.durable_files.contains_key(p)
                || self.durable_dirs.contains(p)
                || self.durable_symlinks.contains_key(p)
        });
        self.times.retain(|p, _| {
            self.durable_files.contains_key(p)
                || self.durable_dirs.contains(p)
                || self.durable_symlinks.contains_key(p)
        });
        // Roll back non-fsynced timestamps, including surviving fdatasync-only paths with no record.
        let surviving: Vec<String> = self.times.keys().cloned().collect();
        for p in surviving {
            let dt = self
                .durable_times
                .get(&p)
                .copied()
                .unwrap_or_else(|| VfsTimes::at(DET_VFS_EPOCH_NS));
            self.times.insert(p, dt);
        }
        // Reconcile surviving hard links sharing an inode against the authoritative durable inode
        // image (preserving synced inode data rather than letting a lexicographically earlier link
        // overwrite newer synced bytes).
        let surviving_inos: BTreeSet<u64> = self
            .durable_files
            .keys()
            .filter_map(|p| self.inodes.get(p).copied())
            .collect();
        self.durable_inodes
            .retain(|ino, _| surviving_inos.contains(ino));
        for (p, bytes) in &self.durable_files {
            if let Some(&ino) = self.inodes.get(p) {
                self.durable_inodes
                    .entry(ino)
                    .or_insert_with(|| bytes.clone());
            }
        }
        for (p, bytes) in &mut self.durable_files {
            if let Some(&ino) = self.inodes.get(p)
                && let Some(canonical) = self.durable_inodes.get(&ino)
                && bytes != canonical
            {
                *bytes = canonical.clone();
                if let Some(cf) = self.cache_files.get_mut(p) {
                    cf.data = canonical.clone();
                }
            }
        }
        self.orphan_inodes.clear();
        self.orphan_times.clear();
        self.open_inode_refs.clear();
        self.inode_errseq.clear();
        let live_ino_lens: BTreeMap<u64, usize> = self
            .durable_files
            .iter()
            .filter_map(|(p, bytes)| self.inodes.get(p).map(|&ino| (ino, bytes.len())))
            .collect();
        self.corrupted_sectors.retain(|&(ino, sec), _| {
            live_ino_lens
                .get(&ino)
                .is_some_and(|&len| sec * SECTOR_SIZE < len)
        });
        report
    }

    /// Total node-disk wipe (amnesia fault): clears all durable and volatile files, directories,
    /// symlinks, inodes, and persistence logs while preserving disk fault/latency/quota configuration
    /// and deterministic PRNG streams.
    pub fn wipe_disk(&mut self) {
        self.durable_files.clear();
        self.durable_dirs.clear();
        self.durable_dirs.insert("/".to_string());
        self.cache_files.clear();
        self.pending_dirs.clear();
        self.pending_rmdirs.clear();
        self.durable_symlinks.clear();
        self.pending_symlinks.clear();
        self.pending_unlink_symlinks.clear();
        self.times.clear();
        self.times
            .insert("/".to_string(), VfsTimes::at(DET_VFS_EPOCH_NS));
        self.durable_times.clear();
        self.inode_errseq.clear();
        self.durable_times
            .insert("/".to_string(), VfsTimes::at(DET_VFS_EPOCH_NS));
        self.fail_next_sync_eio = false;
        self.inodes.clear();
        self.inodes.insert("/".to_string(), 1);
        self.durable_path_inodes.clear();
        self.durable_path_inodes.insert("/".to_string(), 1);
        self.durable_inodes.clear();
        self.next_ino = 2;
        self.orphan_inodes.clear();
        self.orphan_times.clear();
        self.open_inode_refs.clear();
        self.corrupted_sectors.clear();
        self.volatile_healed_sectors.clear();
        self.pending_dir_renames.clear();
        self.persistence_log.clear();
        self.persistence_write_bytes.clear();
        self.persistence_write_bytes_total = 0;
        self.persistence_op_inodes.clear();
        self.persistence_discarded_ops.clear();
    }

    /// Offline Pathfinder crash-image enumerator.
    ///
    /// Deterministically materializes up to `max_images` distinct post-crash [`DetVfs`] images
    /// from the current dirty page cache and durable disk state, deduplicated by [`Self::merkle_root`]:
    /// 1. `clean_power_loss`: drops all unfsynced sectors cleanly.
    /// 2. `alice_strict_dir_sync`: enforces ext4/ALICE parent-directory `fsync` rules.
    /// 3. `torn_512b_prefix_50pct`: 50% per-sector torn writes with strict parent-dir sync.
    /// 4. `reordered_partial_flush`: flushes alternating dirty sectors (out-of-order controller writeback).
    /// 5. `stochastic_cut_<n>`: additional deterministic PRNG-driven torn-write & prefix cuts.
    ///
    /// Callers can boot recovery on each returned [`CrashCutImage::vfs`] and invoke
    /// `enumerate_crash_images` a second time to test **Double-Crash (`crash-during-recovery`)**.
    pub fn enumerate_crash_images(&self, max_images: usize, seed: Seed64) -> Vec<CrashCutImage> {
        if max_images == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut seen: BTreeSet<PageHash> = BTreeSet::new();

        fn push_if_unique(
            out: &mut Vec<CrashCutImage>,
            seen: &mut BTreeSet<PageHash>,
            label: String,
            vfs: DetVfs,
            report: CrashDiskReport,
        ) {
            let root = vfs.merkle_root();
            if seen.insert(root) {
                out.push(CrashCutImage {
                    label,
                    vfs,
                    merkle_root: root,
                    report,
                });
            }
        }

        let clean_profile =
            if self.disk_faults.persistence_profile == PersistenceProfile::XfsReorder {
                PersistenceProfile::StrictPosix
            } else {
                self.disk_faults.persistence_profile
            };
        // 1. Clean power loss (all unfsynced dirty sectors rolled back)
        {
            let mut v = self.clone();
            let mut rng = seed.derive_disk_rng(NodeId(0));
            let rep = v.crash_power_loss(
                &mut rng,
                &DiskFaultConfig {
                    torn_write_prob_ppm: 0,
                    drop_unfsynced_creates: true,
                    require_parent_dir_sync: false,
                    persistence_profile: clean_profile,
                    ..Default::default()
                },
            );
            push_if_unique(&mut out, &mut seen, "clean_power_loss".to_string(), v, rep);
        }
        if out.len() >= max_images {
            return out;
        }

        // 2. ALICE / ext4 strict parent-directory sync power loss
        {
            let mut v = self.clone();
            let mut rng = seed.derive_disk_rng(NodeId(1));
            let rep = v.crash_power_loss(
                &mut rng,
                &DiskFaultConfig {
                    torn_write_prob_ppm: 0,
                    drop_unfsynced_creates: true,
                    require_parent_dir_sync: true,
                    ..Default::default()
                },
            );
            push_if_unique(
                &mut out,
                &mut seen,
                "alice_strict_dir_sync".to_string(),
                v,
                rep,
            );
        }
        if out.len() >= max_images {
            return out;
        }

        // 3. 50% torn 512-byte sector persistence under strict parent-dir sync
        {
            let mut v = self.clone();
            let mut rng = seed.derive_disk_rng(NodeId(2));
            let rep = v.crash_power_loss(
                &mut rng,
                &DiskFaultConfig {
                    torn_write_prob_ppm: 500_000,
                    drop_unfsynced_creates: true,
                    require_parent_dir_sync: true,
                    ..self.disk_faults
                },
            );
            push_if_unique(
                &mut out,
                &mut seen,
                "torn_512b_prefix_50pct".to_string(),
                v,
                rep,
            );
        }
        if out.len() >= max_images {
            return out;
        }

        // 4. Out-of-order storage controller partial flush (persists odd dirty sectors only;
        // skipped under Ext4Ordered where journaled data ordering prevents out-of-order append holes).
        if self.disk_faults.persistence_profile != PersistenceProfile::Ext4Ordered {
            let mut v = self.clone();
            let mut rep = CrashDiskReport::default();
            for (path, cf) in &self.cache_files {
                if cf.unlinked_unfsynced || cf.dirty_sectors.is_empty() {
                    continue;
                }
                // Respect directory-entry durability: do not materialize unsynced creates/renames
                // directly into durable_files bypassing parent sync_dir.
                let has_durable_entry = cf.dir_entry_synced
                    || (v.durable_files.contains_key(path) && !cf.replaced_durable);
                if !has_durable_entry {
                    continue;
                }
                let durable = v.durable_files.entry(path.clone()).or_default();
                for &sec in &cf.dirty_sectors {
                    if sec % 2 == 1 {
                        let start = sec * SECTOR_SIZE;
                        let end = (start + SECTOR_SIZE).min(cf.data.len());
                        if end > durable.len() {
                            durable.resize(end, 0);
                        }
                        if start < end {
                            durable[start..end].copy_from_slice(&cf.data[start..end]);
                        }
                        rep.torn_sectors_persisted += 1;
                    } else {
                        rep.dirty_sectors_lost += 1;
                    }
                }
                if let Some(&ino) = self.inodes.get(path) {
                    v.durable_inodes.insert(ino, durable.clone());
                    v.durable_path_inodes.entry(path.clone()).or_insert(ino);
                }
            }
            let mut rng = seed.derive_disk_rng(NodeId(3));
            let clean_rep = v.crash_power_loss(
                &mut rng,
                &DiskFaultConfig {
                    torn_write_prob_ppm: 0,
                    drop_unfsynced_creates: true,
                    require_parent_dir_sync: false,
                    persistence_profile: self.disk_faults.persistence_profile,
                    ..Default::default()
                },
            );
            rep.files_dropped = clean_rep.files_dropped;
            push_if_unique(
                &mut out,
                &mut seen,
                "reordered_partial_flush".to_string(),
                v,
                rep,
            );
        }

        // 4b. Persistence-log prefix cuts using per-path causal barriers and operation-time bytes.
        if !self.persistence_log.is_empty() && out.len() < max_images {
            let mut unsynced_indices: Vec<usize> = Vec::new();
            // Track `(from_parent_synced, to_parent_synced)` for cross-directory renames so a
            // rename is only considered durable once both parent directories have been synced.
            let mut rename_parent_sync: BTreeMap<usize, (bool, bool)> = BTreeMap::new();
            for (idx, op) in self.persistence_log.iter().enumerate() {
                if self.persistence_discarded_ops.contains(&idx) {
                    continue;
                }
                match op {
                    PersistenceOp::SyncFile { path } => {
                        let sync_ino = self.persistence_op_inodes.get(&idx).copied();
                        unsynced_indices.retain(|&i| {
                            !matches!(
                                &self.persistence_log[i],
                                PersistenceOp::Write { path: p, .. }
                                    | PersistenceOp::SetSize { path: p, .. }
                                    if match (sync_ino, self.persistence_op_inodes.get(&i).copied()) {
                                        (Some(a), Some(b)) => a == b,
                                        _ => p == path,
                                    }
                            )
                        });
                    }
                    PersistenceOp::SyncDir { path: dir } => {
                        unsynced_indices.retain(|&i| match &self.persistence_log[i] {
                            PersistenceOp::Create { path: p }
                            | PersistenceOp::Unlink { path: p }
                            | PersistenceOp::Symlink { link_path: p, .. }
                            | PersistenceOp::Link { new_path: p, .. } => Self::parent_dir(p) != dir,
                            PersistenceOp::Mkdir { path: p } | PersistenceOp::Rmdir { path: p } => {
                                p != dir && Self::parent_dir(p) != dir
                            }
                            PersistenceOp::Rename { from, to } => {
                                let state = rename_parent_sync.entry(i).or_insert((false, false));
                                if Self::parent_dir(from) == dir {
                                    state.0 = true;
                                }
                                if Self::parent_dir(to) == dir {
                                    state.1 = true;
                                }
                                !(state.0 && state.1)
                            }
                            _ => true,
                        });
                    }
                    _ => unsynced_indices.push(idx),
                }
            }
            for prefix_len in 1..=unsynced_indices.len() {
                if out.len() >= max_images {
                    break;
                }
                let mut v = self.clone();
                let mut rep = CrashDiskReport::default();
                for &op_idx in &unsynced_indices[..prefix_len] {
                    match &self.persistence_log[op_idx] {
                        PersistenceOp::Write { path, offset, len } => {
                            // Do not materialize an uncreated/unlinked directory entry or splice
                            // bytes across a replaced durable inode whose replacement hasn't replayed.
                            let inode_mismatch = matches!(
                                (v.durable_path_inodes.get(path), self.inodes.get(path)),
                                (Some(&dur_ino), Some(&live_ino)) if dur_ino != live_ino
                            );
                            if inode_mismatch || !v.durable_files.contains_key(path) {
                                continue;
                            }
                            let start = *offset as usize;
                            let mut updated: Option<Vec<u8>> = None;
                            if let Some(payload) = self.persistence_write_bytes.get(&op_idx) {
                                if let Some(durable) = v.durable_files.get_mut(path) {
                                    let end = start.saturating_add(payload.len());
                                    if end > durable.len() {
                                        durable.resize(end, 0);
                                    }
                                    if !payload.is_empty() {
                                        durable[start..end].copy_from_slice(payload);
                                        rep.torn_sectors_persisted +=
                                            payload.len().div_ceil(SECTOR_SIZE);
                                    }
                                    updated = Some(durable.clone());
                                }
                            } else if let Some(cf) = self.cache_files.get(path)
                                && !cf.unlinked_unfsynced
                                && let Some(durable) = v.durable_files.get_mut(path)
                            {
                                let s = start.min(cf.data.len());
                                let end = s.saturating_add(*len).min(cf.data.len());
                                if end > durable.len() {
                                    durable.resize(end, 0);
                                }
                                if s < end {
                                    durable[s..end].copy_from_slice(&cf.data[s..end]);
                                    rep.torn_sectors_persisted += (end - s).div_ceil(SECTOR_SIZE);
                                }
                                updated = Some(durable.clone());
                            }
                            if let Some(new_bytes) = updated
                                && let Some(ino) = v
                                    .durable_path_inodes
                                    .get(path)
                                    .copied()
                                    .or_else(|| self.inodes.get(path).copied())
                            {
                                v.durable_inodes.insert(ino, new_bytes.clone());
                                v.durable_path_inodes.entry(path.clone()).or_insert(ino);
                                let peers: Vec<String> = v
                                    .durable_path_inodes
                                    .iter()
                                    .filter(|(p, i)| **i == ino && *p != path)
                                    .map(|(p, _)| p.clone())
                                    .collect();
                                for peer in peers {
                                    if let Some(pb) = v.durable_files.get_mut(&peer) {
                                        *pb = new_bytes.clone();
                                    }
                                }
                            }
                        }
                        PersistenceOp::SetSize { path, new_size } => {
                            let inode_mismatch = matches!(
                                (v.durable_path_inodes.get(path), self.inodes.get(path)),
                                (Some(&dur_ino), Some(&live_ino)) if dur_ino != live_ino
                            );
                            if !inode_mismatch && let Some(durable) = v.durable_files.get_mut(path)
                            {
                                let target = usize::try_from(*new_size).unwrap_or(durable.len());
                                durable.resize(target, 0);
                                let resized = durable.clone();
                                if let Some(&ino) = v.durable_path_inodes.get(path) {
                                    v.durable_inodes.insert(ino, resized.clone());
                                    let peers: Vec<String> = v
                                        .durable_path_inodes
                                        .iter()
                                        .filter(|(p, i)| **i == ino && *p != path)
                                        .map(|(p, _)| p.clone())
                                        .collect();
                                    for peer in peers {
                                        if let Some(pb) = v.durable_files.get_mut(&peer) {
                                            *pb = resized.clone();
                                        }
                                    }
                                }
                            }
                        }
                        PersistenceOp::Create { path } => {
                            v.durable_files.entry(path.clone()).or_default();
                            if let Some(&ino) = self.inodes.get(path) {
                                v.durable_path_inodes.insert(path.clone(), ino);
                            }
                        }
                        PersistenceOp::Mkdir { path } => {
                            v.durable_dirs.insert(path.clone());
                            if let Some(&ino) = self.inodes.get(path) {
                                v.durable_path_inodes.insert(path.clone(), ino);
                            }
                        }
                        PersistenceOp::Unlink { path } => {
                            v.durable_files.remove(path);
                            v.durable_symlinks.remove(path);
                            v.durable_path_inodes.remove(path);
                        }
                        PersistenceOp::Rmdir { path } => {
                            v.durable_dirs.remove(path);
                            v.durable_path_inodes.remove(path);
                        }
                        PersistenceOp::Rename { from, to } => {
                            if v.durable_dirs.remove(from) {
                                v.durable_dirs.insert(to.clone());
                                let prefix = format!("{from}/");
                                let sub_dirs: Vec<String> = v
                                    .durable_dirs
                                    .iter()
                                    .filter(|p| p.starts_with(&prefix))
                                    .cloned()
                                    .collect();
                                for sd in sub_dirs {
                                    v.durable_dirs.remove(&sd);
                                    v.durable_dirs.insert(format!("{to}{}", &sd[from.len()..]));
                                }
                                let sub_files: Vec<String> = v
                                    .durable_files
                                    .keys()
                                    .filter(|p| p.starts_with(&prefix))
                                    .cloned()
                                    .collect();
                                for sf in sub_files {
                                    if let Some(data) = v.durable_files.remove(&sf) {
                                        v.durable_files
                                            .insert(format!("{to}{}", &sf[from.len()..]), data);
                                    }
                                }
                                let sub_syms: Vec<String> = v
                                    .durable_symlinks
                                    .keys()
                                    .filter(|p| p.starts_with(&prefix))
                                    .cloned()
                                    .collect();
                                for ss in sub_syms {
                                    if let Some(tgt) = v.durable_symlinks.remove(&ss) {
                                        v.durable_symlinks
                                            .insert(format!("{to}{}", &ss[from.len()..]), tgt);
                                    }
                                }
                                let sub_inos: Vec<String> = v
                                    .durable_path_inodes
                                    .keys()
                                    .filter(|p| p.starts_with(&prefix))
                                    .cloned()
                                    .collect();
                                for si in sub_inos {
                                    if let Some(ino) = v.durable_path_inodes.remove(&si) {
                                        v.durable_path_inodes
                                            .insert(format!("{to}{}", &si[from.len()..]), ino);
                                    }
                                }
                            } else if let Some(data) = v.durable_files.remove(from) {
                                v.durable_symlinks.remove(to);
                                v.durable_files.insert(to.clone(), data);
                            } else if let Some(tgt) = v.durable_symlinks.remove(from) {
                                v.durable_files.remove(to);
                                v.durable_symlinks.insert(to.clone(), tgt);
                            } else if !v.durable_files.contains_key(to)
                                && let Some(&ino) = self.inodes.get(to)
                                && let Some(data) = v.durable_inodes.get(&ino).cloned()
                            {
                                v.durable_symlinks.remove(to);
                                v.durable_files.insert(to.clone(), data);
                                v.durable_path_inodes.insert(to.clone(), ino);
                            }
                            if let Some(ino) = v.durable_path_inodes.remove(from) {
                                v.durable_path_inodes.insert(to.clone(), ino);
                            }
                        }
                        PersistenceOp::Link { existing, new_path } => {
                            if let Some(data) = v.durable_files.get(existing).cloned() {
                                v.durable_files.insert(new_path.clone(), data);
                                if let Some(&ino) = v.durable_path_inodes.get(existing) {
                                    v.durable_path_inodes.insert(new_path.clone(), ino);
                                }
                            }
                        }
                        PersistenceOp::Symlink { target, link_path } => {
                            v.durable_symlinks.insert(link_path.clone(), target.clone());
                            if let Some(&ino) = self.inodes.get(link_path) {
                                v.durable_path_inodes
                                    .entry(link_path.clone())
                                    .or_insert(ino);
                            }
                        }
                        PersistenceOp::SyncFile { .. } | PersistenceOp::SyncDir { .. } => {}
                    }
                }
                let mut rng = seed.derive_disk_rng(NodeId(100 + prefix_len as u32));
                let clean_rep = v.crash_power_loss(
                    &mut rng,
                    &DiskFaultConfig {
                        torn_write_prob_ppm: 0,
                        drop_unfsynced_creates: true,
                        require_parent_dir_sync: false,
                        ..Default::default()
                    },
                );
                rep.files_dropped = clean_rep.files_dropped;
                rep.dirty_sectors_lost = clean_rep.dirty_sectors_lost;
                push_if_unique(
                    &mut out,
                    &mut seen,
                    format!("persistence_log_prefix_{prefix_len}"),
                    v,
                    rep,
                );
            }
        }

        // 5. Additional deterministic stochastic cuts up to max_images
        let mut attempt = 0u32;
        let max_attempts = (max_images as u32).saturating_mul(6).max(16);
        while out.len() < max_images && attempt < max_attempts {
            attempt += 1;
            let mut v = self.clone();
            let mut rng = seed.derive_disk_rng(NodeId(100 + attempt));
            let prob = match attempt % 4 {
                0 => 250_000,
                1 => 500_000,
                2 => 750_000,
                _ => 900_000,
            };
            let rep = v.crash_power_loss(
                &mut rng,
                &DiskFaultConfig {
                    torn_write_prob_ppm: prob,
                    drop_unfsynced_creates: true,
                    require_parent_dir_sync: attempt.is_multiple_of(2),
                    ..Default::default()
                },
            );
            push_if_unique(
                &mut out,
                &mut seen,
                format!("stochastic_cut_{attempt}"),
                v,
                rep,
            );
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use detwasm_types::{NodeId, Seed64};

    #[test]
    fn fsynced_wal_survives_crash_while_unfsynced_is_lost_or_torn_deterministically() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/wal.log", true, false, true).unwrap();
        let rec_a = vec![b'A'; 1024];
        vfs.write_at("/wal.log", 0, &rec_a).unwrap();
        vfs.sync_file("/wal.log").unwrap();

        let snap_after_sync = vfs.snapshot();

        let rec_b = vec![b'B'; 2048];
        vfs.write_at("/wal.log", 1024, &rec_b).unwrap();

        let mut rng_clean = Seed64(42).derive_disk_rng(NodeId(0));
        let mut vfs_clean = vfs.clone();
        let rep_clean = vfs_clean.crash_power_loss(
            &mut rng_clean,
            &DiskFaultConfig {
                torn_write_prob_ppm: 0,
                drop_unfsynced_creates: true,
                require_parent_dir_sync: false,
                ..Default::default()
            },
        );
        assert_eq!(rep_clean.dirty_sectors_lost, 4);
        assert_eq!(rep_clean.torn_sectors_persisted, 0);
        assert_eq!(vfs_clean.read_at("/wal.log", 0, 4096).unwrap(), rec_a);

        let mut rng1 = Seed64(42).derive_disk_rng(NodeId(0));
        let mut rng2 = Seed64(42).derive_disk_rng(NodeId(0));
        let mut vfs1 = vfs.clone();
        let mut vfs2 = vfs.clone();
        let r1 = vfs1.crash_power_loss(&mut rng1, &DiskFaultConfig::default());
        let r2 = vfs2.crash_power_loss(&mut rng2, &DiskFaultConfig::default());
        assert_eq!(r1, r2);
        assert_eq!(vfs1.merkle_root(), vfs2.merkle_root());
        assert_eq!(vfs1.read_at("/wal.log", 0, 1024).unwrap(), rec_a);

        vfs1.restore(&snap_after_sync);
        assert_eq!(vfs1.read_at("/wal.log", 0, 4096).unwrap(), rec_a);
    }

    #[test]
    fn alice_parent_dir_sync_enospc_and_eio_errseq_semantics() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/new_wal.log", true, false, true).unwrap();
        vfs.write_at("/new_wal.log", 0, b"committed-data").unwrap();
        vfs.sync_file("/new_wal.log").unwrap();

        let strict_cfg = DiskFaultConfig {
            torn_write_prob_ppm: 0,
            drop_unfsynced_creates: true,
            require_parent_dir_sync: true,
            ..Default::default()
        };
        let mut vfs_unsynced_dir = vfs.clone();
        let mut rng = Seed64(7).derive_disk_rng(NodeId(0));
        let rep = vfs_unsynced_dir.crash_power_loss(&mut rng, &strict_cfg);
        assert_eq!(rep.files_dropped, 1);
        assert_eq!(
            vfs_unsynced_dir.stat("/new_wal.log"),
            Err(VfsError::NotFound)
        );

        vfs.sync_dir("/").unwrap();
        let mut rng2 = Seed64(7).derive_disk_rng(NodeId(0));
        let rep2 = vfs.crash_power_loss(&mut rng2, &strict_cfg);
        assert_eq!(rep2.files_dropped, 0);
        assert_eq!(
            vfs.read_at("/new_wal.log", 0, 64).unwrap(),
            b"committed-data"
        );

        vfs.set_max_disk_bytes(Some(32));
        assert_eq!(
            vfs.write_at("/new_wal.log", 0, &[b'X'; 64]),
            Err(VfsError::NoSpace)
        );
        vfs.set_max_disk_bytes(None);

        vfs.write_at("/new_wal.log", 0, b"after-eio-data").unwrap();
        vfs.inject_next_sync_eio();
        assert_eq!(vfs.sync_file("/new_wal.log"), Err(VfsError::Io));
        let mut rng3 = Seed64(7).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(&mut rng3, &strict_cfg);
        assert_eq!(
            vfs.read_at("/new_wal.log", 0, 64).unwrap(),
            b"committed-data"
        );
    }

    #[test]
    fn symlinks_timestamps_and_loop_detection_are_deterministic() {
        let mut vfs = DetVfs::new();
        vfs.set_clock_ns(DET_VFS_EPOCH_NS + 1_000);
        vfs.mkdir("/sub").unwrap();
        vfs.open_file("/sub/target.txt", true, true, false).unwrap();
        vfs.write_at("/sub/target.txt", 0, b"hello-symlink")
            .unwrap();
        vfs.sync_file("/sub/target.txt").unwrap();

        // Explicit set_times persists across stat() calls and affects merkle_root.
        let h_before = vfs.merkle_root();
        vfs.set_clock_ns(DET_VFS_EPOCH_NS + 5_000);
        vfs.set_times(
            "/sub/target.txt",
            Some(DET_VFS_EPOCH_NS + 2_000),
            Some(DET_VFS_EPOCH_NS + 3_000),
            true,
        )
        .unwrap();
        assert_ne!(h_before, vfs.merkle_root());
        let st = vfs.stat("/sub/target.txt").unwrap();
        assert_eq!(st.atime_ns, DET_VFS_EPOCH_NS + 2_000);
        assert_eq!(st.mtime_ns, DET_VFS_EPOCH_NS + 3_000);
        assert_eq!(st.ctime_ns, DET_VFS_EPOCH_NS + 5_000);

        // Relative symlink + readlink + follow vs no-follow stat + read through symlink.
        vfs.symlink("sub/target.txt", "/link.txt").unwrap();
        assert_eq!(vfs.readlink("/link.txt").unwrap(), "sub/target.txt");
        assert_eq!(
            vfs.stat_with_follow("/link.txt", false).unwrap().file_type,
            VfsFileType::SymbolicLink
        );
        assert_eq!(
            vfs.stat_with_follow("/link.txt", true).unwrap().file_type,
            VfsFileType::RegularFile
        );
        assert_eq!(vfs.read_at("/link.txt", 0, 64).unwrap(), b"hello-symlink");
        assert_eq!(
            vfs.open_file_with_follow("/link.txt", false, false, false, false),
            Err(VfsError::Loop)
        );

        // Symlink loop detection returns VfsError::Loop.
        vfs.symlink("/loop_b", "/loop_a").unwrap();
        vfs.symlink("/loop_a", "/loop_b").unwrap();
        assert_eq!(vfs.stat("/loop_a"), Err(VfsError::Loop));

        // Un-fsynced symlink vanishes on crash; synced symlink survives.
        vfs.sync_dir("/").unwrap();
        vfs.symlink("sub/target.txt", "/volatile_link").unwrap();
        let mut rng = Seed64(9).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(&mut rng, &DiskFaultConfig::default());
        assert_eq!(vfs.readlink("/link.txt").unwrap(), "sub/target.txt");
        assert_eq!(vfs.readlink("/volatile_link"), Err(VfsError::NotFound));
    }

    #[test]
    fn resolve_path_normalizes_and_blocks_sandbox_escape() {
        assert_eq!(DetVfs::resolve_path("/", "a/./b//c").unwrap(), "/a/b/c");
        assert_eq!(DetVfs::resolve_path("/a/b", "../c").unwrap(), "/a/c");
        assert_eq!(DetVfs::resolve_path("/", "").unwrap(), "/");
        // Traversing above root must fail with NotPermitted (sandbox escape guard).
        assert_eq!(
            DetVfs::resolve_path("/a", "../../etc/passwd"),
            Err(VfsError::NotPermitted)
        );
    }

    #[test]
    fn mkdir_rmdir_and_readdir_enforce_posix_invariants_in_sorted_order() {
        let mut vfs = DetVfs::new();
        vfs.mkdir("/data").unwrap();
        assert_eq!(vfs.mkdir("/data"), Err(VfsError::AlreadyExists));
        assert_eq!(vfs.mkdir("/missing/child"), Err(VfsError::NotFound));
        assert_eq!(vfs.rmdir("/"), Err(VfsError::NotPermitted));

        // Create files out of alphabetical order; readdir must return canonical BTree order.
        vfs.open_file("/data/z.txt", true, true, false).unwrap();
        vfs.open_file("/data/a.txt", true, true, false).unwrap();
        vfs.mkdir("/data/m_dir").unwrap();

        let entries = vfs.readdir("/data").unwrap();
        let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["a.txt", "m_dir", "z.txt"]);
        assert_eq!(entries[1].file_type, VfsFileType::Directory);

        // Non-empty directory cannot be removed.
        assert_eq!(vfs.rmdir("/data"), Err(VfsError::NotEmpty));
        vfs.unlink("/data/a.txt").unwrap();
        vfs.unlink("/data/z.txt").unwrap();
        vfs.rmdir("/data/m_dir").unwrap();
        vfs.rmdir("/data").unwrap();
        assert_eq!(vfs.stat("/data"), Err(VfsError::NotFound));
    }

    #[test]
    fn open_sparse_write_append_set_size_and_enospc_quota() {
        let mut vfs = DetVfs::new();
        assert_eq!(
            vfs.open_file("/absent.bin", false, false, false),
            Err(VfsError::NotFound)
        );
        vfs.open_file("/f.bin", true, true, false).unwrap();
        // O_EXCL rejects creating an existing file.
        assert_eq!(
            vfs.open_file("/f.bin", true, true, false),
            Err(VfsError::AlreadyExists)
        );

        // Sparse write at offset 4 zero-fills bytes 0..4.
        vfs.write_at("/f.bin", 4, b"hi").unwrap();
        assert_eq!(vfs.read_at("/f.bin", 0, 16).unwrap(), b"\0\0\0\0hi");

        // Append adds to end.
        vfs.append("/f.bin", b"!").unwrap();
        assert_eq!(vfs.read_at("/f.bin", 0, 16).unwrap(), b"\0\0\0\0hi!");

        // set_size truncates and extends with zeros.
        vfs.set_size("/f.bin", 2).unwrap();
        assert_eq!(vfs.read_at("/f.bin", 0, 16).unwrap(), b"\0\0");
        vfs.set_size("/f.bin", 5).unwrap();
        assert_eq!(vfs.stat("/f.bin").unwrap().size, 5);

        // set_size growing past quota fails with NoSpace and preserves size.
        vfs.set_max_disk_bytes(Some(10));
        assert_eq!(vfs.set_size("/f.bin", 100), Err(VfsError::NoSpace));
        assert_eq!(vfs.stat("/f.bin").unwrap().size, 5);
    }

    #[test]
    fn rename_files_and_directory_subtrees_and_reject_self_descendant() {
        let mut vfs = DetVfs::new();
        vfs.mkdir("/src").unwrap();
        vfs.mkdir("/src/nested").unwrap();
        vfs.open_file("/src/nested/k.txt", true, false, false)
            .unwrap();
        vfs.write_at("/src/nested/k.txt", 0, b"payload").unwrap();
        vfs.sync_file("/src/nested/k.txt").unwrap();

        // Moving a directory into its own descendant must be rejected.
        assert_eq!(
            vfs.rename("/src", "/src/nested/cycle"),
            Err(VfsError::InvalidArgument)
        );

        // Moving the directory relocates all nested files cleanly.
        vfs.rename("/src", "/dst").unwrap();
        assert_eq!(vfs.stat("/src"), Err(VfsError::NotFound));
        assert_eq!(vfs.read_at("/dst/nested/k.txt", 0, 32).unwrap(), b"payload");

        // Atomic file overwrite replaces destination contents.
        vfs.open_file("/dst/tmp", true, false, true).unwrap();
        vfs.write_at("/dst/tmp", 0, b"v2").unwrap();
        vfs.rename("/dst/tmp", "/dst/nested/k.txt").unwrap();
        assert_eq!(vfs.read_at("/dst/nested/k.txt", 0, 32).unwrap(), b"v2");
    }

    #[test]
    fn unlink_rejects_directories_and_sync_dir_merkle_changes() {
        let mut vfs = DetVfs::new();
        vfs.mkdir("/dir").unwrap();
        assert_eq!(vfs.unlink("/dir"), Err(VfsError::IsDirectory));
        vfs.open_file("/dir/x", true, false, false).unwrap();
        let h_unsynced = vfs.merkle_root();
        vfs.sync_dir("/dir").unwrap();
        assert_ne!(
            h_unsynced,
            vfs.merkle_root(),
            "dir_entry_synced bit must be included in merkle_root"
        );
    }

    #[test]
    fn hard_links_share_inode_data_nlink_quota_and_survive_original_unlink() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/wal.log", true, true, false).unwrap();
        vfs.write_at("/wal.log", 0, b"v1-data").unwrap();
        vfs.sync_file("/wal.log").unwrap();
        vfs.sync_dir("/").unwrap();

        vfs.link_at("/wal.log", "/wal.bak", true).unwrap();
        let st_a = vfs.stat("/wal.log").unwrap();
        let st_b = vfs.stat("/wal.bak").unwrap();
        assert_eq!(st_a.ino, st_b.ino);
        assert_eq!(st_a.nlink, 2);
        assert_eq!(st_b.nlink, 2);

        vfs.set_max_disk_bytes(Some(10));
        vfs.write_at("/wal.bak", 7, b"123").unwrap();
        assert_eq!(vfs.read_at("/wal.log", 0, 32).unwrap(), b"v1-data123");
        assert_eq!(vfs.write_at("/wal.log", 10, b"!"), Err(VfsError::NoSpace));
        vfs.set_max_disk_bytes(None);

        vfs.mkdir("/sub").unwrap();
        assert_eq!(
            vfs.link_at("/sub", "/sub2", true),
            Err(VfsError::IsDirectory)
        );
        assert_eq!(
            vfs.link_at("/wal.log", "/wal.bak", true),
            Err(VfsError::AlreadyExists)
        );

        vfs.unlink("/wal.log").unwrap();
        assert_eq!(vfs.stat("/wal.log"), Err(VfsError::NotFound));
        let st_b2 = vfs.stat("/wal.bak").unwrap();
        assert_eq!(st_b2.nlink, 1);
        assert_eq!(vfs.read_at("/wal.bak", 0, 32).unwrap(), b"v1-data123");
    }

    #[test]
    fn hard_link_power_loss_requires_parent_dir_sync() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/sst_01", true, true, false).unwrap();
        vfs.write_at("/sst_01", 0, b"immutable-sstable").unwrap();
        vfs.sync_file("/sst_01").unwrap();
        vfs.sync_dir("/").unwrap();

        vfs.link_at("/sst_01", "/sst_01_live", true).unwrap();
        let strict = DiskFaultConfig {
            torn_write_prob_ppm: 0,
            drop_unfsynced_creates: true,
            require_parent_dir_sync: true,
            ..Default::default()
        };
        let mut vfs_unsynced = vfs.clone();
        let mut rng = Seed64(5).derive_disk_rng(NodeId(0));
        vfs_unsynced.crash_power_loss(&mut rng, &strict);
        assert_eq!(vfs_unsynced.stat("/sst_01_live"), Err(VfsError::NotFound));
        assert_eq!(
            vfs_unsynced.read_at("/sst_01", 0, 32).unwrap(),
            b"immutable-sstable"
        );

        vfs.sync_dir("/").unwrap();
        let mut rng2 = Seed64(5).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(&mut rng2, &strict);
        assert_eq!(
            vfs.read_at("/sst_01_live", 0, 32).unwrap(),
            b"immutable-sstable"
        );
        assert_eq!(
            vfs.stat("/sst_01").unwrap().ino,
            vfs.stat("/sst_01_live").unwrap().ino
        );
        assert_eq!(vfs.stat("/sst_01_live").unwrap().nlink, 2);
    }

    #[test]
    fn pathfinder_enumerate_crash_images_and_double_crash() {
        let mut vfs = DetVfs::new();
        vfs.enable_persistence_log(true);
        vfs.open_file("/wal.log", true, false, true).unwrap();
        vfs.write_at("/wal.log", 0, &[b'1'; 512]).unwrap();
        vfs.sync_file("/wal.log").unwrap();
        vfs.sync_dir("/").unwrap();

        // Append 3 unfsynced sectors (1536 bytes) + a new un-dir-synced manifest
        vfs.write_at("/wal.log", 512, &[b'2'; 1536]).unwrap();
        vfs.open_file("/manifest.tmp", true, false, true).unwrap();
        vfs.write_at("/manifest.tmp", 0, b"epoch=2").unwrap();
        vfs.sync_file("/manifest.tmp").unwrap();

        assert!(
            vfs.persistence_log()
                .iter()
                .any(|op| matches!(op, PersistenceOp::SyncFile { .. }))
        );
        assert!(
            vfs.persistence_log()
                .iter()
                .any(|op| matches!(op, PersistenceOp::SyncDir { .. }))
        );

        let cuts1 = vfs.enumerate_crash_images(8, Seed64(42));
        let cuts2 = vfs.enumerate_crash_images(8, Seed64(42));
        assert!(
            cuts1.len() >= 3,
            "should enumerate multiple distinct crash cuts"
        );
        assert_eq!(
            cuts1.iter().map(|c| c.merkle_root).collect::<Vec<_>>(),
            cuts2.iter().map(|c| c.merkle_root).collect::<Vec<_>>(),
            "Pathfinder enumeration must be bit-exact deterministic"
        );

        // Double-crash (crash-during-recovery): simulate recovery writing a checkpoint on cut 0
        // and crashing again mid-recovery.
        let mut recovery_vfs = cuts1[0].vfs.clone();
        recovery_vfs
            .open_file("/checkpoint.dat", true, false, true)
            .unwrap();
        recovery_vfs
            .write_at("/checkpoint.dat", 0, &[b'C'; 1024])
            .unwrap();
        let double_cuts = recovery_vfs.enumerate_crash_images(4, Seed64(99));
        assert!(!double_cuts.is_empty());
    }

    #[test]
    fn tigerbeetle_persistent_read_bitrot_survives_retries_and_heals_on_overwrite() {
        let mut vfs = DetVfs::new();
        vfs.set_disk_latency_seed(Seed64(77), NodeId(1));
        vfs.open_file("/wal.bin", true, false, true).unwrap();
        let orig = vec![0xAAu8; 1024];
        vfs.write_at("/wal.bin", 0, &orig).unwrap();
        vfs.sync_file("/wal.bin").unwrap();

        vfs.set_disk_faults(DiskFaultConfig {
            read_bitrot_prob_ppm: 1_000_000,
            ..Default::default()
        });
        let r1 = vfs.read_at_with_faults("/wal.bin", 0, 512).unwrap();
        let r2 = vfs.read_at_with_faults("/wal.bin", 0, 512).unwrap();
        assert_ne!(r1, orig[..512], "read bitrot must flip a bit");
        assert_eq!(
            r1, r2,
            "persistent bitrot must survive read retries identically"
        );
        assert_eq!(vfs.corrupted_sector_count(), 1);

        // Overwriting sector 0 heals the bitrot on sector 0.
        vfs.set_disk_faults(DiskFaultConfig::default());
        vfs.write_at("/wal.bin", 0, &orig[..512]).unwrap();
        assert_eq!(vfs.corrupted_sector_count(), 0);
        assert_eq!(vfs.read_at("/wal.bin", 0, 512).unwrap(), orig[..512]);
    }

    #[test]
    fn tigerbeetle_misdirected_write_lands_on_victim_sector_leaving_target_stale() {
        let mut vfs = DetVfs::new();
        vfs.set_disk_latency_seed(Seed64(99), NodeId(2));
        vfs.open_file("/grid.bin", true, false, true).unwrap();
        vfs.write_at("/grid.bin", 0, &vec![0x11u8; 512]).unwrap();
        vfs.write_at("/grid.bin", 512, &vec![0x22u8; 512]).unwrap();
        vfs.sync_file("/grid.bin").unwrap();

        vfs.set_disk_faults(DiskFaultConfig {
            write_misdirect_prob_ppm: 1_000_000,
            ..Default::default()
        });
        let payload = vec![0x99u8; 64];
        vfs.write_at("/grid.bin", 0, &payload).unwrap();
        assert_eq!(vfs.misdirected_writes(), 1);
        // Target sector 0 stayed stale (0x11), victim sector 1 received the valid payload (0x99).
        assert_eq!(vfs.read_at("/grid.bin", 0, 64).unwrap(), vec![0x11u8; 64]);
        assert_eq!(vfs.read_at("/grid.bin", 512, 64).unwrap(), payload);
    }

    #[test]
    fn amnesia_probabilistic_fsyncgate_clears_dirty_bits_on_eio() {
        let mut vfs = DetVfs::new();
        vfs.set_disk_latency_seed(Seed64(55), NodeId(0));
        vfs.open_file("/log.bin", true, false, true).unwrap();
        vfs.write_at("/log.bin", 0, b"committed-v1").unwrap();
        vfs.sync_file("/log.bin").unwrap();

        vfs.set_disk_faults(DiskFaultConfig {
            fsync_eio_prob_ppm: 1_000_000,
            ..Default::default()
        });
        vfs.write_at("/log.bin", 0, b"unflushed-v2").unwrap();
        assert!(matches!(vfs.sync_file("/log.bin"), Err(VfsError::Io)));
        assert_eq!(vfs.fsyncgate_eios(), 1);

        // Naive retry of sync_file() returns Ok(()) as a no-op because fsyncgate cleared dirty bits,
        // yet power loss silently drops unflushed-v2 and rolls back to committed-v1!
        vfs.set_disk_faults(DiskFaultConfig::default());
        vfs.sync_file("/log.bin").unwrap();
        let mut rng = Seed64(1).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(
            &mut rng,
            &DiskFaultConfig {
                torn_write_prob_ppm: 1_000_000,
                ..Default::default()
            },
        );
        assert_eq!(vfs.read_at("/log.bin", 0, 12).unwrap(), b"committed-v1");
    }

    #[test]
    fn tigerbeetle_crash_target_corruption_flips_durable_sector_bit() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/wal.bin", true, false, true).unwrap();
        vfs.write_at("/wal.bin", 0, &vec![0x55u8; 512]).unwrap();
        vfs.sync_file("/wal.bin").unwrap();
        vfs.write_at("/wal.bin", 0, &vec![0x77u8; 512]).unwrap();
        let mut rng = Seed64(42).derive_disk_rng(NodeId(0));
        let rep = vfs.crash_power_loss(
            &mut rng,
            &DiskFaultConfig {
                torn_write_prob_ppm: 1_000_000,
                crash_corrupt_prob_ppm: 1_000_000,
                ..Default::default()
            },
        );
        assert_eq!(rep.corrupted_sectors, 1);
        let after = vfs.read_at("/wal.bin", 0, 512).unwrap();
        assert_ne!(
            after,
            vec![0x77u8; 512],
            "crash-target corruption must flip 1 bit"
        );
    }

    #[test]
    fn disk_latency_model_fail_slow_is_deterministic() {
        let model = DiskLatencyModel {
            base_read_ns: 100,
            base_write_ns: 200,
            base_sync_ns: 1_000,
            slow_prob_ppm: 500_000,
            slow_multiplier: 25,
        };
        let mut rng1 = Seed64(13).derive_disk_rng(NodeId(0));
        let mut rng2 = Seed64(13).derive_disk_rng(NodeId(0));
        let mut saw_slow = false;
        let mut saw_fast = false;
        for _ in 0..32 {
            let l1 = model.sample_latency_ns(DiskOpKind::Sync, &mut rng1);
            let l2 = model.sample_latency_ns(DiskOpKind::Sync, &mut rng2);
            assert_eq!(l1, l2);
            if l1 == 25_000 {
                saw_slow = true;
            } else if l1 == 1_000 {
                saw_fast = true;
            }
        }
        assert!(saw_slow && saw_fast);
    }

    #[test]
    fn silent_bitrot_flips_durable_and_cached_bytes_deterministically() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/wal.log", true, false, true).unwrap();
        vfs.write_at("/wal.log", 0, b"HELLO_CHECKSUM").unwrap();
        vfs.sync_file("/wal.log").unwrap();
        vfs.sync_dir("/").unwrap();

        let root_clean = vfs.merkle_root();
        vfs.corrupt_durable_byte("/wal.log", 0, 0xFF).unwrap();
        assert_ne!(vfs.merkle_root(), root_clean);
        assert_eq!(vfs.read_at("/wal.log", 0, 1).unwrap()[0], b'H' ^ 0xFF);

        // Survives power-loss crash because bitrot corrupted the durable media directly.
        let mut rng = Seed64(1).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(&mut rng, &DiskFaultConfig::default());
        assert_eq!(vfs.read_at("/wal.log", 0, 1).unwrap()[0], b'H' ^ 0xFF);
    }

    #[test]
    fn fsyncgate_discarded_trap_persists_on_newly_created_file() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/new.wal", true, false, true).unwrap();
        vfs.write_at("/new.wal", 0, b"CRITICAL").unwrap();
        vfs.inject_next_sync_eio();
        assert_eq!(vfs.sync_file("/new.wal"), Err(VfsError::Io));
        // Second fsync without re-writing is a no-op (Linux errseq_t clean-page trap).
        assert_eq!(vfs.sync_file("/new.wal"), Ok(()));
        vfs.sync_dir("/").unwrap();

        let mut rng = Seed64(1).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(&mut rng, &DiskFaultConfig::default());
        assert_eq!(vfs.read_at("/new.wal", 0, 16), Err(VfsError::NotFound));
    }

    #[test]
    fn rename_over_durable_file_preserves_old_durable_on_unfsynced_dir_crash() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/dst", true, false, true).unwrap();
        vfs.write_at("/dst", 0, b"OLD_DURABLE").unwrap();
        vfs.sync_file("/dst").unwrap();
        vfs.sync_dir("/").unwrap();

        vfs.open_file("/tmp", true, false, true).unwrap();
        vfs.write_at("/tmp", 0, b"NEW_DATA").unwrap();
        vfs.sync_file("/tmp").unwrap();
        vfs.rename("/tmp", "/dst").unwrap();
        // Do NOT sync_dir("/") before crash.
        let mut rng = Seed64(2).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(
            &mut rng,
            &DiskFaultConfig {
                torn_write_prob_ppm: 0,
                drop_unfsynced_creates: true,
                require_parent_dir_sync: true,
                ..Default::default()
            },
        );
        assert_eq!(vfs.read_at("/dst", 0, 32).unwrap(), b"OLD_DURABLE");
    }

    #[test]
    fn hardlink_bitrot_and_snapshot_restore_roundtrip() {
        let mut vfs = DetVfs::new();
        vfs.set_disk_faults(DiskFaultConfig {
            read_bitrot_prob_ppm: 1_000_000,
            ..Default::default()
        });
        vfs.open_file("/a", true, false, true).unwrap();
        vfs.write_at("/a", 0, b"ABCDEFGH").unwrap();
        vfs.sync_file("/a").unwrap();
        vfs.sync_dir("/").unwrap();
        vfs.link_at("/a", "/b", true).unwrap();
        vfs.sync_dir("/").unwrap();

        let snap = vfs.snapshot();
        let root_before = vfs.merkle_root();
        let a_rot = vfs.read_at_with_faults("/a", 0, 8).unwrap();
        let b_rot = vfs.read_at("/b", 0, 8).unwrap();
        assert_eq!(a_rot, b_rot, "hard links must share inode-keyed bitrot");
        assert_ne!(a_rot, b"ABCDEFGH");
        assert_ne!(vfs.merkle_root(), root_before);

        vfs.restore(&snap);
        assert_eq!(vfs.merkle_root(), root_before);
        assert_eq!(vfs.corrupted_sector_count(), 0);
    }

    #[test]
    fn write_at_empty_rejects_missing_file_and_sync_dir_scoping() {
        let mut vfs = DetVfs::new();
        assert_eq!(vfs.write_at("/missing", 0, b""), Err(VfsError::NotFound));

        vfs.mkdir("/a").unwrap();
        vfs.mkdir("/a/b").unwrap();
        vfs.sync_dir("/").unwrap(); // syncs /a only, NOT /a/b
        let mut rng = Seed64(3).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(&mut rng, &DiskFaultConfig::default());
        assert!(vfs.stat("/a").is_ok());
        assert_eq!(vfs.stat("/a/b"), Err(VfsError::NotFound));
    }

    #[test]
    fn atomic_rename_with_sync_dir_overwrites_durable_file_and_open_unlinked_inode_survives() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/dst", true, false, true).unwrap();
        vfs.write_at("/dst", 0, b"OLD_DURABLE").unwrap();
        vfs.sync_file("/dst").unwrap();
        vfs.sync_dir("/").unwrap();
        let old_dst_ino = vfs.stat("/dst").unwrap().ino;
        vfs.retain_open_inode(old_dst_ino);

        // Standard POSIX atomic save: write tmp -> fsync(tmp) -> rename(tmp, dst) -> fsync(parent dir).
        vfs.open_file("/tmp", true, false, true).unwrap();
        vfs.write_at("/tmp", 0, b"NEW_ATOMIC_COMMIT").unwrap();
        vfs.sync_file("/tmp").unwrap();
        vfs.rename("/tmp", "/dst").unwrap();
        // Open reader holding the replaced /dst inode still observes the old bytes until close.
        assert_eq!(
            vfs.read_at_inode(old_dst_ino, 0, 32).unwrap(),
            b"OLD_DURABLE"
        );
        vfs.sync_dir("/").unwrap();
        vfs.release_open_inode(old_dst_ino);
        assert_eq!(
            vfs.read_at_inode(old_dst_ino, 0, 32),
            Err(VfsError::NotFound)
        );

        // Abrupt power loss MUST preserve NEW_ATOMIC_COMMIT at /dst and drop /tmp.
        let mut rng = Seed64(77).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(
            &mut rng,
            &DiskFaultConfig {
                torn_write_prob_ppm: 0,
                drop_unfsynced_creates: true,
                require_parent_dir_sync: true,
                ..Default::default()
            },
        );
        assert_eq!(vfs.read_at("/dst", 0, 64).unwrap(), b"NEW_ATOMIC_COMMIT");
        assert_eq!(vfs.read_at("/tmp", 0, 64), Err(VfsError::NotFound));
    }

    #[test]
    fn ext4_ordered_zero_fills_unfsynced_appends_xfs_reorders_and_phantom_writes_vanish() {
        // 1. Ext4Ordered: un-fsynced append commits extended length with zero-filled data extents.
        let mut vfs = DetVfs::new();
        vfs.open_file("/wal", true, false, true).unwrap();
        vfs.write_at("/wal", 0, &[0xAAu8; 512]).unwrap();
        vfs.sync_file("/wal").unwrap();
        vfs.sync_dir("/").unwrap();
        vfs.write_at("/wal", 512, &[0xBBu8; 1024]).unwrap();

        let mut rng = Seed64(101).derive_disk_rng(NodeId(0));
        let rep = vfs.crash_power_loss(
            &mut rng,
            &DiskFaultConfig {
                torn_write_prob_ppm: 0,
                persistence_profile: PersistenceProfile::Ext4Writeback,
                ..Default::default()
            },
        );
        assert_eq!(rep.zero_filled_append_sectors, 2);
        let after = vfs.read_at("/wal", 0, 2048).unwrap();
        assert_eq!(after.len(), 1536);
        assert_eq!(&after[..512], &[0xAAu8; 512]);
        assert_eq!(&after[512..], &[0x00u8; 1024]);

        // 2. XfsReorder: seed-sampled out-of-order dirty sector subset persists even with torn_write_prob_ppm = 0.
        let mut xfs = DetVfs::new();
        xfs.open_file("/data", true, false, true).unwrap();
        xfs.write_at("/data", 0, &vec![0x11u8; 512 * 8]).unwrap();
        xfs.sync_file("/data").unwrap();
        xfs.sync_dir("/").unwrap();
        xfs.write_at("/data", 0, &vec![0x22u8; 512 * 8]).unwrap();
        let mut rng2 = Seed64(202).derive_disk_rng(NodeId(0));
        let rep_xfs = xfs.crash_power_loss(
            &mut rng2,
            &DiskFaultConfig {
                torn_write_prob_ppm: 0,
                persistence_profile: PersistenceProfile::XfsReorder,
                ..Default::default()
            },
        );
        assert!(
            rep_xfs.torn_sectors_persisted > 0 && rep_xfs.dirty_sectors_lost > 0,
            "XfsReorder should persist a partial out-of-order subset: {rep_xfs:?}"
        );

        // 3. Phantom write: fsync returns Ok(()) while durable storage stays stale, losing write on crash.
        let mut pvfs = DetVfs::new();
        pvfs.open_file("/ledger", true, false, true).unwrap();
        pvfs.write_at("/ledger", 0, b"v1-durable").unwrap();
        pvfs.sync_file("/ledger").unwrap();
        pvfs.sync_dir("/").unwrap();
        pvfs.set_disk_faults(DiskFaultConfig {
            phantom_write_prob_ppm: 1_000_000,
            ..Default::default()
        });
        pvfs.write_at("/ledger", 0, b"v2-phantom").unwrap();
        // Lying disk claims fsync succeeded!
        assert!(pvfs.sync_file("/ledger").is_ok());
        assert_eq!(pvfs.phantom_syncs(), 1);
        let mut rng3 = Seed64(303).derive_disk_rng(NodeId(0));
        let rep_p = pvfs.crash_power_loss(
            &mut rng3,
            &DiskFaultConfig {
                torn_write_prob_ppm: 0,
                ..Default::default()
            },
        );
        assert_eq!(rep_p.phantom_writes_dropped, 1);
        assert_eq!(pvfs.read_at("/ledger", 0, 32).unwrap(), b"v1-durable");
    }

    #[test]
    fn merkle_root_captures_orphan_inodes_open_refs_and_persistence_profile() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/tmp.dat", true, false, true).unwrap();
        vfs.write_at("/tmp.dat", 0, b"open-data").unwrap();
        let ino = vfs.stat("/tmp.dat").unwrap().ino;

        let h0 = vfs.merkle_root();
        vfs.retain_open_inode(ino);
        let h1 = vfs.merkle_root();
        assert_ne!(h0, h1, "open_inode_refs must affect merkle_root");

        vfs.unlink("/tmp.dat").unwrap();
        let h2 = vfs.merkle_root();
        assert_ne!(h1, h2);
        vfs.append_inode(ino, b"-more").unwrap();
        assert_eq!(vfs.read_at_inode(ino, 0, 64).unwrap(), b"open-data-more");
        assert_ne!(
            vfs.merkle_root(),
            h2,
            "orphan_inodes mutation must affect merkle_root"
        );

        vfs.release_open_inode(ino);
        assert!(vfs.read_at_inode(ino, 0, 16).is_err());

        let h_pre_prof = vfs.merkle_root();
        vfs.set_disk_faults(DiskFaultConfig {
            persistence_profile: PersistenceProfile::Ext4Ordered,
            ..Default::default()
        });
        assert_ne!(
            vfs.merkle_root(),
            h_pre_prof,
            "persistence_profile must affect merkle_root"
        );
    }

    #[test]
    fn resolve_path_rejects_empty_trailing_slash_and_file_intermediate() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/file.txt", true, false, false).unwrap();
        assert_eq!(
            vfs.resolve_path_following("", true),
            Err(VfsError::NotFound)
        );
        assert_eq!(
            vfs.resolve_path_following("/file.txt/", true),
            Err(VfsError::NotDirectory)
        );
        assert_eq!(
            vfs.resolve_path_following("/file.txt/sub", true),
            Err(VfsError::NotDirectory)
        );
        assert_eq!(vfs.resolve_path_following("/", true).unwrap(), "/");
    }

    #[test]
    fn persistence_log_records_create_link_symlink_and_drives_prefix_crash_images() {
        let mut vfs = DetVfs::new();
        vfs.enable_persistence_log(true);
        vfs.open_file("/a.log", true, false, false).unwrap();
        vfs.write_at("/a.log", 0, b"first-record").unwrap();
        vfs.sync_file("/a.log").unwrap();
        vfs.sync_dir("/").unwrap();
        vfs.write_at("/a.log", 12, b"-second").unwrap();
        vfs.write_at("/a.log", 19, b"-third").unwrap();
        vfs.link_at("/a.log", "/a_hard.log", true).unwrap();
        vfs.symlink("/a.log", "/a_sym.log").unwrap();

        assert!(
            vfs.persistence_log()
                .iter()
                .any(|op| matches!(op, PersistenceOp::Create { .. }))
        );
        assert!(
            vfs.persistence_log()
                .iter()
                .any(|op| matches!(op, PersistenceOp::Link { .. }))
        );
        assert!(
            vfs.persistence_log()
                .iter()
                .any(|op| matches!(op, PersistenceOp::Symlink { .. }))
        );

        let images = vfs.enumerate_crash_images(12, Seed64(7));
        assert!(
            images
                .iter()
                .any(|img| img.label.starts_with("persistence_log_prefix_")),
            "expected persistence_log_prefix_* crash image, got {:?}",
            images.iter().map(|i| &i.label).collect::<Vec<_>>()
        );
    }

    #[test]
    fn unsynced_rename_power_loss_restores_distinct_durable_inodes_without_aliasing() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/dst", true, false, true).unwrap();
        vfs.write_at("/dst", 0, b"OLD").unwrap();
        vfs.sync_file("/dst").unwrap();
        vfs.sync_dir("/").unwrap();
        let dst_ino = vfs.stat("/dst").unwrap().ino;

        vfs.open_file("/tmp", true, false, true).unwrap();
        vfs.write_at("/tmp", 0, b"NEW").unwrap();
        vfs.sync_file("/tmp").unwrap();
        vfs.sync_dir("/").unwrap();
        let tmp_ino = vfs.stat("/tmp").unwrap().ino;
        assert_ne!(dst_ino, tmp_ino);

        // Un-synced rename followed by power loss must restore distinct durable inodes.
        vfs.rename("/tmp", "/dst").unwrap();
        let mut rng = Seed64(11).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(
            &mut rng,
            &DiskFaultConfig {
                torn_write_prob_ppm: 0,
                drop_unfsynced_creates: true,
                require_parent_dir_sync: true,
                ..Default::default()
            },
        );

        assert_eq!(vfs.read_at("/dst", 0, 16).unwrap(), b"OLD");
        assert_eq!(vfs.read_at("/tmp", 0, 16).unwrap(), b"NEW");
        assert_eq!(vfs.stat("/dst").unwrap().ino, dst_ino);
        assert_eq!(vfs.stat("/tmp").unwrap().ino, tmp_ino);
        assert_ne!(vfs.stat("/dst").unwrap().ino, vfs.stat("/tmp").unwrap().ino);

        // Writing to /dst after recovery must NOT corrupt /tmp via hardlink propagation.
        vfs.write_at("/dst", 0, b"DST_MODIFIED").unwrap();
        assert_eq!(vfs.read_at("/dst", 0, 32).unwrap(), b"DST_MODIFIED");
        assert_eq!(vfs.read_at("/tmp", 0, 32).unwrap(), b"NEW");
    }

    #[test]
    fn durable_directory_rename_with_parent_sync_preserves_entire_subtree_across_crash() {
        let mut vfs = DetVfs::new();
        vfs.mkdir("/a").unwrap();
        vfs.mkdir("/a/sub").unwrap();
        vfs.open_file("/a/sub/f.txt", true, false, true).unwrap();
        vfs.write_at("/a/sub/f.txt", 0, b"durable-subtree-data")
            .unwrap();
        vfs.sync_file("/a/sub/f.txt").unwrap();
        vfs.symlink("sub/f.txt", "/a/link").unwrap();
        vfs.sync_dir("/a/sub").unwrap();
        vfs.sync_dir("/a").unwrap();
        vfs.sync_dir("/").unwrap();
        let orig_ino = vfs.stat("/a/sub/f.txt").unwrap().ino;

        // Un-synced dir rename + crash reverts cleanly back to /a.
        let mut unsynced = vfs.clone();
        unsynced.rename("/a", "/b").unwrap();
        let mut rng0 = Seed64(12).derive_disk_rng(NodeId(0));
        unsynced.crash_power_loss(
            &mut rng0,
            &DiskFaultConfig {
                torn_write_prob_ppm: 0,
                require_parent_dir_sync: true,
                ..Default::default()
            },
        );
        assert_eq!(
            unsynced.read_at("/a/sub/f.txt", 0, 64).unwrap(),
            b"durable-subtree-data"
        );
        assert_eq!(unsynced.stat("/b"), Err(VfsError::NotFound));

        // Synced parent dir rename (/a -> /b) + crash must preserve /b's entire durable subtree.
        vfs.rename("/a", "/b").unwrap();
        vfs.sync_dir("/").unwrap();
        let mut rng1 = Seed64(13).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(
            &mut rng1,
            &DiskFaultConfig {
                torn_write_prob_ppm: 0,
                require_parent_dir_sync: true,
                ..Default::default()
            },
        );
        assert_eq!(vfs.stat("/a"), Err(VfsError::NotFound));
        assert_eq!(
            vfs.read_at("/b/sub/f.txt", 0, 64).unwrap(),
            b"durable-subtree-data"
        );
        assert_eq!(vfs.stat("/b/sub/f.txt").unwrap().ino, orig_ino);
        assert_eq!(vfs.readlink("/b/link").unwrap(), "sub/f.txt");
    }

    #[test]
    fn sync_file_never_resurrects_sectors_lost_to_fsyncgate_eio_or_phantom_write() {
        // 1. fsyncgate EIO on sector 0 followed by dirtying & syncing sector 1.
        let mut vfs = DetVfs::new();
        vfs.open_file("/wal.bin", true, false, true).unwrap();
        vfs.write_at("/wal.bin", 0, &[0xAAu8; 512]).unwrap();
        vfs.write_at("/wal.bin", 512, &[0xBBu8; 512]).unwrap();
        vfs.sync_file("/wal.bin").unwrap();
        vfs.sync_dir("/").unwrap();

        vfs.write_at("/wal.bin", 0, &[0x11u8; 512]).unwrap();
        vfs.inject_next_sync_eio();
        assert_eq!(vfs.sync_file("/wal.bin"), Err(VfsError::Io));

        // Dirtying and syncing sector 1 must NOT resurrect sector 0 (whose dirty bit was cleared).
        vfs.write_at("/wal.bin", 512, &[0x22u8; 512]).unwrap();
        vfs.sync_file("/wal.bin").unwrap();

        let mut rng = Seed64(21).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(
            &mut rng,
            &DiskFaultConfig {
                torn_write_prob_ppm: 0,
                ..Default::default()
            },
        );
        assert_eq!(vfs.read_at("/wal.bin", 0, 512).unwrap(), vec![0xAAu8; 512]);
        assert_eq!(
            vfs.read_at("/wal.bin", 512, 512).unwrap(),
            vec![0x22u8; 512]
        );

        // 2. Phantom write on sector 0 followed by dirtying & syncing sector 1.
        let mut pvfs = DetVfs::new();
        pvfs.open_file("/p.bin", true, false, true).unwrap();
        pvfs.write_at("/p.bin", 0, &[0xAAu8; 512]).unwrap();
        pvfs.write_at("/p.bin", 512, &[0xBBu8; 512]).unwrap();
        pvfs.sync_file("/p.bin").unwrap();
        pvfs.sync_dir("/").unwrap();

        pvfs.set_disk_faults(DiskFaultConfig {
            phantom_write_prob_ppm: 1_000_000,
            ..Default::default()
        });
        pvfs.write_at("/p.bin", 0, &[0x11u8; 512]).unwrap();
        pvfs.sync_file("/p.bin").unwrap();

        pvfs.set_disk_faults(DiskFaultConfig::default());
        pvfs.write_at("/p.bin", 512, &[0x22u8; 512]).unwrap();
        pvfs.sync_file("/p.bin").unwrap();

        let mut rng2 = Seed64(22).derive_disk_rng(NodeId(0));
        pvfs.crash_power_loss(
            &mut rng2,
            &DiskFaultConfig {
                torn_write_prob_ppm: 0,
                ..Default::default()
            },
        );
        assert_eq!(pvfs.read_at("/p.bin", 0, 512).unwrap(), vec![0xAAu8; 512]);
        assert_eq!(pvfs.read_at("/p.bin", 512, 512).unwrap(), vec![0x22u8; 512]);
    }

    #[test]
    fn crash_profiles_ext4_ordered_writeback_xfs_reorder_are_distinct() {
        let mut base = DetVfs::new();
        base.open_file("/wal", true, false, true).unwrap();
        base.write_at("/wal", 0, &[0xAAu8; 512]).unwrap();
        base.sync_file("/wal").unwrap();
        base.sync_dir("/").unwrap();
        // Append 8 sectors without fsync.
        base.write_at("/wal", 512, &[0xBBu8; 512 * 8]).unwrap();

        // Ext4Writeback: commits extended size before data blocks, leaving zero-filled tail.
        let mut wb = base.clone();
        let mut rng_wb = Seed64(1).derive_disk_rng(NodeId(0));
        let rep_wb = wb.crash_power_loss(
            &mut rng_wb,
            &DiskFaultConfig {
                torn_write_prob_ppm: 0,
                persistence_profile: PersistenceProfile::Ext4Writeback,
                ..Default::default()
            },
        );
        assert_eq!(rep_wb.zero_filled_append_sectors, 8);
        assert_eq!(
            wb.read_at("/wal", 512, 512 * 8).unwrap(),
            vec![0u8; 512 * 8]
        );

        // Ext4Ordered: data blocks flush contiguously before metadata commit -> NEVER zero-filled holes.
        // StrictPosix with 50% torn writes can produce non-contiguous zeroed holes before a persisted sector.
        let mut strict_had_zero_hole = false;
        let mut ordered_persisted_prefix = false;
        for seed in 1..=32u64 {
            let mut ord = base.clone();
            let mut rng_o = Seed64(seed).derive_disk_rng(NodeId(0));
            let rep_o = ord.crash_power_loss(
                &mut rng_o,
                &DiskFaultConfig {
                    torn_write_prob_ppm: 500_000,
                    persistence_profile: PersistenceProfile::Ext4Ordered,
                    ..Default::default()
                },
            );
            assert_eq!(rep_o.zero_filled_append_sectors, 0);
            let ord_tail = ord.read_at("/wal", 512, 512 * 8).unwrap();
            assert!(
                ord_tail.iter().all(|&b| b == 0xBB),
                "Ext4Ordered must never expose zero-filled append holes or tails"
            );
            if !ord_tail.is_empty() {
                ordered_persisted_prefix = true;
            }

            let mut sp = base.clone();
            let mut rng_s = Seed64(seed).derive_disk_rng(NodeId(0));
            sp.crash_power_loss(
                &mut rng_s,
                &DiskFaultConfig {
                    torn_write_prob_ppm: 500_000,
                    persistence_profile: PersistenceProfile::StrictPosix,
                    ..Default::default()
                },
            );
            let sp_tail = sp.read_at("/wal", 512, 512 * 8).unwrap();
            if sp_tail.contains(&0u8) && sp_tail.contains(&0xBB) {
                strict_had_zero_hole = true;
            }
        }
        assert!(ordered_persisted_prefix);
        assert!(
            strict_had_zero_hole,
            "StrictPosix with 50% torn writes should differ from Ext4Ordered by allowing non-contiguous holes"
        );

        // XfsReorder: allows cross-file metadata/data reordering independent of default torn_write_prob_ppm.
        let mut xbase = DetVfs::new();
        xbase.open_file("/a", true, false, true).unwrap();
        xbase.write_at("/a", 0, &[0x11u8; 512 * 4]).unwrap();
        xbase.sync_file("/a").unwrap();
        xbase.sync_dir("/").unwrap();
        xbase.write_at("/a", 0, &[0x22u8; 512 * 4]).unwrap();
        xbase.open_file("/b_new", true, false, true).unwrap();
        xbase.write_at("/b_new", 0, &[0x33u8; 512]).unwrap();

        let mut xfs_reordered_create = false;
        for seed in 1..=32u64 {
            let mut sp = xbase.clone();
            let mut rng_s = Seed64(seed).derive_disk_rng(NodeId(0));
            sp.crash_power_loss(
                &mut rng_s,
                &DiskFaultConfig {
                    torn_write_prob_ppm: 500_000,
                    drop_unfsynced_creates: true,
                    persistence_profile: PersistenceProfile::StrictPosix,
                    ..Default::default()
                },
            );
            assert_eq!(sp.stat("/b_new"), Err(VfsError::NotFound));

            let mut xfs = xbase.clone();
            let mut rng_x = Seed64(seed).derive_disk_rng(NodeId(0));
            xfs.crash_power_loss(
                &mut rng_x,
                &DiskFaultConfig {
                    torn_write_prob_ppm: 500_000,
                    drop_unfsynced_creates: true,
                    persistence_profile: PersistenceProfile::XfsReorder,
                    ..Default::default()
                },
            );
            if xfs.stat("/b_new").is_ok() {
                xfs_reordered_create = true;
                break;
            }
        }
        assert!(
            xfs_reordered_create,
            "XfsReorder should allow cross-file metadata/data reordering even at default torn_write_prob_ppm"
        );
    }

    #[test]
    fn enumerate_crash_images_uses_per_path_barriers_op_time_bytes_and_clears_log() {
        let mut vfs = DetVfs::new();
        vfs.enable_persistence_log(true);
        vfs.open_file("/a.log", true, false, true).unwrap();
        vfs.write_at("/a.log", 0, b"INIT").unwrap();
        vfs.sync_file("/a.log").unwrap();
        vfs.open_file("/b.log", true, false, true).unwrap();
        vfs.write_at("/b.log", 0, b"B0").unwrap();
        vfs.sync_file("/b.log").unwrap();
        vfs.sync_dir("/").unwrap();

        // Two unsynced overwrites to /a.log followed by an unrelated sync_file on /b.log.
        vfs.write_at("/a.log", 0, b"V1__").unwrap();
        vfs.write_at("/a.log", 0, b"V2__").unwrap();
        vfs.write_at("/b.log", 0, b"B1").unwrap();
        vfs.sync_file("/b.log").unwrap();

        let images = vfs.enumerate_crash_images(16, Seed64(42));
        let saw_v1 = images
            .iter()
            .any(|img| img.vfs.read_at("/a.log", 0, 4).ok().as_deref() == Some(b"V1__"));
        let saw_v2 = images
            .iter()
            .any(|img| img.vfs.read_at("/a.log", 0, 4).ok().as_deref() == Some(b"V2__"));
        assert!(
            saw_v1,
            "per-path barrier + op-time bytes replay must surface intermediate V1__ image"
        );
        assert!(saw_v2, "prefix replay must surface V2__ image");
        for img in &images {
            assert!(
                img.vfs.persistence_log().is_empty(),
                "crash_power_loss must clear persistence_log on post-crash image"
            );
        }
    }

    #[test]
    fn unsynced_overwrite_does_not_clear_durable_bitrot_on_power_loss() {
        let mut vfs = DetVfs::new();
        vfs.set_disk_latency_seed(Seed64(88), NodeId(0));
        vfs.open_file("/wal.bin", true, false, true).unwrap();
        let orig = vec![0xAAu8; 512];
        vfs.write_at("/wal.bin", 0, &orig).unwrap();
        vfs.sync_file("/wal.bin").unwrap();
        vfs.sync_dir("/").unwrap();

        vfs.set_disk_faults(DiskFaultConfig {
            read_bitrot_prob_ppm: 1_000_000,
            ..Default::default()
        });
        let rotted = vfs.read_at_with_faults("/wal.bin", 0, 512).unwrap();
        assert_ne!(rotted, orig);
        assert_eq!(vfs.corrupted_sector_count(), 1);

        // Overwrite without fsync: page cache sees clean bytes, but power loss restores durable bitrot.
        vfs.set_disk_faults(DiskFaultConfig::default());
        let healed = vec![0xCCu8; 512];
        vfs.write_at("/wal.bin", 0, &healed).unwrap();
        assert_eq!(vfs.corrupted_sector_count(), 0);
        assert_eq!(vfs.read_at("/wal.bin", 0, 512).unwrap(), healed);

        let mut crashed_unsynced = vfs.clone();
        let mut rng1 = Seed64(1).derive_disk_rng(NodeId(0));
        crashed_unsynced.crash_power_loss(
            &mut rng1,
            &DiskFaultConfig {
                torn_write_prob_ppm: 0,
                ..Default::default()
            },
        );
        assert_eq!(crashed_unsynced.corrupted_sector_count(), 1);
        assert_eq!(
            crashed_unsynced.read_at("/wal.bin", 0, 512).unwrap(),
            rotted
        );

        // Syncing the overwrite durably clears the bitrot across power loss.
        vfs.sync_file("/wal.bin").unwrap();
        let mut rng2 = Seed64(1).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(
            &mut rng2,
            &DiskFaultConfig {
                torn_write_prob_ppm: 0,
                ..Default::default()
            },
        );
        assert_eq!(vfs.corrupted_sector_count(), 0);
        assert_eq!(vfs.read_at("/wal.bin", 0, 512).unwrap(), healed);
    }

    #[test]
    fn resolve_path_validates_intermediate_parents_and_rejects_trailing_slash_file_open() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/file.txt", true, false, false).unwrap();

        assert_eq!(
            vfs.resolve_path_following("/nonexistent/../file.txt", true),
            Err(VfsError::NotFound)
        );
        assert_eq!(
            vfs.resolve_path_following("/nonexistent/..", true),
            Err(VfsError::NotFound)
        );
        assert_eq!(
            vfs.stat("/nonexistent/../file.txt"),
            Err(VfsError::NotFound)
        );

        assert!(matches!(
            vfs.open_file("/new.txt/", true, false, false),
            Err(VfsError::IsDirectory | VfsError::NotDirectory)
        ));
        assert_eq!(vfs.stat("/new.txt"), Err(VfsError::NotFound));
        assert!(matches!(
            vfs.open_file("/new.txt/", true, true, false),
            Err(VfsError::IsDirectory | VfsError::NotDirectory)
        ));
        assert_eq!(
            vfs.open_file("/file.txt/", false, false, false),
            Err(VfsError::NotDirectory)
        );
        // Trailing slash remains valid for mkdir per POSIX.
        vfs.mkdir("/valid_dir/").unwrap();
        assert!(vfs.stat("/valid_dir").is_ok());
    }

    #[test]
    fn huge_offset_write_and_set_size_and_orphan_quota_return_nospace() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/big.bin", true, false, false).unwrap();

        // Default finite 64 MiB cap rejects huge sparse offsets without host OOM.
        assert_eq!(
            vfs.write_at("/big.bin", 1u64 << 40, b"x"),
            Err(VfsError::NoSpace)
        );
        assert_eq!(vfs.set_size("/big.bin", 1u64 << 40), Err(VfsError::NoSpace));

        // Even with max_disk_bytes = None, the 256 MiB single-file safety ceiling holds.
        vfs.set_max_disk_bytes(None);
        assert_eq!(
            vfs.write_at("/big.bin", (MAX_SINGLE_FILE_BYTES as u64) + 1, b"x"),
            Err(VfsError::NoSpace)
        );
        assert_eq!(
            vfs.set_size("/big.bin", (MAX_SINGLE_FILE_BYTES as u64) + 1),
            Err(VfsError::NoSpace)
        );

        // Orphan-inode writes and resizes must also enforce max_disk_bytes.
        vfs.set_max_disk_bytes(Some(16));
        let ino = vfs.stat("/big.bin").unwrap().ino;
        vfs.retain_open_inode(ino);
        vfs.unlink("/big.bin").unwrap();
        assert_eq!(vfs.write_at_inode(ino, 0, &[1u8; 16]).unwrap(), 16);
        assert_eq!(vfs.write_at_inode(ino, 16, b"z"), Err(VfsError::NoSpace));
        assert_eq!(vfs.set_size_inode(ino, 32), Err(VfsError::NoSpace));
        vfs.release_open_inode(ino);
    }

    #[test]
    fn unsynced_rename_plus_write_does_not_materialize_duplicate_on_crash() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/f", true, false, false).unwrap();
        vfs.write_at("/f", 0, b"original").unwrap();
        vfs.sync_file("/f").unwrap();
        vfs.sync_dir("/").unwrap();

        vfs.rename("/f", "/g").unwrap();
        vfs.write_at("/g", 0, b"modified").unwrap();

        let mut rng = Seed64(42).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(
            &mut rng,
            &DiskFaultConfig {
                torn_write_prob_ppm: 1_000_000,
                require_parent_dir_sync: false,
                drop_unfsynced_creates: true,
                ..Default::default()
            },
        );

        assert_eq!(vfs.read_at("/f", 0, 64).unwrap(), b"original");
        assert_eq!(
            vfs.stat("/g"),
            Err(VfsError::NotFound),
            "un-synced rename destination must not materialize alongside surviving durable source"
        );
    }

    #[test]
    fn set_times_inode_updates_live_renamed_and_orphan_inodes() {
        let mut vfs = DetVfs::new();
        vfs.set_clock_ns(100);
        vfs.open_file("/a.txt", true, false, false).unwrap();
        let ino = vfs.stat("/a.txt").unwrap().ino;
        vfs.retain_open_inode(ino);

        // Rename /a.txt -> /b.txt and recreate a different file at /a.txt.
        vfs.rename("/a.txt", "/b.txt").unwrap();
        vfs.open_file("/a.txt", true, false, false).unwrap();
        vfs.set_clock_ns(200);
        vfs.set_times_inode(ino, Some(1111), Some(2222)).unwrap();

        let st_b = vfs.stat("/b.txt").unwrap();
        assert_eq!(st_b.atime_ns, 1111);
        assert_eq!(st_b.mtime_ns, 2222);
        assert_eq!(st_b.ctime_ns, 200);
        let st_new_a = vfs.stat("/a.txt").unwrap();
        assert_ne!(st_new_a.mtime_ns, 2222);

        // Unlink /b.txt while still open and update orphan inode timestamps.
        vfs.unlink("/b.txt").unwrap();
        vfs.set_clock_ns(300);
        vfs.set_times_inode(ino, Some(3333), Some(4444)).unwrap();
        let st_orphan = vfs.stat_inode(ino).unwrap();
        assert_eq!(st_orphan.atime_ns, 3333);
        assert_eq!(st_orphan.mtime_ns, 4444);
        assert_eq!(st_orphan.ctime_ns, 300);

        vfs.release_open_inode(ino);
        assert_eq!(
            vfs.set_times_inode(ino, Some(1), Some(2)),
            Err(VfsError::NotFound)
        );
    }

    #[test]
    fn sync_dir_after_create_persists_entry_under_drop_unfsynced_creates() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/created.txt", true, false, false).unwrap();
        vfs.write_at("/created.txt", 0, b"unfsynced-payload")
            .unwrap();
        vfs.sync_dir("/").unwrap();

        let mut rng = Seed64(7).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(
            &mut rng,
            &DiskFaultConfig {
                torn_write_prob_ppm: 0,
                drop_unfsynced_creates: true,
                require_parent_dir_sync: true,
                ..Default::default()
            },
        );

        let st = vfs
            .stat("/created.txt")
            .expect("sync_dir-persisted file must survive drop_unfsynced_creates");
        assert_eq!(st.size, 0);
    }

    #[test]
    fn rename_dir_then_recreate_same_name_and_sync_dir_preserves_both() {
        let mut vfs = DetVfs::new();
        vfs.mkdir("/a").unwrap();
        vfs.sync_dir("/").unwrap();
        vfs.open_file("/a/keep.txt", true, false, true).unwrap();
        vfs.write_at("/a/keep.txt", 0, b"durable-child").unwrap();
        vfs.sync_file("/a/keep.txt").unwrap();
        vfs.sync_dir("/a").unwrap();

        // Rename durable `/a` -> `/b`, then recreate `/a` before syncing `/`.
        vfs.rename("/a", "/b").unwrap();
        vfs.mkdir("/a").unwrap();
        vfs.sync_dir("/").unwrap();

        // Both `/b` (with its durable child) and the recreated `/a` must survive power loss.
        let mut rng = Seed64(42).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(&mut rng, &DiskFaultConfig::default());
        assert!(
            vfs.stat("/a").is_ok(),
            "recreated /a must survive sync_dir + crash"
        );
        assert!(
            vfs.stat("/b").is_ok(),
            "renamed /b must survive sync_dir + crash"
        );
        assert_eq!(vfs.read_at("/b/keep.txt", 0, 64).unwrap(), b"durable-child");
    }

    #[test]
    fn rename_dir_then_recreate_unsynced_child_and_sync_dir_preserves_durable_child() {
        let mut vfs = DetVfs::new();
        vfs.mkdir("/a").unwrap();
        vfs.sync_dir("/").unwrap();
        vfs.open_file("/a/keep.txt", true, false, true).unwrap();
        vfs.write_at("/a/keep.txt", 0, b"durable-child").unwrap();
        vfs.sync_file("/a/keep.txt").unwrap();
        vfs.sync_dir("/a").unwrap();

        // Rename `/a` -> `/b`, recreate `/a`, and create an UNSYNCED `/a/keep.txt` before `sync_dir("/")`.
        vfs.rename("/a", "/b").unwrap();
        vfs.mkdir("/a").unwrap();
        vfs.open_file("/a/keep.txt", true, false, true).unwrap();
        vfs.write_at("/a/keep.txt", 0, b"new-unsynced").unwrap();
        vfs.sync_dir("/").unwrap();

        let mut rng = Seed64(77).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(&mut rng, &DiskFaultConfig::default());
        assert_eq!(
            vfs.read_at("/b/keep.txt", 0, 64).unwrap(),
            b"durable-child",
            "renamed /b/keep.txt must retain its durable payload after sync_dir + crash"
        );
        assert!(
            vfs.stat("/a/keep.txt").is_err(),
            "unsynced recreated /a/keep.txt must not inherit orphaned durable bytes"
        );
    }

    #[test]
    fn unsynced_rename_then_recreate_source_does_not_duplicate_on_crash() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/f", true, false, true).unwrap();
        vfs.write_at("/f", 0, b"orig-durable").unwrap();
        vfs.sync_file("/f").unwrap();
        vfs.sync_dir("/").unwrap();

        // Rename `/f` -> `/g` without syncing `/`, write to `/g`, and recreate `/f` with a new inode.
        vfs.rename("/f", "/g").unwrap();
        vfs.write_at("/g", 0, b"renamed-dirty").unwrap();
        vfs.open_file("/f", true, false, true).unwrap();
        vfs.write_at("/f", 0, b"recreated-new").unwrap();

        let mut rng = Seed64(99).derive_disk_rng(NodeId(0));
        let cfg = DiskFaultConfig {
            drop_unfsynced_creates: false,
            require_parent_dir_sync: false,
            torn_write_prob_ppm: 1_000_000,
            ..Default::default()
        };
        vfs.crash_power_loss(&mut rng, &cfg);
        assert_eq!(vfs.read_at("/f", 0, 64).unwrap(), b"orig-durable");
        assert!(
            vfs.stat("/g").is_err(),
            "un-synced rename target /g must not materialize alongside durable /f"
        );
    }

    #[test]
    fn sync_dir_does_not_promote_fsyncgate_discarded_file_from_stale_durable_inode() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/a.dat", true, false, true).unwrap();
        vfs.write_at("/a.dat", 0, b"v1").unwrap();
        vfs.sync_file("/a.dat").unwrap();
        vfs.sync_dir("/").unwrap();

        // Hard-link `/a.dat` -> `/b.dat` (shares durable inode) and fail `/b.dat`'s fsync with EIO.
        vfs.link_at("/a.dat", "/b.dat", false).unwrap();
        vfs.write_at("/b.dat", 0, b"v2-lost").unwrap();
        vfs.inject_next_sync_eio();
        assert!(vfs.sync_file("/b.dat").is_err());

        // `sync_dir("/")` must not promote stale durable inode bytes for fsyncgate-discarded `/b.dat`.
        vfs.sync_dir("/").unwrap();
        assert!(
            !vfs.durable_files.contains_key("/b.dat"),
            "sync_dir must not promote fsyncgate-discarded path /b.dat"
        );
    }

    #[test]
    fn phantom_sync_does_not_emit_syncfile_barrier_in_persistence_log() {
        let mut vfs = DetVfs::new();
        vfs.enable_persistence_log(true);
        vfs.set_disk_faults(DiskFaultConfig {
            phantom_write_prob_ppm: 1_000_000,
            ..Default::default()
        });
        vfs.open_file("/wal", true, false, false).unwrap();
        vfs.sync_dir("/").unwrap();
        vfs.write_at("/wal", 0, b"entry1").unwrap();
        vfs.sync_file("/wal").unwrap();
        assert!(
            vfs.persistence_log
                .iter()
                .any(|op| matches!(op, PersistenceOp::Write { path, .. } if path == "/wal")),
            "persistence log must be active and record the write"
        );
        assert!(
            !vfs.persistence_log
                .iter()
                .any(|op| matches!(op, PersistenceOp::SyncFile { path } if path == "/wal")),
            "phantom sync must not record a SyncFile durability barrier"
        );
        for img in vfs.enumerate_crash_images(16, Seed64(1)) {
            assert_ne!(
                img.vfs.read_at("/wal", 0, 64).unwrap_or_default(),
                b"entry1",
                "phantom-discarded write must not resurrect via prefix replay ({})",
                img.label
            );
        }
    }

    #[test]
    fn persistence_log_step4b_cross_dir_rename_requires_both_parent_syncs() {
        let mut vfs = DetVfs::new();
        vfs.enable_persistence_log(true);
        vfs.mkdir("/a").unwrap();
        vfs.mkdir("/b").unwrap();
        vfs.open_file("/a/f.txt", true, false, true).unwrap();
        vfs.write_at("/a/f.txt", 0, b"payload").unwrap();
        vfs.sync_file("/a/f.txt").unwrap();
        vfs.sync_dir("/").unwrap();
        vfs.sync_dir("/a").unwrap();
        vfs.sync_dir("/b").unwrap();

        vfs.rename("/a/f.txt", "/b/f.txt").unwrap();
        // Sync only source parent `/a`; `/b` is not yet synced, so Step 4b must still
        // include a persistence-log prefix cut where the rename takes effect.
        vfs.sync_dir("/a").unwrap();

        let images = vfs.enumerate_crash_images(16, Seed64(7));
        assert!(
            images
                .iter()
                .any(|img| img.label.starts_with("persistence_log_prefix_")),
            "cross-dir rename with only one parent synced must remain in unsynced prefix cuts"
        );
    }

    #[test]
    fn persistence_log_step4b_write_never_resurrects_uncreated_or_replaced_inode() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/f.txt", true, false, true).unwrap();
        vfs.write_at("/f.txt", 0, b"OLD_DATA").unwrap();
        vfs.sync_file("/f.txt").unwrap();
        vfs.sync_dir("/").unwrap();

        // Replace `/f.txt` BEFORE enabling persistence_log so `Unlink`/`Create` are not in
        // the log, then write to the new inode. Step 4b must NOT splice new bytes into old inode.
        vfs.unlink("/f.txt").unwrap();
        vfs.open_file("/f.txt", true, false, true).unwrap();
        vfs.enable_persistence_log(true);
        vfs.write_at("/f.txt", 0, b"NEW").unwrap();

        let images = vfs.enumerate_crash_images(16, Seed64(11));
        for img in &images {
            if img.label.starts_with("persistence_log_prefix_") {
                let data = img.vfs.read_at("/f.txt", 0, 16).unwrap();
                assert_eq!(
                    data, b"OLD_DATA",
                    "Step 4b Write must not splice new-inode bytes into replaced durable inode"
                );
            }
        }
    }

    #[test]
    fn unlink_symlink_logs_persistence_op_and_merkle_covers_write_bytes() {
        let mut vfs1 = DetVfs::new();
        vfs1.enable_persistence_log(true);
        vfs1.symlink("/target", "/sym").unwrap();
        vfs1.sync_dir("/").unwrap();
        vfs1.unlink("/sym").unwrap();
        assert!(
            vfs1.persistence_log()
                .iter()
                .any(|op| matches!(op, PersistenceOp::Unlink { path } if path == "/sym"))
        );

        let images = vfs1.enumerate_crash_images(16, Seed64(13));
        assert!(
            images
                .iter()
                .any(|img| img.label.starts_with("persistence_log_prefix_")
                    && img.vfs.readlink("/sym").is_err()),
            "Step 4b Unlink must remove durable symlink"
        );

        let mut a = DetVfs::new();
        a.enable_persistence_log(true);
        a.open_file("/x", true, false, true).unwrap();
        a.write_at("/x", 0, b"AAAA").unwrap();
        let mut b = a.clone();
        b.persistence_write_bytes
            .values_mut()
            .for_each(|buf| buf.fill(b'B'));
        assert_ne!(
            a.merkle_root(),
            b.merkle_root(),
            "merkle_root must commit to persistence_write_bytes"
        );
    }

    #[test]
    fn sync_file_data_vs_sync_file_metadata_durability_on_crash() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/wal.log", true, false, true).unwrap();
        vfs.write_at("/wal.log", 0, b"v1").unwrap();
        vfs.set_times("/wal.log", Some(1_000), Some(1_000), true)
            .unwrap();
        vfs.sync_file("/wal.log").unwrap();
        vfs.sync_dir("/").unwrap();
        assert_eq!(vfs.stat("/wal.log").unwrap().mtime_ns, 1_000);

        // Update payload and mtime, then flush with fdatasync (`sync_file_data`).
        vfs.write_at("/wal.log", 0, b"v2-data").unwrap();
        vfs.set_times("/wal.log", Some(5_000), Some(5_000), true)
            .unwrap();
        vfs.sync_file_data("/wal.log").unwrap();
        assert_eq!(vfs.stat("/wal.log").unwrap().mtime_ns, 5_000);

        let mut rng = detwasm_types::Seed64(42).derive_disk_rng(detwasm_types::NodeId(0));
        vfs.crash_power_loss(&mut rng, &DiskFaultConfig::default());
        assert_eq!(vfs.read_at("/wal.log", 0, 64).unwrap(), b"v2-data");
        assert_eq!(
            vfs.stat("/wal.log").unwrap().mtime_ns,
            1_000,
            "fdatasync must persist bytes without persisting non-size metadata timestamps"
        );

        // Full fsync (`sync_file`) must persist both bytes and updated mtime.
        vfs.write_at("/wal.log", 0, b"v3-full").unwrap();
        vfs.set_times("/wal.log", Some(9_000), Some(9_000), true)
            .unwrap();
        vfs.sync_file("/wal.log").unwrap();
        vfs.crash_power_loss(&mut rng, &DiskFaultConfig::default());
        assert_eq!(vfs.read_at("/wal.log", 0, 64).unwrap(), b"v3-full");
        assert_eq!(vfs.stat("/wal.log").unwrap().mtime_ns, 9_000);

        // First flush via fdatasync only (no prior fsync): crash must not keep unfsynced mtime.
        vfs.open_file("/fdatasync_only.log", true, false, true)
            .unwrap();
        vfs.write_at("/fdatasync_only.log", 0, b"first").unwrap();
        vfs.set_times("/fdatasync_only.log", Some(7_777), Some(7_777), true)
            .unwrap();
        vfs.sync_file_data("/fdatasync_only.log").unwrap();
        vfs.crash_power_loss(&mut rng, &DiskFaultConfig::default());
        assert_eq!(vfs.read_at("/fdatasync_only.log", 0, 64).unwrap(), b"first");
        assert_eq!(
            vfs.stat("/fdatasync_only.log").unwrap().mtime_ns,
            DET_VFS_EPOCH_NS
        );
    }

    #[test]
    fn cross_dir_rename_with_dst_sync_dir_never_duplicates_inode_on_crash() {
        let mut vfs = DetVfs::new();
        vfs.mkdir("/d1").unwrap();
        vfs.mkdir("/d2").unwrap();
        vfs.open_file("/d1/a", true, false, true).unwrap();
        vfs.write_at("/d1/a", 0, b"PAYLOAD").unwrap();
        vfs.sync_file("/d1/a").unwrap();
        vfs.sync_dir("/").unwrap();
        vfs.sync_dir("/d1").unwrap();
        vfs.sync_dir("/d2").unwrap();

        vfs.rename("/d1/a", "/d2/b").unwrap();
        vfs.sync_dir("/d2").unwrap();
        let mut rng = Seed64(77).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(&mut rng, &DiskFaultConfig::default());

        assert_eq!(vfs.read_at("/d2/b", 0, 16).unwrap(), b"PAYLOAD");
        assert_eq!(vfs.read_at("/d1/a", 0, 16), Err(VfsError::NotFound));
    }

    #[test]
    fn ext4_ordered_rename_over_durable_and_sync_dir_does_not_truncate_to_zero() {
        let mut vfs = DetVfs::new();
        vfs.set_disk_faults(DiskFaultConfig {
            persistence_profile: PersistenceProfile::Ext4Ordered,
            ..Default::default()
        });
        vfs.open_file("/dst", true, false, true).unwrap();
        vfs.write_at("/dst", 0, b"OLD_DATA").unwrap();
        vfs.sync_file("/dst").unwrap();
        vfs.sync_dir("/").unwrap();

        vfs.open_file("/tmp", true, false, true).unwrap();
        vfs.write_at("/tmp", 0, b"NEW_ORDERED").unwrap();
        vfs.rename("/tmp", "/dst").unwrap();
        vfs.sync_dir("/").unwrap();

        let mut rng = Seed64(78).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(
            &mut rng,
            &DiskFaultConfig {
                persistence_profile: PersistenceProfile::Ext4Ordered,
                ..Default::default()
            },
        );
        assert_eq!(vfs.read_at("/dst", 0, 32).unwrap(), b"NEW_ORDERED");
    }

    #[test]
    fn fdatasync_only_crash_restores_vfs_epoch_not_zero() {
        let mut vfs = DetVfs::new();
        vfs.set_clock_ns(DET_VFS_EPOCH_NS + 9_000);
        vfs.open_file("/log", true, false, true).unwrap();
        vfs.write_at("/log", 0, b"LOG").unwrap();
        vfs.sync_file_data("/log").unwrap();
        let mut rng = Seed64(79).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(&mut rng, &DiskFaultConfig::default());
        let st = vfs.stat("/log").unwrap();
        assert_eq!(st.mtime_ns, DET_VFS_EPOCH_NS);
    }

    #[test]
    fn orphan_inode_applies_bitrot_and_stamps_mtime_on_write() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/tmp.dat", true, false, true).unwrap();
        vfs.write_at("/tmp.dat", 0, &[0x55u8; 64]).unwrap();
        let ino = vfs.stat("/tmp.dat").unwrap().ino;
        vfs.retain_open_inode(ino);
        vfs.unlink("/tmp.dat").unwrap();
        vfs.set_disk_faults(DiskFaultConfig {
            read_bitrot_prob_ppm: 1_000_000,
            ..Default::default()
        });
        let corrupted = vfs.read_at_inode(ino, 0, 64).unwrap();
        assert_ne!(corrupted, vec![0x55u8; 64]);
        vfs.set_clock_ns(DET_VFS_EPOCH_NS + 42_000);
        vfs.write_at_inode(ino, 0, &[0xAAu8; 64]).unwrap();
        assert_eq!(
            vfs.stat_inode(ino).unwrap().mtime_ns,
            DET_VFS_EPOCH_NS + 42_000
        );
        vfs.release_open_inode(ino);
    }

    #[test]
    fn wipe_disk_clears_durable_and_cached_state() {
        let mut vfs = DetVfs::new();
        vfs.mkdir("/data").unwrap();
        vfs.open_file("/data/state.bin", true, false, true).unwrap();
        vfs.write_at("/data/state.bin", 0, b"durable-state")
            .unwrap();
        vfs.sync_file("/data/state.bin").unwrap();
        vfs.sync_dir("/data").unwrap();
        vfs.sync_dir("/").unwrap();

        vfs.wipe_disk();
        assert!(
            vfs.stat("/").is_ok(),
            "root directory must remain after wipe"
        );
        assert!(vfs.stat("/data/state.bin").is_err());
        assert!(vfs.stat("/data").is_err());
        let root_stat = vfs.stat("/").unwrap();
        assert_eq!(root_stat.mtime_ns, DET_VFS_EPOCH_NS);
        let snap = vfs.snapshot();
        vfs.open_file("/after.txt", true, false, true).unwrap();
        vfs.restore(&snap);
        assert!(vfs.stat("/after.txt").is_err());
        assert_eq!(vfs.stat("/").unwrap().mtime_ns, DET_VFS_EPOCH_NS);

        let mut rng = detwasm_types::Seed64(7).derive_disk_rng(detwasm_types::NodeId(0));
        vfs.crash_power_loss(&mut rng, &DiskFaultConfig::default());
        assert!(vfs.stat("/data/state.bin").is_err());
    }

    #[test]
    fn durable_times_migrated_across_dir_rename_for_fdatasync_rollback() {
        let mut vfs = DetVfs::new();
        vfs.mkdir("/a").unwrap();
        vfs.open_file("/a/wal.log", true, false, true).unwrap();
        vfs.write_at("/a/wal.log", 0, b"v1").unwrap();
        vfs.set_times("/a/wal.log", Some(2_000), Some(2_000), true)
            .unwrap();
        vfs.sync_file("/a/wal.log").unwrap();
        vfs.sync_dir("/a").unwrap();
        vfs.sync_dir("/").unwrap();

        vfs.rename("/a", "/b").unwrap();
        vfs.sync_dir("/").unwrap();

        vfs.write_at("/b/wal.log", 0, b"v2").unwrap();
        vfs.set_times("/b/wal.log", Some(8_000), Some(8_000), true)
            .unwrap();
        vfs.sync_file_data("/b/wal.log").unwrap();

        let mut rng = detwasm_types::Seed64(9).derive_disk_rng(detwasm_types::NodeId(0));
        vfs.crash_power_loss(&mut rng, &DiskFaultConfig::default());
        assert_eq!(vfs.read_at("/b/wal.log", 0, 16).unwrap(), b"v2");
        assert_eq!(
            vfs.stat("/b/wal.log").unwrap().mtime_ns,
            2_000,
            "durable_times must migrate across directory rename so fdatasync rolls back mtime"
        );
    }

    #[test]
    fn hard_links_never_diverge_in_size_or_bytes_under_size_dirty_power_loss() {
        let mut base = DetVfs::new();
        base.open_file("/a.bin", true, false, true).unwrap();
        base.write_at("/a.bin", 0, &[0xAAu8; 1024]).unwrap();
        base.sync_file("/a.bin").unwrap();
        base.link_at("/a.bin", "/b.bin", false).unwrap();
        base.sync_dir("/").unwrap();
        // Unsynced truncate sets size_dirty on both hard-link paths.
        base.set_size("/a.bin", 256).unwrap();

        for seed in 1..=64u64 {
            let mut v = base.clone();
            let mut rng = Seed64(seed).derive_disk_rng(NodeId(0));
            v.crash_power_loss(
                &mut rng,
                &DiskFaultConfig {
                    torn_write_prob_ppm: 500_000,
                    ..Default::default()
                },
            );
            let a = v.read_at("/a.bin", 0, 2048).unwrap();
            let b = v.read_at("/b.bin", 0, 2048).unwrap();
            assert_eq!(a, b, "hard links /a.bin and /b.bin diverged on seed {seed}");
        }
    }

    #[test]
    fn errseq_cursor_reports_fsyncgate_once_per_fd_and_sync_dir_supports_phantom_writes() {
        let mut vfs = DetVfs::new();
        vfs.open_file("/eio.bin", true, false, true).unwrap();
        vfs.write_at("/eio.bin", 0, b"data").unwrap();
        let ino = vfs.stat("/eio.bin").unwrap().ino;
        let mut fd1_cursor = vfs.current_errseq(ino);
        let mut fd2_cursor = vfs.current_errseq(ino);
        assert_eq!(fd1_cursor, 0);

        vfs.inject_next_sync_eio();
        assert_eq!(vfs.sync_file("/eio.bin"), Err(VfsError::Io));
        assert!(vfs.check_and_advance_errseq(ino, &mut fd1_cursor));
        assert!(!vfs.check_and_advance_errseq(ino, &mut fd1_cursor));
        assert!(vfs.check_and_advance_errseq(ino, &mut fd2_cursor));
        let mut crash_rng = Seed64(2).derive_disk_rng(NodeId(0));
        vfs.crash_power_loss(&mut crash_rng, &DiskFaultConfig::default());
        assert_eq!(
            vfs.current_errseq(ino),
            0,
            "volatile errseq_t state must clear on power loss"
        );

        // sync_dir phantom_write_prob_ppm = 1_000_000 returns Ok(()) while dropping pending mkdir on crash.
        let mut pvfs = DetVfs::new();
        pvfs.set_disk_faults(DiskFaultConfig {
            phantom_write_prob_ppm: 1_000_000,
            ..Default::default()
        });
        pvfs.mkdir("/ghost_dir").unwrap();
        assert_eq!(pvfs.sync_dir("/"), Ok(()));
        assert_eq!(pvfs.phantom_syncs(), 1);
        let mut rng = Seed64(1).derive_disk_rng(NodeId(0));
        pvfs.crash_power_loss(&mut rng, &DiskFaultConfig::default());
        assert!(pvfs.stat("/ghost_dir").is_err());
    }

    #[test]
    fn vfs_snapshot_diff_tracks_files_dirs_symlinks_sector_flags_and_caps() {
        let mut vfs = DetVfs::new();
        let snap0 = vfs.snapshot();
        assert_eq!(snap0.diff(&snap0).total_changes, 0);
        assert!(snap0.diff(&snap0).entries.is_empty());

        // Add directory, symlink, and dirty file.
        vfs.mkdir("/data").unwrap();
        vfs.symlink("/data/wal.log", "/latest").unwrap();
        vfs.open_file("/data/wal.log", true, false, true).unwrap();
        vfs.write_at("/data/wal.log", 0, &[0xABu8; 600]).unwrap();
        let snap1 = vfs.snapshot();

        let d01 = snap0.diff(&snap1);
        assert!(!d01.truncated);
        assert_eq!(d01.total_changes, 3);
        let wal = d01
            .entries
            .iter()
            .find(|e| e.path == "/data/wal.log")
            .expect("wal.log entry missing");
        assert_eq!(wal.node_kind, VfsNodeKind::File);
        assert_eq!(wal.change, VfsChangeKind::Added);
        assert_eq!(wal.before_size, None);
        assert_eq!(wal.after_size, Some(600));
        assert!(!wal.durable_changed);
        assert!(wal.page_cache_changed);
        assert_eq!(wal.after_flags.dirty_sectors, vec![0, 1]);

        let dir = d01
            .entries
            .iter()
            .find(|e| e.path == "/data")
            .expect("/data dir missing");
        assert_eq!(dir.node_kind, VfsNodeKind::Dir);
        assert_eq!(dir.change, VfsChangeKind::Added);

        let sym = d01
            .entries
            .iter()
            .find(|e| e.path == "/latest")
            .expect("/latest symlink missing");
        assert_eq!(sym.node_kind, VfsNodeKind::Symlink);
        assert_eq!(sym.symlink_after.as_deref(), Some("/data/wal.log"));

        // Sync flushes durable bytes and clears dirty sectors.
        vfs.sync_file("/data/wal.log").unwrap();
        let snap2 = vfs.snapshot();
        let d12 = snap1.diff(&snap2);
        assert_eq!(d12.total_changes, 1);
        assert_eq!(d12.entries[0].path, "/data/wal.log");
        assert_eq!(d12.entries[0].change, VfsChangeKind::Modified);
        assert!(d12.entries[0].durable_changed);
        assert!(d12.entries[0].after_flags.dirty_sectors.is_empty());

        // Unlink and verify removal.
        vfs.unlink("/data/wal.log").unwrap();
        let snap3 = vfs.snapshot();
        let d23 = snap2.diff(&snap3);
        let removed = d23
            .entries
            .iter()
            .find(|e| e.path == "/data/wal.log")
            .expect("removed wal.log missing");
        assert_eq!(removed.change, VfsChangeKind::Removed);
        assert_eq!(removed.after_size, None);

        // Hard cap truncation check (max_nodes = 1).
        let capped = snap0.diff_bounded(&snap1, 1, DEFAULT_VFS_DIFF_MAX_BYTES);
        assert!(capped.truncated);
        assert_eq!(capped.total_changes, 3);
        assert_eq!(capped.entries.len(), 1);
    }
}
