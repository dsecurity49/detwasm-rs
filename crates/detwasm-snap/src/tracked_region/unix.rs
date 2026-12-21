#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Unix `mprotect` + POSIX signal-handler dirty-page tracking backend.

use std::io;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::delta::{simd_page_is_zero_4k, simd_pages_equal_4k};
use crate::page_tree::{MAX_PAGE_TREE_BYTES, PageTree, SNAP_PAGE_SIZE};
use crate::tracked_region::{DirtyBackendTier, SMALL_HEAP_THRESHOLD, probe_dirty_backend_tier};

/// Process-global approximate VMA split counter kept below Linux's default `vm.max_map_count` (`65530`).
static GLOBAL_VMA_SPLITS: AtomicUsize = AtomicUsize::new(0);
const GLOBAL_VMA_SPLIT_LIMIT: usize = 48_000;

enum RearmOutcome {
    Armed,
    DegradedAfterRollback(io::Error),
}

#[cfg(target_os = "linux")]
mod pagemap_scan {
    use std::io;
    use std::sync::atomic::{AtomicBool, Ordering};

    const UFFD_USER_MODE_ONLY: libc::c_long = 1;
    const UFFD_API: u64 = 0xAA;
    const UFFD_FEATURE_WP_ASYNC: u64 = 1 << 15;
    const UFFDIO_API: libc::c_ulong = 0xC018_AA3F;
    const UFFDIO_REGISTER: libc::c_ulong = 0xC020_AA00;
    const UFFDIO_REGISTER_MODE_WP: u64 = 1 << 1;
    const UFFDIO_REGISTER_IOCTL_WP: u64 = 1 << 6;
    const UFFDIO_WRITEPROTECT: libc::c_ulong = 0xC018_AA06;
    const UFFDIO_WRITEPROTECT_MODE_WP: u64 = 1 << 0;

    const PAGEMAP_SCAN: libc::c_ulong = 0xC060_6610;
    const PM_SCAN_WP_MATCHING: u64 = 1 << 0;
    const PM_SCAN_CHECK_WPASYNC: u64 = 1 << 1;
    const PAGE_IS_WRITTEN: u64 = 1 << 1;

    #[repr(C)]
    struct UffdioApi {
        api: u64,
        features: u64,
        ioctls: u64,
    }

    #[repr(C)]
    struct UffdioRange {
        start: u64,
        len: u64,
    }

    #[repr(C)]
    struct UffdioRegister {
        range: UffdioRange,
        mode: u64,
        ioctls: u64,
    }

    #[repr(C)]
    struct UffdioWriteProtect {
        range: UffdioRange,
        mode: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct PageRegion {
        start: u64,
        end: u64,
        categories: u64,
    }

    #[repr(C)]
    struct PmScanArg {
        size: u64,
        flags: u64,
        start: u64,
        end: u64,
        walk_end: u64,
        vec: u64,
        vec_len: u64,
        max_pages: u64,
        category_inverted: u64,
        category_mask: u64,
        category_anyof_mask: u64,
        return_mask: u64,
    }

    /// Linux >= 6.7 `userfaultfd(UFFD_FEATURE_WP_ASYNC)` + `/proc/self/pagemap` `PAGEMAP_SCAN`
    /// zero-`SIGSEGV`, zero-VMA-split dirty-page tracking handle.
    pub(super) struct PagemapScanState {
        uffd: libc::c_int,
        pagemap_fd: libc::c_int,
        initial_armed: AtomicBool,
    }

    impl PagemapScanState {
        pub(super) fn try_init(base: usize, reserved_capacity: usize) -> Option<Self> {
            if reserved_capacity == 0 {
                return None;
            }
            // SAFETY: non-blocking user-mode-only userfaultfd creation.
            let uffd = unsafe {
                libc::syscall(
                    libc::SYS_userfaultfd,
                    (libc::O_CLOEXEC | libc::O_NONBLOCK) as libc::c_long | UFFD_USER_MODE_ONLY,
                )
            } as libc::c_int;
            if uffd < 0 {
                return None;
            }
            let mut api = UffdioApi {
                api: UFFD_API,
                features: UFFD_FEATURE_WP_ASYNC,
                ioctls: 0,
            };
            let rc = unsafe { libc::ioctl(uffd, UFFDIO_API as _, &mut api as *mut UffdioApi) };
            if rc != 0 || (api.features & UFFD_FEATURE_WP_ASYNC) == 0 {
                unsafe { libc::close(uffd) };
                return None;
            }
            let mut reg = UffdioRegister {
                range: UffdioRange {
                    start: base as u64,
                    len: reserved_capacity as u64,
                },
                mode: UFFDIO_REGISTER_MODE_WP,
                ioctls: 0,
            };
            let rc =
                unsafe { libc::ioctl(uffd, UFFDIO_REGISTER as _, &mut reg as *mut UffdioRegister) };
            if rc != 0 || (reg.ioctls & UFFDIO_REGISTER_IOCTL_WP) == 0 {
                unsafe { libc::close(uffd) };
                return None;
            }
            static SHARED_PAGEMAP_FD: std::sync::atomic::AtomicI32 =
                std::sync::atomic::AtomicI32::new(-1);
            let mut pagemap_fd = SHARED_PAGEMAP_FD.load(Ordering::Acquire);
            if pagemap_fd < 0 {
                let opened = unsafe {
                    libc::open(
                        c"/proc/self/pagemap".as_ptr(),
                        libc::O_RDONLY | libc::O_CLOEXEC,
                    )
                };
                if opened < 0 {
                    unsafe { libc::close(uffd) };
                    return None;
                }
                match SHARED_PAGEMAP_FD.compare_exchange(
                    -1,
                    opened,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => pagemap_fd = opened,
                    Err(existing) => {
                        unsafe { libc::close(opened) };
                        pagemap_fd = existing;
                    }
                }
            }
            // Probe PAGEMAP_SCAN ioctl on a 1-page range so kernels lacking PAGEMAP_SCAN
            // (e.g. Linux 6.1–6.6) fall back cleanly at initialization rather than at snapshot time.
            let probe_len = super::host_os_page_size().min(reserved_capacity);
            let mut probe_regions = [PageRegion::default(); 1];
            let mut probe_ok = false;
            for _ in 0..8 {
                let mut arg = PmScanArg {
                    size: std::mem::size_of::<PmScanArg>() as u64,
                    flags: PM_SCAN_CHECK_WPASYNC,
                    start: base as u64,
                    end: (base as u64).saturating_add(probe_len as u64),
                    walk_end: 0,
                    vec: probe_regions.as_mut_ptr() as u64,
                    vec_len: 1,
                    max_pages: 0,
                    category_inverted: 0,
                    category_mask: PAGE_IS_WRITTEN,
                    category_anyof_mask: 0,
                    return_mask: PAGE_IS_WRITTEN,
                };
                let prc = unsafe {
                    libc::ioctl(pagemap_fd, PAGEMAP_SCAN as _, &mut arg as *mut PmScanArg)
                };
                if prc >= 0 {
                    probe_ok = true;
                    break;
                }
                if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    break;
                }
            }
            if !probe_ok {
                unsafe {
                    libc::close(uffd);
                }
                return None;
            }
            Some(Self {
                uffd,
                pagemap_fd,
                initial_armed: AtomicBool::new(false),
            })
        }

        pub(super) fn is_initial_armed(&self) -> bool {
            self.initial_armed.load(Ordering::Acquire)
        }

        pub(super) fn mark_initial_armed(&self) {
            self.initial_armed.store(true, Ordering::Release);
        }

        pub(super) fn reset_initial_armed(&self) {
            self.initial_armed.store(false, Ordering::Release);
        }

        pub(super) fn write_protect_range(&self, start: usize, len: usize) -> io::Result<()> {
            if len == 0 {
                return Ok(());
            }
            let mut wp = UffdioWriteProtect {
                range: UffdioRange {
                    start: start as u64,
                    len: len as u64,
                },
                mode: UFFDIO_WRITEPROTECT_MODE_WP,
            };
            let rc = unsafe {
                libc::ioctl(
                    self.uffd,
                    UFFDIO_WRITEPROTECT as _,
                    &mut wp as *mut UffdioWriteProtect,
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }

        pub(super) fn scan_and_rearm_written_os_pages(
            &self,
            base: usize,
            active_len: usize,
            os_page_shift: u32,
            out: &mut Vec<usize>,
        ) -> io::Result<()> {
            out.clear();
            if active_len == 0 {
                return Ok(());
            }
            let mut regions = [PageRegion::default(); 256];
            let end_addr = (base + active_len) as u64;
            let mut cursor = base as u64;
            let page_size = 1u64 << os_page_shift;

            while cursor < end_addr {
                let mut arg = PmScanArg {
                    size: std::mem::size_of::<PmScanArg>() as u64,
                    flags: PM_SCAN_WP_MATCHING | PM_SCAN_CHECK_WPASYNC,
                    start: cursor,
                    end: end_addr,
                    walk_end: 0,
                    vec: regions.as_mut_ptr() as u64,
                    vec_len: regions.len() as u64,
                    max_pages: 0,
                    category_inverted: 0,
                    category_mask: PAGE_IS_WRITTEN,
                    category_anyof_mask: 0,
                    return_mask: PAGE_IS_WRITTEN,
                };
                let count = loop {
                    let rc = unsafe {
                        libc::ioctl(
                            self.pagemap_fd,
                            PAGEMAP_SCAN as _,
                            &mut arg as *mut PmScanArg,
                        )
                    };
                    if rc >= 0 {
                        break rc;
                    }
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                };
                for reg in &regions[..(count as usize).min(regions.len())] {
                    if (reg.categories & PAGE_IS_WRITTEN) == 0 {
                        continue;
                    }
                    let mut addr = reg.start.max(base as u64);
                    let reg_end = reg.end.min(end_addr);
                    while addr < reg_end {
                        out.push(((addr as usize) - base) >> os_page_shift);
                        addr = addr.saturating_add(page_size);
                    }
                }
                if arg.walk_end <= cursor {
                    return Err(io::Error::other(
                        "PAGEMAP_SCAN walk_end failed to advance cursor",
                    ));
                }
                cursor = arg.walk_end;
            }
            Ok(())
        }
    }

    impl Drop for PagemapScanState {
        fn drop(&mut self) {
            // `pagemap_fd` is process-wide and intentionally kept open across regions.
            unsafe {
                libc::close(self.uffd);
            }
        }
    }
}

#[inline]
fn saturating_sub_global_vma_splits(delta: usize) {
    if delta == 0 {
        return;
    }
    let mut cur = GLOBAL_VMA_SPLITS.load(Ordering::Relaxed);
    loop {
        let next = cur.saturating_sub(delta);
        match GLOBAL_VMA_SPLITS.compare_exchange_weak(
            cur,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => break,
            Err(observed) => cur = observed,
        }
    }
}

/// Queries the host OS hardware page size (4 KiB on Linux x86_64, 16 KiB on Apple Silicon).
pub fn host_os_page_size() -> usize {
    // SAFETY: sysconf(_SC_PAGESIZE) is thread-safe and always returns > 0 on POSIX.
    let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(sz > 0, "invalid OS page size");
    sz as usize
}

/// Async-signal-safe dirty-page tracker over a pinned `mmap` linear-memory region.
///
/// Virtual address layout:
/// - `[base, base + active_len)` — active Wasm linear memory (`PROT_READ` when armed,
///   `PROT_READ | PROT_WRITE` once dirtied).
/// - `[base + active_len, base + reserved + guard)` — `PROT_NONE` growth reservation
///   and Wasmtime out-of-bounds guard region.
pub struct TrackedRegion {
    base: NonNull<u8>,
    total_mmap_len: usize,
    reserved_capacity: usize,
    os_page_size: usize,
    os_page_shift: u32,
    active_len: AtomicUsize,
    /// Level-1 summary bitmap: bit `k` is set iff `dirty_bitmap[k]` may be non-zero.
    /// Allows `drain_dirty_os_pages` to skip 4,096 clean OS pages per `TZCNT` step.
    l1_summary: Box<[AtomicU64]>,
    /// Fixed pre-allocated level-0 bitmap (1 bit per OS page across `reserved_capacity`).
    dirty_bitmap: Box<[AtomicU64]>,
    /// Tracks approximate VMA splits to coalesce to 64 KiB Wasm pages if nearing `vm.max_map_count`.
    dirty_vma_count: AtomicUsize,
    vma_high_water: usize,
    /// When `true`, `mprotect(PROT_READ)` is bypassed and snapshots use fast SIMD full-scan diffing.
    degraded_full_scan: AtomicBool,
    /// When `true`, `degraded_full_scan` was selected purely because `initial_len <= SMALL_HEAP_THRESHOLD`
    /// and may be promoted automatically to hardware tracking when `grow_to` crosses the threshold.
    auto_promote_on_grow: AtomicBool,
    /// Optional Linux >= 6.7 `UFFD_FEATURE_WP_ASYNC` + `PAGEMAP_SCAN` zero-SIGSEGV backend.
    #[cfg(target_os = "linux")]
    pagemap_scan: Option<pagemap_scan::PagemapScanState>,
    /// Serializes host-side memory/metadata mutations (grow, snapshot, restore, mprotect)
    /// so `&self` methods are sound under `Sync`, while `handle_write_fault` remains lock-free.
    host_lock: Mutex<()>,
}

// SAFETY: `TrackedRegion` owns its mmap region, serializes all host-side memory/metadata
// operations via `host_lock`, and uses lock-free atomics for the async-signal-safe fault handler.
unsafe impl Send for TrackedRegion {}
unsafe impl Sync for TrackedRegion {}

impl TrackedRegion {
    /// Reserves `reserved_capacity + guard_size` bytes via anonymous `mmap` and activates
    /// the initial `initial_len` bytes as writable (`PROT_READ | PROT_WRITE`).
    ///
    /// All three lengths must be multiples of [`host_os_page_size()`] and
    /// `initial_len <= reserved_capacity`.
    pub fn new(
        initial_len: usize,
        reserved_capacity: usize,
        guard_size: usize,
    ) -> io::Result<Arc<Self>> {
        Self::new_inner(initial_len, reserved_capacity, guard_size, false)
    }

    fn new_inner(
        initial_len: usize,
        reserved_capacity: usize,
        guard_size: usize,
        try_pagemap_scan: bool,
    ) -> io::Result<Arc<Self>> {
        let os_page_size = host_os_page_size();
        if !os_page_size.is_power_of_two()
            || os_page_size < SNAP_PAGE_SIZE
            || initial_len > reserved_capacity
            || reserved_capacity > MAX_PAGE_TREE_BYTES
            || !initial_len.is_multiple_of(os_page_size)
            || !reserved_capacity.is_multiple_of(os_page_size)
            || !guard_size.is_multiple_of(os_page_size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TrackedRegion size or alignment",
            ));
        }

        let total_mmap_len = reserved_capacity
            .checked_add(guard_size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "mmap size overflow"))?;
        if total_mmap_len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "total_mmap_len must be > 0",
            ));
        }

        // Reserve the entire virtual address range as PROT_NONE so `base` never relocates on grow.
        // SAFETY: anonymous private mapping with PROT_NONE.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total_mmap_len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }

        let base =
            NonNull::new(ptr.cast::<u8>()).ok_or_else(|| io::Error::other("mmap returned null"))?;

        // Initial active bytes start as PROT_READ|PROT_WRITE so Wasm data-segment init works smoothly
        // before the first `arm_all_readonly()` call.
        if initial_len > 0 {
            let rc = unsafe {
                libc::mprotect(
                    base.as_ptr().cast(),
                    initial_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                )
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                unsafe { libc::munmap(base.as_ptr().cast(), total_mmap_len) };
                return Err(err);
            }
        }

        #[cfg(target_os = "linux")]
        let pagemap_scan = if try_pagemap_scan {
            pagemap_scan::PagemapScanState::try_init(base.as_ptr() as usize, reserved_capacity)
        } else {
            None
        };
        #[cfg(not(target_os = "linux"))]
        let _ = try_pagemap_scan;

        let max_os_pages = reserved_capacity / os_page_size;
        let words = max_os_pages.div_ceil(64).max(1);
        let l1_words = words.div_ceil(64).max(1);
        let l1_summary = (0..l1_words)
            .map(|_| AtomicU64::new(0))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let dirty_bitmap = (0..words)
            .map(|_| AtomicU64::new(0))
            .collect::<Vec<_>>()
            .into_boxed_slice();

        let region = Arc::new(Self {
            base,
            total_mmap_len,
            reserved_capacity,
            os_page_size,
            os_page_shift: os_page_size.trailing_zeros(),
            active_len: AtomicUsize::new(initial_len),
            l1_summary,
            dirty_bitmap,
            dirty_vma_count: AtomicUsize::new(0),
            vma_high_water: 4096,
            degraded_full_scan: AtomicBool::new(false),
            auto_promote_on_grow: AtomicBool::new(false),
            #[cfg(target_os = "linux")]
            pagemap_scan,
            host_lock: Mutex::new(()),
        });

        // Mark initial pages dirty until first snapshot arms them read-only / WP-async.
        let init_pages = initial_len / os_page_size;
        for p in 0..init_pages {
            region.set_dirty_bit(p);
        }

        Ok(region)
    }

    /// Creates a [`TrackedRegion`] configured for a specific [`DirtyBackendTier`].
    ///
    /// - [`DirtyBackendTier::PagemapScan`]: enables Linux >= 6.7 `UFFD_FEATURE_WP_ASYNC` +
    ///   `PAGEMAP_SCAN` when supported by the running kernel, falling back cleanly to
    ///   `MprotectSigsegv` otherwise.
    /// - [`DirtyBackendTier::SimdPageDiff`]: keeps all active pages writable and uses
    ///   zero-trap runtime-dispatched AVX2/NEON 4 KiB page diffing.
    pub fn new_with_tier(
        initial_len: usize,
        reserved_capacity: usize,
        guard_size: usize,
        tier: DirtyBackendTier,
    ) -> io::Result<Arc<Self>> {
        let try_pm = matches!(tier, DirtyBackendTier::PagemapScan);
        let region = Self::new_inner(initial_len, reserved_capacity, guard_size, try_pm)?;
        if matches!(tier, DirtyBackendTier::SimdPageDiff) {
            region.enable_full_scan_mode()?;
        }
        Ok(region)
    }

    /// Creates a [`TrackedRegion`] that selects the recommended tier for `initial_len`.
    ///
    /// When `MprotectSigsegv` is selected, starts in safe `SimdPageDiff` mode without silently
    /// arming `PROT_READ` on grow. Callers that install a `SIGSEGV`/`SIGBUS` write-fault handler
    /// should use [`Self::new_adaptive_with_signal_handler`] to opt into promotion past `8 MiB`.
    pub fn new_adaptive(
        initial_len: usize,
        reserved_capacity: usize,
        guard_size: usize,
    ) -> io::Result<Arc<Self>> {
        Self::new_adaptive_with_signal_handler(initial_len, reserved_capacity, guard_size, false)
    }

    /// Creates an adaptive [`TrackedRegion`], opting into `SimdPageDiff` -> `MprotectSigsegv`
    /// auto-promotion past [`SMALL_HEAP_THRESHOLD`] only when `has_signal_handler` is `true`.
    pub fn new_adaptive_with_signal_handler(
        initial_len: usize,
        reserved_capacity: usize,
        guard_size: usize,
        has_signal_handler: bool,
    ) -> io::Result<Arc<Self>> {
        let probed = probe_dirty_backend_tier();
        let try_pm = matches!(probed, DirtyBackendTier::PagemapScan);
        let region = Self::new_inner(initial_len, reserved_capacity, guard_size, try_pm)?;
        region.configure_adaptive_tier(probed, initial_len, has_signal_handler)?;
        Ok(region)
    }

    /// Applies adaptive tier fallback after runtime init: if `PagemapScan` failed to initialize,
    /// degrades to `MprotectSigsegv` policy so regions without a signal handler never arm `PROT_READ`.
    fn configure_adaptive_tier(
        &self,
        probed: DirtyBackendTier,
        initial_len: usize,
        has_signal_handler: bool,
    ) -> io::Result<()> {
        let effective = match probed {
            DirtyBackendTier::PagemapScan if self.has_pagemap_scan() => {
                DirtyBackendTier::PagemapScan
            }
            DirtyBackendTier::PagemapScan => DirtyBackendTier::MprotectSigsegv,
            other => other,
        };
        match effective {
            DirtyBackendTier::PagemapScan => {}
            DirtyBackendTier::SimdPageDiff => {
                self.enable_full_scan_mode()?;
            }
            DirtyBackendTier::MprotectSigsegv => {
                if initial_len <= SMALL_HEAP_THRESHOLD || !has_signal_handler {
                    self.enable_full_scan_mode()?;
                    if has_signal_handler {
                        self.auto_promote_on_grow.store(true, Ordering::Release);
                    }
                }
            }
        }
        Ok(())
    }

    #[inline]
    fn has_pagemap_scan(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.pagemap_scan.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Returns the active dirty-tracking tier currently used by this region.
    pub fn active_tier(&self) -> DirtyBackendTier {
        if self.degraded_full_scan.load(Ordering::Acquire) {
            DirtyBackendTier::SimdPageDiff
        } else if self.has_pagemap_scan() {
            DirtyBackendTier::PagemapScan
        } else {
            DirtyBackendTier::MprotectSigsegv
        }
    }

    /// Returns whether this region has degraded to zero-trap full-scan page diffing
    /// (for example after an `mprotect` `ENOMEM` or VMA exhaustion event).
    pub fn is_degraded_full_scan(&self) -> bool {
        self.degraded_full_scan.load(Ordering::Acquire)
    }

    /// Forces zero-trap full-scan page diffing (keeps active pages `PROT_READ | PROT_WRITE`).
    pub fn enable_full_scan_mode(&self) -> io::Result<()> {
        let _guard = self.host_lock.lock().unwrap_or_else(|e| e.into_inner());
        let len = self.active_len.load(Ordering::Acquire);
        if len > 0 {
            let rc = unsafe {
                libc::mprotect(
                    self.base.as_ptr().cast(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let prev = self.dirty_vma_count.swap(0, Ordering::Relaxed);
        saturating_sub_global_vma_splits(prev);
        self.auto_promote_on_grow.store(false, Ordering::Release);
        self.degraded_full_scan.store(true, Ordering::Release);
        Ok(())
    }

    /// Returns the pinned base pointer of the linear-memory mapping.
    pub fn base_ptr(&self) -> *mut u8 {
        self.base.as_ptr()
    }

    /// Returns the currently active linear-memory length in bytes.
    pub fn active_len(&self) -> usize {
        self.active_len.load(Ordering::Acquire)
    }

    /// Returns the maximum growth capacity reserved for this mapping in bytes.
    pub fn reserved_capacity(&self) -> usize {
        self.reserved_capacity
    }

    /// Returns the trailing `PROT_NONE` guard size in bytes.
    pub fn guard_bytes(&self) -> usize {
        self.total_mmap_len.saturating_sub(self.reserved_capacity)
    }

    /// Resets a uniquely owned region to a clean, zeroed `[0, new_active_len)` mapping so
    /// pooled actors can reuse the virtual reservation without `mmap`/`munmap` churn.
    pub fn reset_for_reuse(
        &self,
        new_active_len: usize,
        has_signal_handler: bool,
    ) -> io::Result<()> {
        {
            let _guard = self.host_lock.lock().unwrap_or_else(|e| e.into_inner());
            if new_active_len > self.reserved_capacity
                || new_active_len > MAX_PAGE_TREE_BYTES
                || !new_active_len.is_multiple_of(self.os_page_size)
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid reset_for_reuse length",
                ));
            }
            let old_len = self.active_len.load(Ordering::Acquire);
            if new_active_len > 0 {
                // SAFETY: `[0, new_active_len)` lies strictly within our reserved mmap region.
                let rc = unsafe {
                    libc::mprotect(
                        self.base.as_ptr().cast(),
                        new_active_len,
                        libc::PROT_READ | libc::PROT_WRITE,
                    )
                };
                if rc != 0 {
                    return Err(io::Error::last_os_error());
                }
                // Zero deterministically across Linux and macOS (avoid MADV_DONTNEED semantics drift).
                // SAFETY: `[0, new_active_len)` was just mapped RW above and caller holds unique ownership.
                unsafe {
                    std::ptr::write_bytes(self.base.as_ptr(), 0, new_active_len);
                }
            }
            if old_len > new_active_len {
                let tail_len = old_len - new_active_len;
                // Zero tail before PROT_NONE so a later grow_to() cannot leak prior instance bytes.
                // SAFETY: `[new_active_len, old_len)` lies inside our reserved mmap region and caller holds unique ownership.
                unsafe {
                    let tail_ptr = self.base.as_ptr().add(new_active_len);
                    if libc::mprotect(
                        tail_ptr.cast(),
                        tail_len,
                        libc::PROT_READ | libc::PROT_WRITE,
                    ) != 0
                    {
                        return Err(io::Error::last_os_error());
                    }
                    std::ptr::write_bytes(tail_ptr, 0, tail_len);
                    if libc::mprotect(tail_ptr.cast(), tail_len, libc::PROT_NONE) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
            }
            for w in self.dirty_bitmap.iter() {
                w.store(0, Ordering::Relaxed);
            }
            for s_word in self.l1_summary.iter() {
                s_word.store(0, Ordering::Relaxed);
            }
            let new_pages = new_active_len >> self.os_page_shift;
            for p_idx in 0..new_pages {
                self.set_dirty_bit(p_idx);
            }
            let prev_vma = self.dirty_vma_count.swap(0, Ordering::Relaxed);
            saturating_sub_global_vma_splits(prev_vma);
            #[cfg(target_os = "linux")]
            if let Some(pm) = self.pagemap_scan.as_ref() {
                pm.reset_initial_armed();
            }
            self.degraded_full_scan.store(false, Ordering::Release);
            self.auto_promote_on_grow.store(false, Ordering::Release);
            self.active_len.store(new_active_len, Ordering::Release);
        }
        self.configure_adaptive_tier(
            probe_dirty_backend_tier(),
            new_active_len,
            has_signal_handler,
        )?;
        Ok(())
    }

    /// Returns the host OS hardware page size in bytes.
    pub fn os_page_size(&self) -> usize {
        self.os_page_size
    }

    /// Grows active linear memory without moving [`Self::base_ptr`].
    ///
    /// Newly mapped pages are mapped `PROT_READ | PROT_WRITE` (demand-zeroed by the OS) so
    /// immediate Wasmtime/host writes never fault, and are either WP-armed under `PAGEMAP_SCAN`
    /// or marked dirty in the bitmap so the next snapshot captures and re-arms them.
    pub fn grow_to(&self, new_len: usize) -> io::Result<()> {
        let _guard = self.host_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.grow_to_locked(new_len)
    }

    fn grow_to_locked(&self, new_len: usize) -> io::Result<()> {
        let old_len = self.active_len.load(Ordering::Acquire);
        if new_len < old_len
            || new_len > self.reserved_capacity
            || new_len > MAX_PAGE_TREE_BYTES
            || !new_len.is_multiple_of(self.os_page_size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid grow_to length",
            ));
        }
        if new_len == old_len {
            return Ok(());
        }
        let delta = new_len - old_len;
        let promoting_from_small_heap =
            self.auto_promote_on_grow.load(Ordering::Acquire) && new_len > SMALL_HEAP_THRESHOLD;
        let degraded_now =
            self.degraded_full_scan.load(Ordering::Acquire) && !promoting_from_small_heap;
        // Always map newly grown pages RW so Wasmtime LinearMemory::grow_to and host-side
        // writes never fault on PROT_READ; dirty bits ensure the next snapshot diffs & re-arms them.
        let prot = libc::PROT_READ | libc::PROT_WRITE;
        // SAFETY: `[old_len, new_len)` lies strictly inside our reserved mmap region.
        let rc = unsafe { libc::mprotect(self.base.as_ptr().add(old_len).cast(), delta, prot) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut armed_by_pagemap = false;
        #[cfg(target_os = "linux")]
        if let Some(pm) = self.pagemap_scan.as_ref()
            && !degraded_now
            && pm.is_initial_armed()
        {
            if pm
                .write_protect_range(self.base.as_ptr() as usize + old_len, delta)
                .is_ok()
            {
                armed_by_pagemap = true;
            } else {
                self.degraded_full_scan.store(true, Ordering::Release);
            }
        }
        if !armed_by_pagemap && !degraded_now {
            let first_new = old_len >> self.os_page_shift;
            let end_new = new_len >> self.os_page_shift;
            for p in first_new..end_new {
                self.set_dirty_bit(p);
            }
        }
        if promoting_from_small_heap {
            // Transition cleanly from small-heap SimdPageDiff to hardware MprotectSigsegv:
            // all previously active RW pages `[0, old_len)` are marked dirty so the next
            // snapshot diffs them and re-arms them read-only without losing any prior writes.
            let old_pages = old_len >> self.os_page_shift;
            for p in 0..old_pages {
                self.set_dirty_bit(p);
            }
            self.auto_promote_on_grow.store(false, Ordering::Release);
            self.degraded_full_scan.store(false, Ordering::Release);
        }
        self.active_len.store(new_len, Ordering::Release);
        Ok(())
    }

    /// Arms the entire active region as `PROT_READ` (or `UFFD_FEATURE_WP_ASYNC` on Linux >= 6.7)
    /// and clears the dirty bitmap.
    pub fn arm_all_readonly(&self) -> io::Result<()> {
        let _guard = self.host_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.degraded_full_scan.load(Ordering::Acquire) {
            return Ok(());
        }
        let len = self.active_len.load(Ordering::Acquire);
        #[cfg(target_os = "linux")]
        if let Some(pm) = self.pagemap_scan.as_ref() {
            if len > 0 {
                if let Err(_err) = pm.write_protect_range(self.base.as_ptr() as usize, len) {
                    self.degraded_full_scan.store(true, Ordering::Release);
                    return Ok(());
                }
                pm.mark_initial_armed();
            }
            let active_words = (len >> self.os_page_shift)
                .div_ceil(64)
                .min(self.dirty_bitmap.len());
            let active_l1 = active_words.div_ceil(64).min(self.l1_summary.len());
            for w in &self.l1_summary[..active_l1] {
                w.store(0, Ordering::Relaxed);
            }
            for w in &self.dirty_bitmap[..active_words] {
                w.store(0, Ordering::Relaxed);
            }
            return Ok(());
        }
        if len > 0 {
            // SAFETY: `[0, len)` is mapped within our region.
            let rc = unsafe { libc::mprotect(self.base.as_ptr().cast(), len, libc::PROT_READ) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let active_words = (len >> self.os_page_shift)
            .div_ceil(64)
            .min(self.dirty_bitmap.len());
        let active_l1 = active_words.div_ceil(64).min(self.l1_summary.len());
        for w in &self.l1_summary[..active_l1] {
            w.store(0, Ordering::Relaxed);
        }
        for w in &self.dirty_bitmap[..active_words] {
            w.store(0, Ordering::Relaxed);
        }
        let prev = self.dirty_vma_count.swap(0, Ordering::Relaxed);
        saturating_sub_global_vma_splits(prev);
        Ok(())
    }

    /// Pre-dirties a byte range before host-side writes into Wasm memory.
    ///
    /// Prevents host-PC signal misses and avoids repeated `SIGSEGV` round-trips
    /// during bulk host copies (such as WASI `fd_read` or socket receives).
    pub fn mark_range_writable(&self, offset: usize, len: usize) -> io::Result<()> {
        let _guard = self.host_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.mark_range_writable_locked(offset, len)
    }

    fn mark_range_writable_locked(&self, offset: usize, len: usize) -> io::Result<()> {
        if len == 0 {
            return Ok(());
        }
        let active = self.active_len.load(Ordering::Acquire);
        let end = offset
            .checked_add(len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "range overflow"))?;
        if end > active {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "host write out of bounds",
            ));
        }
        let first_page = offset >> self.os_page_shift;
        let last_page = (end - 1) >> self.os_page_shift;
        let start_byte = first_page << self.os_page_shift;
        let span = (last_page - first_page + 1) << self.os_page_shift;

        if self.degraded_full_scan.load(Ordering::Acquire) {
            // Full-scan mode never drains `dirty_bitmap`; avoid planting stale bits.
            return Ok(());
        }
        #[cfg(target_os = "linux")]
        if let Some(pm) = self.pagemap_scan.as_ref() {
            // Once WP-async is armed, hardware tracks host writes automatically without bitmap bits.
            if !pm.is_initial_armed() {
                for p in first_page..=last_page {
                    self.set_dirty_bit(p);
                }
            }
            return Ok(());
        }

        // SAFETY: aligned subrange strictly inside active linear memory.
        let rc = unsafe {
            libc::mprotect(
                self.base.as_ptr().add(start_byte).cast(),
                span,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        // Splitting an interior run of a PROT_READ VMA turns 1 VMA into 3 (+2 net).
        self.dirty_vma_count.fetch_add(2, Ordering::Relaxed);
        GLOBAL_VMA_SPLITS.fetch_add(2, Ordering::Relaxed);
        for p in first_page..=last_page {
            self.set_dirty_bit(p);
        }
        Ok(())
    }

    /// Async-signal-safe write-fault handler for Wasmtime's `Store::set_signal_handler`.
    ///
    /// Returns `true` iff `fault_addr` was an in-bounds active read-only page that was
    /// promoted to `PROT_READ | PROT_WRITE`. Returns `false` for guard pages, already-dirty
    /// pages (preventing infinite signal loops), or unrelated addresses so Wasmtime traps cleanly.
    ///
    /// # Safety
    /// Must only be called from a POSIX signal handler context (or single-threaded tests);
    /// performs zero allocations, zero locks, and saves/restores thread-local `errno`.
    pub unsafe fn handle_write_fault(&self, fault_addr: usize) -> bool {
        let base = self.base.as_ptr() as usize;
        let active = self.active_len.load(Ordering::Acquire);
        if fault_addr < base || fault_addr >= base.saturating_add(active) {
            return false;
        }

        // Save host errno (async-signal-safe).
        let saved_errno = unsafe { read_errno() };

        let rel = fault_addr - base;
        let os_page = rel >> self.os_page_shift;
        // If already marked dirty/RW, this is a non-write or spurious fault; let Wasmtime trap.
        if self.is_dirty_bit_set(os_page) {
            unsafe { write_errno(saved_errno) };
            return false;
        }
        // Splitting an interior page of a PROT_READ VMA turns 1 VMA into 3 (+2 net).
        let vmas = self.dirty_vma_count.fetch_add(2, Ordering::Relaxed);
        let global_vmas = GLOBAL_VMA_SPLITS.fetch_add(2, Ordering::Relaxed);

        // Coalesce to 64 KiB Wasm-page granularity if local or process-global VMA count exceeds watermark.
        let (prot_start, prot_len, first_os_page, count_os_pages) = if (vmas >= self.vma_high_water
            || global_vmas >= GLOBAL_VMA_SPLIT_LIMIT)
            && self.os_page_size < 65536
        {
            let wasm_page_start = rel & !0xFFFF;
            let wasm_page_end = (wasm_page_start + 65536).min(active);
            let len = wasm_page_end - wasm_page_start;
            (
                base + wasm_page_start,
                len,
                wasm_page_start >> self.os_page_shift,
                len >> self.os_page_shift,
            )
        } else {
            let page_start = os_page << self.os_page_shift;
            (base + page_start, self.os_page_size, os_page, 1)
        };

        let rc = unsafe {
            libc::mprotect(
                prot_start as *mut libc::c_void,
                prot_len,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        };

        if rc != 0 {
            // Roll back speculative VMA accounting and attempt coalescing whole-region RW
            // recovery so VMA exhaustion (`ENOMEM`) degrades deterministically instead of
            // causing a spurious guest OOB trap.
            self.dirty_vma_count.fetch_sub(2, Ordering::Relaxed);
            saturating_sub_global_vma_splits(2);
            let recover_rc = unsafe {
                libc::mprotect(
                    self.base.as_ptr().cast(),
                    active,
                    libc::PROT_READ | libc::PROT_WRITE,
                )
            };
            unsafe { write_errno(saved_errno) };
            if recover_rc == 0 {
                let prev = self.dirty_vma_count.swap(0, Ordering::Relaxed);
                saturating_sub_global_vma_splits(prev);
                self.degraded_full_scan.store(true, Ordering::Release);
                return true;
            }
            return false;
        }

        unsafe { write_errno(saved_errno) };

        for p in first_os_page..(first_os_page + count_os_pages) {
            self.set_dirty_bit(p);
        }
        true
    }

    #[inline]
    fn is_dirty_bit_set(&self, os_page: usize) -> bool {
        let word = os_page >> 6;
        let bit = os_page & 63;
        self.dirty_bitmap
            .get(word)
            .is_some_and(|w| (w.load(Ordering::Acquire) & (1u64 << bit)) != 0)
    }

    #[inline]
    fn set_dirty_bit(&self, os_page: usize) {
        let word = os_page >> 6;
        let bit = os_page & 63;
        if let Some(w) = self.dirty_bitmap.get(word) {
            w.fetch_or(1u64 << bit, Ordering::Release);
            let l1_word = word >> 6;
            let l1_bit = word & 63;
            if let Some(l1) = self.l1_summary.get(l1_word) {
                l1.fetch_or(1u64 << l1_bit, Ordering::Release);
            }
        }
    }

    #[inline]
    fn clear_dirty_bit(&self, os_page: usize) {
        let word = os_page >> 6;
        let bit = os_page & 63;
        if let Some(w) = self.dirty_bitmap.get(word) {
            // Leave `l1_summary` conservative here so a concurrent `set_dirty_bit` in the same
            // 64-bit word can never have its summary bit cleared; quiescent rearm resets `l1_summary`.
            w.fetch_and(!(1u64 << bit), Ordering::Release);
        }
    }

    /// Collects all dirty OS page indices (sorted ascending) without clearing any bitmap bits.
    fn peek_dirty_os_pages(&self, out: &mut Vec<usize>) {
        out.clear();
        let active_words = (self.active_len() >> self.os_page_shift)
            .div_ceil(64)
            .min(self.dirty_bitmap.len());
        let active_l1 = active_words.div_ceil(64).min(self.l1_summary.len());
        for (l1_idx, l1_word) in self.l1_summary[..active_l1].iter().enumerate() {
            let mut summary_bits = l1_word.load(Ordering::Acquire);
            while summary_bits != 0 {
                let l1_tz = summary_bits.trailing_zeros() as usize;
                summary_bits &= summary_bits - 1;
                let word_idx = (l1_idx << 6) + l1_tz;
                if word_idx >= active_words {
                    continue;
                }
                let mut bits = self.dirty_bitmap[word_idx].load(Ordering::Acquire);
                while bits != 0 {
                    let tz = bits.trailing_zeros() as usize;
                    out.push((word_idx << 6) + tz);
                    bits &= bits - 1;
                }
            }
        }
    }

    /// Drains all dirty OS page indices into `out` (sorted ascending) using the 2-level
    /// hierarchical bitmap (`l1_summary` -> `dirty_bitmap`) and clears drained bits.
    pub fn drain_dirty_os_pages(&self, out: &mut Vec<usize>) {
        out.clear();
        let active_words = (self.active_len() >> self.os_page_shift)
            .div_ceil(64)
            .min(self.dirty_bitmap.len());
        let active_l1 = active_words.div_ceil(64).min(self.l1_summary.len());
        for (l1_idx, l1_word) in self.l1_summary[..active_l1].iter().enumerate() {
            let mut summary_bits = l1_word.swap(0, Ordering::AcqRel);
            while summary_bits != 0 {
                let l1_tz = summary_bits.trailing_zeros() as usize;
                summary_bits &= summary_bits - 1;
                let word_idx = (l1_idx << 6) + l1_tz;
                if word_idx >= active_words {
                    continue;
                }
                let mut bits = self.dirty_bitmap[word_idx].swap(0, Ordering::AcqRel);
                while bits != 0 {
                    let tz = bits.trailing_zeros() as usize;
                    out.push((word_idx << 6) + tz);
                    bits &= bits - 1;
                }
            }
        }
    }

    fn sub_vma_splits(&self, delta: usize) {
        let mut cur = self.dirty_vma_count.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_sub(delta);
            let removed = cur - next;
            match self.dirty_vma_count.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    saturating_sub_global_vma_splits(removed);
                    break;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    fn has_any_dirty_bits(&self) -> bool {
        let active_words = (self.active_len() >> self.os_page_shift)
            .div_ceil(64)
            .min(self.dirty_bitmap.len());
        self.dirty_bitmap[..active_words]
            .iter()
            .any(|w| w.load(Ordering::Acquire) != 0)
    }

    /// Re-arms only the given sorted OS pages to `PROT_READ`, coalescing contiguous runs
    /// to minimize `mprotect` syscalls and VMA fragmentation.
    ///
    /// Clears each run's dirty bits strictly *after* `mprotect(PROT_READ)` succeeds.
    /// If any run fails (for example `ENOMEM` under VMA exhaustion), rolls back to
    /// `PROT_READ | PROT_WRITE` and degrades cleanly to zero-trap full-scan page diffing.
    pub fn rearm_os_pages_readonly(&self, sorted_os_pages: &[usize]) -> io::Result<()> {
        let _guard = self.host_lock.lock().unwrap_or_else(|e| e.into_inner());
        match self.rearm_os_pages_readonly_locked(sorted_os_pages)? {
            RearmOutcome::Armed => Ok(()),
            RearmOutcome::DegradedAfterRollback(err) => Err(err),
        }
    }

    fn rearm_os_pages_readonly_locked(
        &self,
        sorted_os_pages: &[usize],
    ) -> io::Result<RearmOutcome> {
        let real_mprotect = |ptr: *mut libc::c_void, len: usize, prot: libc::c_int| unsafe {
            if libc::mprotect(ptr, len, prot) == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        };
        self.rearm_os_pages_readonly_with_rollback(sorted_os_pages, real_mprotect, real_mprotect)
    }

    #[cfg(test)]
    fn rearm_os_pages_readonly_with<F>(
        &self,
        sorted_os_pages: &[usize],
        protect_fn: F,
    ) -> io::Result<()>
    where
        F: FnMut(*mut libc::c_void, usize, libc::c_int) -> io::Result<()>,
    {
        let real_rollback = |ptr: *mut libc::c_void, len: usize, prot: libc::c_int| unsafe {
            if libc::mprotect(ptr, len, prot) == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        };
        match self.rearm_os_pages_readonly_with_rollback(
            sorted_os_pages,
            protect_fn,
            real_rollback,
        )? {
            RearmOutcome::Armed => Ok(()),
            RearmOutcome::DegradedAfterRollback(err) => Err(err),
        }
    }

    fn rearm_os_pages_readonly_with_rollback<F, R>(
        &self,
        sorted_os_pages: &[usize],
        mut protect_fn: F,
        mut rollback_fn: R,
    ) -> io::Result<RearmOutcome>
    where
        F: FnMut(*mut libc::c_void, usize, libc::c_int) -> io::Result<()>,
        R: FnMut(*mut libc::c_void, usize, libc::c_int) -> io::Result<()>,
    {
        if self.degraded_full_scan.load(Ordering::Acquire) || sorted_os_pages.is_empty() {
            return Ok(RearmOutcome::Armed);
        }
        let active_len = self.active_len();
        let active_pages = active_len >> self.os_page_shift;
        if sorted_os_pages.iter().any(|&p| p >= active_pages) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "rearm_os_pages_readonly page index out of active bounds",
            ));
        }
        let mut rearmed_runs = 0usize;
        let mut i = 0;
        while i < sorted_os_pages.len() {
            let run_start_idx = i;
            let start = sorted_os_pages[i];
            let mut end = start;
            while i + 1 < sorted_os_pages.len() && sorted_os_pages[i + 1] == end + 1 {
                i += 1;
                end = sorted_os_pages[i];
            }
            let offset = start << self.os_page_shift;
            let len = (end - start + 1) << self.os_page_shift;
            // SAFETY: validated `start <= end < active_pages`, so `[offset, offset + len)` lies within `[0, active_len)`.
            let ptr = unsafe { self.base.as_ptr().add(offset).cast() };
            if let Err(err) = protect_fn(ptr, len, libc::PROT_READ) {
                // Always restore un-rearmed dirty bits and degrade to full-scan before attempting
                // coalescing RW rollback, so even rollback failure leaves state consistent.
                for &p in &sorted_os_pages[run_start_idx..] {
                    self.set_dirty_bit(p);
                }
                self.degraded_full_scan.store(true, Ordering::Release);
                if active_len > 0
                    && let Err(rb_err) = rollback_fn(
                        self.base.as_ptr().cast(),
                        active_len,
                        libc::PROT_READ | libc::PROT_WRITE,
                    )
                {
                    // Partial rearm without coalescing rollback: only subtract rearmed runs.
                    self.sub_vma_splits(rearmed_runs.saturating_mul(2));
                    return Err(rb_err);
                }
                let prev = self.dirty_vma_count.swap(0, Ordering::Relaxed);
                saturating_sub_global_vma_splits(prev);
                return Ok(RearmOutcome::DegradedAfterRollback(err));
            }
            // Clear dirty bits for this extent ONLY after mprotect(PROT_READ) succeeded.
            for &p in &sorted_os_pages[run_start_idx..=i] {
                self.clear_dirty_bit(p);
            }
            rearmed_runs += 1;
            i += 1;
        }
        if !self.has_any_dirty_bits() {
            let active_words = (self.active_len() >> self.os_page_shift)
                .div_ceil(64)
                .min(self.dirty_bitmap.len());
            let active_l1 = active_words.div_ceil(64).min(self.l1_summary.len());
            for w in &self.l1_summary[..active_l1] {
                w.store(0, Ordering::Release);
            }
            let prev = self.dirty_vma_count.swap(0, Ordering::Relaxed);
            saturating_sub_global_vma_splits(prev);
        } else {
            self.sub_vma_splits(rearmed_runs.saturating_mul(2));
        }
        Ok(RearmOutcome::Armed)
    }

    /// Fast early-exit SIMD 4 KiB page comparison (`true` if identical).
    #[inline]
    fn pages_equal_4k(a: &[u8; SNAP_PAGE_SIZE], b: &[u8; SNAP_PAGE_SIZE]) -> bool {
        simd_pages_equal_4k(a, b)
    }

    #[inline]
    fn push_live_page_diff(
        prev_tree: &PageTree,
        snap_page_idx: usize,
        live_slice: &[u8; SNAP_PAGE_SIZE],
        updates: &mut Vec<(usize, Option<Arc<[u8; SNAP_PAGE_SIZE]>>)>,
    ) {
        match prev_tree.get_page(snap_page_idx) {
            None => {
                if !simd_page_is_zero_4k(live_slice) {
                    updates.push((snap_page_idx, Some(Arc::new(*live_slice))));
                }
            }
            Some(prev) => {
                if !Self::pages_equal_4k(prev, live_slice) {
                    if simd_page_is_zero_4k(live_slice) {
                        updates.push((snap_page_idx, None));
                    } else {
                        updates.push((snap_page_idx, Some(Arc::new(*live_slice))));
                    }
                }
            }
        }
    }

    fn full_scan_snapshot_locked(
        &self,
        prev_tree: &PageTree,
        active_len: usize,
    ) -> io::Result<(PageTree, usize)> {
        let num_4k = active_len / SNAP_PAGE_SIZE;
        let mut updates: Vec<(usize, Option<Arc<[u8; SNAP_PAGE_SIZE]>>)> = Vec::new();
        for snap_page_idx in 0..num_4k {
            let byte_off = snap_page_idx * SNAP_PAGE_SIZE;
            // SAFETY: `byte_off + SNAP_PAGE_SIZE <= active_len` under `host_lock`.
            let live_slice: &[u8; SNAP_PAGE_SIZE] =
                unsafe { &*(self.base.as_ptr().add(byte_off) as *const [u8; SNAP_PAGE_SIZE]) };
            Self::push_live_page_diff(prev_tree, snap_page_idx, live_slice, &mut updates);
        }
        let dirty_4k_count = updates.len();
        let new_tree = prev_tree.try_apply_dirty_batch(active_len, &updates)?;
        Ok((new_tree, dirty_4k_count))
    }

    /// Captures an incremental O(dirty pages) [`PageTree`] snapshot and re-arms dirty pages read-only.
    ///
    /// When [`Self::is_degraded_full_scan`] is active, performs a zero-syscall full-region
    /// SIMD 4 KiB diff against `prev_tree` without calling `mprotect`.
    /// Returns `(new_tree, dirty_4k_page_count)`.
    /// # Safety
    /// Caller must guarantee the Wasm store is quiescent (no concurrent guest or host writes
    /// to this linear memory region during snapshotting).
    pub unsafe fn snapshot_into_tree(&self, prev_tree: &PageTree) -> io::Result<(PageTree, usize)> {
        if prev_tree.is_stripped() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot snapshot_into_tree against a stripped PageTree",
            ));
        }
        let _guard = self.host_lock.lock().unwrap_or_else(|e| e.into_inner());
        let active_len = self.active_len();

        if self.degraded_full_scan.load(Ordering::Acquire) {
            return self.full_scan_snapshot_locked(prev_tree, active_len);
        }

        let mut dirty_os_pages = Vec::new();
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut pagemap_active = false;
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut clear_bitmap_after_apply = false;
        #[cfg(target_os = "linux")]
        if let Some(pm) = self.pagemap_scan.as_ref() {
            pagemap_active = true;
            if !pm.is_initial_armed() {
                self.peek_dirty_os_pages(&mut dirty_os_pages);
                clear_bitmap_after_apply = true;
            } else if pm
                .scan_and_rearm_written_os_pages(
                    self.base.as_ptr() as usize,
                    active_len,
                    self.os_page_shift,
                    &mut dirty_os_pages,
                )
                .is_err()
            {
                // Seamless fallback to zero-trap SIMD full-scan diffing on unexpected ioctl error.
                self.degraded_full_scan.store(true, Ordering::Release);
                return self.full_scan_snapshot_locked(prev_tree, active_len);
            }
        }
        if !pagemap_active {
            // Peek without draining so dirty bits remain intact if try_apply_dirty_batch or
            // rearm_os_pages_readonly_locked fails; rearm clears each extent after mprotect.
            self.peek_dirty_os_pages(&mut dirty_os_pages);
        }

        let sub_pages = self.os_page_size / SNAP_PAGE_SIZE;
        let mut updates: Vec<(usize, Option<Arc<[u8; SNAP_PAGE_SIZE]>>)> =
            Vec::with_capacity(dirty_os_pages.len() * sub_pages);

        for &os_page in &dirty_os_pages {
            let os_byte_off = os_page << self.os_page_shift;
            if os_byte_off >= active_len {
                continue;
            }
            for sub in 0..sub_pages {
                let byte_off = os_byte_off + sub * SNAP_PAGE_SIZE;
                if byte_off + SNAP_PAGE_SIZE > active_len {
                    break;
                }
                let snap_page_idx = byte_off / SNAP_PAGE_SIZE;
                // SAFETY: `byte_off + SNAP_PAGE_SIZE <= active_len` and quiescent boundary guarantees no concurrent guest writes.
                let live_slice: &[u8; SNAP_PAGE_SIZE] =
                    unsafe { &*(self.base.as_ptr().add(byte_off) as *const [u8; SNAP_PAGE_SIZE]) };
                Self::push_live_page_diff(prev_tree, snap_page_idx, live_slice, &mut updates);
            }
        }

        let dirty_4k_count = updates.len();
        let new_tree = prev_tree.try_apply_dirty_batch(active_len, &updates)?;
        if clear_bitmap_after_apply {
            for &p in &dirty_os_pages {
                self.clear_dirty_bit(p);
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(pm) = self.pagemap_scan.as_ref() {
            if !pm.is_initial_armed() && active_len > 0 {
                if pm
                    .write_protect_range(self.base.as_ptr() as usize, active_len)
                    .is_ok()
                {
                    pm.mark_initial_armed();
                } else {
                    self.degraded_full_scan.store(true, Ordering::Release);
                }
            }
            return Ok((new_tree, dirty_4k_count));
        }
        let active_os_pages = active_len >> self.os_page_shift;
        dirty_os_pages.retain(|&p| p < active_os_pages);
        // Propagate unrecoverable rollback failures; recoverable ENOMEM degrades cleanly to RW.
        let _ = self.rearm_os_pages_readonly_locked(&dirty_os_pages)?;
        Ok((new_tree, dirty_4k_count))
    }

    /// Restores live memory in-place to match `target` when `self.active_len() <= target.byte_len`.
    ///
    /// Uses pointer-pruned [`PageTree::diff_to`] plus any unflushed dirty pages for O(D_diff)
    /// restoration, uses `MADV_DONTNEED` on Linux for aligned all-zero pages to reclaim physical
    /// RSS immediately, and re-arms touched pages as `PROT_READ` / `UFFD_WP` per extent.
    /// # Safety
    /// Caller must guarantee the Wasm store is quiescent (no concurrent guest or host access
    /// to this linear memory region during restoration).
    pub unsafe fn restore_in_place(
        &self,
        current_tree: &PageTree,
        target: &PageTree,
    ) -> io::Result<usize> {
        unsafe { self.restore_in_place_with_delta(current_tree, target, |_, _| false) }
    }

    /// Restores live memory in-place with an optional Depth-1 `XorDelta4K` fast path.
    ///
    /// For each differing 4 KiB page whose live RAM contents still match `current_tree`
    /// (i.e. NOT dirtied since `current_tree` was captured and target is non-zero), invokes
    /// `try_delta_inplace(page_idx, live_page)`. If it returns `true`, the full 4 KiB copy is
    /// skipped because the delta was applied directly in place.
    /// # Safety
    /// Caller must guarantee the Wasm store is quiescent (no concurrent guest or host access
    /// to this linear memory region during restoration).
    pub unsafe fn restore_in_place_with_delta<F>(
        &self,
        current_tree: &PageTree,
        target: &PageTree,
        mut try_delta_inplace: F,
    ) -> io::Result<usize>
    where
        F: FnMut(usize, &mut [u8; SNAP_PAGE_SIZE]) -> bool,
    {
        let _guard = self.host_lock.lock().unwrap_or_else(|e| e.into_inner());
        if current_tree.is_stripped() || target.is_stripped() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot restore in-place with a stripped PageTree; reconstruct full tree first",
            ));
        }
        let cur_len = self.active_len();
        if cur_len > target.byte_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot shrink linear memory in-place; caller must re-instantiate",
            ));
        }
        if cur_len < target.byte_len {
            self.grow_to_locked(target.byte_len)?;
        }

        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut degraded = self.degraded_full_scan.load(Ordering::Acquire);

        let target_4k_pages = target.byte_len.div_ceil(SNAP_PAGE_SIZE);
        let mut diff_pages = Vec::new();
        let mut dirty_os_pages = Vec::new();
        let mut dirty_4k_unflushed: Vec<usize> = Vec::new();
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut pagemap_restore = false;
        if degraded {
            // In degraded full-scan mode, live RAM may already be dirtied to `target` without
            // dirty bits; diff live RAM directly against `target` and skip `current_tree` XORs.
            for p4k in 0..target_4k_pages {
                let off = p4k * SNAP_PAGE_SIZE;
                if off + SNAP_PAGE_SIZE > target.byte_len {
                    break;
                }
                let live_slice: &[u8; SNAP_PAGE_SIZE] =
                    unsafe { &*(self.base.as_ptr().add(off) as *const [u8; SNAP_PAGE_SIZE]) };
                let matches_target = match target.get_page(p4k) {
                    Some(t) => Self::pages_equal_4k(live_slice, t),
                    None => simd_page_is_zero_4k(live_slice),
                };
                if !matches_target {
                    diff_pages.push((p4k, target.get_page_arc(p4k)));
                }
            }
        } else {
            current_tree.diff_to(target, &mut diff_pages);
            diff_pages.retain(|(p4k, _)| *p4k < target_4k_pages);
            #[cfg(target_os = "linux")]
            if let Some(pm) = self.pagemap_scan.as_ref() {
                pagemap_restore = true;
                if pm.is_initial_armed() {
                    if pm
                        .scan_and_rearm_written_os_pages(
                            self.base.as_ptr() as usize,
                            self.active_len(),
                            self.os_page_shift,
                            &mut dirty_os_pages,
                        )
                        .is_err()
                    {
                        self.degraded_full_scan.store(true, Ordering::Release);
                        degraded = true;
                        dirty_os_pages.clear();
                        let active_os = self.active_len() >> self.os_page_shift;
                        dirty_os_pages.extend(0..active_os);
                    }
                } else {
                    self.drain_dirty_os_pages(&mut dirty_os_pages);
                }
            }
            if !pagemap_restore {
                self.drain_dirty_os_pages(&mut dirty_os_pages);
            }
            let sub_pages = self.os_page_size / SNAP_PAGE_SIZE;
            for &os_page in &dirty_os_pages {
                for sub in 0..sub_pages {
                    let p4k = os_page * sub_pages + sub;
                    if p4k * SNAP_PAGE_SIZE < target.byte_len {
                        dirty_4k_unflushed.push(p4k);
                        let target_data = target.get_page_arc(p4k);
                        diff_pages.push((p4k, target_data));
                    }
                }
            }
        }
        diff_pages.sort_unstable_by_key(|(idx, _)| *idx);
        diff_pages.dedup_by_key(|(idx, _)| *idx);
        dirty_4k_unflushed.sort_unstable();
        dirty_4k_unflushed.dedup();

        let mut touched_os_pages = Vec::with_capacity(diff_pages.len());
        // Coalesce contiguous 4 KiB diff runs into minimal mprotect syscalls; restore
        // dirty_bitmap bits on any error so RW pages are never silently left unmarked.
        let mut run_start = 0usize;
        while run_start < diff_pages.len() {
            let mut run_end = run_start + 1;
            while run_end < diff_pages.len()
                && diff_pages[run_end].0 == diff_pages[run_end - 1].0 + 1
            {
                run_end += 1;
            }
            let byte_off = diff_pages[run_start].0 * SNAP_PAGE_SIZE;
            let byte_len = (run_end - run_start) * SNAP_PAGE_SIZE;
            if !degraded
                && !pagemap_restore
                && let Err(err) = self.mark_range_writable_locked(byte_off, byte_len)
            {
                for &p in dirty_os_pages.iter().chain(touched_os_pages.iter()) {
                    self.set_dirty_bit(p);
                }
                return Err(err);
            }
            for (p4k, data_opt) in &diff_pages[run_start..run_end] {
                let off = p4k * SNAP_PAGE_SIZE;
                touched_os_pages.push(off >> self.os_page_shift);
                // SAFETY: `off + SNAP_PAGE_SIZE <= active_len` and run is writable.
                unsafe {
                    let dst = self.base.as_ptr().add(off);
                    match data_opt {
                        Some(src) => {
                            let is_clean_since_current =
                                !degraded && dirty_4k_unflushed.binary_search(p4k).is_err();
                            if is_clean_since_current {
                                let live_mut = &mut *(dst as *mut [u8; SNAP_PAGE_SIZE]);
                                if try_delta_inplace(*p4k, live_mut) {
                                    continue;
                                }
                            }
                            std::ptr::copy_nonoverlapping(src.as_ptr(), dst, SNAP_PAGE_SIZE);
                        }
                        None => {
                            #[cfg(target_os = "linux")]
                            {
                                // On Linux with 4 KiB OS pages, MADV_DONTNEED immediately drops
                                // physical RAM and guarantees fresh zero-fill on next read without
                                // dirtying physical pages.
                                if self.os_page_size == SNAP_PAGE_SIZE
                                    && libc::madvise(
                                        dst.cast(),
                                        SNAP_PAGE_SIZE,
                                        libc::MADV_DONTNEED,
                                    ) == 0
                                {
                                    continue;
                                }
                            }
                            std::ptr::write_bytes(dst, 0, SNAP_PAGE_SIZE);
                        }
                    }
                }
            }
            run_start = run_end;
        }

        if !degraded && !self.degraded_full_scan.load(Ordering::Acquire) {
            #[cfg(target_os = "linux")]
            if let Some(pm) = self.pagemap_scan.as_ref() {
                let active = self.active_len();
                if active > 0 {
                    if !pm.is_initial_armed() {
                        if pm
                            .write_protect_range(self.base.as_ptr() as usize, active)
                            .is_ok()
                        {
                            pm.mark_initial_armed();
                        } else {
                            self.degraded_full_scan.store(true, Ordering::Release);
                        }
                    } else if !touched_os_pages.is_empty() {
                        // Already armed: re-arm ONLY the restored OS page extents in O(D_diff)!
                        touched_os_pages.sort_unstable();
                        touched_os_pages.dedup();
                        let active_os_pages = active >> self.os_page_shift;
                        touched_os_pages.retain(|&p| p < active_os_pages);
                        let mut i = 0;
                        while i < touched_os_pages.len() {
                            let start = touched_os_pages[i];
                            let mut end = start;
                            while i + 1 < touched_os_pages.len()
                                && touched_os_pages[i + 1] == end + 1
                            {
                                i += 1;
                                end = touched_os_pages[i];
                            }
                            let off = start << self.os_page_shift;
                            let len = (end - start + 1) << self.os_page_shift;
                            if pm
                                .write_protect_range(self.base.as_ptr() as usize + off, len)
                                .is_err()
                            {
                                self.degraded_full_scan.store(true, Ordering::Release);
                                break;
                            }
                            i += 1;
                        }
                    }
                }
                return Ok(diff_pages.len());
            }
            touched_os_pages.extend_from_slice(&dirty_os_pages);
            touched_os_pages.sort_unstable();
            touched_os_pages.dedup();
            let active_os_pages = self.active_len() >> self.os_page_shift;
            touched_os_pages.retain(|&p| p < active_os_pages);
            let _ = self.rearm_os_pages_readonly_locked(&touched_os_pages)?;
        }
        Ok(diff_pages.len())
    }
}

impl Drop for TrackedRegion {
    fn drop(&mut self) {
        let prev = self.dirty_vma_count.swap(0, Ordering::Relaxed);
        saturating_sub_global_vma_splits(prev);
        // SAFETY: `self.base` was allocated by `mmap` with `self.total_mmap_len`.
        unsafe {
            let _ = libc::munmap(self.base.as_ptr().cast(), self.total_mmap_len);
        }
    }
}

#[inline]
pub(super) unsafe fn read_errno() -> libc::c_int {
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location()
    }
    #[cfg(target_os = "macos")]
    unsafe {
        *libc::__error()
    }
}

#[inline]
pub(super) unsafe fn write_errno(val: libc::c_int) {
    #[cfg(target_os = "linux")]
    unsafe {
        *libc::__errno_location() = val;
    }
    #[cfg(target_os = "macos")]
    unsafe {
        *libc::__error() = val;
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    use crate::page_tree::PageTree;

    fn page_aligned(n_pages: usize) -> usize {
        n_pages * host_os_page_size()
    }

    #[test]
    fn creation_accessors_and_initial_dirty_bitmap() {
        let init = page_aligned(4);
        let cap = page_aligned(16);
        let guard = page_aligned(4);
        let region = TrackedRegion::new(init, cap, guard).unwrap();
        assert_eq!(region.active_len(), init);
        assert_eq!(region.reserved_capacity(), cap);
        assert_eq!(region.os_page_size(), host_os_page_size());
        assert!(!region.base_ptr().is_null());

        let mut dirty = Vec::new();
        region.drain_dirty_os_pages(&mut dirty);
        assert_eq!(dirty, vec![0, 1, 2, 3]);
    }

    #[test]
    fn grow_to_validates_bounds_and_alignment() {
        let ps = host_os_page_size();
        let region = TrackedRegion::new(2 * ps, 4 * ps, ps).unwrap();

        // Same size is a no-op.
        region.grow_to(2 * ps).unwrap();
        // Valid growth succeeds without moving base_ptr.
        let base_before = region.base_ptr();
        region.grow_to(4 * ps).unwrap();
        assert_eq!(region.base_ptr(), base_before);
        assert_eq!(region.active_len(), 4 * ps);

        // Shrink, unaligned, and over-capacity must fail with InvalidInput.
        assert!(region.grow_to(3 * ps).is_err());
        assert!(region.grow_to(4 * ps + 1).is_err());
        assert!(region.grow_to(5 * ps).is_err());
    }

    #[test]
    fn mark_range_writable_checks_bounds_and_overflow() {
        let ps = host_os_page_size();
        let region = TrackedRegion::new(2 * ps, 4 * ps, ps).unwrap();
        region.arm_all_readonly().unwrap();

        // Zero-length range is a no-op and sets no dirty bits.
        region.mark_range_writable(0, 0).unwrap();
        let mut dirty = Vec::new();
        region.drain_dirty_os_pages(&mut dirty);
        assert!(dirty.is_empty());

        // Cross-page range marks both pages dirty.
        region.mark_range_writable(ps - 8, 16).unwrap();
        region.drain_dirty_os_pages(&mut dirty);
        assert_eq!(dirty, vec![0, 1]);

        // Out-of-bounds and usize overflow must return errors.
        assert!(region.mark_range_writable(2 * ps, 1).is_err());
        assert!(region.mark_range_writable(usize::MAX, 4).is_err());
    }

    #[test]
    fn snapshot_and_restore_in_place_reverts_dirty_and_committed_pages() {
        let ps = host_os_page_size();
        let init = 4 * ps;
        let region = TrackedRegion::new(init, 8 * ps, ps).unwrap();

        // Write sentinel patterns to page 0 and page 2, then snapshot `t1`.
        unsafe {
            *region.base_ptr().add(0) = 0xAA;
            *region.base_ptr().add(2 * ps + 7) = 0xBB;
        }
        let empty = PageTree::empty(init);
        let (t1, dirty_1) = unsafe { region.snapshot_into_tree(&empty) }.unwrap();
        assert!(dirty_1 >= 2);

        // Mutate page 0 and page 1, snapshot `t2`.
        region.mark_range_writable(0, 2 * ps).unwrap();
        unsafe {
            *region.base_ptr().add(0) = 0xCC;
            *region.base_ptr().add(ps + 3) = 0xDD;
        }
        let (t2, dirty_2) = unsafe { region.snapshot_into_tree(&t1) }.unwrap();
        assert!(dirty_2 >= 2);

        // Also dirty page 3 WITHOUT snapshotting it (unflushed RAM write).
        region.mark_range_writable(3 * ps, 16).unwrap();
        unsafe {
            *region.base_ptr().add(3 * ps) = 0xEE;
        }

        // Restore in-place back to `t1`: all three mutations must revert cleanly.
        let restored = unsafe { region.restore_in_place(&t2, &t1) }.unwrap();
        assert!(restored >= 3);
        unsafe {
            assert_eq!(*region.base_ptr().add(0), 0xAA);
            assert_eq!(*region.base_ptr().add(ps + 3), 0x00);
            assert_eq!(*region.base_ptr().add(2 * ps + 7), 0xBB);
            assert_eq!(*region.base_ptr().add(3 * ps), 0x00);
        }
    }

    #[test]
    fn restore_in_place_rejects_shrink_and_allows_grow() {
        let ps = host_os_page_size();
        let region = TrackedRegion::new(2 * ps, 6 * ps, ps).unwrap();
        let empty2 = PageTree::empty(2 * ps);
        let (t_small, _) = unsafe { region.snapshot_into_tree(&empty2) }.unwrap();

        region.grow_to(4 * ps).unwrap();
        let (t_large, _) = unsafe { region.snapshot_into_tree(&t_small) }.unwrap();

        // Shrinking in-place from 4*ps -> 2*ps must fail cleanly.
        assert!(unsafe { region.restore_in_place(&t_large, &t_small) }.is_err());

        // Growing in-place from 2*ps -> 4*ps on a fresh region must succeed.
        let fresh = TrackedRegion::new(2 * ps, 6 * ps, ps).unwrap();
        let (t_fresh, _) = unsafe { fresh.snapshot_into_tree(&empty2) }.unwrap();
        unsafe { fresh.restore_in_place(&t_fresh, &t_large) }.unwrap();
        assert_eq!(fresh.active_len(), 4 * ps);
    }

    #[test]
    fn handle_write_fault_promotes_once_preserves_errno_and_rejects_guard() {
        let ps = host_os_page_size();
        let region = TrackedRegion::new(2 * ps, 4 * ps, ps).unwrap();
        region.arm_all_readonly().unwrap();

        let base = region.base_ptr() as usize;
        unsafe {
            // Set a recognizable errno value and verify the fault handler preserves it.
            write_errno(libc::EINVAL);
            assert!(region.handle_write_fault(base + 128));
            assert_eq!(read_errno(), libc::EINVAL);

            // Second fault on an already-dirty page must return false to avoid signal loops.
            assert!(!region.handle_write_fault(base + 128));

            // Writing to the promoted page must now succeed.
            *region.base_ptr().add(128) = 0x77;
            assert_eq!(*region.base_ptr().add(128), 0x77);

            // Faults below base or in reserved/guard regions must return false.
            assert!(!region.handle_write_fault(base.saturating_sub(1)));
            assert!(!region.handle_write_fault(base + 2 * ps));
            assert!(!region.handle_write_fault(base + 4 * ps));
        }
    }

    #[test]
    fn partial_mprotect_failure_rolls_back_to_rw_and_degrades_to_full_scan() {
        let ps = host_os_page_size();
        let init = 4 * ps;
        let region = TrackedRegion::new(init, 8 * ps, ps).unwrap();
        let empty = PageTree::empty(init);

        // Simulate mprotect succeeding on run 0 (page 0) and failing with ENOMEM on run 1 (page 2).
        let mut calls = 0usize;
        let err = region.rearm_os_pages_readonly_with(&[0, 2], |ptr, len, prot| {
            calls += 1;
            if calls == 1 {
                let rc = unsafe { libc::mprotect(ptr, len, prot) };
                assert_eq!(rc, 0);
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(libc::ENOMEM))
            }
        });
        assert!(err.is_err());
        assert!(region.is_degraded_full_scan());

        // Page 0 MUST have been rolled back to RW (writing must not SIGSEGV!), and full-scan
        // snapshot + restore must remain 100% bit-exact.
        unsafe {
            *region.base_ptr().add(0) = 0x55;
            *region.base_ptr().add(2 * ps + 17) = 0x99;
        }
        let (t1, d1) = unsafe { region.snapshot_into_tree(&empty) }.unwrap();
        assert_eq!(d1, 2);
        unsafe {
            *region.base_ptr().add(0) = 0x11;
            *region.base_ptr().add(3 * ps) = 0x22;
        }
        let (t2, d2) = unsafe { region.snapshot_into_tree(&t1) }.unwrap();
        assert_eq!(d2, 2);

        unsafe { region.restore_in_place(&t2, &t1) }.unwrap();
        unsafe {
            assert_eq!(*region.base_ptr().add(0), 0x55);
            assert_eq!(*region.base_ptr().add(2 * ps + 17), 0x99);
            assert_eq!(*region.base_ptr().add(3 * ps), 0x00);
        }
    }

    #[test]
    fn pagemap_scan_tier_grow_before_first_snapshot_and_restore_preserves_writes() {
        let ps = host_os_page_size();
        let region =
            TrackedRegion::new_with_tier(2 * ps, 8 * ps, ps, DirtyBackendTier::PagemapScan)
                .unwrap();
        // Grow BEFORE first snapshot while initial_armed is false.
        region.grow_to(4 * ps).unwrap();
        // Mark writable in case fallback tier is MprotectSigsegv (on PagemapScan pages are already RW).
        if region.active_tier() == DirtyBackendTier::MprotectSigsegv {
            region.mark_range_writable(2 * ps, 2 * ps).unwrap();
        }
        unsafe {
            *region.base_ptr().add(0) = 0x11;
            *region.base_ptr().add(2 * ps + 5) = 0x22;
            *region.base_ptr().add(3 * ps + 9) = 0x33;
        }
        let empty = PageTree::empty(4 * ps);
        let (t1, d1) = unsafe { region.snapshot_into_tree(&empty) }.unwrap();
        assert!(
            d1 >= 3,
            "grown pages before first snapshot must not be lost"
        );
        let p2_idx = (2 * ps) / SNAP_PAGE_SIZE;
        let p3_idx = (3 * ps) / SNAP_PAGE_SIZE;
        assert_eq!(t1.get_page(0).unwrap()[0], 0x11);
        assert_eq!(t1.get_page(p2_idx).unwrap()[5], 0x22);
        assert_eq!(t1.get_page(p3_idx).unwrap()[9], 0x33);

        // Mutate page 2, snapshot t2, then restore back to t1 and verify post-restore writes.
        if region.active_tier() == DirtyBackendTier::MprotectSigsegv {
            region.mark_range_writable(2 * ps, ps).unwrap();
        }
        unsafe {
            *region.base_ptr().add(2 * ps + 5) = 0xEE;
        }
        let (t2, d2) = unsafe { region.snapshot_into_tree(&t1) }.unwrap();
        assert_eq!(d2, 1);
        assert_eq!(t2.get_page(p2_idx).unwrap()[5], 0xEE);

        unsafe { region.restore_in_place(&t2, &t1) }.unwrap();
        unsafe {
            assert_eq!(*region.base_ptr().add(2 * ps + 5), 0x22);
        }
        let (t3, d3) = unsafe { region.snapshot_into_tree(&t1) }.unwrap();
        assert_eq!(d3, 0);
        assert_eq!(t3.root_hash, t1.root_hash);
    }

    #[test]
    fn adaptive_tier_promotes_on_grow_past_small_heap_threshold_without_stale_bits() {
        let ps = host_os_page_size();
        let init = 2 * ps;
        let cap = SMALL_HEAP_THRESHOLD + 2 * ps;
        let region = TrackedRegion::new_adaptive_with_signal_handler(init, cap, ps, true).unwrap();
        // In SimdPageDiff mode, mark_range_writable must not leave stale dirty bits.
        if region.active_tier() == DirtyBackendTier::SimdPageDiff {
            region.drain_dirty_os_pages(&mut Vec::new());
            region.mark_range_writable(0, ps).unwrap();
            let mut dirty = Vec::new();
            region.drain_dirty_os_pages(&mut dirty);
            assert!(dirty.is_empty());
        }
        unsafe {
            *region.base_ptr().add(42) = 0xAB;
        }
        region.grow_to(cap).unwrap();
        if probe_dirty_backend_tier() == DirtyBackendTier::MprotectSigsegv {
            assert_eq!(region.active_tier(), DirtyBackendTier::MprotectSigsegv);
        }
        let empty = PageTree::empty(cap);
        let (t1, _) = unsafe { region.snapshot_into_tree(&empty) }.unwrap();
        assert_eq!(t1.get_page(0).unwrap()[42], 0xAB);
    }

    #[test]
    fn degraded_restore_with_delta_does_not_corrupt_already_matching_live_ram() {
        let ps = host_os_page_size();
        let region =
            TrackedRegion::new_with_tier(ps, 2 * ps, 0, DirtyBackendTier::SimdPageDiff).unwrap();
        assert!(region.is_degraded_full_scan());

        let page_a = [0xAAu8; SNAP_PAGE_SIZE];
        let mut page_b = page_a;
        page_b[32..64].fill(0xBB);
        let mut xor_ab = Vec::new();
        assert!(crate::delta::xor_delta_encode(
            &page_a,
            &page_b,
            &mut xor_ab
        ));

        let tree_a = PageTree::empty(ps).apply_dirty_batch(ps, &[(0, Some(Arc::new(page_a)))]);
        let tree_b = PageTree::empty(ps).apply_dirty_batch(ps, &[(0, Some(Arc::new(page_b)))]);

        // Live RAM was already dirtied in-place to B while `current_tree` is still A.
        unsafe {
            std::ptr::copy_nonoverlapping(page_b.as_ptr(), region.base_ptr(), SNAP_PAGE_SIZE);
        }
        let mut delta_invoked = false;
        let restored = unsafe {
            region
                .restore_in_place_with_delta(&tree_a, &tree_b, |_p4k, live| {
                    delta_invoked = true;
                    crate::delta::xor_delta_apply_inplace(live, &xor_ab).unwrap();
                    true
                })
                .unwrap()
        };
        assert!(!delta_invoked, "XOR delta must not run in degraded mode");
        assert_eq!(restored, 0);
        let live_after = unsafe { std::slice::from_raw_parts(region.base_ptr(), SNAP_PAGE_SIZE) };
        assert_eq!(
            live_after, &page_b,
            "live RAM must remain B and not be XOR-corrupted back to A"
        );
    }

    #[test]
    fn adaptive_pagemap_scan_init_failure_without_signal_handler_degrades_safely() {
        let ps = host_os_page_size();
        let init = 2 * ps;
        // Construct region with pagemap_scan = None (simulating runtime try_init failure).
        let region = TrackedRegion::new_inner(init, 4 * ps, ps, false).unwrap();
        assert!(!region.has_pagemap_scan());
        region
            .configure_adaptive_tier(DirtyBackendTier::PagemapScan, init, false)
            .unwrap();
        assert!(region.is_degraded_full_scan());
        assert_eq!(region.active_tier(), DirtyBackendTier::SimdPageDiff);

        // Snapshot + subsequent write must NOT arm PROT_READ or trigger unhandled SIGSEGV.
        let empty = PageTree::empty(init);
        let (t1, _) = unsafe { region.snapshot_into_tree(&empty) }.unwrap();
        unsafe {
            *region.base_ptr().add(16) = 0x42;
        }
        let (t2, d2) = unsafe { region.snapshot_into_tree(&t1) }.unwrap();
        assert_eq!(d2, 1);
        assert_eq!(t2.get_page(0).unwrap()[16], 0x42);
    }

    #[test]
    fn rearm_rollback_failure_sets_degraded_restores_dirty_bits_and_preserves_vma_count() {
        let ps = host_os_page_size();
        let init = 4 * ps;
        let region = TrackedRegion::new(init, 8 * ps, ps).unwrap();
        region.arm_all_readonly().unwrap();
        region.mark_range_writable(0, ps).unwrap();
        region.mark_range_writable(2 * ps, ps).unwrap();
        // Two interior/separate mprotects -> +2 each = 4 tracked VMA splits.
        assert_eq!(region.dirty_vma_count.load(Ordering::Relaxed), 4);

        let mut dirty = Vec::new();
        region.drain_dirty_os_pages(&mut dirty);
        assert_eq!(dirty, vec![0, 2]);

        let mut calls = 0usize;
        let res = region.rearm_os_pages_readonly_with_rollback(
            &dirty,
            |ptr, len, prot| {
                calls += 1;
                if calls == 1 {
                    let rc = unsafe { libc::mprotect(ptr, len, prot) };
                    assert_eq!(rc, 0);
                    Ok(())
                } else {
                    Err(io::Error::from_raw_os_error(libc::ENOMEM))
                }
            },
            |_ptr, _len, _prot| Err(io::Error::from_raw_os_error(libc::ENOMEM)),
        );
        assert!(res.is_err());
        assert!(
            region.is_degraded_full_scan(),
            "rollback failure must still set degraded_full_scan = true"
        );
        assert!(
            region.is_dirty_bit_set(2),
            "un-rearmed page dirty bit must be restored on rollback failure"
        );
        // 1 run succeeded (-2 splits), 1 failed without rollback -> 2 splits remain (not zeroed).
        assert_eq!(region.dirty_vma_count.load(Ordering::Relaxed), 2);
        // Clean up page 0 protection before Drop.
        let _ = unsafe {
            libc::mprotect(
                region.base_ptr().cast(),
                init,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        };
    }

    #[test]
    fn grow_to_keeps_newly_grown_pages_writable_and_dirty_for_snapshot() {
        let ps = host_os_page_size();
        let region =
            TrackedRegion::new_with_tier(ps, 4 * ps, ps, DirtyBackendTier::MprotectSigsegv)
                .expect("create region");
        let base = PageTree::empty(ps);
        let (t0, _) = unsafe { region.snapshot_into_tree(&base) }.expect("initial snap");
        region.grow_to(2 * ps).expect("grow_to");
        // Host write directly to newly grown page must succeed without SIGSEGV.
        unsafe {
            *region.base_ptr().add(ps) = 0xAB;
        }
        let (t1, dirty) = unsafe { region.snapshot_into_tree(&t0) }.expect("post-grow snap");
        assert!(dirty >= 1);
        assert_eq!(t1.get_page(ps / SNAP_PAGE_SIZE).unwrap()[0], 0xAB);
    }

    #[test]
    fn snapshot_into_tree_preserves_dirty_bitmap_when_apply_fails() {
        let ps = host_os_page_size();
        let region =
            TrackedRegion::new_with_tier(ps, 2 * ps, ps, DirtyBackendTier::MprotectSigsegv)
                .expect("create region");
        unsafe {
            *region.base_ptr() = 0x5A;
        }
        let mut page = [0u8; SNAP_PAGE_SIZE];
        page[0] = 0x11;
        let mut stripped = PageTree::empty(ps).apply_dirty_batch(ps, &[(0, Some(Arc::new(page)))]);
        stripped.strip_leaves_preserving_hashes();
        assert!(stripped.is_stripped());
        let err = unsafe { region.snapshot_into_tree(&stripped) };
        assert!(err.is_err(), "stripped prev_tree must return error");
        // Dirty bitmap must still contain page 0 so a subsequent valid snapshot captures 0x5A.
        let valid_base = PageTree::empty(ps);
        let (t1, dirty) = unsafe { region.snapshot_into_tree(&valid_base) }.expect("valid snap");
        assert!(dirty >= 1);
        assert_eq!(t1.get_page(0).unwrap()[0], 0x5A);
    }

    #[test]
    fn restore_in_place_rejects_stripped_tree_before_growing() {
        let ps = host_os_page_size();
        let region = TrackedRegion::new(ps, 4 * ps, ps).unwrap();
        let cur = PageTree::empty(ps);
        let page = [0xABu8; SNAP_PAGE_SIZE];
        let mut stripped_target = PageTree::empty(2 * ps)
            .try_apply_dirty_batch(2 * ps, &[(0, Some(Arc::new(page)))])
            .unwrap();
        stripped_target.strip_leaves_preserving_hashes();
        assert!(stripped_target.is_stripped());
        let err = unsafe { region.restore_in_place(&cur, &stripped_target) }.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            region.active_len(),
            ps,
            "rejecting a stripped PageTree must not mutate active_len via grow_to_locked"
        );
    }

    #[test]
    fn reset_for_reuse_zeroes_memory_shrinks_active_len_and_preserves_base() {
        let ps = host_os_page_size();
        let region = TrackedRegion::new_adaptive_with_signal_handler(ps, 4 * ps, ps, false)
            .expect("new region");
        let base = region.base_ptr();
        assert_eq!(region.guard_bytes(), ps);
        region.grow_to(3 * ps).expect("grow to 3*ps");
        // SAFETY: `[0, 3*ps)` is active and RW.
        unsafe {
            std::ptr::write_bytes(base, 0xAB, 3 * ps);
        }
        region.reset_for_reuse(ps, false).expect("reset_for_reuse");
        assert_eq!(region.base_ptr(), base);
        assert_eq!(region.active_len(), ps);
        // SAFETY: `[0, ps)` is active and readable.
        let slice = unsafe { std::slice::from_raw_parts(base, ps) };
        assert!(slice.iter().all(|&b| b == 0));
        // Growing back over the previously truncated tail must expose only zeroes.
        region.grow_to(3 * ps).expect("regrow to 3*ps");
        // SAFETY: `[0, 3*ps)` is active and readable after grow_to.
        let full = unsafe { std::slice::from_raw_parts(base, 3 * ps) };
        assert!(full.iter().all(|&b| b == 0));
    }
}
