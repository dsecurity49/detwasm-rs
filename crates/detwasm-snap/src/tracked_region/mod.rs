#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! 3-tier adaptive dirty-page tracking for WebAssembly linear memory.
//!
//! Supports three dirty-tracking tiers:
//! - Tier 1 ([`DirtyBackendTier::PagemapScan`]): Linux >= 6.7 `UFFD_FEATURE_WP_ASYNC` +
//!   `PAGEMAP_SCAN` capability detection (zero `SIGSEGV`, zero VMA splits).
//! - Tier 2 ([`DirtyBackendTier::MprotectSigsegv`]): `mprotect` + POSIX signal-handler
//!   write barrier with a 2-level hierarchical dirty bitmap and automatic `ENOMEM` rollback.
//! - Tier 3 ([`DirtyBackendTier::SimdPageDiff`]): Zero-trap runtime-dispatched AVX2/NEON
//!   4 KiB page diffing (default on Windows, gVisor, and small heaps `<= 8 MiB`).

use std::sync::OnceLock;

pub(crate) mod portable;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;

/// Adaptive dirty-page tracking tier selected for a [`TrackedRegion`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirtyBackendTier {
    /// Linux >= 6.7 `userfaultfd(UFFD_FEATURE_WP_ASYNC)` + `/proc/self/pagemap` `PAGEMAP_SCAN`.
    PagemapScan,
    /// Unix `mprotect(PROT_READ)` + POSIX signal handler with 2-level hierarchical bitmap.
    MprotectSigsegv,
    /// Zero-trap runtime-dispatched SIMD (AVX2 / NEON / unrolled scalar) 4 KiB page diffing.
    SimdPageDiff,
}

impl DirtyBackendTier {
    /// Human-readable backend identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            DirtyBackendTier::PagemapScan => "linux-pagemap-scan",
            DirtyBackendTier::MprotectSigsegv => "unix-mprotect-cow",
            DirtyBackendTier::SimdPageDiff => "simd-page-diff",
        }
    }
}

/// Probes host kernel capabilities once (cached) to report the highest supported dirty-tracking tier.
pub fn probe_dirty_backend_tier() -> DirtyBackendTier {
    static CACHED: OnceLock<DirtyBackendTier> = OnceLock::new();
    *CACHED.get_or_init(probe_dirty_backend_tier_uncached)
}

fn probe_dirty_backend_tier_uncached() -> DirtyBackendTier {
    #[cfg(target_os = "linux")]
    {
        if linux_supports_pagemap_scan() {
            return DirtyBackendTier::PagemapScan;
        }
        // On gVisor, software-trapped mprotect/SIGSEGV is slower than AVX2 page diffing.
        if std::fs::read_to_string("/proc/version")
            .map(|v| v.to_ascii_lowercase().contains("gvisor"))
            .unwrap_or(false)
        {
            return DirtyBackendTier::SimdPageDiff;
        }
        DirtyBackendTier::MprotectSigsegv
    }
    #[cfg(target_os = "macos")]
    {
        DirtyBackendTier::MprotectSigsegv
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        DirtyBackendTier::SimdPageDiff
    }
}

/// Heap size threshold (`8 MiB`) below which small heaps start in zero-trap SIMD page diffing
/// when `PAGEMAP_SCAN` is unavailable, automatically promoting to hardware tracking on `grow_to`.
pub const SMALL_HEAP_THRESHOLD: usize = 8 * 1024 * 1024;

/// Safe startup capability check for Linux >= 6.7 `UFFD_FEATURE_WP_ASYNC` + `PAGEMAP_SCAN`.
///
/// Actually registers a 1-page anonymous mapping with `UFFDIO_REGISTER_MODE_WP`, verifies the
/// returned `reg.ioctls` includes `_UFFDIO_WRITEPROTECT`, and executes a 1-page `PAGEMAP_SCAN`
/// ioctl (retrying on `EINTR`) so kernels lacking `PAGEMAP_SCAN` (e.g. Linux 6.1–6.6) cleanly
/// fall back to Tier 2/3.
#[cfg(target_os = "linux")]
fn linux_supports_pagemap_scan() -> bool {
    const UFFD_USER_MODE_ONLY: libc::c_long = 1;
    const UFFD_API: u64 = 0xAA;
    const UFFD_FEATURE_WP_ASYNC: u64 = 1 << 15;
    const UFFDIO_API: libc::c_ulong = 0xC018_AA3F;
    const UFFDIO_REGISTER: libc::c_ulong = 0xC020_AA00;
    const UFFDIO_REGISTER_MODE_WP: u64 = 1 << 1;
    const UFFDIO_REGISTER_IOCTL_WP: u64 = 1 << 6;
    const PAGEMAP_SCAN: libc::c_ulong = 0xC060_6610;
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

    let page_sz = host_os_page_size();
    let raw = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            page_sz,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if raw == libc::MAP_FAILED {
        return false;
    }

    let uffd = unsafe {
        libc::syscall(
            libc::SYS_userfaultfd,
            (libc::O_CLOEXEC | libc::O_NONBLOCK) as libc::c_long | UFFD_USER_MODE_ONLY,
        )
    } as libc::c_int;
    if uffd < 0 {
        unsafe { libc::munmap(raw, page_sz) };
        return false;
    }

    let mut api = UffdioApi {
        api: UFFD_API,
        features: UFFD_FEATURE_WP_ASYNC,
        ioctls: 0,
    };
    let api_ok = unsafe { libc::ioctl(uffd, UFFDIO_API as _, &mut api as *mut UffdioApi) } == 0
        && (api.features & UFFD_FEATURE_WP_ASYNC) != 0;
    if !api_ok {
        unsafe {
            libc::close(uffd);
            libc::munmap(raw, page_sz);
        }
        return false;
    }

    let mut reg = UffdioRegister {
        range: UffdioRange {
            start: raw as u64,
            len: page_sz as u64,
        },
        mode: UFFDIO_REGISTER_MODE_WP,
        ioctls: 0,
    };
    let reg_ok =
        unsafe { libc::ioctl(uffd, UFFDIO_REGISTER as _, &mut reg as *mut UffdioRegister) } == 0
            && (reg.ioctls & UFFDIO_REGISTER_IOCTL_WP) != 0;
    if !reg_ok {
        unsafe {
            libc::close(uffd);
            libc::munmap(raw, page_sz);
        }
        return false;
    }

    let pagemap_fd = unsafe {
        libc::open(
            c"/proc/self/pagemap".as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC,
        )
    };
    let mut scan_ok = false;
    if pagemap_fd >= 0 {
        let mut region = [PageRegion::default(); 1];
        for _ in 0..8 {
            let mut arg = PmScanArg {
                size: std::mem::size_of::<PmScanArg>() as u64,
                flags: PM_SCAN_CHECK_WPASYNC,
                start: raw as u64,
                end: (raw as u64).saturating_add(page_sz as u64),
                walk_end: 0,
                vec: region.as_mut_ptr() as u64,
                vec_len: 1,
                max_pages: 0,
                category_inverted: 0,
                category_mask: PAGE_IS_WRITTEN,
                category_anyof_mask: 0,
                return_mask: PAGE_IS_WRITTEN,
            };
            let rc =
                unsafe { libc::ioctl(pagemap_fd, PAGEMAP_SCAN as _, &mut arg as *mut PmScanArg) };
            if rc >= 0 {
                scan_ok = true;
                break;
            }
            if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                break;
            }
        }
        unsafe { libc::close(pagemap_fd) };
    }

    unsafe {
        libc::close(uffd);
        libc::munmap(raw, page_sz);
    }
    scan_ok
}

/// Recommends the optimal dirty-tracking tier for a Wasm linear memory of `active_bytes`.
///
/// Small heaps (`<= 8 MiB`) favor zero-trap [`DirtyBackendTier::SimdPageDiff`] over `SIGSEGV`
/// trap round-trips when `PAGEMAP_SCAN` is unavailable.
pub fn recommended_tier_for_heap(active_bytes: usize) -> DirtyBackendTier {
    let probed = probe_dirty_backend_tier();
    match probed {
        DirtyBackendTier::PagemapScan => DirtyBackendTier::PagemapScan,
        DirtyBackendTier::SimdPageDiff => DirtyBackendTier::SimdPageDiff,
        DirtyBackendTier::MprotectSigsegv => {
            if active_bytes <= SMALL_HEAP_THRESHOLD {
                DirtyBackendTier::SimdPageDiff
            } else {
                DirtyBackendTier::MprotectSigsegv
            }
        }
    }
}

/// Returns the active snapshot tracking backend name for the current platform.
pub fn snapshot_backend_name() -> &'static str {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        match probe_dirty_backend_tier() {
            DirtyBackendTier::PagemapScan => "unix-mprotect-cow+pagemap-scan",
            DirtyBackendTier::MprotectSigsegv => "unix-mprotect-cow",
            DirtyBackendTier::SimdPageDiff => "unix-simd-page-diff",
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        "portable-simd-page-diff"
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub use portable::{TrackedRegion, host_os_page_size};
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use unix::{TrackedRegion, host_os_page_size};
