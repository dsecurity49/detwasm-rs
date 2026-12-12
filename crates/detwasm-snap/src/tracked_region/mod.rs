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

/// Safe startup capability check for Linux >= 6.7 `UFFD_FEATURE_WP_ASYNC` + `PAGEMAP_SCAN`.
#[cfg(target_os = "linux")]
fn linux_supports_pagemap_scan() -> bool {
    // Kernel ABI constants from <linux/userfaultfd.h> and <linux/fs.h>.
    const UFFD_USER_MODE_ONLY: libc::c_long = 1;
    const UFFD_API: u64 = 0xAA;
    const UFFD_FEATURE_WP_ASYNC: u64 = 1 << 15;
    const UFFDIO_API: libc::c_ulong = 0xC018_AA3F;

    #[repr(C)]
    struct UffdioApi {
        api: u64,
        features: u64,
        ioctls: u64,
    }

    // SAFETY: Invoking `userfaultfd` with non-blocking flags is safe; returns fd or -1.
    let uffd = unsafe {
        libc::syscall(
            libc::SYS_userfaultfd,
            (libc::O_CLOEXEC | libc::O_NONBLOCK) as libc::c_long | UFFD_USER_MODE_ONLY,
        )
    } as libc::c_int;
    if uffd < 0 {
        return false;
    }

    let mut api = UffdioApi {
        api: UFFD_API,
        features: UFFD_FEATURE_WP_ASYNC,
        ioctls: 0,
    };
    // SAFETY: `uffd` is a valid fd and `api` matches `struct uffdio_api`.
    let rc = unsafe { libc::ioctl(uffd, UFFDIO_API as _, &mut api as *mut UffdioApi) };
    // SAFETY: closing our owned descriptor.
    unsafe { libc::close(uffd) };
    if rc != 0 || (api.features & UFFD_FEATURE_WP_ASYNC) == 0 {
        return false;
    }

    // Also verify `/proc/self/pagemap` is openable for `PAGEMAP_SCAN`.
    std::fs::File::open("/proc/self/pagemap").is_ok()
}

/// Recommends the optimal dirty-tracking tier for a Wasm linear memory of `active_bytes`.
///
/// Small heaps (`<= 8 MiB`) favor zero-trap [`DirtyBackendTier::SimdPageDiff`] over `SIGSEGV`
/// trap round-trips when `PAGEMAP_SCAN` is unavailable.
pub fn recommended_tier_for_heap(active_bytes: usize) -> DirtyBackendTier {
    const SMALL_HEAP_THRESHOLD: usize = 8 * 1024 * 1024;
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
