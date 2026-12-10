#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Dirty-page tracking for WebAssembly linear memory.
//!
//! Uses `mprotect` + POSIX signal handling on Linux/macOS (`unix`) and a portable
//! 4 KiB chunk-diffing backend on Windows and other targets (`portable`).

use crate::page_tree::SNAP_PAGE_SIZE;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;
pub(crate) mod portable;

/// Shared all-zero 4 KiB page for fast `memcmp`-backed zero-page detection.
static ZERO_PAGE: [u8; SNAP_PAGE_SIZE] = [0u8; SNAP_PAGE_SIZE];

/// Returns the active snapshot tracking backend name for the current platform.
pub fn snapshot_backend_name() -> &'static str {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        "unix-mprotect-cow"
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        "portable-chunk-diff"
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub use portable::{TrackedRegion, host_os_page_size};
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use unix::{TrackedRegion, host_os_page_size};
