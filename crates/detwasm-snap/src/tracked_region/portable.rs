#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Portable, zero-VEH, 4 KiB chunk-diffing linear-memory tracker for Windows and non-Unix hosts.

use std::alloc::{Layout, alloc_zeroed, dealloc};
use std::io;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::delta::{simd_page_is_zero_4k, simd_pages_equal_4k};
use crate::page_tree::{MAX_PAGE_TREE_BYTES, PageTree, SNAP_PAGE_SIZE};
use crate::tracked_region::DirtyBackendTier;

/// Portable logical page size (4 KiB, matching [`SNAP_PAGE_SIZE`]).
#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
pub fn host_os_page_size() -> usize {
    SNAP_PAGE_SIZE
}

/// Pinned heap-backed linear-memory region with 4 KiB chunk-hashed diffing into [`PageTree`].
///
/// Uses raw `alloc_zeroed` + `NonNull<u8>` so `base_ptr(&self)` never constructs an aliasing
/// `&mut [u8]` slice over live Wasm linear memory.
#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
pub struct TrackedRegion {
    base: NonNull<u8>,
    layout: Layout,
    reserved_capacity: usize,
    os_page_size: usize,
    active_len: AtomicUsize,
    host_lock: Mutex<()>,
}

// SAFETY: `TrackedRegion` owns its pinned heap allocation and serializes all host-side
// snapshot/restore/grow operations with `host_lock`.
unsafe impl Send for TrackedRegion {}
unsafe impl Sync for TrackedRegion {}

impl Drop for TrackedRegion {
    fn drop(&mut self) {
        if self.reserved_capacity > 0 {
            // SAFETY: `self.base` was allocated with `alloc_zeroed(self.layout)`.
            unsafe { dealloc(self.base.as_ptr(), self.layout) };
        }
    }
}

#[cfg_attr(any(target_os = "linux", target_os = "macos"), allow(dead_code))]
impl TrackedRegion {
    /// Allocates a pinned zero-initialized linear-memory buffer of `reserved_capacity` bytes.
    ///
    /// Rejects non-zero `guard_size` because heap allocations do not provide `PROT_NONE`
    /// guard pages (callers on the portable backend must use explicit bounds checks).
    pub fn new(
        initial_len: usize,
        reserved_capacity: usize,
        guard_size: usize,
    ) -> io::Result<Arc<Self>> {
        let os_page_size = host_os_page_size();
        if guard_size != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "portable TrackedRegion requires guard_size == 0 (no PROT_NONE guard pages)",
            ));
        }
        if initial_len > reserved_capacity
            || reserved_capacity > MAX_PAGE_TREE_BYTES
            || !initial_len.is_multiple_of(os_page_size)
            || !reserved_capacity.is_multiple_of(os_page_size)
            || reserved_capacity == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TrackedRegion size or alignment",
            ));
        }
        let layout = Layout::from_size_align(reserved_capacity, os_page_size).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "invalid TrackedRegion layout")
        })?;
        // SAFETY: `reserved_capacity > 0` and `os_page_size` is a non-zero power of two.
        let raw = unsafe { alloc_zeroed(layout) };
        let base = NonNull::new(raw).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::OutOfMemory,
                "TrackedRegion allocation failed",
            )
        })?;
        Ok(Arc::new(Self {
            base,
            layout,
            reserved_capacity,
            os_page_size,
            active_len: AtomicUsize::new(initial_len),
            host_lock: Mutex::new(()),
        }))
    }

    /// Returns the pinned base pointer of the linear-memory buffer without creating `&mut`.
    pub fn base_ptr(&self) -> *mut u8 {
        self.base.as_ptr()
    }

    /// Returns the currently active linear-memory length in bytes.
    pub fn active_len(&self) -> usize {
        self.active_len.load(Ordering::Acquire)
    }

    /// Returns the maximum growth capacity reserved for this buffer in bytes.
    pub fn reserved_capacity(&self) -> usize {
        self.reserved_capacity
    }

    /// Returns the trailing guard size in bytes (`0` on the portable backend).
    pub fn guard_bytes(&self) -> usize {
        0
    }

    /// Resets a uniquely owned region to a clean, zeroed `[0, new_active_len)` buffer for pool reuse.
    pub fn reset_for_reuse(
        &self,
        new_active_len: usize,
        _has_signal_handler: bool,
    ) -> io::Result<()> {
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
        if new_active_len > 0 {
            // SAFETY: `[0, new_active_len)` lies inside our pre-allocated buffer.
            unsafe {
                std::ptr::write_bytes(self.base_ptr(), 0, new_active_len);
            }
        }
        self.active_len.store(new_active_len, Ordering::Release);
        Ok(())
    }

    /// Returns the logical page size in bytes (4 KiB).
    pub fn os_page_size(&self) -> usize {
        self.os_page_size
    }

    /// Creates a portable [`TrackedRegion`] (always runs [`DirtyBackendTier::SimdPageDiff`]).
    pub fn new_with_tier(
        initial_len: usize,
        reserved_capacity: usize,
        guard_size: usize,
        _tier: DirtyBackendTier,
    ) -> io::Result<Arc<Self>> {
        Self::new(initial_len, reserved_capacity, guard_size)
    }

    /// Creates a portable [`TrackedRegion`] (always runs [`DirtyBackendTier::SimdPageDiff`]).
    pub fn new_adaptive(
        initial_len: usize,
        reserved_capacity: usize,
        guard_size: usize,
    ) -> io::Result<Arc<Self>> {
        Self::new(initial_len, reserved_capacity, guard_size)
    }

    /// Creates a portable [`TrackedRegion`] (`has_signal_handler` is unused on portable hosts).
    pub fn new_adaptive_with_signal_handler(
        initial_len: usize,
        reserved_capacity: usize,
        guard_size: usize,
        _has_signal_handler: bool,
    ) -> io::Result<Arc<Self>> {
        Self::new(initial_len, reserved_capacity, guard_size)
    }

    /// Returns [`DirtyBackendTier::SimdPageDiff`] on portable hosts.
    pub fn active_tier(&self) -> DirtyBackendTier {
        DirtyBackendTier::SimdPageDiff
    }

    /// Returns `true` because the portable backend always performs full-scan 4 KiB page diffing.
    pub fn is_degraded_full_scan(&self) -> bool {
        true
    }

    /// No-op on the portable backend (full-scan mode is already active).
    pub fn enable_full_scan_mode(&self) -> io::Result<()> {
        Ok(())
    }

    /// Grows active linear memory without relocating [`Self::base_ptr`].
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
        if new_len > old_len {
            // SAFETY: `[old_len, new_len)` lies inside our pre-allocated buffer.
            unsafe {
                std::ptr::write_bytes(self.base_ptr().add(old_len), 0, new_len - old_len);
            }
        }
        self.active_len.store(new_len, Ordering::Release);
        Ok(())
    }

    /// No-op on portable backend (no hardware write-protection arming required).
    pub fn arm_all_readonly(&self) -> io::Result<()> {
        Ok(())
    }

    /// Validates that `[offset, offset + len)` lies inside active linear memory.
    pub fn mark_range_writable(&self, offset: usize, len: usize) -> io::Result<()> {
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
        Ok(())
    }

    /// Drains active page indices (all active 4 KiB pages are checked during portable diff).
    pub fn drain_dirty_os_pages(&self, out: &mut Vec<usize>) {
        out.clear();
        let pages = self.active_len() / self.os_page_size;
        out.extend(0..pages);
    }

    /// No-op on portable backend.
    pub fn rearm_os_pages_readonly(&self, sorted_os_pages: &[usize]) -> io::Result<()> {
        let active_pages = self.active_len() / self.os_page_size;
        if sorted_os_pages.iter().any(|&p| p >= active_pages) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "rearm_os_pages_readonly page index out of active bounds",
            ));
        }
        Ok(())
    }

    /// Captures a canonical 4 KiB [`PageTree`] snapshot by diffing active chunks against `prev_tree`.
    /// # Safety
    /// Caller must guarantee the Wasm store is quiescent (no concurrent guest or host writes).
    pub unsafe fn snapshot_into_tree(&self, prev_tree: &PageTree) -> io::Result<(PageTree, usize)> {
        let _guard = self.host_lock.lock().unwrap_or_else(|e| e.into_inner());
        let active_len = self.active_len();
        let num_pages = active_len / SNAP_PAGE_SIZE;
        let mut updates: Vec<(usize, Option<Arc<[u8; SNAP_PAGE_SIZE]>>)> = Vec::new();
        for p4k in 0..num_pages {
            let byte_off = p4k * SNAP_PAGE_SIZE;
            // SAFETY: `byte_off + SNAP_PAGE_SIZE <= active_len <= reserved_capacity`.
            let live_slice: &[u8; SNAP_PAGE_SIZE] =
                unsafe { &*(self.base_ptr().add(byte_off) as *const [u8; SNAP_PAGE_SIZE]) };
            match prev_tree.get_page(p4k) {
                None => {
                    if !simd_page_is_zero_4k(live_slice) {
                        updates.push((p4k, Some(Arc::new(*live_slice))));
                    }
                }
                Some(prev) => {
                    if !simd_pages_equal_4k(prev, live_slice) {
                        if simd_page_is_zero_4k(live_slice) {
                            updates.push((p4k, None));
                        } else {
                            updates.push((p4k, Some(Arc::new(*live_slice))));
                        }
                    }
                }
            }
        }
        let dirty_4k_count = updates.len();
        let new_tree = prev_tree.try_apply_dirty_batch(active_len, &updates)?;
        Ok((new_tree, dirty_4k_count))
    }

    /// Restores live memory in-place to match `target` when `self.active_len() <= target.byte_len`.
    /// # Safety
    /// Caller must guarantee the Wasm store is quiescent (no concurrent guest or host access).
    pub unsafe fn restore_in_place(
        &self,
        current_tree: &PageTree,
        target: &PageTree,
    ) -> io::Result<usize> {
        unsafe { self.restore_in_place_with_delta(current_tree, target, |_, _| false) }
    }

    /// Restores live memory in-place with an optional caller-supplied delta fast path.
    /// # Safety
    /// Caller must guarantee the Wasm store is quiescent (no concurrent guest or host access).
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
        let target_4k_pages = target.byte_len.div_ceil(SNAP_PAGE_SIZE);
        let mut restored = 0usize;
        for p4k in 0..target_4k_pages {
            let byte_off = p4k * SNAP_PAGE_SIZE;
            // SAFETY: `byte_off + SNAP_PAGE_SIZE <= target.byte_len <= reserved_capacity`.
            unsafe {
                let dst = self.base_ptr().add(byte_off);
                let live_slice = &*(dst as *const [u8; SNAP_PAGE_SIZE]);
                match target.get_page(p4k) {
                    Some(src) => {
                        if !simd_pages_equal_4k(live_slice, src) {
                            let matches_current = match current_tree.get_page(p4k) {
                                Some(c) => simd_pages_equal_4k(live_slice, c),
                                None => simd_page_is_zero_4k(live_slice),
                            };
                            if matches_current {
                                let live_mut = &mut *(dst as *mut [u8; SNAP_PAGE_SIZE]);
                                if try_delta_inplace(p4k, live_mut) {
                                    restored += 1;
                                    continue;
                                }
                            }
                            std::ptr::copy_nonoverlapping(src.as_ptr(), dst, SNAP_PAGE_SIZE);
                            restored += 1;
                        }
                    }
                    None => {
                        if !simd_page_is_zero_4k(live_slice) {
                            std::ptr::write_bytes(dst, 0, SNAP_PAGE_SIZE);
                            restored += 1;
                        }
                    }
                }
            }
        }
        Ok(restored)
    }
}

#[cfg(test)]
mod tests {
    use super::TrackedRegion as PortableRegion;
    use crate::page_tree::{PageTree, SNAP_PAGE_SIZE};
    use crate::tracked_region::snapshot_backend_name;

    #[test]
    fn portable_backend_matches_canonical_page_tree_snapshot_and_restore() {
        assert!(!snapshot_backend_name().is_empty());
        let err = PortableRegion::new(2 * SNAP_PAGE_SIZE, 4 * SNAP_PAGE_SIZE, SNAP_PAGE_SIZE)
            .err()
            .expect("guard_size != 0 must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        let region = PortableRegion::new(2 * SNAP_PAGE_SIZE, 4 * SNAP_PAGE_SIZE, 0)
            .expect("portable region");
        let empty = PageTree::empty(2 * SNAP_PAGE_SIZE);
        unsafe {
            std::ptr::write_bytes(region.base_ptr(), 0xAB, 64);
            std::ptr::write_bytes(region.base_ptr().add(SNAP_PAGE_SIZE), 0xCD, 32);
        }
        let (t1, dirty1) = unsafe { region.snapshot_into_tree(&empty) }.unwrap();
        assert_eq!(dirty1, 2);

        // Mutate page 0 and verify restore_in_place reverts bit-identically
        unsafe {
            std::ptr::write_bytes(region.base_ptr(), 0xFF, 64);
        }
        let (t2, dirty2) = unsafe { region.snapshot_into_tree(&t1) }.unwrap();
        assert_eq!(dirty2, 1);
        assert_ne!(t1.root_hash, t2.root_hash);

        let restored = unsafe { region.restore_in_place(&t2, &t1) }.unwrap();
        assert_eq!(restored, 1);
        let (t3, dirty3) = unsafe { region.snapshot_into_tree(&t1) }.unwrap();
        assert_eq!(dirty3, 0);
        assert_eq!(t3.root_hash, t1.root_hash);
    }
}
