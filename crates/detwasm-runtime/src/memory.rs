#![deny(clippy::disallowed_types)]
//! Wasmtime `MemoryCreator` adapter backed by `detwasm-snap`'s `TrackedRegion`.
//!
//! Because Wasmtime's `MemoryCreator::new_memory` callback does not receive caller-supplied
//! user data, the most recently allocated [`detwasm_snap::TrackedRegion`] is handed back to the
//! single-threaded worker via a thread-local slot (`take_created_regions`) immediately after
//! instantiation.

use std::cell::RefCell;
use std::sync::{Arc, OnceLock};

use detwasm_snap::TrackedRegion;
use wasmtime::{LinearMemory, MemoryCreator, MemoryType};

thread_local! {
    /// Scoped buffer capturing newly allocated `TrackedRegion`s during `Instance::new`.
    static CREATED_REGIONS: RefCell<Vec<Arc<TrackedRegion>>> = const { RefCell::new(Vec::new()) };
    /// Optional early-binding target populated as soon as the first `TrackedRegion` is created,
    /// so signal handlers installed before `linker.instantiate` can handle `start`-function writes.
    static SIGNAL_TARGET: RefCell<Option<Arc<OnceLock<Arc<TrackedRegion>>>>> = const { RefCell::new(None) };
}

/// RAII scope guard that clears thread-local `CREATED_REGIONS` and `SIGNAL_TARGET` even on panic/error.
pub struct CreatedRegionsGuard;

impl CreatedRegionsGuard {
    /// Clears stale TLS buffers and installs an optional early-binding `signal_target`.
    pub fn enter(signal_target: Option<Arc<OnceLock<Arc<TrackedRegion>>>>) -> Self {
        clear_created_regions();
        SIGNAL_TARGET.with(|cell| {
            *cell.borrow_mut() = signal_target;
        });
        Self
    }

    /// Takes all [`TrackedRegion`]s created during the guarded instantiation scope.
    pub fn take_regions(self) -> Vec<Arc<TrackedRegion>> {
        take_created_regions()
    }
}

impl Drop for CreatedRegionsGuard {
    fn drop(&mut self) {
        clear_created_regions();
        SIGNAL_TARGET.with(|cell| {
            *cell.borrow_mut() = None;
        });
    }
}

/// Clears any stale `TrackedRegion` handles buffered on this thread before instantiation.
pub fn clear_created_regions() {
    CREATED_REGIONS.with(|cell| cell.borrow_mut().clear());
}

/// Takes all [`TrackedRegion`]s created during the most recent `Instance::new` on this thread.
pub fn take_created_regions() -> Vec<Arc<TrackedRegion>> {
    CREATED_REGIONS.with(|cell| std::mem::take(&mut *cell.borrow_mut()))
}

/// Takes and clears the most recently allocated [`TrackedRegion`] on the current thread.
pub fn take_last_created_region() -> Option<Arc<TrackedRegion>> {
    CREATED_REGIONS.with(|cell| cell.borrow_mut().pop())
}

/// Custom Wasmtime [`MemoryCreator`] backed by `detwasm-snap::TrackedRegion`.
pub struct DetMemoryCreator {
    /// Default virtual address space reservation (bytes) when Wasmtime leaves reservation unspecified.
    pub default_reservation_bytes: usize,
    /// Minimum trailing `PROT_NONE` guard size in bytes.
    pub guard_bytes: usize,
}

impl DetMemoryCreator {
    /// Creates a shared [`DetMemoryCreator`] with the given reservation and guard sizes.
    pub fn new(default_reservation_bytes: usize, guard_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            default_reservation_bytes,
            guard_bytes,
        })
    }
}

struct TrackedLinearMemory {
    region: Arc<TrackedRegion>,
}

// SAFETY: `TrackedRegion` guarantees fixed `base_ptr()`, proper OS alignment, and `PROT_NONE` guard pages.
unsafe impl LinearMemory for TrackedLinearMemory {
    fn byte_size(&self) -> usize {
        self.region.active_len()
    }

    fn byte_capacity(&self) -> usize {
        self.region.reserved_capacity()
    }

    fn grow_to(&mut self, new_size: usize) -> wasmtime::Result<()> {
        self.region
            .grow_to(new_size)
            .map_err(|e| wasmtime::Error::msg(format!("detwasm grow_to({new_size}) failed: {e}")))
    }

    fn as_ptr(&self) -> *mut u8 {
        self.region.base_ptr()
    }
}

// SAFETY: `TrackedLinearMemory` obeys all Wasmtime `MemoryCreator` alignment, guard, and lifetime contracts.
unsafe impl MemoryCreator for DetMemoryCreator {
    fn new_memory(
        &self,
        _ty: MemoryType,
        minimum: usize,
        maximum: Option<usize>,
        reserved_size_in_bytes: Option<usize>,
        guard_size_in_bytes: usize,
    ) -> Result<Box<dyn LinearMemory>, String> {
        let os_page = detwasm_snap::host_os_page_size();
        let align_up = |n: usize| -> Result<usize, String> {
            n.checked_next_multiple_of(os_page)
                .ok_or_else(|| format!("DetMemoryCreator alignment overflow for {n} bytes"))
        };

        let init_len = align_up(minimum)?;
        // Never shrink the virtual PROT_NONE reservation below Wasmtime's `reserved_size_in_bytes`:
        // Cranelift omits explicit bounds checks within `[0, reserved + guard)` and relies on
        // `PROT_NONE` faults to trap out-of-bounds accesses cleanly.
        let mut cap = reserved_size_in_bytes
            .unwrap_or(self.default_reservation_bytes)
            .max(init_len);
        if let Some(max_b) = maximum
            && reserved_size_in_bytes.is_none()
        {
            cap = cap.min(align_up(max_b)?).max(init_len);
        }
        cap = align_up(cap)?;
        let guard = align_up(guard_size_in_bytes.max(self.guard_bytes))?;

        let tier = detwasm_snap::recommended_tier_for_heap(init_len);
        let region = TrackedRegion::new_with_tier(init_len, cap, guard, tier)
            .map_err(|e| format!("TrackedRegion::new_with_tier({tier:?}) failed: {e}"))?;

        SIGNAL_TARGET.with(|cell| {
            if let Some(target) = cell.borrow().as_ref() {
                let _ = target.set(Arc::clone(&region));
            }
        });
        CREATED_REGIONS.with(|cell| {
            cell.borrow_mut().push(Arc::clone(&region));
        });

        Ok(Box::new(TrackedLinearMemory { region }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_creator_allocates_aligned_region_and_populates_tls_slot() {
        let ps = detwasm_snap::host_os_page_size();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let guard = ps;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let guard = 0;
        let creator = DetMemoryCreator::new(4 * ps, guard);
        let mem_ty = MemoryType::new(1, Some(4));

        // Non-aligned minimum (100 bytes) must round up to OS page size.
        let mut mem = creator
            .new_memory(mem_ty, 100, Some(4 * ps), None, 0)
            .expect("new_memory");
        assert_eq!(mem.byte_size(), ps);
        assert_eq!(mem.byte_capacity(), 4 * ps);

        let region = take_last_created_region().expect("TLS slot must hold region");
        assert_eq!(region.base_ptr(), mem.as_ptr());
        // Second take must observe an empty slot.
        assert!(take_last_created_region().is_none());

        // Growing within capacity succeeds; growing beyond capacity fails cleanly.
        mem.grow_to(2 * ps).expect("grow_to 2*ps");
        assert_eq!(mem.byte_size(), 2 * ps);
        assert!(mem.grow_to(8 * ps).is_err());
    }
}
