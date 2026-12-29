#![deny(clippy::disallowed_types)]
//! Wasmtime `MemoryCreator` adapter backed by `detwasm-snap`'s `TrackedRegion`.
//!
//! Because Wasmtime's `MemoryCreator::new_memory` callback does not receive caller-supplied
//! user data, the most recently allocated [`detwasm_snap::TrackedRegion`] is handed back to the
//! single-threaded worker via a thread-local slot (`take_created_regions`) immediately after
//! instantiation.

use std::cell::RefCell;
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use detwasm_snap::TrackedRegion;
use wasmtime::{LinearMemory, MemoryCreator, MemoryKind, MemoryRequest, MemoryType};

/// Maximum number of linear-memory regions tracked concurrently by a single store's
/// async-signal-safe write-fault handler.
pub const MAX_SIGNAL_REGIONS: usize = 8;

/// Fixed-capacity, async-signal-safe registry of [`TrackedRegion`] handles populated during
/// instantiation so per-store Unix signal handlers can service `start`-function writes across
/// multiple linear memories without locks or heap allocation inside the signal handler.
pub struct SignalRegionSlots {
    slots: [OnceLock<Arc<TrackedRegion>>; MAX_SIGNAL_REGIONS],
}

impl Default for SignalRegionSlots {
    fn default() -> Self {
        Self::new()
    }
}

impl SignalRegionSlots {
    /// Creates an empty [`SignalRegionSlots`] registry.
    pub fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| OnceLock::new()),
        }
    }

    /// Registers `region` into the first free slot; returns `true` if stored.
    pub fn push(&self, region: Arc<TrackedRegion>) -> bool {
        let mut pending = region;
        for slot in &self.slots {
            match slot.set(pending) {
                Ok(()) => return true,
                Err(returned) => pending = returned,
            }
        }
        false
    }

    /// Returns `true` if any registered region has base pointer `base_ptr`.
    pub fn contains_base(&self, base_ptr: *mut u8) -> bool {
        for slot in &self.slots {
            match slot.get() {
                Some(r) if r.base_ptr() == base_ptr => return true,
                Some(_) => continue,
                None => break,
            }
        }
        false
    }

    /// Dispatches a write fault at `fault_addr` to the matching registered region.
    ///
    /// # Safety
    /// Must only be called from a signal handler handling a write fault (`SIGSEGV`/`SIGBUS`)
    /// on memory owned by one of the registered [`TrackedRegion`]s. Strictly async-signal-safe:
    /// performs only `OnceLock::get` atomic loads and `TrackedRegion::handle_write_fault`.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub unsafe fn handle_write_fault(&self, fault_addr: usize) -> bool {
        for slot in &self.slots {
            let Some(region) = slot.get() else {
                break;
            };
            // SAFETY: caller upholds `TrackedRegion::handle_write_fault` signal-handler contract.
            if unsafe { region.handle_write_fault(fault_addr) } {
                return true;
            }
        }
        false
    }
}

thread_local! {
    /// Scoped buffer capturing newly allocated `(TrackedRegion, TrackedRegionPool)` pairs during `Instance::new`.
    static CREATED_REGIONS: RefCell<Vec<(Arc<TrackedRegion>, Arc<TrackedRegionPool>)>> =
        const { RefCell::new(Vec::new()) };
    /// Optional early-binding target populated as each `TrackedRegion` is created,
    /// so signal handlers installed before `linker.instantiate` can handle `start`-function writes.
    static SIGNAL_TARGET: RefCell<Option<Arc<SignalRegionSlots>>> = const { RefCell::new(None) };
}

/// RAII scope guard that clears thread-local `CREATED_REGIONS` and `SIGNAL_TARGET` even on panic/error.
pub struct CreatedRegionsGuard;

impl CreatedRegionsGuard {
    /// Clears stale TLS buffers and installs an optional early-binding `signal_target`.
    pub fn enter(signal_target: Option<Arc<SignalRegionSlots>>) -> Self {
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

    /// Takes all [`PooledRegionHandle`]s created during the guarded instantiation scope,
    /// preserving each region's owning [`TrackedRegionPool`] for automatic recycling on drop.
    pub fn take_pooled_regions(self) -> Vec<PooledRegionHandle> {
        CREATED_REGIONS.with(|cell| {
            std::mem::take(&mut *cell.borrow_mut())
                .into_iter()
                .map(|(region, pool)| PooledRegionHandle::new(region, Some(pool)))
                .collect()
        })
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
    CREATED_REGIONS.with(|cell| {
        std::mem::take(&mut *cell.borrow_mut())
            .into_iter()
            .map(|(r, _)| r)
            .collect()
    })
}

/// Takes the most recently allocated [`TrackedRegion`] on the current thread and clears any earlier entries.
pub fn take_last_created_region() -> Option<Arc<TrackedRegion>> {
    CREATED_REGIONS.with(|cell| {
        let mut guard = cell.borrow_mut();
        let last = guard.pop().map(|(r, _)| r);
        guard.clear();
        last
    })
}

/// Default maximum number of idle [`TrackedRegion`] mappings retained in a [`TrackedRegionPool`].
pub const DEFAULT_REGION_POOL_CAPACITY: usize = 32;

/// Thread-safe bounded pool of reusable [`TrackedRegion`] virtual-memory reservations.
///
/// Recycled regions are reset and zeroed deterministically via [`TrackedRegion::reset_for_reuse`]
/// before being handed to a new Wasm instance, avoiding repeated `mmap`/`munmap` churn across
/// swarm seeds, shrink evaluations, and node restarts.
pub struct TrackedRegionPool {
    max_cached: usize,
    free: Mutex<Vec<Arc<TrackedRegion>>>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl Default for TrackedRegionPool {
    fn default() -> Self {
        Self::new(DEFAULT_REGION_POOL_CAPACITY)
    }
}

impl std::fmt::Debug for TrackedRegionPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrackedRegionPool")
            .field("max_cached", &self.max_cached)
            .field("cached", &self.cached_len())
            .field("hits", &self.hits())
            .field("misses", &self.misses())
            .finish()
    }
}

impl TrackedRegionPool {
    /// Creates a new [`TrackedRegionPool`] retaining at most `max_cached` idle regions.
    pub fn new(max_cached: usize) -> Self {
        Self {
            max_cached,
            free: Mutex::new(Vec::with_capacity(max_cached.min(32))),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// Acquires a recycled region matching `(reserved_capacity == cap, guard_bytes >= guard)`
    /// and resets it cleanly to `[0, init_len)`.
    pub fn acquire(
        &self,
        init_len: usize,
        cap: usize,
        guard: usize,
        has_signal_handler: bool,
    ) -> Option<Arc<TrackedRegion>> {
        if self.max_cached == 0 {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let candidate = {
            let mut free = self.free.lock().unwrap_or_else(|e| e.into_inner());
            let pos = free.iter().position(|r| {
                Arc::strong_count(r) == 1
                    && r.reserved_capacity() == cap
                    && r.guard_bytes() >= guard
            });
            pos.map(|idx| free.swap_remove(idx))
        };
        if let Some(region) = candidate
            && region.reset_for_reuse(init_len, has_signal_handler).is_ok()
        {
            self.hits.fetch_add(1, Ordering::Relaxed);
            return Some(region);
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    /// Returns a uniquely owned [`TrackedRegion`] to the pool if capacity permits.
    ///
    /// Regions with `Arc::strong_count > 1` are silently dropped rather than pooled to guarantee
    /// zero aliasing across concurrent or live instances.
    pub fn release(&self, region: Arc<TrackedRegion>) {
        if self.max_cached == 0 || Arc::strong_count(&region) != 1 {
            return;
        }
        let mut free = self.free.lock().unwrap_or_else(|e| e.into_inner());
        if free.len() < self.max_cached && Arc::strong_count(&region) == 1 {
            free.push(region);
        }
    }

    /// Number of successful pool reuses (`reset_for_reuse` hits).
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    /// Number of pool misses that fell back to fresh OS allocation.
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    /// Number of idle regions currently cached in the pool.
    pub fn cached_len(&self) -> usize {
        self.free.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Drops all cached idle regions immediately.
    pub fn clear(&self) {
        self.free.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

/// RAII handle wrapping an `Arc<TrackedRegion>` that returns the region to its
/// [`TrackedRegionPool`] on drop once no other strong references remain.
#[derive(Clone)]
pub struct PooledRegionHandle {
    region: Option<Arc<TrackedRegion>>,
    pool: Option<Arc<TrackedRegionPool>>,
}

impl PooledRegionHandle {
    /// Wraps `region` with an optional [`TrackedRegionPool`] for automatic recycling on drop.
    pub fn new(region: Arc<TrackedRegion>, pool: Option<Arc<TrackedRegionPool>>) -> Self {
        Self {
            region: Some(region),
            pool,
        }
    }

    /// Returns the underlying `Arc<TrackedRegion>`.
    pub fn arc(&self) -> &Arc<TrackedRegion> {
        self.region
            .as_ref()
            .expect("PooledRegionHandle region present until drop")
    }

    /// Attaches a [`TrackedRegionPool`] for recycling when this handle drops.
    pub fn set_pool(&mut self, pool: Arc<TrackedRegionPool>) {
        self.pool = Some(pool);
    }
}

impl Deref for PooledRegionHandle {
    type Target = TrackedRegion;

    fn deref(&self) -> &Self::Target {
        self.arc()
    }
}

impl Drop for PooledRegionHandle {
    fn drop(&mut self) {
        if let (Some(region), Some(pool)) = (self.region.take(), self.pool.take()) {
            pool.release(region);
        }
    }
}

/// Custom Wasmtime [`MemoryCreator`] backed by `detwasm-snap::TrackedRegion`.
pub struct DetMemoryCreator {
    /// Default virtual address space reservation (bytes) when Wasmtime leaves reservation unspecified.
    pub default_reservation_bytes: usize,
    /// Minimum trailing `PROT_NONE` guard size in bytes.
    pub guard_bytes: usize,
    /// Shared pool of reusable [`TrackedRegion`] virtual-memory reservations.
    pool: Arc<TrackedRegionPool>,
}

impl DetMemoryCreator {
    /// Creates a shared [`DetMemoryCreator`] with a default [`TrackedRegionPool`].
    pub fn new(default_reservation_bytes: usize, guard_bytes: usize) -> Arc<Self> {
        Self::new_with_pool(
            default_reservation_bytes,
            guard_bytes,
            Arc::new(TrackedRegionPool::default()),
        )
    }

    /// Creates a shared [`DetMemoryCreator`] backed by an explicit [`TrackedRegionPool`].
    pub fn new_with_pool(
        default_reservation_bytes: usize,
        guard_bytes: usize,
        pool: Arc<TrackedRegionPool>,
    ) -> Arc<Self> {
        Arc::new(Self {
            default_reservation_bytes,
            guard_bytes,
            pool,
        })
    }

    /// Returns the underlying [`TrackedRegionPool`].
    pub fn pool(&self) -> &Arc<TrackedRegionPool> {
        &self.pool
    }
}

/// Maximum linear memory addressable by `detwasm-snap`'s 4-level 64-way `PageTree`.
const MAX_PAGE_TREE_BYTES: usize = detwasm_snap::MAX_PAGE_TREE_BYTES;

struct TrackedLinearMemory {
    region: Option<Arc<TrackedRegion>>,
    pool: Arc<TrackedRegionPool>,
    /// Exact logical Wasm byte size required by Wasmtime's `LinearMemory::byte_size` contract.
    logical_byte_size: usize,
}

impl TrackedLinearMemory {
    fn region(&self) -> &Arc<TrackedRegion> {
        self.region
            .as_ref()
            .expect("TrackedLinearMemory region present until drop")
    }
}

impl Drop for TrackedLinearMemory {
    fn drop(&mut self) {
        if let Some(region) = self.region.take() {
            self.pool.release(region);
        }
    }
}

// SAFETY: `TrackedRegion` guarantees fixed `base_ptr()`, proper OS alignment, and `PROT_NONE` guard pages.
unsafe impl LinearMemory for TrackedLinearMemory {
    fn byte_size(&self) -> usize {
        self.logical_byte_size
    }

    fn byte_capacity(&self) -> usize {
        self.region().reserved_capacity()
    }

    fn grow_to(&mut self, new_size: usize) -> wasmtime::Result<()> {
        if new_size < self.logical_byte_size {
            return Err(wasmtime::Error::msg(format!(
                "detwasm grow_to({new_size}) cannot shrink linear memory below {}",
                self.logical_byte_size
            )));
        }
        let os_page = detwasm_snap::host_os_page_size();
        let aligned = new_size
            .checked_next_multiple_of(os_page)
            .ok_or_else(|| wasmtime::Error::msg(format!("detwasm grow_to({new_size}) overflow")))?;
        if aligned > self.region().active_len() {
            self.region().grow_to(aligned).map_err(|e| {
                wasmtime::Error::msg(format!("detwasm grow_to({new_size}) failed: {e}"))
            })?;
        }
        self.logical_byte_size = new_size;
        Ok(())
    }

    fn as_ptr(&self) -> *mut u8 {
        self.region().base_ptr()
    }
}

impl DetMemoryCreator {
    fn create_tracked_memory(
        &self,
        ty: MemoryType,
        minimum: usize,
        maximum: Option<usize>,
        reserved_size_in_bytes: Option<usize>,
        guard_size_in_bytes: usize,
    ) -> Result<Box<dyn LinearMemory>, String> {
        if ty.is_shared() {
            return Err(
                "DetMemoryCreator does not support shared multi-threaded linear memory".into(),
            );
        }
        if ty.is_64() && minimum > MAX_PAGE_TREE_BYTES {
            return Err(format!(
                "DetMemoryCreator memory64 minimum ({minimum} bytes) exceeds 64 GiB PageTree limit"
            ));
        }

        let os_page = detwasm_snap::host_os_page_size();
        let align_up = |n: usize| -> Result<usize, String> {
            n.checked_next_multiple_of(os_page)
                .ok_or_else(|| format!("DetMemoryCreator alignment overflow for {n} bytes"))
        };

        let init_len = align_up(minimum)?;
        // Treat `Some(0)` (dynamic reservation) as unspecified so `memory.grow` still has headroom
        // up to `default_reservation_bytes` / `maximum`.
        let effective_reserved = reserved_size_in_bytes.filter(|&r| r > 0);
        let mut cap = effective_reserved
            .unwrap_or(self.default_reservation_bytes)
            .max(init_len);
        if let Some(max_b) = maximum
            && effective_reserved.is_none()
        {
            cap = cap.min(align_up(max_b)?).max(init_len);
        }
        cap = align_up(cap)?;
        let guard = align_up(guard_size_in_bytes.max(self.guard_bytes))?;

        let has_signal_handler = SIGNAL_TARGET.with(|cell| cell.borrow().is_some());
        let region = match self.pool.acquire(init_len, cap, guard, has_signal_handler) {
            Some(reused) => reused,
            None => TrackedRegion::new_adaptive_with_signal_handler(
                init_len,
                cap,
                guard,
                has_signal_handler,
            )
            .map_err(|e| format!("TrackedRegion::new_adaptive_with_signal_handler failed: {e}"))?,
        };

        SIGNAL_TARGET.with(|cell| {
            if let Some(target) = cell.borrow().as_ref() {
                let _ = target.push(Arc::clone(&region));
            }
        });
        CREATED_REGIONS.with(|cell| {
            cell.borrow_mut()
                .push((Arc::clone(&region), Arc::clone(&self.pool)));
        });

        Ok(Box::new(TrackedLinearMemory {
            region: Some(region),
            pool: Arc::clone(&self.pool),
            logical_byte_size: minimum,
        }))
    }
}

// SAFETY: `TrackedLinearMemory` obeys all Wasmtime `MemoryCreator` alignment, guard, and lifetime contracts.
unsafe impl MemoryCreator for DetMemoryCreator {
    fn new_memory(&self, request: &MemoryRequest<'_>) -> wasmtime::Result<Box<dyn LinearMemory>> {
        if request.kind() != MemoryKind::LinearMemory {
            return Err(wasmtime::Error::msg(format!(
                "DetMemoryCreator only supports linear memory (got {:?})",
                request.kind()
            )));
        }
        let reserved = match request.reserved_size_in_bytes() {
            0 => None,
            n => Some(n),
        };
        self.create_tracked_memory(
            request.ty(),
            request.minimum(),
            request.maximum(),
            reserved,
            request.guard_size_in_bytes(),
        )
        .map_err(wasmtime::Error::msg)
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
        let mem_ty = MemoryType::new(1, Some(4)).expect("valid memory type");

        // Non-aligned minimum (100 bytes) must round up to OS page size.
        let mut mem = creator
            .create_tracked_memory(mem_ty, 100, Some(4 * ps), None, 0)
            .expect("new_memory");
        assert_eq!(mem.byte_size(), 100);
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

    #[test]
    fn memory_creator_rejects_grow_to_shrink() {
        let ps = detwasm_snap::host_os_page_size();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let guard = ps;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let guard = 0;
        let creator = DetMemoryCreator::new(4 * ps, guard);
        let mem_ty = MemoryType::new(1, Some(4)).expect("valid memory type");

        let mut mem = creator
            .create_tracked_memory(mem_ty, ps, Some(4 * ps), None, 0)
            .expect("new_memory");
        let _ = take_last_created_region();

        mem.grow_to(2 * ps).expect("grow_to 2*ps");
        assert_eq!(mem.byte_size(), 2 * ps);
        // Shrinking below current logical byte size must be rejected without mutating size.
        assert!(mem.grow_to(ps).is_err());
        assert_eq!(mem.byte_size(), 2 * ps);
        // Same-size grow_to is a valid no-op.
        mem.grow_to(2 * ps).expect("same-size grow_to");
        assert_eq!(mem.byte_size(), 2 * ps);
    }

    #[test]
    fn signal_region_slots_registers_multiple_memories() {
        let ps = detwasm_snap::host_os_page_size();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let guard = ps;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let guard = 0;
        let creator = DetMemoryCreator::new(2 * ps, guard);
        let slots = Arc::new(SignalRegionSlots::new());
        let scope = CreatedRegionsGuard::enter(Some(Arc::clone(&slots)));
        let m1 = creator
            .create_tracked_memory(
                MemoryType::new(1, Some(2)).expect("valid memory type"),
                ps,
                Some(2 * ps),
                None,
                guard,
            )
            .unwrap();
        let m2 = creator
            .create_tracked_memory(
                MemoryType::new(1, Some(2)).expect("valid memory type"),
                ps,
                Some(2 * ps),
                None,
                guard,
            )
            .unwrap();
        let regions = scope.take_regions();
        assert_eq!(regions.len(), 2);
        assert!(slots.contains_base(m1.as_ptr()));
        assert!(slots.contains_base(m2.as_ptr()));
    }

    #[test]
    fn memory_creator_reuses_pooled_tracked_region_and_zeroes_bytes() {
        let ps = detwasm_snap::host_os_page_size();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let guard = ps;
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let guard = 0;
        let pool = Arc::new(TrackedRegionPool::new(4));
        let creator = DetMemoryCreator::new_with_pool(4 * ps, guard, Arc::clone(&pool));
        let mem_ty = MemoryType::new(1, Some(4)).expect("valid memory type");

        let first_ptr = {
            let mem = creator
                .create_tracked_memory(mem_ty.clone(), ps, Some(4 * ps), None, guard)
                .expect("first alloc");
            let ptr = mem.as_ptr();
            // SAFETY: `[0, ps)` is active and RW.
            unsafe {
                std::ptr::write_bytes(ptr, 0x5A, ps);
            }
            let _ = take_last_created_region();
            ptr
        };
        assert_eq!(pool.misses(), 1);
        assert_eq!(pool.hits(), 0);
        assert_eq!(pool.cached_len(), 1);

        let mem2 = creator
            .create_tracked_memory(mem_ty, ps, Some(4 * ps), None, guard)
            .expect("second alloc");
        assert_eq!(mem2.as_ptr(), first_ptr, "must reuse pooled base_ptr");
        assert_eq!(pool.hits(), 1);
        // SAFETY: `[0, ps)` is active and readable.
        let bytes = unsafe { std::slice::from_raw_parts(mem2.as_ptr(), ps) };
        assert!(
            bytes.iter().all(|&b| b == 0),
            "pooled region must be zeroed"
        );
        let _ = take_last_created_region();
    }
}
