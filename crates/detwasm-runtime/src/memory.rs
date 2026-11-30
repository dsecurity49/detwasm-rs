#![deny(clippy::disallowed_types)]

use std::cell::RefCell;
use std::sync::Arc;

use detwasm_snap::TrackedRegion;
use wasmtime::{LinearMemory, MemoryCreator, MemoryType};

thread_local! {
    /// Scoped slot capturing the newly allocated `TrackedRegion` during `Instance::new`.
    /// Eliminates the `MemoryCreator::new_memory` missing-`NodeId` gap cleanly on single-threaded workers.
    static LAST_CREATED_REGION: RefCell<Option<Arc<TrackedRegion>>> = const { RefCell::new(None) };
}

pub fn take_last_created_region() -> Option<Arc<TrackedRegion>> {
    LAST_CREATED_REGION.with(|cell| cell.borrow_mut().take())
}

/// Custom Wasmtime `MemoryCreator` backed by `detwasm-snap::TrackedRegion`.
pub struct DetMemoryCreator {
    pub default_reservation_bytes: usize,
    pub guard_bytes: usize,
}

impl DetMemoryCreator {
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
        let align_up = |n: usize| n.div_ceil(os_page) * os_page;

        let init_len = align_up(minimum);
        let mut cap = reserved_size_in_bytes
            .unwrap_or(self.default_reservation_bytes)
            .max(init_len);
        if let Some(max_b) = maximum {
            cap = cap.min(align_up(max_b)).max(init_len);
        }
        cap = align_up(cap);
        let guard = align_up(guard_size_in_bytes.max(self.guard_bytes));

        let region = TrackedRegion::new(init_len, cap, guard)
            .map_err(|e| format!("TrackedRegion::new failed: {e}"))?;

        LAST_CREATED_REGION.with(|cell| {
            *cell.borrow_mut() = Some(Arc::clone(&region));
        });

        Ok(Box::new(TrackedLinearMemory { region }))
    }
}
