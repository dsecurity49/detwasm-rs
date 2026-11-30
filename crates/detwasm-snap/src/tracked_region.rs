#![deny(clippy::disallowed_types)]

use std::io;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;

use crate::page_tree::{PageTree, SNAP_PAGE_SIZE};

/// Query the host OS hardware page size (4 KiB on Linux x86_64, 16 KiB on Apple Silicon).
pub fn host_os_page_size() -> usize {
    // SAFETY: sysconf(_SC_PAGESIZE) is thread-safe and always returns > 0 on POSIX.
    let sz = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(sz > 0, "invalid OS page size");
    sz as usize
}

/// Async-signal-safe dirty-page tracker over a pinned mmap linear-memory region.
///
/// Layout:
/// - `[base, base + active_len)` : active Wasm linear memory (PROT_READ when armed, PROT_READ|PROT_WRITE when dirty)
/// - `[base + active_len, base + reserved + guard)` : PROT_NONE unmapped guard/growth reservation
pub struct TrackedRegion {
    base: NonNull<u8>,
    total_mmap_len: usize,
    reserved_capacity: usize,
    os_page_size: usize,
    os_page_shift: u32,
    active_len: AtomicUsize,
    /// Fixed pre-allocated bitmap (1 bit per OS page across `reserved_capacity`).
    dirty_bitmap: Box<[AtomicU64]>,
    /// Tracks approximate VMA splits to coalesce to 64 KiB Wasm pages if nearing vm.max_map_count.
    dirty_vma_count: AtomicUsize,
    vma_high_water: usize,
}

// SAFETY: `TrackedRegion` owns its mmap region and synchronizes all mutable metadata via atomics.
unsafe impl Send for TrackedRegion {}
unsafe impl Sync for TrackedRegion {}

impl TrackedRegion {
    pub fn new(
        initial_len: usize,
        reserved_capacity: usize,
        guard_size: usize,
    ) -> io::Result<Arc<Self>> {
        let os_page_size = host_os_page_size();
        assert!(os_page_size.is_power_of_two());
        assert!(os_page_size >= SNAP_PAGE_SIZE);
        assert!(initial_len <= reserved_capacity);
        assert_eq!(initial_len % os_page_size, 0);
        assert_eq!(reserved_capacity % os_page_size, 0);
        assert_eq!(guard_size % os_page_size, 0);

        let total_mmap_len = reserved_capacity
            .checked_add(guard_size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "mmap size overflow"))?;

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
        // before the first `arm_readonly()` call.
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

        let max_os_pages = reserved_capacity / os_page_size;
        let words = max_os_pages.div_ceil(64).max(1);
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
            dirty_bitmap,
            dirty_vma_count: AtomicUsize::new(0),
            vma_high_water: 4096,
        });

        // Mark initial pages dirty until first snapshot arms them read-only.
        let init_pages = initial_len / os_page_size;
        for p in 0..init_pages {
            region.set_dirty_bit(p);
        }

        Ok(region)
    }

    pub fn base_ptr(&self) -> *mut u8 {
        self.base.as_ptr()
    }

    pub fn active_len(&self) -> usize {
        self.active_len.load(Ordering::Acquire)
    }

    pub fn reserved_capacity(&self) -> usize {
        self.reserved_capacity
    }

    pub fn os_page_size(&self) -> usize {
        self.os_page_size
    }

    /// Grow active linear memory without moving `base_ptr()`.
    /// Newly mapped pages are set to `PROT_READ` (demand-zeroed by OS) so reads don't fault
    /// and the first write triggers the normal dirty-page barrier.
    pub fn grow_to(&self, new_len: usize) -> io::Result<()> {
        let old_len = self.active_len.load(Ordering::Acquire);
        if new_len < old_len
            || new_len > self.reserved_capacity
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
        // SAFETY: `[old_len, new_len)` lies strictly inside our reserved mmap region.
        let rc = unsafe {
            libc::mprotect(
                self.base.as_ptr().add(old_len).cast(),
                delta,
                libc::PROT_READ,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        self.active_len.store(new_len, Ordering::Release);
        Ok(())
    }

    /// Arm the entire active region as `PROT_READ` and clear the dirty bitmap.
    pub fn arm_all_readonly(&self) -> io::Result<()> {
        let len = self.active_len.load(Ordering::Acquire);
        if len > 0 {
            // SAFETY: `[0, len)` is mapped within our region.
            let rc = unsafe { libc::mprotect(self.base.as_ptr().cast(), len, libc::PROT_READ) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        for w in self.dirty_bitmap.iter() {
            w.store(0, Ordering::Relaxed);
        }
        self.dirty_vma_count.store(0, Ordering::Relaxed);
        Ok(())
    }

    /// Pre-dirty a byte range before host-side writes into `Memory::data_mut`
    /// (prevents host-PC signal misses and avoids repeated signal round-trips).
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
        let first_page = offset >> self.os_page_shift;
        let last_page = (end - 1) >> self.os_page_shift;
        let start_byte = first_page << self.os_page_shift;
        let span = (last_page - first_page + 1) << self.os_page_shift;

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
        for p in first_page..=last_page {
            self.set_dirty_bit(p);
        }
        Ok(())
    }

    /// Async-signal-safe write-fault handler for `StoreExt::set_signal_handler`.
    ///
    /// Returns `true` iff `fault_addr` was an in-bounds active page that was promoted to RW.
    /// Returns `false` for guard pages or unrelated addresses so Wasmtime traps cleanly.
    ///
    /// # Safety
    /// Must only be called from a POSIX signal handler context; performs zero allocations,
    /// zero locks, and saves/restores thread-local `errno`.
    pub unsafe fn handle_write_fault(&self, fault_addr: usize) -> bool {
        let base = self.base.as_ptr() as usize;
        let active = self.active_len.load(Ordering::Acquire);
        if fault_addr < base || fault_addr >= base.saturating_add(active) {
            return false;
        }

        // Save host errno (async-signal-safe).
        let saved_errno = read_errno();

        let rel = fault_addr - base;
        let os_page = rel >> self.os_page_shift;
        // If already marked dirty/RW, this is a non-write or spurious fault; let Wasmtime trap.
        if self.is_dirty_bit_set(os_page) {
            write_errno(saved_errno);
            return false;
        }
        let vmas = self.dirty_vma_count.fetch_add(1, Ordering::Relaxed);

        // Coalesce to 64 KiB Wasm-page granularity if VMA fragmentation exceeds watermark.
        let (prot_start, prot_len, first_os_page, count_os_pages) =
            if vmas >= self.vma_high_water && self.os_page_size < 65536 {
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

        let rc = libc::mprotect(
            prot_start as *mut libc::c_void,
            prot_len,
            libc::PROT_READ | libc::PROT_WRITE,
        );

        write_errno(saved_errno);

        if rc != 0 {
            return false;
        }

        for p in first_os_page..(first_os_page + count_os_pages) {
            self.set_dirty_bit(p);
        }
        true
    }

    #[inline]
    fn is_dirty_bit_set(&self, os_page: usize) -> bool {
        let word = os_page >> 6;
        let bit = os_page & 63;
        (self.dirty_bitmap[word].load(Ordering::Acquire) & (1u64 << bit)) != 0
    }

    #[inline]
    fn set_dirty_bit(&self, os_page: usize) {
        let word = os_page >> 6;
        let bit = os_page & 63;
        self.dirty_bitmap[word].fetch_or(1u64 << bit, Ordering::Relaxed);
    }

    /// Drain dirty OS pages into `out` (sorted ascending) and clear bitmap bits.
    pub fn drain_dirty_os_pages(&self, out: &mut Vec<usize>) {
        out.clear();
        for (word_idx, word) in self.dirty_bitmap.iter().enumerate() {
            let mut bits = word.swap(0, Ordering::AcqRel);
            while bits != 0 {
                let tz = bits.trailing_zeros() as usize;
                out.push((word_idx << 6) + tz);
                bits &= bits - 1;
            }
        }
    }

    /// Re-arm only the given sorted OS pages to `PROT_READ` (coalescing contiguous runs).
    pub fn rearm_os_pages_readonly(&self, sorted_os_pages: &[usize]) -> io::Result<()> {
        if sorted_os_pages.is_empty() {
            return Ok(());
        }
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
            // SAFETY: all pages lie within `[0, active_len)`.
            let rc = unsafe {
                libc::mprotect(self.base.as_ptr().add(offset).cast(), len, libc::PROT_READ)
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                for &p in &sorted_os_pages[run_start_idx..] {
                    self.set_dirty_bit(p);
                }
                return Err(err);
            }
            i += 1;
        }
        self.dirty_vma_count.store(0, Ordering::Relaxed);
        Ok(())
    }

    /// Capture an incremental O(dirty pages) `PageTree` snapshot and re-arm dirty pages read-only.
    pub fn snapshot_into_tree(&self, prev_tree: &PageTree) -> io::Result<(PageTree, usize)> {
        let active_len = self.active_len();
        let mut dirty_os_pages = Vec::new();
        self.drain_dirty_os_pages(&mut dirty_os_pages);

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
                // Skip unchanged 4 KiB sub-pages (critical for 16 KiB Apple Silicon / coalesced 64 KiB pages).
                let unchanged = match prev_tree.get_page(snap_page_idx) {
                    Some(prev) => prev == live_slice,
                    None => live_slice.iter().all(|&b| b == 0),
                };
                if !unchanged {
                    if live_slice.iter().all(|&b| b == 0) {
                        updates.push((snap_page_idx, None));
                    } else {
                        updates.push((snap_page_idx, Some(Arc::new(*live_slice))));
                    }
                }
            }
        }

        let dirty_4k_count = updates.len();
        let new_tree = prev_tree.apply_dirty_batch(active_len, &updates);
        self.rearm_os_pages_readonly(&dirty_os_pages)?;
        Ok((new_tree, dirty_4k_count))
    }

    /// Restore live memory in-place to match `target` when `self.active_len() <= target.byte_len`.
    /// Uses pointer-pruned `PageTree::diff_to` + any unflushed dirty pages for O(D_diff) restore.
    pub fn restore_in_place(
        &self,
        current_tree: &PageTree,
        target: &PageTree,
    ) -> io::Result<usize> {
        let cur_len = self.active_len();
        if cur_len > target.byte_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot shrink linear memory in-place; caller must re-instantiate",
            ));
        }
        if cur_len < target.byte_len {
            self.grow_to(target.byte_len)?;
        }

        // Collect all 4 KiB pages that differ between `current_tree` and `target`,
        // PLUS any pages currently dirtied in RAM since `current_tree` was taken.
        let mut diff_pages = Vec::new();
        current_tree.diff_to(target, &mut diff_pages);

        let mut dirty_os_pages = Vec::new();
        self.drain_dirty_os_pages(&mut dirty_os_pages);
        let sub_pages = self.os_page_size / SNAP_PAGE_SIZE;
        for &os_page in &dirty_os_pages {
            for sub in 0..sub_pages {
                let p4k = os_page * sub_pages + sub;
                if p4k * SNAP_PAGE_SIZE < target.byte_len {
                    let target_data = target.get_page(p4k).map(|b| Arc::new(*b));
                    diff_pages.push((p4k, target_data));
                }
            }
        }
        diff_pages.sort_unstable_by_key(|(idx, _)| *idx);
        diff_pages.dedup_by_key(|(idx, _)| *idx);

        let mut touched_os_pages = Vec::with_capacity(diff_pages.len());
        for (p4k, data_opt) in &diff_pages {
            let byte_off = p4k * SNAP_PAGE_SIZE;
            let os_page = byte_off >> self.os_page_shift;
            touched_os_pages.push(os_page);
            self.mark_range_writable(byte_off, SNAP_PAGE_SIZE)?;
            // SAFETY: `byte_off + SNAP_PAGE_SIZE <= active_len` and page was just marked RW.
            unsafe {
                let dst = self.base.as_ptr().add(byte_off);
                match data_opt {
                    Some(src) => std::ptr::copy_nonoverlapping(src.as_ptr(), dst, SNAP_PAGE_SIZE),
                    None => std::ptr::write_bytes(dst, 0, SNAP_PAGE_SIZE),
                }
            }
        }

        touched_os_pages.extend_from_slice(&dirty_os_pages);
        touched_os_pages.sort_unstable();
        touched_os_pages.dedup();
        self.rearm_os_pages_readonly(&touched_os_pages)?;
        for w in self.dirty_bitmap.iter() {
            w.store(0, Ordering::Relaxed);
        }
        Ok(diff_pages.len())
    }
}

impl Drop for TrackedRegion {
    fn drop(&mut self) {
        // SAFETY: `self.base` was allocated by `mmap` with `self.total_mmap_len`.
        unsafe {
            let _ = libc::munmap(self.base.as_ptr().cast(), self.total_mmap_len);
        }
    }
}

#[inline]
unsafe fn read_errno() -> libc::c_int {
    #[cfg(target_os = "linux")]
    {
        *libc::__errno_location()
    }
    #[cfg(target_os = "macos")]
    {
        *libc::__error()
    }
}

#[inline]
unsafe fn write_errno(val: libc::c_int) {
    #[cfg(target_os = "linux")]
    {
        *libc::__errno_location() = val;
    }
    #[cfg(target_os = "macos")]
    {
        *libc::__error() = val;
    }
}
