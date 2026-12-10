#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! `mprotect` + POSIX signal-handler dirty-page tracking for Wasm linear memory.
//!
//! [`TrackedRegion`] reserves a fixed virtual address range with `PROT_NONE`, arms active
//! linear memory pages as `PROT_READ` after each snapshot, and promotes faulted pages to
//! `PROT_READ | PROT_WRITE` inside an async-signal-safe fault handler while setting a bit
//! in a lock-free atomic bitmap.

use crate::page_tree::SNAP_PAGE_SIZE;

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

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix_impl {
    use std::io;
    use std::ptr::NonNull;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use crate::page_tree::{PageTree, SNAP_PAGE_SIZE};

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
        /// Fixed pre-allocated bitmap (1 bit per OS page across `reserved_capacity`).
        dirty_bitmap: Box<[AtomicU64]>,
        /// Tracks approximate VMA splits to coalesce to 64 KiB Wasm pages if nearing `vm.max_map_count`.
        dirty_vma_count: AtomicUsize,
        vma_high_water: usize,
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
            let os_page_size = host_os_page_size();
            if !os_page_size.is_power_of_two()
                || os_page_size < SNAP_PAGE_SIZE
                || initial_len > reserved_capacity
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

            let base = NonNull::new(ptr.cast::<u8>())
                .ok_or_else(|| io::Error::other("mmap returned null"))?;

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
                host_lock: Mutex::new(()),
            });

            // Mark initial pages dirty until first snapshot arms them read-only.
            let init_pages = initial_len / os_page_size;
            for p in 0..init_pages {
                region.set_dirty_bit(p);
            }

            Ok(region)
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

        /// Returns the host OS hardware page size in bytes.
        pub fn os_page_size(&self) -> usize {
            self.os_page_size
        }

        /// Grows active linear memory without moving [`Self::base_ptr`].
        ///
        /// Newly mapped pages are set to `PROT_READ` (demand-zeroed by the OS) so reads
        /// never fault and the first write triggers the normal dirty-page barrier.
        pub fn grow_to(&self, new_len: usize) -> io::Result<()> {
            let _guard = self.host_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.grow_to_locked(new_len)
        }

        fn grow_to_locked(&self, new_len: usize) -> io::Result<()> {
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

        /// Arms the entire active region as `PROT_READ` and clears the dirty bitmap.
        pub fn arm_all_readonly(&self) -> io::Result<()> {
            let _guard = self.host_lock.lock().unwrap_or_else(|e| e.into_inner());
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

            let rc = unsafe {
                libc::mprotect(
                    prot_start as *mut libc::c_void,
                    prot_len,
                    libc::PROT_READ | libc::PROT_WRITE,
                )
            };

            unsafe { write_errno(saved_errno) };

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
            }
        }

        /// Drains all dirty OS page indices into `out` (sorted ascending) and clears bitmap bits.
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

        /// Re-arms only the given sorted OS pages to `PROT_READ`, coalescing contiguous runs
        /// to minimize `mprotect` syscalls and VMA fragmentation.
        pub fn rearm_os_pages_readonly(&self, sorted_os_pages: &[usize]) -> io::Result<()> {
            let _guard = self.host_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.rearm_os_pages_readonly_locked(sorted_os_pages)
        }

        fn rearm_os_pages_readonly_locked(&self, sorted_os_pages: &[usize]) -> io::Result<()> {
            if sorted_os_pages.is_empty() {
                return Ok(());
            }
            let active_pages = self.active_len() >> self.os_page_shift;
            if sorted_os_pages.iter().any(|&p| p >= active_pages) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "rearm_os_pages_readonly page index out of active bounds",
                ));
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
                // SAFETY: validated `start <= end < active_pages`, so `[offset, offset + len)` lies within `[0, active_len)`.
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

        /// Captures an incremental O(dirty pages) [`PageTree`] snapshot and re-arms dirty pages read-only.
        ///
        /// Returns `(new_tree, dirty_4k_page_count)`.
        pub fn snapshot_into_tree(&self, prev_tree: &PageTree) -> io::Result<(PageTree, usize)> {
            let _guard = self.host_lock.lock().unwrap_or_else(|e| e.into_inner());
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
                    let live_slice: &[u8; SNAP_PAGE_SIZE] = unsafe {
                        &*(self.base.as_ptr().add(byte_off) as *const [u8; SNAP_PAGE_SIZE])
                    };
                    let is_zero = live_slice == &super::ZERO_PAGE;
                    // Skip unchanged 4 KiB sub-pages (critical for 16 KiB Apple Silicon / coalesced 64 KiB pages).
                    let unchanged = match prev_tree.get_page(snap_page_idx) {
                        Some(prev) => prev == live_slice,
                        None => is_zero,
                    };
                    if !unchanged {
                        if is_zero {
                            updates.push((snap_page_idx, None));
                        } else {
                            updates.push((snap_page_idx, Some(Arc::new(*live_slice))));
                        }
                    }
                }
            }

            let dirty_4k_count = updates.len();
            let new_tree = prev_tree.apply_dirty_batch(active_len, &updates);
            let active_os_pages = active_len >> self.os_page_shift;
            dirty_os_pages.retain(|&p| p < active_os_pages);
            self.rearm_os_pages_readonly_locked(&dirty_os_pages)?;
            Ok((new_tree, dirty_4k_count))
        }

        /// Restores live memory in-place to match `target` when `self.active_len() <= target.byte_len`.
        ///
        /// Uses pointer-pruned [`PageTree::diff_to`] plus any unflushed dirty pages for O(D_diff)
        /// restoration, then re-arms all touched pages as `PROT_READ`.
        pub fn restore_in_place(
            &self,
            current_tree: &PageTree,
            target: &PageTree,
        ) -> io::Result<usize> {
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

            // Collect all 4 KiB pages that differ between `current_tree` and `target`,
            // PLUS any pages currently dirtied in RAM since `current_tree` was taken.
            let mut diff_pages = Vec::new();
            current_tree.diff_to(target, &mut diff_pages);
            let target_4k_pages = target.byte_len.div_ceil(SNAP_PAGE_SIZE);
            diff_pages.retain(|(p4k, _)| *p4k < target_4k_pages);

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
                if let Err(err) = self.mark_range_writable_locked(byte_off, byte_len) {
                    for &p in dirty_os_pages.iter().chain(touched_os_pages.iter()) {
                        let word = p / 64;
                        let bit = 1u64 << (p % 64);
                        if let Some(slot) = self.dirty_bitmap.get(word) {
                            slot.fetch_or(bit, Ordering::Relaxed);
                        }
                    }
                    return Err(err);
                }
                for (p4k, data_opt) in &diff_pages[run_start..run_end] {
                    let off = p4k * SNAP_PAGE_SIZE;
                    touched_os_pages.push(off >> self.os_page_shift);
                    // SAFETY: `off + SNAP_PAGE_SIZE <= active_len` and run was just marked RW.
                    unsafe {
                        let dst = self.base.as_ptr().add(off);
                        match data_opt {
                            Some(src) => {
                                std::ptr::copy_nonoverlapping(src.as_ptr(), dst, SNAP_PAGE_SIZE)
                            }
                            None => std::ptr::write_bytes(dst, 0, SNAP_PAGE_SIZE),
                        }
                    }
                }
                run_start = run_end;
            }

            touched_os_pages.extend_from_slice(&dirty_os_pages);
            touched_os_pages.sort_unstable();
            touched_os_pages.dedup();
            let active_os_pages = self.active_len() >> self.os_page_shift;
            touched_os_pages.retain(|&p| p < active_os_pages);
            self.rearm_os_pages_readonly_locked(&touched_os_pages)?;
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
}

/// Portable, zero-VEH, 4 KiB chunk-diffing linear-memory tracker used on Windows and non-Unix
/// hosts. Compiled on all targets so cross-platform Merkle parity is verified in every test run.
pub(crate) mod portable_impl {
    use std::alloc::{Layout, alloc_zeroed, dealloc};
    use std::io;
    use std::ptr::NonNull;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use crate::page_tree::{PageTree, SNAP_PAGE_SIZE};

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
                || !initial_len.is_multiple_of(os_page_size)
                || !reserved_capacity.is_multiple_of(os_page_size)
                || reserved_capacity == 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid TrackedRegion size or alignment",
                ));
            }
            let layout =
                Layout::from_size_align(reserved_capacity, os_page_size).map_err(|_| {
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

        /// Returns the logical page size in bytes (4 KiB).
        pub fn os_page_size(&self) -> usize {
            self.os_page_size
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
        pub fn snapshot_into_tree(&self, prev_tree: &PageTree) -> io::Result<(PageTree, usize)> {
            let _guard = self.host_lock.lock().unwrap_or_else(|e| e.into_inner());
            let active_len = self.active_len();
            let num_pages = active_len / SNAP_PAGE_SIZE;
            let mut updates: Vec<(usize, Option<Arc<[u8; SNAP_PAGE_SIZE]>>)> = Vec::new();
            for p4k in 0..num_pages {
                let byte_off = p4k * SNAP_PAGE_SIZE;
                // SAFETY: `byte_off + SNAP_PAGE_SIZE <= active_len <= reserved_capacity`.
                let live_slice: &[u8; SNAP_PAGE_SIZE] =
                    unsafe { &*(self.base_ptr().add(byte_off) as *const [u8; SNAP_PAGE_SIZE]) };
                let is_zero = live_slice == &super::ZERO_PAGE;
                let unchanged = match prev_tree.get_page(p4k) {
                    Some(prev) => prev == live_slice,
                    None => is_zero,
                };
                if !unchanged {
                    if is_zero {
                        updates.push((p4k, None));
                    } else {
                        updates.push((p4k, Some(Arc::new(*live_slice))));
                    }
                }
            }
            let dirty_4k_count = updates.len();
            let new_tree = prev_tree.apply_dirty_batch(active_len, &updates);
            Ok((new_tree, dirty_4k_count))
        }

        /// Restores live memory in-place to match `target` when `self.active_len() <= target.byte_len`.
        pub fn restore_in_place(
            &self,
            _current_tree: &PageTree,
            target: &PageTree,
        ) -> io::Result<usize> {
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
                            if live_slice != src {
                                std::ptr::copy_nonoverlapping(src.as_ptr(), dst, SNAP_PAGE_SIZE);
                                restored += 1;
                            }
                        }
                        None => {
                            if live_slice != &super::ZERO_PAGE {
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
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub use portable_impl::{TrackedRegion, host_os_page_size};
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub use unix_impl::{TrackedRegion, host_os_page_size};

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod unix_tests {
    use super::unix_impl::*;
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
        let (t1, dirty_1) = region.snapshot_into_tree(&empty).unwrap();
        assert!(dirty_1 >= 2);

        // Mutate page 0 and page 1, snapshot `t2`.
        region.mark_range_writable(0, 2 * ps).unwrap();
        unsafe {
            *region.base_ptr().add(0) = 0xCC;
            *region.base_ptr().add(ps + 3) = 0xDD;
        }
        let (t2, dirty_2) = region.snapshot_into_tree(&t1).unwrap();
        assert!(dirty_2 >= 2);

        // Also dirty page 3 WITHOUT snapshotting it (unflushed RAM write).
        region.mark_range_writable(3 * ps, 16).unwrap();
        unsafe {
            *region.base_ptr().add(3 * ps) = 0xEE;
        }

        // Restore in-place back to `t1`: all three mutations must revert cleanly.
        let restored = region.restore_in_place(&t2, &t1).unwrap();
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
        let (t_small, _) = region.snapshot_into_tree(&empty2).unwrap();

        region.grow_to(4 * ps).unwrap();
        let (t_large, _) = region.snapshot_into_tree(&t_small).unwrap();

        // Shrinking in-place from 4*ps -> 2*ps must fail cleanly.
        assert!(region.restore_in_place(&t_large, &t_small).is_err());

        // Growing in-place from 2*ps -> 4*ps on a fresh region must succeed.
        let fresh = TrackedRegion::new(2 * ps, 6 * ps, ps).unwrap();
        let (t_fresh, _) = fresh.snapshot_into_tree(&empty2).unwrap();
        fresh.restore_in_place(&t_fresh, &t_large).unwrap();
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
}

#[cfg(test)]
mod portable_tests {
    use super::portable_impl::TrackedRegion as PortableRegion;
    use super::snapshot_backend_name;
    use crate::page_tree::{PageTree, SNAP_PAGE_SIZE};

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
        let (t1, dirty1) = region.snapshot_into_tree(&empty).unwrap();
        assert_eq!(dirty1, 2);

        // Mutate page 0 and verify restore_in_place reverts bit-identically
        unsafe {
            std::ptr::write_bytes(region.base_ptr(), 0xFF, 64);
        }
        let (t2, dirty2) = region.snapshot_into_tree(&t1).unwrap();
        assert_eq!(dirty2, 1);
        assert_ne!(t1.root_hash, t2.root_hash);

        let restored = region.restore_in_place(&t2, &t1).unwrap();
        assert_eq!(restored, 1);
        let (t3, dirty3) = region.snapshot_into_tree(&t1).unwrap();
        assert_eq!(dirty3, 0);
        assert_eq!(t3.root_hash, t1.root_hash);
    }
}
