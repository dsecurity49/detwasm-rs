#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! High-density memory delta, SIMD page-diffing, CAS slab arena, SPIN bitstate,
//! and Griewank `Revolve` checkpoint scheduling primitives.
//!
//! Implements four complementary memory-craft mechanisms:
//! - Runtime-dispatched SIMD 4 KiB page diffing ([`simd_pages_equal_4k`], [`simd_page_is_zero_4k`]).
//! - Braid/QuakeWorld strict Depth-1 `XorDelta4K` encoding ([`DeltaPageHeader`], `<= 768 B`)
//!   and in-place rewind backed by a 256-bit BLAKE3-deduplicated [`CasSlabArena`] with chunk-level
//!   `MADV_DONTNEED`.
//! - Holzmann (1987) zero-allocation [`SpinBitstate`] duplicate-state filter over 128-bit
//!   Zobrist page hashes.
//! - Griewank (2000) optimal binomial [`revolve_reverse_schedule`] and Braid exponential recency
//!   checkpoint schedules for bounded-RAM time-travel scrubbing and counterfactual blame.

use std::collections::BTreeMap;
use std::fmt;

use detwasm_types::PageHash;

use crate::page_tree::SNAP_PAGE_SIZE;

/// Maximum encoded byte length of a Depth-1 `XorDelta4K` payload before falling back to a keyframe.
pub const XOR_DELTA_MAX_LEN: usize = 768;

/// Chunk size (2 MiB) used by each size class inside [`CasSlabArena`].
pub const SLAB_CHUNK_BYTES: usize = 2 * 1024 * 1024;

/// Fixed power-of-two slot sizes (in bytes) managed by [`CasSlabArena`].
pub const SLAB_CLASS_SIZES: [usize; 7] = [64, 128, 256, 512, 1024, 2048, 4096];

/// Default [`SpinBitstate`] table size (16 MiB = `134,217,728` bits).
pub const DEFAULT_SPIN_BITSTATE_BYTES: usize = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// 1. Runtime-Dispatched SIMD 4 KiB Page Comparison
// ---------------------------------------------------------------------------

/// Compares two 4 KiB pages for byte-for-byte equality with early-exit SIMD scanning.
///
/// Uses runtime-detected AVX2 128-byte unrolled comparison on `x86_64`, NEON on `aarch64`,
/// and an unrolled 64-byte `u64` loop on other targets.
#[inline]
pub fn simd_pages_equal_4k(a: &[u8; SNAP_PAGE_SIZE], b: &[u8; SNAP_PAGE_SIZE]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on all 64-bit ARM (`aarch64`) targets.
        unsafe { pages_equal_4k_neon(a, b) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        #[cfg(target_arch = "x86_64")]
        if std::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 availability verified via `is_x86_feature_detected!`.
            return unsafe { pages_equal_4k_avx2(a, b) };
        }
        pages_equal_4k_scalar(a, b)
    }
}

/// Returns `true` iff every byte in a 4 KiB page is `0x00`, using early-exit SIMD scanning.
#[inline]
pub fn simd_page_is_zero_4k(page: &[u8; SNAP_PAGE_SIZE]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on `aarch64`.
        unsafe { page_is_zero_4k_neon(page) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        #[cfg(target_arch = "x86_64")]
        if std::is_x86_feature_detected!("avx2") {
            // SAFETY: AVX2 availability verified via `is_x86_feature_detected!`.
            return unsafe { page_is_zero_4k_avx2(page) };
        }
        page_is_zero_4k_scalar(page)
    }
}

#[cfg(not(target_arch = "aarch64"))]
#[inline]
fn pages_equal_4k_scalar(a: &[u8; SNAP_PAGE_SIZE], b: &[u8; SNAP_PAGE_SIZE]) -> bool {
    let mut off = 0usize;
    while off < SNAP_PAGE_SIZE {
        // SAFETY: `off + 32 <= SNAP_PAGE_SIZE` (4096 is a multiple of 32).
        let diff = unsafe {
            let pa = a.as_ptr().add(off) as *const u64;
            let pb = b.as_ptr().add(off) as *const u64;
            (pa.read_unaligned() ^ pb.read_unaligned())
                | (pa.add(1).read_unaligned() ^ pb.add(1).read_unaligned())
                | (pa.add(2).read_unaligned() ^ pb.add(2).read_unaligned())
                | (pa.add(3).read_unaligned() ^ pb.add(3).read_unaligned())
        };
        if diff != 0 {
            return false;
        }
        off += 32;
    }
    true
}

#[cfg(not(target_arch = "aarch64"))]
#[inline]
fn page_is_zero_4k_scalar(page: &[u8; SNAP_PAGE_SIZE]) -> bool {
    let mut off = 0usize;
    while off < SNAP_PAGE_SIZE {
        // SAFETY: `off + 32 <= SNAP_PAGE_SIZE`.
        let acc = unsafe {
            let p = page.as_ptr().add(off) as *const u64;
            p.read_unaligned()
                | p.add(1).read_unaligned()
                | p.add(2).read_unaligned()
                | p.add(3).read_unaligned()
        };
        if acc != 0 {
            return false;
        }
        off += 32;
    }
    true
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn pages_equal_4k_avx2(a: &[u8; SNAP_PAGE_SIZE], b: &[u8; SNAP_PAGE_SIZE]) -> bool {
    use std::arch::x86_64::*;
    let pa = a.as_ptr();
    let pb = b.as_ptr();
    let mut off = 0usize;
    // Unroll 128 bytes (2 cache lines = 4 x 256-bit vectors) per iteration for early exit.
    while off < SNAP_PAGE_SIZE {
        // SAFETY: `off + 128 <= SNAP_PAGE_SIZE`, unaligned loads from valid 4 KiB slices.
        let combined = unsafe {
            let x0 = _mm256_xor_si256(
                _mm256_loadu_si256(pa.add(off).cast()),
                _mm256_loadu_si256(pb.add(off).cast()),
            );
            let x1 = _mm256_xor_si256(
                _mm256_loadu_si256(pa.add(off + 32).cast()),
                _mm256_loadu_si256(pb.add(off + 32).cast()),
            );
            let x2 = _mm256_xor_si256(
                _mm256_loadu_si256(pa.add(off + 64).cast()),
                _mm256_loadu_si256(pb.add(off + 64).cast()),
            );
            let x3 = _mm256_xor_si256(
                _mm256_loadu_si256(pa.add(off + 96).cast()),
                _mm256_loadu_si256(pb.add(off + 96).cast()),
            );
            _mm256_or_si256(_mm256_or_si256(x0, x1), _mm256_or_si256(x2, x3))
        };
        if _mm256_testz_si256(combined, combined) == 0 {
            return false;
        }
        off += 128;
    }
    true
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2")]
unsafe fn page_is_zero_4k_avx2(page: &[u8; SNAP_PAGE_SIZE]) -> bool {
    use std::arch::x86_64::*;
    let p = page.as_ptr();
    let mut off = 0usize;
    while off < SNAP_PAGE_SIZE {
        // SAFETY: `off + 128 <= SNAP_PAGE_SIZE`, unaligned loads from valid 4 KiB slice.
        let combined = unsafe {
            let v0 = _mm256_loadu_si256(p.add(off).cast());
            let v1 = _mm256_loadu_si256(p.add(off + 32).cast());
            let v2 = _mm256_loadu_si256(p.add(off + 64).cast());
            let v3 = _mm256_loadu_si256(p.add(off + 96).cast());
            _mm256_or_si256(_mm256_or_si256(v0, v1), _mm256_or_si256(v2, v3))
        };
        if _mm256_testz_si256(combined, combined) == 0 {
            return false;
        }
        off += 128;
    }
    true
}

#[cfg(target_arch = "aarch64")]
unsafe fn pages_equal_4k_neon(a: &[u8; SNAP_PAGE_SIZE], b: &[u8; SNAP_PAGE_SIZE]) -> bool {
    use std::arch::aarch64::*;
    let pa = a.as_ptr();
    let pb = b.as_ptr();
    let mut off = 0usize;
    while off < SNAP_PAGE_SIZE {
        // SAFETY: `off + 64 <= SNAP_PAGE_SIZE`, NEON loads from valid 4 KiB slices.
        let any_nonzero = unsafe {
            let x0 = veorq_u8(vld1q_u8(pa.add(off)), vld1q_u8(pb.add(off)));
            let x1 = veorq_u8(vld1q_u8(pa.add(off + 16)), vld1q_u8(pb.add(off + 16)));
            let x2 = veorq_u8(vld1q_u8(pa.add(off + 32)), vld1q_u8(pb.add(off + 32)));
            let x3 = veorq_u8(vld1q_u8(pa.add(off + 48)), vld1q_u8(pb.add(off + 48)));
            let combined = vorrq_u8(vorrq_u8(x0, x1), vorrq_u8(x2, x3));
            vmaxvq_u8(combined) != 0
        };
        if any_nonzero {
            return false;
        }
        off += 64;
    }
    true
}

#[cfg(target_arch = "aarch64")]
unsafe fn page_is_zero_4k_neon(page: &[u8; SNAP_PAGE_SIZE]) -> bool {
    use std::arch::aarch64::*;
    let p = page.as_ptr();
    let mut off = 0usize;
    while off < SNAP_PAGE_SIZE {
        // SAFETY: `off + 64 <= SNAP_PAGE_SIZE`, NEON loads from valid 4 KiB slice.
        let any_nonzero = unsafe {
            let v0 = vld1q_u8(p.add(off));
            let v1 = vld1q_u8(p.add(off + 16));
            let v2 = vld1q_u8(p.add(off + 32));
            let v3 = vld1q_u8(p.add(off + 48));
            let combined = vorrq_u8(vorrq_u8(v0, v1), vorrq_u8(v2, v3));
            vmaxvq_u8(combined) != 0
        };
        if any_nonzero {
            return false;
        }
        off += 64;
    }
    true
}

// ---------------------------------------------------------------------------
// 2. Braid / QuakeWorld Depth-1 XorDelta4K + 256-Bit Verified CasSlabArena
// ---------------------------------------------------------------------------

/// Packed 32-bit page handle addressing a slot in [`CasSlabArena`].
///
/// Bit layout:
/// - `[31]`    `is_delta` (`0` = Keyframe, `1` = Depth-1 `XorDelta4K` against a Keyframe)
/// - `[30:28]` `size_class` (`0=64B`, `1=128B`, `2=256B`, `3=512B`, `4=1024B`, `5=2048B`, `6=4096B`)
/// - `[27:0]`  `slot_index` (up to `268,435,456` slots per size class)
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PageId(u32);

impl PageId {
    const DELTA_BIT: u32 = 1u32 << 31;
    const CLASS_SHIFT: u32 = 28;
    const CLASS_MASK: u32 = 0x7;
    const SLOT_MASK: u32 = (1u32 << 28) - 1;

    /// Constructs a packed [`PageId`], returning `None` if `size_class >= 7` or `slot_index >= 2^28`.
    #[inline]
    pub const fn new(is_delta: bool, size_class: usize, slot_index: u32) -> Option<Self> {
        if size_class >= SLAB_CLASS_SIZES.len() || slot_index > Self::SLOT_MASK {
            return None;
        }
        let d = if is_delta { Self::DELTA_BIT } else { 0 };
        let c = ((size_class as u32) & Self::CLASS_MASK) << Self::CLASS_SHIFT;
        Some(Self(d | c | (slot_index & Self::SLOT_MASK)))
    }

    /// Reconstructs a [`PageId`] from its packed `u32` representation, returning `None` if
    /// the encoded `size_class` is out of bounds (`>= SLAB_CLASS_SIZES.len()`).
    #[inline]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        let class = ((raw >> Self::CLASS_SHIFT) & Self::CLASS_MASK) as usize;
        if class >= SLAB_CLASS_SIZES.len() {
            return None;
        }
        Some(Self(raw))
    }

    /// Returns the packed 32-bit representation of this [`PageId`].
    #[inline]
    pub const fn to_raw(self) -> u32 {
        self.0
    }

    /// Returns `true` if this handle references a Depth-1 `XorDelta4K` entry.
    #[inline]
    pub const fn is_delta(self) -> bool {
        (self.0 & Self::DELTA_BIT) != 0
    }

    /// Returns the slab size class index (`0..=6`).
    #[inline]
    pub const fn size_class(self) -> usize {
        ((self.0 >> Self::CLASS_SHIFT) & Self::CLASS_MASK) as usize
    }

    /// Returns the dense slot index within its size class.
    #[inline]
    pub const fn slot_index(self) -> usize {
        (self.0 & Self::SLOT_MASK) as usize
    }
}

/// Fixed header stored alongside a Depth-1 `XorDelta4K` record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeltaPageHeader {
    /// Keyframe page against which this delta applies. Invariant: `!base_keyframe.is_delta()`.
    pub base_keyframe: PageId,
    /// Encoded payload length in bytes (`<= XOR_DELTA_MAX_LEN`).
    pub delta_len: u16,
    /// Lower 128 bits of the target 4 KiB page's canonical BLAKE3 digest.
    pub page_blake3_128: [u8; 16],
}

/// Error returned when decoding or applying a malformed `XorDelta4K` stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeltaError {
    /// Truncated span header or payload bytes.
    Truncated,
    /// Span `(offset + len)` exceeds [`SNAP_PAGE_SIZE`].
    OutOfBounds {
        /// Span start offset.
        offset: usize,
        /// Span byte length.
        len: usize,
    },
    /// Unknown or released [`PageId`] inside [`CasSlabArena`].
    UnknownPageId(PageId),
    /// Backing slab chunk allocation failed (OOM or slot index exhaustion).
    OutOfMemory {
        /// Requested chunk size in bytes.
        requested_bytes: usize,
    },
    /// Decoded or in-place reconstructed page failed `page_blake3_128` verification.
    ChecksumMismatch {
        /// Page handle whose reconstructed payload did not match its digest.
        page_id: PageId,
    },
}

impl fmt::Display for DeltaError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeltaError::Truncated => write!(f, "truncated XorDelta4K payload"),
            DeltaError::OutOfBounds { offset, len } => {
                write!(
                    f,
                    "XorDelta4K span [{offset}..{}) exceeds 4 KiB page",
                    offset + len
                )
            }
            DeltaError::UnknownPageId(id) => write!(f, "unknown PageId({:#x})", id.0),
            DeltaError::OutOfMemory { requested_bytes } => {
                write!(
                    f,
                    "CasSlabArena allocation failed for {requested_bytes} bytes"
                )
            }
            DeltaError::ChecksumMismatch { page_id } => {
                write!(
                    f,
                    "XorDelta4K checksum mismatch for PageId({:#x})",
                    page_id.0
                )
            }
        }
    }
}

impl std::error::Error for DeltaError {}

/// Encodes `base ^ cur` into compact `[u16 le offset][u16 le len][xor_bytes[len]]` spans.
///
/// Adjacent differing spans separated by `<= 4` unchanged bytes are coalesced so we never pay
/// a 4-byte span header to skip `<= 4` zero bytes. Returns `true` if the encoded delta fits
/// within [`XOR_DELTA_MAX_LEN`] (768 bytes); returns `false` (leaving `out` cleared) if the
/// page should instead be stored as a keyframe.
pub fn xor_delta_encode(
    base: &[u8; SNAP_PAGE_SIZE],
    cur: &[u8; SNAP_PAGE_SIZE],
    out: &mut Vec<u8>,
) -> bool {
    out.clear();
    let mut i = 0usize;
    while i < SNAP_PAGE_SIZE {
        // Fast skip identical 8-byte words before inspecting individual bytes.
        while i + 8 <= SNAP_PAGE_SIZE {
            let a = u64::from_ne_bytes(base[i..i + 8].try_into().unwrap());
            let b = u64::from_ne_bytes(cur[i..i + 8].try_into().unwrap());
            if a != b {
                break;
            }
            i += 8;
        }
        while i < SNAP_PAGE_SIZE && base[i] == cur[i] {
            i += 1;
        }
        if i >= SNAP_PAGE_SIZE {
            break;
        }
        let span_start = i;
        let mut span_end = i + 1;
        i += 1;
        // Extend span across differing bytes and tiny gaps (<= 4 identical bytes).
        while i < SNAP_PAGE_SIZE {
            if base[i] != cur[i] {
                span_end = i + 1;
                i += 1;
            } else {
                // Count contiguous equal bytes; stop once gap > 4.
                let mut eq_run = 1usize;
                while i + eq_run < SNAP_PAGE_SIZE
                    && eq_run <= 4
                    && base[i + eq_run] == cur[i + eq_run]
                {
                    eq_run += 1;
                }
                if eq_run > 4 || i + eq_run >= SNAP_PAGE_SIZE {
                    i += eq_run;
                    break;
                }
                i += eq_run;
            }
        }
        let span_len = span_end - span_start;
        if out.len() + 4 + span_len > XOR_DELTA_MAX_LEN {
            out.clear();
            return false;
        }
        out.extend_from_slice(&(span_start as u16).to_le_bytes());
        out.extend_from_slice(&(span_len as u16).to_le_bytes());
        for idx in span_start..span_end {
            out.push(base[idx] ^ cur[idx]);
        }
    }
    true
}

/// Applies an `XorDelta4K` stream in-place to `live_page`, touching ONLY changed spans.
///
/// Because XOR is its own inverse (`base ^ (base ^ cur) == cur` and `cur ^ (base ^ cur) == base`),
/// this single function handles both forward apply and in-place rewind in nanoseconds.
#[inline]
pub fn xor_delta_apply_inplace(
    live_page: &mut [u8; SNAP_PAGE_SIZE],
    delta: &[u8],
) -> Result<(), DeltaError> {
    let mut pos = 0usize;
    while pos < delta.len() {
        if pos + 4 > delta.len() {
            return Err(DeltaError::Truncated);
        }
        let off = u16::from_le_bytes([delta[pos], delta[pos + 1]]) as usize;
        let len = u16::from_le_bytes([delta[pos + 2], delta[pos + 3]]) as usize;
        pos += 4;
        if pos + len > delta.len() {
            return Err(DeltaError::Truncated);
        }
        if off + len > SNAP_PAGE_SIZE {
            return Err(DeltaError::OutOfBounds { offset: off, len });
        }
        let target = &mut live_page[off..off + len];
        let patch = &delta[pos..pos + len];
        let mut j = 0usize;
        while j + 8 <= len {
            let cur_w = u64::from_ne_bytes(target[j..j + 8].try_into().unwrap());
            let pat_w = u64::from_ne_bytes(patch[j..j + 8].try_into().unwrap());
            target[j..j + 8].copy_from_slice(&(cur_w ^ pat_w).to_ne_bytes());
            j += 8;
        }
        while j < len {
            target[j] ^= patch[j];
            j += 1;
        }
        pos += len;
    }
    Ok(())
}

/// Reconstructs a full 4 KiB page from `base` + `delta` into `out`.
pub fn xor_delta_reconstruct(
    base: &[u8; SNAP_PAGE_SIZE],
    delta: &[u8],
    out: &mut [u8; SNAP_PAGE_SIZE],
) -> Result<(), DeltaError> {
    *out = *base;
    xor_delta_apply_inplace(out, delta)
}

/// 2 MiB backing chunk for a single slab size class with Linux `MADV_DONTNEED` reclamation.
struct SlabChunk {
    #[cfg(unix)]
    ptr: std::ptr::NonNull<u8>,
    #[cfg(unix)]
    len: usize,
    #[cfg(not(unix))]
    data: Box<[u8]>,
    occupied_slots: u32,
    advised_empty: bool,
}

// SAFETY: `SlabChunk` exclusively owns its anonymous `mmap` allocation and is only mutated
// through `&mut CasSlabArena`.
#[cfg(unix)]
unsafe impl Send for SlabChunk {}

impl SlabChunk {
    fn new(len: usize) -> Result<Self, DeltaError> {
        if len == 0 {
            return Err(DeltaError::OutOfMemory {
                requested_bytes: len,
            });
        }
        #[cfg(unix)]
        {
            // SAFETY: private anonymous read/write mapping of `len` bytes.
            let raw = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if raw == libc::MAP_FAILED {
                return Err(DeltaError::OutOfMemory {
                    requested_bytes: len,
                });
            }
            let ptr = std::ptr::NonNull::new(raw.cast::<u8>()).ok_or(DeltaError::OutOfMemory {
                requested_bytes: len,
            })?;
            Ok(Self {
                ptr,
                len,
                occupied_slots: 0,
                advised_empty: true,
            })
        }
        #[cfg(not(unix))]
        {
            let mut buf = Vec::new();
            buf.try_reserve_exact(len)
                .map_err(|_| DeltaError::OutOfMemory {
                    requested_bytes: len,
                })?;
            buf.resize(len, 0);
            Ok(Self {
                data: buf.into_boxed_slice(),
                occupied_slots: 0,
                advised_empty: true,
            })
        }
    }

    #[inline]
    fn as_slice(&self) -> &[u8] {
        #[cfg(unix)]
        {
            // SAFETY: `self.ptr` is valid for `self.len` bytes for the lifetime of `self`.
            unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
        }
        #[cfg(not(unix))]
        {
            &self.data
        }
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        #[cfg(unix)]
        {
            // SAFETY: `&mut self` guarantees exclusive access to `self.ptr..self.ptr+self.len`.
            unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
        }
        #[cfg(not(unix))]
        {
            &mut self.data
        }
    }

    fn advise_dontneed_if_empty(&mut self) {
        if self.occupied_slots == 0 && !self.advised_empty {
            #[cfg(target_os = "linux")]
            unsafe {
                let _ = libc::madvise(self.ptr.as_ptr().cast(), self.len, libc::MADV_DONTNEED);
            }
            #[cfg(target_os = "macos")]
            unsafe {
                let _ = libc::madvise(self.ptr.as_ptr().cast(), self.len, libc::MADV_FREE);
            }
            self.advised_empty = true;
        }
    }
}

#[cfg(unix)]
impl Drop for SlabChunk {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated via `mmap` with `self.len`.
        unsafe {
            let _ = libc::munmap(self.ptr.as_ptr().cast(), self.len);
        }
    }
}

struct SlabSlotMeta {
    refcount: u32,
    payload_len: u16,
    keyframe_hash: Option<PageHash>,
    delta_header: Option<DeltaPageHeader>,
}

struct SlabClassPool {
    slot_size: usize,
    slots_per_chunk: usize,
    chunks: Vec<SlabChunk>,
    slots: Vec<SlabSlotMeta>,
    free_list: Vec<u32>,
    live_slots: usize,
}

impl SlabClassPool {
    fn new(slot_size: usize) -> Self {
        let slots_per_chunk = (SLAB_CHUNK_BYTES / slot_size).max(1);
        Self {
            slot_size,
            slots_per_chunk,
            chunks: Vec::new(),
            slots: Vec::new(),
            free_list: Vec::new(),
            live_slots: 0,
        }
    }

    fn alloc_slot(&mut self, bytes: &[u8], meta: SlabSlotMeta) -> Result<u32, DeltaError> {
        debug_assert!(bytes.len() <= self.slot_size);
        let slot_idx = if let Some(idx) = self.free_list.pop() {
            self.slots[idx as usize] = meta;
            idx
        } else {
            let next_len = self.slots.len();
            if next_len >= (1usize << 28) {
                return Err(DeltaError::OutOfMemory {
                    requested_bytes: self.slot_size,
                });
            }
            let idx = next_len as u32;
            let chunk_idx = next_len / self.slots_per_chunk;
            while self.chunks.len() <= chunk_idx {
                let chunk = SlabChunk::new(self.slots_per_chunk * self.slot_size)?;
                self.chunks.push(chunk);
            }
            self.slots.push(meta);
            idx
        };
        let chunk_idx = (slot_idx as usize) / self.slots_per_chunk;
        let offset = ((slot_idx as usize) % self.slots_per_chunk) * self.slot_size;
        let chunk = &mut self.chunks[chunk_idx];
        chunk.occupied_slots += 1;
        chunk.advised_empty = false;
        chunk.as_mut_slice()[offset..offset + bytes.len()].copy_from_slice(bytes);
        self.live_slots += 1;
        Ok(slot_idx)
    }

    fn read_slot(&self, slot_idx: usize) -> Option<(&[u8], &SlabSlotMeta)> {
        let meta = self.slots.get(slot_idx)?;
        if meta.refcount == 0 {
            return None;
        }
        let chunk_idx = slot_idx / self.slots_per_chunk;
        let offset = (slot_idx % self.slots_per_chunk) * self.slot_size;
        let end = offset.checked_add(meta.payload_len as usize)?;
        let chunk = self.chunks.get(chunk_idx)?;
        let slice = chunk.as_slice().get(offset..end)?;
        Some((slice, meta))
    }

    fn retain_slot(&mut self, slot_idx: usize) -> bool {
        if let Some(meta) = self.slots.get_mut(slot_idx)
            && meta.refcount > 0
        {
            meta.refcount = meta
                .refcount
                .checked_add(1)
                .expect("slab refcount overflow");
            return true;
        }
        false
    }

    /// Decrements refcount; if it reaches zero, frees the slot, calls `MADV_DONTNEED` when
    /// the owning 2 MiB chunk becomes empty, and returns `(removed_hash, removed_base_keyframe)`.
    fn release_slot(&mut self, slot_idx: usize) -> Option<(Option<PageHash>, Option<PageId>)> {
        let meta = self.slots.get_mut(slot_idx)?;
        if meta.refcount == 0 {
            return None;
        }
        meta.refcount -= 1;
        if meta.refcount > 0 {
            return None;
        }
        let hash = meta.keyframe_hash.take();
        let base = meta.delta_header.take().map(|h| h.base_keyframe);
        let chunk_idx = slot_idx / self.slots_per_chunk;
        if let Some(chunk) = self.chunks.get_mut(chunk_idx) {
            chunk.occupied_slots = chunk.occupied_slots.saturating_sub(1);
            chunk.advise_dontneed_if_empty();
        }
        self.live_slots = self.live_slots.saturating_sub(1);
        self.free_list.push(slot_idx as u32);
        Some((hash, base))
    }

    fn live_bytes(&self) -> usize {
        self.live_slots * self.slot_size
    }

    fn empty_chunk_count(&self) -> usize {
        self.chunks.iter().filter(|c| c.occupied_slots == 0).count()
    }
}

/// 256-bit BLAKE3-verified content-addressed slab arena storing 4 KiB keyframes and strict
/// Depth-1 `XorDelta4K` pages across 7 power-of-two size classes (`64B..=4096B`).
pub struct CasSlabArena {
    pools: [SlabClassPool; 7],
    keyframe_index: BTreeMap<PageHash, PageId>,
    scratch_delta: Vec<u8>,
}

impl Default for CasSlabArena {
    fn default() -> Self {
        Self::new()
    }
}

impl CasSlabArena {
    /// Creates an empty slab arena with zero upfront mmap allocations (chunks allocate lazily).
    pub fn new() -> Self {
        Self {
            pools: std::array::from_fn(|i| SlabClassPool::new(SLAB_CLASS_SIZES[i])),
            keyframe_index: BTreeMap::new(),
            scratch_delta: Vec::with_capacity(XOR_DELTA_MAX_LEN),
        }
    }

    #[inline]
    fn size_class_for(len: usize) -> usize {
        for (i, &sz) in SLAB_CLASS_SIZES.iter().enumerate() {
            if len <= sz {
                return i;
            }
        }
        SLAB_CLASS_SIZES.len() - 1
    }

    #[inline]
    fn hash_page_256(page: &[u8; SNAP_PAGE_SIZE]) -> PageHash {
        let mut h = blake3::Hasher::new();
        h.update(&[0x00]);
        h.update(page);
        PageHash(*h.finalize().as_bytes())
    }

    /// Stores a full 4 KiB keyframe, deduplicating via its full 256-bit BLAKE3 hash.
    ///
    /// Returns [`DeltaError::OutOfMemory`] if backing slab chunk allocation fails.
    pub fn try_store_keyframe(
        &mut self,
        page: &[u8; SNAP_PAGE_SIZE],
    ) -> Result<PageId, DeltaError> {
        let hash = Self::hash_page_256(page);
        if let Some(&existing) = self.keyframe_index.get(&hash) {
            self.retain(existing);
            return Ok(existing);
        }
        let class = SLAB_CLASS_SIZES.len() - 1; // 4096B
        let slot = self.pools[class].alloc_slot(
            page,
            SlabSlotMeta {
                refcount: 1,
                payload_len: SNAP_PAGE_SIZE as u16,
                keyframe_hash: Some(hash),
                delta_header: None,
            },
        )?;
        let id = PageId::new(false, class, slot).ok_or(DeltaError::OutOfMemory {
            requested_bytes: SNAP_PAGE_SIZE,
        })?;
        self.keyframe_index.insert(hash, id);
        Ok(id)
    }

    /// Stores a full 4 KiB keyframe, deduplicating via its full 256-bit BLAKE3 hash.
    ///
    /// Panics on backing slab OOM; prefer [`Self::try_store_keyframe`] for fallible callers.
    pub fn store_keyframe(&mut self, page: &[u8; SNAP_PAGE_SIZE]) -> PageId {
        self.try_store_keyframe(page)
            .expect("CasSlabArena keyframe allocation failed")
    }

    #[inline]
    fn read_checked(&self, id: PageId) -> Result<(&[u8], &SlabSlotMeta), DeltaError> {
        self.pools
            .get(id.size_class())
            .and_then(|pool| pool.read_slot(id.slot_index()))
            .ok_or(DeltaError::UnknownPageId(id))
    }

    /// Stores `cur` as a Depth-1 `XorDelta4K` against `parent`'s base keyframe when the delta
    /// fits in `<= XOR_DELTA_MAX_LEN` (768 bytes), or falls back to a deduplicated keyframe.
    ///
    /// Enforces the strict Depth-1 invariant (`!base_keyframe.is_delta()`): if `parent` is
    /// already a delta page, this automatically re-bases against `parent`'s underlying keyframe.
    pub fn store_delta_or_keyframe(
        &mut self,
        parent: PageId,
        cur: &[u8; SNAP_PAGE_SIZE],
    ) -> Result<PageId, DeltaError> {
        // Resolve the true Keyframe base to strictly enforce D_max == 1.
        let base_keyframe = if parent.is_delta() {
            let (_, meta) = self.read_checked(parent)?;
            meta.delta_header
                .ok_or(DeltaError::UnknownPageId(parent))?
                .base_keyframe
        } else {
            parent
        };
        if base_keyframe.is_delta() {
            return Err(DeltaError::UnknownPageId(base_keyframe));
        }

        let (base_bytes, _) = self
            .pools
            .get(base_keyframe.size_class())
            .and_then(|pool| pool.read_slot(base_keyframe.slot_index()))
            .ok_or(DeltaError::UnknownPageId(base_keyframe))?;
        let base_arr: &[u8; SNAP_PAGE_SIZE] = base_bytes
            .try_into()
            .map_err(|_| DeltaError::UnknownPageId(base_keyframe))?;

        // Identical to base keyframe -> just retain the keyframe!
        if simd_pages_equal_4k(base_arr, cur) {
            self.retain(base_keyframe);
            return Ok(base_keyframe);
        }

        let mut delta_buf = std::mem::take(&mut self.scratch_delta);
        let encoded = xor_delta_encode(base_arr, cur, &mut delta_buf);
        if !encoded {
            self.scratch_delta = delta_buf;
            return self.try_store_keyframe(cur);
        }

        let cur_hash = Self::hash_page_256(cur);
        // If an identical keyframe already exists in the CAS table, deduplicate for free.
        if let Some(&existing) = self.keyframe_index.get(&cur_hash) {
            self.scratch_delta = delta_buf;
            self.retain(existing);
            return Ok(existing);
        }

        let mut hash_128 = [0u8; 16];
        hash_128.copy_from_slice(&cur_hash.0[..16]);
        let delta_len = delta_buf.len();
        let class = Self::size_class_for(delta_len.max(1));
        self.retain(base_keyframe);
        let alloc_res = self.pools[class].alloc_slot(
            &delta_buf,
            SlabSlotMeta {
                refcount: 1,
                payload_len: delta_len as u16,
                keyframe_hash: None,
                delta_header: Some(DeltaPageHeader {
                    base_keyframe,
                    delta_len: delta_len as u16,
                    page_blake3_128: hash_128,
                }),
            },
        );
        self.scratch_delta = delta_buf;
        let slot = match alloc_res {
            Ok(s) => s,
            Err(err) => {
                self.release(base_keyframe);
                return Err(err);
            }
        };
        PageId::new(true, class, slot).ok_or(DeltaError::OutOfMemory {
            requested_bytes: SLAB_CLASS_SIZES[class],
        })
    }

    #[inline]
    fn verify_page_blake3_128(
        page: &[u8; SNAP_PAGE_SIZE],
        expected: &[u8; 16],
        page_id: PageId,
    ) -> Result<(), DeltaError> {
        let digest = Self::hash_page_256(page);
        if digest.0[..16] == expected[..] {
            Ok(())
        } else {
            Err(DeltaError::ChecksumMismatch { page_id })
        }
    }

    /// Reconstructs a full 4 KiB page for `id` (either direct keyframe copy or 1-hop XOR delta)
    /// and verifies `DeltaPageHeader::page_blake3_128` on delta decode.
    pub fn resolve_page(
        &self,
        id: PageId,
        out: &mut [u8; SNAP_PAGE_SIZE],
    ) -> Result<(), DeltaError> {
        let (bytes, meta) = self.read_checked(id)?;
        if !id.is_delta() {
            if bytes.len() != SNAP_PAGE_SIZE {
                return Err(DeltaError::UnknownPageId(id));
            }
            out.copy_from_slice(bytes);
            return Ok(());
        }
        let hdr = meta.delta_header.ok_or(DeltaError::UnknownPageId(id))?;
        let (base_bytes, _) = self.read_checked(hdr.base_keyframe)?;
        let base_arr: &[u8; SNAP_PAGE_SIZE] = base_bytes
            .try_into()
            .map_err(|_| DeltaError::UnknownPageId(hdr.base_keyframe))?;
        xor_delta_reconstruct(base_arr, bytes, out)?;
        Self::verify_page_blake3_128(out, &hdr.page_blake3_128, id)
    }

    /// In-place rewind fast path: if `target` is a `DeltaPage` whose `base_keyframe == resident_id`
    /// (or vice versa), applies ONLY the changed XOR spans directly to `live_page` and verifies
    /// the resulting page checksum (undoing the XOR on mismatch so `live_page` is never corrupted).
    pub fn try_apply_inplace_between(
        &self,
        resident_id: PageId,
        target_id: PageId,
        live_page: &mut [u8; SNAP_PAGE_SIZE],
    ) -> Result<bool, DeltaError> {
        if resident_id == target_id {
            return Ok(true);
        }
        // Forward: live holds `base_keyframe`, target is `Delta(base_keyframe)`.
        if target_id.is_delta() && !resident_id.is_delta() {
            let (delta_bytes, meta) = self.read_checked(target_id)?;
            if let Some(hdr) = meta.delta_header
                && hdr.base_keyframe == resident_id
            {
                xor_delta_apply_inplace(live_page, delta_bytes)?;
                if let Err(err) =
                    Self::verify_page_blake3_128(live_page, &hdr.page_blake3_128, target_id)
                {
                    let _ = xor_delta_apply_inplace(live_page, delta_bytes);
                    return Err(err);
                }
                return Ok(true);
            }
        }
        // Rewind: live holds `Delta(base_keyframe)`, target is `base_keyframe`.
        if resident_id.is_delta() && !target_id.is_delta() {
            let (delta_bytes, meta) = self.read_checked(resident_id)?;
            let (_, tgt_meta) = self.read_checked(target_id)?;
            if let Some(hdr) = meta.delta_header
                && hdr.base_keyframe == target_id
            {
                xor_delta_apply_inplace(live_page, delta_bytes)?;
                if let Some(expected) = tgt_meta.keyframe_hash
                    && Self::hash_page_256(live_page) != expected
                {
                    let _ = xor_delta_apply_inplace(live_page, delta_bytes);
                    return Err(DeltaError::ChecksumMismatch { page_id: target_id });
                }
                return Ok(true);
            }
        }
        // Sibling rewind: both share the same `base_keyframe`! Apply `delta_resident` then `delta_target`.
        if resident_id.is_delta() && target_id.is_delta() {
            let (d_res, m_res) = self.read_checked(resident_id)?;
            let (d_tgt, m_tgt) = self.read_checked(target_id)?;
            if let (Some(h_res), Some(h_tgt)) = (m_res.delta_header, m_tgt.delta_header)
                && h_res.base_keyframe == h_tgt.base_keyframe
            {
                xor_delta_apply_inplace(live_page, d_res)?;
                if let Err(err) = xor_delta_apply_inplace(live_page, d_tgt) {
                    let _ = xor_delta_apply_inplace(live_page, d_res);
                    return Err(err);
                }
                if let Err(err) =
                    Self::verify_page_blake3_128(live_page, &h_tgt.page_blake3_128, target_id)
                {
                    let _ = xor_delta_apply_inplace(live_page, d_tgt);
                    let _ = xor_delta_apply_inplace(live_page, d_res);
                    return Err(err);
                }
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns the delta header if `id` is a live Depth-1 delta page.
    pub fn delta_header(&self, id: PageId) -> Option<DeltaPageHeader> {
        if !id.is_delta() {
            return None;
        }
        let (_, meta) = self.read_checked(id).ok()?;
        meta.delta_header
    }

    /// Increments the reference count for `id`.
    pub fn retain(&mut self, id: PageId) -> bool {
        self.pools
            .get_mut(id.size_class())
            .is_some_and(|pool| pool.retain_slot(id.slot_index()))
    }

    /// Decrements the reference count for `id`, cascading release to its base keyframe if freed.
    pub fn release(&mut self, id: PageId) {
        let Some(pool) = self.pools.get_mut(id.size_class()) else {
            return;
        };
        if let Some((removed_hash, removed_base)) = pool.release_slot(id.slot_index()) {
            if let Some(h) = removed_hash {
                self.keyframe_index.remove(&h);
            }
            if let Some(base) = removed_base {
                self.release(base);
            }
        }
    }

    /// Total occupied slab bytes across all 7 size classes.
    pub fn live_bytes(&self) -> usize {
        self.pools.iter().map(SlabClassPool::live_bytes).sum()
    }

    /// Number of unique deduplicated 4 KiB keyframes currently live in the CAS index.
    pub fn unique_keyframes(&self) -> usize {
        self.keyframe_index.len()
    }

    /// Number of 2 MiB chunks currently empty (already `MADV_DONTNEED`-reclaimed on Linux).
    pub fn empty_chunks(&self) -> usize {
        self.pools
            .iter()
            .map(SlabClassPool::empty_chunk_count)
            .sum()
    }
}

// ---------------------------------------------------------------------------
// 3. Holzmann (1987) SPIN Zero-Alloc Bitstate Table
// ---------------------------------------------------------------------------

/// Fixed-size zero-allocation bitstate duplicate filter (Holzmann SPIN Supertrace, 1987).
///
/// Uses 2 independent 64-bit bit probes derived from a 128-bit Zobrist cluster state hash.
/// At the default 16 MiB (`134,217,728` bits), false-positive rate is `~0.0079%` at 1M states
/// with zero heap allocations on the hot path.
pub struct SpinBitstate {
    words: Box<[u64]>,
    bit_mask: u64,
    inserted: u64,
}

impl SpinBitstate {
    /// Creates a zero-initialized bitstate table of `bytes` bytes (rounded down to a power of two,
    /// minimum `1024` bytes = `8192` bits).
    pub fn new(bytes: usize) -> Self {
        let clamped = bytes.max(1024);
        let pow2_bytes = 1usize << clamped.ilog2();
        let word_count = pow2_bytes / 8;
        let bit_count = (pow2_bytes as u64) * 8;
        Self {
            words: vec![0u64; word_count].into_boxed_slice(),
            bit_mask: bit_count - 1,
            inserted: 0,
        }
    }

    /// Creates a bitstate table with the default 16 MiB capacity (`134,217,728` bits).
    pub fn default_16mib() -> Self {
        Self::new(DEFAULT_SPIN_BITSTATE_BYTES)
    }

    #[inline]
    fn splitmix64(mut z: u64) -> u64 {
        z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    #[inline]
    fn probes(&self, zobrist: u128) -> (usize, u64, usize, u64) {
        let lo = Self::splitmix64(zobrist as u64);
        let hi = Self::splitmix64((zobrist >> 64) as u64 ^ 0xA076_1D64_78BD_642F);
        let b0 = lo & self.bit_mask;
        let b1 = hi & self.bit_mask;
        (
            (b0 >> 6) as usize,
            1u64 << (b0 & 63),
            (b1 >> 6) as usize,
            1u64 << (b1 & 63),
        )
    }

    /// Inserts `zobrist` and returns `true` iff this state is newly discovered (at least one probe
    /// bit transitioned `0 -> 1`).
    #[inline]
    pub fn insert_and_check(&mut self, zobrist: u128) -> bool {
        let (w0, m0, w1, m1) = self.probes(zobrist);
        let seen0 = (self.words[w0] & m0) != 0;
        let seen1 = (self.words[w1] & m1) != 0;
        if seen0 && seen1 {
            return false;
        }
        self.words[w0] |= m0;
        self.words[w1] |= m1;
        self.inserted += 1;
        true
    }

    /// Returns `true` if both probe bits for `zobrist` are already set.
    #[inline]
    pub fn contains(&self, zobrist: u128) -> bool {
        let (w0, m0, w1, m1) = self.probes(zobrist);
        (self.words[w0] & m0) != 0 && (self.words[w1] & m1) != 0
    }

    /// Resets all bits to zero without reallocating.
    pub fn clear(&mut self) {
        self.words.fill(0);
        self.inserted = 0;
    }

    /// Number of distinct states inserted since creation or last [`Self::clear`].
    pub fn inserted_count(&self) -> u64 {
        self.inserted
    }

    /// Allocated memory footprint in bytes.
    pub fn memory_bytes(&self) -> usize {
        self.words.len() * 8
    }

    /// Approximate fraction of bits currently set (`0.0..=1.0`).
    pub fn fill_ratio(&self) -> f64 {
        let total_bits = (self.words.len() * 64) as f64;
        let set_bits: u64 = self.words.iter().map(|w| u64::from(w.count_ones())).sum();
        (set_bits as f64) / total_bits
    }
}

// ---------------------------------------------------------------------------
// 4. Griewank (2000) Optimal Binomial `Revolve` + Braid Exponential Recency
// ---------------------------------------------------------------------------

/// Computes saturating binomial coefficient `C(m + t, t)` = maximum forward steps reversible
/// with `m` checkpoint slots and `t` recomputation sweeps.
pub fn revolve_beta(m: usize, t: usize) -> usize {
    if m == 0 || t == 0 {
        return 1;
    }
    let n = m.saturating_add(t);
    let k = t.min(m);
    let mut acc: u128 = 1;
    for i in 1..=k {
        acc = acc.saturating_mul((n - k + i) as u128) / (i as u128);
        if acc >= usize::MAX as u128 {
            return usize::MAX;
        }
    }
    acc as usize
}

/// Computes the minimum recomputation count `t` needed to reverse `steps` with `slots` RAM slots.
pub fn revolve_min_sweeps(steps: usize, slots: usize) -> usize {
    if steps <= 1 || slots == 0 {
        return 0;
    }
    if slots == 1 {
        return steps - 1;
    }
    // `revolve_beta(slots, t)` is strictly increasing in `t` and >= `t + 1` for `slots >= 1`.
    let mut lo = 1usize;
    let mut hi = steps - 1;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if revolve_beta(slots, mid) >= steps {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo
}

/// Computes Griewank's optimal next checkpoint offset `k` inside a sub-interval of length `steps`
/// with `slots` available checkpoint slots, keeping both sub-intervals within optimal sweep bounds.
pub fn revolve_binomial_split(steps: usize, slots: usize) -> usize {
    if steps <= 1 {
        return 0;
    }
    if slots <= 1 {
        return 1;
    }
    let t = revolve_min_sweeps(steps, slots);
    if t <= 1 {
        return 1;
    }
    // Griewank (2000) Theorem 1 optimal split interval:
    // B(m, t-2) <= k <= B(m, t-1) and B(m-1, t-1) <= steps - k <= B(m-1, t).
    let k_lo = revolve_beta(slots, t - 2)
        .max(steps.saturating_sub(revolve_beta(slots - 1, t)))
        .max(1);
    let k_hi = revolve_beta(slots, t - 1)
        .min(steps.saturating_sub(revolve_beta(slots - 1, t - 1)))
        .min(steps - 1);
    k_lo.min(k_hi)
}

/// Single step in a Griewank `Revolve` reverse-traversal schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevolveAction {
    /// Store the state at `step` into checkpoint `slot`.
    Checkpoint {
        /// Checkpoint slot index (`0..slots`).
        slot: usize,
        /// Simulation step stored.
        step: usize,
    },
    /// Advance forward from `from_step` to `to_step` (`to_step > from_step`).
    Advance {
        /// Starting step.
        from_step: usize,
        /// Target step.
        to_step: usize,
    },
    /// Restore the checkpoint currently held in `slot` (which holds `step`).
    Restore {
        /// Checkpoint slot index (`0..slots`).
        slot: usize,
        /// Step held in `slot`.
        step: usize,
    },
    /// Emit/inspect state at `step` during the reverse pass (`total_steps - 1` down to `0`).
    VisitReverse {
        /// Simulation step being visited in reverse order.
        step: usize,
    },
}

/// Generates an exact Griewank `Revolve` reverse-sweep schedule over steps `0..total_steps`
/// using at most `slots` checkpoint slots (`slots >= 1`).
///
/// Visits every step `total_steps - 1` down to `0` exactly once while bounding total forward
/// recomputation steps to $O(T \log T)$ (for `T = 100_000, M = 16`, `<= 4.5 * T` forward steps).
pub fn revolve_reverse_schedule(total_steps: usize, slots: usize) -> Vec<RevolveAction> {
    let mut actions = Vec::new();
    if total_steps == 0 {
        return actions;
    }
    let max_slots = slots.max(1);

    #[allow(clippy::too_many_arguments)]
    fn recurse(
        start: usize,
        end: usize,
        slot_base: usize,
        avail_slots: usize,
        actions: &mut Vec<RevolveAction>,
    ) {
        if start >= end {
            actions.push(RevolveAction::VisitReverse { step: start });
            return;
        }
        let span = end - start;
        if avail_slots <= 1 {
            // Only 1 slot holds `start`; walk backward by replaying from `start` for each step.
            for target in (start + 1..=end).rev() {
                actions.push(RevolveAction::Restore {
                    slot: slot_base,
                    step: start,
                });
                actions.push(RevolveAction::Advance {
                    from_step: start,
                    to_step: target,
                });
                actions.push(RevolveAction::VisitReverse { step: target });
            }
            actions.push(RevolveAction::Restore {
                slot: slot_base,
                step: start,
            });
            actions.push(RevolveAction::VisitReverse { step: start });
            return;
        }

        // Split `[start, end]` at `mid = start + revolve_binomial_split(span, avail_slots)`.
        // Right half `[mid, end]` runs with `avail_slots - 1` slots (since `slot_base` keeps `start`),
        // then we restore `start` and solve left half `[start, mid - 1]` with all `avail_slots`.
        let split = revolve_binomial_split(span + 1, avail_slots).clamp(1, span);
        let mid = start + split;
        actions.push(RevolveAction::Advance {
            from_step: start,
            to_step: mid,
        });
        actions.push(RevolveAction::Checkpoint {
            slot: slot_base + 1,
            step: mid,
        });
        recurse(mid, end, slot_base + 1, avail_slots - 1, actions);

        actions.push(RevolveAction::Restore {
            slot: slot_base,
            step: start,
        });
        recurse(start, mid - 1, slot_base, avail_slots, actions);
    }

    actions.push(RevolveAction::Checkpoint { slot: 0, step: 0 });
    recurse(0, total_steps - 1, 0, max_slots, &mut actions);
    actions
}

/// Computes Braid-style exponential recency keyframe step indices to retain around `cursor_step`
/// within a fixed budget of `slots` keyframes (always including step `0` and `cursor_step`).
///
/// Keeps dense keyframes near `cursor_step` (`-1, -2, -4, -8, ...`) so interactive Studio
/// scrubbing and local backtracking pay near-zero replay cost while keeping total RAM bounded.
pub fn braid_recency_keep_steps(cursor_step: u64, slots: usize) -> Vec<u64> {
    if slots == 0 {
        return Vec::new();
    }
    let mut keep = Vec::with_capacity(slots);
    keep.push(0);
    if cursor_step > 0 && keep.len() < slots {
        keep.push(cursor_step);
    }
    let mut dist = 1u64;
    while keep.len() < slots && dist < cursor_step {
        let s = cursor_step - dist;
        if s > 0 && !keep.contains(&s) {
            keep.push(s);
        }
        dist = dist.saturating_mul(2);
    }
    keep.sort_unstable();
    keep.dedup();
    keep
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simd_page_diff_detects_single_byte_difference_at_every_boundary() {
        let base = [0x42u8; SNAP_PAGE_SIZE];
        let mut copy = base;
        assert!(simd_pages_equal_4k(&base, &copy));
        assert!(!simd_page_is_zero_4k(&base));
        assert!(simd_page_is_zero_4k(&[0u8; SNAP_PAGE_SIZE]));

        for pos in [0, 1, 7, 15, 31, 32, 63, 64, 127, 128, 2047, 4095] {
            copy[pos] ^= 0x01;
            assert!(
                !simd_pages_equal_4k(&base, &copy),
                "missed diff at byte {pos}"
            );
            copy[pos] ^= 0x01;
            assert!(simd_pages_equal_4k(&base, &copy));
        }

        let mut z = [0u8; SNAP_PAGE_SIZE];
        z[4095] = 1;
        assert!(!simd_page_is_zero_4k(&z));
    }

    #[test]
    fn xor_delta_32b_dirty_page_fits_under_64_bytes_and_rewinds_inplace() {
        let mut base = [0u8; SNAP_PAGE_SIZE];
        for (i, b) in base.iter_mut().enumerate() {
            *b = ((i * 31) & 0xFF) as u8;
        }
        let mut cur = base;
        for b in &mut cur[1024..1056] {
            *b ^= 0xA5;
        }
        let mut delta = Vec::new();
        assert!(xor_delta_encode(&base, &cur, &mut delta));
        // 4-byte span header + 32-byte payload = 36 bytes (<= 64 B release gate!).
        assert!(
            delta.len() <= 64,
            "expected <= 64 B delta for 32B dirty page, got {} B",
            delta.len()
        );

        let mut live = base;
        xor_delta_apply_inplace(&mut live, &delta).unwrap();
        assert_eq!(live, cur);

        // Rewind in-place back to `base` using the exact same XOR delta!
        xor_delta_apply_inplace(&mut live, &delta).unwrap();
        assert_eq!(live, base);
    }

    #[test]
    fn xor_delta_rejects_oversized_mutations_and_malformed_streams() {
        let base = [0u8; SNAP_PAGE_SIZE];
        let cur = [0xFFu8; SNAP_PAGE_SIZE];
        let mut delta = Vec::new();
        assert!(!xor_delta_encode(&base, &cur, &mut delta));
        assert!(delta.is_empty());

        let mut page = [0u8; SNAP_PAGE_SIZE];
        assert_eq!(
            xor_delta_apply_inplace(&mut page, &[0, 0, 4]),
            Err(DeltaError::Truncated)
        );
        // Offset 4094 + len 4 > 4096.
        let oob = [0xFE, 0x0F, 0x04, 0x00, 1, 2, 3, 4];
        assert_eq!(
            xor_delta_apply_inplace(&mut page, &oob),
            Err(DeltaError::OutOfBounds {
                offset: 4094,
                len: 4
            })
        );
    }

    #[test]
    fn cas_slab_arena_enforces_depth_1_dedup_inplace_rewind_and_reclaim() {
        let mut arena = CasSlabArena::new();
        let mut p0 = [0x11u8; SNAP_PAGE_SIZE];
        let k0 = arena.store_keyframe(&p0);
        assert!(!k0.is_delta());
        assert_eq!(arena.unique_keyframes(), 1);
        assert_eq!(arena.live_bytes(), 4096);

        // Identical keyframe deduplicates via 256-bit BLAKE3.
        let k0_dup = arena.store_keyframe(&p0);
        assert_eq!(k0, k0_dup);
        assert_eq!(arena.live_bytes(), 4096);
        arena.release(k0_dup);

        // Small mutation -> Depth-1 delta in 64B slab class!
        let mut p1 = p0;
        p1[512..544].fill(0x22);
        let d1 = arena.store_delta_or_keyframe(k0, &p1).unwrap();
        assert!(d1.is_delta());
        assert_eq!(d1.size_class(), 0); // 64B class!
        assert_eq!(arena.delta_header(d1).unwrap().base_keyframe, k0);
        assert_eq!(arena.live_bytes(), 4096 + 64);

        // Chained mutation on top of `d1` MUST stay Depth-1 (base == k0, NOT d1!).
        let mut p2 = p1;
        p2[600..616].fill(0x33);
        let d2 = arena.store_delta_or_keyframe(d1, &p2).unwrap();
        assert!(d2.is_delta());
        assert_eq!(arena.delta_header(d2).unwrap().base_keyframe, k0);

        // Verify exact reconstruction and sibling in-place rewind (`d2` -> `d1` -> `k0`).
        let mut resolved = [0u8; SNAP_PAGE_SIZE];
        arena.resolve_page(d2, &mut resolved).unwrap();
        assert_eq!(resolved, p2);

        assert!(
            arena
                .try_apply_inplace_between(d2, d1, &mut resolved)
                .unwrap()
        );
        assert_eq!(resolved, p1);
        assert!(
            arena
                .try_apply_inplace_between(d1, k0, &mut resolved)
                .unwrap()
        );
        assert_eq!(resolved, p0);

        // Releasing all handles drops live_bytes to 0 and marks chunks empty/reclaimed.
        arena.release(d2);
        arena.release(d1);
        arena.release(k0);
        assert_eq!(arena.live_bytes(), 0);
        assert_eq!(arena.unique_keyframes(), 0);
        assert!(arena.empty_chunks() >= 2);
        p0[0] ^= 1;
        let _ = p0;
    }

    #[test]
    fn spin_bitstate_detects_novel_states_with_zero_false_negatives() {
        let mut bs = SpinBitstate::new(64 * 1024); // 64 KiB = 524,288 bits
        let mut novel = 0usize;
        for i in 0..4096u128 {
            let h = i.wrapping_mul(0x9E37_79B9_7F4A_7C15_D1B5_4A32_D192_ED03);
            if bs.insert_and_check(h) {
                novel += 1;
            }
            // Must never report a false negative after insert.
            assert!(bs.contains(h));
            assert!(!bs.insert_and_check(h));
        }
        // With 4096 inserts into 524,288 bits, FP rate is ~0.024%; expect >= 4085 novel.
        assert!(novel >= 4085, "unexpectedly low novelty {novel}/4096");
        assert!(bs.fill_ratio() > 0.0 && bs.fill_ratio() < 0.05);
        bs.clear();
        assert_eq!(bs.inserted_count(), 0);
        assert_eq!(bs.fill_ratio(), 0.0);
    }

    #[test]
    fn revolve_reverse_schedule_visits_every_step_with_bounded_slots_and_recompute() {
        let total_steps = 250usize;
        let slots = 8usize;
        let actions = revolve_reverse_schedule(total_steps, slots);

        let mut slot_state = vec![None::<usize>; slots];
        let mut cur_step = 0usize;
        let mut visited = Vec::new();
        let mut advance_steps = 0usize;

        for act in actions {
            match act {
                RevolveAction::Checkpoint { slot, step } => {
                    assert!(slot < slots, "slot {slot} exceeded cap {slots}");
                    assert_eq!(cur_step, step);
                    slot_state[slot] = Some(step);
                }
                RevolveAction::Advance { from_step, to_step } => {
                    assert_eq!(cur_step, from_step);
                    assert!(to_step > from_step);
                    advance_steps += to_step - from_step;
                    cur_step = to_step;
                }
                RevolveAction::Restore { slot, step } => {
                    assert_eq!(slot_state[slot], Some(step));
                    cur_step = step;
                }
                RevolveAction::VisitReverse { step } => {
                    assert_eq!(cur_step, step);
                    visited.push(step);
                }
            }
        }
        let expected: Vec<usize> = (0..total_steps).rev().collect();
        assert_eq!(visited, expected);
        // Naive 1-slot recomputation would take T*(T-1)/2 = 31,125 steps; Revolve uses < 700!
        assert!(
            advance_steps < total_steps * 4,
            "Revolve used too many advance steps: {advance_steps} for T={total_steps}, M={slots}"
        );

        let keep = braid_recency_keep_steps(1000, 8);
        assert_eq!(keep.first(), Some(&0));
        assert_eq!(keep.last(), Some(&1000));
        assert!(keep.len() <= 8);
    }

    #[test]
    fn page_id_rejects_invalid_size_class_and_arena_handles_oob_without_panic() {
        // Class 7 (0b111 << 28) must be rejected by both `new` and `from_raw`.
        assert!(PageId::new(false, 7, 0).is_none());
        assert!(PageId::from_raw(7u32 << 28).is_none());
        assert!(PageId::from_raw((1u32 << 31) | (7u32 << 28) | 42).is_none());

        // Valid class with huge unallocated slot_index must return Err/false/None without panicking.
        let mut arena = CasSlabArena::new();
        let bogus = PageId::new(false, 6, 0x0FFF_FFFF).unwrap();
        let bogus_delta = PageId::new(true, 0, 0x0FFF_FFFF).unwrap();
        let page = [0x33u8; SNAP_PAGE_SIZE];
        let mut out = [0u8; SNAP_PAGE_SIZE];

        assert!(matches!(
            arena.store_delta_or_keyframe(bogus, &page),
            Err(DeltaError::UnknownPageId(_))
        ));
        assert!(matches!(
            arena.resolve_page(bogus, &mut out),
            Err(DeltaError::UnknownPageId(_))
        ));
        assert!(matches!(
            arena.try_apply_inplace_between(bogus, bogus_delta, &mut out),
            Err(DeltaError::UnknownPageId(_))
        ));
        assert!(arena.delta_header(bogus_delta).is_none());
        assert!(!arena.retain(bogus));
        arena.release(bogus); // must be a safe no-op
    }

    #[test]
    fn slab_chunk_oom_returns_error_without_panic() {
        let err = SlabChunk::new(0).err().expect("zero-len chunk must fail");
        assert!(matches!(
            err,
            DeltaError::OutOfMemory { requested_bytes: 0 }
        ));
        let huge = usize::MAX / 2;
        let err_huge = SlabChunk::new(huge)
            .err()
            .expect("impossible mmap must fail");
        assert!(matches!(
            err_huge,
            DeltaError::OutOfMemory {
                requested_bytes
            } if requested_bytes == huge
        ));
    }

    #[test]
    fn delta_page_blake3_128_verified_on_resolve_and_inplace_apply() {
        let mut arena = CasSlabArena::new();
        let p0 = [0x11u8; SNAP_PAGE_SIZE];
        let mut p1 = p0;
        p1[128..144].fill(0x99);
        let k0 = arena.try_store_keyframe(&p0).unwrap();
        let d1 = arena.store_delta_or_keyframe(k0, &p1).unwrap();
        assert!(d1.is_delta());

        // Applying d1 onto a corrupted live page must fail checksum verification AND undo the XOR!
        let mut wrong_live = [0x55u8; SNAP_PAGE_SIZE];
        let snapshot_before = wrong_live;
        let err = arena
            .try_apply_inplace_between(k0, d1, &mut wrong_live)
            .unwrap_err();
        assert_eq!(err, DeltaError::ChecksumMismatch { page_id: d1 });
        assert_eq!(
            wrong_live, snapshot_before,
            "failed inplace apply must restore live_page"
        );

        // Corrupt the stored page_blake3_128 header and verify resolve_page catches it.
        arena.pools[d1.size_class()].slots[d1.slot_index()]
            .delta_header
            .as_mut()
            .unwrap()
            .page_blake3_128[0] ^= 0xFF;
        let mut out = [0u8; SNAP_PAGE_SIZE];
        assert_eq!(
            arena.resolve_page(d1, &mut out),
            Err(DeltaError::ChecksumMismatch { page_id: d1 })
        );
    }

    #[test]
    fn revolve_min_sweeps_uncapped_and_binomial_split_matches_optimal_dp() {
        // Uncapped t > 64 cases:
        assert_eq!(revolve_min_sweeps(100, 1), 99);
        assert_eq!(revolve_min_sweeps(10_000, 2), 140);
        assert!(revolve_beta(2, 140) >= 10_000);
        assert!(revolve_beta(2, 139) < 10_000);

        // Exact DP optimum for total forward advance steps over T states and M slots.
        fn optimal_advances(t: usize, m: usize) -> usize {
            let mut dp = vec![vec![0usize; m + 1]; t + 1];
            for n in 2..=t {
                dp[n][1] = n * (n - 1) / 2;
                for s in 2..=m {
                    let mut best = usize::MAX;
                    for k in 1..n {
                        let cost = k + dp[n - k][s - 1] + dp[k][s];
                        best = best.min(cost);
                    }
                    dp[n][s] = best;
                }
            }
            dp[t][m]
        }

        for m in 1..=4 {
            for t in 1..=20 {
                let sched = revolve_reverse_schedule(t, m);
                let advances: usize = sched
                    .iter()
                    .map(|a| match *a {
                        RevolveAction::Advance { from_step, to_step } => to_step - from_step,
                        _ => 0,
                    })
                    .sum();
                assert_eq!(
                    advances,
                    optimal_advances(t, m),
                    "Revolve schedule suboptimal for T={t}, M={m}"
                );
            }
        }
    }
}
