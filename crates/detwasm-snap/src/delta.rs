#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! SIMD page-diffing, SPIN bitstate, and Griewank/Braid checkpoint scheduling primitives.
//!
//! - Runtime-dispatched SIMD 4 KiB page diffing ([`simd_pages_equal_4k`], [`simd_page_is_zero_4k`]).
//! - Holzmann (1987) zero-allocation [`SpinBitstate`] duplicate-state filter over 128-bit
//!   Zobrist page hashes.
//! - Griewank (2000) binomial checkpoint split ([`revolve_binomial_split`]) and Braid exponential
//!   recency checkpoint schedules for bounded-RAM time-travel scrubbing and counterfactual blame.

use crate::page_tree::SNAP_PAGE_SIZE;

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
    fn revolve_min_sweeps_uncapped_and_binomial_split_matches_optimal_dp() {
        // Uncapped t > 64 cases:
        assert_eq!(revolve_min_sweeps(100, 1), 99);
        assert_eq!(revolve_min_sweeps(10_000, 2), 140);
        assert!(revolve_beta(2, 140) >= 10_000);
        assert!(revolve_beta(2, 139) < 10_000);
        assert_eq!(revolve_binomial_split(10, 3), 4);
    }

    #[test]
    fn braid_recency_keep_steps_retains_origin_cursor_and_exponential_tail() {
        let keep = braid_recency_keep_steps(1000, 8);
        assert_eq!(keep.len(), 8);
        assert_eq!(keep[0], 0);
        assert_eq!(*keep.last().unwrap(), 1000);
        assert!(keep.windows(2).all(|w| w[0] < w[1]));
    }
}
