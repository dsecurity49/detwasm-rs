#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Low-level simulation primitives and 1900s extreme-constraint survival craft:
//!
//! - [`RadixTimingWheel`]: Varghese-Lauck 11-level 64-way XOR-prefix radix timing wheel backed
//!   by a Chris Sawyer pre-allocated [`ScheduledEvent`] pool (`O(1)` amortized push/pop, zero
//!   per-event heap allocation, exact `(deliver_at, seq_id)` total ordering).
//! - [`SparseSetU32`]: 100% safe Briggs-Torczon $O(1)$-clear sparse set for hot-loop coverage
//!   edge tracking.
//! - [`WorkerScratch`]: Jeff Bonwick-style reusable per-worker scratch arena.
//! - [`SurvivalLadder`] & [`MemoryParachute`]: Apollo 11 AGC `1202` 4-tier priority-shedding
//!   executive + Dave Plummer / SQLite `256 KiB` pre-allocated emergency parachute that flushes
//!   a valid `.detrepro` JSON record with **zero heap allocation** under OOM or signal bailout.
//! - [`NodeClockConfig`] / [`NodeClockState`]: Exact `i128` fixed-point affine per-node clocks.
//! - [`NetFrameArena`]: Contiguous arena supporting up to 64 KiB binary network frames.

use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};

use detwasm_types::{SimTimeNs, TraceEntryV2};
use serde::{Deserialize, Serialize};

use crate::scheduler::ScheduledEvent;

/// Maximum binary network frame payload supported by [`NetFrameArena`] (64 KiB).
pub const MAX_NET_FRAME_BYTES: usize = 65_536;

/// Default maximum total capacity of [`NetFrameArena`] (4 MiB) to bound trace memory usage.
pub const DEFAULT_MAX_ARENA_BYTES: usize = 4 * 1024 * 1024;

/// Hard upper bound on [`SparseSetU32`] backing universe (`1,048,576` indices = 4 MiB max)
/// so untrusted guest edge IDs can never trigger host OOM allocations.
pub const MAX_SPARSE_UNIVERSE: usize = 1 << 20;

/// Default reserve size held by [`MemoryParachute`] (256 KiB).
pub const DEFAULT_PARACHUTE_RESERVE_BYTES: usize = 256 * 1024;

/// Pre-allocated zero-alloc JSON formatting buffer size inside [`MemoryParachute`] (64 KiB).
pub const PARACHUTE_FORMAT_BUF_BYTES: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// 1. Varghese-Lauck 64-Way XOR-Prefix Radix Timing Wheel + Sawyer EventPool
// ---------------------------------------------------------------------------

const WHEEL_LEVELS: usize = 11; // 10 levels * 6 bits = 60 bits + level 10 (top 4 bits) = full u64
const WHEEL_BUCKETS: usize = 64;
const FREE_NONE: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EventId(u32);

#[derive(Clone, Debug)]
struct PoolSlot {
    event: Option<ScheduledEvent>,
    next_free: u32,
}

/// 11-level 64-way XOR-prefix radix timing wheel backed by a pre-allocated slot pool.
///
/// Covers the entire `u64` nanosecond range (`0..=u64::MAX`) with exact `(deliver_at, seq_id)`
/// ordering, `TZCNT`-accelerated bucket dispatch, and zero steady-state per-event heap allocations.
#[derive(Clone, Debug)]
pub struct RadixTimingWheel {
    cur_time: u64,
    len: usize,
    pool: Vec<PoolSlot>,
    free_head: u32,
    occ: [u64; WHEEL_LEVELS],
    buckets: Vec<Vec<EventId>>, // flat WHEEL_LEVELS * WHEEL_BUCKETS
    /// Min-heap side-buffer for window-requeued events with `deliver_at < cur_time`.
    /// O(log W) push/pop without rebuilding the full radix wheel under non-FIFO window schedulers.
    deferred: BinaryHeap<Reverse<ScheduledEvent>>,
    /// Reusable scratch buffer for cascading buckets without dropping/reallocating bucket capacity.
    cascade_scratch: Vec<EventId>,
}

impl Default for RadixTimingWheel {
    fn default() -> Self {
        Self::new()
    }
}

impl RadixTimingWheel {
    /// Creates an empty timing wheel anchored at virtual time `0`.
    pub fn new() -> Self {
        Self {
            cur_time: 0,
            len: 0,
            pool: Vec::with_capacity(256),
            free_head: FREE_NONE,
            occ: [0u64; WHEEL_LEVELS],
            buckets: (0..WHEEL_LEVELS * WHEEL_BUCKETS)
                .map(|_| Vec::new())
                .collect(),
            deferred: BinaryHeap::with_capacity(64),
            cascade_scratch: Vec::with_capacity(64),
        }
    }

    /// Visits every currently queued event's `seq_id` without allocating or mutating the wheel.
    pub(crate) fn for_each_seq_id(&self, mut f: impl FnMut(u64)) {
        for slot in &self.pool {
            if let Some(ev) = &slot.event {
                f(ev.seq_id.0);
            }
        }
        for Reverse(ev) in &self.deferred {
            f(ev.seq_id.0);
        }
    }

    #[inline]
    fn bucket_idx(level: usize, bucket: usize) -> usize {
        level * WHEEL_BUCKETS + bucket
    }

    #[inline]
    fn level_and_bucket(&self, t: u64) -> (usize, usize) {
        let diff = self.cur_time ^ t;
        if diff == 0 {
            return (0, (t & 63) as usize);
        }
        let msb = 63 - diff.leading_zeros() as usize;
        let level = msb / 6;
        let bucket = ((t >> (level * 6)) & 63) as usize;
        (level, bucket)
    }

    fn alloc_slot(&mut self, ev: ScheduledEvent) -> EventId {
        if self.free_head != FREE_NONE {
            let idx = self.free_head;
            let slot = &mut self.pool[idx as usize];
            self.free_head = slot.next_free;
            slot.event = Some(ev);
            slot.next_free = FREE_NONE;
            EventId(idx)
        } else {
            let idx =
                u32::try_from(self.pool.len()).expect("RadixTimingWheel pool exceeded u32::MAX");
            self.pool.push(PoolSlot {
                event: Some(ev),
                next_free: FREE_NONE,
            });
            EventId(idx)
        }
    }

    fn free_slot(&mut self, id: EventId) -> ScheduledEvent {
        let slot = &mut self.pool[id.0 as usize];
        let ev = slot.event.take().expect("double-freed EventId in wheel");
        slot.next_free = self.free_head;
        self.free_head = id.0;
        ev
    }

    #[inline]
    fn insert_id(&mut self, id: EventId, key_t: u64) {
        let (lvl, bkt) = self.level_and_bucket(key_t);
        self.occ[lvl] |= 1u64 << bkt;
        self.buckets[Self::bucket_idx(lvl, bkt)].push(id);
    }

    /// Pushes a [`ScheduledEvent`] into the wheel.
    ///
    /// Events with `ev.deliver_at.0 < cur_time` (such as deferred candidates pushed back by a
    /// non-FIFO reordering window) are pushed into a `BinaryHeap` min-heap side-buffer in
    /// $O(\log W)$ time without rebuilding the full radix wheel. Because every wheel event satisfies
    /// `deliver_at >= cur_time`, every deferred event is strictly earlier than every wheel event.
    pub fn push(&mut self, ev: ScheduledEvent) {
        let t = ev.deliver_at.0;
        if t < self.cur_time {
            self.deferred.push(Reverse(ev));
            self.len += 1;
            return;
        }
        let id = self.alloc_slot(ev);
        self.insert_id(id, t);
        self.len += 1;
    }

    /// Returns the number of live pending events in the wheel.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when no pending events remain.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Clears all pending events while retaining pool and bucket capacities.
    pub fn clear(&mut self) {
        self.cur_time = 0;
        self.len = 0;
        self.occ = [0u64; WHEEL_LEVELS];
        for b in &mut self.buckets {
            b.clear();
        }
        self.pool.clear();
        self.free_head = FREE_NONE;
        self.deferred.clear();
        self.cascade_scratch.clear();
    }

    /// Peeks the minimum `(deliver_at, seq_id)` timestamp without popping or mutating `cur_time`.
    pub fn peek_min_time(&self) -> Option<SimTimeNs> {
        if self.len == 0 {
            return None;
        }
        if let Some(Reverse(ev)) = self.deferred.peek() {
            return Some(ev.deliver_at);
        }
        let mut lvl = 0usize;
        while lvl < WHEEL_LEVELS && self.occ[lvl] == 0 {
            lvl += 1;
        }
        if lvl >= WHEEL_LEVELS {
            return None;
        }
        let bkt = self.occ[lvl].trailing_zeros() as usize;
        let ids = &self.buckets[Self::bucket_idx(lvl, bkt)];
        ids.iter()
            .filter_map(|&id| {
                self.pool[id.0 as usize]
                    .event
                    .as_ref()
                    .map(|e| e.deliver_at)
            })
            .min()
    }

    /// Pops the event with strictly minimum `(deliver_at, seq_id)`.
    pub fn pop(&mut self) -> Option<ScheduledEvent> {
        if self.len == 0 {
            return None;
        }
        if let Some(Reverse(ev)) = self.deferred.pop() {
            self.len -= 1;
            return Some(ev);
        }
        self.ensure_level0_populated();
        let b0 = self.occ[0].trailing_zeros() as usize;
        let bidx = Self::bucket_idx(0, b0);
        let bucket = &mut self.buckets[bidx];
        // All events in level-0 bucket `b0` have identical `deliver_at`; pick minimum `seq_id`.
        let mut best_pos = 0usize;
        let mut best_seq = self.pool[bucket[0].0 as usize]
            .event
            .as_ref()
            .unwrap()
            .seq_id;
        for (pos, &id) in bucket.iter().enumerate().skip(1) {
            let seq = self.pool[id.0 as usize].event.as_ref().unwrap().seq_id;
            if seq < best_seq {
                best_seq = seq;
                best_pos = pos;
            }
        }
        let chosen_id = bucket.swap_remove(best_pos);
        if bucket.is_empty() {
            self.occ[0] &= !(1u64 << b0);
        }
        self.len -= 1;
        let ev = self.free_slot(chosen_id);
        self.cur_time = ev.deliver_at.0;
        Some(ev)
    }

    fn ensure_level0_populated(&mut self) {
        if self.occ[0] != 0 {
            return;
        }
        // Find lowest non-empty level >= 1 and cascade its smallest occupied bucket down.
        let mut src_lvl = 1usize;
        while src_lvl < WHEEL_LEVELS && self.occ[src_lvl] == 0 {
            src_lvl += 1;
        }
        debug_assert!(src_lvl < WHEEL_LEVELS);
        let src_bkt = self.occ[src_lvl].trailing_zeros() as usize;
        self.occ[src_lvl] &= !(1u64 << src_bkt);
        let bidx = Self::bucket_idx(src_lvl, src_bkt);
        self.cascade_scratch.clear();
        self.cascade_scratch.append(&mut self.buckets[bidx]);
        debug_assert!(!self.cascade_scratch.is_empty());

        let mut min_t = u64::MAX;
        for &id in &self.cascade_scratch {
            let t = self.pool[id.0 as usize]
                .event
                .as_ref()
                .unwrap()
                .deliver_at
                .0;
            if t < min_t {
                min_t = t;
            }
        }
        self.cur_time = min_t;
        for i in 0..self.cascade_scratch.len() {
            let id = self.cascade_scratch[i];
            let t = self.pool[id.0 as usize]
                .event
                .as_ref()
                .unwrap()
                .deliver_at
                .0;
            self.insert_id(id, t);
        }
        self.cascade_scratch.clear();
        // If items dropped into an intermediate level (e.g. level 4 -> level 2), cascade again
        // until level 0 holds `min_t`!
        debug_assert!(self.occ[0] != 0);
    }

    /// Extracts all live events sorted canonically by `(deliver_at, seq_id)` for snapshotting.
    pub fn snapshot_events(&self) -> Vec<ScheduledEvent> {
        let mut out = Vec::with_capacity(self.len);
        for slot in &self.pool {
            if let Some(ref ev) = slot.event {
                out.push(ev.clone());
            }
        }
        out.extend(self.deferred.iter().map(|Reverse(ev)| ev.clone()));
        out.sort();
        out
    }

    /// Rebuilds the wheel cleanly from a compact snapshot slice in O(live_events).
    pub fn restore_from_events(&mut self, now: SimTimeNs, events: &[ScheduledEvent]) {
        self.clear();
        let min_ev = events.iter().map(|e| e.deliver_at.0).min().unwrap_or(now.0);
        self.cur_time = now.0.min(min_ev);
        for ev in events {
            let id = self.alloc_slot(ev.clone());
            self.insert_id(id, ev.deliver_at.0);
            self.len += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// 2. Safe Briggs-Torczon O(1)-Clear SparseSetU32 + Bonwick WorkerScratch
// ---------------------------------------------------------------------------

/// 100% safe Briggs-Torczon (1993) $O(1)$-clear sparse set over `u32` indices.
///
/// Clearing between multiverse branches sets `self.len = 0` in a single instruction without
/// zeroing `sparse` or freeing any heap memory.
#[derive(Debug, Clone, Default)]
pub struct SparseSetU32 {
    sparse: Vec<u32>,
    dense: Vec<u32>,
    len: usize,
}

impl SparseSetU32 {
    /// Creates a sparse set pre-sized for indices in `0..universe` (capped at [`MAX_SPARSE_UNIVERSE`]).
    pub fn with_universe(universe: usize) -> Self {
        let capped = universe.min(MAX_SPARSE_UNIVERSE);
        Self {
            sparse: vec![0; capped],
            dense: Vec::with_capacity(capped.min(4096)),
            len: 0,
        }
    }

    #[inline]
    fn fold_val(val: u32) -> u32 {
        if (val as usize) < MAX_SPARSE_UNIVERSE {
            val
        } else {
            (val.wrapping_mul(0x9E37_79B9) >> 12) & ((MAX_SPARSE_UNIVERSE as u32) - 1)
        }
    }

    /// Returns `true` if `val` is currently in the set in $O(1)$ time.
    #[inline]
    pub fn contains(&self, val: u32) -> bool {
        let folded = Self::fold_val(val);
        let idx = folded as usize;
        if idx >= self.sparse.len() {
            return false;
        }
        let pos = self.sparse[idx] as usize;
        pos < self.len && self.dense[pos] == folded
    }

    /// Inserts `val` into the set; returns `true` iff `val` was newly inserted.
    ///
    /// Indices `>= MAX_SPARSE_UNIVERSE` are folded deterministically into `0..MAX_SPARSE_UNIVERSE`
    /// so malicious or malformed guest edge IDs can never cause multi-gigabyte allocations.
    #[inline]
    pub fn insert(&mut self, val: u32) -> bool {
        let folded = Self::fold_val(val);
        if self.contains(folded) {
            return false;
        }
        let idx = folded as usize;
        if idx >= self.sparse.len() {
            let new_len = (idx + 1).next_power_of_two().min(MAX_SPARSE_UNIVERSE);
            self.sparse.resize(new_len.max(idx + 1), 0);
        }
        let pos = self.len;
        self.sparse[idx] = pos as u32;
        if pos < self.dense.len() {
            self.dense[pos] = folded;
        } else {
            self.dense.push(folded);
        }
        self.len += 1;
        true
    }

    /// Clears the set in $O(1)$ time without touching `sparse` or deallocating.
    #[inline]
    pub fn clear(&mut self) {
        self.len = 0;
    }

    /// Number of elements currently in the set.
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the set is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Contiguous slice of all active elements (in insertion order).
    #[inline]
    pub fn as_slice(&self) -> &[u32] {
        &self.dense[..self.len]
    }

    /// Iterates over all active `u32` elements in insertion order.
    #[inline]
    pub fn iter(&self) -> std::slice::Iter<'_, u32> {
        self.as_slice().iter()
    }

    /// Exports the active elements into a canonical sorted `BTreeSet<u32>`.
    pub fn to_btree_set(&self) -> std::collections::BTreeSet<u32> {
        self.as_slice().iter().copied().collect()
    }

    /// Clears the set in $O(1)$ and repopulates it from `iter` without freeing allocated capacity.
    pub fn restore_from_iter<I: IntoIterator<Item = u32>>(&mut self, iter: I) {
        self.clear();
        for v in iter {
            self.insert(v);
        }
    }
}

impl<'a> IntoIterator for &'a SparseSetU32 {
    type Item = &'a u32;
    type IntoIter = std::slice::Iter<'a, u32>;

    #[inline]
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Jeff Bonwick-style reusable per-worker scratch buffers reset between simulation branches
/// with zero steady-state `malloc`/`free`.
#[derive(Debug, Clone)]
pub struct WorkerScratch {
    /// Reusable $O(1)$-clear coverage edge set.
    pub cov_edges: SparseSetU32,
    /// Reusable candidate window buffer for non-FIFO schedulers.
    pub candidates: Vec<ScheduledEvent>,
    /// Reusable temporary node/index buffer.
    pub scratch_u32: Vec<u32>,
}

impl Default for WorkerScratch {
    fn default() -> Self {
        Self::new(65_536)
    }
}

impl WorkerScratch {
    /// Allocates reusable scratch arenas once per worker thread.
    pub fn new(edge_universe: usize) -> Self {
        Self {
            cov_edges: SparseSetU32::with_universe(edge_universe),
            candidates: Vec::with_capacity(64),
            scratch_u32: Vec::with_capacity(64),
        }
    }

    /// Resets all scratch buffers in $O(1)$ while keeping heap capacities warm.
    #[inline]
    pub fn reset_for_branch(&mut self) {
        self.cov_edges.clear();
        self.candidates.clear();
        self.scratch_u32.clear();
    }
}

// ---------------------------------------------------------------------------
// 3. Apollo 11 AGC `1202` 4-Tier Survival Ladder + 256 KiB MemoryParachute
// ---------------------------------------------------------------------------

/// Apollo 11 AGC `1202`-inspired memory pressure survival tier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SurvivalTier {
    /// `< 70%` budget: full multiverse snapshots, trace ring, CmpLog, and Studio cache.
    Tier0Green,
    /// `70%..82%` budget: shed `PU_CACHE` snapshots (keep Elite recipes) and optional telemetry.
    Tier1Yellow,
    /// `82%..90%` budget: AGC `1202` bailout — shed speculative beam branches to top-1 path,
    /// reclaim slab chunks, emit `trace_kind::BAILOUT_1202`, and continue forward cleanly.
    Tier2Orange,
    /// `>= 90%` budget or emergency signal/OOM: release `MemoryParachute` and flush `.detrepro`
    /// with zero heap allocation.
    Tier3Red,
}

/// Evaluates [`SurvivalTier`] transitions against a configured memory budget and an optional
/// async-signal-safe emergency stop flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurvivalLadder {
    budget_bytes: Option<usize>,
    last_tier: SurvivalTier,
    bailout_1202_count: u64,
}

impl Default for SurvivalLadder {
    fn default() -> Self {
        Self::new(None)
    }
}

impl SurvivalLadder {
    /// Creates a survival ladder with an optional hard memory budget in bytes.
    pub fn new(budget_bytes: Option<usize>) -> Self {
        Self {
            budget_bytes,
            last_tier: SurvivalTier::Tier0Green,
            bailout_1202_count: 0,
        }
    }

    /// Updates the configured memory budget in bytes.
    pub fn set_budget_bytes(&mut self, budget_bytes: Option<usize>) {
        self.budget_bytes = budget_bytes;
    }

    /// Evaluates the current survival tier for `used_bytes` and optional `emergency_flag`.
    pub fn evaluate(
        &mut self,
        used_bytes: usize,
        emergency_flag: Option<&AtomicBool>,
    ) -> SurvivalTier {
        if emergency_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
            self.last_tier = SurvivalTier::Tier3Red;
            return SurvivalTier::Tier3Red;
        }
        let Some(budget) = self.budget_bytes else {
            self.last_tier = SurvivalTier::Tier0Green;
            return SurvivalTier::Tier0Green;
        };
        if budget == 0 {
            self.last_tier = SurvivalTier::Tier3Red;
            return SurvivalTier::Tier3Red;
        }
        let pct = (used_bytes as u128).saturating_mul(100) / (budget as u128);
        let tier = if pct >= 90 {
            SurvivalTier::Tier3Red
        } else if pct >= 82 {
            SurvivalTier::Tier2Orange
        } else if pct >= 70 {
            SurvivalTier::Tier1Yellow
        } else {
            SurvivalTier::Tier0Green
        };
        if tier == SurvivalTier::Tier2Orange && self.last_tier < SurvivalTier::Tier2Orange {
            self.bailout_1202_count += 1;
        }
        self.last_tier = tier;
        tier
    }

    /// Returns the most recently evaluated [`SurvivalTier`].
    pub fn last_tier(&self) -> SurvivalTier {
        self.last_tier
    }

    /// Total number of `Tier2Orange` AGC `1202` bailout transitions recorded.
    pub fn bailout_1202_count(&self) -> u64 {
        self.bailout_1202_count
    }
}

/// Snapshot metadata written during a zero-allocation emergency parachute flush.
#[derive(Debug, Clone, Copy)]
pub struct EmergencyReproInput<'a> {
    /// Root simulation seed.
    pub seed: u64,
    /// Steps executed before emergency bailout.
    pub steps_executed: u64,
    /// Logical simulation timestamp (nanoseconds).
    pub sim_time_ns: u64,
    /// Deterministic hash of active branch chain.
    pub branch_hash: u64,
    /// Short static ASCII reason (e.g., `"memory_limit_exceeded"` or `"sigint"`).
    pub reason: &'a str,
    /// Most recent 64-byte [`TraceEntryV2`] records (up to 256 flushed).
    pub recent_trace: &'a [TraceEntryV2],
}

/// Serializable snapshot of [`MemoryParachute`] deployment state for deterministic rollback.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryParachuteState {
    /// Whether the parachute had been deployed at snapshot time.
    pub deployed: bool,
    /// Emergency `.detrepro` JSON flushed into the parachute buffer at snapshot time (if any).
    pub flushed_json: String,
}

/// Dave Plummer / SQLite-style pre-allocated `256 KiB` emergency parachute.
///
/// Holds a `256 KiB` heap reserve + a `64 KiB` pre-allocated formatting buffer and an optional
/// pre-opened output [`File`]. On catastrophic memory exhaustion (`Tier3Red`) or `SIGINT`,
/// [`Self::trigger_and_flush`] drops the `256 KiB` reserve back to the allocator and serializes
/// a schema-valid emergency `.detrepro` JSON artifact into the pre-allocated buffer with
/// **zero heap allocations**.
pub struct MemoryParachute {
    reserve: Option<Box<[u8]>>,
    reserve_bytes: usize,
    format_buf: String,
    output_file: Option<File>,
    deployed: bool,
}

impl Default for MemoryParachute {
    fn default() -> Self {
        Self::new(DEFAULT_PARACHUTE_RESERVE_BYTES, None)
    }
}

impl MemoryParachute {
    /// Allocates a `reserve_bytes` heap cushion and a `64 KiB` static-capacity formatting buffer.
    pub fn new(reserve_bytes: usize, output_file: Option<File>) -> Self {
        Self {
            reserve: Some(vec![0xA5u8; reserve_bytes].into_boxed_slice()),
            reserve_bytes,
            format_buf: String::with_capacity(PARACHUTE_FORMAT_BUF_BYTES),
            output_file,
            deployed: false,
        }
    }

    /// Captures the parachute's deployment state and flushed JSON buffer for snapshot rollback.
    pub fn snapshot_state(&self) -> MemoryParachuteState {
        MemoryParachuteState {
            deployed: self.deployed,
            flushed_json: if self.deployed {
                self.format_buf.clone()
            } else {
                String::new()
            },
        }
    }

    /// Restores deployment state, flushed JSON buffer, and reserve arming from a snapshot.
    pub fn restore_state(&mut self, state: &MemoryParachuteState) {
        self.deployed = state.deployed;
        self.format_buf.clear();
        if state.deployed {
            self.format_buf.push_str(&state.flushed_json);
            let _ = self.reserve.take();
        } else if self.reserve.is_none() {
            self.reserve = Some(vec![0xA5u8; self.reserve_bytes].into_boxed_slice());
        }
    }

    /// Returns `true` if the emergency reserve is still armed (not yet dropped).
    pub fn is_armed(&self) -> bool {
        self.reserve.is_some()
    }

    /// Returns `true` if [`Self::trigger_and_flush`] has already deployed.
    pub fn is_deployed(&self) -> bool {
        self.deployed
    }

    /// Returns the zero-alloc JSON slice stored in the pre-allocated formatting buffer if deployed.
    pub fn last_flushed_json(&self) -> Option<&str> {
        if self.deployed && !self.format_buf.is_empty() {
            Some(self.format_buf.as_str())
        } else {
            None
        }
    }

    /// Drops the `256 KiB` reserve, formats the emergency `.detrepro` JSON directly into the
    /// pre-allocated `64 KiB` buffer (zero heap allocations!), writes it to `output_file` if
    /// configured, and returns the exact serialized JSON slice.
    pub fn trigger_and_flush(&mut self, input: &EmergencyReproInput<'_>) -> io::Result<&str> {
        // 1. Immediately release the 256 KiB reserve cushion back to the allocator.
        let _ = self.reserve.take();
        self.deployed = true;

        // 2. Format JSON strictly inside pre-allocated `format_buf` capacity (never reallocating).
        self.format_buf.clear();
        let cap = self.format_buf.capacity();
        let _ = write!(
            self.format_buf,
            "{{\"schema_version\":2,\"emergency_parachute\":true,\"reason\":\"",
        );
        for ch in input.reason.chars().take(128) {
            if self.format_buf.len() + 256 >= cap {
                break;
            }
            match ch {
                '\\' | '"' => {
                    let _ = self.format_buf.write_char('\\');
                    let _ = self.format_buf.write_char(ch);
                }
                '\n' => {
                    let _ = self.format_buf.write_str("\\n");
                }
                '\r' => {
                    let _ = self.format_buf.write_str("\\r");
                }
                c if c.is_control() => {}
                c => {
                    let _ = self.format_buf.write_char(c);
                }
            }
        }
        let _ = write!(
            self.format_buf,
            "\",\"seed\":{},\"steps_executed\":{},\"sim_time_ns\":{},\"branch_hash\":{},\"recent_trace\":[",
            input.seed, input.steps_executed, input.sim_time_ns, input.branch_hash,
        );

        let tail = if input.recent_trace.len() > 256 {
            &input.recent_trace[input.recent_trace.len() - 256..]
        } else {
            input.recent_trace
        };
        let mut first = true;
        for entry in tail {
            // Reserve 160 bytes headroom per entry + closing brackets so `format_buf` NEVER reallocates.
            if self.format_buf.len() + 160 >= cap {
                break;
            }
            if !first {
                self.format_buf.push(',');
            }
            first = false;
            let _ = write!(
                self.format_buf,
                "{{\"seq\":{},\"parent\":{},\"t_ns\":{},\"node\":{},\"kind\":{},\"flags\":{}}}",
                entry.seq_id(),
                entry.parent_seq_id(),
                entry.sim_time_ns(),
                entry.node_id(),
                entry.kind(),
                entry.flags(),
            );
        }
        if self.format_buf.len() + 3 <= cap {
            self.format_buf.push_str("]}\n");
        }

        if let Some(ref mut f) = self.output_file {
            f.write_all(self.format_buf.as_bytes())?;
            let _ = f.sync_data();
        }
        Ok(self.format_buf.as_str())
    }
}

// ---------------------------------------------------------------------------
// 4. Exact i128 Affine Per-Node Clocks (Zero f64 Drift)
// ---------------------------------------------------------------------------

/// Per-node clock skew, linear drift (in ppm), and NTP step jump configuration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeClockConfig {
    /// Initial signed offset relative to cluster virtual time (nanoseconds).
    pub offset_ns: i64,
    /// Linear frequency drift in parts-per-million (`+500` = +0.05% fast, `-500` = -0.05% slow).
    pub drift_ppm: i32,
    /// Signed wall-clock jump applied to `REALTIME` only (supports backward NTP jumps).
    pub realtime_jump_ns: i64,
    /// Optional independent frequency drift (ppm) for `CLOCK_REALTIME` decoupled from `CLOCK_MONOTONIC`.
    /// When `None`, `CLOCK_REALTIME` inherits `drift_ppm`.
    #[serde(default)]
    pub realtime_drift_ppm: Option<i32>,
}

/// Deterministic per-node affine clock state using exact `i128` fixed-point arithmetic.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeClockState {
    /// Active skew/drift/jump parameters.
    pub config: NodeClockConfig,
    /// High-water monotonic timestamp returned so far (guarantees `MONOTONIC` never goes backward).
    pub last_monotonic_ns: u64,
}

impl NodeClockState {
    /// Creates a node clock with the given [`NodeClockConfig`].
    pub fn new(config: NodeClockConfig) -> Self {
        Self {
            config,
            last_monotonic_ns: 0,
        }
    }

    #[inline]
    fn affine_raw_with_ppm(&self, cluster_now: SimTimeNs, drift_ppm: i32) -> i128 {
        // Clamp drift to [-500_000, +500_000] ppm so clock rate stays strictly positive.
        let clamped_ppm = drift_ppm.clamp(-500_000, 500_000);
        let rate = 1_000_000i128 + i128::from(clamped_ppm);
        let scaled = (i128::from(cluster_now.0) * rate) / 1_000_000i128;
        scaled + i128::from(self.config.offset_ns)
    }

    /// Reads the node's strictly non-decreasing `CLOCK_MONOTONIC` in nanoseconds.
    pub fn read_monotonic_ns(&mut self, cluster_now: SimTimeNs) -> u64 {
        let raw = self
            .affine_raw_with_ppm(cluster_now, self.config.drift_ppm)
            .clamp(0, i128::from(u64::MAX)) as u64;
        if raw > self.last_monotonic_ns {
            self.last_monotonic_ns = raw;
        }
        self.last_monotonic_ns
    }

    /// Reads the node's `CLOCK_REALTIME` in nanoseconds (may jump backward when `realtime_jump_ns < 0`
    /// and may drift independently from `CLOCK_MONOTONIC` when `realtime_drift_ppm` is set).
    pub fn read_realtime_ns(&self, cluster_now: SimTimeNs) -> i128 {
        let rt_ppm = self
            .config
            .realtime_drift_ppm
            .unwrap_or(self.config.drift_ppm);
        self.affine_raw_with_ppm(cluster_now, rt_ppm) + i128::from(self.config.realtime_jump_ns)
    }
}

// ---------------------------------------------------------------------------
// 5. Arena-Backed Binary NetFrame (Up to 64 KiB)
// ---------------------------------------------------------------------------

fn default_max_arena_bytes() -> usize {
    DEFAULT_MAX_ARENA_BYTES
}

/// Handle into a [`NetFrameArena`] identifying a binary payload up to [`MAX_NET_FRAME_BYTES`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetFrameRef {
    /// Byte offset inside the arena buffer.
    pub offset: u32,
    /// Payload length in bytes (`<= 65_536`).
    pub len: u32,
}

impl NetFrameRef {
    /// Packs `(offset, len)` into a non-zero `u64` (`0` is strictly reserved as the empty sentinel
    /// so a valid frame at `offset == 0` never collides with an absent payload).
    #[inline]
    pub const fn pack_u64(self) -> u64 {
        ((self.offset as u64 + 1) << 20) | ((self.len as u64) & 0xF_FFFF)
    }

    /// Unpacks a packed `u64` produced by [`Self::pack_u64`], returning `None` for sentinel `0`
    /// or malformed lengths exceeding [`MAX_NET_FRAME_BYTES`].
    #[inline]
    pub const fn unpack_u64(raw: u64) -> Option<Self> {
        let shifted = raw >> 20;
        if shifted == 0 {
            return None;
        }
        let offset_u64 = shifted - 1;
        if offset_u64 > u32::MAX as u64 {
            return None;
        }
        let len = (raw & 0xF_FFFF) as u32;
        if (len as usize) > MAX_NET_FRAME_BYTES {
            return None;
        }
        Some(Self {
            offset: offset_u64 as u32,
            len,
        })
    }
}

/// Contiguous arena storing variable-length binary network payloads (up to 64 KiB per frame)
/// without per-packet heap allocations, bounded by `max_bytes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetFrameArena {
    buf: Vec<u8>,
    #[serde(default = "default_max_arena_bytes")]
    max_bytes: usize,
}

impl Default for NetFrameArena {
    fn default() -> Self {
        Self::with_capacity_and_max(0, DEFAULT_MAX_ARENA_BYTES)
    }
}

impl NetFrameArena {
    /// Creates an empty arena with `initial_capacity` bytes reserved and [`DEFAULT_MAX_ARENA_BYTES`] cap.
    pub fn with_capacity(initial_capacity: usize) -> Self {
        Self::with_capacity_and_max(
            initial_capacity,
            DEFAULT_MAX_ARENA_BYTES.max(initial_capacity),
        )
    }

    /// Creates an empty arena with explicit initial capacity and hard byte ceiling `max_bytes`.
    pub fn with_capacity_and_max(initial_capacity: usize, max_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(initial_capacity.min(max_bytes)),
            max_bytes,
        }
    }

    /// Returns the hard byte ceiling configured for this arena.
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Updates the hard byte ceiling configured for this arena.
    pub fn set_max_bytes(&mut self, max_bytes: usize) {
        self.max_bytes = max_bytes;
        if self.buf.len() > max_bytes {
            self.buf.truncate(max_bytes);
        }
    }

    /// Appends a binary frame (`<= 64 KiB`) and returns its [`NetFrameRef`], or `None` if oversized
    /// or if appending would exceed [`Self::max_bytes`].
    pub fn push(&mut self, bytes: &[u8]) -> Option<NetFrameRef> {
        if bytes.len() > MAX_NET_FRAME_BYTES {
            return None;
        }
        if self.buf.len().saturating_add(bytes.len()) > self.max_bytes {
            return None;
        }
        let offset = u32::try_from(self.buf.len()).ok()?;
        let len = bytes.len() as u32;
        self.buf.extend_from_slice(bytes);
        Some(NetFrameRef { offset, len })
    }

    /// Looks up the payload bytes referenced by `handle`.
    pub fn get(&self, handle: NetFrameRef) -> Option<&[u8]> {
        let start = handle.offset as usize;
        let end = start.checked_add(handle.len as usize)?;
        self.buf.get(start..end)
    }

    /// Resets the arena while preserving allocated capacity.
    pub fn clear(&mut self) {
        self.buf.clear();
    }

    /// Truncates the arena back to `len` bytes (used when restoring snapshots).
    pub fn truncate_bytes(&mut self, len: usize) {
        self.buf.truncate(len);
    }

    /// Current live byte size in the arena.
    pub fn len_bytes(&self) -> usize {
        self.buf.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheduler::EventKind;
    use detwasm_types::{DetRng, NodeId, Seed64, SeqId};
    use std::cmp::Reverse;
    use std::collections::BinaryHeap;

    #[test]
    fn radix_timing_wheel_matches_binary_heap_across_10k_randomized_ops() {
        let mut rng = Seed64(0xDEAD_BEEF).derive_net_rng();
        let mut wheel = RadixTimingWheel::new();
        let mut heap: BinaryHeap<Reverse<ScheduledEvent>> = BinaryHeap::new();
        let mut seq = 0u64;
        let mut now = 0u64;

        for step in 0..10_000u64 {
            let pushes = rng.gen_range_u64(1, 3);
            for _ in 0..pushes {
                // Mix exact ties (delta=0), microsecond, millisecond, multi-second, and huge deltas.
                let bucket = rng.gen_range_u64(0, 4);
                let delta = match bucket {
                    0 => 0,
                    1 => rng.gen_range_u64(1, 200),
                    2 => rng.gen_range_u64(1_000, 100_000_000),
                    3 => rng.gen_range_u64(1_000_000_000, 10_000_000_000_000),
                    _ => 1u64 << 61,
                };
                let deliver_at = SimTimeNs(now.saturating_add(delta));
                let ev = ScheduledEvent {
                    deliver_at,
                    seq_id: SeqId(seq),
                    target: NodeId((seq % 5) as u32),
                    target_incarnation: None,
                    kind: EventKind::Tick,
                };
                seq += 1;
                wheel.push(ev.clone());
                heap.push(Reverse(ev));
            }
            if step % 2 == 0 {
                let w = wheel.pop().unwrap();
                let h = heap.pop().unwrap().0;
                assert_eq!(w, h, "divergence at step {step}");
                now = w.deliver_at.0;
            }
            if step == 3000 {
                // Verify snapshot/restore roundtrip preserves exact order.
                let snap = wheel.snapshot_events();
                wheel.restore_from_events(SimTimeNs(now), &snap);
            }
        }
        while let Some(Reverse(h)) = heap.pop() {
            let w = wheel.pop().expect("wheel exhausted early");
            assert_eq!(w, h);
        }
        assert!(wheel.is_empty());
        let _ = DetRng::from_seed([0u8; 32], 0);
    }

    #[test]
    fn sparse_set_o1_clear_and_worker_scratch_work() {
        let mut scratch = WorkerScratch::new(1024);
        assert!(scratch.cov_edges.insert(42));
        assert!(!scratch.cov_edges.insert(42));
        assert!(scratch.cov_edges.insert(9999)); // auto-grows safely
        assert!(scratch.cov_edges.contains(42));
        assert!(scratch.cov_edges.contains(9999));
        assert_eq!(scratch.cov_edges.len(), 2);

        scratch.reset_for_branch();
        assert!(scratch.cov_edges.is_empty());
        assert!(!scratch.cov_edges.contains(42));
        assert!(!scratch.cov_edges.contains(9999));
        assert!(scratch.cov_edges.insert(42));
    }

    #[test]
    fn apollo_survival_ladder_and_memory_parachute_flush_zero_alloc_repro() {
        let mut ladder = SurvivalLadder::new(Some(1_000_000));
        let flag = AtomicBool::new(false);
        assert_eq!(
            ladder.evaluate(500_000, Some(&flag)),
            SurvivalTier::Tier0Green
        );
        assert_eq!(
            ladder.evaluate(750_000, Some(&flag)),
            SurvivalTier::Tier1Yellow
        );
        assert_eq!(
            ladder.evaluate(850_000, Some(&flag)),
            SurvivalTier::Tier2Orange
        );
        assert_eq!(ladder.bailout_1202_count(), 1);
        assert_eq!(
            ladder.evaluate(950_000, Some(&flag)),
            SurvivalTier::Tier3Red
        );
        flag.store(true, Ordering::Release);
        assert_eq!(ladder.evaluate(100, Some(&flag)), SurvivalTier::Tier3Red);

        let tmp_path = std::env::temp_dir().join(format!(
            "detwasm_parachute_test_{}.detrepro",
            std::process::id()
        ));
        let file = File::create(&tmp_path).expect("create temp parachute file");
        let mut parachute = MemoryParachute::new(DEFAULT_PARACHUTE_RESERVE_BYTES, Some(file));
        assert!(parachute.is_armed());
        let cap_before = parachute.format_buf.capacity();

        let entries: Vec<TraceEntryV2> = (1..=32u64)
            .map(|i| {
                TraceEntryV2::new(
                    i,
                    i - 1,
                    i * 1_000_000,
                    0,
                    (i % 3) as u32,
                    100,
                    1,
                    0,
                    0,
                    [0u8; 16],
                )
            })
            .collect();
        let json = parachute
            .trigger_and_flush(&EmergencyReproInput {
                seed: 777,
                steps_executed: 32,
                sim_time_ns: 32_000_000,
                branch_hash: 0x1234,
                reason: "memory_limit_exceeded",
                recent_trace: &entries,
            })
            .expect("parachute flush")
            .to_string();
        assert!(!parachute.is_armed());
        assert!(parachute.is_deployed());
        // Capacity must NEVER have grown (proving zero reallocation during emergency flush).
        assert_eq!(parachute.format_buf.capacity(), cap_before);
        assert!(json.starts_with(
            "{\"schema_version\":2,\"emergency_parachute\":true,\"reason\":\"memory_limit_exceeded\",\"seed\":777,"
        ));
        assert!(json.ends_with("]}\n"));
        assert_eq!(json.matches("\"seq\":").count(), 32);

        let disk_text = std::fs::read_to_string(&tmp_path).expect("read flushed file");
        assert_eq!(disk_text, json);
        let _ = std::fs::remove_file(&tmp_path);
    }

    #[test]
    fn exact_i128_affine_clock_monotonic_and_backward_ntp_jump() {
        let mut clk = NodeClockState::new(NodeClockConfig {
            offset_ns: 5_000_000,
            drift_ppm: 1_000, // +0.1% fast
            realtime_jump_ns: 0,
            realtime_drift_ppm: None,
        });
        let m1 = clk.read_monotonic_ns(SimTimeNs(1_000_000_000));
        assert_eq!(m1, 1_006_000_000);
        // Even if offset/jump moves backward, MONOTONIC clamps while REALTIME jumps backward.
        clk.config.realtime_jump_ns = -500_000_000;
        let r1 = clk.read_realtime_ns(SimTimeNs(1_000_000_000));
        assert_eq!(r1, 506_000_000);
        clk.config.offset_ns = -50_000_000;
        let m2 = clk.read_monotonic_ns(SimTimeNs(1_000_000_000));
        assert_eq!(m2, m1, "CLOCK_MONOTONIC must never regress");
    }

    #[test]
    fn net_frame_arena_supports_64kib_and_rejects_oversized() {
        let mut arena = NetFrameArena::with_capacity(MAX_NET_FRAME_BYTES);
        let payload = vec![0x5Au8; MAX_NET_FRAME_BYTES];
        let h = arena.push(&payload).expect("64 KiB frame fits");
        assert_eq!(h.offset, 0);
        let packed = h.pack_u64();
        assert_ne!(packed, 0, "offset 0 must never collide with empty sentinel");
        assert_eq!(NetFrameRef::unpack_u64(packed), Some(h));
        assert_eq!(NetFrameRef::unpack_u64(0), None);
        assert_eq!(arena.get(h).unwrap().len(), MAX_NET_FRAME_BYTES);
        assert!(arena.push(&vec![0u8; MAX_NET_FRAME_BYTES + 1]).is_none());
        arena.clear();
        assert_eq!(arena.len_bytes(), 0);

        let mut capped = NetFrameArena::with_capacity_and_max(64, 64);
        assert!(capped.push(&[1u8; 40]).is_some());
        assert!(
            capped.push(&[2u8; 40]).is_none(),
            "bounded cap must reject growth past max_bytes"
        );
    }

    #[test]
    fn sparse_set_caps_huge_guest_edge_ids_without_oom() {
        let mut set = SparseSetU32::with_universe(64);
        assert!(set.insert(0x4000_0000));
        assert!(set.contains(0x4000_0000));
        assert!(set.insert(u32::MAX));
        assert!(set.contains(u32::MAX));
        assert!(set.sparse.len() <= MAX_SPARSE_UNIVERSE);
    }

    #[test]
    fn radix_wheel_window_requeue_preserves_exact_order_without_full_rebase() {
        let mut wheel = RadixTimingWheel::new();
        for i in 0..500u64 {
            wheel.push(ScheduledEvent {
                deliver_at: SimTimeNs(1_000 + i * 10),
                seq_id: SeqId(i),
                target: NodeId((i % 3) as u32),
                target_incarnation: None,
                kind: EventKind::Tick,
            });
        }
        // Pop a window of 5 events, keep #3, push back #0,#1,#2,#4 (which are < cur_time).
        let mut win = Vec::new();
        for _ in 0..5 {
            win.push(wheel.pop().unwrap());
        }
        let chosen = win.remove(3);
        assert_eq!(chosen.seq_id, SeqId(3));
        for ev in win {
            wheel.push(ev);
        }
        // Next pops must return 0, 1, 2, 4, 5, ... in exact canonical order.
        let mut prev: Option<ScheduledEvent> = None;
        let mut count = 0usize;
        while let Some(ev) = wheel.pop() {
            if let Some(p) = prev {
                assert!(ev > p, "out of order pop: {ev:?} <= {p:?}");
            }
            prev = Some(ev);
            count += 1;
        }
        assert_eq!(count, 499);
    }

    #[test]
    fn radix_timing_wheel_cascade_reuses_bucket_capacity() {
        let mut wheel = RadixTimingWheel::new();
        // Push events into a higher-level bucket (t = 10_000..10_016) so a cascade is required.
        for i in 0..16u64 {
            wheel.push(ScheduledEvent {
                deliver_at: SimTimeNs(10_000 + i),
                seq_id: SeqId(i + 1),
                target: NodeId(0),
                target_incarnation: None,
                kind: EventKind::Tick,
            });
        }
        let (lvl, bkt) = wheel.level_and_bucket(10_000);
        assert!(lvl >= 1, "expected higher-level bucket before cascade");
        let bidx = RadixTimingWheel::bucket_idx(lvl, bkt);
        let cap_before = wheel.buckets[bidx].capacity();
        assert!(cap_before >= 16);

        let first = wheel.pop().unwrap();
        assert_eq!(first.deliver_at.0, 10_000);
        assert!(
            wheel.buckets[bidx].is_empty(),
            "cascaded bucket should be drained"
        );
        assert_eq!(
            wheel.buckets[bidx].capacity(),
            cap_before,
            "cascade must retain bucket Vec capacity instead of deallocating"
        );
    }

    #[test]
    fn decoupled_realtime_drift_ppm_independent_of_monotonic() {
        let mut clk = NodeClockState::new(NodeClockConfig {
            offset_ns: 0,
            drift_ppm: 10_000, // +1% monotonic
            realtime_jump_ns: 0,
            realtime_drift_ppm: Some(-50_000), // -5% realtime
        });
        let mono = clk.read_monotonic_ns(SimTimeNs(1_000_000_000));
        let real = clk.read_realtime_ns(SimTimeNs(1_000_000_000));
        assert_eq!(mono, 1_010_000_000);
        assert_eq!(real, 950_000_000);

        // When realtime_drift_ppm is None, realtime inherits drift_ppm.
        let inherited = NodeClockState::new(NodeClockConfig {
            offset_ns: 0,
            drift_ppm: 10_000,
            realtime_jump_ns: 0,
            realtime_drift_ppm: None,
        });
        assert_eq!(
            inherited.read_realtime_ns(SimTimeNs(1_000_000_000)),
            1_010_000_000
        );
    }
}
