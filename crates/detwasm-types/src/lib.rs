#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Shared deterministic primitive types for the `detwasm-rs` workspace.
//!
//! This crate has zero runtime or Wasmtime dependencies so that every layer
//! (`detwasm-snap`, `detwasm-sim`, `detwasm-verify`, `detwasm-runtime`, and
//! `detwasm-cli`) shares identical, bit-exact definitions for:
//! - Domain-separated ChaCha8 PRNG streams ([`Seed64`], [`DetRng`], [`DetRngState`])
//! - Logical simulation time and fencing identifiers ([`SimTimeNs`], [`NodeId`], [`IncarnationId`], [`SeqId`])
//! - Content-addressed 256-bit BLAKE3 state digests ([`PageHash`], [`SnapshotId`])
//! - Fixed 80-byte binary `.dettrace` ledger records ([`TraceEntry`], [`trace_kind`])
//! - Canonical Wasm scalar values, fuel budgets, and trap/crash outcomes.

use bytemuck::{Pod, Zeroable};
use rand_chacha::ChaCha8Rng;
use rand_core::{RngCore, SeedableRng};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Deterministic 64-bit root simulation seed.
///
/// All PRNG streams across nodes, network delivery, disk faults, and fault
/// injection are derived from this root via BLAKE3 domain separation so that
/// changing a node's internal draws never perturbs network or fault timing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Seed64(pub u64);

impl Seed64 {
    /// Derives a domain-separated [`DetRng`] using BLAKE3 over `(domain, seed, a, b)`.
    fn derive_stream(&self, domain: &[u8], a: u64, b: u64) -> DetRng {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"detwasm-rng-v1:");
        hasher.update(domain);
        hasher.update(&self.0.to_le_bytes());
        hasher.update(&a.to_le_bytes());
        hasher.update(&b.to_le_bytes());
        let key = *hasher.finalize().as_bytes();
        // Mix both coordinates into the ChaCha8 stream selector as defense-in-depth.
        DetRng::from_seed(key, a ^ (b.rotate_left(32)))
    }

    /// Derives the isolated PRNG stream for a specific `(node, incarnation)` pair.
    pub fn derive_node_rng(&self, node: NodeId, incarnation: IncarnationId) -> DetRng {
        self.derive_stream(b"node", u64::from(node.0), incarnation.0)
    }

    /// Derives the PRNG stream governing network latency, reordering, and packet drops.
    pub fn derive_net_rng(&self) -> DetRng {
        self.derive_stream(b"net", 0, 0)
    }

    /// Derives the per-node PRNG stream for virtual disk/filesystem fault injection.
    pub fn derive_disk_rng(&self, node: NodeId) -> DetRng {
        self.derive_stream(b"disk", u64::from(node.0), 0)
    }

    /// Derives the global PRNG stream for cluster-wide fault injection (crashes, partitions).
    pub fn derive_fault_rng(&self) -> DetRng {
        self.derive_stream(b"fault", 0, 0)
    }
}

/// Dense, zero-based deterministic node identifier within a simulated cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeId(pub u32);

/// Monotonic per-node restart incarnation used to fence stale in-flight timers and events.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct IncarnationId(pub u64);

impl IncarnationId {
    /// Returns the next incarnation value, panicking on `u64::MAX` overflow.
    pub fn next(self) -> Self {
        Self(self.0.checked_add(1).expect("incarnation overflow"))
    }
}

/// Logical monotonic simulation timestamp in nanoseconds.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct SimTimeNs(pub u64);

impl SimTimeNs {
    /// Epoch zero (`0 ns`).
    pub const ZERO: Self = Self(0);

    /// Converts whole milliseconds to nanoseconds, saturating on overflow.
    pub fn from_ms(ms: u64) -> Self {
        Self(ms.saturating_mul(1_000_000))
    }

    /// Returns whole elapsed milliseconds (truncating sub-millisecond nanoseconds).
    pub fn as_ms(self) -> u64 {
        self.0 / 1_000_000
    }

    /// Checked nanosecond addition returning `None` on overflow.
    pub fn checked_add(self, delta_ns: u64) -> Option<Self> {
        self.0.checked_add(delta_ns).map(Self)
    }

    /// Saturating nanosecond addition clamping at `u64::MAX`.
    pub fn saturating_add(self, delta_ns: u64) -> Self {
        Self(self.0.saturating_add(delta_ns))
    }
}

/// Strictly monotonic global event sequence identifier for total-order tie-breaking.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct SeqId(pub u64);

/// 256-bit BLAKE3 digest for canonical 4 KiB pages, Merkle subtrees, and cluster states.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PageHash(pub [u8; 32]);

impl PageHash {
    /// All-zero sentinel digest.
    pub const ZERO: Self = Self([0u8; 32]);

    /// Formats all 32 bytes as a 64-character lowercase hexadecimal string.
    pub fn to_hex(self) -> String {
        let mut s = String::with_capacity(64);
        for b in self.0 {
            use std::fmt::Write;
            let _ = write!(&mut s, "{b:02x}");
        }
        s
    }
}

impl std::fmt::Debug for PageHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PageHash({}..)", &self.to_hex()[..12])
    }
}

/// Opaque monotonic identifier for a saved cluster snapshot in `SnapshotStore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SnapshotId(pub u64);

/// Fixed 80-byte, cache-aligned binary trace entry written to `.dettrace` ledgers.
///
/// Layout is `#[repr(C)]` and `Pod`/`Zeroable` so entries can be streamed to
/// disk without allocation or serialization overhead and compared byte-for-byte
/// across replay runs.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct TraceEntry {
    /// Logical simulation timestamp when the event fired.
    pub sim_time_ns: u64,
    /// Strictly monotonic global event sequence number.
    pub seq_id: u64,
    /// Target node index (or `u16::MAX` for cluster-wide events).
    pub node_id: u16,
    /// Discriminant from [`trace_kind`].
    pub event_kind: u16,
    /// Event-specific bitflags (e.g., partition direction or fault bitmask).
    pub flags: u32,
    /// Optional byte offset into the zstd payload sidecar (`0` when unused).
    pub payload_ref: u64,
    /// Truncated 128-bit BLAKE3 hash of the event payload.
    pub payload_hash: [u8; 16],
    /// 256-bit BLAKE3 Merkle root of cluster state immediately after the event.
    pub state_merkle_root: [u8; 32],
}

// Compile-time ABI guard: `.dettrace` readers assume 80-byte fixed-stride records.
const _: () = assert!(std::mem::size_of::<TraceEntry>() == 80);

/// Event kind discriminants stored in [`TraceEntry::event_kind`].
pub mod trace_kind {
    /// Periodic actor timer tick.
    pub const TICK: u16 = 1;
    /// Delivery of an inter-node message.
    pub const DELIVER_MSG: u16 = 2;
    /// External client write command.
    pub const CLIENT_WRITE: u16 = 3;
    /// Network partition activated between two nodes or groups.
    pub const PARTITION_ON: u16 = 4;
    /// Network partition healed.
    pub const PARTITION_OFF: u16 = 5;
    /// Injected node crash (power loss or fatal trap).
    pub const NODE_CRASH: u16 = 6;
    /// Node reboot with incremented incarnation.
    pub const NODE_RESTART: u16 = 7;
    /// Protocol commit logged by an actor.
    pub const COMMIT: u16 = 8;
    /// Invariant or safety oracle violation detected.
    pub const VIOLATION: u16 = 9;
    /// Stale event fenced and dropped due to incarnation mismatch.
    pub const STALE_DROPPED: u16 = 0xFF;

    /// Returns a stable human-readable label for a [`crate::TraceEntry::event_kind`] value.
    pub fn name(kind: u16) -> &'static str {
        match kind {
            TICK => "Tick",
            DELIVER_MSG => "DeliverMsg",
            CLIENT_WRITE => "ClientWrite",
            PARTITION_ON => "PartitionOn",
            PARTITION_OFF => "PartitionOff",
            NODE_CRASH => "NodeCrash",
            NODE_RESTART => "NodeRestart",
            COMMIT => "Commit",
            VIOLATION => "Violation",
            STALE_DROPPED => "StaleDropped",
            _ => "Unknown",
        }
    }
}

/// Explicit serializable PRNG state for bit-exact snapshot and restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetRngState {
    /// 256-bit ChaCha8 key.
    pub seed: [u8; 32],
    /// 64-bit ChaCha8 stream selector.
    pub stream: u64,
    /// 128-bit ChaCha8 word position within the stream.
    pub word_pos: u128,
}

/// Deterministic, snapshot-safe PRNG backed by ChaCha8.
///
/// Wraps [`ChaCha8Rng`] so every simulation subsystem can capture and restore
/// exact generator cursor position without depending on platform RNGs.
#[derive(Debug, Clone)]
pub struct DetRng {
    inner: ChaCha8Rng,
}

impl DetRng {
    /// Creates a new generator from a 32-byte seed and 64-bit stream ID.
    pub fn from_seed(seed: [u8; 32], stream: u64) -> Self {
        let mut inner = ChaCha8Rng::from_seed(seed);
        inner.set_stream(stream);
        Self { inner }
    }

    /// Captures the exact internal state so the stream can be rewound later.
    pub fn snapshot(&self) -> DetRngState {
        DetRngState {
            seed: self.inner.get_seed(),
            stream: self.inner.get_stream(),
            word_pos: self.inner.get_word_pos(),
        }
    }

    /// Reconstructs a generator at the exact word position saved in `state`.
    pub fn restore(state: &DetRngState) -> Self {
        let mut inner = ChaCha8Rng::from_seed(state.seed);
        inner.set_stream(state.stream);
        inner.set_word_pos(state.word_pos);
        Self { inner }
    }

    /// Draws the next 64-bit unsigned integer.
    pub fn next_u64(&mut self) -> u64 {
        self.inner.next_u64()
    }

    /// Draws the next 32-bit unsigned integer.
    pub fn next_u32(&mut self) -> u32 {
        self.inner.next_u32()
    }

    /// Draws an integer in the inclusive range `[min, max]`.
    ///
    /// If `min >= max`, returns `min` without consuming entropy.
    pub fn gen_range_u64(&mut self, min: u64, max: u64) -> u64 {
        if min >= max {
            return min;
        }
        if min == 0 && max == u64::MAX {
            return self.next_u64();
        }
        let span = (max - min) + 1;
        min + (self.next_u64() % span)
    }

    /// Returns `true` with probability `ppm / 1_000_000` (parts per million).
    ///
    /// `0` always returns `false` and values `>= 1_000_000` always return `true`
    /// without advancing the PRNG.
    pub fn chance_ppm(&mut self, ppm: u32) -> bool {
        if ppm == 0 {
            return false;
        }
        if ppm >= 1_000_000 {
            return true;
        }
        (self.next_u64() % 1_000_000) < u64::from(ppm)
    }

    /// Fills `dest` with deterministic pseudorandom bytes.
    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.inner.fill_bytes(dest);
    }
}

/// Canonical serializable Wasm scalar value.
///
/// Floating-point and SIMD values are stored as raw bit patterns (`u32`, `u64`,
/// `u128`) so quiet/signaling NaN payloads survive snapshot hashing and
/// serialization bit-for-bit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DetVal {
    /// 32-bit signed/unsigned Wasm integer.
    I32(i32),
    /// 64-bit signed/unsigned Wasm integer.
    I64(i64),
    /// Raw IEEE-754 `f32` bit representation.
    F32Bits(u32),
    /// Raw IEEE-754 `f64` bit representation.
    F64Bits(u64),
    /// Raw 128-bit Wasm SIMD (`v128`) bit representation.
    V128Bits(u128),
}

/// Deterministic instruction-level fuel budget for a single actor step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuelBudget {
    /// Fuel granted per scheduling quantum.
    pub quantum: u64,
    /// Fuel remaining in the current quantum.
    pub remaining: u64,
    /// Cumulative fuel consumed across all quanta.
    pub consumed_total: u64,
}

impl FuelBudget {
    /// Initializes a fresh budget with `remaining == quantum` and `consumed_total == 0`.
    pub fn new(quantum: u64) -> Self {
        Self {
            quantum,
            remaining: quantum,
            consumed_total: 0,
        }
    }
}

/// Categorized WebAssembly execution trap reported by the deterministic runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrapReason {
    /// Guest exhausted its fuel quantum.
    OutOfFuel,
    /// Guest executed an `unreachable` instruction.
    UnreachableCode,
    /// Linear memory load/store exceeded bounds.
    MemoryOutOfBounds,
    /// Call stack exceeded deterministic depth limit.
    StackOverflow,
    /// Integer division or remainder by zero.
    IntegerDivisionByZero,
    /// Signed integer division or truncation overflow.
    IntegerOverflow,
    /// `call_indirect` target signature mismatch.
    IndirectCallTypeMismatch,
    /// Host import rejected the call with an error message.
    HostError(String),
}

/// Cause of a simulated node crash recorded by the cluster scheduler.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CrashReason {
    /// Fault injector simulated sudden power loss (drops unsynced VFS writes).
    InjectedPowerLoss,
    /// Guest trapped fatally inside a step.
    FatalTrap,
    /// Graceful host-initiated shutdown.
    ExplicitShutdown,
}

/// Result of executing one deterministic Wasm guest step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StepOutcome {
    /// Guest returned normally before exhausting fuel.
    Completed {
        /// Fuel consumed during the step.
        consumed_fuel: u64,
    },
    /// Guest hit its fuel quantum limit and was preempted.
    FuelExhausted {
        /// Fuel consumed prior to preemption.
        consumed_fuel: u64,
    },
    /// Guest terminated with a Wasm or host trap.
    Trapped {
        /// Specific trap classification.
        reason: TrapReason,
        /// Fuel consumed prior to the trap.
        consumed_fuel: u64,
    },
}

/// Unified error type returned across `detwasm-*` crates.
#[derive(Debug, Error)]
pub enum DetError {
    /// Snapshot capture, restore, or `mprotect` memory tracking failure.
    #[error("snapshot error: {0}")]
    Snapshot(String),
    /// Wasmtime engine, linker, or guest instantiation failure.
    #[error("runtime error: {0}")]
    Runtime(String),
    /// Cluster simulation scheduling or topology configuration failure.
    #[error("simulation error: {0}")]
    Simulation(String),
    /// Wasm bytecode instrumentation or validation failure.
    #[error("instrumentation error: {0}")]
    Instrument(String),
    /// Underlying filesystem or stream I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rng_snapshot_restore_is_bit_exact() {
        let seed = Seed64(0xDEAD_BEEF_CAFE_BABE);
        let mut r1 = seed.derive_node_rng(NodeId(2), IncarnationId(1));
        for _ in 0..17 {
            let _ = r1.next_u64();
        }
        let snap = r1.snapshot();
        let mut r2 = DetRng::restore(&snap);
        for _ in 0..100 {
            assert_eq!(r1.next_u64(), r2.next_u64());
        }
    }

    #[test]
    fn rng_snapshot_restore_after_mixed_draws() {
        let seed = Seed64(999);
        let mut r1 = seed.derive_net_rng();
        let _ = r1.next_u32();
        let mut buf1 = [0u8; 37];
        r1.fill_bytes(&mut buf1);

        let snap = r1.snapshot();
        let mut r2 = DetRng::restore(&snap);

        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        r1.fill_bytes(&mut a);
        r2.fill_bytes(&mut b);
        assert_eq!(a, b);
        assert_eq!(r1.next_u32(), r2.next_u32());
    }

    #[test]
    fn rng_gen_range_u64_bounds_and_edge_cases() {
        let mut rng = Seed64(7).derive_fault_rng();
        // Degenerate ranges must return `min` without advancing state.
        let before = rng.snapshot();
        assert_eq!(rng.gen_range_u64(5, 5), 5);
        assert_eq!(rng.gen_range_u64(10, 3), 10);
        assert_eq!(rng.snapshot(), before);

        // Full u64 span must not overflow `(max - min) + 1`.
        let _ = rng.gen_range_u64(0, u64::MAX);

        // Inclusive range must stay within [10, 20] and hit multiple values.
        let mut seen_min = false;
        let mut seen_max = false;
        for _ in 0..500 {
            let v = rng.gen_range_u64(10, 20);
            assert!((10..=20).contains(&v));
            if v == 10 {
                seen_min = true;
            }
            if v == 20 {
                seen_max = true;
            }
        }
        assert!(seen_min && seen_max);
    }

    #[test]
    fn rng_chance_ppm_boundaries_and_distribution() {
        let mut rng = Seed64(1234).derive_fault_rng();
        let before = rng.snapshot();
        assert!(!rng.chance_ppm(0));
        assert!(rng.chance_ppm(1_000_000));
        assert!(rng.chance_ppm(u32::MAX));
        assert_eq!(rng.snapshot(), before);

        let hits = (0..10_000).filter(|_| rng.chance_ppm(500_000)).count();
        assert!((4_700..=5_300).contains(&hits), "unexpected hits: {hits}");
    }

    #[test]
    fn keyed_streams_are_independent() {
        let seed = Seed64(42);
        let mut n0 = seed.derive_node_rng(NodeId(0), IncarnationId(0));
        let mut n0_inc1 = seed.derive_node_rng(NodeId(0), IncarnationId(1));
        let mut n1 = seed.derive_node_rng(NodeId(1), IncarnationId(0));
        let mut net = seed.derive_net_rng();
        let mut disk = seed.derive_disk_rng(NodeId(0));
        let mut flt = seed.derive_fault_rng();

        let vals = [
            n0.next_u64(),
            n0_inc1.next_u64(),
            n1.next_u64(),
            net.next_u64(),
            disk.next_u64(),
            flt.next_u64(),
        ];
        for i in 0..vals.len() {
            for j in (i + 1)..vals.len() {
                assert_ne!(vals[i], vals[j], "collision between stream {i} and {j}");
            }
        }
    }

    #[test]
    fn sim_time_ns_conversions_and_arithmetic() {
        assert_eq!(SimTimeNs::ZERO.0, 0);
        assert_eq!(SimTimeNs::from_ms(25).0, 25_000_000);
        assert_eq!(SimTimeNs(25_999_999).as_ms(), 25);
        assert_eq!(SimTimeNs::from_ms(u64::MAX).0, u64::MAX);

        assert_eq!(SimTimeNs(10).checked_add(5), Some(SimTimeNs(15)));
        assert_eq!(SimTimeNs(u64::MAX).checked_add(1), None);
        assert_eq!(
            SimTimeNs(u64::MAX - 2).saturating_add(10),
            SimTimeNs(u64::MAX)
        );
    }

    #[test]
    fn incarnation_id_increments_monotonically() {
        let inc = IncarnationId::default();
        assert_eq!(inc.0, 0);
        assert_eq!(inc.next(), IncarnationId(1));
        assert_eq!(inc.next().next(), IncarnationId(2));
    }

    #[test]
    fn page_hash_hex_and_debug_format() {
        assert_eq!(PageHash::ZERO.to_hex(), "0".repeat(64));
        let mut bytes = [0u8; 32];
        bytes[0] = 0xab;
        bytes[31] = 0x0f;
        let h = PageHash(bytes);
        let hex = h.to_hex();
        assert_eq!(hex.len(), 64);
        assert!(hex.starts_with("ab"));
        assert!(hex.ends_with("0f"));
        let dbg = format!("{h:?}");
        assert!(dbg.starts_with("PageHash(ab"));
        assert!(dbg.ends_with("..)"));
    }

    #[test]
    fn trace_entry_is_80_bytes_and_pod_roundtrips() {
        assert_eq!(std::mem::size_of::<TraceEntry>(), 80);
        let entry = TraceEntry {
            sim_time_ns: 123_456,
            seq_id: 7,
            node_id: 2,
            event_kind: trace_kind::COMMIT,
            flags: 0x0001_0002,
            payload_ref: 4096,
            payload_hash: [0x11; 16],
            state_merkle_root: [0x22; 32],
        };
        let raw = bytemuck::bytes_of(&entry);
        assert_eq!(raw.len(), 80);
        let decoded: &TraceEntry = bytemuck::from_bytes(raw);
        assert_eq!(*decoded, entry);
    }

    #[test]
    fn trace_kind_names_cover_all_known_and_unknown_variants() {
        let known = [
            (trace_kind::TICK, "Tick"),
            (trace_kind::DELIVER_MSG, "DeliverMsg"),
            (trace_kind::CLIENT_WRITE, "ClientWrite"),
            (trace_kind::PARTITION_ON, "PartitionOn"),
            (trace_kind::PARTITION_OFF, "PartitionOff"),
            (trace_kind::NODE_CRASH, "NodeCrash"),
            (trace_kind::NODE_RESTART, "NodeRestart"),
            (trace_kind::COMMIT, "Commit"),
            (trace_kind::VIOLATION, "Violation"),
            (trace_kind::STALE_DROPPED, "StaleDropped"),
        ];
        for (code, expected) in known {
            assert_eq!(trace_kind::name(code), expected);
        }
        assert_eq!(trace_kind::name(0), "Unknown");
        assert_eq!(trace_kind::name(999), "Unknown");
    }

    #[test]
    fn fuel_budget_and_det_val_preserve_exact_bits() {
        let fb = FuelBudget::new(100_000);
        assert_eq!(fb.quantum, 100_000);
        assert_eq!(fb.remaining, 100_000);
        assert_eq!(fb.consumed_total, 0);

        // Signaling NaN bit pattern must survive equality untouched.
        let snan = DetVal::F64Bits(0x7ff0_0000_0000_0001);
        let qnan = DetVal::F64Bits(0x7ff8_0000_0000_0000);
        assert_ne!(snan, qnan);
        let v128 = DetVal::V128Bits(u128::MAX - 5);
        assert_eq!(v128, DetVal::V128Bits(u128::MAX - 5));
    }

    #[test]
    fn det_error_formats_all_variants() {
        assert!(
            DetError::Snapshot("cow".into())
                .to_string()
                .contains("snapshot error")
        );
        assert!(
            DetError::Runtime("trap".into())
                .to_string()
                .contains("runtime error")
        );
        assert!(
            DetError::Simulation("topo".into())
                .to_string()
                .contains("simulation error")
        );
        assert!(
            DetError::Instrument("sec".into())
                .to_string()
                .contains("instrumentation error")
        );
        let io_err: DetError = std::io::Error::new(std::io::ErrorKind::NotFound, "missing").into();
        assert!(io_err.to_string().contains("io error"));
    }
}
