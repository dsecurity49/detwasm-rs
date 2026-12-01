#![deny(clippy::disallowed_types)]

use bytemuck::{Pod, Zeroable};
use rand_chacha::ChaCha8Rng;
use rand_core::{RngCore, SeedableRng};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Deterministic 64-bit root simulation seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Seed64(pub u64);

impl Seed64 {
    fn derive_stream(&self, domain: &[u8], a: u64, b: u64) -> DetRng {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"detwasm-rng-v1:");
        hasher.update(domain);
        hasher.update(&self.0.to_le_bytes());
        hasher.update(&a.to_le_bytes());
        hasher.update(&b.to_le_bytes());
        let key = *hasher.finalize().as_bytes();
        DetRng::from_seed(key, a ^ (b.rotate_left(32)))
    }

    pub fn derive_node_rng(&self, node: NodeId, incarnation: IncarnationId) -> DetRng {
        self.derive_stream(b"node", u64::from(node.0), incarnation.0)
    }

    pub fn derive_net_rng(&self) -> DetRng {
        self.derive_stream(b"net", 0, 0)
    }

    pub fn derive_disk_rng(&self, node: NodeId) -> DetRng {
        self.derive_stream(b"disk", u64::from(node.0), 0)
    }

    pub fn derive_fault_rng(&self) -> DetRng {
        self.derive_stream(b"fault", 0, 0)
    }
}

/// Dense, deterministic node identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeId(pub u32);

/// Monotonic per-node restart incarnation for fencing stale events.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct IncarnationId(pub u64);

impl IncarnationId {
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
    pub const ZERO: Self = Self(0);

    pub fn from_ms(ms: u64) -> Self {
        Self(ms.saturating_mul(1_000_000))
    }

    pub fn as_ms(self) -> u64 {
        self.0 / 1_000_000
    }

    pub fn checked_add(self, delta_ns: u64) -> Option<Self> {
        self.0.checked_add(delta_ns).map(Self)
    }

    pub fn saturating_add(self, delta_ns: u64) -> Self {
        Self(self.0.saturating_add(delta_ns))
    }
}

/// Strictly monotonic global event sequence identifier.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct SeqId(pub u64);

/// 256-bit BLAKE3 digest for canonical pages, subtrees, and cluster states.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PageHash(pub [u8; 32]);

impl PageHash {
    pub const ZERO: Self = Self([0u8; 32]);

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

/// Identifier for a saved cluster snapshot in `SnapshotStore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SnapshotId(pub u64);

/// Fixed 80-byte, cache-aligned binary trace entry for `.dettrace` ledgers.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct TraceEntry {
    pub sim_time_ns: u64,
    pub seq_id: u64,
    pub node_id: u16,
    pub event_kind: u16,
    pub flags: u32,
    pub payload_ref: u64,
    pub payload_hash: [u8; 16],
    pub state_merkle_root: [u8; 32],
}

const _: () = assert!(std::mem::size_of::<TraceEntry>() == 80);

/// Event kind discriminants stored in `TraceEntry::event_kind`.
pub mod trace_kind {
    pub const TICK: u16 = 1;
    pub const DELIVER_MSG: u16 = 2;
    pub const CLIENT_WRITE: u16 = 3;
    pub const PARTITION_ON: u16 = 4;
    pub const PARTITION_OFF: u16 = 5;
    pub const NODE_CRASH: u16 = 6;
    pub const NODE_RESTART: u16 = 7;
    pub const COMMIT: u16 = 8;
    pub const VIOLATION: u16 = 9;
    pub const STALE_DROPPED: u16 = 0xFF;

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

/// Explicit serializable PRNG state for bit-exact snapshot/restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetRngState {
    pub seed: [u8; 32],
    pub stream: u64,
    pub word_pos: u128,
}

/// Deterministic, snapshot-safe PRNG backed by ChaCha8.
#[derive(Debug, Clone)]
pub struct DetRng {
    inner: ChaCha8Rng,
}

impl DetRng {
    pub fn from_seed(seed: [u8; 32], stream: u64) -> Self {
        let mut inner = ChaCha8Rng::from_seed(seed);
        inner.set_stream(stream);
        Self { inner }
    }

    pub fn snapshot(&self) -> DetRngState {
        DetRngState {
            seed: self.inner.get_seed(),
            stream: self.inner.get_stream(),
            word_pos: self.inner.get_word_pos(),
        }
    }

    pub fn restore(state: &DetRngState) -> Self {
        let mut inner = ChaCha8Rng::from_seed(state.seed);
        inner.set_stream(state.stream);
        inner.set_word_pos(state.word_pos);
        Self { inner }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.inner.next_u64()
    }

    pub fn next_u32(&mut self) -> u32 {
        self.inner.next_u32()
    }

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

    pub fn chance_ppm(&mut self, ppm: u32) -> bool {
        if ppm == 0 {
            return false;
        }
        if ppm >= 1_000_000 {
            return true;
        }
        (self.next_u64() % 1_000_000) < u64::from(ppm)
    }

    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.inner.fill_bytes(dest);
    }
}

/// Canonical serializable Wasm scalar value (bit-exact for floats).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DetVal {
    I32(i32),
    I64(i64),
    F32Bits(u32),
    F64Bits(u64),
    V128Bits(u128),
}

/// Deterministic instruction-level fuel budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuelBudget {
    pub quantum: u64,
    pub remaining: u64,
    pub consumed_total: u64,
}

impl FuelBudget {
    pub fn new(quantum: u64) -> Self {
        Self {
            quantum,
            remaining: quantum,
            consumed_total: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrapReason {
    OutOfFuel,
    UnreachableCode,
    MemoryOutOfBounds,
    StackOverflow,
    IntegerDivisionByZero,
    IntegerOverflow,
    IndirectCallTypeMismatch,
    HostError(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CrashReason {
    InjectedPowerLoss,
    FatalTrap,
    ExplicitShutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StepOutcome {
    Completed {
        consumed_fuel: u64,
    },
    FuelExhausted {
        consumed_fuel: u64,
    },
    Trapped {
        reason: TrapReason,
        consumed_fuel: u64,
    },
}

#[derive(Debug, Error)]
pub enum DetError {
    #[error("snapshot error: {0}")]
    Snapshot(String),
    #[error("runtime error: {0}")]
    Runtime(String),
    #[error("simulation error: {0}")]
    Simulation(String),
    #[error("instrumentation error: {0}")]
    Instrument(String),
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
    fn keyed_streams_are_independent() {
        let seed = Seed64(42);
        let mut n0 = seed.derive_node_rng(NodeId(0), IncarnationId(0));
        let mut n1 = seed.derive_node_rng(NodeId(1), IncarnationId(0));
        let mut flt = seed.derive_fault_rng();
        let a = n0.next_u64();
        let b = n1.next_u64();
        let c = flt.next_u64();
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(b, c);
    }

    #[test]
    fn trace_entry_is_80_bytes() {
        assert_eq!(std::mem::size_of::<TraceEntry>(), 80);
    }
}
