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
    /// Derives a domain-separated [`DetRng`] using BLAKE3 over `(domain, seed, a, b)` with explicit [`RngVersion`].
    fn derive_stream_versioned(
        &self,
        domain: &[u8],
        a: u64,
        b: u64,
        version: RngVersion,
    ) -> DetRng {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"detwasm-rng-v1:");
        hasher.update(domain);
        hasher.update(&self.0.to_le_bytes());
        hasher.update(&a.to_le_bytes());
        hasher.update(&b.to_le_bytes());
        let key = *hasher.finalize().as_bytes();
        // Mix both coordinates into the ChaCha8 stream selector as defense-in-depth.
        let stream = a ^ (b.rotate_left(32));
        match version {
            RngVersion::V1LegacyModulo => DetRng::from_seed_v1(key, stream),
            RngVersion::V2LemireUnbiased => DetRng::from_seed(key, stream),
        }
    }

    /// Derives a domain-separated [`DetRng`] using BLAKE3 over `(domain, seed, a, b)`.
    fn derive_stream(&self, domain: &[u8], a: u64, b: u64) -> DetRng {
        self.derive_stream_versioned(domain, a, b, RngVersion::V2LemireUnbiased)
    }

    /// Derives a length-prefixed, domain-separated [`DetRng`] (`v2`) using keyed BLAKE3.
    ///
    /// Length-prefixing `domain` and `indices` prevents concatenation ambiguity across
    /// arbitrary domain tags and coordinate tuples.
    pub fn derive_stream_v2(&self, domain: &[u8], indices: &[u64]) -> DetRng {
        let seed_key = self.derive_root_key();
        let mut hasher = blake3::Hasher::new_keyed(&seed_key);
        hasher.update(b"detwasm-rng-v2:");
        hasher.update(&(domain.len() as u32).to_le_bytes());
        hasher.update(domain);
        hasher.update(&(indices.len() as u32).to_le_bytes());
        let mut stream_mix = 0u64;
        for (i, &idx) in indices.iter().enumerate() {
            hasher.update(&idx.to_le_bytes());
            stream_mix ^= idx.rotate_left(((i * 17) & 63) as u32);
        }
        let key = *hasher.finalize().as_bytes();
        DetRng::from_seed(key, stream_mix)
    }

    /// Derives a 256-bit root key suitable for [`OrthogonalPrf`] and keyed BLAKE3 hashing.
    pub fn derive_root_key(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"detwasm-root-key-v2:");
        hasher.update(&self.0.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Constructs a stateless [`OrthogonalPrf`] anchored to this root seed.
    pub fn derive_orthogonal_prf(&self) -> OrthogonalPrf {
        OrthogonalPrf::from_seed(*self)
    }

    /// Derives the isolated PRNG stream for a specific `(node, incarnation)` pair.
    pub fn derive_node_rng(&self, node: NodeId, incarnation: IncarnationId) -> DetRng {
        self.derive_stream(b"node", u64::from(node.0), incarnation.0)
    }

    /// Derives the isolated PRNG stream for `(node, incarnation)` with explicit [`RngVersion`].
    pub fn derive_node_rng_versioned(
        &self,
        node: NodeId,
        incarnation: IncarnationId,
        version: RngVersion,
    ) -> DetRng {
        self.derive_stream_versioned(b"node", u64::from(node.0), incarnation.0, version)
    }

    /// Derives the PRNG stream governing network latency, reordering, and packet drops.
    pub fn derive_net_rng(&self) -> DetRng {
        self.derive_stream(b"net", 0, 0)
    }

    /// Derives the network PRNG stream with explicit [`RngVersion`].
    pub fn derive_net_rng_versioned(&self, version: RngVersion) -> DetRng {
        self.derive_stream_versioned(b"net", 0, 0, version)
    }

    /// Derives the per-node PRNG stream for virtual disk/filesystem fault injection.
    pub fn derive_disk_rng(&self, node: NodeId) -> DetRng {
        self.derive_stream(b"disk", u64::from(node.0), 0)
    }

    /// Derives the global PRNG stream for cluster-wide fault injection (crashes, partitions).
    pub fn derive_fault_rng(&self) -> DetRng {
        self.derive_stream(b"fault", 0, 0)
    }

    /// Derives the global fault-injection PRNG stream with explicit [`RngVersion`].
    pub fn derive_fault_rng_versioned(&self, version: RngVersion) -> DetRng {
        self.derive_stream_versioned(b"fault", 0, 0, version)
    }
}

/// Coordinate tuple addressing a single stateless draw from [`OrthogonalPrf`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PrfCoord {
    /// Domain tag separating independent subsystems (network, disk, faults, scheduler).
    pub domain: u8,
    /// Source node ID (or sentinel).
    pub src: u32,
    /// Destination node ID (or sentinel).
    pub dst: u32,
    /// Monotonic per-edge or per-step sequence number.
    pub edge_seq: u64,
    /// Sub-draw discriminator within the same `(domain, src, dst, edge_seq)`.
    pub sub_id: u16,
}

impl PrfCoord {
    /// Creates a new [`PrfCoord`].
    #[inline]
    pub const fn new(domain: u8, src: u32, dst: u32, edge_seq: u64, sub_id: u16) -> Self {
        Self {
            domain,
            src,
            dst,
            edge_seq,
            sub_id,
        }
    }
}

/// Stateless, coordinate-addressed pseudorandom function backed by keyed BLAKE3.
///
/// Unlike a shared stateful PRNG, drawing random values for `(domain, src, dst, edge_seq, sub_id)`
/// never mutates state shared with other links or steps. Removing an unrelated fault during
/// delta-debugging (`ProbDD` / `ddmin`) therefore never perturbs latency, jitter, or drop rolls
/// on unrelated network edges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrthogonalPrf {
    key: [u8; 32],
}

impl OrthogonalPrf {
    /// Creates an [`OrthogonalPrf`] keyed from `seed`.
    pub fn from_seed(seed: Seed64) -> Self {
        Self {
            key: seed.derive_root_key(),
        }
    }

    /// Evaluates a deterministic 64-bit pseudorandom word at `(domain, src, dst, edge_seq, sub_id)`.
    #[inline]
    pub fn draw_u64(&self, domain: u8, src: u32, dst: u32, edge_seq: u64, sub_id: u16) -> u64 {
        self.draw_u64_attempt(domain, src, dst, edge_seq, sub_id, 0)
    }

    /// Evaluates a deterministic 64-bit pseudorandom word with an explicit rejection-sampling
    /// `attempt` counter separate from `sub_id`, guaranteeing retry attempts never collide with
    /// adjacent `sub_id` coordinates.
    #[inline]
    pub fn draw_u64_attempt(
        &self,
        domain: u8,
        src: u32,
        dst: u32,
        edge_seq: u64,
        sub_id: u16,
        attempt: u16,
    ) -> u64 {
        let mut msg = [0u8; 21];
        msg[0] = domain;
        msg[1..5].copy_from_slice(&src.to_le_bytes());
        msg[5..9].copy_from_slice(&dst.to_le_bytes());
        msg[9..17].copy_from_slice(&edge_seq.to_le_bytes());
        msg[17..19].copy_from_slice(&sub_id.to_le_bytes());
        msg[19..21].copy_from_slice(&attempt.to_le_bytes());
        let hash = blake3::keyed_hash(&self.key, &msg);
        let b = hash.as_bytes();
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }

    /// Evaluates an unbiased integer in `[min, max]` using Lemire's rejection method with
    /// an independent `attempt` coordinate so retries never collide with adjacent `sub_id` values.
    pub fn gen_range_u64(&self, coord: PrfCoord, min: u64, max: u64) -> u64 {
        if min >= max {
            return min;
        }
        if min == 0 && max == u64::MAX {
            return self.draw_u64(
                coord.domain,
                coord.src,
                coord.dst,
                coord.edge_seq,
                coord.sub_id,
            );
        }
        let span = (max - min) + 1;
        let mut threshold: Option<u64> = None;
        let mut attempt = 0u16;
        loop {
            let x = self.draw_u64_attempt(
                coord.domain,
                coord.src,
                coord.dst,
                coord.edge_seq,
                coord.sub_id,
                attempt,
            );
            let m = u128::from(x) * u128::from(span);
            let lo = m as u64;
            if lo >= span || attempt == u16::MAX {
                return min + ((m >> 64) as u64);
            }
            let t = *threshold.get_or_insert_with(|| span.wrapping_neg() % span);
            if lo >= t {
                return min + ((m >> 64) as u64);
            }
            attempt = attempt.wrapping_add(1);
        }
    }

    /// Evaluates a Bernoulli trial with probability `ppm / 1_000_000` without modulo bias.
    pub fn chance_ppm(&self, coord: PrfCoord, ppm: u32) -> bool {
        if ppm == 0 {
            return false;
        }
        if ppm >= 1_000_000 {
            return true;
        }
        self.gen_range_u64(coord, 0, 999_999) < u64::from(ppm)
    }
}

/// Dense, zero-based deterministic node identifier within a simulated cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeId(pub u32);

/// Reserved 32-bit node ID sentinels used in [`TraceEntryV2::node_id`].
pub mod node_sentinel {
    /// First reserved sentinel value (`0xFFFF_FF00..=0xFFFF_FFFF` are reserved, never valid node IDs).
    pub const FIRST_RESERVED: u32 = 0xFFFF_FF00;
    /// Cluster-wide event not tied to a single node.
    pub const CLUSTER: u32 = 0xFFFF_FFFF;
    /// Host/runtime orchestration event.
    pub const HOST: u32 = 0xFFFF_FFFE;
    /// Global fault-injector event.
    pub const FAULT: u32 = 0xFFFF_FFFD;

    /// Returns `true` if `node_id` falls in the reserved sentinel namespace.
    #[inline]
    pub const fn is_reserved(node_id: u32) -> bool {
        node_id >= FIRST_RESERVED
    }

    /// Projects a 32-bit `node_id` or sentinel into legacy 16-bit [`super::TraceEntry::node_id`].
    #[inline]
    pub const fn to_legacy_u16(node_id: u32) -> u16 {
        if is_reserved(node_id) {
            u16::MAX
        } else if node_id >= u16::MAX as u32 {
            u16::MAX - 1
        } else {
            node_id as u16
        }
    }
}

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
        write!(
            f,
            "PageHash({:02x}{:02x}{:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

/// Opaque monotonic identifier for a saved cluster snapshot in `SnapshotStore`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct SnapshotId(pub u64);

/// Legacy fixed 80-byte binary trace entry written to v0.3 `.dettrace` ledgers.
///
/// Layout is `#[repr(C)]` and `Pod`/`Zeroable` so entries can be streamed to
/// disk without allocation or serialization overhead and compared byte-for-byte
/// across replay runs. Prefer [`TraceEntryV2`] for new v0.4+ ledgers.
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

// Compile-time ABI guard: v0.3 `.dettrace` readers assume 80-byte fixed-stride records.
const _: () = assert!(std::mem::size_of::<TraceEntry>() == 80);

/// Bitflags stored in [`TraceEntryV2::flags`].
pub mod trace_flags {
    /// Entry has an associated sidecar record in the payload/hash sidecar stream.
    pub const HAS_SIDECAR: u16 = 1 << 0;
    /// Trace ring hit its memory cap and truncated older entries.
    pub const TRUNCATED: u16 = 1 << 1;
    /// Event came from a `ReplayAnchored` fault tape.
    pub const ANCHORED: u16 = 1 << 2;
    /// Event was dropped due to stale incarnation fencing.
    pub const STALE_DROPPED: u16 = 1 << 3;
    /// Event represents an injected fault rather than normal guest execution.
    pub const FAULT_INJECTED: u16 = 1 << 4;
}

/// Fixed 64-byte, single-cache-line, endian-independent binary trace entry (`v2`).
///
/// Every integer field is stored as explicit little-endian byte arrays so `align_of == 1`
/// (eliminating `bytemuck::from_bytes` alignment panics on unaligned file/zstd buffers),
/// while still fitting exactly in one 64-byte CPU cache line (`size_of == 64`), carrying
/// full 32-bit `node_id` and `parent_seq_id` (enabling Causal Cone Trace Slicing).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Pod, Zeroable)]
pub struct TraceEntryV2 {
    /// Strictly monotonic global simulation sequence (`>= 1`, little-endian).
    pub seq_id_le: [u8; 8],
    /// Causal happens-before parent sequence ID (`0` = root/timer, little-endian).
    pub parent_seq_id_le: [u8; 8],
    /// Logical simulation timestamp in nanoseconds (little-endian).
    pub sim_time_ns_le: [u8; 8],
    /// Target node incarnation ID (little-endian).
    pub incarnation_id_le: [u8; 8],
    /// Full 32-bit [`NodeId`] or [`node_sentinel`] value (little-endian).
    pub node_id_le: [u8; 4],
    /// Exact Wasmtime fuel consumed during this step (little-endian).
    pub fuel_consumed_le: [u8; 4],
    /// Discriminant from [`trace_kind`] (little-endian).
    pub kind_le: [u8; 2],
    /// Bitflags from [`trace_flags`] (little-endian).
    pub flags_le: [u8; 2],
    /// Byte length of external sidecar payload (`0` if inline, little-endian).
    pub payload_len_le: [u8; 4],
    /// Inline compact payload or 128-bit sidecar/state hash reference.
    pub payload_or_hash: [u8; 16],
}

// Compile-time ABI guards: TraceEntryV2 is exactly 64 bytes with 1-byte alignment (zero-copy safe on any slice).
const _: () = assert!(std::mem::size_of::<TraceEntryV2>() == 64);
const _: () = assert!(std::mem::align_of::<TraceEntryV2>() == 1);

impl TraceEntryV2 {
    /// Constructs a canonical little-endian [`TraceEntryV2`].
    #[allow(clippy::too_many_arguments)]
    #[inline]
    pub const fn new(
        seq_id: u64,
        parent_seq_id: u64,
        sim_time_ns: u64,
        incarnation_id: u64,
        node_id: u32,
        fuel_consumed: u32,
        kind: u16,
        flags: u16,
        payload_len: u32,
        payload_or_hash: [u8; 16],
    ) -> Self {
        Self {
            seq_id_le: seq_id.to_le_bytes(),
            parent_seq_id_le: parent_seq_id.to_le_bytes(),
            sim_time_ns_le: sim_time_ns.to_le_bytes(),
            incarnation_id_le: incarnation_id.to_le_bytes(),
            node_id_le: node_id.to_le_bytes(),
            fuel_consumed_le: fuel_consumed.to_le_bytes(),
            kind_le: kind.to_le_bytes(),
            flags_le: flags.to_le_bytes(),
            payload_len_le: payload_len.to_le_bytes(),
            payload_or_hash,
        }
    }

    /// Encodes this record into its canonical 64-byte little-endian representation.
    #[inline]
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut out = [0u8; 64];
        out.copy_from_slice(bytemuck::bytes_of(self));
        out
    }

    /// Decodes a canonical 64-byte little-endian buffer without alignment requirements.
    #[inline]
    pub fn from_bytes(raw: &[u8; 64]) -> Self {
        *bytemuck::from_bytes(raw)
    }

    /// Projects this v2 record into a legacy 80-byte [`TraceEntry`] for backward-compatible tools.
    ///
    /// Because v2 records do not store a legacy zstd sidecar byte offset, `payload_ref` is set to
    /// `0` (unused) rather than conflating `payload_len` with a sidecar offset.
    #[inline]
    pub const fn to_legacy_v1(&self, state_merkle_root: [u8; 32]) -> TraceEntry {
        TraceEntry {
            sim_time_ns: self.sim_time_ns(),
            seq_id: self.seq_id(),
            node_id: node_sentinel::to_legacy_u16(self.node_id()),
            event_kind: self.kind(),
            flags: self.flags() as u32,
            payload_ref: 0,
            payload_hash: self.payload_or_hash,
            state_merkle_root,
        }
    }

    /// Returns the decoded `seq_id`.
    #[inline]
    pub const fn seq_id(&self) -> u64 {
        u64::from_le_bytes(self.seq_id_le)
    }

    /// Returns the decoded causal `parent_seq_id`.
    #[inline]
    pub const fn parent_seq_id(&self) -> u64 {
        u64::from_le_bytes(self.parent_seq_id_le)
    }

    /// Returns the decoded `sim_time_ns`.
    #[inline]
    pub const fn sim_time_ns(&self) -> u64 {
        u64::from_le_bytes(self.sim_time_ns_le)
    }

    /// Returns the decoded `incarnation_id`.
    #[inline]
    pub const fn incarnation_id(&self) -> u64 {
        u64::from_le_bytes(self.incarnation_id_le)
    }

    /// Returns the decoded 32-bit `node_id`.
    #[inline]
    pub const fn node_id(&self) -> u32 {
        u32::from_le_bytes(self.node_id_le)
    }

    /// Returns the decoded `fuel_consumed`.
    #[inline]
    pub const fn fuel_consumed(&self) -> u32 {
        u32::from_le_bytes(self.fuel_consumed_le)
    }

    /// Returns the decoded [`trace_kind`] discriminant.
    #[inline]
    pub const fn kind(&self) -> u16 {
        u16::from_le_bytes(self.kind_le)
    }

    /// Returns the decoded [`trace_flags`] bitmask.
    #[inline]
    pub const fn flags(&self) -> u16 {
        u16::from_le_bytes(self.flags_le)
    }

    /// Returns the decoded external sidecar byte length.
    #[inline]
    pub const fn payload_len(&self) -> u32 {
        u32::from_le_bytes(self.payload_len_le)
    }
}

/// Event kind discriminants stored in [`TraceEntry::event_kind`] and [`TraceEntryV2::kind_le`].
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
    /// Message dropped due to target node crash or partition.
    pub const MSG_DROPPED: u16 = 10;
    /// Virtual filesystem write recorded.
    pub const DISK_WRITE: u16 = 11;
    /// Asynchronous durability barrier (`fsync` / `sync_dir`) committed.
    pub const SYNC_COMMIT: u16 = 12;
    /// Guest execution trapped during a step.
    pub const GUEST_TRAP: u16 = 13;
    /// Guest exhausted its per-step fuel quantum.
    pub const FUEL_EXHAUSTED: u16 = 14;
    /// Apollo-style `1202` memory-pressure priority-shedding bailout triggered.
    pub const BAILOUT_1202: u16 = 15;
    /// Stale event fenced and dropped due to incarnation mismatch.
    pub const STALE_DROPPED: u16 = 0xFF;

    /// Returns a stable human-readable label for an event kind code.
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
            MSG_DROPPED => "MsgDropped",
            DISK_WRITE => "DiskWrite",
            SYNC_COMMIT => "SyncCommit",
            GUEST_TRAP => "GuestTrap",
            FUEL_EXHAUSTED => "FuelExhausted",
            BAILOUT_1202 => "Bailout1202",
            STALE_DROPPED => "StaleDropped",
            _ => "Unknown",
        }
    }
}

/// Range-sampling algorithm version for [`DetRng`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RngVersion {
    /// Legacy v0.3 modulo reduction (`next_u64() % span`) retained for backward-compatible replay.
    V1LegacyModulo,
    /// Unbiased Lemire 128-bit multiply-high rejection sampling (default in v0.4+).
    #[default]
    V2LemireUnbiased,
}

fn default_legacy_rng_version() -> RngVersion {
    RngVersion::V1LegacyModulo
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
    /// Range-sampling algorithm version (omitted fields in legacy v0.3 artifacts default to `V1LegacyModulo`).
    #[serde(default = "default_legacy_rng_version")]
    pub version: RngVersion,
}

/// Deterministic, snapshot-safe PRNG backed by ChaCha8.
///
/// Wraps [`ChaCha8Rng`] so every simulation subsystem can capture and restore
/// exact generator cursor position without depending on platform RNGs.
#[derive(Debug, Clone)]
pub struct DetRng {
    inner: ChaCha8Rng,
    version: RngVersion,
}

impl DetRng {
    /// Creates a new generator (`V2LemireUnbiased`) from a 32-byte seed and 64-bit stream ID.
    pub fn from_seed(seed: [u8; 32], stream: u64) -> Self {
        Self::from_seed_versioned(seed, stream, RngVersion::V2LemireUnbiased)
    }

    /// Creates a legacy v0.3 (`V1LegacyModulo`) generator for replaying v0.3 artifacts.
    pub fn from_seed_v1(seed: [u8; 32], stream: u64) -> Self {
        Self::from_seed_versioned(seed, stream, RngVersion::V1LegacyModulo)
    }

    /// Creates a generator with an explicit [`RngVersion`].
    pub fn from_seed_versioned(seed: [u8; 32], stream: u64, version: RngVersion) -> Self {
        let mut inner = ChaCha8Rng::from_seed(seed);
        inner.set_stream(stream);
        Self { inner, version }
    }

    /// Returns the active [`RngVersion`] for this stream.
    pub fn version(&self) -> RngVersion {
        self.version
    }

    /// Captures the exact internal state so the stream can be rewound later.
    pub fn snapshot(&self) -> DetRngState {
        DetRngState {
            seed: self.inner.get_seed(),
            stream: self.inner.get_stream(),
            word_pos: self.inner.get_word_pos(),
            version: self.version,
        }
    }

    /// Reconstructs a generator at the exact word position saved in `state`.
    pub fn restore(state: &DetRngState) -> Self {
        let mut inner = ChaCha8Rng::from_seed(state.seed);
        inner.set_stream(state.stream);
        inner.set_word_pos(state.word_pos);
        Self {
            inner,
            version: state.version,
        }
    }

    /// Draws the next 64-bit unsigned integer.
    pub fn next_u64(&mut self) -> u64 {
        self.inner.next_u64()
    }

    /// Draws the next 32-bit unsigned integer.
    pub fn next_u32(&mut self) -> u32 {
        self.inner.next_u32()
    }

    /// Unbiased Lemire 128-bit multiply-high sampler over `[0, span)`.
    #[inline]
    fn lemire_below(&mut self, span: u64) -> u64 {
        debug_assert!(span > 0);
        let mut m = u128::from(self.next_u64()) * u128::from(span);
        let mut lo = m as u64;
        if lo < span {
            let threshold = span.wrapping_neg() % span;
            while lo < threshold {
                m = u128::from(self.next_u64()) * u128::from(span);
                lo = m as u64;
            }
        }
        (m >> 64) as u64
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
        match self.version {
            RngVersion::V1LegacyModulo => min + (self.next_u64() % span),
            RngVersion::V2LemireUnbiased => min + self.lemire_below(span),
        }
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
        let sample = match self.version {
            RngVersion::V1LegacyModulo => self.next_u64() % 1_000_000,
            RngVersion::V2LemireUnbiased => self.lemire_below(1_000_000),
        };
        sample < u64::from(ppm)
    }

    /// Fills `dest` with deterministic pseudorandom bytes.
    pub fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.inner.fill_bytes(dest);
    }
}

/// Maps any non-NaN IEEE-754 `f64` into an order-preserving `i64` for numeric guidance signals.
///
/// Preserves strict total order across `-Inf`, negative finite/subnormal values,
/// `-0.0 == +0.0`, positive subnormal/finite values, and `+Inf`. Returns `None` for
/// any `NaN` so unordered floating-point values never poison monotonic guidance extrema.
#[inline]
pub fn f64_to_ordered_i64(x: f64) -> Option<i64> {
    if x.is_nan() {
        return None;
    }
    let bits = if x == 0.0 { 0u64 } else { x.to_bits() };
    let mask = (((bits as i64) >> 63) as u64) >> 1;
    Some((bits ^ mask) as i64)
}

/// Maps any non-NaN IEEE-754 `f32` into an order-preserving `i64` via lossless promotion to `f64`.
///
/// Returns `None` for any `NaN`.
#[inline]
pub fn f32_to_ordered_i64(x: f32) -> Option<i64> {
    f64_to_ordered_i64(f64::from(x))
}

/// Maps any `u64` monotonically into `i64` without clamping values above `i64::MAX`.
#[inline]
pub const fn u64_to_ordered_i64(v: u64) -> i64 {
    (v ^ (1u64 << 63)) as i64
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

/// Single captured WebAssembly guest stack frame from a trap or assertion failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmTrapFrame {
    /// Defined or imported Wasm function index in the module.
    pub func_index: u32,
    /// Byte offset of the trapping instruction relative to the start of the Wasm module, if available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_offset: Option<u64>,
    /// Optional symbol name from the Wasm `name` custom section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub func_name: Option<String>,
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
        /// Captured guest Wasm stack frames at the trap site (innermost frame first).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        trap_frames: Vec<WasmTrapFrame>,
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

/// Single comparison operand observation recorded by bytecode CmpLog instrumentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CmpLogEntry {
    /// Deterministic comparison site identifier.
    pub site_id: u32,
    /// Left-hand comparison operand (sign- or zero-extended to `u64`).
    pub lhs: u64,
    /// Right-hand comparison operand (sign- or zero-extended to `u64`).
    pub rhs: u64,
    /// Whether the comparison opcode was unsigned.
    pub unsigned: bool,
}

/// Deterministic summary of bytecode edge coverage and CmpLog observations for a run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
pub struct CoverageSummary {
    /// Total distinct edges hit at least once.
    pub unique_edges: u64,
    /// Total edge hit events observed (saturates at `u64::MAX`).
    pub total_hits: u64,
    /// Total CmpLog comparison observations recorded.
    pub cmplog_entries: u64,
    /// Deterministic 64-bit hash of the canonical hit-bucket coverage bitmap.
    pub bitmap_hash: u64,
    /// Bias-corrected Chao1 asymptotic edge richness estimate (`>= unique_edges`).
    pub chao1_estimated_edges: f64,
}

/// Bias-corrected Chao1 asymptotic richness estimator (Chao 1984).
///
/// Computes `S_obs + f1 * (f1 - 1) / (2 * (f2 + 1))` so it never divides by zero
/// when `f2 == 0`, returns `S_obs` when `f1 <= 1`, and is always finite and `>= s_obs as f64`.
pub fn chao1_bias_corrected(s_obs: u64, f1: u64, f2: u64) -> f64 {
    let base = s_obs as f64;
    if f1 <= 1 {
        return base;
    }
    let num = (f1 as f64) * ((f1 - 1) as f64);
    let den = 2.0 * ((f2 as f64) + 1.0);
    let est = base + (num / den);
    if est.is_finite() && est >= base {
        est
    } else {
        base
    }
}

/// Fault-injection policy governing quorum bounds during coverage-guided cluster fuzzing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultPolicy {
    /// Unbounded crash count up to `N` (including total power loss + restart) to verify
    /// safety invariants (linearizability, isolation, split-brain prevention).
    #[default]
    Safety,
    /// Caps concurrent crashes to `<= floor((N - 1) / 2)` during healing tails so liveness
    /// progress assertions remain satisfiable under partial synchrony.
    Liveness,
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

    #[test]
    fn trace_entry_v2_is_64_bytes_align1_and_roundtrips_unaligned() {
        assert_eq!(std::mem::size_of::<TraceEntryV2>(), 64);
        assert_eq!(std::mem::align_of::<TraceEntryV2>(), 1);
        let entry = TraceEntryV2::new(
            42,
            41,
            1_234_567_890,
            7,
            70_000, // exceeds u16::MAX — proves 32-bit node_id no longer truncates
            999,
            trace_kind::GUEST_TRAP,
            trace_flags::HAS_SIDECAR | trace_flags::FAULT_INJECTED,
            128,
            [0xAB; 16],
        );
        let raw = entry.to_bytes();
        assert_eq!(raw.len(), 64);
        // Place at odd byte offset (+1) to prove zero bytemuck alignment panics.
        let mut unaligned = [0u8; 67];
        unaligned[1..65].copy_from_slice(&raw);
        let decoded: &TraceEntryV2 = bytemuck::from_bytes(&unaligned[1..65]);
        assert_eq!(*decoded, entry);
        assert_eq!(TraceEntryV2::from_bytes(&raw), entry);
        assert_eq!(decoded.seq_id(), 42);
        assert_eq!(decoded.parent_seq_id(), 41);
        assert_eq!(decoded.sim_time_ns(), 1_234_567_890);
        assert_eq!(decoded.incarnation_id(), 7);
        assert_eq!(decoded.node_id(), 70_000);
        assert_eq!(decoded.fuel_consumed(), 999);
        assert_eq!(decoded.kind(), trace_kind::GUEST_TRAP);
        assert_eq!(
            decoded.flags(),
            trace_flags::HAS_SIDECAR | trace_flags::FAULT_INJECTED
        );
        assert_eq!(decoded.payload_len(), 128);
        assert_eq!(decoded.payload_or_hash, [0xAB; 16]);

        let legacy = decoded.to_legacy_v1([0x11; 32]);
        assert_eq!(
            legacy.payload_ref, 0,
            "to_legacy_v1 must not put payload_len into payload_ref"
        );
        assert_eq!(legacy.seq_id, 42);
        assert_eq!(legacy.sim_time_ns, 1_234_567_890);
        assert_eq!(legacy.event_kind, trace_kind::GUEST_TRAP);
        assert_eq!(legacy.payload_hash, [0xAB; 16]);
        assert_eq!(legacy.state_merkle_root, [0x11; 32]);
    }

    #[test]
    fn det_rng_v2_lemire_and_v1_compat_snapshot_restore() {
        let key = [0x5Au8; 32];
        let mut r_v2 = DetRng::from_seed(key, 3);
        let mut r_v1 = DetRng::from_seed_v1(key, 3);
        assert_eq!(r_v2.version(), RngVersion::V2LemireUnbiased);
        assert_eq!(r_v1.version(), RngVersion::V1LegacyModulo);

        for _ in 0..200 {
            let v2 = r_v2.gen_range_u64(100, 117);
            let v1 = r_v1.gen_range_u64(100, 117);
            assert!((100..=117).contains(&v2));
            assert!((100..=117).contains(&v1));
        }
        let snap = r_v2.snapshot();
        let mut restored = DetRng::restore(&snap);
        assert_eq!(restored.version(), RngVersion::V2LemireUnbiased);
        for _ in 0..50 {
            assert_eq!(r_v2.gen_range_u64(0, 999), restored.gen_range_u64(0, 999));
        }
        // Verify legacy v0.3 serde default maps omitted `version` to V1LegacyModulo.
        assert_eq!(default_legacy_rng_version(), RngVersion::V1LegacyModulo);
    }

    #[test]
    fn derive_stream_v2_and_orthogonal_prf_are_domain_isolated_including_retries() {
        let seed = Seed64(0x1234_5678);
        // Length-prefixing prevents ("ab", [1]) colliding with ("a", [b'b', ...]).
        let mut s1 = seed.derive_stream_v2(b"ab", &[1, 2]);
        let mut s2 = seed.derive_stream_v2(b"a", &[1, 2]);
        let mut s3 = seed.derive_stream_v2(b"ab", &[1]);
        assert_ne!(s1.next_u64(), s2.next_u64());
        assert_ne!(s1.next_u64(), s3.next_u64());

        let prf = seed.derive_orthogonal_prf();
        let a = prf.draw_u64(1, 0, 1, 5, 0);
        let b = prf.draw_u64(1, 0, 2, 5, 0);
        assert_ne!(a, b);
        // Drawing on link (0->2) never changes the value drawn on link (0->1).
        assert_eq!(a, prf.draw_u64(1, 0, 1, 5, 0));
        // Retry attempt=1 on sub_id=0 MUST NOT collide with attempt=0 on sub_id=1.
        assert_ne!(
            prf.draw_u64_attempt(1, 0, 1, 5, 0, 1),
            prf.draw_u64_attempt(1, 0, 1, 5, 1, 0)
        );
        // Sentinel namespace helpers protect reserved sentinel IDs.
        assert!(node_sentinel::is_reserved(node_sentinel::CLUSTER));
        assert!(node_sentinel::is_reserved(node_sentinel::HOST));
        assert!(node_sentinel::is_reserved(node_sentinel::FAULT));
        assert!(!node_sentinel::is_reserved(0));
        assert_eq!(
            node_sentinel::to_legacy_u16(node_sentinel::CLUSTER),
            u16::MAX
        );
        assert_eq!(node_sentinel::to_legacy_u16(7), 7);
    }

    #[test]
    fn f64_and_u64_to_ordered_i64_are_strictly_monotonic() {
        let samples = [
            f64::NEG_INFINITY,
            -1e100,
            -1.5,
            -0.5,
            -f64::MIN_POSITIVE,
            -f64::from_bits(1),
            -0.0,
            0.0,
            f64::from_bits(1),
            f64::MIN_POSITIVE,
            0.25,
            0.5,
            0.75,
            1.5,
            1e100,
            f64::INFINITY,
        ];
        assert_eq!(f64_to_ordered_i64(-0.0), f64_to_ordered_i64(0.0));
        assert_eq!(f64_to_ordered_i64(f64::NAN), None);
        assert_eq!(f64_to_ordered_i64(-f64::NAN), None);
        assert_eq!(f32_to_ordered_i64(f32::NAN), None);
        for w in samples.windows(2) {
            let a = f64_to_ordered_i64(w[0]).expect("non-NaN sample must map to Some");
            let b = f64_to_ordered_i64(w[1]).expect("non-NaN sample must map to Some");
            if w[0] == 0.0 && w[1] == 0.0 {
                assert_eq!(a, b);
            } else {
                assert!(
                    a < b,
                    "order violated for {:?} ({a}) vs {:?} ({b})",
                    w[0],
                    w[1]
                );
            }
        }
        assert!(u64_to_ordered_i64(0) < u64_to_ordered_i64(i64::MAX as u64));
        assert!(u64_to_ordered_i64(i64::MAX as u64) < u64_to_ordered_i64((i64::MAX as u64) + 1));
        assert!(u64_to_ordered_i64((i64::MAX as u64) + 1) < u64_to_ordered_i64(u64::MAX));
    }

    #[test]
    fn cmplog_coverage_summary_chao1_and_fault_policy() {
        let entry = CmpLogEntry {
            site_id: 7,
            lhs: 100,
            rhs: 200,
            unsigned: true,
        };
        assert_eq!(entry.site_id, 7);
        assert_eq!(entry.lhs, 100);
        assert_eq!(entry.rhs, 200);
        assert!(entry.unsigned);

        // Bias-corrected Chao1 edge cases: f1 == 0, f1 == 1, f2 == 0 (no div-by-zero), normal.
        assert_eq!(chao1_bias_corrected(10, 0, 0), 10.0);
        assert_eq!(chao1_bias_corrected(10, 1, 0), 10.0);
        assert_eq!(chao1_bias_corrected(10, 4, 0), 16.0);
        assert_eq!(chao1_bias_corrected(10, 5, 1), 15.0);
        assert!(chao1_bias_corrected(100, 100, 0).is_finite());

        let summary = CoverageSummary {
            unique_edges: 42,
            total_hits: 512,
            cmplog_entries: 18,
            bitmap_hash: 0xDEAD_BEEF,
            chao1_estimated_edges: chao1_bias_corrected(42, 6, 2),
        };
        assert_eq!(summary.chao1_estimated_edges, 47.0);
        assert_eq!(FaultPolicy::default(), FaultPolicy::Safety);
        assert_ne!(FaultPolicy::Safety, FaultPolicy::Liveness);
    }
}
