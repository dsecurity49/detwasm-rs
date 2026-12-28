#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Binary `.dettrace` ledger reader/writer, trace diffing, JSON export, and zstd sidecars.
//!
//! A `.dettrace` file consists of a 128-byte little-endian header followed by tightly packed
//! 80-byte [`detwasm_types::TraceEntry`] records. Optional variable-length event payloads are stored in a
//! companion `.dettrace.zst` zstd stream indexed by uncompressed byte offset and verified
//! against each entry's 128-bit BLAKE3 `payload_hash`.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use detwasm_types::{DetError, PageHash, Seed64, TraceEntry, TraceEntryV2, trace_kind};
use serde::{Deserialize, Serialize};

/// 8-byte file magic prefix for `.dettrace` binary ledgers.
pub const DETTRACE_MAGIC: &[u8; 8] = b"DETWASM1";
/// Legacy v0.3 `.dettrace` binary format version (80-byte [`TraceEntry`] records).
pub const DETTRACE_VERSION_V1: u32 = 1;
/// Current v0.4+ `.dettrace` binary format version (64-byte [`TraceEntryV2`] records).
pub const DETTRACE_VERSION_V2: u32 = 2;
/// Legacy alias for [`DETTRACE_VERSION_V1`] retained for backward compatibility.
pub const DETTRACE_VERSION: u32 = DETTRACE_VERSION_V1;
/// Fixed byte size of the `.dettrace` file header.
pub const DETTRACE_HEADER_LEN: usize = 128;
/// Hard safety cap on trace entries accepted by [`read_dettrace`] to prevent OOM on corrupt files.
pub const MAX_TRACE_ENTRIES: usize = 10_000_000;
/// Hard safety cap on zstd sidecar record count accepted by [`read_sidecar_zst`].
pub const MAX_SIDECAR_RECORDS: usize = 10_000_000;
/// Hard safety cap on a single zstd sidecar record's uncompressed byte length (64 MiB).
pub const MAX_SIDECAR_RECORD_BYTES: usize = 64 * 1024 * 1024;
/// Maximum cumulative decoded bytes across all records in a single `.dettrace.zst` sidecar (256 MiB).
pub const MAX_SIDECAR_TOTAL_BYTES: usize = 256 * 1024 * 1024;

/// Decoded 128-byte header of a `.dettrace` binary ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetTraceHeader {
    /// Format version ([`DETTRACE_VERSION_V1`] or [`DETTRACE_VERSION_V2`]).
    pub version: u32,
    /// Root simulation seed that produced this trace.
    pub seed: Seed64,
    /// BLAKE3 digest of the guest Wasm binary under test.
    pub wasm_blake3: PageHash,
    /// Total number of trace records following the header.
    pub entry_count: u64,
}

/// Complete in-memory representation of a `.dettrace` file.
#[derive(Debug, Clone)]
pub struct DetTraceFile {
    /// Decoded file header.
    pub header: DetTraceHeader,
    /// Ordered sequence of 80-byte legacy trace records (native for v1; projected for v2).
    pub entries: Vec<TraceEntry>,
    /// Ordered sequence of 64-byte `v2` trace records (native for v2; lifted for v1).
    pub entries_v2: Vec<TraceEntryV2>,
}

/// Exact first point of divergence between two `.dettrace` event streams.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceDivergence {
    /// Zero-based entry index where the two traces first differed.
    pub index: usize,
    /// Sequence ID in the left trace (if present at `index`).
    pub left_seq: Option<u64>,
    /// Sequence ID in the right trace (if present at `index`).
    pub right_seq: Option<u64>,
    /// Event kind label in the left trace.
    pub left_kind: Option<String>,
    /// Event kind label in the right trace.
    pub right_kind: Option<String>,
    /// Simulation timestamp (ns) in the left trace.
    pub left_time_ns: Option<u64>,
    /// Simulation timestamp (ns) in the right trace.
    pub right_time_ns: Option<u64>,
    /// Human-readable classification of the first differing field.
    pub reason: String,
}

/// Writes a legacy v1 `.dettrace` binary ledger with its 128-byte header and packed 80-byte records.
pub fn write_dettrace(
    path: &Path,
    seed: Seed64,
    wasm_blake3: PageHash,
    entries: &[TraceEntry],
) -> Result<(), DetError> {
    if entries.len() > MAX_TRACE_ENTRIES {
        return Err(DetError::Simulation(format!(
            ".dettrace entry_count {} exceeds max {MAX_TRACE_ENTRIES}",
            entries.len()
        )));
    }
    let mut w = BufWriter::new(File::create(path)?);
    let mut header = [0u8; DETTRACE_HEADER_LEN];
    header[0..8].copy_from_slice(DETTRACE_MAGIC);
    header[8..12].copy_from_slice(&DETTRACE_VERSION_V1.to_le_bytes());
    header[12..20].copy_from_slice(&seed.0.to_le_bytes());
    header[20..52].copy_from_slice(&wasm_blake3.0);
    header[52..60].copy_from_slice(&(entries.len() as u64).to_le_bytes());
    w.write_all(&header)?;
    let raw: &[u8] = bytemuck::cast_slice(entries);
    w.write_all(raw)?;
    w.flush()?;
    Ok(())
}

/// Writes a canonical v2 `.dettrace` binary ledger with its 128-byte header and packed 64-byte
/// little-endian [`TraceEntryV2`] records (`parent_seq_id`, 32-bit `node_id`, fuel, and flags).
pub fn write_dettrace_v2(
    path: &Path,
    seed: Seed64,
    wasm_blake3: PageHash,
    entries: &[TraceEntryV2],
) -> Result<(), DetError> {
    if entries.len() > MAX_TRACE_ENTRIES {
        return Err(DetError::Simulation(format!(
            ".dettrace entry_count {} exceeds max {MAX_TRACE_ENTRIES}",
            entries.len()
        )));
    }
    let mut w = BufWriter::new(File::create(path)?);
    let mut header = [0u8; DETTRACE_HEADER_LEN];
    header[0..8].copy_from_slice(DETTRACE_MAGIC);
    header[8..12].copy_from_slice(&DETTRACE_VERSION_V2.to_le_bytes());
    header[12..20].copy_from_slice(&seed.0.to_le_bytes());
    header[20..52].copy_from_slice(&wasm_blake3.0);
    header[52..60].copy_from_slice(&(entries.len() as u64).to_le_bytes());
    w.write_all(&header)?;
    let raw: &[u8] = bytemuck::cast_slice(entries);
    w.write_all(raw)?;
    w.flush()?;
    Ok(())
}

/// Reads and strictly validates a v1 (80-byte) or v2 (64-byte) `.dettrace` binary ledger from disk.
///
/// Rejects invalid magic/version, truncated headers, excessive entry counts, and any
/// mismatch between `entry_count * record_size + 128` and the on-disk file length.
pub fn read_dettrace(path: &Path) -> Result<DetTraceFile, DetError> {
    let file = File::open(path)?;
    let file_len = file.metadata()?.len();
    if file_len < DETTRACE_HEADER_LEN as u64 {
        return Err(DetError::Simulation("truncated .dettrace header".into()));
    }
    let mut r = BufReader::new(file);
    let mut header = [0u8; DETTRACE_HEADER_LEN];
    r.read_exact(&mut header)?;
    if &header[0..8] != DETTRACE_MAGIC {
        return Err(DetError::Simulation("invalid .dettrace magic".into()));
    }
    let version = u32::from_le_bytes(header[8..12].try_into().unwrap());
    let record_size = match version {
        DETTRACE_VERSION_V1 => std::mem::size_of::<TraceEntry>(),
        DETTRACE_VERSION_V2 => std::mem::size_of::<TraceEntryV2>(),
        _ => {
            return Err(DetError::Simulation(format!(
                "unsupported .dettrace version {version}"
            )));
        }
    };
    let seed = Seed64(u64::from_le_bytes(header[12..20].try_into().unwrap()));
    let mut wasm_hash = [0u8; 32];
    wasm_hash.copy_from_slice(&header[20..52]);
    let raw_count = u64::from_le_bytes(header[52..60].try_into().unwrap());
    let entry_count = usize::try_from(raw_count)
        .map_err(|_| DetError::Simulation(format!("invalid .dettrace entry_count {raw_count}")))?;
    if entry_count > MAX_TRACE_ENTRIES {
        return Err(DetError::Simulation(format!(
            ".dettrace entry_count {entry_count} exceeds max {MAX_TRACE_ENTRIES}"
        )));
    }
    let payload_bytes = entry_count
        .checked_mul(record_size)
        .ok_or_else(|| DetError::Simulation(".dettrace byte length overflow".into()))?;
    let expected_len = (DETTRACE_HEADER_LEN as u64)
        .checked_add(payload_bytes as u64)
        .ok_or_else(|| DetError::Simulation(".dettrace total size overflow".into()))?;
    if file_len != expected_len {
        return Err(DetError::Simulation(format!(
            ".dettrace length mismatch: file is {file_len} bytes, header expects {expected_len} bytes"
        )));
    }

    let (entries, entries_v2) = if version == DETTRACE_VERSION_V1 {
        // Allocate aligned `TraceEntry` backing directly so `bytemuck::cast_slice_mut` is sound.
        let mut entries: Vec<TraceEntry> = vec![bytemuck::Zeroable::zeroed(); entry_count];
        r.read_exact(bytemuck::cast_slice_mut(&mut entries))?;
        let entries_v2 = entries
            .iter()
            .map(|e| {
                TraceEntryV2::new(
                    e.seq_id,
                    0,
                    e.sim_time_ns,
                    0,
                    u32::from(e.node_id),
                    0,
                    e.event_kind,
                    e.flags as u16,
                    0, // v1 `payload_ref` is a packed sidecar offset, not a byte length
                    e.payload_hash,
                )
            })
            .collect();
        (entries, entries_v2)
    } else {
        let mut entries_v2: Vec<TraceEntryV2> = vec![bytemuck::Zeroable::zeroed(); entry_count];
        r.read_exact(bytemuck::cast_slice_mut(&mut entries_v2))?;
        let entries = entries_v2
            .iter()
            .map(|e| e.to_legacy_v1([0u8; 32]))
            .collect();
        (entries, entries_v2)
    };

    Ok(DetTraceFile {
        header: DetTraceHeader {
            version,
            seed,
            wasm_blake3: PageHash(wasm_hash),
            entry_count: entry_count as u64,
        },
        entries,
        entries_v2,
    })
}

/// Finds the exact first [`TraceEntry`] index where two `.dettrace` streams diverge.
///
/// Returns `None` if both slices are identical in length and content.
pub fn diff_traces(a: &[TraceEntry], b: &[TraceEntry]) -> Option<TraceDivergence> {
    let min_len = a.len().min(b.len());
    for i in 0..min_len {
        if a[i] != b[i] {
            let reason = if a[i].event_kind != b[i].event_kind {
                "event_kind mismatch"
            } else if a[i].node_id != b[i].node_id {
                "node_id mismatch"
            } else if a[i].sim_time_ns != b[i].sim_time_ns {
                "sim_time_ns mismatch"
            } else if a[i].flags != b[i].flags {
                "flags mismatch"
            } else if a[i].payload_ref != b[i].payload_ref {
                "payload_ref mismatch"
            } else if a[i].payload_hash != b[i].payload_hash {
                "payload_hash mismatch"
            } else {
                "state_merkle_root or seq_id mismatch"
            };
            return Some(TraceDivergence {
                index: i,
                left_seq: Some(a[i].seq_id),
                right_seq: Some(b[i].seq_id),
                left_kind: Some(trace_kind::name(a[i].event_kind).to_string()),
                right_kind: Some(trace_kind::name(b[i].event_kind).to_string()),
                left_time_ns: Some(a[i].sim_time_ns),
                right_time_ns: Some(b[i].sim_time_ns),
                reason: reason.to_string(),
            });
        }
    }
    if a.len() != b.len() {
        return Some(TraceDivergence {
            index: min_len,
            left_seq: a.get(min_len).map(|e| e.seq_id),
            right_seq: b.get(min_len).map(|e| e.seq_id),
            left_kind: a
                .get(min_len)
                .map(|e| trace_kind::name(e.event_kind).to_string()),
            right_kind: b
                .get(min_len)
                .map(|e| trace_kind::name(e.event_kind).to_string()),
            left_time_ns: a.get(min_len).map(|e| e.sim_time_ns),
            right_time_ns: b.get(min_len).map(|e| e.sim_time_ns),
            reason: format!("trace length mismatch ({} vs {})", a.len(), b.len()),
        });
    }
    None
}

/// Finds the exact first [`TraceEntryV2`] index where two v2 `.dettrace` streams diverge.
///
/// Returns `None` if both slices are byte-identical in length and content.
pub fn diff_traces_v2(a: &[TraceEntryV2], b: &[TraceEntryV2]) -> Option<TraceDivergence> {
    let min_len = a.len().min(b.len());
    for i in 0..min_len {
        if a[i] != b[i] {
            let reason = if a[i].kind() != b[i].kind() {
                "event_kind mismatch"
            } else if a[i].node_id() != b[i].node_id() {
                "node_id mismatch"
            } else if a[i].incarnation_id() != b[i].incarnation_id() {
                "incarnation_id mismatch"
            } else if a[i].parent_seq_id() != b[i].parent_seq_id() {
                "parent_seq_id mismatch"
            } else if a[i].sim_time_ns() != b[i].sim_time_ns() {
                "sim_time_ns mismatch"
            } else if a[i].fuel_consumed() != b[i].fuel_consumed() {
                "fuel_consumed mismatch"
            } else if a[i].flags() != b[i].flags() {
                "flags mismatch"
            } else if a[i].payload_len() != b[i].payload_len() {
                "payload_len mismatch"
            } else if a[i].payload_or_hash != b[i].payload_or_hash {
                "payload_hash mismatch"
            } else {
                "seq_id mismatch"
            };
            return Some(TraceDivergence {
                index: i,
                left_seq: Some(a[i].seq_id()),
                right_seq: Some(b[i].seq_id()),
                left_kind: Some(trace_kind::name(a[i].kind()).to_string()),
                right_kind: Some(trace_kind::name(b[i].kind()).to_string()),
                left_time_ns: Some(a[i].sim_time_ns()),
                right_time_ns: Some(b[i].sim_time_ns()),
                reason: reason.to_string(),
            });
        }
    }
    if a.len() != b.len() {
        return Some(TraceDivergence {
            index: min_len,
            left_seq: a.get(min_len).map(TraceEntryV2::seq_id),
            right_seq: b.get(min_len).map(TraceEntryV2::seq_id),
            left_kind: a
                .get(min_len)
                .map(|e| trace_kind::name(e.kind()).to_string()),
            right_kind: b
                .get(min_len)
                .map(|e| trace_kind::name(e.kind()).to_string()),
            left_time_ns: a.get(min_len).map(TraceEntryV2::sim_time_ns),
            right_time_ns: b.get(min_len).map(TraceEntryV2::sim_time_ns),
            reason: format!("trace length mismatch ({} vs {})", a.len(), b.len()),
        });
    }
    None
}

#[derive(Serialize)]
struct JsonTraceRow<'a> {
    index: usize,
    sim_time_ns: u64,
    sim_time_ms: u64,
    seq_id: u64,
    node_id: u16,
    event_kind: &'a str,
    payload_hash_hex: String,
}

#[derive(Serialize)]
struct JsonTraceV2Row<'a> {
    index: usize,
    sim_time_ns: u64,
    sim_time_ms: u64,
    seq_id: u64,
    parent_seq_id: u64,
    incarnation_id: u64,
    node_id: u32,
    fuel_consumed: u32,
    event_kind: &'a str,
    flags: u16,
    payload_len: u32,
    payload_hash_hex: String,
}

/// Exports a legacy v1 `.dettrace` entry slice as pretty-printed JSON for external inspection.
pub fn export_trace_json(path: &Path, entries: &[TraceEntry]) -> Result<(), DetError> {
    let rows: Vec<JsonTraceRow<'_>> = entries
        .iter()
        .enumerate()
        .map(|(index, e)| {
            let mut hex = String::with_capacity(32);
            for b in e.payload_hash {
                use std::fmt::Write;
                let _ = write!(&mut hex, "{b:02x}");
            }
            JsonTraceRow {
                index,
                sim_time_ns: e.sim_time_ns,
                sim_time_ms: e.sim_time_ns / 1_000_000,
                seq_id: e.seq_id,
                node_id: e.node_id,
                event_kind: trace_kind::name(e.event_kind),
                payload_hash_hex: hex,
            }
        })
        .collect();
    let f = File::create(path)?;
    serde_json::to_writer_pretty(f, &rows)
        .map_err(|e| DetError::Simulation(format!("json export: {e}")))?;
    Ok(())
}

/// Exports a v2 [`TraceEntryV2`] slice as pretty-printed JSON including `parent_seq_id`,
/// `incarnation_id`, full 32-bit `node_id`, `fuel_consumed`, and `flags`.
pub fn export_trace_v2_json(path: &Path, entries: &[TraceEntryV2]) -> Result<(), DetError> {
    let rows: Vec<JsonTraceV2Row<'_>> = entries
        .iter()
        .enumerate()
        .map(|(index, e)| {
            let mut hex = String::with_capacity(32);
            for b in e.payload_or_hash {
                use std::fmt::Write;
                let _ = write!(&mut hex, "{b:02x}");
            }
            JsonTraceV2Row {
                index,
                sim_time_ns: e.sim_time_ns(),
                sim_time_ms: e.sim_time_ns() / 1_000_000,
                seq_id: e.seq_id(),
                parent_seq_id: e.parent_seq_id(),
                incarnation_id: e.incarnation_id(),
                node_id: e.node_id(),
                fuel_consumed: e.fuel_consumed(),
                event_kind: trace_kind::name(e.kind()),
                flags: e.flags(),
                payload_len: e.payload_len(),
                payload_hash_hex: hex,
            }
        })
        .collect();
    let f = File::create(path)?;
    serde_json::to_writer_pretty(f, &rows)
        .map_err(|e| DetError::Simulation(format!("json v2 export: {e}")))?;
    Ok(())
}

/// 8-byte magic prefix for zstd-compressed `.dettrace.zst` payload sidecars.
pub const SIDECAR_MAGIC: &[u8; 8] = b"DETSIDE1";

/// Computes the canonical 128-bit BLAKE3 prefix hash stored in [`TraceEntry::payload_hash`].
pub fn payload_hash_128(payload: &[u8]) -> [u8; 16] {
    let full = blake3::hash(payload);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full.as_bytes()[..16]);
    out
}

/// Writes a zstd-compressed `.dettrace.zst` payload sidecar file.
///
/// Returns `(payload_ref_offset, payload_hash_128)` for each payload in input order,
/// where `payload_ref_offset` is the uncompressed stream byte offset of that record.
pub fn write_sidecar_zst(
    path: &Path,
    payloads: &[&[u8]],
    compression_level: i32,
) -> Result<Vec<(u64, [u8; 16])>, DetError> {
    if payloads.len() > MAX_SIDECAR_RECORDS {
        return Err(DetError::Simulation(format!(
            "sidecar record count {} exceeds limit {}",
            payloads.len(),
            MAX_SIDECAR_RECORDS
        )));
    }
    let mut total_bytes: usize = 0;
    for payload in payloads {
        if payload.len() > MAX_SIDECAR_RECORD_BYTES {
            return Err(DetError::Simulation(format!(
                "sidecar payload size {} exceeds limit {}",
                payload.len(),
                MAX_SIDECAR_RECORD_BYTES
            )));
        }
        total_bytes = total_bytes.saturating_add(payload.len().saturating_add(64));
        if total_bytes > MAX_SIDECAR_TOTAL_BYTES {
            return Err(DetError::Simulation(format!(
                "sidecar cumulative payload size {} exceeds limit {}",
                total_bytes, MAX_SIDECAR_TOTAL_BYTES
            )));
        }
    }
    let file = File::create(path)?;
    let mut enc = zstd::stream::Encoder::new(BufWriter::new(file), compression_level)
        .map_err(|e| DetError::Simulation(format!("zstd encoder init: {e}")))?;

    enc.write_all(SIDECAR_MAGIC)?;
    enc.write_all(&(payloads.len() as u64).to_le_bytes())?;

    let mut offset: u64 = 16;
    let mut refs = Vec::with_capacity(payloads.len());
    for payload in payloads {
        let len = u32::try_from(payload.len())
            .map_err(|_| DetError::Simulation("sidecar payload length exceeds u32".into()))?;
        enc.write_all(&len.to_le_bytes())?;
        enc.write_all(payload)?;
        refs.push((offset, payload_hash_128(payload)));
        offset = offset.saturating_add(4 + u64::from(len));
    }
    let mut inner = enc
        .finish()
        .map_err(|e| DetError::Simulation(format!("zstd encoder finish: {e}")))?;
    inner.flush()?;
    Ok(refs)
}

/// Reads a zstd-compressed `.dettrace.zst` payload sidecar into an offset-indexed `BTreeMap`.
///
/// Enforces per-record (`64 MiB`) and cumulative (`256 MiB`) decompression caps to defend
/// against zstd decompression bombs in untrusted trace archives.
pub fn read_sidecar_zst(path: &Path) -> Result<BTreeMap<u64, Vec<u8>>, DetError> {
    let file = File::open(path)?;
    let mut dec = zstd::stream::Decoder::new(BufReader::new(file))
        .map_err(|e| DetError::Simulation(format!("zstd decoder init: {e}")))?;
    dec.window_log_max(27)
        .map_err(|e| DetError::Simulation(format!("zstd window_log_max: {e}")))?;

    let mut magic = [0u8; 8];
    dec.read_exact(&mut magic)?;
    if &magic != SIDECAR_MAGIC {
        return Err(DetError::Simulation(
            "invalid .dettrace.zst sidecar magic".into(),
        ));
    }
    let mut count_bytes = [0u8; 8];
    dec.read_exact(&mut count_bytes)?;
    let raw_count = u64::from_le_bytes(count_bytes);
    let count = usize::try_from(raw_count)
        .map_err(|_| DetError::Simulation(format!("invalid sidecar count {raw_count}")))?;
    if count > MAX_SIDECAR_RECORDS {
        return Err(DetError::Simulation(format!(
            "sidecar record count {count} exceeds max {MAX_SIDECAR_RECORDS}"
        )));
    }

    let mut map = BTreeMap::new();
    let mut offset: u64 = 16;
    let mut total_bytes: usize = 0;
    for _ in 0..count {
        let mut len_bytes = [0u8; 4];
        dec.read_exact(&mut len_bytes)?;
        let len = u32::from_le_bytes(len_bytes) as usize;
        if len > MAX_SIDECAR_RECORD_BYTES {
            return Err(DetError::Simulation(format!(
                "sidecar record size {len} exceeds max {MAX_SIDECAR_RECORD_BYTES}"
            )));
        }
        // Charge 64B per BTreeMap entry so 10M zero-length records cannot bypass the 256 MiB cap.
        total_bytes = total_bytes
            .checked_add(len.saturating_add(64))
            .filter(|&t| t <= MAX_SIDECAR_TOTAL_BYTES)
            .ok_or_else(|| {
                DetError::Simulation(format!(
                    "sidecar total decoded bytes exceeds max {MAX_SIDECAR_TOTAL_BYTES}"
                ))
            })?;
        let mut buf = Vec::new();
        let read_n = (&mut dec).take(len as u64).read_to_end(&mut buf)?;
        if read_n != len {
            return Err(DetError::Simulation("truncated zstd sidecar record".into()));
        }
        map.insert(offset, buf);
        offset = offset.saturating_add(4 + len as u64);
    }
    let mut trailing = [0u8; 1];
    if dec.read(&mut trailing)? != 0 {
        return Err(DetError::Simulation(
            "unexpected trailing bytes in zstd sidecar".into(),
        ));
    }
    Ok(map)
}

/// Verifies a sidecar payload against a [`TraceEntry`]'s 128-bit `payload_hash`.
pub fn verify_sidecar_payload(payload: &[u8], expected_hash: &[u8; 16]) -> bool {
    payload_hash_128(payload) == *expected_hash
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(seq: u64, node: u16, kind: u16, t_ns: u64) -> TraceEntry {
        TraceEntry {
            sim_time_ns: t_ns,
            seq_id: seq,
            node_id: node,
            event_kind: kind,
            flags: 0,
            payload_ref: 0,
            payload_hash: payload_hash_128(&seq.to_le_bytes()),
            state_merkle_root: [seq as u8; 32],
        }
    }

    #[test]
    fn dettrace_write_read_roundtrip_and_json_export() {
        let dir = std::env::temp_dir();
        let trace_path = dir.join(format!("detwasm_rt_{}.dettrace", std::process::id()));
        let json_path = dir.join(format!("detwasm_rt_{}.json", std::process::id()));

        let entries = vec![
            sample_entry(0, 0, trace_kind::TICK, 10_000_000),
            sample_entry(1, 1, trace_kind::DELIVER_MSG, 25_000_000),
            sample_entry(2, 0, trace_kind::COMMIT, 30_000_000),
        ];
        let wasm_hash = PageHash([0x5A; 32]);
        write_dettrace(&trace_path, Seed64(4242), wasm_hash, &entries).unwrap();

        let loaded = read_dettrace(&trace_path).unwrap();
        assert_eq!(loaded.header.version, DETTRACE_VERSION);
        assert_eq!(loaded.header.seed, Seed64(4242));
        assert_eq!(loaded.header.wasm_blake3, wasm_hash);
        assert_eq!(loaded.header.entry_count, 3);
        assert_eq!(loaded.entries, entries);

        export_trace_json(&json_path, &loaded.entries).unwrap();
        let json_text = std::fs::read_to_string(&json_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json_text).unwrap();
        let arr = parsed.as_array().unwrap();
        assert_eq!(arr.len(), 3);
        assert_eq!(arr[2]["event_kind"], "Commit");
        assert_eq!(arr[2]["sim_time_ms"], 30);

        let _ = std::fs::remove_file(&trace_path);
        let _ = std::fs::remove_file(&json_path);
    }

    #[test]
    fn diff_traces_classifies_every_divergence_reason() {
        let base = vec![
            sample_entry(0, 0, trace_kind::TICK, 10),
            sample_entry(1, 1, trace_kind::DELIVER_MSG, 20),
        ];
        assert!(diff_traces(&base, &base).is_none());

        // event_kind mismatch
        let mut alt = base.clone();
        alt[1].event_kind = trace_kind::COMMIT;
        let d = diff_traces(&base, &alt).unwrap();
        assert_eq!(d.index, 1);
        assert_eq!(d.reason, "event_kind mismatch");

        // node_id mismatch
        let mut alt = base.clone();
        alt[1].node_id = 2;
        assert_eq!(diff_traces(&base, &alt).unwrap().reason, "node_id mismatch");

        // sim_time_ns mismatch
        let mut alt = base.clone();
        alt[1].sim_time_ns = 99;
        assert_eq!(
            diff_traces(&base, &alt).unwrap().reason,
            "sim_time_ns mismatch"
        );

        // payload_hash mismatch
        let mut alt = base.clone();
        alt[1].payload_hash[0] ^= 0xFF;
        assert_eq!(
            diff_traces(&base, &alt).unwrap().reason,
            "payload_hash mismatch"
        );

        // state_merkle_root mismatch
        let mut alt = base.clone();
        alt[1].state_merkle_root[0] ^= 0x01;
        assert_eq!(
            diff_traces(&base, &alt).unwrap().reason,
            "state_merkle_root or seq_id mismatch"
        );

        // length mismatch
        let shorter = vec![base[0]];
        let d = diff_traces(&base, &shorter).unwrap();
        assert_eq!(d.index, 1);
        assert!(d.reason.contains("trace length mismatch"));
    }

    #[test]
    fn dettrace_rejects_truncated_bad_magic_and_bad_version() {
        let dir = std::env::temp_dir();
        let p = dir.join(format!("detwasm_bad_hdr_{}.dettrace", std::process::id()));

        // Truncated header (< 128 bytes).
        std::fs::write(&p, b"DETWASM1").unwrap();
        assert!(read_dettrace(&p).is_err());

        // Invalid magic.
        let mut hdr = [0u8; DETTRACE_HEADER_LEN];
        hdr[0..8].copy_from_slice(b"NOTMAGIC");
        std::fs::write(&p, hdr).unwrap();
        assert!(read_dettrace(&p).is_err());

        // Unsupported version.
        hdr[0..8].copy_from_slice(DETTRACE_MAGIC);
        hdr[8..12].copy_from_slice(&99u32.to_le_bytes());
        std::fs::write(&p, hdr).unwrap();
        assert!(read_dettrace(&p).is_err());

        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn zstd_sidecar_roundtrip_and_blake3_verification() {
        let path = std::env::temp_dir().join(format!(
            "detwasm_sidecar_{}.dettrace.zst",
            std::process::id()
        ));
        let p0 = b"AppendEntries(term=4, leader=0, entries=[k1=42])";
        let p1 = b"RequestVote(term=5, candidate=2, last_log_idx=12)";
        let refs = write_sidecar_zst(&path, &[p0.as_slice(), p1.as_slice()], 3).expect("write zst");
        assert_eq!(refs.len(), 2);

        let loaded = read_sidecar_zst(&path).expect("read zst");
        assert_eq!(
            loaded.get(&refs[0].0).map(Vec::as_slice),
            Some(p0.as_slice())
        );
        assert_eq!(
            loaded.get(&refs[1].0).map(Vec::as_slice),
            Some(p1.as_slice())
        );
        assert!(verify_sidecar_payload(&loaded[&refs[0].0], &refs[0].1));
        assert!(!verify_sidecar_payload(b"tampered", &refs[0].1));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn sidecar_rejects_bad_magic_and_truncated_payload() {
        let path = std::env::temp_dir().join(format!(
            "detwasm_bad_sidecar_{}.dettrace.zst",
            std::process::id()
        ));
        // Valid zstd frame but wrong magic.
        {
            let f = File::create(&path).unwrap();
            let mut enc = zstd::stream::Encoder::new(f, 1).unwrap();
            enc.write_all(b"BADMAGIC").unwrap();
            enc.finish().unwrap();
        }
        assert!(read_sidecar_zst(&path).is_err());

        // Valid magic + count=1 + length=100, but only 5 bytes follow.
        {
            let f = File::create(&path).unwrap();
            let mut enc = zstd::stream::Encoder::new(f, 1).unwrap();
            enc.write_all(SIDECAR_MAGIC).unwrap();
            enc.write_all(&1u64.to_le_bytes()).unwrap();
            enc.write_all(&100u32.to_le_bytes()).unwrap();
            enc.write_all(b"short").unwrap();
            enc.finish().unwrap();
        }
        assert!(read_sidecar_zst(&path).is_err());

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn corrupt_dettrace_header_and_trailing_bytes_are_rejected_safely() {
        let dir = std::env::temp_dir();
        let bad_huge = dir.join(format!("detwasm_bad_huge_{}.dettrace", std::process::id()));
        let mut hdr = [0u8; DETTRACE_HEADER_LEN];
        hdr[0..8].copy_from_slice(DETTRACE_MAGIC);
        hdr[8..12].copy_from_slice(&DETTRACE_VERSION.to_le_bytes());
        hdr[52..60].copy_from_slice(&u64::MAX.to_le_bytes());
        std::fs::write(&bad_huge, hdr).unwrap();
        assert!(read_dettrace(&bad_huge).is_err());
        let _ = std::fs::remove_file(&bad_huge);

        // Valid 0-entry header + 1 trailing garbage byte must be rejected.
        let bad_trail = dir.join(format!("detwasm_bad_trail_{}.dettrace", std::process::id()));
        hdr[52..60].copy_from_slice(&0u64.to_le_bytes());
        let mut with_trail = hdr.to_vec();
        with_trail.push(0xFF);
        std::fs::write(&bad_trail, with_trail).unwrap();
        assert!(read_dettrace(&bad_trail).is_err());
        let _ = std::fs::remove_file(&bad_trail);
    }

    #[test]
    fn dettrace_v2_write_read_diff_and_json_roundtrip() {
        let dir = std::env::temp_dir();
        let trace_path = dir.join(format!("detwasm_v2_rt_{}.dettrace", std::process::id()));
        let json_path = dir.join(format!("detwasm_v2_rt_{}.json", std::process::id()));

        let v2_entries = vec![
            TraceEntryV2::new(
                1,
                0,
                10_000_000,
                0,
                0,
                420,
                trace_kind::TICK,
                detwasm_types::trace_flags::ANCHORED,
                0,
                [0x11; 16],
            ),
            TraceEntryV2::new(
                2,
                1,
                25_000_000,
                3,
                70_000,
                888,
                trace_kind::DISK_WRITE,
                detwasm_types::trace_flags::HAS_SIDECAR,
                64,
                [0x22; 16],
            ),
            TraceEntryV2::new(
                3,
                2,
                30_000_000,
                3,
                detwasm_types::node_sentinel::CLUSTER,
                0,
                trace_kind::SYNC_COMMIT,
                detwasm_types::trace_flags::FAULT_INJECTED,
                0,
                [0x33; 16],
            ),
        ];
        let wasm_hash = PageHash([0xCC; 32]);
        write_dettrace_v2(&trace_path, Seed64(9001), wasm_hash, &v2_entries).unwrap();
        assert_eq!(
            std::fs::metadata(&trace_path).unwrap().len(),
            (DETTRACE_HEADER_LEN + 3 * 64) as u64
        );

        let loaded = read_dettrace(&trace_path).unwrap();
        assert_eq!(loaded.header.version, DETTRACE_VERSION_V2);
        assert_eq!(loaded.header.seed, Seed64(9001));
        assert_eq!(loaded.header.entry_count, 3);
        assert_eq!(loaded.entries_v2, v2_entries);
        assert_eq!(loaded.entries.len(), 3);
        assert_eq!(loaded.entries[2].node_id, u16::MAX);

        assert!(diff_traces_v2(&loaded.entries_v2, &v2_entries).is_none());
        let mut alt = v2_entries.clone();
        alt[1].fuel_consumed_le = 999u32.to_le_bytes();
        let div = diff_traces_v2(&loaded.entries_v2, &alt).unwrap();
        assert_eq!(div.index, 1);
        assert_eq!(div.reason, "fuel_consumed mismatch");

        export_trace_v2_json(&json_path, &loaded.entries_v2).unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
        let arr = parsed.as_array().unwrap();
        assert_eq!(arr[1]["node_id"], 70_000);
        assert_eq!(arr[1]["fuel_consumed"], 888);
        assert_eq!(arr[1]["parent_seq_id"], 1);
        assert_eq!(arr[2]["event_kind"], "SyncCommit");

        let _ = std::fs::remove_file(&trace_path);
        let _ = std::fs::remove_file(&json_path);
    }

    #[test]
    fn legacy_v03_det_rng_state_json_without_version_defaults_to_v1_legacy_modulo() {
        let legacy_json = r#"{"seed":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32],"stream":7,"word_pos":42}"#;
        let state: detwasm_types::DetRngState = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(state.version, detwasm_types::RngVersion::V1LegacyModulo);
        let rng = detwasm_types::DetRng::restore(&state);
        assert_eq!(rng.version(), detwasm_types::RngVersion::V1LegacyModulo);
    }

    #[test]
    fn v1_to_v2_trace_lift_sets_payload_len_to_zero_instead_of_payload_ref() {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("detwasm_v1_lift_{}.dettrace", std::process::id()));
        let entries = vec![TraceEntry {
            seq_id: 1,
            sim_time_ns: 42_000,
            node_id: 3,
            event_kind: trace_kind::SYNC_COMMIT,
            flags: 1,
            payload_ref: 0x0000_0002_1234_5678,
            payload_hash: [0xAB; 16],
            state_merkle_root: [0xCD; 32],
        }];
        write_dettrace(&path, Seed64(7), PageHash([0x11; 32]), &entries).unwrap();
        let loaded = read_dettrace(&path).unwrap();
        assert_eq!(loaded.entries.len(), 1);
        assert_eq!(loaded.entries[0].payload_ref, 0x0000_0002_1234_5678);
        assert_eq!(loaded.entries_v2.len(), 1);
        assert_eq!(
            loaded.entries_v2[0].payload_len(),
            0,
            "v1->v2 lift must not copy legacy sidecar offset payload_ref into v2 payload_len"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn write_dettrace_and_v2_reject_entries_exceeding_max_trace_entries() {
        let dir = std::env::temp_dir();
        let p1 = dir.join(format!("detwasm_over_v1_{}.dettrace", std::process::id()));
        let p2 = dir.join(format!("detwasm_over_v2_{}.dettrace", std::process::id()));
        let _ = std::fs::remove_file(&p1);
        let _ = std::fs::remove_file(&p2);

        // Allocate zeroed u64 buffers (demand-paged via alloc_zeroed) and cast safely to slices
        // of length MAX_TRACE_ENTRIES + 1 without touching pages.
        let v1_words = (MAX_TRACE_ENTRIES + 1) * (std::mem::size_of::<TraceEntry>() / 8);
        let v1_buf = vec![0u64; v1_words];
        let v1_slice: &[TraceEntry] = bytemuck::cast_slice(&v1_buf);
        assert_eq!(v1_slice.len(), MAX_TRACE_ENTRIES + 1);
        let err1 = write_dettrace(&p1, Seed64(1), PageHash([0u8; 32]), v1_slice)
            .expect_err("write_dettrace must reject > MAX_TRACE_ENTRIES");
        assert!(err1.to_string().contains("exceeds max"));
        assert!(
            !p1.exists(),
            "rejected write_dettrace must not create output file"
        );
        drop(v1_buf);

        let v2_words = (MAX_TRACE_ENTRIES + 1) * (std::mem::size_of::<TraceEntryV2>() / 8);
        let v2_buf = vec![0u64; v2_words];
        let v2_slice: &[TraceEntryV2] = bytemuck::cast_slice(&v2_buf);
        assert_eq!(v2_slice.len(), MAX_TRACE_ENTRIES + 1);
        let err2 = write_dettrace_v2(&p2, Seed64(1), PageHash([0u8; 32]), v2_slice)
            .expect_err("write_dettrace_v2 must reject > MAX_TRACE_ENTRIES");
        assert!(err2.to_string().contains("exceeds max"));
        assert!(
            !p2.exists(),
            "rejected write_dettrace_v2 must not create output file"
        );
    }

    #[test]
    fn e11_json_export_preserves_exact_sim_time_ns() {
        let dir = std::env::temp_dir().join(format!("detwasm_e11_json_ns_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let v1_path = dir.join("v1.json");
        let v2_path = dir.join("v2.json");

        let e1 = TraceEntry {
            sim_time_ns: 1_234_567,
            seq_id: 1,
            node_id: 0,
            event_kind: trace_kind::TICK,
            flags: 0,
            state_merkle_root: [0u8; 32],
            payload_hash: [0u8; 16],
            payload_ref: 0,
        };
        export_trace_json(&v1_path, &[e1]).unwrap();
        let v1_rows: Vec<serde_json::Value> =
            serde_json::from_str(&std::fs::read_to_string(&v1_path).unwrap()).unwrap();
        assert_eq!(v1_rows[0]["sim_time_ns"].as_u64(), Some(1_234_567));
        assert_eq!(v1_rows[0]["sim_time_ms"].as_u64(), Some(1));

        let e2 = TraceEntryV2::new(
            2,
            1,
            9_876_543,
            0,
            42,
            100,
            trace_kind::TICK,
            0,
            0,
            [0u8; 16],
        );
        export_trace_v2_json(&v2_path, &[e2]).unwrap();
        let v2_rows: Vec<serde_json::Value> =
            serde_json::from_str(&std::fs::read_to_string(&v2_path).unwrap()).unwrap();
        assert_eq!(v2_rows[0]["sim_time_ns"].as_u64(), Some(9_876_543));
        assert_eq!(v2_rows[0]["sim_time_ms"].as_u64(), Some(9));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
