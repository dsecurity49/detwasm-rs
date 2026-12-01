#![deny(clippy::disallowed_types)]

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use detwasm_types::{trace_kind, DetError, PageHash, Seed64, TraceEntry};
use serde::{Deserialize, Serialize};

pub const DETTRACE_MAGIC: &[u8; 8] = b"DETWASM1";
pub const DETTRACE_VERSION: u32 = 1;
pub const DETTRACE_HEADER_LEN: usize = 128;
pub const MAX_TRACE_ENTRIES: usize = 10_000_000;
pub const MAX_SIDECAR_RECORDS: usize = 10_000_000;
pub const MAX_SIDECAR_RECORD_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DetTraceHeader {
    pub version: u32,
    pub seed: Seed64,
    pub wasm_blake3: PageHash,
    pub entry_count: u64,
}

#[derive(Debug, Clone)]
pub struct DetTraceFile {
    pub header: DetTraceHeader,
    pub entries: Vec<TraceEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceDivergence {
    pub index: usize,
    pub left_seq: Option<u64>,
    pub right_seq: Option<u64>,
    pub left_kind: Option<String>,
    pub right_kind: Option<String>,
    pub left_time_ns: Option<u64>,
    pub right_time_ns: Option<u64>,
    pub reason: String,
}

pub fn write_dettrace(
    path: &Path,
    seed: Seed64,
    wasm_blake3: PageHash,
    entries: &[TraceEntry],
) -> Result<(), DetError> {
    let mut w = BufWriter::new(File::create(path)?);
    let mut header = [0u8; DETTRACE_HEADER_LEN];
    header[0..8].copy_from_slice(DETTRACE_MAGIC);
    header[8..12].copy_from_slice(&DETTRACE_VERSION.to_le_bytes());
    header[12..20].copy_from_slice(&seed.0.to_le_bytes());
    header[20..52].copy_from_slice(&wasm_blake3.0);
    header[52..60].copy_from_slice(&(entries.len() as u64).to_le_bytes());
    w.write_all(&header)?;
    let raw: &[u8] = bytemuck::cast_slice(entries);
    w.write_all(raw)?;
    w.flush()?;
    Ok(())
}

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
    if version != DETTRACE_VERSION {
        return Err(DetError::Simulation(format!(
            "unsupported .dettrace version {version}"
        )));
    }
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
        .checked_mul(std::mem::size_of::<TraceEntry>())
        .ok_or_else(|| DetError::Simulation(".dettrace byte length overflow".into()))?;
    let expected_len = (DETTRACE_HEADER_LEN as u64)
        .checked_add(payload_bytes as u64)
        .ok_or_else(|| DetError::Simulation(".dettrace total size overflow".into()))?;
    if file_len != expected_len {
        return Err(DetError::Simulation(format!(
            ".dettrace length mismatch: file is {file_len} bytes, header expects {expected_len} bytes"
        )));
    }

    let mut entries = vec![bytemuck::Zeroable::zeroed(); entry_count];
    r.read_exact(bytemuck::cast_slice_mut(&mut entries))?;

    Ok(DetTraceFile {
        header: DetTraceHeader {
            version,
            seed,
            wasm_blake3: PageHash(wasm_hash),
            entry_count: entry_count as u64,
        },
        entries,
    })
}

/// Find the exact first `TraceEntry` index where two `.dettrace` streams diverge.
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

#[derive(Serialize)]
struct JsonTraceRow<'a> {
    index: usize,
    sim_time_ms: u64,
    seq_id: u64,
    node_id: u16,
    event_kind: &'a str,
    payload_hash_hex: String,
}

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

pub const SIDECAR_MAGIC: &[u8; 8] = b"DETSIDE1";

/// Compute canonical 128-bit BLAKE3 prefix hash stored in `TraceEntry::payload_hash`.
pub fn payload_hash_128(payload: &[u8]) -> [u8; 16] {
    let full = blake3::hash(payload);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full.as_bytes()[..16]);
    out
}

/// Write a zstd-compressed `.dettrace.zst` payload sidecar file.
///
/// Returns `(payload_ref_offset, payload_hash_128)` for each payload in input order,
/// where `payload_ref_offset` is the uncompressed stream byte offset of that record.
pub fn write_sidecar_zst(
    path: &Path,
    payloads: &[&[u8]],
    compression_level: i32,
) -> Result<Vec<(u64, [u8; 16])>, DetError> {
    let file = File::create(path)?;
    let mut enc = zstd::stream::Encoder::new(BufWriter::new(file), compression_level)
        .map_err(|e| DetError::Simulation(format!("zstd encoder init: {e}")))?;

    enc.write_all(SIDECAR_MAGIC)?;
    enc.write_all(&(payloads.len() as u64).to_le_bytes())?;

    let mut offset: u64 = 16;
    let mut refs = Vec::with_capacity(payloads.len());
    for payload in payloads {
        let len = payload.len() as u32;
        enc.write_all(&len.to_le_bytes())?;
        enc.write_all(payload)?;
        refs.push((offset, payload_hash_128(payload)));
        offset = offset.saturating_add(4 + u64::from(len));
    }
    enc.finish()
        .map_err(|e| DetError::Simulation(format!("zstd encoder finish: {e}")))?;
    Ok(refs)
}

/// Read a zstd-compressed `.dettrace.zst` payload sidecar into an offset-indexed `BTreeMap`.
pub fn read_sidecar_zst(path: &Path) -> Result<BTreeMap<u64, Vec<u8>>, DetError> {
    let file = File::open(path)?;
    let mut dec = zstd::stream::Decoder::new(BufReader::new(file))
        .map_err(|e| DetError::Simulation(format!("zstd decoder init: {e}")))?;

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

    const MAX_SIDECAR_TOTAL_BYTES: usize = 256 * 1024 * 1024;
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
        total_bytes = total_bytes
            .checked_add(len)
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
    Ok(map)
}

/// Verify a sidecar payload against a `TraceEntry`'s 128-bit `payload_hash`.
pub fn verify_sidecar_payload(payload: &[u8], expected_hash: &[u8; 16]) -> bool {
    payload_hash_128(payload) == *expected_hash
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
