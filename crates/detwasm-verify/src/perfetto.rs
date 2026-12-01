#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Native Perfetto `.pftrace` (protobuf + zstd) exporter for `.dettrace` event streams.
//!
//! Emits wire-compatible `perfetto.protos.Trace` packets directly in pure Rust without
//! external protobuf codegen, using:
//! - `InternedData` string interning for event categories and names,
//! - Hierarchical `TrackDescriptor`s (root cluster track, cluster fault/oracle track, and
//!   per-node virtual-time tracks),
//! - `TrackEvent` slices for `PartitionOn`/`PartitionOff` and `NodeCrash`/`NodeRestart`
//!   spans, instant markers for ticks/writes/commits/violations, and `flow_ids` for
//!   inter-node message correlation,
//! - Zstd compression wrapped in `TracePacket.zstd_compressed_packets` (field 133,
//!   natively decoded by `ui.perfetto.dev` and Perfetto `trace_processor`).

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Write;
use std::path::Path;

use detwasm_types::{DetError, TraceEntry, trace_kind};

/// Perfetto `TracePacket` sequence flags bitmask.
const SEQ_INCREMENTAL_STATE_CLEARED: u32 = 1;
const SEQ_NEEDS_INCREMENTAL_STATE: u32 = 2;

/// Perfetto `TrackEvent.Type` wire enum values.
const TRACK_EVENT_TYPE_SLICE_BEGIN: u64 = 1;
const TRACK_EVENT_TYPE_SLICE_END: u64 = 2;
const TRACK_EVENT_TYPE_INSTANT: u64 = 3;

/// Fixed Perfetto track UUIDs for cluster-level hierarchy.
const ROOT_CLUSTER_TRACK_UUID: u64 = 1;
const FAULT_ORACLE_TRACK_UUID: u64 = 2;
const NODE_TRACK_UUID_BASE: u64 = 100;
const PARTITION_TRACK_UUID_BASE: u64 = 10_000;
const TRUSTED_PACKET_SEQ_ID: u32 = 1;

// Interned EventCategory IIDs (Perfetto requires non-zero IIDs).
const CAT_SIM: u64 = 1;
const CAT_NET: u64 = 2;
const CAT_FAULT: u64 = 3;
const CAT_ORACLE: u64 = 4;

// Interned EventName IIDs.
const NAME_TICK: u64 = 1;
const NAME_DELIVER_MSG: u64 = 2;
const NAME_CLIENT_WRITE: u64 = 3;
const NAME_PARTITION: u64 = 4;
const NAME_NODE_CRASH: u64 = 5;
const NAME_NODE_RESTART: u64 = 6;
const NAME_COMMIT: u64 = 7;
const NAME_VIOLATION: u64 = 8;
const NAME_STALE_DROPPED: u64 = 9;
const NAME_UNKNOWN: u64 = 10;

/// Minimal zero-dependency protobuf wire-format encoder.
#[derive(Default)]
struct ProtoWriter {
    buf: Vec<u8>,
}

impl ProtoWriter {
    fn write_varint(&mut self, mut v: u64) {
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                self.buf.push(byte);
                break;
            }
            self.buf.push(byte | 0x80);
        }
    }

    fn write_tag(&mut self, field_number: u32, wire_type: u8) {
        self.write_varint(((field_number as u64) << 3) | (wire_type as u64));
    }

    fn write_uint64(&mut self, field_number: u32, v: u64) {
        self.write_tag(field_number, 0);
        self.write_varint(v);
    }

    fn write_fixed64(&mut self, field_number: u32, v: u64) {
        self.write_tag(field_number, 1);
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_uint32(&mut self, field_number: u32, v: u32) {
        self.write_tag(field_number, 0);
        self.write_varint(v as u64);
    }

    fn write_bytes(&mut self, field_number: u32, bytes: &[u8]) {
        self.write_tag(field_number, 2);
        self.write_varint(bytes.len() as u64);
        self.buf.extend_from_slice(bytes);
    }

    fn write_string(&mut self, field_number: u32, s: &str) {
        self.write_bytes(field_number, s.as_bytes());
    }

    fn write_message(&mut self, field_number: u32, build: impl FnOnce(&mut ProtoWriter)) {
        let mut child = ProtoWriter::default();
        build(&mut child);
        self.write_bytes(field_number, &child.buf);
    }

    fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

fn hex_short(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn event_category_and_name(kind: u16) -> (u64, u64) {
    match kind {
        trace_kind::TICK => (CAT_SIM, NAME_TICK),
        trace_kind::DELIVER_MSG => (CAT_NET, NAME_DELIVER_MSG),
        trace_kind::CLIENT_WRITE => (CAT_SIM, NAME_CLIENT_WRITE),
        trace_kind::PARTITION_ON | trace_kind::PARTITION_OFF => (CAT_FAULT, NAME_PARTITION),
        trace_kind::NODE_CRASH => (CAT_FAULT, NAME_NODE_CRASH),
        trace_kind::NODE_RESTART => (CAT_FAULT, NAME_NODE_RESTART),
        trace_kind::COMMIT => (CAT_SIM, NAME_COMMIT),
        trace_kind::VIOLATION => (CAT_ORACLE, NAME_VIOLATION),
        trace_kind::STALE_DROPPED => (CAT_FAULT, NAME_STALE_DROPPED),
        _ => (CAT_SIM, NAME_UNKNOWN),
    }
}

fn write_interned_entry(w: &mut ProtoWriter, field_number: u32, iid: u64, name: &str) {
    w.write_message(field_number, |m| {
        m.write_uint64(1, iid);
        m.write_string(2, name);
    });
}

fn write_track_descriptor_packet(
    trace: &mut ProtoWriter,
    uuid: u64,
    parent_uuid: Option<u64>,
    name: &str,
) {
    // Trace.packet = 1
    trace.write_message(1, |pkt| {
        // TracePacket.track_descriptor = 60
        pkt.write_message(60, |td| {
            td.write_uint64(1, uuid);
            td.write_string(2, name);
            if let Some(parent) = parent_uuid {
                td.write_uint64(5, parent);
            }
        });
    });
}

fn write_debug_uint(te: &mut ProtoWriter, name: &str, val: u64) {
    // TrackEvent.debug_annotations = 4; DebugAnnotation.name = 10, uint_value = 3
    te.write_message(4, |da| {
        da.write_string(10, name);
        da.write_uint64(3, val);
    });
}

fn write_debug_str(te: &mut ProtoWriter, name: &str, val: &str) {
    te.write_message(4, |da| {
        da.write_string(10, name);
        da.write_string(6, val);
    });
}

/// Encodes a slice of [`TraceEntry`] records into an uncompressed wire-format
/// `perfetto.protos.Trace` protobuf byte vector.
pub fn encode_perfetto_protobuf(entries: &[TraceEntry]) -> Vec<u8> {
    let mut trace = ProtoWriter::default();

    // Packet 1: clear incremental state and populate interned category & event name tables.
    trace.write_message(1, |pkt| {
        pkt.write_uint32(10, TRUSTED_PACKET_SEQ_ID);
        pkt.write_uint32(13, SEQ_INCREMENTAL_STATE_CLEARED);
        // TracePacket.interned_data = 12
        pkt.write_message(12, |id| {
            for (iid, name) in [
                (CAT_SIM, "sim"),
                (CAT_NET, "net"),
                (CAT_FAULT, "fault"),
                (CAT_ORACLE, "oracle"),
            ] {
                write_interned_entry(id, 1, iid, name);
            }
            for (iid, name) in [
                (NAME_TICK, "Tick"),
                (NAME_DELIVER_MSG, "DeliverMsg"),
                (NAME_CLIENT_WRITE, "ClientWrite"),
                (NAME_PARTITION, "Partition"),
                (NAME_NODE_CRASH, "NodeCrash"),
                (NAME_NODE_RESTART, "NodeRestart"),
                (NAME_COMMIT, "Commit"),
                (NAME_VIOLATION, "Violation"),
                (NAME_STALE_DROPPED, "StaleDropped"),
                (NAME_UNKNOWN, "Unknown"),
            ] {
                write_interned_entry(id, 2, iid, name);
            }
        });
    });

    // Discover all distinct node IDs in deterministic sorted order.
    let mut node_ids = BTreeSet::new();
    for e in entries {
        if e.node_id != u16::MAX {
            node_ids.insert(e.node_id);
        }
    }

    // Emit TrackDescriptors for root cluster, cluster faults/oracles, and each node.
    write_track_descriptor_packet(&mut trace, ROOT_CLUSTER_TRACK_UUID, None, "DetWasm Cluster");
    write_track_descriptor_packet(
        &mut trace,
        FAULT_ORACLE_TRACK_UUID,
        Some(ROOT_CLUSTER_TRACK_UUID),
        "Faults & Oracles",
    );
    for nid in &node_ids {
        write_track_descriptor_packet(
            &mut trace,
            NODE_TRACK_UUID_BASE + u64::from(*nid),
            Some(ROOT_CLUSTER_TRACK_UUID),
            &format!("Node {nid}"),
        );
        write_track_descriptor_packet(
            &mut trace,
            PARTITION_TRACK_UUID_BASE + u64::from(*nid),
            Some(FAULT_ORACLE_TRACK_UUID),
            &format!("Node {nid} Partition"),
        );
    }

    // Track open partition & crash spans so every SLICE_BEGIN gets a matching SLICE_END
    // and concurrent per-node partitions never violate Perfetto's LIFO nesting rules.
    let mut active_partitions: BTreeSet<u16> = BTreeSet::new();
    let mut active_crashes: BTreeSet<u16> = BTreeSet::new();
    let mut last_ts_ns: u64 = 0;

    for e in entries {
        last_ts_ns = last_ts_ns.max(e.sim_time_ns);
        let (cat_iid, name_iid) = event_category_and_name(e.event_kind);
        let node_track = if e.node_id == u16::MAX {
            FAULT_ORACLE_TRACK_UUID
        } else {
            NODE_TRACK_UUID_BASE + u64::from(e.node_id)
        };
        let partition_track = if e.node_id == u16::MAX {
            FAULT_ORACLE_TRACK_UUID
        } else {
            PARTITION_TRACK_UUID_BASE + u64::from(e.node_id)
        };

        let (track_uuid, event_type, emit_name_and_cat) = match e.event_kind {
            trace_kind::PARTITION_ON => {
                if active_partitions.insert(e.node_id) {
                    (partition_track, TRACK_EVENT_TYPE_SLICE_BEGIN, true)
                } else {
                    (partition_track, TRACK_EVENT_TYPE_INSTANT, true)
                }
            }
            trace_kind::PARTITION_OFF => {
                if active_partitions.remove(&e.node_id) {
                    (partition_track, TRACK_EVENT_TYPE_SLICE_END, false)
                } else {
                    (partition_track, TRACK_EVENT_TYPE_INSTANT, true)
                }
            }
            trace_kind::NODE_CRASH => {
                if active_crashes.insert(e.node_id) {
                    (node_track, TRACK_EVENT_TYPE_SLICE_BEGIN, true)
                } else {
                    (node_track, TRACK_EVENT_TYPE_INSTANT, true)
                }
            }
            trace_kind::NODE_RESTART => {
                if active_crashes.remove(&e.node_id) {
                    (node_track, TRACK_EVENT_TYPE_SLICE_END, false)
                } else {
                    (node_track, TRACK_EVENT_TYPE_INSTANT, true)
                }
            }
            trace_kind::VIOLATION => (FAULT_ORACLE_TRACK_UUID, TRACK_EVENT_TYPE_INSTANT, true),
            _ => (node_track, TRACK_EVENT_TYPE_INSTANT, true),
        };

        trace.write_message(1, |pkt| {
            pkt.write_uint64(8, e.sim_time_ns);
            pkt.write_uint32(10, TRUSTED_PACKET_SEQ_ID);
            pkt.write_uint32(13, SEQ_NEEDS_INCREMENTAL_STATE);
            pkt.write_message(11, |te| {
                if emit_name_and_cat {
                    te.write_uint64(3, cat_iid);
                    te.write_uint64(10, name_iid);
                }
                te.write_uint64(9, event_type);
                te.write_uint64(11, track_uuid);

                // Attach deterministic non-zero correlation flow_id on message delivery.
                if e.event_kind == trace_kind::DELIVER_MSG {
                    let raw = u64::from_le_bytes(e.payload_hash[0..8].try_into().unwrap());
                    let flow_id = if raw == 0 { e.seq_id.max(1) } else { raw };
                    te.write_fixed64(47, flow_id);
                }

                write_debug_uint(te, "seq_id", e.seq_id);
                if e.node_id != u16::MAX {
                    write_debug_uint(te, "node_id", u64::from(e.node_id));
                }
                if e.flags != 0 {
                    write_debug_uint(te, "flags", u64::from(e.flags));
                }
                if e.event_kind == trace_kind::VIOLATION || e.event_kind == trace_kind::COMMIT {
                    write_debug_str(te, "merkle_root", &hex_short(&e.state_merkle_root[..8]));
                    write_debug_str(te, "payload_hash", &hex_short(&e.payload_hash[..8]));
                }
            });
        });
    }

    // Close any spans still open at end-of-trace so Perfetto renders clean bounded slices.
    for nid in active_partitions {
        let track_uuid = if nid == u16::MAX {
            FAULT_ORACLE_TRACK_UUID
        } else {
            PARTITION_TRACK_UUID_BASE + u64::from(nid)
        };
        trace.write_message(1, |pkt| {
            pkt.write_uint64(8, last_ts_ns);
            pkt.write_uint32(10, TRUSTED_PACKET_SEQ_ID);
            pkt.write_uint32(13, SEQ_NEEDS_INCREMENTAL_STATE);
            pkt.write_message(11, |te| {
                te.write_uint64(9, TRACK_EVENT_TYPE_SLICE_END);
                te.write_uint64(11, track_uuid);
            });
        });
    }
    for nid in active_crashes {
        let track_uuid = if nid == u16::MAX {
            FAULT_ORACLE_TRACK_UUID
        } else {
            NODE_TRACK_UUID_BASE + u64::from(nid)
        };
        trace.write_message(1, |pkt| {
            pkt.write_uint64(8, last_ts_ns);
            pkt.write_uint32(10, TRUSTED_PACKET_SEQ_ID);
            pkt.write_uint32(13, SEQ_NEEDS_INCREMENTAL_STATE);
            pkt.write_message(11, |te| {
                te.write_uint64(9, TRACK_EVENT_TYPE_SLICE_END);
                te.write_uint64(11, track_uuid);
            });
        });
    }

    trace.into_bytes()
}

/// Exports a [`TraceEntry`] slice to a zstd-compressed native Perfetto `.pftrace` file.
///
/// Returns `(uncompressed_protobuf_bytes, compressed_file_bytes)`.
pub fn export_perfetto_pftrace(
    path: &Path,
    entries: &[TraceEntry],
) -> Result<(usize, usize), DetError> {
    let raw = encode_perfetto_protobuf(entries);
    let compressed = zstd::stream::encode_all(raw.as_slice(), 3)
        .map_err(|e| DetError::Simulation(format!("perfetto zstd encode failed: {e}")))?;
    // Wrap zstd-compressed Trace payload in TracePacket.zstd_compressed_packets (field 133).
    let mut envelope = ProtoWriter::default();
    envelope.write_message(1, |pkt| {
        pkt.write_bytes(133, &compressed);
    });
    let wrapped = envelope.into_bytes();
    let mut f = File::create(path)?;
    f.write_all(&wrapped)?;
    f.flush()?;
    Ok((raw.len(), wrapped.len()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal protobuf wire parser used to validate emitted Perfetto `Trace` wire structure.
    fn decode_wire_fields(mut data: &[u8]) -> Vec<(u32, u8, Vec<u8>, u64)> {
        let mut out = Vec::new();
        while !data.is_empty() {
            let tag = read_varint(&mut data).expect("valid tag varint");
            let field_num = (tag >> 3) as u32;
            let wire_type = (tag & 0x7) as u8;
            match wire_type {
                0 => {
                    let val = read_varint(&mut data).expect("valid varint");
                    out.push((field_num, wire_type, Vec::new(), val));
                }
                1 => {
                    assert!(data.len() >= 8, "truncated fixed64 field");
                    let val = u64::from_le_bytes(data[..8].try_into().unwrap());
                    data = &data[8..];
                    out.push((field_num, wire_type, Vec::new(), val));
                }
                2 => {
                    let len = read_varint(&mut data).expect("valid len") as usize;
                    assert!(data.len() >= len, "truncated length-delimited field");
                    let bytes = data[..len].to_vec();
                    data = &data[len..];
                    out.push((field_num, wire_type, bytes, 0));
                }
                other => panic!("unexpected protobuf wire type {other}"),
            }
        }
        out
    }

    fn read_varint(data: &mut &[u8]) -> Option<u64> {
        let mut val = 0u64;
        let mut shift = 0u32;
        while let Some((&b, rest)) = data.split_first() {
            *data = rest;
            val |= u64::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Some(val);
            }
            shift += 7;
            assert!(shift < 64, "varint overflow");
        }
        None
    }

    fn mk_entry(seq_id: u64, sim_time_ns: u64, node_id: u16, event_kind: u16) -> TraceEntry {
        TraceEntry {
            sim_time_ns,
            seq_id,
            node_id,
            event_kind,
            flags: 0,
            payload_ref: 0,
            payload_hash: [seq_id as u8; 16],
            state_merkle_root: [0xAB; 32],
        }
    }

    #[test]
    fn perfetto_protobuf_and_zstd_roundtrip_emits_tracks_interning_flows_and_spans() {
        let entries = vec![
            mk_entry(1, 10_000, 0, trace_kind::TICK),
            mk_entry(2, 20_000, 1, trace_kind::DELIVER_MSG),
            mk_entry(3, 30_000, 0, trace_kind::PARTITION_ON),
            mk_entry(4, 40_000, 1, trace_kind::NODE_CRASH),
            mk_entry(5, 50_000, 0, trace_kind::PARTITION_OFF),
            mk_entry(6, 60_000, 1, trace_kind::NODE_RESTART),
            mk_entry(7, 70_000, u16::MAX, trace_kind::VIOLATION),
        ];

        let dir = std::env::temp_dir().join("detwasm_perfetto_test");
        std::fs::create_dir_all(&dir).unwrap();
        let pftrace_path = dir.join("sample.pftrace");

        let (raw_len, zst_len) = export_perfetto_pftrace(&pftrace_path, &entries).unwrap();
        assert!(raw_len > 0 && zst_len > 0);

        let disk_bytes = std::fs::read(&pftrace_path).unwrap();
        assert_eq!(disk_bytes.len(), zst_len);
        // Verify TracePacket.zstd_compressed_packets (field 133) envelope around Zstd payload.
        let outer = decode_wire_fields(&disk_bytes);
        assert_eq!(outer.len(), 1);
        assert_eq!((outer[0].0, outer[0].1), (1, 2));
        let outer_pkt = decode_wire_fields(&outer[0].2);
        assert_eq!(outer_pkt.len(), 1);
        assert_eq!((outer_pkt[0].0, outer_pkt[0].1), (133, 2));
        let zst_payload = &outer_pkt[0].2;
        assert_eq!(&zst_payload[..4], &[0x28, 0xB5, 0x2F, 0xFD]);

        let decoded_proto = zstd::stream::decode_all(zst_payload.as_slice()).unwrap();
        assert_eq!(decoded_proto.len(), raw_len);

        // Parse top-level Trace.packet (field 1) messages.
        let packets = decode_wire_fields(&decoded_proto);
        // 1 interned packet + 6 track descriptors (root, faults, node0, node0-part, node1, node1-part) + 7 event packets = 14.
        assert_eq!(packets.len(), 14);
        assert!(packets.iter().all(|(f, wt, _, _)| *f == 1 && *wt == 2));

        // Verify packet 0 has InternedData (field 12) and sequence_flags = 1 (field 13).
        let p0 = decode_wire_fields(&packets[0].2);
        assert!(p0.iter().any(|(f, _, _, v)| *f == 13 && *v == 1));
        assert!(p0.iter().any(|(f, wt, _, _)| *f == 12 && *wt == 2));

        // Count TrackDescriptor packets (field 60) and TrackEvent packets (field 11).
        let mut td_count = 0;
        let mut te_count = 0;
        let mut flow_count = 0;
        let mut slice_begins = 0;
        let mut slice_ends = 0;
        for (_, _, pkt_bytes, _) in &packets {
            for (f, _, child, _) in decode_wire_fields(pkt_bytes) {
                if f == 60 {
                    td_count += 1;
                } else if f == 11 {
                    te_count += 1;
                    for (tf, twt, _, tv) in decode_wire_fields(&child) {
                        if tf == 47 {
                            assert_eq!(twt, 1, "flow_ids must use fixed64 wire type 1");
                            flow_count += 1;
                        }
                        if tf == 9 && tv == TRACK_EVENT_TYPE_SLICE_BEGIN {
                            slice_begins += 1;
                        }
                        if tf == 9 && tv == TRACK_EVENT_TYPE_SLICE_END {
                            slice_ends += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(td_count, 6);
        assert_eq!(te_count, 7);
        assert_eq!(flow_count, 1);
        assert_eq!(slice_begins, 2); // PARTITION_ON + NODE_CRASH
        assert_eq!(slice_ends, 2); // PARTITION_OFF + NODE_RESTART

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn perfetto_exporter_is_bit_deterministic_and_closes_dangling_spans() {
        let entries = vec![
            mk_entry(1, 5_000, 0, trace_kind::PARTITION_ON),
            mk_entry(2, 9_000, 0, trace_kind::NODE_CRASH),
        ];
        let a = encode_perfetto_protobuf(&entries);
        let b = encode_perfetto_protobuf(&entries);
        assert_eq!(a, b);
        let packets = decode_wire_fields(&a);
        // 1 intern + 4 tracks (root, faults, node0, node0-part) + 2 events + 2 auto-closed spans = 9.
        assert_eq!(packets.len(), 9);
    }
}
