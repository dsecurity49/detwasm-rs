use std::collections::{BTreeMap, BTreeSet};

use detwasm_types::SimTimeNs;
use serde::{Deserialize, Serialize};

use super::linearizability::{HistoryOp, KvInput, KvOutput};

/// Single micro-operation inside an `elle-cli` / `adya`-compatible transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ElleMicroOp {
    /// Read a register or list key (`["r", key, value]`).
    Read {
        /// Key identifier (string or integer serialized as JSON).
        key: i64,
        /// Observed value (`None` serializes as JSON `null` for reads before completion or missing keys).
        value: Option<serde_json::Value>,
    },
    /// Write a register key (`["w", key, value]`).
    Write {
        /// Key identifier.
        key: i64,
        /// Value written to the key.
        value: serde_json::Value,
    },
    /// Append an element to a list key (`["append", key, value]`).
    Append {
        /// List key identifier.
        key: i64,
        /// Value appended to the list.
        value: serde_json::Value,
    },
}

impl ElleMicroOp {
    fn to_json_array(&self, hide_read_value: bool) -> serde_json::Value {
        match self {
            ElleMicroOp::Read { key, value } => {
                let v = if hide_read_value {
                    serde_json::Value::Null
                } else {
                    value.clone().unwrap_or(serde_json::Value::Null)
                };
                serde_json::json!(["r", key, v])
            }
            ElleMicroOp::Write { key, value } => serde_json::json!(["w", key, value]),
            ElleMicroOp::Append { key, value } => serde_json::json!(["append", key, value]),
        }
    }
}

/// Terminal outcome of a transactional operation in an `elle-cli` / `adya` history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ElleTxnStatus {
    /// Transaction committed and returned (`"ok"`).
    Ok,
    /// Transaction deterministically aborted (`"fail"`).
    Fail,
    /// Transaction outcome unknown due to crash/timeout (`"info"`).
    Info,
}

impl ElleTxnStatus {
    fn as_str(self) -> &'static str {
        match self {
            ElleTxnStatus::Ok => "ok",
            ElleTxnStatus::Fail => "fail",
            ElleTxnStatus::Info => "info",
        }
    }
}

/// Transactional operation interval exportable to `elle-cli` / `adya` JSON histories.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElleTxnOp {
    /// Client process identifier.
    pub client: u32,
    /// Logical virtual invocation timestamp (nanoseconds).
    pub invoke_ns: SimTimeNs,
    /// Logical virtual completion timestamp (`None` if crashed/in-flight -> `"info"`).
    pub return_ns: Option<SimTimeNs>,
    /// Completion status when `return_ns` is `Some`.
    pub status: ElleTxnStatus,
    /// Ordered list of read/write/append micro-operations inside this transaction.
    pub ops: Vec<ElleMicroOp>,
}

/// Converts a KV register [`HistoryOp`] slice into single-statement `rw-register`
/// [`ElleTxnOp`] records suitable for `elle-cli` or `adya`.
pub fn kv_history_to_elle_txns(ops: &[HistoryOp<KvInput, KvOutput>]) -> Vec<ElleTxnOp> {
    ops.iter()
        .map(|op| {
            let (micros, explicit_fail) = match (&op.input, &op.output) {
                (KvInput::Put { key, val }, _) => (
                    vec![ElleMicroOp::Write {
                        key: i64::from(*key),
                        value: serde_json::json!(*val),
                    }],
                    false,
                ),
                (KvInput::Get { key }, Some(KvOutput::Value(Some(v)))) => (
                    vec![ElleMicroOp::Read {
                        key: i64::from(*key),
                        value: Some(serde_json::json!(*v)),
                    }],
                    false,
                ),
                (KvInput::Get { key }, _) => (
                    vec![ElleMicroOp::Read {
                        key: i64::from(*key),
                        value: None,
                    }],
                    false,
                ),
                (
                    KvInput::Cas { key, new_val, .. },
                    Some(KvOutput::CasResult {
                        swapped: true,
                        prev,
                    }),
                ) => (
                    vec![
                        ElleMicroOp::Read {
                            key: i64::from(*key),
                            value: prev.map(|v| serde_json::json!(v)),
                        },
                        ElleMicroOp::Write {
                            key: i64::from(*key),
                            value: serde_json::json!(*new_val),
                        },
                    ],
                    false,
                ),
                (
                    KvInput::Cas { key, .. },
                    Some(KvOutput::CasResult {
                        swapped: false,
                        prev,
                    }),
                ) => (
                    vec![ElleMicroOp::Read {
                        key: i64::from(*key),
                        value: prev.map(|v| serde_json::json!(v)),
                    }],
                    false,
                ),
                (KvInput::Cas { key, new_val, .. }, _) => (
                    vec![
                        ElleMicroOp::Read {
                            key: i64::from(*key),
                            value: None,
                        },
                        ElleMicroOp::Write {
                            key: i64::from(*key),
                            value: serde_json::json!(*new_val),
                        },
                    ],
                    false,
                ),
            };
            let status = if explicit_fail {
                ElleTxnStatus::Fail
            } else if op.return_ns.is_some() && op.output.is_some() {
                ElleTxnStatus::Ok
            } else {
                ElleTxnStatus::Info
            };
            ElleTxnOp {
                client: op.client,
                invoke_ns: op.invoke_ns,
                return_ns: op.return_ns,
                status,
                ops: micros,
            }
        })
        .collect()
}

/// Serializes a slice of [`ElleTxnOp`] intervals into an `elle-cli` / `adya`-compatible
/// JSON history array of chronological `"invoke"` and `"ok"`/`"fail"`/`"info"` events.
pub fn format_elle_history_json(txns: &[ElleTxnOp]) -> Result<String, detwasm_types::DetError> {
    // Compute max observed timestamp so indeterminate `:info` completions sit at `max_ts + 1`
    // (preserving Jepsen/Elle real-time overlap with all concurrent operations).
    let max_ts = txns
        .iter()
        .map(|t| {
            t.return_ns
                .map_or(t.invoke_ns.0, |r| r.0.max(t.invoke_ns.0))
        })
        .max()
        .unwrap_or(0);
    let info_ts = max_ts.saturating_add(1);

    // Assign Jepsen-compliant process IDs so no process overlaps two invocations or is reused after `:info`.
    let mut order: Vec<usize> = (0..txns.len()).collect();
    order.sort_by_key(|&i| (txns[i].invoke_ns.0, i));
    let mut next_synth_proc: u32 = txns
        .iter()
        .map(|t| t.client)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    let mut busy_until: BTreeMap<u32, Option<u64>> = BTreeMap::new();
    let mut assigned_proc: Vec<u32> = vec![0; txns.len()];
    for &idx in &order {
        let txn = &txns[idx];
        let can_reuse = match busy_until.get(&txn.client) {
            None => true,
            Some(Some(prev_ret)) => *prev_ret < txn.invoke_ns.0,
            Some(None) => false, // retired by prior `:info`
        };
        let proc_id = if can_reuse {
            txn.client
        } else {
            let p = next_synth_proc;
            next_synth_proc = next_synth_proc.saturating_add(1);
            p
        };
        let is_info = txn.return_ns.is_none() || txn.status == ElleTxnStatus::Info;
        busy_until.insert(
            proc_id,
            if is_info {
                None
            } else {
                txn.return_ns.map(|r| r.0)
            },
        );
        assigned_proc[idx] = proc_id;
    }

    // Each event sorts deterministically by (timestamp_ns, is_completion, txn_idx) so
    // invocations strictly precede same-timestamp completions.
    let mut events: Vec<(u64, u8, usize, serde_json::Value)> = Vec::with_capacity(txns.len() * 2);
    for (idx, txn) in txns.iter().enumerate() {
        let proc_id = assigned_proc[idx];
        let inv_vals: Vec<serde_json::Value> =
            txn.ops.iter().map(|m| m.to_json_array(true)).collect();
        events.push((
            txn.invoke_ns.0,
            0,
            idx,
            serde_json::json!({
                "type": "invoke",
                "f": "txn",
                "process": proc_id,
                "time": txn.invoke_ns.0,
                "value": inv_vals,
            }),
        ));
        if let Some(ret_ns) = txn.return_ns {
            let ret_vals: Vec<serde_json::Value> =
                txn.ops.iter().map(|m| m.to_json_array(false)).collect();
            events.push((
                ret_ns.0,
                1,
                idx,
                serde_json::json!({
                    "type": txn.status.as_str(),
                    "f": "txn",
                    "process": proc_id,
                    "time": ret_ns.0,
                    "value": ret_vals,
                }),
            ));
        } else {
            events.push((
                info_ts,
                1,
                idx,
                serde_json::json!({
                    "type": "info",
                    "f": "txn",
                    "process": proc_id,
                    "time": info_ts,
                    "value": inv_vals,
                }),
            ));
        }
    }
    events.sort_by_key(|(ts, phase, idx, _)| (*ts, *phase, *idx));

    let indexed: Vec<serde_json::Value> = events
        .into_iter()
        .enumerate()
        .map(|(index, (_, _, _, mut obj))| {
            if let Some(map) = obj.as_object_mut() {
                map.insert("index".to_string(), serde_json::json!(index));
            }
            obj
        })
        .collect();

    serde_json::to_string_pretty(&indexed)
        .map_err(|e| detwasm_types::DetError::Simulation(format!("elle json encode failed: {e}")))
}

/// Writes an `elle-cli` / `adya`-compatible JSON history file to `path`.
pub fn export_elle_history_json(
    path: &std::path::Path,
    txns: &[ElleTxnOp],
) -> Result<(), detwasm_types::DetError> {
    let json = format_elle_history_json(txns)?;
    std::fs::write(path, json)?;
    Ok(())
}

/// Typed directed dependency edge in an Adya Direct Serialization Graph (DSG).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AdyaEdgeKind {
    /// Write-Write (`ww`) version-order dependency.
    Ww,
    /// Write-Read (`wr`) read-from dependency.
    Wr,
    /// Read-Write (`rw`) anti-dependency (read observed older state before later write).
    Rw,
    /// Real-Time (`rt`) external-consistency ordering (`T1.return_ns < T2.invoke_ns`).
    Rt,
}

/// Concrete transactional isolation anomaly detected by [`check_elle_isolation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IsolationAnomaly {
    /// **G0 (Dirty Write)**: cycle composed exclusively of `ww` write-write edges.
    G0DirtyWrite {
        /// Transaction indices forming the minimal witness cycle.
        cycle: Vec<usize>,
    },
    /// **G1a (Aborted Read)**: committed transaction observed a write from a failed/aborted transaction.
    G1aAbortedRead {
        /// Aborted writer transaction index.
        aborted_txn: usize,
        /// Committed reader transaction index.
        reader_txn: usize,
        /// Affected key.
        key: i64,
    },
    /// **G1b (Intermediate Read)**: committed transaction observed a non-final write of another transaction.
    G1bIntermediateRead {
        /// Writer transaction index that later overwrote the same key.
        writer_txn: usize,
        /// Reader transaction index that observed the intermediate value.
        reader_txn: usize,
        /// Affected key.
        key: i64,
    },
    /// **G1c (Circular Information Flow)**: cycle in `ww` + `wr` edges.
    G1cCircularInfoFlow {
        /// Transaction indices forming the witness cycle.
        cycle: Vec<usize>,
    },
    /// **G-SIa (Interference)**: Adya Start-ordered Serialization Graph (SSG) cycle with 0 `rw` edges.
    ///
    /// Note: on black-box histories without internal MVCC start-order timestamps, non-`rt` 0-`rw`
    /// cycles are reported as [`Self::G0DirtyWrite`] / [`Self::G1cCircularInfoFlow`], and `rt`-based
    /// violations are reported as [`Self::StrongSiViolation`]; this variant is retained for
    /// schema compatibility and report predicates.
    GSIaInterference {
        /// Transaction indices forming the witness cycle.
        cycle: Vec<usize>,
    },
    /// **G-SIb (Missed Version)**: Adya Start-ordered Serialization Graph (SSG) cycle with 1 `rw` edge.
    ///
    /// Note: on black-box histories without internal MVCC start-order timestamps, non-`rt` 1-`rw`
    /// cycles are reported as [`Self::GSingleReadSkew`], and `rt`-based violations are reported as
    /// [`Self::StrongSiViolation`]; this variant is retained for schema compatibility and report predicates.
    GSIbMissedVersion {
        /// Transaction indices forming the witness cycle.
        cycle: Vec<usize>,
    },
    /// **Strong Snapshot Isolation Violation**: cycle requiring real-time `rt` edges with no two adjacent `rw` edges (0 `rw`, 1 `rw`, or `>= 2` non-adjacent `rw` edges; valid under Adya SI, invalid under Strong SI / Strict Serializability).
    StrongSiViolation {
        /// Transaction indices forming the witness cycle.
        cycle: Vec<usize>,
    },
    /// **G-single (Read Skew / Single Anti-Dependency Cycle)**: cycle containing exactly one `rw` edge.
    GSingleReadSkew {
        /// Transaction indices forming the witness cycle.
        cycle: Vec<usize>,
    },
    /// **G-nonadjacent (Long Fork / SI Violation)**: cycle with `>= 2` `rw` edges, no two adjacent.
    GNonAdjacent {
        /// Transaction indices forming the witness cycle.
        cycle: Vec<usize>,
    },
    /// **G2-item (Write Skew / Lost Update)**: cycle containing two or more `rw` anti-dependency edges.
    G2ItemWriteSkew {
        /// Transaction indices forming the witness cycle.
        cycle: Vec<usize>,
    },
    /// **Strict Serializability Violation**: serializable under `ww/wr/rw` alone, but cyclic with real-time `rt` edges.
    StrictSerializability {
        /// Transaction indices forming the witness cycle.
        cycle: Vec<usize>,
    },
}

/// Non-fatal history-structure diagnostic emitted by Elle v2 when unique-value assumptions are broken.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ElleHistoryWarning {
    /// Two or more committed transactions wrote the exact same value to `key`, making `wr` ambiguous.
    NonUniqueValue {
        /// Affected key.
        key: i64,
        /// Transaction indices that wrote the duplicate value.
        writers: Vec<usize>,
    },
    /// A single transaction wrote `key` more than once (intermediate writes checked for `G1b`).
    IntraTxnOverwrite {
        /// Transaction index performing multiple writes to `key`.
        txn: usize,
        /// Affected key.
        key: i64,
        /// Number of writes to `key` within `txn`.
        write_count: usize,
    },
    /// Transaction had `return_ns < invoke_ns`; omitted from real-time spine edges.
    InvertedTimestamp {
        /// Transaction index with inverted timestamps.
        txn: usize,
        /// Recorded invocation timestamp in nanoseconds.
        invoke_ns: u64,
        /// Recorded return timestamp in nanoseconds.
        return_ns: u64,
    },
}

/// Summary report returned by [`check_elle_isolation`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElleIsolationReport {
    /// Total transactions analyzed.
    pub txns_analyzed: usize,
    /// Number of directed dependency edges constructed (`ww`, `wr`, `rw`, `rt`).
    pub dsg_edges: usize,
    /// Detected isolation anomalies (empty iff strictly serializable).
    pub anomalies: Vec<IsolationAnomaly>,
    /// Structural warnings about history ambiguity (e.g. non-unique written values or intra-txn overwrites).
    pub warnings: Vec<ElleHistoryWarning>,
}

impl ElleIsolationReport {
    /// Returns `true` when zero isolation anomalies were detected.
    pub fn is_strictly_serializable(&self) -> bool {
        self.anomalies.is_empty()
    }

    /// Returns `true` when the history satisfies Adya Snapshot Isolation (no `rt` edges required).
    pub fn is_snapshot_isolated(&self) -> bool {
        !self.anomalies.iter().any(|a| {
            matches!(
                a,
                IsolationAnomaly::G0DirtyWrite { .. }
                    | IsolationAnomaly::G1aAbortedRead { .. }
                    | IsolationAnomaly::G1bIntermediateRead { .. }
                    | IsolationAnomaly::G1cCircularInfoFlow { .. }
                    | IsolationAnomaly::GSIaInterference { .. }
                    | IsolationAnomaly::GSIbMissedVersion { .. }
                    | IsolationAnomaly::GSingleReadSkew { .. }
                    | IsolationAnomaly::GNonAdjacent { .. }
            )
        })
    }

    /// Returns `true` when the history satisfies Strong Snapshot Isolation (Adya SI + real-time ordering).
    pub fn is_strong_snapshot_isolated(&self) -> bool {
        self.is_snapshot_isolated()
            && !self
                .anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::StrongSiViolation { .. }))
    }

    /// Returns `true` when the history is Serializable (ignoring real-time `rt` ordering).
    pub fn is_serializable(&self) -> bool {
        self.is_snapshot_isolated()
            && !self
                .anomalies
                .iter()
                .any(|a| matches!(a, IsolationAnomaly::G2ItemWriteSkew { .. }))
    }
}

pub(super) const EDGE_WW: u8 = 1 << 0;
pub(super) const EDGE_WR: u8 = 1 << 1;
pub(super) const EDGE_RW: u8 = 1 << 2;
pub(super) const EDGE_RT: u8 = 1 << 3;
/// Real-time-ordered blind-overwrite anti-dependency (`r(k, v_from_w1)` where `w1 -rt-> w2` on `k`).
/// Participates only in real-time checks (`StrongSi` / `StrictSerializability`), never non-strict SI/Ser.
pub(super) const EDGE_RT_RW: u8 = 1 << 4;
/// Continuation edge inside virtual `EDGE_RT_RW` writer-suffix chains (`S[k] -> S[k+1]` and `S[k] -> writer`).
/// Keeps `rw` adjacency semantics intact without materializing quadratic pairwise `ti -> next_w` edges.
pub(super) const EDGE_RT_RW_CONT: u8 = 1 << 5;
const EDGE_ANY_RW: u8 = EDGE_RW | EDGE_RT_RW;

/// Zero-allocation canonical scalar representation for Elle value indexing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum CanonVal {
    Null,
    Bool(bool),
    Int(i64),
    Uint(u64),
    Other(String),
}

impl CanonVal {
    #[inline]
    fn from_json(v: &serde_json::Value) -> Self {
        match v {
            serde_json::Value::Null => Self::Null,
            serde_json::Value::Bool(b) => Self::Bool(*b),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Self::Int(i)
                } else if let Some(u) = n.as_u64() {
                    Self::Uint(u)
                } else {
                    Self::Other(n.to_string())
                }
            }
            other => Self::Other(other.to_string()),
        }
    }
}

/// Packed 8-byte CSR edge `(target: u32, kind_mask: u8)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub(super) struct CompactEdge {
    target: u32,
    kind_mask: u8,
    _pad: [u8; 3],
}

/// Compact Compressed Sparse Row (CSR) Direct Serialization Graph (8 bytes/edge).
pub(super) struct CompactDsg {
    offsets: Vec<u32>,
    edges: Vec<CompactEdge>,
    total_typed_edges: usize,
}

impl CompactDsg {
    pub(super) fn from_raw_edges(num_nodes: usize, mut raw: Vec<(u32, u32, u8)>) -> Self {
        raw.sort_unstable();
        // Deduplicate identical (u, v) pairs by bitwise-ORing kind masks, while counting distinct typed edges.
        let mut counts = vec![0u32; num_nodes];
        let mut merged: Vec<(u32, u32, u8)> = Vec::with_capacity(raw.len());
        let mut total_typed_edges = 0usize;
        for (u, v, mask) in raw {
            if let Some(last) = merged.last_mut()
                && last.0 == u
                && last.1 == v
            {
                let added = mask & !last.2;
                total_typed_edges += added.count_ones() as usize;
                last.2 |= mask;
            } else {
                counts[u as usize] += 1;
                total_typed_edges += mask.count_ones() as usize;
                merged.push((u, v, mask));
            }
        }

        let mut offsets = Vec::with_capacity(num_nodes + 1);
        let mut running = 0u32;
        for c in counts {
            offsets.push(running);
            running += c;
        }
        offsets.push(running);

        let edges: Vec<CompactEdge> = merged
            .into_iter()
            .map(|(_, v, kind_mask)| CompactEdge {
                target: v,
                kind_mask,
                _pad: [0; 3],
            })
            .collect();

        Self {
            offsets,
            edges,
            total_typed_edges,
        }
    }

    #[inline]
    fn neighbors(&self, u: usize) -> &[CompactEdge] {
        let start = self.offsets[u] as usize;
        let end = self.offsets[u + 1] as usize;
        &self.edges[start..end]
    }
}

/// Maximum BFS start roots refined per SCC after at least one witness cycle has been found,
/// preventing `O(N^2)` all-starts BFS blowup on massive cyclic SCCs while remaining exhaustive
/// on all SCCs up to 256 vertices.
const MAX_CYCLE_BFS_STARTS: usize = 256;

/// Iterative CSR Tarjan SCC detector in `O(V + E)` time and `O(V)` memory with zero recursion.
///
/// Returns ALL non-trivial strongly connected components (size `>= 2` or containing a self-loop)
/// restricted to `node_limit` and `allowed_mask` in deterministic order.
pub(super) fn find_all_nontrivial_sccs_csr(
    dsg: &CompactDsg,
    node_limit: usize,
    allowed_mask: u8,
) -> Vec<Vec<usize>> {
    let mut index = vec![0u32; node_limit];
    let mut lowlink = vec![0u32; node_limit];
    let mut on_stack = vec![false; node_limit];
    let mut has_self_loop = vec![false; node_limit];
    let mut tarjan_stack: Vec<u32> = Vec::new();
    let mut call_stack: Vec<(u32, u32)> = Vec::new();
    let mut next_idx: u32 = 1;
    let mut sccs: Vec<Vec<usize>> = Vec::new();

    for start in 0..node_limit {
        if index[start] != 0 {
            continue;
        }
        index[start] = next_idx;
        lowlink[start] = next_idx;
        next_idx += 1;
        tarjan_stack.push(start as u32);
        on_stack[start] = true;
        call_stack.push((start as u32, dsg.offsets[start]));

        while let Some((u_u32, edge_cursor)) = call_stack.last_mut() {
            let u = *u_u32 as usize;
            let end = dsg.offsets[u + 1];
            if *edge_cursor < end {
                let edge = dsg.edges[*edge_cursor as usize];
                *edge_cursor += 1;
                if (edge.kind_mask & allowed_mask) == 0 {
                    continue;
                }
                let v = edge.target as usize;
                if v >= node_limit {
                    continue;
                }
                if v == u {
                    has_self_loop[u] = true;
                    continue;
                }
                if index[v] == 0 {
                    index[v] = next_idx;
                    lowlink[v] = next_idx;
                    next_idx += 1;
                    tarjan_stack.push(v as u32);
                    on_stack[v] = true;
                    call_stack.push((v as u32, dsg.offsets[v]));
                } else if on_stack[v] {
                    lowlink[u] = lowlink[u].min(index[v]);
                }
            } else {
                if lowlink[u] == index[u] {
                    let mut scc = Vec::new();
                    while let Some(w_u32) = tarjan_stack.pop() {
                        let w = w_u32 as usize;
                        on_stack[w] = false;
                        scc.push(w);
                        if w == u {
                            break;
                        }
                    }
                    if scc.len() >= 2 || (scc.len() == 1 && has_self_loop[scc[0]]) {
                        scc.sort_unstable();
                        sccs.push(scc);
                    }
                }
                call_stack.pop();
                if let Some(&(parent_u32, _)) = call_stack.last() {
                    let p = parent_u32 as usize;
                    lowlink[p] = lowlink[p].min(lowlink[u]);
                }
            }
        }
    }
    sccs
}

/// Finds a shortest simple elementary cycle inside `scc_nodes` on `dsg` restricted to
/// `allowed_mask`, returning `(cycle_nodes, rw_count, union_edge_mask)`.
pub(super) fn find_shortest_cycle_in_scc(
    dsg: &CompactDsg,
    node_limit: usize,
    scc_nodes: &[usize],
    allowed_mask: u8,
) -> Option<(Vec<usize>, usize, u8)> {
    find_shortest_cycle_with_required_edge(dsg, node_limit, scc_nodes, allowed_mask, allowed_mask)
}

/// Finds a shortest simple directed cycle in `scc_nodes` using edges in `allowed_mask` that
/// contains at least one edge matching `required_mask` (enforced on the first hop from `start`).
pub(super) fn find_shortest_cycle_with_required_edge(
    dsg: &CompactDsg,
    node_limit: usize,
    scc_nodes: &[usize],
    allowed_mask: u8,
    required_mask: u8,
) -> Option<(Vec<usize>, usize, u8)> {
    let req_mask = allowed_mask & required_mask;
    if req_mask == 0 {
        return None;
    }
    let mut in_scc = vec![false; node_limit];
    for &u in scc_nodes {
        if u < node_limit {
            in_scc[u] = true;
        }
    }
    let mut visited_stamp = vec![0u32; node_limit];
    let mut parent: Vec<(u32, u8)> = vec![(0, 0); node_limit];
    let mut stamp = 0u32;
    let mut best: Option<(Vec<usize>, usize, u8)> = None;
    let mut queue: std::collections::VecDeque<(usize, usize)> = std::collections::VecDeque::new();

    for (starts_checked, &start) in scc_nodes.iter().enumerate() {
        if best.is_some() && starts_checked >= MAX_CYCLE_BFS_STARTS {
            break;
        }
        let best_len = best.as_ref().map_or(usize::MAX, |(b, _, _)| b.len());
        if best_len <= 3 {
            break;
        }

        stamp = stamp.wrapping_add(1);
        if stamp == 0 {
            visited_stamp.fill(0);
            stamp = 1;
        }
        queue.clear();

        let has_out_req = dsg.neighbors(start).iter().any(|e| {
            (e.kind_mask & req_mask) != 0
                && (e.target as usize) < node_limit
                && in_scc[e.target as usize]
        });
        if !has_out_req {
            continue;
        }
        for edge in dsg.neighbors(start) {
            let masked = edge.kind_mask & req_mask;
            if masked == 0 {
                continue;
            }
            let next = edge.target as usize;
            if next >= node_limit || !in_scc[next] {
                continue;
            }
            // Prefer non-rw edge when parallel edges exist on (u, v).
            let chosen = pick_preferred_kind(masked);
            if next == start {
                return Some((
                    vec![start, start],
                    usize::from((chosen & EDGE_ANY_RW) != 0),
                    chosen,
                ));
            }
            if visited_stamp[next] != stamp {
                visited_stamp[next] = stamp;
                parent[next] = (start as u32, chosen);
                queue.push_back((next, 1));
            }
        }
        'bfs: while let Some((u, dist)) = queue.pop_front() {
            // Returning to `start` from `u` creates a cycle of `dist + 2` entries (`[start, .., u, start]`).
            if dist + 2 >= best_len {
                break 'bfs;
            }
            for edge in dsg.neighbors(u) {
                let masked = edge.kind_mask & allowed_mask;
                if masked == 0 {
                    continue;
                }
                let v = edge.target as usize;
                if v >= node_limit || !in_scc[v] {
                    continue;
                }
                let chosen = pick_preferred_kind(masked);
                if v == start {
                    let mut path = vec![start];
                    let mut rw_count = usize::from((chosen & EDGE_ANY_RW) != 0);
                    let mut union_mask = chosen;
                    let mut cur = u;
                    let mut rev = Vec::new();
                    while cur != start {
                        rev.push(cur);
                        let (p, pk) = parent[cur];
                        if (pk & EDGE_ANY_RW) != 0 {
                            rw_count += 1;
                        }
                        union_mask |= pk;
                        cur = p as usize;
                    }
                    rev.reverse();
                    path.extend(rev);
                    path.push(start);
                    if best.as_ref().is_none_or(|(b, _, _)| path.len() < b.len()) {
                        best = Some((path, rw_count, union_mask));
                    }
                    break 'bfs;
                }
                if dist + 3 < best_len && visited_stamp[v] != stamp {
                    visited_stamp[v] = stamp;
                    parent[v] = (u as u32, chosen);
                    queue.push_back((v, dist + 1));
                }
            }
        }
    }
    best
}

#[inline]
fn pick_preferred_kind(mask: u8) -> u8 {
    if (mask & EDGE_WW) != 0 {
        EDGE_WW
    } else if (mask & EDGE_WR) != 0 {
        EDGE_WR
    } else if (mask & EDGE_RT) != 0 {
        EDGE_RT
    } else if (mask & EDGE_RW) != 0 {
        EDGE_RW
    } else if (mask & EDGE_RT_RW_CONT) != 0 {
        EDGE_RT_RW_CONT
    } else {
        EDGE_RT_RW
    }
}

/// Finds a shortest simple elementary cycle in `scc_nodes` containing exactly one `rw`
/// anti-dependency edge and remaining edges in `allowed_mask & !EDGE_RW`, returning
/// `(cycle, 1, union_edge_mask)`.
///
/// Starting from each `rw`-incident vertex `start --rw--> next` and running a single-state BFS
/// over non-`rw` edges guarantees every returned cycle is strictly simple (elementary) with zero
/// repeated interior vertices and avoids `O(N^2)` blowup via depth-pruned bounded starts.
pub(super) fn find_single_rw_cycle_in_scc(
    dsg: &CompactDsg,
    node_limit: usize,
    scc_nodes: &[usize],
    allowed_mask: u8,
    require_rt: bool,
) -> Option<(Vec<usize>, usize, u8)> {
    find_single_rw_cycle_in_scc_bounded(
        dsg,
        node_limit,
        node_limit,
        scc_nodes,
        allowed_mask,
        require_rt,
    )
}

/// Conflict-aware iterative backtracking fallback for simple cycles starting with `first_mask`
/// and continuing with `cont_mask` that must traverse at least one edge matching `req_rt_mask`
/// and contain at least two distinct real vertices (`< real_node_limit`).
fn find_simple_rt_cycle_dfs_fallback(
    dsg: &CompactDsg,
    node_limit: usize,
    real_node_limit: usize,
    scc_nodes: &[usize],
    first_mask: u8,
    cont_mask: u8,
    req_rt_mask: u8,
) -> Option<Vec<usize>> {
    let mut in_scc = vec![false; node_limit];
    for &u in scc_nodes {
        if u < node_limit {
            in_scc[u] = true;
        }
    }
    let mut on_path = vec![false; node_limit];
    let mut dead_stamp = vec![0u32; node_limit * 4];
    let mut stamp = 0u32;
    let mut total_steps = 0usize;

    struct Frame {
        u: usize,
        seen_rt: usize,
        other_real: bool,
        edge_idx: usize,
        hit_conflict: bool,
    }

    for &start in scc_nodes {
        if start >= real_node_limit || total_steps >= MAX_NONADJACENT_DFS_STEPS {
            continue;
        }
        stamp = stamp.wrapping_add(1);
        if stamp == 0 {
            dead_stamp.fill(0);
            stamp = 1;
        }
        on_path[start] = true;
        for edge in dsg.neighbors(start) {
            if total_steps >= MAX_NONADJACENT_DFS_STEPS {
                break;
            }
            let masked = edge.kind_mask & first_mask;
            if masked == 0 {
                continue;
            }
            let first = edge.target as usize;
            if first >= node_limit || !in_scc[first] || first == start {
                continue;
            }
            let first_rt = usize::from((masked & req_rt_mask) != 0);
            let first_other_real = first < real_node_limit;
            if dead_stamp[(first * 2 + first_rt) * 2 + usize::from(first_other_real)] == stamp {
                continue;
            }
            on_path[first] = true;
            let mut stack = vec![Frame {
                u: first,
                seen_rt: first_rt,
                other_real: first_other_real,
                edge_idx: 0,
                hit_conflict: false,
            }];
            while let Some(top) = stack.last_mut() {
                if total_steps >= MAX_NONADJACENT_DFS_STEPS {
                    break;
                }
                let nbrs = dsg.neighbors(top.u);
                if top.edge_idx >= nbrs.len() {
                    let fin = stack.pop().expect("non-empty DFS stack");
                    on_path[fin.u] = false;
                    if !fin.hit_conflict {
                        dead_stamp[(fin.u * 2 + fin.seen_rt) * 2 + usize::from(fin.other_real)] =
                            stamp;
                    } else if let Some(parent) = stack.last_mut() {
                        parent.hit_conflict = true;
                    }
                    continue;
                }
                let e = nbrs[top.edge_idx];
                top.edge_idx += 1;
                let m = e.kind_mask & cont_mask;
                if m == 0 {
                    continue;
                }
                let v = e.target as usize;
                if v >= node_limit || !in_scc[v] {
                    continue;
                }
                let next_rt = top.seen_rt | usize::from((m & req_rt_mask) != 0);
                if v == start {
                    if next_rt == 1 && top.other_real {
                        let mut cycle = Vec::with_capacity(stack.len() + 2);
                        cycle.push(start);
                        for f in &stack {
                            cycle.push(f.u);
                        }
                        cycle.push(start);
                        for f in &stack {
                            on_path[f.u] = false;
                        }
                        on_path[start] = false;
                        return Some(cycle);
                    }
                    continue;
                }
                if on_path[v] {
                    top.hit_conflict = true;
                    continue;
                }
                let next_other_real = top.other_real || v < real_node_limit;
                if dead_stamp[(v * 2 + next_rt) * 2 + usize::from(next_other_real)] == stamp {
                    continue;
                }
                total_steps += 1;
                on_path[v] = true;
                stack.push(Frame {
                    u: v,
                    seen_rt: next_rt,
                    other_real: next_other_real,
                    edge_idx: 0,
                    hit_conflict: false,
                });
            }
            for f in &stack {
                on_path[f.u] = false;
            }
        }
        on_path[start] = false;
    }
    None
}

fn find_single_rw_cycle_in_scc_bounded(
    dsg: &CompactDsg,
    node_limit: usize,
    real_node_limit: usize,
    scc_nodes: &[usize],
    allowed_mask: u8,
    require_rt: bool,
) -> Option<(Vec<usize>, usize, u8)> {
    let rw_mask = allowed_mask & EDGE_ANY_RW;
    if rw_mask == 0 {
        return None;
    }
    let non_rw_mask = allowed_mask & !EDGE_ANY_RW;
    let mut in_scc = vec![false; node_limit];
    for &u in scc_nodes {
        if u < node_limit {
            in_scc[u] = true;
        }
    }
    let state_count = if require_rt {
        node_limit * 2
    } else {
        node_limit
    };
    let mut visited_stamp = vec![0u32; state_count];
    // `(parent_node, parent_rt_flag, edge_kind)`
    let mut parent: Vec<(u32, u8, u8)> = vec![(0, 0, 0); state_count];
    let mut stamp = 0u32;
    let mut best: Option<(Vec<usize>, usize, u8)> = None;
    let mut in_rev_stamp = if require_rt {
        vec![0u32; node_limit]
    } else {
        Vec::new()
    };
    let mut rev_stamp = 0u32;
    let mut saw_non_simple = false;
    let mut queue: std::collections::VecDeque<(usize, u8, usize)> =
        std::collections::VecDeque::new();
    let mut rw_starts_checked = 0usize;

    for &start in scc_nodes {
        if start >= real_node_limit {
            continue;
        }
        let has_out_rw = dsg.neighbors(start).iter().any(|e| {
            (e.kind_mask & rw_mask) != 0
                && (e.target as usize) < node_limit
                && in_scc[e.target as usize]
        });
        if !has_out_rw {
            continue;
        }
        if best.is_some() && rw_starts_checked >= MAX_CYCLE_BFS_STARTS {
            break;
        }
        let best_len = best.as_ref().map_or(usize::MAX, |(b, _, _)| b.len());
        if best_len <= 3 {
            break;
        }
        rw_starts_checked += 1;

        stamp = stamp.wrapping_add(1);
        if stamp == 0 {
            visited_stamp.fill(0);
            stamp = 1;
        }
        queue.clear();

        // First hop MUST be `rw` or `rt_rw` (`start --rw--> next`).
        for edge in dsg.neighbors(start) {
            let masked_rw = edge.kind_mask & rw_mask;
            if masked_rw == 0 {
                continue;
            }
            let next = edge.target as usize;
            if next >= node_limit || !in_scc[next] {
                continue;
            }
            let first_kind = if require_rt && (masked_rw & EDGE_RT_RW) != 0 {
                EDGE_RT_RW
            } else if (masked_rw & EDGE_RW) != 0 {
                EDGE_RW
            } else {
                EDGE_RT_RW
            };
            let first_rt = u8::from(require_rt && first_kind == EDGE_RT_RW);
            if next == start {
                if !require_rt || first_rt == 1 {
                    return Some((vec![start, start], 1, first_kind));
                }
                continue;
            }
            let st_idx = if require_rt {
                next * 2 + first_rt as usize
            } else {
                next
            };
            if visited_stamp[st_idx] != stamp {
                visited_stamp[st_idx] = stamp;
                parent[st_idx] = (start as u32, 0, first_kind);
                queue.push_back((next, first_rt, 1));
            }
        }

        // Return path uses ONLY non-`rw` edges (`ww`/`wr`/`rt`).
        if non_rw_mask == 0 {
            continue;
        }
        'bfs: while let Some((u, seen_rt, dist)) = queue.pop_front() {
            if dist + 2 >= best_len {
                break 'bfs;
            }
            for edge in dsg.neighbors(u) {
                let masked = edge.kind_mask & non_rw_mask;
                if masked == 0 {
                    continue;
                }
                let v = edge.target as usize;
                if v >= node_limit || !in_scc[v] {
                    continue;
                }
                // When `require_rt` is set and we have not yet seen `rt`, prefer `EDGE_RT` if present.
                let chosen = if require_rt && seen_rt == 0 && (masked & EDGE_RT) != 0 {
                    EDGE_RT
                } else {
                    pick_preferred_kind(masked)
                };
                let next_rt = if require_rt {
                    seen_rt | u8::from(chosen == EDGE_RT)
                } else {
                    0
                };
                if v == start {
                    if require_rt && next_rt == 0 {
                        continue;
                    }
                    let mut path = vec![start];
                    let mut union_mask = chosen;
                    let mut rev = Vec::new();
                    let mut cur = u;
                    let mut cur_rt = seen_rt;
                    let mut simple = true;
                    let mut has_other_real = false;
                    if require_rt {
                        rev_stamp = rev_stamp.wrapping_add(1);
                        if rev_stamp == 0 {
                            in_rev_stamp.fill(0);
                            rev_stamp = 1;
                        }
                    }
                    while cur != start {
                        if require_rt {
                            if in_rev_stamp[cur] == rev_stamp {
                                simple = false;
                                break;
                            }
                            in_rev_stamp[cur] = rev_stamp;
                        }
                        if cur < real_node_limit {
                            has_other_real = true;
                        }
                        rev.push(cur);
                        let st_idx = if require_rt {
                            cur * 2 + cur_rt as usize
                        } else {
                            cur
                        };
                        let (p, prt, pk) = parent[st_idx];
                        union_mask |= pk;
                        cur = p as usize;
                        cur_rt = prt;
                    }
                    if !simple {
                        saw_non_simple = true;
                        continue;
                    }
                    if !has_other_real {
                        continue;
                    }
                    rev.reverse();
                    path.extend(rev);
                    path.push(start);
                    if best.as_ref().is_none_or(|(b, _, _)| path.len() < b.len()) {
                        best = Some((path, 1, union_mask));
                    }
                    break 'bfs;
                }
                let st_idx = if require_rt {
                    v * 2 + next_rt as usize
                } else {
                    v
                };
                if dist + 3 < best_len && visited_stamp[st_idx] != stamp {
                    visited_stamp[st_idx] = stamp;
                    parent[st_idx] = (u as u32, seen_rt, chosen);
                    queue.push_back((v, next_rt, dist + 1));
                }
            }
        }
    }
    if best.is_none()
        && require_rt
        && saw_non_simple
        && let Some(cycle) = find_simple_rt_cycle_dfs_fallback(
            dsg,
            node_limit,
            real_node_limit,
            scc_nodes,
            rw_mask,
            non_rw_mask,
            EDGE_RT | EDGE_RT_RW | EDGE_RT_RW_CONT,
        )
    {
        return Some((cycle, 1, allowed_mask));
    }
    best
}

/// Maximum DFS transitions explored per SCC in [`find_nonadjacent_rw_cycle_in_scc`] so
/// conflict-aware backtracking stays strictly bounded even on dense adversarial SCCs.
const MAX_NONADJACENT_DFS_STEPS: usize = 200_000;

/// Detects an Adya/PolySI **G-nonadjacent** (Long Fork) Snapshot Isolation violation inside
/// `scc_nodes`: a simple elementary directed cycle in `{ww, wr, rw}` with at least two `rw` edges
/// where no two `rw` edges are consecutive.
///
/// Uses conflict-aware iterative backtracking DFS `(node, last_was_rw)`: states are only marked
/// permanently `dead` when their entire subtree fails *without* encountering any `on_path` vertex
/// conflict, so a failing shorter prefix can never permanently prune a valid disjoint alternate
/// prefix.
/// Finds a shortest simple directed cycle in `scc_nodes` using `allowed_mask` that contains
/// at least one `rw`/`rt_rw` edge AND at least one `rt`/`rt_rw` edge (so neither a shorter
/// 0-rw `rt` cycle nor a shorter data-only `rw` cycle can mask a `StrictSerializability` cycle).
#[cfg(test)]
pub(super) fn find_shortest_rw_and_rt_cycle_in_scc(
    dsg: &CompactDsg,
    node_limit: usize,
    scc_nodes: &[usize],
    allowed_mask: u8,
) -> Option<Vec<usize>> {
    find_shortest_rw_and_rt_cycle_in_scc_bounded(
        dsg,
        node_limit,
        node_limit,
        scc_nodes,
        allowed_mask,
    )
}

fn find_shortest_rw_and_rt_cycle_in_scc_bounded(
    dsg: &CompactDsg,
    node_limit: usize,
    real_node_limit: usize,
    scc_nodes: &[usize],
    allowed_mask: u8,
) -> Option<Vec<usize>> {
    let rw_mask = allowed_mask & EDGE_ANY_RW;
    if rw_mask == 0 || (allowed_mask & (EDGE_RT | EDGE_RT_RW)) == 0 {
        return None;
    }
    let mut in_scc = vec![false; node_limit];
    for &u in scc_nodes {
        if u < node_limit {
            in_scc[u] = true;
        }
    }
    let mut visited_stamp = vec![0u32; node_limit * 2];
    let mut parent: Vec<(u32, u8)> = vec![(0, 0); node_limit * 2];
    let mut in_rev_stamp = vec![0u32; node_limit];
    let mut rev_stamp = 0u32;
    let mut saw_non_simple = false;
    let mut stamp = 0u32;
    let mut best: Option<Vec<usize>> = None;
    let mut queue: std::collections::VecDeque<(usize, u8, usize)> =
        std::collections::VecDeque::new();
    let mut starts_checked = 0usize;

    for &start in scc_nodes {
        if start >= real_node_limit {
            continue;
        }
        let has_out_rw = dsg.neighbors(start).iter().any(|e| {
            (e.kind_mask & rw_mask) != 0
                && (e.target as usize) < node_limit
                && in_scc[e.target as usize]
        });
        if !has_out_rw {
            continue;
        }
        if best.is_some() && starts_checked >= MAX_CYCLE_BFS_STARTS {
            break;
        }
        let best_len = best.as_ref().map_or(usize::MAX, Vec::len);
        if best_len <= 3 {
            break;
        }
        starts_checked += 1;

        stamp = stamp.wrapping_add(1);
        if stamp == 0 {
            visited_stamp.fill(0);
            stamp = 1;
        }
        queue.clear();

        // First hop MUST be `rw` or `rt_rw`, guaranteeing `rw_count >= 1`.
        for edge in dsg.neighbors(start) {
            let masked_rw = edge.kind_mask & rw_mask;
            if masked_rw == 0 {
                continue;
            }
            let next = edge.target as usize;
            if next >= node_limit || !in_scc[next] {
                continue;
            }
            let first_rt = u8::from((masked_rw & EDGE_RT_RW) != 0);
            if next == start {
                if first_rt == 1 {
                    return Some(vec![start, start]);
                }
                continue;
            }
            let st_idx = next * 2 + first_rt as usize;
            if visited_stamp[st_idx] != stamp {
                visited_stamp[st_idx] = stamp;
                parent[st_idx] = (start as u32, 0);
                queue.push_back((next, first_rt, 1));
            }
        }

        'bfs: while let Some((u, seen_rt, dist)) = queue.pop_front() {
            if dist + 2 >= best_len {
                break 'bfs;
            }
            for edge in dsg.neighbors(u) {
                let masked = edge.kind_mask & allowed_mask;
                if masked == 0 {
                    continue;
                }
                let v = edge.target as usize;
                if v >= node_limit || !in_scc[v] {
                    continue;
                }
                let edge_has_rt =
                    u8::from((masked & (EDGE_RT | EDGE_RT_RW | EDGE_RT_RW_CONT)) != 0);
                let next_rt = seen_rt | edge_has_rt;
                if v == start {
                    if next_rt == 0 {
                        continue;
                    }
                    let mut path = vec![start];
                    let mut rev = Vec::new();
                    let mut cur = u;
                    let mut cur_rt = seen_rt;
                    let mut simple = true;
                    let mut has_other_real = false;
                    rev_stamp = rev_stamp.wrapping_add(1);
                    if rev_stamp == 0 {
                        in_rev_stamp.fill(0);
                        rev_stamp = 1;
                    }
                    while cur != start {
                        if in_rev_stamp[cur] == rev_stamp {
                            simple = false;
                            break;
                        }
                        in_rev_stamp[cur] = rev_stamp;
                        if cur < real_node_limit {
                            has_other_real = true;
                        }
                        rev.push(cur);
                        let (p, prt) = parent[cur * 2 + cur_rt as usize];
                        cur = p as usize;
                        cur_rt = prt;
                    }
                    if !simple {
                        saw_non_simple = true;
                        continue;
                    }
                    if !has_other_real {
                        continue;
                    }
                    rev.reverse();
                    path.extend(rev);
                    path.push(start);
                    if best.as_ref().is_none_or(|b| path.len() < b.len()) {
                        best = Some(path);
                    }
                    break 'bfs;
                }
                let st_idx = v * 2 + next_rt as usize;
                if dist + 3 < best_len && visited_stamp[st_idx] != stamp {
                    visited_stamp[st_idx] = stamp;
                    parent[st_idx] = (u as u32, seen_rt);
                    queue.push_back((v, next_rt, dist + 1));
                }
            }
        }
    }
    if best.is_none() && saw_non_simple {
        return find_simple_rt_cycle_dfs_fallback(
            dsg,
            node_limit,
            real_node_limit,
            scc_nodes,
            rw_mask,
            allowed_mask,
            EDGE_RT | EDGE_RT_RW | EDGE_RT_RW_CONT,
        );
    }
    best
}

/// Finds a simple cycle inside `scc_nodes` containing two consecutive `EDGE_RW` hops
/// (`u -rw-> v -rw-> w ->* u`), so `G2-item` write skew is not masked by a `G-single` cycle
/// sharing the same SCC.
fn find_adjacent_double_rw_cycle_in_scc(
    dsg: &CompactDsg,
    n: usize,
    scc_nodes: &[usize],
) -> Option<Vec<usize>> {
    let mut in_scc = vec![false; n];
    for &u in scc_nodes {
        if u < n {
            in_scc[u] = true;
        }
    }
    let all_mask = EDGE_WW | EDGE_WR | EDGE_RW;
    let mut parent = vec![usize::MAX; n];
    let mut queue = std::collections::VecDeque::new();
    let mut checked = 0usize;

    for &u in scc_nodes {
        if checked >= MAX_CYCLE_BFS_STARTS {
            break;
        }
        for e1 in dsg.neighbors(u) {
            if (e1.kind_mask & EDGE_RW) == 0 {
                continue;
            }
            let v = e1.target as usize;
            if v >= n || !in_scc[v] || v == u {
                continue;
            }
            for e2 in dsg.neighbors(v) {
                if (e2.kind_mask & EDGE_RW) == 0 {
                    continue;
                }
                let w = e2.target as usize;
                if w >= n || !in_scc[w] || w == v {
                    continue;
                }
                if w == u {
                    return Some(vec![u, v, u]);
                }
                checked += 1;
                if checked > MAX_CYCLE_BFS_STARTS {
                    return None;
                }
                parent.fill(usize::MAX);
                queue.clear();
                parent[w] = w;
                queue.push_back(w);
                let mut found = false;
                while let Some(cur) = queue.pop_front() {
                    for e in dsg.neighbors(cur) {
                        if (e.kind_mask & all_mask) == 0 {
                            continue;
                        }
                        let nxt = e.target as usize;
                        if nxt >= n || !in_scc[nxt] || nxt == v || parent[nxt] != usize::MAX {
                            continue;
                        }
                        parent[nxt] = cur;
                        if nxt == u {
                            found = true;
                            break;
                        }
                        queue.push_back(nxt);
                    }
                    if found {
                        break;
                    }
                }
                if found {
                    let mut suffix = Vec::new();
                    let mut cur = u;
                    while cur != w {
                        suffix.push(cur);
                        cur = parent[cur];
                    }
                    suffix.reverse();
                    let mut cycle = Vec::with_capacity(3 + suffix.len());
                    cycle.push(u);
                    cycle.push(v);
                    cycle.push(w);
                    cycle.extend(suffix);
                    return Some(cycle);
                }
            }
        }
    }
    None
}

pub(super) fn find_nonadjacent_rw_cycle_in_scc(
    dsg: &CompactDsg,
    node_limit: usize,
    scc_nodes: &[usize],
) -> Option<Vec<usize>> {
    find_nonadjacent_rw_cycle_in_scc_with_mask(
        dsg,
        node_limit,
        scc_nodes,
        EDGE_WW | EDGE_WR,
        EDGE_RW,
    )
}

fn find_nonadjacent_rw_cycle_in_scc_with_mask(
    dsg: &CompactDsg,
    node_limit: usize,
    scc_nodes: &[usize],
    non_rw_mask: u8,
    rw_mask: u8,
) -> Option<Vec<usize>> {
    let mut in_scc = vec![false; node_limit];
    for &u in scc_nodes {
        if u < node_limit {
            in_scc[u] = true;
        }
    }
    let mut on_path = vec![false; node_limit];
    // State key: `(u * 2 + last_rw) * 3 + rw_count.min(2)` so a path arriving with
    // `rw_count == 1` (which fails `rw_count >= 2` upon closing to `start`) never poisons
    // `dead_stamp` for a subsequent path arriving with `rw_count >= 2`.
    let dead_idx = |u: usize, last_rw: usize, rw_count: usize| -> usize {
        (u * 2 + last_rw) * 3 + rw_count.min(2)
    };
    let mut dead_stamp = vec![0u32; node_limit * 6];
    let mut stamp = 0u32;
    let mut rw_starts_checked = 0usize;
    let mut total_steps = 0usize;

    struct Frame {
        u: usize,
        last_rw: usize,
        rw_count: usize,
        edge_idx: usize,
        /// `0` = try non-`rw` edge at `edge_idx`, `1` = try `rw` edge at `edge_idx`.
        phase: u8,
        hit_conflict: bool,
    }

    for &start in scc_nodes {
        if total_steps >= MAX_NONADJACENT_DFS_STEPS {
            break;
        }
        let has_out_rw = dsg.neighbors(start).iter().any(|e| {
            (e.kind_mask & rw_mask) != 0
                && (e.target as usize) < node_limit
                && in_scc[e.target as usize]
        });
        if !has_out_rw {
            continue;
        }
        if rw_starts_checked >= MAX_CYCLE_BFS_STARTS {
            break;
        }
        rw_starts_checked += 1;

        stamp = stamp.wrapping_add(1);
        if stamp == 0 {
            dead_stamp.fill(0);
            stamp = 1;
        }

        // First hop from `start` MUST be `rw` -> lands in `(next, last_rw = 1, rw_count = 1)`.
        // Returning to `start` via a non-`rw` edge with `rw_count >= 2` guarantees no wrap-around
        // `rw -> rw` adjacency and at least two `rw` edges.
        on_path[start] = true;
        let start_neighbors = dsg.neighbors(start);
        for edge in start_neighbors {
            if total_steps >= MAX_NONADJACENT_DFS_STEPS {
                break;
            }
            if (edge.kind_mask & rw_mask) == 0 {
                continue;
            }
            let first = edge.target as usize;
            if first >= node_limit || !in_scc[first] || first == start {
                continue;
            }
            if dead_stamp[dead_idx(first, 1, 1)] == stamp {
                continue;
            }

            on_path[first] = true;
            let mut stack = vec![Frame {
                u: first,
                last_rw: 1,
                rw_count: 1,
                edge_idx: 0,
                phase: 0,
                hit_conflict: false,
            }];

            while let Some(top) = stack.last_mut() {
                if total_steps >= MAX_NONADJACENT_DFS_STEPS {
                    break;
                }
                let nbrs = dsg.neighbors(top.u);
                if top.edge_idx >= nbrs.len() {
                    let finished = stack.pop().expect("non-empty DFS stack");
                    on_path[finished.u] = false;
                    if !finished.hit_conflict {
                        dead_stamp[dead_idx(finished.u, finished.last_rw, finished.rw_count)] =
                            stamp;
                    } else if let Some(parent) = stack.last_mut() {
                        parent.hit_conflict = true;
                    }
                    continue;
                }

                let edge = nbrs[top.edge_idx];
                let phase = top.phase;
                if phase == 0 {
                    top.phase = 1;
                } else {
                    top.edge_idx += 1;
                    top.phase = 0;
                }

                let v = edge.target as usize;
                if v >= node_limit || !in_scc[v] {
                    continue;
                }

                if phase == 0 {
                    // Try non-`rw` edge (`ww` or `wr`) -> lands in `(v, 0)`.
                    if (edge.kind_mask & non_rw_mask) == 0 {
                        continue;
                    }
                    if v == start {
                        if top.rw_count >= 2 {
                            let mut cycle = Vec::with_capacity(stack.len() + 2);
                            cycle.push(start);
                            for f in &stack {
                                cycle.push(f.u);
                            }
                            cycle.push(start);
                            for f in &stack {
                                on_path[f.u] = false;
                            }
                            on_path[start] = false;
                            return Some(cycle);
                        }
                        continue;
                    }
                    if on_path[v] {
                        top.hit_conflict = true;
                        continue;
                    }
                    let next_rw_count = top.rw_count;
                    if dead_stamp[dead_idx(v, 0, next_rw_count)] == stamp {
                        continue;
                    }
                    total_steps += 1;
                    on_path[v] = true;
                    stack.push(Frame {
                        u: v,
                        last_rw: 0,
                        rw_count: next_rw_count,
                        edge_idx: 0,
                        phase: 0,
                        hit_conflict: false,
                    });
                } else {
                    // Either start a new `rw` edge when `last_rw == 0`, or continue an in-flight
                    // virtual `EDGE_RT_RW` suffix chain when `last_rw == 1` (preserving adjacency).
                    let is_new_rw = top.last_rw == 0 && (edge.kind_mask & rw_mask) != 0;
                    let is_rt_rw_cont = top.last_rw == 1 && (edge.kind_mask & EDGE_RT_RW_CONT) != 0;
                    if (!is_new_rw && !is_rt_rw_cont) || v == start {
                        continue;
                    }
                    if on_path[v] {
                        top.hit_conflict = true;
                        continue;
                    }
                    let next_rw_count = top.rw_count + usize::from(is_new_rw);
                    if dead_stamp[dead_idx(v, 1, next_rw_count)] == stamp {
                        continue;
                    }
                    total_steps += 1;
                    on_path[v] = true;
                    stack.push(Frame {
                        u: v,
                        last_rw: 1,
                        rw_count: next_rw_count,
                        edge_idx: 0,
                        phase: 0,
                        hit_conflict: false,
                    });
                }
            }

            // Clean up `on_path` if budget was hit mid-stack.
            for f in &stack {
                on_path[f.u] = false;
            }
            on_path[first] = false;
        }
        on_path[start] = false;
    }
    None
}

/// Native pure-Rust Elle v2 / Adya / PolySI transactional isolation anomaly checker (`G0`, `G1a`,
/// `G1b`, `G1c`, `G-single`, `G-nonadjacent`, `G2-item` Write Skew, `StrongSiViolation`, and
/// `StrictSerializability`) backed by a compact 8-byte/edge CSR DSG and `O(N log N)` Virtual Rt-Spine.
///
/// Supports both `list-append` (`ElleMicroOp::Append` + array `Read`) and unique-value
/// `rw-register` (`ElleMicroOp::Write` + scalar `Read`) transactional histories.
pub fn check_elle_isolation(txns: &[ElleTxnOp]) -> ElleIsolationReport {
    let n = txns.len();
    let mut anomalies = Vec::new();
    let mut warnings = Vec::new();

    type WriterEntry = (usize, ElleTxnStatus, bool);
    // Map (key, CanonVal) -> Vec<(writer_txn_idx, status, is_intermediate)>
    let mut val_writers: BTreeMap<(i64, CanonVal), Vec<WriterEntry>> = BTreeMap::new();
    // Map key -> all writer txn indices touching `key` (avoids O(N^2) scans on empty/None reads).
    let mut key_all_writers: BTreeMap<i64, Vec<usize>> = BTreeMap::new();

    for (ti, txn) in txns.iter().enumerate() {
        let mut last_write_pos: BTreeMap<i64, (usize, usize)> = BTreeMap::new();
        let mut last_append_pos: BTreeMap<i64, usize> = BTreeMap::new();
        for (oi, op) in txn.ops.iter().enumerate() {
            match op {
                ElleMicroOp::Write { key, .. } => {
                    last_write_pos
                        .entry(*key)
                        .and_modify(|(pos, cnt)| {
                            *pos = oi;
                            *cnt += 1;
                        })
                        .or_insert((oi, 1));
                }
                ElleMicroOp::Append { key, .. } => {
                    last_append_pos.insert(*key, oi);
                }
                ElleMicroOp::Read { .. } => {}
            }
        }
        for (&key, &(_, cnt)) in &last_write_pos {
            if cnt > 1 {
                warnings.push(ElleHistoryWarning::IntraTxnOverwrite {
                    txn: ti,
                    key,
                    write_count: cnt,
                });
            }
        }
        let mut touched_keys_this_txn: BTreeSet<i64> = BTreeSet::new();
        for (oi, op) in txn.ops.iter().enumerate() {
            match op {
                ElleMicroOp::Write { key, value } => {
                    let is_inter = last_write_pos.get(key).is_some_and(|&(last, _)| oi < last);
                    val_writers
                        .entry((*key, CanonVal::from_json(value)))
                        .or_default()
                        .push((ti, txn.status, is_inter));
                    touched_keys_this_txn.insert(*key);
                }
                ElleMicroOp::Append { key, value } => {
                    let is_inter = last_append_pos.get(key).is_some_and(|&last| oi < last);
                    val_writers
                        .entry((*key, CanonVal::from_json(value)))
                        .or_default()
                        .push((ti, txn.status, is_inter));
                    touched_keys_this_txn.insert(*key);
                }
                ElleMicroOp::Read { .. } => {}
            }
        }
        for key in touched_keys_this_txn {
            key_all_writers.entry(key).or_default().push(ti);
        }
    }

    // Promote `:info` (crashed/indeterminate) transactions into the effectively-committed set
    // whenever any already-committed (or transitively promoted) transaction observes one of their
    // writes — proving the `:info` transaction actually committed on the server.
    let mut effective_ok: Vec<bool> = txns.iter().map(|t| t.status == ElleTxnStatus::Ok).collect();
    loop {
        let mut promoted = false;
        for (ti, txn) in txns.iter().enumerate() {
            if !effective_ok[ti] {
                continue;
            }
            for op in &txn.ops {
                if let ElleMicroOp::Read {
                    key,
                    value: Some(val),
                } = op
                {
                    if let Some(arr) = val.as_array() {
                        for elem in arr {
                            let cv = CanonVal::from_json(elem);
                            if let Some(entries) = val_writers.get(&(*key, cv))
                                && !entries.iter().any(|&(w, _, _)| effective_ok[w])
                                && let Some(&(w_ti, _, _)) = entries
                                    .iter()
                                    .find(|&&(_, st, _)| st == ElleTxnStatus::Info)
                            {
                                effective_ok[w_ti] = true;
                                promoted = true;
                            }
                        }
                    } else {
                        let cv = CanonVal::from_json(val);
                        if let Some(entries) = val_writers.get(&(*key, cv))
                            && !entries.iter().any(|&(w, _, _)| effective_ok[w])
                            && let Some(&(w_ti, _, _)) = entries
                                .iter()
                                .find(|&&(_, st, _)| st == ElleTxnStatus::Info)
                        {
                            effective_ok[w_ti] = true;
                            promoted = true;
                        }
                    }
                }
            }
        }
        if !promoted {
            break;
        }
    }

    // Detect non-unique committed values per key so ambiguous `wr` inference never causes false cycles.
    let mut ambiguous_vals: BTreeSet<(i64, CanonVal)> = BTreeSet::new();
    for ((key, cv), entries) in &val_writers {
        let mut ok_writers: Vec<usize> = entries
            .iter()
            .filter(|&&(w, _, _)| effective_ok[w])
            .map(|&(w, _, _)| w)
            .collect();
        ok_writers.sort_unstable();
        ok_writers.dedup();
        if ok_writers.len() > 1 {
            warnings.push(ElleHistoryWarning::NonUniqueValue {
                key: *key,
                writers: ok_writers,
            });
            ambiguous_vals.insert((*key, cv.clone()));
        }
    }

    let mut raw_edges: Vec<(u32, u32, u8)> = Vec::with_capacity(n.saturating_mul(4));
    // Preserve exact element indices (`None` for ambiguous/unknown elements) so prefix checks
    // never misalign positions across snapshots.
    let mut key_append_lists: BTreeMap<i64, Vec<Vec<Option<usize>>>> = BTreeMap::new();
    // Per-key proven version-order edges (w1 -> w2 on `key`).
    let mut key_ww: BTreeMap<i64, BTreeMap<usize, Vec<usize>>> = BTreeMap::new();

    for (ti, txn) in txns.iter().enumerate() {
        if !effective_ok[ti] {
            continue;
        }
        for op in &txn.ops {
            if let ElleMicroOp::Read {
                key,
                value: Some(val),
            } = op
            {
                if let Some(arr) = val.as_array() {
                    let mut writers_seq: Vec<Option<usize>> = Vec::with_capacity(arr.len());
                    for (idx_in_arr, elem) in arr.iter().enumerate() {
                        let cv = CanonVal::from_json(elem);
                        if ambiguous_vals.contains(&(*key, cv.clone())) {
                            writers_seq.push(None);
                            continue;
                        }
                        if let Some(entries) = val_writers.get(&(*key, cv)) {
                            if let Some(&(w_ti, _, _)) =
                                entries.iter().find(|&&(w, _, _)| effective_ok[w])
                            {
                                // A value written twice by the same txn is only intermediate if it
                                // is never that txn's final write to `key`.
                                let only_intermediate =
                                    !entries.iter().any(|&(w, _, inter)| w == w_ti && !inter);
                                if only_intermediate && w_ti != ti {
                                    let rest_has_same_writer =
                                        arr[idx_in_arr + 1..].iter().any(|e2| {
                                            val_writers
                                                .get(&(*key, CanonVal::from_json(e2)))
                                                .is_some_and(|es| {
                                                    es.iter().any(|&(w2, _, _)| {
                                                        w2 == w_ti && effective_ok[w2]
                                                    })
                                                })
                                        });
                                    if !rest_has_same_writer {
                                        anomalies.push(IsolationAnomaly::G1bIntermediateRead {
                                            writer_txn: w_ti,
                                            reader_txn: ti,
                                            key: *key,
                                        });
                                    }
                                }
                                if w_ti != ti {
                                    raw_edges.push((w_ti as u32, ti as u32, EDGE_WR));
                                }
                                writers_seq.push(Some(w_ti));
                            } else {
                                if let Some(&(w_ti, _, _)) = entries
                                    .iter()
                                    .find(|&&(_, st, _)| st == ElleTxnStatus::Fail)
                                {
                                    anomalies.push(IsolationAnomaly::G1aAbortedRead {
                                        aborted_txn: w_ti,
                                        reader_txn: ti,
                                        key: *key,
                                    });
                                }
                                writers_seq.push(None);
                            }
                        } else {
                            writers_seq.push(None);
                        }
                    }
                    let mut prev_known: Option<usize> = None;
                    for &slot in &writers_seq {
                        if let Some(w_ti) = slot {
                            if let Some(prev) = prev_known
                                && prev != w_ti
                            {
                                raw_edges.push((prev as u32, w_ti as u32, EDGE_WW));
                            }
                            prev_known = Some(w_ti);
                        }
                    }
                    if !writers_seq.is_empty() {
                        key_append_lists.entry(*key).or_default().push(writers_seq);
                    }
                } else {
                    let cv = CanonVal::from_json(val);
                    if ambiguous_vals.contains(&(*key, cv.clone())) {
                        continue;
                    }
                    if let Some(entries) = val_writers.get(&(*key, cv)) {
                        if let Some(&(w_ti, _, _)) =
                            entries.iter().find(|&&(w, _, _)| effective_ok[w])
                        {
                            let only_intermediate =
                                !entries.iter().any(|&(w, _, inter)| w == w_ti && !inter);
                            if only_intermediate && w_ti != ti {
                                anomalies.push(IsolationAnomaly::G1bIntermediateRead {
                                    writer_txn: w_ti,
                                    reader_txn: ti,
                                    key: *key,
                                });
                            }
                            if w_ti != ti {
                                raw_edges.push((w_ti as u32, ti as u32, EDGE_WR));
                            }
                        } else if let Some(&(w_ti, _, _)) = entries
                            .iter()
                            .find(|&&(_, st, _)| st == ElleTxnStatus::Fail)
                        {
                            anomalies.push(IsolationAnomaly::G1aAbortedRead {
                                aborted_txn: w_ti,
                                reader_txn: ti,
                                key: *key,
                            });
                        }
                    }
                }
            }
        }
    }

    // Detect fractured / incompatible list-append histories for the same key in O(total_elements)
    // time: every valid snapshot of an append-only list must agree at each prefix index.
    for lists in key_append_lists.values() {
        let mut expected_at_pos: Vec<Option<usize>> = Vec::new();
        for seq in lists {
            for (pos, &slot) in seq.iter().enumerate() {
                if pos == expected_at_pos.len() {
                    expected_at_pos.push(slot);
                } else if let Some(w) = slot {
                    match expected_at_pos[pos] {
                        None => expected_at_pos[pos] = Some(w),
                        Some(other) if other != w => {
                            raw_edges.push((other as u32, w as u32, EDGE_WW));
                            raw_edges.push((w as u32, other as u32, EDGE_WW));
                            break;
                        }
                        Some(_) => {}
                    }
                }
            }
        }
    }

    // Infer per-key ww edges from in-transaction read-modify-write (Read(k, v_from_w) then Write(k, _)).
    for (ti, txn) in txns.iter().enumerate() {
        if !effective_ok[ti] {
            continue;
        }
        let mut read_writers_for_key: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
        for op in &txn.ops {
            match op {
                ElleMicroOp::Read {
                    key,
                    value: Some(val),
                } if !val.is_array() => {
                    let cv = CanonVal::from_json(val);
                    if !ambiguous_vals.contains(&(*key, cv.clone()))
                        && let Some(entries) = val_writers.get(&(*key, cv))
                        && let Some(&(w_ti, _, _)) =
                            entries.iter().find(|&&(w, _, _)| effective_ok[w])
                    {
                        // Reading two distinct committed versions of the same scalar key within
                        // one transaction is a non-repeatable read (Adya G-single: `ti -rw-> w_ti -wr-> ti`).
                        // Emit `EDGE_RW` (never `EDGE_WW`) so lagging-replica reads are never
                        // misclassified as `G0DirtyWrite` or `G1cCircularInfoFlow`.
                        let prev_list = read_writers_for_key.entry(*key).or_default();
                        if w_ti != ti && prev_list.iter().any(|&prev_w| prev_w != w_ti) {
                            raw_edges.push((ti as u32, w_ti as u32, EDGE_RW));
                        }
                        if w_ti != ti && !prev_list.contains(&w_ti) {
                            prev_list.push(w_ti);
                        }
                    }
                }
                ElleMicroOp::Write { key, .. } => {
                    if let Some(prev_writers) = read_writers_for_key.get(key) {
                        for &w_ti in prev_writers {
                            if w_ti != ti {
                                raw_edges.push((w_ti as u32, ti as u32, EDGE_WW));
                                key_ww
                                    .entry(*key)
                                    .or_default()
                                    .entry(w_ti)
                                    .or_default()
                                    .push(ti);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Build per-key append successor index `(key, writer) -> next_writers` to avoid O(lists^2) scans.
    let mut key_append_next: BTreeMap<i64, BTreeMap<usize, Vec<usize>>> = BTreeMap::new();
    for (&key, lists) in &key_append_lists {
        let map = key_append_next.entry(key).or_default();
        for seq in lists {
            for pair in seq.windows(2) {
                if let (Some(a), Some(b)) = (pair[0], pair[1])
                    && a != b
                {
                    let entry = map.entry(a).or_default();
                    if !entry.contains(&b) {
                        entry.push(b);
                    }
                }
            }
        }
    }

    // Per-key committed writers sorted by `(invoke_ns, return_ns, w_ti)` with suffix-min `return_ns`
    // for O(log W) real-time blind-overwrite anti-dependency (`EDGE_RT_RW`) inference.
    type RtWritersIndex = (Vec<(u64, u64, usize)>, Vec<usize>);
    let mut key_rt_writers: BTreeMap<i64, RtWritersIndex> = BTreeMap::new();
    for (&key, writers) in &key_all_writers {
        let mut sorted: Vec<(u64, u64, usize)> = writers
            .iter()
            .copied()
            .filter_map(|w_ti| {
                if !effective_ok[w_ti] {
                    return None;
                }
                let inv = txns[w_ti].invoke_ns.0;
                let ret = txns[w_ti].return_ns?.0;
                (ret >= inv).then_some((inv, ret, w_ti))
            })
            .collect();
        if sorted.len() < 2 {
            continue;
        }
        sorted.sort_unstable();
        sorted.dedup_by_key(|x| x.2);
        let mut suffix_min = vec![0usize; sorted.len()];
        let mut best_idx = sorted.len() - 1;
        for i in (0..sorted.len()).rev() {
            if sorted[i].1 < sorted[best_idx].1 {
                best_idx = i;
            }
            suffix_min[i] = best_idx;
        }
        key_rt_writers.insert(key, (sorted, suffix_min));
    }

    // Infer rw anti-dependencies (data-derived `EDGE_RW` + real-time blind-overwrite `EDGE_RT_RW`).
    let mut pending_rt_rw_suffixes: Vec<(usize, i64, usize)> = Vec::new();
    for (ti, txn) in txns.iter().enumerate() {
        if !effective_ok[ti] {
            continue;
        }
        for op in &txn.ops {
            if let ElleMicroOp::Read { key, value } = op {
                match value {
                    Some(v) if v.is_array() => {
                        let arr = v.as_array().unwrap();
                        if arr.is_empty() {
                            // Genuine empty-list read: precedes all committed appends on `key`.
                            if let Some(writers) = key_all_writers.get(key) {
                                for &w_ti in writers {
                                    if effective_ok[w_ti] && w_ti != ti {
                                        raw_edges.push((ti as u32, w_ti as u32, EDGE_RW));
                                    }
                                }
                            }
                        } else if let Some(last_elem) = arr.last() {
                            // Non-empty list read: only emit `rw` when the final element uniquely
                            // identifies a committed writer; never fall back to empty-list `rw`
                            // edges or skip backward past an ambiguous final element.
                            let cv = CanonVal::from_json(last_elem);
                            if !ambiguous_vals.contains(&(*key, cv.clone()))
                                && let Some(entries) = val_writers.get(&(*key, cv))
                                && let Some(&(last_w, _, _)) =
                                    entries.iter().find(|&&(w, _, _)| effective_ok[w])
                                && let Some(next_map) = key_append_next.get(key)
                                && let Some(nexts) = next_map.get(&last_w)
                            {
                                for &next_w in nexts {
                                    if next_w != ti {
                                        raw_edges.push((ti as u32, next_w as u32, EDGE_RW));
                                    }
                                }
                            }
                        }
                    }
                    None => {
                        // Only emit initial-nil anti-dependency edges for explicitly committed
                        // transactions; promoted `:info` transactions use `Read { value: None }`
                        // for unobserved pre-timeout reads and must not fabricate `rw` storms.
                        if txns[ti].status == ElleTxnStatus::Ok
                            && let Some(writers) = key_all_writers.get(key)
                        {
                            for &w_ti in writers {
                                if effective_ok[w_ti] && w_ti != ti {
                                    raw_edges.push((ti as u32, w_ti as u32, EDGE_RW));
                                }
                            }
                        }
                    }
                    Some(scalar) => {
                        let cv = CanonVal::from_json(scalar);
                        if !ambiguous_vals.contains(&(*key, cv.clone()))
                            && let Some(entries) = val_writers.get(&(*key, cv))
                            && let Some(&(w_ti, _, _)) =
                                entries.iter().find(|&&(w, _, _)| effective_ok[w])
                        {
                            if let Some(ww_map) = key_ww.get(key)
                                && let Some(nexts) = ww_map.get(&w_ti)
                            {
                                for &to_w in nexts {
                                    if to_w != ti {
                                        raw_edges.push((ti as u32, to_w as u32, EDGE_RW));
                                    }
                                }
                            }
                            // Record `(ti, key, pos)` for compact O(W+R) virtual suffix-chain
                            // `EDGE_RT_RW` linking after `ret_times` virtual spine allocation.
                            if let Some(w_ret_ns) = txns[w_ti].return_ns
                                && w_ret_ns.0 >= txns[w_ti].invoke_ns.0
                                && let Some((rt_writers, _)) = key_rt_writers.get(key)
                            {
                                let pos =
                                    rt_writers.partition_point(|&(inv, _, _)| inv <= w_ret_ns.0);
                                if pos < rt_writers.len() {
                                    pending_rt_rw_suffixes.push((ti, *key, pos));
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // O(N log N) Virtual Rt-Spine construction for Start-ordered Serialization Graph (SSG) and
    // strict serializability inside CompactDsg. Skip inverted timestamps (`return_ns < invoke_ns`).
    let mut valid_rt = vec![true; n];
    for (i, txn) in txns.iter().enumerate() {
        if let Some(ret) = txn.return_ns
            && ret.0 < txn.invoke_ns.0
        {
            valid_rt[i] = false;
            warnings.push(ElleHistoryWarning::InvertedTimestamp {
                txn: i,
                invoke_ns: txn.invoke_ns.0,
                return_ns: ret.0,
            });
        }
    }
    let mut ret_times: Vec<u64> = txns
        .iter()
        .enumerate()
        .filter(|&(i, _)| effective_ok[i] && valid_rt[i])
        .filter_map(|(_, t)| t.return_ns.map(|r| r.0))
        .collect();
    ret_times.sort_unstable();
    ret_times.dedup();

    let mut total_nodes = n + ret_times.len();
    for k in 0..ret_times.len().saturating_sub(1) {
        raw_edges.push(((n + k) as u32, (n + k + 1) as u32, EDGE_RT));
    }
    for (i, txn) in txns.iter().enumerate() {
        if !effective_ok[i] || !valid_rt[i] {
            continue;
        }
        if let Some(ret) = txn.return_ns
            && let Ok(s_idx) = ret_times.binary_search(&ret.0)
        {
            raw_edges.push((i as u32, (n + s_idx) as u32, EDGE_RT));
        }
        let pos = ret_times.partition_point(|&t| t < txn.invoke_ns.0);
        if pos > 0 {
            raw_edges.push(((n + pos - 1) as u32, i as u32, EDGE_RT));
        }
    }

    // Compact O(W + R) virtual suffix chains for `EDGE_RT_RW` blind-overwrite anti-dependencies:
    // each read emits 1 edge `ti --EDGE_RT_RW--> S[key, pos]`, and `S[key, k]` chains to
    // `S[key, k+1]` and `rt_writers[k]` via `EDGE_RT_RW_CONT`.
    if !pending_rt_rw_suffixes.is_empty() {
        let mut key_suffix_base: BTreeMap<i64, usize> = BTreeMap::new();
        for &(ti, key, pos) in &pending_rt_rw_suffixes {
            let base = *key_suffix_base.entry(key).or_insert_with(|| {
                let b = total_nodes;
                let (rt_writers, _) = &key_rt_writers[&key];
                for (k, &(_, _, next_w)) in rt_writers.iter().enumerate() {
                    raw_edges.push(((b + k) as u32, next_w as u32, EDGE_RT_RW_CONT));
                    if k + 1 < rt_writers.len() {
                        raw_edges.push(((b + k) as u32, (b + k + 1) as u32, EDGE_RT_RW_CONT));
                    }
                }
                total_nodes += rt_writers.len();
                b
            });
            raw_edges.push((ti as u32, (base + pos) as u32, EDGE_RT_RW));
        }
    }

    let dsg = CompactDsg::from_raw_edges(total_nodes, raw_edges);
    let dsg_edges = dsg.total_typed_edges;

    let strip_spine = |mut cycle: Vec<usize>| -> Vec<usize> {
        cycle.retain(|&u| u < n);
        if let Some(&first) = cycle.first()
            && cycle.last() != Some(&first)
        {
            cycle.push(first);
        }
        cycle
    };

    // Classify anomalies by mutually disjoint edge-type signatures rather than vertex-level
    // masking, so orthogonal cycles sharing a transaction vertex are never hidden while exact
    // lower-tier cycles are never re-reported at higher tiers.
    let canonical_vertex_set = |cycle: &[usize]| -> Vec<usize> {
        let mut vs: Vec<usize> = cycle.iter().copied().filter(|&v| v < n).collect();
        vs.sort_unstable();
        vs.dedup();
        vs
    };

    let ww_sccs = find_all_nontrivial_sccs_csr(&dsg, n, EDGE_WW);
    for scc in &ww_sccs {
        if let Some((cycle, _, _)) = find_shortest_cycle_in_scc(&dsg, n, scc, EDGE_WW) {
            anomalies.push(IsolationAnomaly::G0DirtyWrite { cycle });
        }
    }

    let g1c_sccs = find_all_nontrivial_sccs_csr(&dsg, n, EDGE_WW | EDGE_WR);
    for scc in &g1c_sccs {
        if let Some((cycle, _, _)) =
            find_shortest_cycle_with_required_edge(&dsg, n, scc, EDGE_WW | EDGE_WR, EDGE_WR)
        {
            anomalies.push(IsolationAnomaly::G1cCircularInfoFlow { cycle });
        }
    }

    let ser_sccs = find_all_nontrivial_sccs_csr(&dsg, n, EDGE_WW | EDGE_WR | EDGE_RW);
    for scc in &ser_sccs {
        let mut found_single = false;
        let mut found_nonadj = false;
        if let Some((cycle, _, _)) =
            find_single_rw_cycle_in_scc(&dsg, n, scc, EDGE_WW | EDGE_WR | EDGE_RW, false)
        {
            anomalies.push(IsolationAnomaly::GSingleReadSkew { cycle });
            found_single = true;
        }
        if let Some(cycle) = find_nonadjacent_rw_cycle_in_scc(&dsg, n, scc) {
            anomalies.push(IsolationAnomaly::GNonAdjacent { cycle });
            found_nonadj = true;
        }
        if !found_nonadj {
            if !found_single {
                if let Some((cycle, _, _)) = find_shortest_cycle_with_required_edge(
                    &dsg,
                    n,
                    scc,
                    EDGE_WW | EDGE_WR | EDGE_RW,
                    EDGE_RW,
                ) {
                    anomalies.push(IsolationAnomaly::G2ItemWriteSkew { cycle });
                }
            } else if let Some(cycle) = find_adjacent_double_rw_cycle_in_scc(&dsg, n, scc) {
                // Multi-anomaly SCC containing both G-single and an adjacent >=2-rw G2-item cycle.
                anomalies.push(IsolationAnomaly::G2ItemWriteSkew { cycle });
            }
        }
    }

    // Real-time (external-consistency) checks: separated cleanly from Adya SI so valid Adya SI /
    // Serializable histories with stale real-time reads are classified as Strong SI / Strict
    // Serializability violations rather than Adya G-SIa / G-SIb.
    let mut reported_strong_si: BTreeSet<Vec<usize>> = BTreeSet::new();
    let strong_si_0rw_sccs =
        find_all_nontrivial_sccs_csr(&dsg, total_nodes, EDGE_WW | EDGE_WR | EDGE_RT);
    for scc in &strong_si_0rw_sccs {
        if !scc.iter().any(|&v| v < n) {
            continue;
        }
        if let Some((cycle, _, _)) = find_shortest_cycle_with_required_edge(
            &dsg,
            total_nodes,
            scc,
            EDGE_WW | EDGE_WR | EDGE_RT,
            EDGE_RT,
        ) {
            let stripped = strip_spine(cycle);
            if stripped.len() >= 2 && reported_strong_si.insert(canonical_vertex_set(&stripped)) {
                anomalies.push(IsolationAnomaly::StrongSiViolation { cycle: stripped });
            }
        }
    }

    let sser_mask = EDGE_WW | EDGE_WR | EDGE_RW | EDGE_RT | EDGE_RT_RW | EDGE_RT_RW_CONT;
    let sser_sccs = find_all_nontrivial_sccs_csr(&dsg, total_nodes, sser_mask);
    for scc in &sser_sccs {
        if !scc.iter().any(|&v| v < n) {
            continue;
        }
        if let Some((cycle, _, _)) =
            find_single_rw_cycle_in_scc_bounded(&dsg, total_nodes, n, scc, sser_mask, true)
        {
            let stripped = strip_spine(cycle);
            if stripped.len() >= 2 && reported_strong_si.insert(canonical_vertex_set(&stripped)) {
                anomalies.push(IsolationAnomaly::StrongSiViolation { cycle: stripped });
            }
        } else if let Some(cycle) = find_nonadjacent_rw_cycle_in_scc_with_mask(
            &dsg,
            total_nodes,
            scc,
            EDGE_WW | EDGE_WR | EDGE_RT,
            EDGE_ANY_RW,
        ) && (cycle.iter().any(|&v| v >= n)
            || cycle.windows(2).any(|w| {
                dsg.neighbors(w[0])
                    .iter()
                    .any(|e| e.target as usize == w[1] && (e.kind_mask & EDGE_RT_RW) != 0)
            }))
        {
            let stripped = strip_spine(cycle);
            if stripped.len() >= 2 && reported_strong_si.insert(canonical_vertex_set(&stripped)) {
                anomalies.push(IsolationAnomaly::StrongSiViolation { cycle: stripped });
            }
        } else if let Some(cycle) =
            find_shortest_rw_and_rt_cycle_in_scc_bounded(&dsg, total_nodes, n, scc, sser_mask)
        {
            let stripped = strip_spine(cycle);
            if stripped.len() >= 2 {
                anomalies.push(IsolationAnomaly::StrictSerializability { cycle: stripped });
            }
        }
    }

    ElleIsolationReport {
        txns_analyzed: n,
        dsg_edges,
        anomalies,
        warnings,
    }
}
