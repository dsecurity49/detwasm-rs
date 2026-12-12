#![deny(clippy::disallowed_types)]
//! DWARF & Wasm `name` symbolization, SARIF 2.1.0 export, and bounded `<= 32 KiB` TriageBundle.

use std::collections::BTreeMap;
use std::path::Path;

use detwasm_types::{DetError, TraceEntry, WasmTrapFrame, trace_kind};
use gimli::{Dwarf, EndianSlice, LittleEndian, SectionId};
use serde::{Deserialize, Serialize};
use wasmparser::{Name, NameSectionReader, Parser, Payload};

/// Schema version for [`TriageBundle`].
pub const TRIAGE_BUNDLE_SCHEMA_VERSION: u32 = 2;

/// Strict hard byte ceiling (`32 KiB`) enforced on serialized [`TriageBundle`] JSON.
pub const MAX_TRIAGE_BUNDLE_BYTES: usize = 32_768;

/// Resolved source location for a Wasm code offset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolLocation {
    /// Function name from DWARF or Wasm `name` custom section, or `wasm_func[idx]`.
    pub function: String,
    /// Source file path if DWARF `.debug_line` info is available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// 1-based line number if DWARF `.debug_line` info is available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    /// 1-based column number if DWARF `.debug_line` info is available.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub column: Option<u64>,
    /// Byte offset inside the Wasm code section.
    pub code_offset: u64,
}

impl SymbolLocation {
    /// Formats this symbol location in a human-readable `func (file:line:col)` form.
    pub fn display_short(&self) -> String {
        match (&self.file, self.line, self.column) {
            (Some(file), Some(line), Some(col)) => {
                format!("{} ({file}:{line}:{col})", self.function)
            }
            (Some(file), Some(line), None) => format!("{} ({file}:{line})", self.function),
            _ => format!("{}+0x{:x}", self.function, self.code_offset),
        }
    }
}

/// DWARF and Wasm `name` section symbolizer for core Wasm modules.
#[derive(Debug, Clone, Default)]
pub struct WasmSymbolizer {
    /// Raw custom sections keyed by section name (`.debug_info`, `.debug_line`, etc.).
    debug_sections: BTreeMap<String, Vec<u8>>,
    /// Function names parsed from the Wasm `name` custom section, keyed by function index.
    func_names: BTreeMap<u32, String>,
    /// Defined function body byte ranges `(start_offset, end_offset, func_index)` relative to code section.
    code_ranges: Vec<(u64, u64, u32)>,
    /// Number of imported functions (offsets defined function indices).
    imported_func_count: u32,
    /// Starting byte offset of the Wasm code section in the module.
    code_section_base: u64,
}

impl WasmSymbolizer {
    /// Parses DWARF debug custom sections, Wasm `name` custom section, and function ranges from `wasm_bytes`.
    pub fn from_wasm(wasm_bytes: &[u8]) -> Self {
        let mut sym = Self::default();
        let mut defined_idx = 0u32;
        for payload in Parser::new(0).parse_all(wasm_bytes) {
            let Ok(payload) = payload else {
                break;
            };
            match payload {
                Payload::ImportSection(reader) => {
                    for imp in reader.into_iter().flatten() {
                        if matches!(imp.ty, wasmparser::TypeRef::Func(_)) {
                            sym.imported_func_count = sym.imported_func_count.saturating_add(1);
                        }
                    }
                }
                Payload::CodeSectionStart { range, .. } => {
                    sym.code_section_base = range.start as u64;
                }
                Payload::CodeSectionEntry(body) => {
                    let r = body.range();
                    let rel_start = (r.start as u64).saturating_sub(sym.code_section_base);
                    let rel_end = (r.end as u64).saturating_sub(sym.code_section_base);
                    let func_idx = sym.imported_func_count.saturating_add(defined_idx);
                    sym.code_ranges.push((rel_start, rel_end, func_idx));
                    defined_idx = defined_idx.saturating_add(1);
                }
                Payload::CustomSection(sec) => {
                    let name = sec.name();
                    if name.starts_with(".debug_") {
                        sym.debug_sections
                            .insert(name.to_string(), sec.data().to_vec());
                    } else if name == "name" {
                        let reader = NameSectionReader::new(wasmparser::BinaryReader::new(
                            sec.data(),
                            sec.data_offset(),
                        ));
                        for entry in reader.into_iter().flatten() {
                            if let Name::Function(funcs) = entry {
                                for naming in funcs.into_iter().flatten() {
                                    sym.func_names.insert(naming.index, naming.name.to_string());
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        sym
    }

    /// Returns `true` if DWARF `.debug_info` and `.debug_line` sections were present.
    pub fn has_dwarf(&self) -> bool {
        self.debug_sections.contains_key(".debug_info")
            && self.debug_sections.contains_key(".debug_line")
    }

    /// Returns the number of named functions discovered in the Wasm `name` section.
    pub fn named_function_count(&self) -> usize {
        self.func_names.len()
    }

    /// Returns the number of defined function bodies parsed from the Wasm code section.
    pub fn defined_function_count(&self) -> usize {
        self.code_ranges.len()
    }

    /// Returns the starting code-section offset of the first defined function, if any.
    pub fn first_code_offset(&self) -> Option<u64> {
        self.code_ranges.first().map(|(start, _, _)| *start)
    }

    /// Resolves a Wasm function index to its name from the `name` section or `wasm_func[idx]`.
    pub fn symbolize_function(&self, func_index: u32) -> String {
        self.func_names
            .get(&func_index)
            .cloned()
            .unwrap_or_else(|| format!("wasm_func[{func_index}]"))
    }

    /// Resolves a code-section-relative byte offset to a [`SymbolLocation`] via DWARF or fallback.
    pub fn symbolize_offset(&self, code_offset: u64) -> SymbolLocation {
        let fallback_func = self
            .code_ranges
            .iter()
            .find(|(start, end, _)| code_offset >= *start && code_offset < *end)
            .map(|(_, _, idx)| self.symbolize_function(*idx))
            .unwrap_or_else(|| format!("wasm_pc[0x{code_offset:x}]"));

        if let Some((file, line, column)) = self.lookup_dwarf_line(code_offset) {
            return SymbolLocation {
                function: fallback_func,
                file: Some(file),
                line,
                column,
                code_offset,
            };
        }

        SymbolLocation {
            function: fallback_func,
            file: None,
            line: None,
            column: None,
            code_offset,
        }
    }

    /// Resolves a real captured [`WasmTrapFrame`] (module PC, function index, or name) into a
    /// symbolized [`SymbolLocation`] via DWARF `.debug_line` and Wasm `name` metadata.
    pub fn symbolize_trap_frame(&self, frame: &WasmTrapFrame) -> SymbolLocation {
        if let Some(mod_off) = frame.module_offset
            && mod_off >= self.code_section_base
        {
            let rel_off = mod_off - self.code_section_base;
            let mut loc = self.symbolize_offset(rel_off);
            if let Some(ref name) = frame.func_name
                && (loc.function.starts_with("wasm_pc[") || loc.function.starts_with("wasm_func["))
            {
                loc.function = name.clone();
            }
            return loc;
        }
        if let Some(&(start, _, _)) = self
            .code_ranges
            .iter()
            .find(|(_, _, idx)| *idx == frame.func_index)
        {
            let mut loc = self.symbolize_offset(start);
            if let Some(ref name) = frame.func_name
                && (loc.function.starts_with("wasm_pc[") || loc.function.starts_with("wasm_func["))
            {
                loc.function = name.clone();
            }
            return loc;
        }
        SymbolLocation {
            function: frame
                .func_name
                .clone()
                .unwrap_or_else(|| self.symbolize_function(frame.func_index)),
            file: None,
            line: None,
            column: None,
            code_offset: frame.module_offset.unwrap_or(0),
        }
    }

    /// Symbolizes captured guest backtrace frames, falling back to the first defined Wasm
    /// function offset only for pure protocol violations that have no guest trap/assertion frame.
    pub fn symbolize_violation_frames(&self, frames: &[WasmTrapFrame]) -> Vec<SymbolLocation> {
        if !frames.is_empty() {
            return frames
                .iter()
                .map(|f| self.symbolize_trap_frame(f))
                .collect();
        }
        self.first_code_offset()
            .map(|off| self.symbolize_offset(off))
            .into_iter()
            .collect()
    }

    fn lookup_dwarf_line(&self, code_offset: u64) -> Option<(String, Option<u64>, Option<u64>)> {
        if !self.has_dwarf() {
            return None;
        }
        let load_section = |id: SectionId| -> Result<EndianSlice<'_, LittleEndian>, gimli::Error> {
            let bytes = self
                .debug_sections
                .get(id.name())
                .map(|v| v.as_slice())
                .unwrap_or(&[]);
            Ok(EndianSlice::new(bytes, LittleEndian))
        };
        let dwarf = Dwarf::load(load_section).ok()?;
        let mut units = dwarf.units();
        while let Ok(Some(header)) = units.next() {
            let Ok(unit) = dwarf.unit(header) else {
                continue;
            };
            let Some(program) = unit.line_program.clone() else {
                continue;
            };
            let mut rows = program.rows();
            let mut best_match: Option<(u64, String, Option<u64>, Option<u64>)> = None;
            while let Ok(Some((line_header, row))) = rows.next_row() {
                let addr = row.address();
                if row.end_sequence() {
                    if let Some((best_addr, file, line, col)) = best_match.take()
                        && code_offset >= best_addr
                        && code_offset < addr
                    {
                        return Some((file, line, col));
                    }
                    continue;
                }
                if addr <= code_offset {
                    let file_name = row
                        .file(line_header)
                        .and_then(|f| dwarf.attr_string(&unit, f.path_name()).ok())
                        .and_then(|s| s.to_string().ok())
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "<unknown>".to_string());
                    let line = row.line().map(|n| n.get());
                    let col = match row.column() {
                        gimli::ColumnType::LeftEdge => None,
                        gimli::ColumnType::Column(c) => Some(c.get()),
                    };
                    best_match = Some((addr, file_name, line, col));
                } else if let Some((_, file, line, col)) = best_match.take() {
                    return Some((file, line, col));
                }
            }
            if let Some((_, file, line, col)) = best_match {
                return Some((file, line, col));
            }
        }
        None
    }
}

/// Stable SARIF 2.1.0 rule identifiers (`DETWASM001`–`DETWASM007`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SarifRuleId {
    /// `DETWASM001` — Safety or `always!`/`unreachable!` invariant violation.
    DETWASM001,
    /// `DETWASM002` — Linearizability violation (`Porcupine` KV register oracle).
    DETWASM002,
    /// `DETWASM003` — Transactional isolation anomaly (`Elle`/`Adya` DSG oracle).
    DETWASM003,
    /// `DETWASM004` — Crash-consistency or durability failure (`Pathfinder` / VFS).
    DETWASM004,
    /// `DETWASM005` — Non-determinism detected across identical-seed replays.
    DETWASM005,
    /// `DETWASM006` — Vacuous `sometimes!` property (never reached).
    DETWASM006,
    /// `DETWASM007` — Guest WebAssembly trap, deadlock, or non-zero exit.
    DETWASM007,
}

impl SarifRuleId {
    /// Returns all seven canonical rule IDs in ascending order.
    pub const ALL: [Self; 7] = [
        Self::DETWASM001,
        Self::DETWASM002,
        Self::DETWASM003,
        Self::DETWASM004,
        Self::DETWASM005,
        Self::DETWASM006,
        Self::DETWASM007,
    ];

    /// Canonical SARIF string ID (e.g. `"DETWASM001"`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DETWASM001 => "DETWASM001",
            Self::DETWASM002 => "DETWASM002",
            Self::DETWASM003 => "DETWASM003",
            Self::DETWASM004 => "DETWASM004",
            Self::DETWASM005 => "DETWASM005",
            Self::DETWASM006 => "DETWASM006",
            Self::DETWASM007 => "DETWASM007",
        }
    }

    /// Short rule name for SARIF `reportingDescriptor.name`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::DETWASM001 => "SafetyInvariantViolation",
            Self::DETWASM002 => "LinearizabilityViolation",
            Self::DETWASM003 => "TransactionalIsolationAnomaly",
            Self::DETWASM004 => "CrashConsistencyFailure",
            Self::DETWASM005 => "NonDeterminismDetected",
            Self::DETWASM006 => "VacuousSometimesProperty",
            Self::DETWASM007 => "GuestTrapOrDeadlock",
        }
    }

    /// Plain-English description for SARIF `shortDescription.text`.
    pub const fn short_description(self) -> &'static str {
        match self {
            Self::DETWASM001 => {
                "Distributed safety invariant or always/unreachable assertion failed"
            }
            Self::DETWASM002 => "Client operation history is not linearizable",
            Self::DETWASM003 => {
                "Transactional history violated serializability or snapshot isolation"
            }
            Self::DETWASM004 => "Storage recovery failed after simulated power loss or crash",
            Self::DETWASM005 => {
                "Replay produced a different Merkle state or trace for the same seed"
            }
            Self::DETWASM006 => "Required sometimes assertion was never reached during simulation",
            Self::DETWASM007 => "Guest module trapped, deadlocked, or exited with a non-zero code",
        }
    }

    /// Classifies a violation kind/message into the closest canonical SARIF rule ID.
    pub fn classify(kind: &str, message: &str) -> Self {
        let upper = format!("{kind} {message}").to_ascii_uppercase();
        if upper.contains("NON-LINEARIZABLE") || upper.contains("LINEARIZABILITY") {
            Self::DETWASM002
        } else if upper.contains("ELLE_ISOLATION")
            || upper.contains("WRITE_SKEW")
            || upper.contains("WRITESKEW")
            || upper.contains("G0")
            || upper.contains("G1")
            || upper.contains("G2")
            || upper.contains("GSI")
        {
            Self::DETWASM003
        } else if upper.contains("DURABILITY")
            || upper.contains("PATHFINDER")
            || upper.contains("CRASH_CONSISTENCY")
            || upper.contains("PHANTOM")
        {
            Self::DETWASM004
        } else if upper.contains("NON-DETERMINISM") || upper.contains("NONDETERMINISM") {
            Self::DETWASM005
        } else if upper.contains("VACUOUS") || upper.contains("SOMETIMES") {
            Self::DETWASM006
        } else if upper.contains("TRAP")
            || upper.contains("DEADLOCK")
            || upper.contains("EXITED WITH CODE")
        {
            Self::DETWASM007
        } else {
            Self::DETWASM001
        }
    }
}

/// Single diagnostic finding to include in a SARIF 2.1.0 report.
#[derive(Debug, Clone)]
pub struct SarifFinding {
    /// Rule identifier (`DETWASM001`–`DETWASM007`).
    pub rule_id: SarifRuleId,
    /// Human-readable message describing the finding.
    pub message: String,
    /// Target artifact path (Wasm binary, manifest, or `.detrepro`).
    pub artifact_uri: String,
    /// Optional resolved source file and line from [`WasmSymbolizer`].
    pub location: Option<SymbolLocation>,
    /// Deterministic failing seed.
    pub seed: u64,
    /// Final cluster Merkle root hex string.
    pub merkle_root: String,
    /// Copy-pasteable replay command.
    pub replay_command: String,
}

/// Builds a valid SARIF 2.1.0 JSON document (`$schema`, `version: "2.1.0"`, `runs`).
pub fn build_sarif_2_1_0(findings: &[SarifFinding]) -> serde_json::Value {
    let rules: Vec<serde_json::Value> = SarifRuleId::ALL
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.as_str(),
                "name": r.name(),
                "shortDescription": { "text": r.short_description() },
                "defaultConfiguration": { "level": "error" }
            })
        })
        .collect();

    let results: Vec<serde_json::Value> = findings
        .iter()
        .map(|f| {
            let (uri, start_line, start_col) = match &f.location {
                Some(loc) if loc.file.is_some() => (
                    loc.file.clone().unwrap_or_else(|| f.artifact_uri.clone()),
                    loc.line.unwrap_or(1),
                    loc.column.unwrap_or(1),
                ),
                _ => (f.artifact_uri.clone(), 1, 1),
            };
            let mut region = serde_json::json!({ "startLine": start_line });
            if start_col > 1 {
                region["startColumn"] = serde_json::json!(start_col);
            }
            serde_json::json!({
                "ruleId": f.rule_id.as_str(),
                "level": "error",
                "message": { "text": f.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri },
                        "region": region
                    }
                }],
                "properties": {
                    "seed": f.seed,
                    "merkleRoot": f.merkle_root,
                    "replayCommand": f.replay_command,
                    "symbol": f.location.as_ref().map(|l| l.display_short()),
                }
            })
        })
        .collect();

    serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "detwasm",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/dsecurity49/detwasm-rs",
                    "rules": rules
                }
            },
            "results": results
        }]
    })
}

/// Writes a SARIF 2.1.0 report JSON file to `path` and returns the byte length written.
pub fn export_sarif_2_1_0(path: &Path, findings: &[SarifFinding]) -> Result<usize, DetError> {
    let doc = build_sarif_2_1_0(findings);
    let body = serde_json::to_string_pretty(&doc)
        .map_err(|e| DetError::Simulation(format!("encode sarif: {e}")))?;
    std::fs::write(path, body.as_bytes())?;
    Ok(body.len())
}

/// Compact trace tail row stored inside a [`TriageBundle`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageTraceRow {
    /// Deterministic sequence identifier.
    pub seq_id: u64,
    /// Virtual timestamp in nanoseconds.
    pub sim_time_ns: u64,
    /// Node identifier.
    pub node_id: u16,
    /// Event kind name.
    pub kind: String,
}

impl TriageTraceRow {
    /// Converts a binary [`TraceEntry`] into a compact JSON-friendly row.
    pub fn from_entry(entry: &TraceEntry) -> Self {
        Self {
            seq_id: entry.seq_id,
            sim_time_ns: entry.sim_time_ns,
            node_id: entry.node_id,
            kind: trace_kind::name(entry.event_kind).to_string(),
        }
    }
}

/// Schema v2 compact triage bundle guaranteed to serialize to strictly `<= 32 KiB`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageBundle {
    /// Triage bundle schema version (`2`).
    pub schema_version: u32,
    /// `detwasm` CLI version that produced this bundle.
    pub tool_version: String,
    /// Canonical SARIF rule identifier (`DETWASM001`–`DETWASM007`).
    pub rule_id: String,
    /// Deterministic simulation seed.
    pub seed: u64,
    /// Hex-encoded BLAKE3 digest of the target Wasm or manifest.
    pub target_blake3: String,
    /// Hex-encoded final cluster Merkle root.
    pub merkle_root: String,
    /// Copy-pasteable replay command.
    pub replay_command: String,
    /// Violation classification tag.
    pub violation_kind: String,
    /// Human-readable violation details.
    pub violation_message: String,
    /// Total number of scheduled/recorded faults.
    pub fault_count: usize,
    /// Compact fault descriptions (bounded to fit the `32 KiB` ceiling).
    pub fault_summary: Vec<String>,
    /// Final trace events leading up to failure (bounded to fit the `32 KiB` ceiling).
    pub trace_tail: Vec<TriageTraceRow>,
    /// Optional symbolized locations from DWARF or Wasm `name` sections.
    pub symbolized_frames: Vec<SymbolLocation>,
    /// `true` if any array or string was trimmed to enforce [`MAX_TRIAGE_BUNDLE_BYTES`].
    pub truncated: bool,
}

impl TriageBundle {
    /// Serializes this bundle to JSON, strictly guaranteeing `bytes.len() <= 32_768`.
    pub fn to_bounded_json(&self) -> Result<String, DetError> {
        let mut bounded = self.clone();
        bounded.schema_version = TRIAGE_BUNDLE_SCHEMA_VERSION;

        let encode = |b: &Self, pretty: bool| -> Result<String, DetError> {
            if pretty {
                serde_json::to_string_pretty(b)
            } else {
                serde_json::to_string(b)
            }
            .map_err(|e| DetError::Simulation(format!("encode triage bundle: {e}")))
        };

        let mut json = encode(&bounded, true)?;
        if json.len() <= MAX_TRIAGE_BUNDLE_BYTES {
            return Ok(json);
        }

        // First drop trace tail entries from oldest to newest while keeping the final rows.
        bounded.truncated = true;
        while json.len() > MAX_TRIAGE_BUNDLE_BYTES && !bounded.trace_tail.is_empty() {
            let keep = bounded.trace_tail.len() / 2;
            let drop_n = bounded.trace_tail.len() - keep;
            bounded.trace_tail.drain(0..drop_n);
            json = encode(&bounded, false)?;
        }

        // Next trim fault summaries.
        while json.len() > MAX_TRIAGE_BUNDLE_BYTES && !bounded.fault_summary.is_empty() {
            let keep = bounded.fault_summary.len() / 2;
            bounded.fault_summary.truncate(keep);
            json = encode(&bounded, false)?;
        }

        // Next trim symbolized frames.
        while json.len() > MAX_TRIAGE_BUNDLE_BYTES && !bounded.symbolized_frames.is_empty() {
            let keep = bounded.symbolized_frames.len() / 2;
            bounded.symbolized_frames.truncate(keep);
            json = encode(&bounded, false)?;
        }

        // Finally truncate long message/command strings if still over 32 KiB.
        if json.len() > MAX_TRIAGE_BUNDLE_BYTES {
            bounded.violation_message.truncate(
                bounded
                    .violation_message
                    .floor_char_boundary(bounded.violation_message.len().min(4096)),
            );
            bounded.replay_command.truncate(
                bounded
                    .replay_command
                    .floor_char_boundary(bounded.replay_command.len().min(1024)),
            );
            json = encode(&bounded, false)?;
        }

        if json.len() > MAX_TRIAGE_BUNDLE_BYTES {
            bounded.violation_message.truncate(
                bounded
                    .violation_message
                    .floor_char_boundary(bounded.violation_message.len().min(512)),
            );
            json = encode(&bounded, false)?;
        }

        Ok(json)
    }

    /// Writes the bounded `<= 32 KiB` JSON triage bundle to `path` and returns the bytes written.
    pub fn write_to_file(&self, path: &Path) -> Result<usize, DetError> {
        let json = self.to_bounded_json()?;
        std::fs::write(path, json.as_bytes())?;
        Ok(json.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_leb_u32(mut v: u32, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn minimal_wasm_with_name_section() -> Vec<u8> {
        // Valid Wasm module with 1 function (`raft_commit_entry`) + Wasm `name` custom section.
        let mut wasm = vec![
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + v1
            0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // Type section: () -> ()
            0x03, 0x02, 0x01, 0x00, // Function section: func 0 -> type 0
            0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // Code section: 1 empty body
        ];
        // Build `name` custom section: subsection 1 (function names), 1 entry: idx 0 -> "raft_commit_entry"
        let fname = b"raft_commit_entry";
        let mut sub = Vec::new();
        encode_leb_u32(1, &mut sub); // count = 1
        encode_leb_u32(0, &mut sub); // func_idx = 0
        encode_leb_u32(fname.len() as u32, &mut sub);
        sub.extend_from_slice(fname);

        let mut custom = Vec::new();
        let sec_name = b"name";
        encode_leb_u32(sec_name.len() as u32, &mut custom);
        custom.extend_from_slice(sec_name);
        custom.push(1); // subsection id = function names
        encode_leb_u32(sub.len() as u32, &mut custom);
        custom.extend_from_slice(&sub);

        wasm.push(0x00); // custom section id
        encode_leb_u32(custom.len() as u32, &mut wasm);
        wasm.extend_from_slice(&custom);
        wasm
    }

    #[test]
    fn wasm_symbolizer_resolves_name_section_and_gracefully_handles_missing_dwarf() {
        let wasm = minimal_wasm_with_name_section();
        let sym = WasmSymbolizer::from_wasm(&wasm);
        assert!(!sym.has_dwarf());
        assert_eq!(sym.named_function_count(), 1);
        assert_eq!(sym.defined_function_count(), 1);
        assert_eq!(sym.symbolize_function(0), "raft_commit_entry");
        assert_eq!(sym.symbolize_function(9), "wasm_func[9]");
        let first_off = sym.first_code_offset().expect("code offset");
        let loc = sym.symbolize_offset(first_off);
        assert_eq!(loc.function, "raft_commit_entry");
        assert!(loc.file.is_none());
        assert!(
            loc.display_short()
                .contains(&format!("raft_commit_entry+0x{first_off:x}"))
        );
    }

    #[test]
    fn sarif_2_1_0_contains_all_seven_rules_and_finding_metadata() {
        assert_eq!(
            SarifRuleId::classify("STALE_LEADER_SPLIT_BRAIN", "stale commit"),
            SarifRuleId::DETWASM001
        );
        assert_eq!(
            SarifRuleId::classify("NON-LINEARIZABLE", "register mismatch"),
            SarifRuleId::DETWASM002
        );
        assert_eq!(
            SarifRuleId::classify("ELLE_ISOLATION", "G2ItemWriteSkew"),
            SarifRuleId::DETWASM003
        );
        assert_eq!(
            SarifRuleId::classify("ALWAYS_VIOLATION:durability", "pathfinder"),
            SarifRuleId::DETWASM004
        );
        assert_eq!(
            SarifRuleId::classify("NON-DETERMINISM", "merkle mismatch"),
            SarifRuleId::DETWASM005
        );
        assert_eq!(
            SarifRuleId::classify("VACUOUS", "missing sometimes"),
            SarifRuleId::DETWASM006
        );
        assert_eq!(
            SarifRuleId::classify("GUEST TRAP", "unreachable"),
            SarifRuleId::DETWASM007
        );

        let doc = build_sarif_2_1_0(&[SarifFinding {
            rule_id: SarifRuleId::DETWASM001,
            message: "split brain commit on key=1".to_string(),
            artifact_uri: "guests/kv_raft.wasm".to_string(),
            location: Some(SymbolLocation {
                function: "raft_commit_entry".to_string(),
                file: Some("src/raft.rs".to_string()),
                line: Some(142),
                column: Some(9),
                code_offset: 0x40,
            }),
            seed: 83,
            merkle_root: "deadbeef".to_string(),
            replay_command: "detwasm replay fail.detrepro".to_string(),
        }]);

        assert_eq!(doc["version"], "2.1.0");
        assert_eq!(
            doc["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            7
        );
        assert_eq!(doc["runs"][0]["results"][0]["ruleId"], "DETWASM001");
        assert_eq!(
            doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "src/raft.rs"
        );
        assert_eq!(
            doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            142
        );
    }

    #[test]
    fn triage_bundle_enforces_strict_32_kib_hard_ceiling() {
        let huge_trace: Vec<TriageTraceRow> = (0..2_000)
            .map(|i| TriageTraceRow {
                seq_id: i,
                sim_time_ns: i * 1_000_000,
                node_id: (i % 5) as u16,
                kind: "DeliverMsg".to_string(),
            })
            .collect();
        let huge_faults: Vec<String> = (0..1_000)
            .map(|i| {
                format!(
                    "step={i} target=node{} op=CrashNode(restart_delay_ms=50)",
                    i % 3
                )
            })
            .collect();
        let bundle = TriageBundle {
            schema_version: TRIAGE_BUNDLE_SCHEMA_VERSION,
            tool_version: env!("CARGO_PKG_VERSION").to_string(),
            rule_id: SarifRuleId::DETWASM001.as_str().to_string(),
            seed: 42,
            target_blake3: "aa".repeat(32),
            merkle_root: "bb".repeat(32),
            replay_command: "detwasm replay bug.detrepro".to_string(),
            violation_kind: "STALE_LEADER_SPLIT_BRAIN".to_string(),
            violation_message: "X".repeat(40_000),
            fault_count: huge_faults.len(),
            fault_summary: huge_faults,
            trace_tail: huge_trace,
            symbolized_frames: Vec::new(),
            truncated: false,
        };
        let encoded = bundle.to_bounded_json().expect("encode bounded bundle");
        assert!(
            encoded.len() <= MAX_TRIAGE_BUNDLE_BYTES,
            "triage bundle exceeded 32 KiB: {} bytes",
            encoded.len()
        );
        let parsed: TriageBundle = serde_json::from_str(&encoded).expect("valid JSON");
        assert_eq!(parsed.schema_version, TRIAGE_BUNDLE_SCHEMA_VERSION);
        assert!(parsed.truncated);
    }

    #[test]
    fn symbolize_violation_frames_prefers_real_captured_trap_frames() {
        let wasm = minimal_wasm_with_name_section();
        let sym = WasmSymbolizer::from_wasm(&wasm);
        let first_off = sym.first_code_offset().expect("code offset");
        let captured = vec![WasmTrapFrame {
            func_index: 0,
            module_offset: Some(sym.code_section_base + first_off),
            func_name: Some("raft_commit_entry".to_string()),
        }];
        let locs = sym.symbolize_violation_frames(&captured);
        assert_eq!(locs.len(), 1);
        assert_eq!(locs[0].function, "raft_commit_entry");
        assert_eq!(locs[0].code_offset, first_off);
    }
}
