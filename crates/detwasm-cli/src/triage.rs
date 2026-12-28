#![deny(clippy::disallowed_types)]
//! DWARF & Wasm `name` symbolization, SARIF 2.1.0 export, and bounded `<= 32 KiB` TriageBundle.

use std::collections::BTreeMap;
use std::path::Path;

use detwasm_sim::AssertionEntry;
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

fn is_dwarf_tombstone(addr: u64) -> bool {
    addr == 0 || addr == (u32::MAX as u64 - 1) || addr == u32::MAX as u64 || addr == u64::MAX
}

fn is_absolute_source_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    path.starts_with('/')
        || path.starts_with('\\')
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && matches!(bytes[2], b'/' | b'\\'))
}

fn trim_trailing_seps(path: &str) -> &str {
    path.trim_end_matches(['/', '\\'])
}

/// Joins DWARF `comp_dir`, `dir`, and `base` handling both DWARF <=4 (dir_index 0 == comp_dir)
/// and DWARF 5 (include_directories[0] already contains comp_dir) without duplicating prefixes.
fn join_dwarf_path(
    comp_dir: Option<&str>,
    dir: Option<&str>,
    base: &str,
    dwarf_version: u16,
    dir_index: u64,
) -> String {
    if is_absolute_source_path(base) {
        return base.to_string();
    }
    let clean_dir = dir.filter(|d| !d.is_empty());
    let clean_comp = comp_dir.filter(|cd| !cd.is_empty());
    let mut full = String::new();
    match clean_dir {
        Some(d) if is_absolute_source_path(d) || (dwarf_version >= 5 && dir_index == 0) => {
            full.push_str(trim_trailing_seps(d));
            full.push('/');
        }
        Some(d) => {
            if let Some(cd) = clean_comp {
                full.push_str(trim_trailing_seps(cd));
                full.push('/');
            }
            if d != "." {
                full.push_str(trim_trailing_seps(d));
                full.push('/');
            }
        }
        None => {
            if let Some(cd) = clean_comp {
                full.push_str(trim_trailing_seps(cd));
                full.push('/');
            }
        }
    }
    full.push_str(base);
    full
}

#[derive(Debug, Clone)]
struct DwarfLineSpan {
    start: u64,
    end: u64,
    prefix_max_end: u64,
    file: String,
    line: Option<u64>,
    col: Option<u64>,
}

#[derive(Debug, Clone, Default)]
struct ModuleSymInfo {
    debug_sections: BTreeMap<String, Vec<u8>>,
    func_names: BTreeMap<u32, String>,
    code_ranges: Vec<(u64, u64, u32)>,
    imported_func_count: u32,
    /// File offset of this core module's `\0asm` header (0 for standalone modules, >0 inside components).
    module_file_base: u64,
    /// File offset of the code section inside the outer binary (for subtracting from body ranges).
    code_section_file_base: u64,
    /// Core-module-relative code section start/end (matches Wasmtime `FrameInfo::module_offset`).
    code_section_base: u64,
    code_section_end: u64,
    defined_idx: u32,
    dwarf_line_index: std::sync::OnceLock<Vec<DwarfLineSpan>>,
}

impl ModuleSymInfo {
    fn has_dwarf(&self) -> bool {
        self.debug_sections.contains_key(".debug_info")
            && self.debug_sections.contains_key(".debug_line")
    }

    fn symbolize_function(&self, func_index: u32) -> String {
        self.func_names
            .get(&func_index)
            .cloned()
            .unwrap_or_else(|| format!("wasm_func[{func_index}]"))
    }

    fn symbolize_offset(&self, code_offset: u64) -> SymbolLocation {
        let fallback_func = self
            .code_ranges
            .iter()
            .find(|(start, end, _)| code_offset >= *start && code_offset < *end)
            .map(|(_, _, idx)| self.symbolize_function(*idx))
            .unwrap_or_else(|| format!("wasm_pc[0x{code_offset:x}]"));

        if let Some((file, line, column)) = self.lookup_dwarf_line(code_offset) {
            let file = (!file.is_empty() && file != "<unknown>").then_some(file);
            return SymbolLocation {
                function: fallback_func,
                file,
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

    fn build_dwarf_line_index(&self) -> Vec<DwarfLineSpan> {
        let mut spans = Vec::new();
        if !self.has_dwarf() {
            return spans;
        }
        let load_section = |id: SectionId| -> Result<EndianSlice<'_, LittleEndian>, gimli::Error> {
            let bytes = self
                .debug_sections
                .get(id.name())
                .map(|v| v.as_slice())
                .unwrap_or(&[]);
            Ok(EndianSlice::new(bytes, LittleEndian))
        };
        let Ok(dwarf) = Dwarf::load(load_section) else {
            return spans;
        };
        let mut units = dwarf.units();
        while let Ok(Some(header)) = units.next() {
            let Ok(unit) = dwarf.unit(header) else {
                continue;
            };
            let Some(program) = unit.line_program.clone() else {
                continue;
            };
            let mut rows = program.rows();
            let mut prev: Option<(u64, String, Option<u64>, Option<u64>)> = None;
            let mut in_seq = false;
            let mut in_tombstone_seq = false;
            while let Ok(Some((line_header, row))) = rows.next_row() {
                let addr = row.address();
                if !in_seq {
                    in_seq = true;
                    in_tombstone_seq = is_dwarf_tombstone(addr);
                }
                if row.end_sequence() {
                    let was_tombstone = in_tombstone_seq;
                    in_seq = false;
                    in_tombstone_seq = false;
                    if was_tombstone || is_dwarf_tombstone(addr) {
                        prev = None;
                        continue;
                    }
                    if let Some((start, file, line, col)) = prev.take()
                        && addr > start
                    {
                        spans.push(DwarfLineSpan {
                            start,
                            end: addr,
                            prefix_max_end: addr,
                            file,
                            line,
                            col,
                        });
                    }
                    continue;
                }
                if in_tombstone_seq || is_dwarf_tombstone(addr) {
                    continue;
                }
                let dwarf_version = line_header.version();
                let file_name = row
                    .file(line_header)
                    .and_then(|f| {
                        let base = dwarf
                            .attr_string(&unit, f.path_name())
                            .ok()
                            .and_then(|s| s.to_string().ok())?
                            .to_string();
                        let dir = f
                            .directory(line_header)
                            .and_then(|d| dwarf.attr_string(&unit, d).ok())
                            .and_then(|s| s.to_string().ok())
                            .map(|s| s.to_string());
                        let comp_dir = unit
                            .comp_dir
                            .as_ref()
                            .and_then(|s| s.to_string().ok())
                            .map(|s| s.to_string());
                        Some(join_dwarf_path(
                            comp_dir.as_deref(),
                            dir.as_deref(),
                            &base,
                            dwarf_version,
                            f.directory_index(),
                        ))
                    })
                    .unwrap_or_else(|| "<unknown>".to_string());
                let line = row.line().map(|n| n.get());
                let col = match row.column() {
                    gimli::ColumnType::LeftEdge => None,
                    gimli::ColumnType::Column(c) => Some(c.get()),
                };
                if let Some((start, pfile, pline, pcol)) = prev.take()
                    && addr > start
                {
                    spans.push(DwarfLineSpan {
                        start,
                        end: addr,
                        prefix_max_end: addr,
                        file: pfile,
                        line: pline,
                        col: pcol,
                    });
                }
                prev = Some((addr, file_name, line, col));
            }
        }
        spans.sort_by_key(|sp| (sp.start, sp.end));
        let mut max_end = 0u64;
        for sp in &mut spans {
            if sp.end > max_end {
                max_end = sp.end;
            }
            sp.prefix_max_end = max_end;
        }
        spans
    }

    fn lookup_dwarf_line(&self, code_offset: u64) -> Option<(String, Option<u64>, Option<u64>)> {
        let spans = self
            .dwarf_line_index
            .get_or_init(|| self.build_dwarf_line_index());
        if spans.is_empty() {
            return None;
        }
        let idx = spans.partition_point(|sp| sp.start <= code_offset);
        if idx == 0 {
            return None;
        }
        for sp in spans[..idx].iter().rev() {
            if sp.prefix_max_end <= code_offset {
                break;
            }
            if code_offset < sp.end {
                return Some((sp.file.clone(), sp.line, sp.col));
            }
        }
        None
    }
}

/// DWARF and Wasm `name` section symbolizer for core Wasm modules and multi-module WASI components.
#[derive(Debug, Clone, Default)]
pub struct WasmSymbolizer {
    /// Per-core-module symbol tables (1 entry for a core Wasm module, N for a WASI component).
    modules: Vec<ModuleSymInfo>,
    /// Index of the primary core module inside `modules` (prefers DWARF, then most defined functions).
    primary_module: usize,
    /// Starting byte offset of the primary module's Wasm code section.
    code_section_base: u64,
}

impl WasmSymbolizer {
    /// Parses DWARF debug custom sections, Wasm `name` custom section, and function ranges from `wasm_bytes`,
    /// isolating each nested core module inside WASI components so indices and bases never collide.
    pub fn from_wasm(wasm_bytes: &[u8]) -> Self {
        let mut sym = Self::default();
        let mut scope_stack: Vec<Option<usize>> = Vec::new();
        let mut pending_module_base: Option<u64> = None;

        for payload in Parser::new(0).parse_all(wasm_bytes) {
            let Ok(payload) = payload else {
                break;
            };
            match payload {
                Payload::ModuleSection {
                    unchecked_range, ..
                } => {
                    pending_module_base = Some(unchecked_range.start as u64);
                }
                Payload::Version {
                    encoding, range, ..
                } => {
                    if encoding == wasmparser::Encoding::Module {
                        let idx = sym.modules.len();
                        let file_base = pending_module_base.take().unwrap_or(range.start as u64);
                        sym.modules.push(ModuleSymInfo {
                            module_file_base: file_base,
                            ..ModuleSymInfo::default()
                        });
                        scope_stack.push(Some(idx));
                    } else {
                        scope_stack.push(None);
                    }
                }
                Payload::End(_) => {
                    let _ = scope_stack.pop();
                }
                Payload::ImportSection(reader) => {
                    if let Some(Some(mod_idx)) = scope_stack.last().copied() {
                        let m = &mut sym.modules[mod_idx];
                        for imp in reader.into_iter().flatten() {
                            if matches!(imp.ty, wasmparser::TypeRef::Func(_)) {
                                m.imported_func_count = m.imported_func_count.saturating_add(1);
                            }
                        }
                    }
                }
                Payload::CodeSectionStart { range, .. } => {
                    if let Some(Some(mod_idx)) = scope_stack.last().copied() {
                        let m = &mut sym.modules[mod_idx];
                        m.code_section_file_base = range.start as u64;
                        m.code_section_base =
                            (range.start as u64).saturating_sub(m.module_file_base);
                        m.code_section_end = (range.end as u64).saturating_sub(m.module_file_base);
                    }
                }
                Payload::CodeSectionEntry(body) => {
                    if let Some(Some(mod_idx)) = scope_stack.last().copied() {
                        let m = &mut sym.modules[mod_idx];
                        let r = body.range();
                        let rel_start = (r.start as u64).saturating_sub(m.code_section_file_base);
                        let rel_end = (r.end as u64).saturating_sub(m.code_section_file_base);
                        let func_idx = m.imported_func_count.saturating_add(m.defined_idx);
                        m.code_ranges.push((rel_start, rel_end, func_idx));
                        m.defined_idx = m.defined_idx.saturating_add(1);
                    }
                }
                Payload::CustomSection(sec) => {
                    if let Some(Some(mod_idx)) = scope_stack.last().copied() {
                        let m = &mut sym.modules[mod_idx];
                        let name = sec.name();
                        if name.starts_with(".debug_") {
                            m.debug_sections
                                .insert(name.to_string(), sec.data().to_vec());
                        } else if name == "name" {
                            let reader = NameSectionReader::new(wasmparser::BinaryReader::new(
                                sec.data(),
                                sec.data_offset(),
                            ));
                            for entry in reader.into_iter().flatten() {
                                if let Name::Function(funcs) = entry {
                                    for naming in funcs.into_iter().flatten() {
                                        m.func_names.insert(naming.index, naming.name.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        if let Some((best_idx, best)) = sym.modules.iter().enumerate().max_by_key(|(_, m)| {
            (
                u8::from(m.has_dwarf()),
                m.code_ranges.len(),
                m.func_names.len(),
            )
        }) {
            sym.primary_module = best_idx;
            sym.code_section_base = best.code_section_base;
        }
        sym
    }

    fn primary(&self) -> Option<&ModuleSymInfo> {
        self.modules.get(self.primary_module)
    }

    /// Returns `true` if DWARF `.debug_info` and `.debug_line` sections were present in any module.
    pub fn has_dwarf(&self) -> bool {
        self.modules.iter().any(ModuleSymInfo::has_dwarf)
    }

    /// Returns the number of core Wasm modules indexed by this symbolizer (`1` for core modules, `>= 1` for components).
    pub fn module_count(&self) -> usize {
        self.modules.len()
    }

    /// Returns the total number of named functions discovered across Wasm `name` sections.
    pub fn named_function_count(&self) -> usize {
        self.modules.iter().map(|m| m.func_names.len()).sum()
    }

    /// Returns the total number of defined function bodies parsed across Wasm code sections.
    pub fn defined_function_count(&self) -> usize {
        self.modules.iter().map(|m| m.code_ranges.len()).sum()
    }

    /// Returns the starting code-section offset of the primary module's first defined function, if any.
    pub fn first_code_offset(&self) -> Option<u64> {
        self.primary()?
            .code_ranges
            .first()
            .map(|(start, _, _)| *start)
    }

    /// Resolves a Wasm function index in the primary module to its name or `wasm_func[idx]`.
    pub fn symbolize_function(&self, func_index: u32) -> String {
        self.primary()
            .map(|m| m.symbolize_function(func_index))
            .unwrap_or_else(|| format!("wasm_func[{func_index}]"))
    }

    /// Resolves a code-section-relative byte offset in the primary module to a [`SymbolLocation`].
    pub fn symbolize_offset(&self, code_offset: u64) -> SymbolLocation {
        self.primary()
            .map(|m| m.symbolize_offset(code_offset))
            .unwrap_or_else(|| SymbolLocation {
                function: format!("wasm_pc[0x{code_offset:x}]"),
                file: None,
                line: None,
                column: None,
                code_offset,
            })
    }

    /// Resolves a real captured [`WasmTrapFrame`] (module PC, function index, or name) into a
    /// symbolized [`SymbolLocation`] via DWARF `.debug_line` and Wasm `name` metadata.
    pub fn symbolize_trap_frame(&self, frame: &WasmTrapFrame) -> SymbolLocation {
        let apply_frame_name = |mut loc: SymbolLocation| -> SymbolLocation {
            if let Some(ref name) = frame.func_name
                && (loc.function.starts_with("wasm_pc[") || loc.function.starts_with("wasm_func["))
            {
                loc.function = name.clone();
            }
            loc
        };
        if let Some(mod_off) = frame.module_offset {
            // Collect all core modules whose code section covers `mod_off`; in multi-module
            // WASI components, module-relative ranges can overlap so disambiguate via
            // `func_index` + `func_name` before falling back to an unambiguous single match.
            let covering: Vec<&ModuleSymInfo> = self
                .modules
                .iter()
                .filter(|m| mod_off >= m.code_section_base && mod_off < m.code_section_end)
                .collect();
            let chosen = covering
                .iter()
                .copied()
                .find(|m| {
                    let rel_off = mod_off - m.code_section_base;
                    let idx_ok = m
                        .code_ranges
                        .iter()
                        .any(|&(s, e, idx)| idx == frame.func_index && rel_off >= s && rel_off < e);
                    let name_ok = frame.func_name.as_deref().is_none_or(|n| {
                        m.func_names.get(&frame.func_index).map(String::as_str) == Some(n)
                    });
                    idx_ok && name_ok
                })
                .or_else(|| {
                    covering.iter().copied().find(|m| {
                        let rel_off = mod_off - m.code_section_base;
                        m.code_ranges.iter().any(|&(s, e, idx)| {
                            idx == frame.func_index && rel_off >= s && rel_off < e
                        })
                    })
                })
                .or_else(|| {
                    frame.func_name.as_deref().and_then(|n| {
                        covering.iter().copied().find(|m| {
                            m.func_names.get(&frame.func_index).map(String::as_str) == Some(n)
                        })
                    })
                })
                .or_else(|| (covering.len() == 1).then(|| covering[0]));
            if let Some(m) = chosen {
                let rel_off = mod_off - m.code_section_base;
                return apply_frame_name(m.symbolize_offset(rel_off));
            }
            if self.modules.len() == 1
                && let Some(m) = self.primary()
                && mod_off >= m.code_section_base
            {
                let rel_off = mod_off - m.code_section_base;
                return apply_frame_name(m.symbolize_offset(rel_off));
            }
        }
        // Fallback by func_name + func_index across modules (or primary when single-module).
        if let Some(ref fname) = frame.func_name
            && let Some((m, start)) = self.modules.iter().find_map(|m| {
                if m.func_names.get(&frame.func_index).map(String::as_str) == Some(fname.as_str()) {
                    m.code_ranges
                        .iter()
                        .find(|(_, _, idx)| *idx == frame.func_index)
                        .map(|&(s, _, _)| (m, s))
                } else {
                    None
                }
            })
        {
            return apply_frame_name(m.symbolize_offset(start));
        }
        if self.modules.len() == 1
            && let Some(m) = self.primary()
            && let Some(&(start, _, _)) = m
                .code_ranges
                .iter()
                .find(|(_, _, idx)| *idx == frame.func_index)
        {
            let mut loc = m.symbolize_offset(start);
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

    /// Symbolizes captured guest backtrace frames, returning an empty vector when no guest trap or
    /// assertion frames were captured (never misattributing protocol violations to function 0).
    pub fn symbolize_violation_frames(&self, frames: &[WasmTrapFrame]) -> Vec<SymbolLocation> {
        frames
            .iter()
            .map(|f| self.symbolize_trap_frame(f))
            .collect()
    }
}

/// Stable SARIF 2.1.0 rule identifiers (`DETWASM001`–`DETWASM008`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SarifRuleId {
    /// `DETWASM001` — Safety or `always!`/`det_unreachable!` invariant violation.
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
    /// `DETWASM008` — Fair-recovery temporal liveness (`<>[] P`) violation.
    DETWASM008,
}

fn has_ascii_token(haystack_upper: &str, token: &str) -> bool {
    haystack_upper
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| part == token)
}

impl SarifRuleId {
    /// Returns all eight canonical rule IDs in ascending order.
    pub const ALL: [Self; 8] = [
        Self::DETWASM001,
        Self::DETWASM002,
        Self::DETWASM003,
        Self::DETWASM004,
        Self::DETWASM005,
        Self::DETWASM006,
        Self::DETWASM007,
        Self::DETWASM008,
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
            Self::DETWASM008 => "DETWASM008",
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
            Self::DETWASM008 => "LivenessViolation",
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
            Self::DETWASM008 => {
                "Cluster failed to recover liveness within the post-fault healing tail"
            }
        }
    }

    /// Classifies a violation kind/message into the closest canonical SARIF rule ID using
    /// structured kind matching first and token-boundary inspection to avoid substring false positives.
    pub fn classify(kind: &str, message: &str) -> Self {
        let kind_u = kind.trim().to_ascii_uppercase();
        let msg_u = message.to_ascii_uppercase();

        // 1. High-specificity structured `kind` prefixes take priority over free-form message text.
        if kind_u.starts_with("LIVENESS_VIOLATION") || kind_u.starts_with("LIVENESS:") {
            return Self::DETWASM008;
        }
        if kind_u.starts_with("NON-LINEARIZABLE") || kind_u.starts_with("LINEARIZABILITY") {
            return Self::DETWASM002;
        }
        if kind_u.starts_with("ELLE_ISOLATION") {
            return Self::DETWASM003;
        }
        if kind_u.starts_with("NON-DETERMINISM") || kind_u.starts_with("NONDETERMINISM") {
            return Self::DETWASM005;
        }
        if kind_u.starts_with("VACUOUS") {
            return Self::DETWASM006;
        }
        if kind_u.starts_with("GUEST TRAP")
            || kind_u.starts_with("GUEST_TRAP")
            || kind_u.starts_with("CLUSTER DEADLOCK")
            || kind_u.starts_with("CLUSTER_DEADLOCK")
            || kind_u.starts_with("NON_ZERO_EXIT")
        {
            return Self::DETWASM007;
        }
        if kind_u.starts_with("STALE_LEADER_SPLIT_BRAIN")
            || kind_u.starts_with("SAME_TERM_SPLIT_BRAIN")
            || kind_u.starts_with("UNREACHABLE_HIT")
        {
            return Self::DETWASM001;
        }
        if kind_u.starts_with("ALWAYS_VIOLATION") {
            if kind_u.contains("DURABILITY")
                || kind_u.contains("CRASH_CONSISTENCY")
                || has_ascii_token(&msg_u, "PATHFINDER")
                || has_ascii_token(&msg_u, "DURABILITY")
            {
                return Self::DETWASM004;
            }
            return Self::DETWASM001;
        }

        // 2. Fallback token-boundary classification for unstructured or combined messages.
        let combined = format!("{kind_u} {msg_u}");
        if combined.contains("LIVENESS_VIOLATION") {
            Self::DETWASM008
        } else if combined.contains("NON-LINEARIZABLE")
            || has_ascii_token(&combined, "LINEARIZABILITY")
        {
            Self::DETWASM002
        } else if combined.contains("ELLE_ISOLATION")
            || combined.contains("WRITE_SKEW")
            || combined.contains("WRITESKEW")
            || combined.contains("G-SINGLE")
            || combined.contains("G-NONADJACENT")
            || has_ascii_token(&combined, "G0")
            || has_ascii_token(&combined, "G1A")
            || has_ascii_token(&combined, "G1B")
            || has_ascii_token(&combined, "G1C")
            || has_ascii_token(&combined, "G2")
            || has_ascii_token(&combined, "GSI")
            || has_ascii_token(&combined, "GSIA")
            || has_ascii_token(&combined, "GSIB")
        {
            Self::DETWASM003
        } else if has_ascii_token(&combined, "DURABILITY")
            || has_ascii_token(&combined, "PATHFINDER")
            || combined.contains("CRASH_CONSISTENCY")
            || has_ascii_token(&combined, "PHANTOM")
        {
            Self::DETWASM004
        } else if combined.contains("NON-DETERMINISM")
            || has_ascii_token(&combined, "NONDETERMINISM")
        {
            Self::DETWASM005
        } else if has_ascii_token(&combined, "VACUOUS")
            || combined.contains("MISSING SOMETIMES")
            || combined.contains("SOMETIMES_MISSING")
        {
            Self::DETWASM006
        } else if has_ascii_token(&combined, "TRAP")
            || has_ascii_token(&combined, "DEADLOCK")
            || combined.split("EXITED WITH CODE").skip(1).any(|tail| {
                let code = tail.trim_start_matches([':', '=', ' ']);
                let num = code
                    .split(|c: char| !c.is_ascii_digit() && c != '-')
                    .next()
                    .unwrap_or("");
                !num.is_empty() && num != "0"
            })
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
    /// Rule identifier (`DETWASM001`–`DETWASM008`).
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

/// Normalizes and RFC 3986 percent-encodes a file path for SARIF `artifactLocation.uri`,
/// formatting POSIX absolute paths as `file:///...` and Windows drive paths as `file:///C:/...`.
fn normalize_sarif_artifact_uri(raw: &str) -> String {
    if raw.starts_with("file://") {
        return raw.to_string();
    }
    let slashed = raw.replace('\\', "/");
    let bytes = slashed.as_bytes();
    let is_win_drive = bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'/');
    let trimmed = if is_win_drive {
        slashed.as_str()
    } else {
        slashed.strip_prefix("./").unwrap_or(&slashed)
    };
    let mut encoded = String::with_capacity(trimmed.len() + 8);
    for (idx, &b) in trimmed.as_bytes().iter().enumerate() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/')
            || (is_win_drive && idx == 1 && b == b':')
        {
            encoded.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(encoded, "%{b:02X}");
        }
    }
    if is_win_drive {
        format!("file:///{encoded}")
    } else if encoded.starts_with('/') {
        format!("file://{encoded}")
    } else {
        encoded
    }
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

    let normalize_sarif_uri = normalize_sarif_artifact_uri;

    let results: Vec<serde_json::Value> = findings
        .iter()
        .map(|f| {
            let rule_index = SarifRuleId::ALL
                .iter()
                .position(|r| *r == f.rule_id)
                .unwrap_or(0);
            let source_file = f
                .location
                .as_ref()
                .and_then(|l| l.file.as_deref())
                .filter(|p| !p.is_empty() && *p != "<unknown>");
            let has_source = source_file.is_some();
            let raw_uri = source_file.unwrap_or(&f.artifact_uri);
            let uri = normalize_sarif_uri(raw_uri);
            let mut phys = serde_json::json!({
                "artifactLocation": { "uri": uri }
            });
            if has_source && let Some(loc) = &f.location {
                let mut region = serde_json::json!({ "startLine": loc.line.unwrap_or(1) });
                if let Some(col) = loc.column
                    && col > 1
                {
                    region["startColumn"] = serde_json::json!(col);
                }
                phys["region"] = region;
            }
            let fp_input = format!(
                "{}|{}|{}",
                f.rule_id.as_str(),
                uri,
                f.location
                    .as_ref()
                    .map(|l| l.function.as_str())
                    .unwrap_or_default()
            );
            let fp_hex = blake3::hash(fp_input.as_bytes()).to_hex().to_string();
            let mut props = serde_json::json!({
                "seed": f.seed,
                "merkleRoot": f.merkle_root,
                "replayCommand": f.replay_command,
            });
            if let Some(sym) = f.location.as_ref().map(|l| l.display_short()) {
                props["symbol"] = serde_json::json!(sym);
            }
            serde_json::json!({
                "ruleId": f.rule_id.as_str(),
                "ruleIndex": rule_index,
                "level": "error",
                "message": { "text": f.message },
                "partialFingerprints": {
                    "primaryLocationLineHash": &fp_hex[..32]
                },
                "locations": [{
                    "physicalLocation": phys
                }],
                "properties": props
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
            "invocations": [{
                "executionSuccessful": true
            }],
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
    /// Canonical SARIF rule identifier (`DETWASM001`–`DETWASM008`).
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
    /// Optional 5-state Antithesis assertion matrix rows observed on this run.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assertion_matrix: Vec<AssertionEntry>,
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

        // Next trim assertion matrix rows.
        while json.len() > MAX_TRIAGE_BUNDLE_BYTES && !bounded.assertion_matrix.is_empty() {
            let keep = bounded.assertion_matrix.len() / 2;
            bounded.assertion_matrix.truncate(keep);
            json = encode(&bounded, false)?;
        }

        // Finally iteratively halve the longest remaining string field until strictly `<= 32 KiB`,
        // handling arbitrarily large `violation_kind`, `replay_command`, or JSON-escaped characters.
        while json.len() > MAX_TRIAGE_BUNDLE_BYTES {
            let fields: [&mut String; 7] = [
                &mut bounded.violation_message,
                &mut bounded.replay_command,
                &mut bounded.violation_kind,
                &mut bounded.merkle_root,
                &mut bounded.target_blake3,
                &mut bounded.rule_id,
                &mut bounded.tool_version,
            ];
            let Some(longest) = fields
                .into_iter()
                .filter(|s| !s.is_empty())
                .max_by_key(|s| s.len())
            else {
                break;
            };
            let target_len = longest.len() / 2;
            let cut = longest.floor_char_boundary(target_len);
            longest.truncate(cut);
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
    fn sarif_2_1_0_contains_all_eight_rules_and_finding_metadata() {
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
        assert_eq!(
            SarifRuleId::classify(
                "LIVENESS_VIOLATION",
                "healthy_elapsed=2500ms > bound=2000ms"
            ),
            SarifRuleId::DETWASM008
        );
        // Substring false-positive immunity: "bootstrap", "msg1", "g0_key", "sometimes" inside a
        // split-brain violation must NEVER be misclassified as isolation/trap/vacuous.
        assert_eq!(
            SarifRuleId::classify(
                "STALE_LEADER_SPLIT_BRAIN",
                "bootstrap node msg1 wrote g0_key and sometimes diverged"
            ),
            SarifRuleId::DETWASM001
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
            8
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
            assertion_matrix: Vec::new(),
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

        // Adversarial JSON-escaping + huge violation_kind / replay_command must also stay <= 32 KiB.
        let huge_assertions: Vec<AssertionEntry> = (0..1000)
            .map(|i| AssertionEntry {
                id: format!("prop_{i:04}_{}", "z".repeat(40)),
                status: detwasm_sim::AssertionStatus::AlwaysFailed,
                pass_count: i,
                fail_count: 1,
            })
            .collect();
        let adversarial = TriageBundle {
            violation_kind: "\u{0000}".repeat(20_000),
            replay_command: "\"".repeat(20_000),
            violation_message: "\\".repeat(20_000),
            assertion_matrix: huge_assertions,
            ..bundle
        };
        let adv_json = adversarial
            .to_bounded_json()
            .expect("encode adversarial bounded bundle");
        assert!(
            adv_json.len() <= MAX_TRIAGE_BUNDLE_BYTES,
            "adversarial triage bundle exceeded 32 KiB: {} bytes",
            adv_json.len()
        );
        let _: TriageBundle = serde_json::from_str(&adv_json).expect("adversarial valid JSON");
    }

    #[test]
    fn symbolize_violation_frames_prefers_real_captured_trap_frames_and_returns_empty_when_absent()
    {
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

        // Empty frames (e.g. non-trap protocol violation) must NOT be misattributed to func 0.
        assert!(sym.symbolize_violation_frames(&[]).is_empty());
    }

    #[test]
    fn wasm_symbolizer_isolates_nested_core_modules_inside_wasi_component() {
        let mod_a = minimal_wasm_with_name_section();
        // Build a minimal valid Wasm component wrapping two nested core modules (`section id = 1`).
        let mut comp = vec![
            0x00, 0x61, 0x73, 0x6d, // magic
            0x0d, 0x00, 0x01, 0x00, // component version 13, layer 1
        ];
        for m in [&mod_a, &mod_a] {
            comp.push(0x01); // component core-module section
            encode_leb_u32(m.len() as u32, &mut comp);
            comp.extend_from_slice(m);
        }
        let sym = WasmSymbolizer::from_wasm(&comp);
        assert_eq!(sym.module_count(), 2);
        assert_eq!(sym.defined_function_count(), 2);
        assert_eq!(sym.named_function_count(), 2);
        // Each module retains its own isolated func index 0 (not shifted to 1 by the sibling module).
        assert_eq!(sym.symbolize_function(0), "raft_commit_entry");
    }

    #[test]
    fn component_code_section_base_is_core_module_relative() {
        let mod_a = minimal_wasm_with_name_section();
        let core_sym = WasmSymbolizer::from_wasm(&mod_a);
        let core_base = core_sym.code_section_base;
        let first_off = core_sym.first_code_offset().expect("core code offset");

        let mut comp = vec![0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];
        for m in [&mod_a, &mod_a] {
            comp.push(0x01);
            encode_leb_u32(m.len() as u32, &mut comp);
            comp.extend_from_slice(m);
        }
        let comp_sym = WasmSymbolizer::from_wasm(&comp);
        assert_eq!(
            comp_sym.code_section_base, core_base,
            "component primary code_section_base must be relative to nested core module"
        );
        let loc = comp_sym.symbolize_trap_frame(&WasmTrapFrame {
            func_index: 0,
            module_offset: Some(core_base + first_off),
            func_name: None,
        });
        assert_eq!(loc.function, "raft_commit_entry");
        assert_eq!(loc.code_offset, first_off);
    }

    #[test]
    fn dwarf_4_and_5_path_join_and_tombstone_filtering_work() {
        // DWARF 4: dir_index 0 yields dir=None -> must still prepend comp_dir.
        assert_eq!(
            join_dwarf_path(Some("/repo"), None, "src/lib.rs", 4, 0),
            "/repo/src/lib.rs"
        );
        // DWARF 4: relative dir -> comp_dir + dir + base.
        assert_eq!(
            join_dwarf_path(Some("/repo/"), Some("src/"), "lib.rs", 4, 1),
            "/repo/src/lib.rs"
        );
        // DWARF 5: dir_index 0 already equals comp_dir -> must NOT duplicate comp_dir.
        assert_eq!(
            join_dwarf_path(Some("rel_repo"), Some("rel_repo"), "lib.rs", 5, 0),
            "rel_repo/lib.rs"
        );
        // Absolute base path must never be prefixed.
        assert_eq!(
            join_dwarf_path(Some("/repo"), Some("src"), "/abs/main.rs", 5, 1),
            "/abs/main.rs"
        );
        assert_eq!(
            join_dwarf_path(Some("C:\\repo"), Some("src"), "C:\\abs\\main.rs", 4, 1),
            "C:\\abs\\main.rs"
        );

        // Synthetic DWARF v4 unit with a tombstone sequence at addr=0 (covering 0..0x20)
        // followed by a live sequence at addr=0x10..0x20 (file "live.rs", line 77).
        let debug_abbrev = vec![
            1,    // abbrev code 1
            0x11, // DW_TAG_compile_unit
            0,    // DW_CHILDREN_no
            0x10, 0x17, // DW_AT_stmt_list, DW_FORM_sec_offset
            0x1b, 0x08, // DW_AT_comp_dir, DW_FORM_string
            0, 0, // end attributes
            0, // end abbrev table
        ];
        let mut debug_info_body = Vec::new();
        debug_info_body.extend_from_slice(&4u16.to_le_bytes()); // DWARF v4
        debug_info_body.extend_from_slice(&0u32.to_le_bytes()); // abbrev_offset = 0
        debug_info_body.push(4); // address_size = 4
        debug_info_body.push(1); // abbrev code 1
        debug_info_body.extend_from_slice(&0u32.to_le_bytes()); // stmt_list = 0
        debug_info_body.extend_from_slice(b"/workspace\0"); // comp_dir
        let mut debug_info = (debug_info_body.len() as u32).to_le_bytes().to_vec();
        debug_info.extend_from_slice(&debug_info_body);

        let mut line_hdr = vec![
            1,    // min_inst_len
            1,    // max_ops_per_inst
            1,    // default_is_stmt
            0xfb, // line_base = -5
            14,   // line_range
            13,   // opcode_base
        ];
        line_hdr.extend_from_slice(&[0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1]); // std opcode lengths
        line_hdr.push(0); // empty include_directories
        // file 1: dead.rs (dir_index=0)
        line_hdr.extend_from_slice(b"dead.rs\0");
        line_hdr.extend_from_slice(&[0, 0, 0]);
        // file 2: live.rs (dir_index=0)
        line_hdr.extend_from_slice(b"live.rs\0");
        line_hdr.extend_from_slice(&[0, 0, 0]);
        line_hdr.push(0); // end file_names

        let mut line_prog = Vec::new();
        // Sequence 1 (TOMBSTONE at addr 0): sets file=1 (dead.rs), line=10, advances to 0x10 and 0x20.
        line_prog.extend_from_slice(&[0, 5, 2, 0, 0, 0, 0]); // DW_LNE_set_address(0)
        line_prog.extend_from_slice(&[3, 9]); // DW_LNS_advance_line(+9 => line 10)
        line_prog.push(1); // DW_LNS_copy (addr=0, line=10)
        line_prog.extend_from_slice(&[2, 0x10]); // DW_LNS_advance_pc(0x10)
        line_prog.push(1); // DW_LNS_copy (addr=0x10, dead.rs:10)
        line_prog.extend_from_slice(&[2, 0x10]); // DW_LNS_advance_pc(0x10 => 0x20)
        line_prog.extend_from_slice(&[0, 1, 1]); // DW_LNE_end_sequence
        // Sequence 2 (LIVE at addr 0x10..0x20): file=2 (live.rs), line=77.
        line_prog.extend_from_slice(&[0, 5, 2, 0x10, 0, 0, 0]); // DW_LNE_set_address(0x10)
        line_prog.extend_from_slice(&[4, 2]); // DW_LNS_set_file(2)
        line_prog.extend_from_slice(&[3, 0xcc, 0x00]); // DW_LNS_advance_line(+76 => line 77, SLEB128)
        line_prog.push(1); // DW_LNS_copy (addr=0x10, live.rs:77)
        line_prog.extend_from_slice(&[2, 0x10]); // DW_LNS_advance_pc(0x10 => 0x20)
        line_prog.extend_from_slice(&[0, 1, 1]); // DW_LNE_end_sequence

        let mut line_body = Vec::new();
        line_body.extend_from_slice(&4u16.to_le_bytes()); // DWARF v4
        line_body.extend_from_slice(&(line_hdr.len() as u32).to_le_bytes());
        line_body.extend_from_slice(&line_hdr);
        line_body.extend_from_slice(&line_prog);
        let mut debug_line = (line_body.len() as u32).to_le_bytes().to_vec();
        debug_line.extend_from_slice(&line_body);

        let mut m = ModuleSymInfo::default();
        m.debug_sections
            .insert(".debug_abbrev".to_string(), debug_abbrev);
        m.debug_sections
            .insert(".debug_info".to_string(), debug_info);
        m.debug_sections
            .insert(".debug_line".to_string(), debug_line);

        assert_eq!(
            m.lookup_dwarf_line(0x04),
            None,
            "tombstone sequence must be ignored"
        );
        let resolved = m
            .lookup_dwarf_line(0x14)
            .expect("live sequence must resolve");
        assert_eq!(resolved.0, "/workspace/live.rs");
        assert_eq!(resolved.1, Some(77));
    }

    #[test]
    fn sarif_uri_normalizes_windows_drives_and_percent_encodes() {
        assert_eq!(
            normalize_sarif_artifact_uri("C:\\Users\\Alice Smith\\100%#1\\main.rs"),
            "file:///C:/Users/Alice%20Smith/100%25%231/main.rs"
        );
        assert_eq!(
            normalize_sarif_artifact_uri("/home/dev/my app [1]?.wasm"),
            "file:///home/dev/my%20app%20%5B1%5D%3F.wasm"
        );
        assert_eq!(
            normalize_sarif_artifact_uri("./guests/kv_raft.wasm"),
            "guests/kv_raft.wasm"
        );
    }

    #[test]
    fn sarif_unknown_dwarf_file_falls_back_to_wasm_artifact_uri() {
        let finding = SarifFinding {
            rule_id: SarifRuleId::DETWASM001,
            message: "invariant failed".to_string(),
            artifact_uri: "./guests/kv_raft.wasm".to_string(),
            location: Some(SymbolLocation {
                function: "step".to_string(),
                file: Some("<unknown>".to_string()),
                line: Some(12),
                column: None,
                code_offset: 0x10,
            }),
            seed: 42,
            merkle_root: "abcd".to_string(),
            replay_command: "detwasm run guests/kv_raft.wasm --seed 42".to_string(),
        };
        let sarif = build_sarif_2_1_0(&[finding]);
        let phys = &sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
        assert_eq!(phys["artifactLocation"]["uri"], "guests/kv_raft.wasm");
        assert!(phys.get("region").is_none());
    }

    #[test]
    fn symbolize_trap_frame_disambiguates_overlapping_multi_module_ranges() {
        let mut m0_names = BTreeMap::new();
        m0_names.insert(0u32, "mod0_fn".to_string());
        let mut m1_names = BTreeMap::new();
        m1_names.insert(1u32, "mod1_target".to_string());
        let sym = WasmSymbolizer {
            modules: vec![
                ModuleSymInfo {
                    debug_sections: BTreeMap::new(),
                    func_names: m0_names,
                    code_ranges: vec![(0, 0x80, 0)],
                    imported_func_count: 0,
                    module_file_base: 0,
                    code_section_file_base: 0x100,
                    code_section_base: 0x100,
                    code_section_end: 0x200,
                    defined_idx: 1,
                    dwarf_line_index: std::sync::OnceLock::new(),
                },
                ModuleSymInfo {
                    debug_sections: BTreeMap::new(),
                    func_names: m1_names,
                    code_ranges: vec![(0, 0x80, 1)],
                    imported_func_count: 0,
                    module_file_base: 0x400,
                    code_section_file_base: 0x500,
                    code_section_base: 0x100,
                    code_section_end: 0x200,
                    defined_idx: 1,
                    dwarf_line_index: std::sync::OnceLock::new(),
                },
            ],
            primary_module: 0,
            code_section_base: 0x100,
        };
        let frame = WasmTrapFrame {
            func_index: 1,
            module_offset: Some(0x110),
            func_name: Some("mod1_target".to_string()),
        };
        let loc = sym.symbolize_trap_frame(&frame);
        assert_eq!(loc.function, "mod1_target");
        assert_eq!(loc.code_offset, 0x10);
    }
}
