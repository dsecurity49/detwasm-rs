#![deny(clippy::disallowed_types)]
//! Load-time WebAssembly bytecode instrumentation for bit-exact state snapshotting.
//!
//! Core Wasm modules compiled from Rust/C/C++ keep mutable globals such as `__stack_pointer`
//! and indirect call tables private by default. [`crate::instrument::export_mutable_globals`]
//! rewrites only the module's export section so `detwasm-runtime` can inspect and restore every
//! mutable global, table, and `funcref` slot without touching guest code or altering instruction
//! fuel counts.

use std::collections::BTreeSet;

use detwasm_types::DetError;
use wasm_encoder::{ExportKind, ExportSection, Module, RawSection};
use wasmparser::{ExternalKind, Parser, Payload};

/// Prefix for synthesized exports of private mutable globals (e.g. `__stack_pointer`).
pub const DETWASM_GLOBAL_EXPORT_PREFIX: &str = "__detwasm_g";

/// Prefix for synthesized exports of private indirect-call / reference tables.
pub const DETWASM_TABLE_EXPORT_PREFIX: &str = "__detwasm_t";

/// Prefix for synthesized exports of module functions when a module defines tables,
/// allowing `detwasm-runtime` to map `funcref` table slots to canonical Wasm function indices.
pub const DETWASM_FUNC_EXPORT_PREFIX: &str = "__detwasm_f";

/// Load-time Wasm bytecode instrumentation pass.
///
/// Ensures every mutable global (including compiler-private `__stack_pointer` and allocator
/// globals) and every private table has an export so `detwasm-snap` can capture and restore
/// all guest state bit-for-bit. When the module contains tables, all functions are also
/// exported by index (`__detwasm_f{i}`) for deterministic `funcref` slot snapshotting.
///
/// Rejects WebAssembly Component binaries (`Encoding::Component`) with [`DetError::Instrument`].
pub fn export_mutable_globals(wasm_bytes: &[u8]) -> Result<Vec<u8>, DetError> {
    let mut num_imported_globals: u32 = 0;
    let mut num_imported_tables: u32 = 0;
    let mut num_imported_funcs: u32 = 0;
    let mut num_defined_funcs: u32 = 0;
    let mut mutable_global_indices: Vec<u32> = Vec::new();
    let mut table_indices: Vec<u32> = Vec::new();
    let mut already_exported_globals: BTreeSet<u32> = BTreeSet::new();
    let mut already_exported_tables: BTreeSet<u32> = BTreeSet::new();
    let mut existing_export_names: BTreeSet<String> = BTreeSet::new();
    let mut existing_exports: Vec<(String, ExportKind, u32)> = Vec::new();
    let mut raw_sections: Vec<(u8, &[u8])> = Vec::new();
    let mut has_export_section = false;

    for payload in Parser::new(0).parse_all(wasm_bytes) {
        let payload = payload.map_err(|e| DetError::Instrument(format!("wasmparser: {e}")))?;
        match payload {
            Payload::Version { encoding, .. } => {
                if encoding != wasmparser::Encoding::Module {
                    return Err(DetError::Instrument(
                        "Wasm Component binaries cannot be instrumented as Core Modules".into(),
                    ));
                }
            }
            Payload::End(_) => {}
            Payload::ImportSection(reader) => {
                let range = reader.range();
                for imp in reader.into_imports() {
                    let imp = imp.map_err(|e| DetError::Instrument(e.to_string()))?;
                    match imp.ty {
                        wasmparser::TypeRef::Global(g) => {
                            if g.mutable {
                                mutable_global_indices.push(num_imported_globals);
                            }
                            num_imported_globals += 1;
                        }
                        wasmparser::TypeRef::Table(_) => {
                            table_indices.push(num_imported_tables);
                            num_imported_tables += 1;
                        }
                        wasmparser::TypeRef::Func(_) => num_imported_funcs += 1,
                        _ => {}
                    }
                }
                raw_sections.push((
                    wasm_encoder::SectionId::Import as u8,
                    &wasm_bytes[range.start as usize..range.end as usize],
                ));
            }
            Payload::FunctionSection(reader) => {
                let range = reader.range();
                num_defined_funcs = reader.count();
                raw_sections.push((
                    wasm_encoder::SectionId::Function as u8,
                    &wasm_bytes[range.start as usize..range.end as usize],
                ));
            }
            Payload::TableSection(reader) => {
                let range = reader.range();
                for (i, tbl) in reader.into_iter().enumerate() {
                    let _ = tbl.map_err(|e| DetError::Instrument(e.to_string()))?;
                    table_indices.push(num_imported_tables + i as u32);
                }
                raw_sections.push((
                    wasm_encoder::SectionId::Table as u8,
                    &wasm_bytes[range.start as usize..range.end as usize],
                ));
            }
            Payload::GlobalSection(reader) => {
                let range = reader.range();
                for (i, glob) in reader.into_iter().enumerate() {
                    let glob = glob.map_err(|e| DetError::Instrument(e.to_string()))?;
                    if glob.ty.mutable {
                        mutable_global_indices.push(num_imported_globals + i as u32);
                    }
                }
                raw_sections.push((
                    wasm_encoder::SectionId::Global as u8,
                    &wasm_bytes[range.start as usize..range.end as usize],
                ));
            }
            Payload::ExportSection(reader) => {
                has_export_section = true;
                for exp in reader {
                    let exp = exp.map_err(|e| DetError::Instrument(e.to_string()))?;
                    let kind = match exp.kind {
                        ExternalKind::Func | ExternalKind::FuncExact => ExportKind::Func,
                        ExternalKind::Table => {
                            already_exported_tables.insert(exp.index);
                            ExportKind::Table
                        }
                        ExternalKind::Memory => ExportKind::Memory,
                        ExternalKind::Global => {
                            already_exported_globals.insert(exp.index);
                            ExportKind::Global
                        }
                        ExternalKind::Tag => ExportKind::Tag,
                    };
                    existing_export_names.insert(exp.name.to_string());
                    existing_exports.push((exp.name.to_string(), kind, exp.index));
                }
                raw_sections.push((wasm_encoder::SectionId::Export as u8, &[]));
            }
            other => {
                if let Some((id, range)) = other.as_section() {
                    raw_sections.push((id, &wasm_bytes[range.start as usize..range.end as usize]));
                }
            }
        }
    }

    let has_any_tables = !table_indices.is_empty() || num_imported_tables > 0;
    // Reject reserved `__detwasm_g<N>`/`__detwasm_t<N>` export collisions instead of silently skipping snapshotting.
    for (name, kind, idx) in &existing_exports {
        if let Some(rest) = name.strip_prefix(DETWASM_GLOBAL_EXPORT_PREFIX)
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
            && (rest.len() == 1 || !rest.starts_with('0'))
            && let Ok(parsed) = rest.parse::<u32>()
            && (*kind != ExportKind::Global || *idx != parsed)
        {
            return Err(DetError::Instrument(format!(
                "reserved export name `{name}` collides with {kind:?} index {idx}"
            )));
        }
        if let Some(rest) = name.strip_prefix(DETWASM_TABLE_EXPORT_PREFIX)
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
            && (rest.len() == 1 || !rest.starts_with('0'))
            && let Ok(parsed) = rest.parse::<u32>()
            && (*kind != ExportKind::Table || *idx != parsed)
        {
            return Err(DetError::Instrument(format!(
                "reserved export name `{name}` collides with {kind:?} index {idx}"
            )));
        }
        if has_any_tables
            && let Some(rest) = name.strip_prefix(DETWASM_FUNC_EXPORT_PREFIX)
            && !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
            && (rest.len() == 1 || !rest.starts_with('0'))
            && let Ok(parsed) = rest.parse::<u32>()
            && (*kind != ExportKind::Func || *idx != parsed)
        {
            return Err(DetError::Instrument(format!(
                "reserved export name `{name}` collides with {kind:?} index {idx}"
            )));
        }
    }

    let missing_globals: Vec<u32> = mutable_global_indices
        .into_iter()
        .filter(|idx| {
            !already_exported_globals.contains(idx)
                && !existing_export_names.contains(&format!("{DETWASM_GLOBAL_EXPORT_PREFIX}{idx}"))
        })
        .collect();
    let missing_tables: Vec<u32> = table_indices
        .into_iter()
        .filter(|idx| {
            !already_exported_tables.contains(idx)
                && !existing_export_names.contains(&format!("{DETWASM_TABLE_EXPORT_PREFIX}{idx}"))
        })
        .collect();
    let total_funcs = num_imported_funcs + num_defined_funcs;
    let extra_funcs: Vec<u32> = if has_any_tables {
        (0..total_funcs)
            .filter(|f_idx| {
                !existing_export_names.contains(&format!("{DETWASM_FUNC_EXPORT_PREFIX}{f_idx}"))
            })
            .collect()
    } else {
        Vec::new()
    };

    // Fast path: return original bytes untouched when nothing needs synthesizing.
    if missing_globals.is_empty() && missing_tables.is_empty() && extra_funcs.is_empty() {
        return Ok(wasm_bytes.to_vec());
    }

    let mut out = Module::new();
    let mut emitted_exports = false;

    let build_export_section = || {
        let mut exports = ExportSection::new();
        for (name, kind, idx) in &existing_exports {
            exports.export(name, *kind, *idx);
        }
        for &g_idx in &missing_globals {
            exports.export(
                &format!("{DETWASM_GLOBAL_EXPORT_PREFIX}{g_idx}"),
                ExportKind::Global,
                g_idx,
            );
        }
        for &t_idx in &missing_tables {
            exports.export(
                &format!("{DETWASM_TABLE_EXPORT_PREFIX}{t_idx}"),
                ExportKind::Table,
                t_idx,
            );
        }
        for &f_idx in &extra_funcs {
            exports.export(
                &format!("{DETWASM_FUNC_EXPORT_PREFIX}{f_idx}"),
                ExportKind::Func,
                f_idx,
            );
        }
        exports
    };

    // Preserve Wasm section ordering: Export (id 7) must appear before Start..DataCount (ids 8..=12),
    // while keeping Tag (id 13, exception handling) before Export when present.
    for (id, data) in raw_sections {
        if id == wasm_encoder::SectionId::Export as u8 {
            out.section(&build_export_section());
            emitted_exports = true;
        } else {
            if !has_export_section && !emitted_exports && matches!(id, 8..=12) {
                out.section(&build_export_section());
                emitted_exports = true;
            }
            out.section(&RawSection { id, data });
        }
    }

    if !emitted_exports {
        out.section(&build_export_section());
    }

    Ok(out.finish())
}

/// Name of the synthesized host import used by [`instrument_edge_coverage`] for AFL++ edge probes.
pub const DETWASM_COV_HIT_IMPORT: &str = "__detwasm_cov_hit";
/// Name of the synthesized host import used by [`instrument_edge_coverage`] for 32-bit CmpLog probes.
pub const DETWASM_CMP_I32_IMPORT: &str = "__detwasm_cmp_i32";
/// Name of the synthesized host import used by [`instrument_edge_coverage`] for 64-bit CmpLog probes.
pub const DETWASM_CMP_I64_IMPORT: &str = "__detwasm_cmp_i64";

/// Synthetic WIT interface name injected into instrumented WASI P2/P3 components.
///
/// Using a dedicated versioned package name (instead of `"env"`) avoids colliding with
/// WASI P3's existing `"env"` core imports (e.g. TLS / stack-pointer helpers).
pub const DETWASM_COV_HOOKS_INTERFACE: &str = "detwasm:cov/hooks@0.1.0";
/// WIT function name for edge-coverage hits inside [`DETWASM_COV_HOOKS_INTERFACE`].
pub const DETWASM_COMPONENT_COV_HIT: &str = "cov-hit";
/// WIT function name for 32-bit CmpLog probes inside [`DETWASM_COV_HOOKS_INTERFACE`].
pub const DETWASM_COMPONENT_CMP_I32: &str = "cmp-i32";
/// WIT function name for 64-bit CmpLog probes inside [`DETWASM_COV_HOOKS_INTERFACE`].
pub const DETWASM_COMPONENT_CMP_I64: &str = "cmp-i64";
/// Bit flag OR'd into `cur_loc` by `BrTable` coverage probes so the host refunds all 10 injected instructions.
pub const COV_BR_TABLE_FLAG: u32 = 0x8000_0000;

/// Default maximum number of CmpLog comparison sites injected per module (bounds hot-loop overhead).
pub const MAX_CMPLOG_SITES: u32 = 256;

/// Maps instrumented Wasm function indices and module byte offsets back to the original
/// uninstrumented Wasm module coordinates so DWARF `.debug_line` and `name` symbolization
/// remain exact under both `export_mutable_globals` and coverage/CmpLog bytecode rewriting.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstrumentationMap {
    /// Number of imported functions in the original uninstrumented module.
    pub orig_imported_funcs: u32,
    /// Number of host imports injected before defined functions (`0` or `3`).
    pub injected_imports: u32,
    /// Byte offset of the Code section start in the original uninstrumented module.
    pub orig_code_section_base: u64,
    /// Byte offset of the Code section start in the instrumented module.
    pub instr_code_section_base: u64,
    /// Per-defined-function sorted table of `(instrumented_module_offset, original_module_offset)`.
    /// Empty when only export-section rewriting ran (constant section-base shift).
    pub func_offset_maps: Vec<Vec<(u64, u64)>>,
    /// Original `func_index -> name` table from the uninstrumented `name` custom section,
    /// preventing +3 function-index shift corruption in trap backtrace symbolization.
    pub orig_func_names: std::collections::BTreeMap<u32, String>,
}

impl InstrumentationMap {
    /// Remaps an instrumented [`detwasm_types::WasmTrapFrame`] back to original uninstrumented coordinates.
    pub fn remap_frame(&self, frame: &mut detwasm_types::WasmTrapFrame) {
        if self.injected_imports > 0
            && frame.func_index >= self.orig_imported_funcs
            && frame.func_index
                < self
                    .orig_imported_funcs
                    .saturating_add(self.injected_imports)
        {
            let injected_slot = frame.func_index - self.orig_imported_funcs;
            frame.func_name = Some(
                match injected_slot {
                    0 => DETWASM_COV_HIT_IMPORT,
                    1 => DETWASM_CMP_I32_IMPORT,
                    2 => DETWASM_CMP_I64_IMPORT,
                    _ => DETWASM_COV_HIT_IMPORT,
                }
                .to_string(),
            );
            return;
        }
        let orig_func_index = if frame.func_index
            >= self
                .orig_imported_funcs
                .saturating_add(self.injected_imports)
        {
            frame.func_index - self.injected_imports
        } else {
            frame.func_index
        };
        frame.func_index = orig_func_index;
        if self.injected_imports > 0 {
            frame.func_name = self.orig_func_names.get(&orig_func_index).cloned();
        } else if frame.func_name.is_none()
            && let Some(name) = self.orig_func_names.get(&orig_func_index)
        {
            frame.func_name = Some(name.clone());
        }

        if let Some(instr_off) = frame.module_offset {
            if !self.func_offset_maps.is_empty() {
                if let Some(def_idx) = orig_func_index.checked_sub(self.orig_imported_funcs)
                    && let Some(pairs) = self.func_offset_maps.get(def_idx as usize)
                    && !pairs.is_empty()
                {
                    let pos = pairs.partition_point(|&(io, _)| io <= instr_off);
                    let idx = pos.saturating_sub(1);
                    frame.module_offset = Some(pairs[idx].1);
                }
            } else if instr_off >= self.instr_code_section_base {
                let rel = instr_off - self.instr_code_section_base;
                frame.module_offset = Some(self.orig_code_section_base.saturating_add(rel));
            }
        }
    }
}

/// Extracts original function names from the Wasm `name` custom section.
fn scan_orig_func_names(wasm_bytes: &[u8]) -> std::collections::BTreeMap<u32, String> {
    let mut names = std::collections::BTreeMap::new();
    for payload in Parser::new(0).parse_all(wasm_bytes) {
        let Ok(Payload::CustomSection(reader)) = payload else {
            continue;
        };
        if reader.name() != "name" {
            continue;
        }
        let section_reader = wasmparser::NameSectionReader::new(wasmparser::BinaryReader::new(
            reader.data(),
            reader.data_offset(),
        ));
        for sub in section_reader.into_iter().flatten() {
            if let wasmparser::Name::Function(func_map) = sub {
                for naming in func_map.into_iter().flatten() {
                    names.insert(naming.index, naming.name.to_string());
                }
            }
        }
    }
    names
}

/// Extracts `(imported_func_count, code_section_base)` from a core Wasm binary.
fn scan_wasm_layout(wasm_bytes: &[u8]) -> (u32, u64) {
    let mut imported_funcs = 0u32;
    let mut code_base = 0u64;
    for payload in Parser::new(0).parse_all(wasm_bytes) {
        let Ok(payload) = payload else {
            break;
        };
        match payload {
            Payload::ImportSection(reader) => {
                for imp in reader.into_imports().flatten() {
                    if matches!(imp.ty, wasmparser::TypeRef::Func(_)) {
                        imported_funcs = imported_funcs.saturating_add(1);
                    }
                }
            }
            Payload::CodeSectionStart {
                unchecked_range: range,
                ..
            } => {
                code_base = range.start;
            }
            _ => {}
        }
    }
    (imported_funcs, code_base)
}

/// Runs [`export_mutable_globals`] and returns the patched Wasm bytes alongside its [`InstrumentationMap`].
pub fn export_mutable_globals_with_map(
    wasm_bytes: &[u8],
) -> Result<(Vec<u8>, InstrumentationMap), DetError> {
    let (orig_imported_funcs, orig_code_section_base) = scan_wasm_layout(wasm_bytes);
    let patched = export_mutable_globals(wasm_bytes)?;
    let (_, instr_code_section_base) = scan_wasm_layout(&patched);
    Ok((
        patched,
        InstrumentationMap {
            orig_imported_funcs,
            injected_imports: 0,
            orig_code_section_base,
            instr_code_section_base,
            func_offset_maps: Vec::new(),
            orig_func_names: scan_orig_func_names(wasm_bytes),
        },
    ))
}

/// Configuration for [`instrument_edge_coverage_with_options`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoverageInstrumentOptions {
    /// Whether to inject stack-invariant CmpLog operand-distance probes.
    pub enable_cmplog: bool,
    /// Hard cap on the number of CmpLog comparison sites instrumented per module.
    pub max_cmplog_sites: u32,
}

impl Default for CoverageInstrumentOptions {
    fn default() -> Self {
        Self {
            enable_cmplog: true,
            max_cmplog_sites: MAX_CMPLOG_SITES,
        }
    }
}

/// Output of [`instrument_edge_coverage`]: instrumented Wasm module + total edge/CmpLog sites injected.
#[derive(Debug, Clone)]
pub struct CoverageInstrumentResult {
    /// Validated WebAssembly core module bytes with AFL++ edge & CmpLog branch-distance probes injected.
    pub wasm: Vec<u8>,
    /// Total number of distinct deterministic basic-block / branch edge IDs injected.
    pub total_edges: u32,
    /// Total number of `i32`/`i64` comparison operand-distance (`CmpLog`) sites injected.
    pub total_cmp_sites: u32,
    /// Exact function-index and module-offset remapping table back to the uninstrumented Wasm.
    pub map: InstrumentationMap,
}

struct CoverageReencoder {
    hook_module: &'static str,
    cov_hit_name: &'static str,
    cmp_i32_name: &'static str,
    cmp_i64_name: &'static str,
    orig_imported_funcs: u32,
    cov_func_idx: u32,
    cmp_i32_func_idx: u32,
    cmp_i64_func_idx: u32,
    cov_type_idx: u32,
    cmp_i32_type_idx: u32,
    cmp_i64_type_idx: u32,
    defined_func_param_counts: Vec<u32>,
    skip_def_funcs: std::collections::BTreeSet<usize>,
    cur_def_func_idx: usize,
    next_edge_id: u32,
    next_cmp_site_id: u32,
    enable_cmplog: bool,
    max_cmplog_sites: u32,
    orig_code_section_base: u64,
    base_code_section_base: u64,
    emitted_orig_op_indices: Vec<Vec<(usize, u64)>>,
    has_type_section: bool,
    has_import_section: bool,
}

impl wasm_encoder::reencode::Reencode for CoverageReencoder {
    type Error = String;

    fn function_index(
        &mut self,
        func: u32,
    ) -> Result<u32, wasm_encoder::reencode::Error<Self::Error>> {
        Ok(if func >= self.orig_imported_funcs {
            func + 3
        } else {
            func
        })
    }

    fn parse_custom_section(
        &mut self,
        module: &mut wasm_encoder::Module,
        section: wasmparser::CustomSectionReader<'_>,
    ) -> Result<(), wasm_encoder::reencode::Error<Self::Error>> {
        if section.name() != "name" {
            return wasm_encoder::reencode::utils::parse_custom_section(self, module, section);
        }
        // Shift defined function indices by +3 in the "name" section to match injected imports.
        let reader = wasmparser::NameSectionReader::new(wasmparser::BinaryReader::new(
            section.data(),
            section.data_offset(),
        ));
        let mut names = wasm_encoder::NameSection::new();
        for sub in reader {
            let Ok(sub) = sub else {
                // Drop malformed "name" custom section rather than copying unshifted indices.
                return Ok(());
            };
            match sub {
                wasmparser::Name::Module { name, .. } => names.module(name),
                wasmparser::Name::Function(map) => {
                    let mut out = wasm_encoder::NameMap::new();
                    for naming in map.into_iter().flatten() {
                        let idx = self.function_index(naming.index)?;
                        out.append(idx, naming.name);
                    }
                    names.functions(&out);
                }
                wasmparser::Name::Local(indirect) => {
                    let mut out = wasm_encoder::IndirectNameMap::new();
                    for item in indirect.into_iter().flatten() {
                        let func_idx = self.function_index(item.index)?;
                        let mut inner = wasm_encoder::NameMap::new();
                        for naming in item.names.flatten() {
                            inner.append(naming.index, naming.name);
                        }
                        out.append(func_idx, &inner);
                    }
                    names.locals(&out);
                }
                wasmparser::Name::Label(indirect) => {
                    let mut out = wasm_encoder::IndirectNameMap::new();
                    for item in indirect.into_iter().flatten() {
                        let func_idx = self.function_index(item.index)?;
                        let mut inner = wasm_encoder::NameMap::new();
                        for naming in item.names.flatten() {
                            inner.append(naming.index, naming.name);
                        }
                        out.append(func_idx, &inner);
                    }
                    names.labels(&out);
                }
                wasmparser::Name::Type(map) => {
                    let mut out = wasm_encoder::NameMap::new();
                    for naming in map.into_iter().flatten() {
                        out.append(naming.index, naming.name);
                    }
                    names.types(&out);
                }
                wasmparser::Name::Table(map) => {
                    let mut out = wasm_encoder::NameMap::new();
                    for naming in map.into_iter().flatten() {
                        out.append(naming.index, naming.name);
                    }
                    names.tables(&out);
                }
                wasmparser::Name::Memory(map) => {
                    let mut out = wasm_encoder::NameMap::new();
                    for naming in map.into_iter().flatten() {
                        out.append(naming.index, naming.name);
                    }
                    names.memories(&out);
                }
                wasmparser::Name::Global(map) => {
                    let mut out = wasm_encoder::NameMap::new();
                    for naming in map.into_iter().flatten() {
                        out.append(naming.index, naming.name);
                    }
                    names.globals(&out);
                }
                wasmparser::Name::Element(map) => {
                    let mut out = wasm_encoder::NameMap::new();
                    for naming in map.into_iter().flatten() {
                        out.append(naming.index, naming.name);
                    }
                    names.elements(&out);
                }
                wasmparser::Name::Data(map) => {
                    let mut out = wasm_encoder::NameMap::new();
                    for naming in map.into_iter().flatten() {
                        out.append(naming.index, naming.name);
                    }
                    names.data(&out);
                }
                wasmparser::Name::Tag(map) => {
                    let mut out = wasm_encoder::NameMap::new();
                    for naming in map.into_iter().flatten() {
                        out.append(naming.index, naming.name);
                    }
                    names.tag(&out);
                }
                wasmparser::Name::Field(indirect) => {
                    let mut out = wasm_encoder::IndirectNameMap::new();
                    for item in indirect.into_iter().flatten() {
                        let mut inner = wasm_encoder::NameMap::new();
                        for naming in item.names.flatten() {
                            inner.append(naming.index, naming.name);
                        }
                        out.append(item.index, &inner);
                    }
                    names.fields(&out);
                }
                wasmparser::Name::Parameter(_)
                | wasmparser::Name::TagParameter(_)
                | wasmparser::Name::Unknown { .. } => {}
            }
        }
        module.section(&names);
        Ok(())
    }

    fn parse_type_section(
        &mut self,
        types: &mut wasm_encoder::TypeSection,
        section: wasmparser::TypeSectionReader<'_>,
    ) -> Result<(), wasm_encoder::reencode::Error<Self::Error>> {
        self.has_type_section = true;
        wasm_encoder::reencode::utils::parse_type_section(self, types, section)?;
        // Append 3 host import signatures:
        // 1. `(func (param i32))` for `env::__detwasm_cov_hit`
        types.ty().function([wasm_encoder::ValType::I32], []);
        // 2. `(func (param i32 i32 i32))` for `env::__detwasm_cmp_i32`
        types.ty().function(
            [
                wasm_encoder::ValType::I32,
                wasm_encoder::ValType::I32,
                wasm_encoder::ValType::I32,
            ],
            [],
        );
        // 3. `(func (param i32 i64 i64))` for `env::__detwasm_cmp_i64`
        types.ty().function(
            [
                wasm_encoder::ValType::I32,
                wasm_encoder::ValType::I64,
                wasm_encoder::ValType::I64,
            ],
            [],
        );
        Ok(())
    }

    fn parse_import_section(
        &mut self,
        imports: &mut wasm_encoder::ImportSection,
        section: wasmparser::ImportSectionReader<'_>,
    ) -> Result<(), wasm_encoder::reencode::Error<Self::Error>> {
        self.has_import_section = true;
        wasm_encoder::reencode::utils::parse_import_section(self, imports, section)?;
        imports.import(
            self.hook_module,
            self.cov_hit_name,
            wasm_encoder::EntityType::Function(self.cov_type_idx),
        );
        imports.import(
            self.hook_module,
            self.cmp_i32_name,
            wasm_encoder::EntityType::Function(self.cmp_i32_type_idx),
        );
        imports.import(
            self.hook_module,
            self.cmp_i64_name,
            wasm_encoder::EntityType::Function(self.cmp_i64_type_idx),
        );
        Ok(())
    }

    fn parse_function_body(
        &mut self,
        code: &mut wasm_encoder::CodeSection,
        func: wasmparser::FunctionBody<'_>,
    ) -> Result<(), wasm_encoder::reencode::Error<Self::Error>> {
        let def_idx = self.cur_def_func_idx;
        self.cur_def_func_idx += 1;
        if self.skip_def_funcs.contains(&def_idx) {
            self.emitted_orig_op_indices.push(Vec::new());
            return wasm_encoder::reencode::utils::parse_function_body(self, code, func);
        }
        let num_params = self
            .defined_func_param_counts
            .get(def_idx)
            .copied()
            .unwrap_or(0);

        let mut locals = Vec::new();
        let mut body_local_count: u32 = 0;
        let locals_reader = func.get_locals_reader()?;
        for local in locals_reader {
            let (count, ty) = local?;
            body_local_count = body_local_count.checked_add(count).ok_or_else(|| {
                wasm_encoder::reencode::Error::UserError(
                    "function local count overflow during instrumentation".into(),
                )
            })?;
            locals.push((count, self.val_type(ty)?));
        }

        // Append 4 stack-invariant CmpLog scratch locals: (i32, i32, i64, i64).
        let base_scratch = num_params.checked_add(body_local_count).ok_or_else(|| {
            wasm_encoder::reencode::Error::UserError(
                "function param + local count overflow during instrumentation".into(),
            )
        })?;
        let tmp_i32_a = base_scratch;
        let tmp_i32_b = base_scratch.checked_add(1).ok_or_else(|| {
            wasm_encoder::reencode::Error::UserError(
                "scratch local index overflow during instrumentation".into(),
            )
        })?;
        let tmp_i64_a = base_scratch.checked_add(2).ok_or_else(|| {
            wasm_encoder::reencode::Error::UserError(
                "scratch local index overflow during instrumentation".into(),
            )
        })?;
        let tmp_i64_b = base_scratch.checked_add(3).ok_or_else(|| {
            wasm_encoder::reencode::Error::UserError(
                "scratch local index overflow during instrumentation".into(),
            )
        })?;
        locals.push((2, wasm_encoder::ValType::I32));
        locals.push((2, wasm_encoder::ValType::I64));

        let mut f = wasm_encoder::Function::new(locals);

        // Function-entry basic block probe (2 instructions).
        let entry_id = self.next_edge_id & 0x7FFF_FFFF;
        self.next_edge_id = self.next_edge_id.saturating_add(1);
        f.instruction(&wasm_encoder::Instruction::I32Const(entry_id as i32));
        f.instruction(&wasm_encoder::Instruction::Call(self.cov_func_idx));
        let mut emitted_op_idx: usize = 2;
        let mut orig_op_indices: Vec<(usize, u64)> = Vec::new();

        let ops = func.get_operators_reader()?;
        for item in ops.into_iter_with_offsets() {
            let (op, base_off) = item?;
            let orig_mod_off = base_off
                .saturating_sub(self.base_code_section_base)
                .saturating_add(self.orig_code_section_base);
            const CMP_UNSIGNED_FLAG: u32 = 0x8000_0000;
            /// Bit 30 of `site_id` marks unary `i32.eqz`/`i64.eqz` probes (6 active instructions instead of 7).
            const CMP_UNARY_FLAG: u32 = 0x4000_0000;
            /// Lower 30 bits carry the clean CmpLog site ID.
            const CMP_SITE_ID_MASK: u32 = 0x3FFF_FFFF;
            let is_i32_cmp = matches!(
                op,
                wasmparser::Operator::I32Eq
                    | wasmparser::Operator::I32Ne
                    | wasmparser::Operator::I32LtS
                    | wasmparser::Operator::I32LtU
                    | wasmparser::Operator::I32GtS
                    | wasmparser::Operator::I32GtU
                    | wasmparser::Operator::I32LeS
                    | wasmparser::Operator::I32LeU
                    | wasmparser::Operator::I32GeS
                    | wasmparser::Operator::I32GeU
            );
            let is_i32_unsigned = matches!(
                op,
                wasmparser::Operator::I32LtU
                    | wasmparser::Operator::I32GtU
                    | wasmparser::Operator::I32LeU
                    | wasmparser::Operator::I32GeU
            );
            let is_i64_cmp = matches!(
                op,
                wasmparser::Operator::I64Eq
                    | wasmparser::Operator::I64Ne
                    | wasmparser::Operator::I64LtS
                    | wasmparser::Operator::I64LtU
                    | wasmparser::Operator::I64GtS
                    | wasmparser::Operator::I64GtU
                    | wasmparser::Operator::I64LeS
                    | wasmparser::Operator::I64LeU
                    | wasmparser::Operator::I64GeS
                    | wasmparser::Operator::I64GeU
            );
            let is_i64_unsigned = matches!(
                op,
                wasmparser::Operator::I64LtU
                    | wasmparser::Operator::I64GtU
                    | wasmparser::Operator::I64LeU
                    | wasmparser::Operator::I64GeU
            );
            let can_inject_cmp =
                self.enable_cmplog && self.next_cmp_site_id < self.max_cmplog_sites;
            if can_inject_cmp && is_i32_cmp {
                let raw_id = self.next_cmp_site_id & CMP_SITE_ID_MASK;
                self.next_cmp_site_id = self.next_cmp_site_id.saturating_add(1);
                let encoded_id = if is_i32_unsigned {
                    raw_id | CMP_UNSIGNED_FLAG
                } else {
                    raw_id
                };
                // Stack-invariant operand capture: [lhs, rhs] -> [lhs, rhs] (exactly 7 instructions)
                f.instruction(&wasm_encoder::Instruction::LocalSet(tmp_i32_b));
                f.instruction(&wasm_encoder::Instruction::LocalTee(tmp_i32_a));
                f.instruction(&wasm_encoder::Instruction::LocalGet(tmp_i32_b));
                f.instruction(&wasm_encoder::Instruction::I32Const(encoded_id as i32));
                f.instruction(&wasm_encoder::Instruction::LocalGet(tmp_i32_a));
                f.instruction(&wasm_encoder::Instruction::LocalGet(tmp_i32_b));
                f.instruction(&wasm_encoder::Instruction::Call(self.cmp_i32_func_idx));
                emitted_op_idx += 7;
            } else if can_inject_cmp && matches!(op, wasmparser::Operator::I32Eqz) {
                let raw_id = self.next_cmp_site_id & CMP_SITE_ID_MASK;
                self.next_cmp_site_id = self.next_cmp_site_id.saturating_add(1);
                // Stack-invariant unary compare vs 0: [lhs] -> [lhs] (6 active fuel-consuming ops;
                // no `Nop` padding since Wasmtime charges 0 fuel for `nop`).
                f.instruction(&wasm_encoder::Instruction::LocalSet(tmp_i32_a));
                f.instruction(&wasm_encoder::Instruction::LocalGet(tmp_i32_a));
                f.instruction(&wasm_encoder::Instruction::I32Const(
                    (raw_id | CMP_UNARY_FLAG) as i32,
                ));
                f.instruction(&wasm_encoder::Instruction::LocalGet(tmp_i32_a));
                f.instruction(&wasm_encoder::Instruction::I32Const(0));
                f.instruction(&wasm_encoder::Instruction::Call(self.cmp_i32_func_idx));
                emitted_op_idx += 6;
            } else if can_inject_cmp && is_i64_cmp {
                let raw_id = self.next_cmp_site_id & CMP_SITE_ID_MASK;
                self.next_cmp_site_id = self.next_cmp_site_id.saturating_add(1);
                let encoded_id = if is_i64_unsigned {
                    raw_id | CMP_UNSIGNED_FLAG
                } else {
                    raw_id
                };
                // Stack-invariant operand capture: [lhs, rhs] -> [lhs, rhs] (exactly 7 instructions)
                f.instruction(&wasm_encoder::Instruction::LocalSet(tmp_i64_b));
                f.instruction(&wasm_encoder::Instruction::LocalTee(tmp_i64_a));
                f.instruction(&wasm_encoder::Instruction::LocalGet(tmp_i64_b));
                f.instruction(&wasm_encoder::Instruction::I32Const(encoded_id as i32));
                f.instruction(&wasm_encoder::Instruction::LocalGet(tmp_i64_a));
                f.instruction(&wasm_encoder::Instruction::LocalGet(tmp_i64_b));
                f.instruction(&wasm_encoder::Instruction::Call(self.cmp_i64_func_idx));
                emitted_op_idx += 7;
            } else if can_inject_cmp && matches!(op, wasmparser::Operator::I64Eqz) {
                let raw_id = self.next_cmp_site_id & CMP_SITE_ID_MASK;
                self.next_cmp_site_id = self.next_cmp_site_id.saturating_add(1);
                // Stack-invariant unary compare vs 0: [lhs] -> [lhs] (6 active fuel-consuming ops;
                // no `Nop` padding since Wasmtime charges 0 fuel for `nop`).
                f.instruction(&wasm_encoder::Instruction::LocalSet(tmp_i64_a));
                f.instruction(&wasm_encoder::Instruction::LocalGet(tmp_i64_a));
                f.instruction(&wasm_encoder::Instruction::I32Const(
                    (raw_id | CMP_UNARY_FLAG) as i32,
                ));
                f.instruction(&wasm_encoder::Instruction::LocalGet(tmp_i64_a));
                f.instruction(&wasm_encoder::Instruction::I64Const(0));
                f.instruction(&wasm_encoder::Instruction::Call(self.cmp_i64_func_idx));
                emitted_op_idx += 6;
            }

            if let wasmparser::Operator::BrTable { ref targets } = op {
                let num_arms = targets.len();
                let base_edge =
                    if (self.next_edge_id & 0x7FFF_FFFF).saturating_add(num_arms) >= 0x8000_0000 {
                        0
                    } else {
                        self.next_edge_id & 0x7FFF_FFFF
                    };
                self.next_edge_id = self.next_edge_id.saturating_add(num_arms.saturating_add(1));
                // Stack-invariant BrTable arm capture: [idx] -> [idx] (exactly 10 instructions).
                // Encodes COV_BR_TABLE_FLAG in bit 31 so the host refunds all 10 instructions.
                f.instruction(&wasm_encoder::Instruction::LocalTee(tmp_i32_a));
                f.instruction(&wasm_encoder::Instruction::LocalGet(tmp_i32_a));
                f.instruction(&wasm_encoder::Instruction::I32Const(num_arms as i32));
                f.instruction(&wasm_encoder::Instruction::LocalGet(tmp_i32_a));
                f.instruction(&wasm_encoder::Instruction::I32Const(num_arms as i32));
                f.instruction(&wasm_encoder::Instruction::I32LtU);
                f.instruction(&wasm_encoder::Instruction::Select);
                f.instruction(&wasm_encoder::Instruction::I32Const(
                    (base_edge | COV_BR_TABLE_FLAG) as i32,
                ));
                f.instruction(&wasm_encoder::Instruction::I32Add);
                f.instruction(&wasm_encoder::Instruction::Call(self.cov_func_idx));
                emitted_op_idx += 10;
            }

            let inject_after = matches!(
                op,
                wasmparser::Operator::If { .. }
                    | wasmparser::Operator::Else
                    | wasmparser::Operator::Loop { .. }
                    | wasmparser::Operator::BrIf { .. }
            );
            let insn = self.instruction(op)?;
            orig_op_indices.push((emitted_op_idx, orig_mod_off));
            f.instruction(&insn);
            emitted_op_idx += 1;
            if inject_after {
                let edge_id = self.next_edge_id & 0x7FFF_FFFF;
                self.next_edge_id = self.next_edge_id.saturating_add(1);
                f.instruction(&wasm_encoder::Instruction::I32Const(edge_id as i32));
                f.instruction(&wasm_encoder::Instruction::Call(self.cov_func_idx));
                emitted_op_idx += 2;
            }
        }
        self.emitted_orig_op_indices.push(orig_op_indices);
        code.function(&f);
        Ok(())
    }
}

fn build_coverage_inst_map(
    orig_wasm: &[u8],
    final_wasm: &[u8],
    orig_imported_funcs: u32,
    orig_code_section_base: u64,
    emitted_orig_op_indices: &[Vec<(usize, u64)>],
) -> InstrumentationMap {
    let (_, instr_code_section_base) = scan_wasm_layout(final_wasm);
    let mut func_offset_maps: Vec<Vec<(u64, u64)>> =
        Vec::with_capacity(emitted_orig_op_indices.len());
    let mut def_idx = 0usize;
    for payload in Parser::new(0).parse_all(final_wasm) {
        if let Ok(Payload::CodeSectionEntry(body)) = payload {
            let mut pairs = Vec::new();
            if let Some(indices) = emitted_orig_op_indices.get(def_idx)
                && let Ok(ops) = body.get_operators_reader()
            {
                let mut cursor = 0usize;
                for (op_idx, item) in ops.into_iter_with_offsets().enumerate() {
                    if cursor >= indices.len() {
                        break;
                    }
                    if let Ok((_, instr_off)) = item
                        && indices[cursor].0 == op_idx
                    {
                        pairs.push((instr_off, indices[cursor].1));
                        cursor += 1;
                    }
                }
            }
            func_offset_maps.push(pairs);
            def_idx += 1;
        }
    }
    InstrumentationMap {
        orig_imported_funcs,
        injected_imports: 3,
        orig_code_section_base,
        instr_code_section_base,
        func_offset_maps,
        orig_func_names: scan_orig_func_names(orig_wasm),
    }
}

fn finish_coverage_instrument(
    orig_wasm: &[u8],
    final_wasm: Vec<u8>,
    orig_imported_funcs: u32,
    orig_code_section_base: u64,
    reencoder: &CoverageReencoder,
) -> Result<CoverageInstrumentResult, DetError> {
    wasmparser::Validator::new()
        .validate_all(&final_wasm)
        .map_err(|e| DetError::Instrument(format!("instrumented wasm invalid: {e}")))?;
    let map = build_coverage_inst_map(
        orig_wasm,
        &final_wasm,
        orig_imported_funcs,
        orig_code_section_base,
        &reencoder.emitted_orig_op_indices,
    );
    Ok(CoverageInstrumentResult {
        wasm: final_wasm,
        total_edges: reencoder.next_edge_id,
        total_cmp_sites: reencoder.next_cmp_site_id,
        map,
    })
}

/// Zero-source-change load-time Wasm bytecode AFL++ edge-coverage + CmpLog branch-distance
/// instrumentation pass using [`CoverageInstrumentOptions::default`].
///
/// Injects deterministic `env::__detwasm_cov_hit(loc_id)` calls at every function entry, `if`,
/// `else`, `loop`, and `br_if` fallthrough, plus stack-invariant `env::__detwasm_cmp_i32` /
/// `env::__detwasm_cmp_i64` operand-distance probes up to [`MAX_CMPLOG_SITES`].
/// Shifts all defined function indices cleanly across every Wasm section and validates the
/// resulting module with `wasmparser::Validator`.
pub fn instrument_edge_coverage(wasm_bytes: &[u8]) -> Result<CoverageInstrumentResult, DetError> {
    instrument_edge_coverage_with_options(wasm_bytes, CoverageInstrumentOptions::default())
}

/// Zero-source-change load-time Wasm bytecode AFL++ edge-coverage + filtered CmpLog pass.
pub fn instrument_edge_coverage_with_options(
    wasm_bytes: &[u8],
    opts: CoverageInstrumentOptions,
) -> Result<CoverageInstrumentResult, DetError> {
    instrument_core_module_internal(
        wasm_bytes,
        opts,
        true,
        "env",
        DETWASM_COV_HIT_IMPORT,
        DETWASM_CMP_I32_IMPORT,
        DETWASM_CMP_I64_IMPORT,
        0,
        0,
    )
}

#[allow(clippy::too_many_arguments)]
fn instrument_core_module_internal(
    wasm_bytes: &[u8],
    opts: CoverageInstrumentOptions,
    export_globals: bool,
    hook_module: &'static str,
    cov_hit_name: &'static str,
    cmp_i32_name: &'static str,
    cmp_i64_name: &'static str,
    initial_edge_id: u32,
    initial_cmp_site_id: u32,
) -> Result<CoverageInstrumentResult, DetError> {
    let (_, orig_code_section_base) = scan_wasm_layout(wasm_bytes);
    let base = if export_globals {
        export_mutable_globals(wasm_bytes)?
    } else {
        wasm_bytes.to_vec()
    };
    let (_, base_code_section_base) = scan_wasm_layout(&base);

    let mut orig_imported_funcs: u32 = 0;
    let mut orig_types: u32 = 0;
    let mut type_param_counts: Vec<u32> = Vec::new();
    let mut defined_func_param_counts: Vec<u32> = Vec::new();
    for payload in Parser::new(0).parse_all(&base) {
        let payload = payload.map_err(|e| DetError::Instrument(format!("wasmparser: {e}")))?;
        match payload {
            Payload::TypeSection(reader) => {
                for rec_group in reader {
                    let rec_group =
                        rec_group.map_err(|e| DetError::Instrument(format!("type: {e}")))?;
                    for sub_ty in rec_group.into_types() {
                        orig_types = orig_types.saturating_add(1);
                        let n_params = match &sub_ty.composite_type.inner {
                            wasmparser::CompositeInnerType::Func(ft) => ft.params().len() as u32,
                            _ => 0,
                        };
                        type_param_counts.push(n_params);
                    }
                }
            }
            Payload::ImportSection(reader) => {
                for imp in reader.into_imports() {
                    let imp = imp.map_err(|e| DetError::Instrument(e.to_string()))?;
                    if imp.module == hook_module
                        && (imp.name == cov_hit_name
                            || imp.name == cmp_i32_name
                            || imp.name == cmp_i64_name)
                    {
                        return Err(DetError::Instrument(format!(
                            "module already imports reserved coverage hook `{hook_module}::{}`",
                            imp.name
                        )));
                    }
                    if matches!(imp.ty, wasmparser::TypeRef::Func(_)) {
                        orig_imported_funcs += 1;
                    }
                }
            }
            Payload::FunctionSection(reader) => {
                for type_idx in reader {
                    let type_idx =
                        type_idx.map_err(|e| DetError::Instrument(format!("funcsec: {e}")))?;
                    let n_params = type_param_counts
                        .get(type_idx as usize)
                        .copied()
                        .unwrap_or(0);
                    defined_func_param_counts.push(n_params);
                }
            }
            _ => {}
        }
    }

    // In Component Model modules, `cabi_realloc` (and any allocator functions it calls)
    // runs while the component instance has `may_enter = false`, so calling any `canon lower`
    // host import inside that call subtree traps with a Component Model re-entrancy error.
    // Compute the transitive call-graph closure from `cabi_realloc` / `cabi_*` exports and
    // skip probe insertion in those allocator helpers.
    let mut skip_def_funcs = std::collections::BTreeSet::new();
    if !export_globals {
        let mut roots: Vec<usize> = Vec::new();
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); defined_func_param_counts.len()];
        let mut cur_body = 0usize;
        for payload in Parser::new(0).parse_all(&base) {
            let Ok(payload) = payload else { continue };
            match payload {
                Payload::ExportSection(reader) => {
                    for exp in reader.into_iter().flatten() {
                        if matches!(
                            exp.kind,
                            wasmparser::ExternalKind::Func | wasmparser::ExternalKind::FuncExact
                        ) && (exp.name == "cabi_realloc"
                            || exp.name.starts_with("cabi_realloc")
                            || exp.name == "canonical_abi_realloc")
                            && exp.index >= orig_imported_funcs
                        {
                            roots.push((exp.index - orig_imported_funcs) as usize);
                        }
                    }
                }
                Payload::CodeSectionEntry(body) => {
                    let idx = cur_body;
                    cur_body += 1;
                    if let Ok(ops) = body.get_operators_reader() {
                        for op in ops.into_iter().flatten() {
                            if let wasmparser::Operator::Call { function_index } = op
                                && function_index >= orig_imported_funcs
                            {
                                let callee = (function_index - orig_imported_funcs) as usize;
                                if idx < adj.len() && callee < adj.len() {
                                    adj[idx].push(callee);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let mut stack = roots;
        while let Some(u) = stack.pop() {
            if skip_def_funcs.insert(u)
                && let Some(neighbors) = adj.get(u)
            {
                for &v in neighbors {
                    if !skip_def_funcs.contains(&v) {
                        stack.push(v);
                    }
                }
            }
        }
    }

    let mut reencoder = CoverageReencoder {
        hook_module,
        cov_hit_name,
        cmp_i32_name,
        cmp_i64_name,
        orig_imported_funcs,
        cov_func_idx: orig_imported_funcs,
        cmp_i32_func_idx: orig_imported_funcs + 1,
        cmp_i64_func_idx: orig_imported_funcs + 2,
        cov_type_idx: orig_types,
        cmp_i32_type_idx: orig_types + 1,
        cmp_i64_type_idx: orig_types + 2,
        defined_func_param_counts,
        skip_def_funcs,
        cur_def_func_idx: 0,
        next_edge_id: initial_edge_id,
        next_cmp_site_id: initial_cmp_site_id,
        enable_cmplog: opts.enable_cmplog,
        max_cmplog_sites: opts.max_cmplog_sites,
        orig_code_section_base,
        base_code_section_base,
        emitted_orig_op_indices: Vec::new(),
        has_type_section: false,
        has_import_section: false,
    };

    let mut out = Module::new();
    wasm_encoder::reencode::Reencode::parse_core_module(
        &mut reencoder,
        &mut out,
        Parser::new(0),
        &base,
    )
    .map_err(|e| DetError::Instrument(format!("coverage reencode failed: {e}")))?;

    // If the input module had no TypeSection or ImportSection, synthesize a minimal wrapper pass.
    if !reencoder.has_type_section || !reencoder.has_import_section {
        let mut rebuilt = Module::new();
        let mut raw_sections: Vec<(u8, Vec<u8>)> = Vec::new();
        let intermediate = out.finish();
        for payload in Parser::new(0).parse_all(&intermediate) {
            if let Ok(p) = payload
                && let Some((id, range)) = p.as_section()
            {
                raw_sections.push((
                    id,
                    intermediate[range.start as usize..range.end as usize].to_vec(),
                ));
            }
        }
        if !reencoder.has_type_section {
            let mut ts = wasm_encoder::TypeSection::new();
            ts.ty().function([wasm_encoder::ValType::I32], []);
            ts.ty().function(
                [
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I32,
                ],
                [],
            );
            ts.ty().function(
                [
                    wasm_encoder::ValType::I32,
                    wasm_encoder::ValType::I64,
                    wasm_encoder::ValType::I64,
                ],
                [],
            );
            rebuilt.section(&ts);
        } else if let Some((_, data)) = raw_sections.iter().find(|(id, _)| *id == 1) {
            rebuilt.section(&RawSection { id: 1, data });
        }
        if !reencoder.has_import_section {
            let mut is = wasm_encoder::ImportSection::new();
            is.import(
                hook_module,
                cov_hit_name,
                wasm_encoder::EntityType::Function(reencoder.cov_type_idx),
            );
            is.import(
                hook_module,
                cmp_i32_name,
                wasm_encoder::EntityType::Function(reencoder.cmp_i32_type_idx),
            );
            is.import(
                hook_module,
                cmp_i64_name,
                wasm_encoder::EntityType::Function(reencoder.cmp_i64_type_idx),
            );
            rebuilt.section(&is);
        } else if let Some((_, data)) = raw_sections.iter().find(|(id, _)| *id == 2) {
            rebuilt.section(&RawSection { id: 2, data });
        }
        for (id, data) in &raw_sections {
            if *id != 1 && *id != 2 {
                rebuilt.section(&RawSection { id: *id, data });
            }
        }
        return finish_coverage_instrument(
            wasm_bytes,
            rebuilt.finish(),
            orig_imported_funcs,
            orig_code_section_base,
            &reencoder,
        );
    }

    finish_coverage_instrument(
        wasm_bytes,
        out.finish(),
        orig_imported_funcs,
        orig_code_section_base,
        &reencoder,
    )
}

/// Result of load-time bytecode edge-coverage + CmpLog instrumentation of a WASI P2/P3 component.
#[derive(Debug, Clone)]
pub struct ComponentCoverageResult {
    /// Validated instrumented WebAssembly Component binary.
    pub wasm: Vec<u8>,
    /// Total distinct edge probe IDs inserted across all instrumented user core modules.
    pub total_edges: u32,
    /// Total distinct CmpLog comparison sites inserted across all instrumented user core modules.
    pub total_cmp_sites: u32,
    /// Number of nested user core modules instrumented (shims, fixups, and adapters are skipped).
    pub instrumented_modules: usize,
}

fn should_instrument_component_core_module(module_bytes: &[u8]) -> bool {
    let mut defined_funcs: u32 = 0;
    for payload in Parser::new(0).parse_all(module_bytes) {
        let Ok(payload) = payload else {
            return false;
        };
        match payload {
            Payload::CustomSection(sec) if sec.name() == "name" => {
                let reader = wasmparser::NameSectionReader::new(wasmparser::BinaryReader::new(
                    sec.data(),
                    sec.data_offset(),
                ));
                for sub in reader.into_iter().flatten() {
                    if let wasmparser::Name::Module { name, .. } = sub
                        && (name.starts_with("wit-component:")
                            || name.starts_with("wasi_snapshot_preview1"))
                    {
                        return false;
                    }
                }
            }
            Payload::ImportSection(reader) => {
                for imp in reader.into_imports().flatten() {
                    if imp.module == DETWASM_COV_HOOKS_INTERFACE {
                        return false;
                    }
                }
            }
            Payload::FunctionSection(reader) => {
                defined_funcs = defined_funcs.saturating_add(reader.count());
            }
            _ => {}
        }
    }
    defined_funcs >= 4
}

struct ComponentCovReencoder {
    opts: CoverageInstrumentOptions,
    depth: u32,
    next_core_module_idx: u32,
    instrumented_modules: std::collections::BTreeSet<u32>,
    next_edge_id: u32,
    next_cmp_site_id: u32,
}

impl wasm_encoder::reencode::Reencode for ComponentCovReencoder {
    type Error = String;

    fn function_index(
        &mut self,
        func: u32,
    ) -> Result<u32, wasm_encoder::reencode::Error<Self::Error>> {
        if self.depth == 0 {
            Ok(func + 3)
        } else {
            Ok(func)
        }
    }
}

impl wasm_encoder::reencode::ReencodeComponent for ComponentCovReencoder {
    fn push_depth(&mut self) {
        self.depth = self.depth.saturating_add(1);
    }

    fn pop_depth(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn component_type_index(&mut self, ty: u32) -> u32 {
        if self.depth == 0 { ty + 1 } else { ty }
    }

    fn component_instance_index(&mut self, ty: u32) -> u32 {
        if self.depth == 0 { ty + 1 } else { ty }
    }

    fn component_func_index(&mut self, ty: u32) -> u32 {
        if self.depth == 0 { ty + 3 } else { ty }
    }

    fn instance_index(&mut self, ty: u32) -> u32 {
        if self.depth == 0 { ty + 1 } else { ty }
    }

    fn outer_component_type_index(&mut self, count: u32, ty: u32) -> u32 {
        if count == self.depth { ty + 1 } else { ty }
    }

    fn parse_component_submodule(
        &mut self,
        component: &mut wasm_encoder::Component,
        _parser: Parser,
        module: &[u8],
    ) -> Result<(), wasm_encoder::reencode::Error<Self::Error>> {
        if self.depth == 0 {
            let idx = self.next_core_module_idx;
            self.next_core_module_idx = self.next_core_module_idx.saturating_add(1);
            if should_instrument_component_core_module(module) {
                let res = instrument_core_module_internal(
                    module,
                    self.opts,
                    false,
                    DETWASM_COV_HOOKS_INTERFACE,
                    DETWASM_COMPONENT_COV_HIT,
                    DETWASM_COMPONENT_CMP_I32,
                    DETWASM_COMPONENT_CMP_I64,
                    self.next_edge_id,
                    self.next_cmp_site_id,
                )
                .map_err(|e| wasm_encoder::reencode::Error::UserError(e.to_string()))?;
                self.next_edge_id = res.total_edges;
                self.next_cmp_site_id = res.total_cmp_sites;
                self.instrumented_modules.insert(idx);
                component.section(&RawSection {
                    id: wasm_encoder::ComponentSectionId::CoreModule as u8,
                    data: &res.wasm,
                });
                return Ok(());
            }
        }
        component.section(&RawSection {
            id: wasm_encoder::ComponentSectionId::CoreModule as u8,
            data: module,
        });
        Ok(())
    }

    fn parse_instance(
        &mut self,
        instances: &mut wasm_encoder::InstanceSection,
        instance: wasmparser::Instance<'_>,
    ) -> Result<(), wasm_encoder::reencode::Error<Self::Error>> {
        if self.depth == 0
            && let wasmparser::Instance::Instantiate {
                module_index,
                ref args,
            } = instance
            && self.instrumented_modules.contains(&module_index)
        {
            let mut new_args: Vec<(&str, wasm_encoder::ModuleArg)> =
                Vec::with_capacity(args.len() + 1);
            for arg in args.iter() {
                match arg.kind {
                    wasmparser::InstantiationArgKind::Instance => {
                        new_args.push((
                            arg.name,
                            wasm_encoder::ModuleArg::Instance(self.instance_index(arg.index)),
                        ));
                    }
                }
            }
            // Core instance 0 is our synthetic `detwasm:cov/hooks@0.1.0` core instance.
            new_args.push((
                DETWASM_COV_HOOKS_INTERFACE,
                wasm_encoder::ModuleArg::Instance(0),
            ));
            instances.instantiate(self.module_index(module_index), new_args);
            return Ok(());
        }
        wasm_encoder::reencode::component_utils::parse_instance(self, instances, instance)
    }
}

/// Zero-source-change load-time AFL++ edge-coverage + CmpLog instrumentation pass for WASI P2/P3
/// WebAssembly Components using [`CoverageInstrumentOptions::default`].
pub fn instrument_wasi_component(
    component_bytes: &[u8],
) -> Result<ComponentCoverageResult, DetError> {
    instrument_wasi_component_with_options(component_bytes, CoverageInstrumentOptions::default())
}

/// Zero-source-change load-time AFL++ edge-coverage + CmpLog instrumentation pass for WASI P2/P3
/// WebAssembly Components.
///
/// Injects a synthetic `detwasm:cov/hooks@0.1.0` component import (`cov-hit`, `cmp-i32`, `cmp-i64`)
/// lowered into core instance `0`, instruments every user core module (skipping `wit-component:*`
/// shims/fixups/adapters), wires `detwasm:cov/hooks@0.1.0` into each instrumented module's
/// instantiation arguments, and validates the output component with `wasmparser::Validator`.
pub fn instrument_wasi_component_with_options(
    component_bytes: &[u8],
    opts: CoverageInstrumentOptions,
) -> Result<ComponentCoverageResult, DetError> {
    if !Parser::is_component(component_bytes) {
        return Err(DetError::Instrument(
            "expected a WebAssembly Component binary for WASI component coverage instrumentation"
                .into(),
        ));
    }

    let mut out = wasm_encoder::Component::new();

    // Preamble at index 0 of each component/core index space:
    // 1. component_type 0 = instance { export cov-hit, cmp-i32, cmp-i64 }
    let mut inst_ty = wasm_encoder::InstanceType::new();
    inst_ty
        .ty()
        .function()
        .params([(
            "edge",
            wasm_encoder::ComponentValType::Primitive(wasm_encoder::PrimitiveValType::U32),
        )])
        .result(None);
    inst_ty.export(
        DETWASM_COMPONENT_COV_HIT,
        wasm_encoder::ComponentTypeRef::Func(0),
    );
    inst_ty
        .ty()
        .function()
        .params([
            (
                "site",
                wasm_encoder::ComponentValType::Primitive(wasm_encoder::PrimitiveValType::U32),
            ),
            (
                "lhs",
                wasm_encoder::ComponentValType::Primitive(wasm_encoder::PrimitiveValType::U32),
            ),
            (
                "rhs",
                wasm_encoder::ComponentValType::Primitive(wasm_encoder::PrimitiveValType::U32),
            ),
        ])
        .result(None);
    inst_ty.export(
        DETWASM_COMPONENT_CMP_I32,
        wasm_encoder::ComponentTypeRef::Func(1),
    );
    inst_ty
        .ty()
        .function()
        .params([
            (
                "site",
                wasm_encoder::ComponentValType::Primitive(wasm_encoder::PrimitiveValType::U32),
            ),
            (
                "lhs",
                wasm_encoder::ComponentValType::Primitive(wasm_encoder::PrimitiveValType::U64),
            ),
            (
                "rhs",
                wasm_encoder::ComponentValType::Primitive(wasm_encoder::PrimitiveValType::U64),
            ),
        ])
        .result(None);
    inst_ty.export(
        DETWASM_COMPONENT_CMP_I64,
        wasm_encoder::ComponentTypeRef::Func(2),
    );
    let mut c_types = wasm_encoder::ComponentTypeSection::new();
    c_types.instance(&inst_ty);
    out.section(&c_types);

    // 2. component_instance 0 = import "detwasm:cov/hooks@0.1.0" : instance 0
    let mut c_imports = wasm_encoder::ComponentImportSection::new();
    c_imports.import(
        DETWASM_COV_HOOKS_INTERFACE,
        wasm_encoder::ComponentTypeRef::Instance(0),
    );
    out.section(&c_imports);

    // 3. component_func 0, 1, 2 = alias exports from component_instance 0
    let mut c_aliases = wasm_encoder::ComponentAliasSection::new();
    c_aliases.alias(wasm_encoder::Alias::InstanceExport {
        instance: 0,
        kind: wasm_encoder::ComponentExportKind::Func,
        name: DETWASM_COMPONENT_COV_HIT,
    });
    c_aliases.alias(wasm_encoder::Alias::InstanceExport {
        instance: 0,
        kind: wasm_encoder::ComponentExportKind::Func,
        name: DETWASM_COMPONENT_CMP_I32,
    });
    c_aliases.alias(wasm_encoder::Alias::InstanceExport {
        instance: 0,
        kind: wasm_encoder::ComponentExportKind::Func,
        name: DETWASM_COMPONENT_CMP_I64,
    });
    out.section(&c_aliases);

    // 4. core:func 0, 1, 2 = canon lower component_func 0, 1, 2
    let mut c_canon = wasm_encoder::CanonicalFunctionSection::new();
    c_canon.lower(0, []);
    c_canon.lower(1, []);
    c_canon.lower(2, []);
    out.section(&c_canon);

    // 5. core:instance 0 = FromExports { cov-hit, cmp-i32, cmp-i64 }
    let mut core_insts = wasm_encoder::InstanceSection::new();
    core_insts.export_items([
        (DETWASM_COMPONENT_COV_HIT, wasm_encoder::ExportKind::Func, 0),
        (DETWASM_COMPONENT_CMP_I32, wasm_encoder::ExportKind::Func, 1),
        (DETWASM_COMPONENT_CMP_I64, wasm_encoder::ExportKind::Func, 2),
    ]);
    out.section(&core_insts);

    let mut reencoder = ComponentCovReencoder {
        opts,
        depth: 0,
        next_core_module_idx: 0,
        instrumented_modules: std::collections::BTreeSet::new(),
        next_edge_id: 0,
        next_cmp_site_id: 0,
    };

    let mut parser = Parser::new(0);
    parser.set_features(wasmparser::WasmFeatures::all());
    wasm_encoder::reencode::ReencodeComponent::parse_component(
        &mut reencoder,
        &mut out,
        parser,
        component_bytes,
    )
    .map_err(|e| DetError::Instrument(format!("component coverage reencode failed: {e:?}")))?;

    let final_wasm = out.finish();
    wasmparser::Validator::new_with_features(wasmparser::WasmFeatures::all())
        .validate_all(&final_wasm)
        .map_err(|e| DetError::Instrument(format!("instrumented component invalid: {e}")))?;

    Ok(ComponentCoverageResult {
        wasm: final_wasm,
        total_edges: reencoder.next_edge_id,
        total_cmp_sites: reencoder.next_cmp_site_id,
        instrumented_modules: reencoder.instrumented_modules.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect_exports(wasm: &[u8]) -> Vec<String> {
        let mut names = Vec::new();
        for payload in Parser::new(0).parse_all(wasm) {
            if let Payload::ExportSection(reader) = payload.expect("valid patched wasm") {
                for exp in reader {
                    names.push(exp.expect("export").name.to_string());
                }
            }
        }
        names
    }

    #[test]
    fn exports_private_mutable_globals_and_private_tables() {
        let wat_src = r#"
            (module
                (table 2 funcref)
                (global (mut i32) (i32.const 4096))
                (global i32 (i32.const 7))
                (func (export "noop"))
            )
        "#;
        let raw = wat::parse_str(wat_src).expect("parse wat");
        let patched = export_mutable_globals(&raw).expect("instrument");

        let exported_names = collect_exports(&patched);
        assert!(exported_names.contains(&"noop".to_string()));
        assert!(exported_names.contains(&format!("{DETWASM_GLOBAL_EXPORT_PREFIX}0")));
        assert!(exported_names.contains(&format!("{DETWASM_TABLE_EXPORT_PREFIX}0")));
        assert!(exported_names.contains(&format!("{DETWASM_FUNC_EXPORT_PREFIX}0")));
        // Immutable global 1 should NOT be exported.
        assert!(!exported_names.contains(&format!("{DETWASM_GLOBAL_EXPORT_PREFIX}1")));
    }

    #[test]
    fn synthesizes_export_section_when_module_has_none() {
        let wat_src = r#"
            (module
                (global (mut i64) (i64.const 123))
                (func (nop))
            )
        "#;
        let raw = wat::parse_str(wat_src).expect("parse wat");
        let patched = export_mutable_globals(&raw).expect("instrument");
        assert_eq!(
            collect_exports(&patched),
            vec![format!("{DETWASM_GLOBAL_EXPORT_PREFIX}0")]
        );
    }

    #[test]
    fn noop_fast_path_when_all_mutable_globals_already_exported() {
        let wat_src = r#"
            (module
                (global (export "g") (mut i32) (i32.const 1))
                (func (export "f") (nop))
            )
        "#;
        let raw = wat::parse_str(wat_src).expect("parse wat");
        let patched = export_mutable_globals(&raw).expect("instrument");
        assert_eq!(raw, patched);
    }

    #[test]
    fn rejects_component_binaries_and_corrupt_wasm() {
        // Minimal Wasm Component binary header (`\0asm` + version 0x0001_000d).
        let component = b"\0asm\x0d\x00\x01\x00";
        let err = export_mutable_globals(component).expect_err("must reject component");
        assert!(err.to_string().contains("Component"));

        // Corrupt bytes must return DetError::Instrument, never panic.
        assert!(export_mutable_globals(b"not-a-wasm-binary").is_err());
    }

    #[test]
    fn instrument_edge_coverage_injects_validated_branch_probes_on_wat_and_real_raft_wasm() {
        let wat_src = r#"
            (module
                (func (export "branch") (param i32) (result i32)
                    local.get 0
                    if (result i32)
                        i32.const 10
                    else
                        i32.const 20
                    end
                )
            )
        "#;
        let raw = wat::parse_str(wat_src).expect("parse wat");
        let res = instrument_edge_coverage(&raw).expect("instrument_edge_coverage");
        assert_eq!(res.total_edges, 3, "entry + if + else = 3 edges");

        // Also validate instrumentation on the real bundled 3-node Raft guest binary!
        let raft_path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guests/kv_raft.wasm");
        if raft_path.exists() {
            let raft_bytes = std::fs::read(&raft_path).expect("read kv_raft.wasm");
            let raft_res = instrument_edge_coverage(&raft_bytes)
                .expect("instrument_edge_coverage on kv_raft.wasm");
            assert!(
                raft_res.total_edges >= 20,
                "kv_raft.wasm should have >= 20 branch edges"
            );
        }
    }

    #[test]
    fn br_table_instrumentation_assigns_distinct_edges_for_each_arm_and_default() {
        let wat_src = r#"
            (module
                (func (export "dispatch") (param i32) (result i32)
                    (block $b2
                        (block $b1
                            (block $b0
                                (local.get 0)
                                (br_table $b0 $b1 $b2)
                            )
                            (return (i32.const 10))
                        )
                        (return (i32.const 20))
                    )
                    (i32.const 30)
                )
            )
        "#;
        let raw = wat::parse_str(wat_src).expect("parse wat");
        let res = instrument_edge_coverage(&raw).expect("instrument BrTable");
        // entry (1) + 2 explicit br_table targets + 1 default arm = 4 distinct edges.
        assert_eq!(res.total_edges, 4);
    }

    #[test]
    fn filtered_cmplog_options_disable_or_cap_comparison_sites() {
        let wat_src = r#"
            (module
                (func (export "cmp_many") (param i32 i64) (result i32)
                    (drop (i32.eq (local.get 0) (i32.const 1)))
                    (drop (i32.ne (local.get 0) (i32.const 2)))
                    (drop (i32.lt_s (local.get 0) (i32.const 3)))
                    (drop (i64.gt_u (local.get 1) (i64.const 4)))
                    (i32.eqz (local.get 0))
                )
            )
        "#;
        let raw = wat::parse_str(wat_src).expect("parse wat");
        let full = instrument_edge_coverage(&raw).expect("default");
        assert_eq!(full.total_cmp_sites, 5);

        let disabled = instrument_edge_coverage_with_options(
            &raw,
            CoverageInstrumentOptions {
                enable_cmplog: false,
                max_cmplog_sites: MAX_CMPLOG_SITES,
            },
        )
        .expect("disabled");
        assert_eq!(disabled.total_cmp_sites, 0);
        assert_eq!(disabled.total_edges, full.total_edges);

        let capped = instrument_edge_coverage_with_options(
            &raw,
            CoverageInstrumentOptions {
                enable_cmplog: true,
                max_cmplog_sites: 2,
            },
        )
        .expect("capped");
        assert_eq!(capped.total_cmp_sites, 2);
        assert_eq!(capped.total_edges, full.total_edges);
    }

    #[test]
    fn coverage_reencoder_shifts_name_section_defined_function_indices_by_three() {
        let mut m = wasm_encoder::Module::new();
        let mut types = wasm_encoder::TypeSection::new();
        types.ty().function([], []);
        m.section(&types);

        let mut imports = wasm_encoder::ImportSection::new();
        imports.import("env", "host_fn", wasm_encoder::EntityType::Function(0));
        m.section(&imports);

        let mut funcs = wasm_encoder::FunctionSection::new();
        funcs.function(0);
        funcs.function(0);
        m.section(&funcs);

        let mut exports = wasm_encoder::ExportSection::new();
        exports.export("f1", ExportKind::Func, 1);
        m.section(&exports);

        let mut code = wasm_encoder::CodeSection::new();
        let mut f1 = wasm_encoder::Function::new([]);
        f1.instruction(&wasm_encoder::Instruction::End);
        code.function(&f1);
        let mut f2 = wasm_encoder::Function::new([]);
        f2.instruction(&wasm_encoder::Instruction::End);
        code.function(&f2);
        m.section(&code);

        let mut names = wasm_encoder::NameSection::new();
        let mut fn_names = wasm_encoder::NameMap::new();
        fn_names.append(0, "host_fn");
        fn_names.append(1, "defined_one");
        fn_names.append(2, "defined_two");
        names.functions(&fn_names);
        m.section(&names);

        let raw = m.finish();
        let res = instrument_edge_coverage(&raw).expect("instrument with name section");
        let shifted = scan_orig_func_names(&res.wasm);
        assert_eq!(shifted.get(&0).map(String::as_str), Some("host_fn"));
        assert_eq!(shifted.get(&4).map(String::as_str), Some("defined_one"));
        assert_eq!(shifted.get(&5).map(String::as_str), Some("defined_two"));
        assert!(!shifted.contains_key(&1));
        assert!(!shifted.contains_key(&2));
    }

    #[test]
    fn reserved_export_name_collision_with_wrong_kind_returns_error() {
        let wat_global_collision = r#"
            (module
              (memory (export "__detwasm_g0") 1)
              (global (mut i32) (i32.const 7))
            )
        "#;
        let wasm_g = wat::parse_str(wat_global_collision).unwrap();
        let err_g = export_mutable_globals(&wasm_g).unwrap_err();
        assert!(
            matches!(err_g, DetError::Instrument(ref msg) if msg.contains("__detwasm_g0")),
            "expected Instrument error for __detwasm_g0 collision, got {err_g:?}"
        );

        let wat_table_collision = r#"
            (module
              (table 1 funcref)
              (func (export "__detwasm_t0"))
            )
        "#;
        let wasm_t = wat::parse_str(wat_table_collision).unwrap();
        let err_t = export_mutable_globals(&wasm_t).unwrap_err();
        assert!(
            matches!(err_t, DetError::Instrument(ref msg) if msg.contains("__detwasm_t0")),
            "expected Instrument error for __detwasm_t0 collision, got {err_t:?}"
        );
    }

    #[test]
    fn reserved_func_export_wrong_index_and_preimported_cov_hooks_are_rejected() {
        // #9: `__detwasm_f0` pointing at func index 1 must be rejected when module has a table.
        let wrong_func_wat = r#"
            (module
              (table 1 funcref)
              (func $f0)
              (func $f1 (export "__detwasm_f0"))
            )
        "#;
        let wrong_func_wasm = wat::parse_str(wrong_func_wat).unwrap();
        let err = export_mutable_globals(&wrong_func_wasm).unwrap_err();
        assert!(
            err.to_string().contains("__detwasm_f0"),
            "expected reserved __detwasm_f0 collision error, got: {err}"
        );

        // #10: Pre-imported env::__detwasm_cov_hit / cmp hooks must be rejected by coverage pass.
        for hook in [
            r#"(import "env" "__detwasm_cov_hit" (func (param i32)))"#,
            r#"(import "env" "__detwasm_cmp_i32" (func (param i32 i32 i32)))"#,
            r#"(import "env" "__detwasm_cmp_i64" (func (param i32 i64 i64)))"#,
        ] {
            let wat_src = format!("(module {hook} (func (export \"f\")))");
            let wasm = wat::parse_str(&wat_src).unwrap();
            let err = instrument_edge_coverage(&wasm).unwrap_err();
            assert!(
                err.to_string().contains("reserved coverage hook"),
                "expected pre-imported hook rejection for {hook}, got: {err}"
            );
        }
    }

    #[test]
    fn reserved_global_export_wrong_index_rejected_even_when_target_already_exported() {
        let wasm = wat::parse_str(
            r#"(module
                (global (export "real_g0") (mut i32) (i32.const 0))
                (global (export "__detwasm_g0") (mut i32) (i32.const 1))
            )"#,
        )
        .unwrap();
        let err = export_mutable_globals(&wasm).unwrap_err();
        assert!(err.to_string().contains("__detwasm_g0"));
    }

    #[test]
    fn remap_frame_identifies_injected_coverage_and_cmplog_imports() {
        let mut map = InstrumentationMap {
            orig_imported_funcs: 2,
            injected_imports: 3,
            ..Default::default()
        };
        map.orig_func_names.insert(2, "guest_fn_0".into());

        let mut f0 = detwasm_types::WasmTrapFrame {
            func_index: 2,
            func_name: None,
            module_offset: None,
        };
        map.remap_frame(&mut f0);
        assert_eq!(f0.func_name.as_deref(), Some(DETWASM_COV_HIT_IMPORT));

        let mut f1 = detwasm_types::WasmTrapFrame {
            func_index: 3,
            func_name: None,
            module_offset: None,
        };
        map.remap_frame(&mut f1);
        assert_eq!(f1.func_name.as_deref(), Some(DETWASM_CMP_I32_IMPORT));

        let mut f2 = detwasm_types::WasmTrapFrame {
            func_index: 4,
            func_name: None,
            module_offset: None,
        };
        map.remap_frame(&mut f2);
        assert_eq!(f2.func_name.as_deref(), Some(DETWASM_CMP_I64_IMPORT));

        let mut fg = detwasm_types::WasmTrapFrame {
            func_index: 5,
            func_name: None,
            module_offset: None,
        };
        map.remap_frame(&mut fg);
        assert_eq!(fg.func_index, 2);
        assert_eq!(fg.func_name.as_deref(), Some("guest_fn_0"));
    }

    #[test]
    fn instrument_wasi_component_rewrites_and_validates_real_p2_and_p3_components() {
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
        let candidates = [
            workspace_root.join("target/guest_builds/wasip2_tokio_cluster/wasm32-wasip2/release/wasip2-tokio-cluster.wasm"),
            workspace_root.join("target/guest_builds/wasip3_tokio_cluster/wasm32-wasip3/release/wasip2-tokio-cluster.wasm"),
        ];
        for path in candidates {
            if !path.exists() {
                continue;
            }
            let bytes = std::fs::read(&path).expect("read guest component");
            let res = instrument_wasi_component(&bytes).expect("instrument component");
            assert!(
                res.instrumented_modules >= 1,
                "{}: expected >=1 instrumented user module",
                path.display()
            );
            assert!(
                res.total_edges > 100,
                "{}: expected >100 edges, got {}",
                path.display(),
                res.total_edges
            );
            assert!(
                res.total_cmp_sites > 0,
                "{}: expected >0 cmplog sites",
                path.display()
            );
        }
    }
}
