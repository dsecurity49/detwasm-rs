#![deny(clippy::disallowed_types)]

use detwasm_types::DetError;
use wasm_encoder::{ExportKind, ExportSection, Module, RawSection};
use wasmparser::{ExternalKind, Parser, Payload};

/// Prefix for synthesized exports of private mutable globals (e.g. `__stack_pointer`).
pub const DETWASM_GLOBAL_EXPORT_PREFIX: &str = "__detwasm_g";

/// Prefix for synthesized exports of private indirect-call / reference tables (Blueprint Hole #1).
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
pub fn export_mutable_globals(wasm_bytes: &[u8]) -> Result<Vec<u8>, DetError> {
    let mut num_imported_globals: u32 = 0;
    let mut num_imported_tables: u32 = 0;
    let mut num_imported_funcs: u32 = 0;
    let mut num_defined_funcs: u32 = 0;
    let mut mutable_global_indices: Vec<u32> = Vec::new();
    let mut table_indices: Vec<u32> = Vec::new();
    let mut already_exported_globals: Vec<u32> = Vec::new();
    let mut already_exported_tables: Vec<u32> = Vec::new();
    let mut existing_export_names: Vec<String> = Vec::new();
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
                for imp in reader {
                    let imp = imp.map_err(|e| DetError::Instrument(e.to_string()))?;
                    match imp.ty {
                        wasmparser::TypeRef::Global(_) => num_imported_globals += 1,
                        wasmparser::TypeRef::Table(_) => num_imported_tables += 1,
                        wasmparser::TypeRef::Func(_) => num_imported_funcs += 1,
                        _ => {}
                    }
                }
                raw_sections.push((wasm_encoder::SectionId::Import as u8, &wasm_bytes[range]));
            }
            Payload::FunctionSection(reader) => {
                let range = reader.range();
                num_defined_funcs = reader.count();
                raw_sections.push((wasm_encoder::SectionId::Function as u8, &wasm_bytes[range]));
            }
            Payload::TableSection(reader) => {
                let range = reader.range();
                for (i, tbl) in reader.into_iter().enumerate() {
                    let _ = tbl.map_err(|e| DetError::Instrument(e.to_string()))?;
                    table_indices.push(num_imported_tables + i as u32);
                }
                raw_sections.push((wasm_encoder::SectionId::Table as u8, &wasm_bytes[range]));
            }
            Payload::GlobalSection(reader) => {
                let range = reader.range();
                for (i, glob) in reader.into_iter().enumerate() {
                    let glob = glob.map_err(|e| DetError::Instrument(e.to_string()))?;
                    if glob.ty.mutable {
                        mutable_global_indices.push(num_imported_globals + i as u32);
                    }
                }
                raw_sections.push((wasm_encoder::SectionId::Global as u8, &wasm_bytes[range]));
            }
            Payload::ExportSection(reader) => {
                has_export_section = true;
                for exp in reader {
                    let exp = exp.map_err(|e| DetError::Instrument(e.to_string()))?;
                    let kind = match exp.kind {
                        ExternalKind::Func => ExportKind::Func,
                        ExternalKind::Table => {
                            already_exported_tables.push(exp.index);
                            ExportKind::Table
                        }
                        ExternalKind::Memory => ExportKind::Memory,
                        ExternalKind::Global => {
                            already_exported_globals.push(exp.index);
                            ExportKind::Global
                        }
                        ExternalKind::Tag => ExportKind::Tag,
                    };
                    existing_export_names.push(exp.name.to_string());
                    existing_exports.push((exp.name.to_string(), kind, exp.index));
                }
                raw_sections.push((wasm_encoder::SectionId::Export as u8, &[]));
            }
            other => {
                if let Some((id, range)) = other.as_section() {
                    raw_sections.push((id, &wasm_bytes[range]));
                }
            }
        }
    }

    let missing_globals: Vec<u32> = mutable_global_indices
        .into_iter()
        .filter(|idx| {
            !already_exported_globals.contains(idx)
                && !existing_export_names.contains(&format!("{DETWASM_GLOBAL_EXPORT_PREFIX}{idx}"))
        })
        .collect();
    let has_any_tables = !table_indices.is_empty() || num_imported_tables > 0;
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

#[cfg(test)]
mod tests {
    use super::*;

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

        let mut exported_names = Vec::new();
        for payload in Parser::new(0).parse_all(&patched) {
            if let Payload::ExportSection(reader) = payload.expect("valid patched wasm") {
                for exp in reader {
                    let exp = exp.expect("export");
                    exported_names.push(exp.name.to_string());
                }
            }
        }
        assert!(exported_names.contains(&"noop".to_string()));
        assert!(exported_names.contains(&format!("{DETWASM_GLOBAL_EXPORT_PREFIX}0")));
        assert!(exported_names.contains(&format!("{DETWASM_TABLE_EXPORT_PREFIX}0")));
        assert!(exported_names.contains(&format!("{DETWASM_FUNC_EXPORT_PREFIX}0")));
        // Immutable global 1 should NOT be exported.
        assert!(!exported_names.contains(&format!("{DETWASM_GLOBAL_EXPORT_PREFIX}1")));
    }
}
