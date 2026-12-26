//! Guest programs: WASI preview 1 validation and program canister transformation.

mod chacha_link;
mod shim;
mod transform;

use wasm_encoder::ValType as EncValType;
use wasmparser::{Encoding, ExternalKind, Parser, Payload, TypeRef, ValidPayload, Validator, WasmFeatures};

use crate::error::ArgumentError;
use crate::ids::Vk;
use crate::signature::module_hash;
use crate::wasm::decode_wasm_module;

pub use transform::ProgramImage;

/// Maximum guest linear memory in bytes (64 MiB = 1,024 64 KiB Wasm pages).
pub const GUEST_MEMORY_LIMIT: usize = 64 * 1024 * 1024;
/// Maximum guest stdout length in bytes (1 MiB).
///
/// Leaves room under the 2 MiB IC response limit for the signatures returned with this stdout.
pub const GUEST_STDOUT_LIMIT: usize = 1024 * 1024;

const WASI_MODULE: &str = "wasi_snapshot_preview1";
const OFFLINE_CHECK_PRINCIPAL: &[u8] = b"aaaaa-aa";

/// Summary of a guest Wasm module that passed offline validation and canister transformation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuestInfo {
    /// 32-byte immutable verifying key (`BLAKE3` of the decompressed Wasm bytes).
    pub vk: Vk,
    /// Decompressed guest Wasm length in bytes.
    pub decompressed_bytes: usize,
    /// Transformed program-canister Wasm length in bytes.
    pub transformed_bytes: usize,
    /// Initial linear memory pages (64 KiB each) of the transformed program canister.
    pub initial_pages: u32,
}

/// Failure from [`check_guest`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GuestCheckError {
    /// Decompression, size-limit, or magic-header check failed.
    #[error(transparent)]
    Decode(#[from] ArgumentError),
    /// Guest validation or program-canister transformation failed.
    #[error("{0}")]
    InvalidGuest(String),
}

/// Explicit allowlist matching ICP's enabled core proposals (`dfinity/ic`
/// `rs/embedders/src/wasm_utils/validation.rs`) plus `COMPACT_IMPORTS` (`0x7F`/`0x7E`), which
/// `into_imports()` expands before namespace/name/signature checks and `transform_guest` re-encodes
/// as standard single imports before ICP sees the module. Using an allowlist ensures future
/// `wasmparser` defaults (such as `FUNCTION_REFERENCES`, `EXTENDED_CONST`, or `WIDE_ARITHMETIC`)
/// stay disabled until explicitly supported by the validator and transformer.
pub(super) fn wasm_features() -> WasmFeatures {
    WasmFeatures::FLOATS
        | WasmFeatures::MUTABLE_GLOBAL
        | WasmFeatures::SATURATING_FLOAT_TO_INT
        | WasmFeatures::SIGN_EXTENSION
        | WasmFeatures::MULTI_VALUE
        | WasmFeatures::BULK_MEMORY
        | WasmFeatures::REFERENCE_TYPES
        | WasmFeatures::TAIL_CALL
        | WasmFeatures::COMPACT_IMPORTS
}

fn val_type_eq(a: wasmparser::ValType, b: EncValType) -> bool {
    matches!(
        (a, b),
        (wasmparser::ValType::I32, EncValType::I32)
            | (wasmparser::ValType::I64, EncValType::I64)
            | (wasmparser::ValType::F32, EncValType::F32)
            | (wasmparser::ValType::F64, EncValType::F64)
    )
}

fn matches_signature(ty: &wasmparser::FuncType, params: &[EncValType], results: &[EncValType]) -> bool {
    ty.params().len() == params.len()
        && ty.results().len() == results.len()
        && ty
            .params()
            .iter()
            .zip(params)
            .all(|(&actual, &expected)| val_type_eq(actual, expected))
        && ty
            .results()
            .iter()
            .zip(results)
            .all(|(&actual, &expected)| val_type_eq(actual, expected))
}

/// Accepts only valid WASI preview 1 command modules that the program canister shim can link.
pub fn validate(wasm: &[u8]) -> Result<(), String> {
    let mut validator = Validator::new_with_features(wasm_features());
    let mut types = Vec::new();
    let mut func_types = Vec::new();
    let mut has_start = false;
    let mut has_memory = false;

    for payload in Parser::new(0).parse_all(wasm) {
        let payload = payload.map_err(|e| format!("invalid Wasm: {e}"))?;
        let valid = validator.payload(&payload).map_err(|e| format!("invalid Wasm: {e}"))?;
        if let ValidPayload::Func(to_validate, body) = valid {
            let mut func_validator = to_validate.into_validator(Default::default());
            func_validator
                .validate(&body)
                .map_err(|e| format!("invalid Wasm: {e}"))?;
            continue;
        }
        match payload {
            Payload::Version {
                encoding: Encoding::Module,
                ..
            } => {}
            Payload::Version { .. } => return Err("invalid Wasm: component modules are not supported".to_string()),
            Payload::TypeSection(section) => {
                for ty in section.into_iter_err_on_gc_types() {
                    types.push(ty.map_err(|e| format!("invalid Wasm: {e}"))?);
                }
            }
            Payload::ImportSection(section) => {
                for import in section.into_imports() {
                    let import = import.map_err(|e| format!("invalid Wasm: {e}"))?;
                    let (namespace, name) = (import.module, import.name);
                    if namespace != WASI_MODULE {
                        return Err(format!("import `{namespace}::{name}` is not from `{WASI_MODULE}`"));
                    }
                    let TypeRef::Func(type_idx) = import.ty else {
                        return Err(format!("import `{namespace}::{name}` is not a function"));
                    };
                    let ty = types
                        .get(type_idx as usize)
                        .ok_or_else(|| format!("invalid Wasm: missing type {type_idx}"))?;
                    match shim::wasi_signature(name) {
                        Some((params, results)) if matches_signature(ty, params, results) => {}
                        Some(_) => return Err(format!("import `{namespace}::{name}` has the wrong signature")),
                        None => {
                            return Err(format!("import `{namespace}::{name}` is not a WASI preview 1 function"));
                        }
                    }
                    func_types.push(type_idx);
                }
            }
            Payload::FunctionSection(section) => {
                for type_idx in section {
                    func_types.push(type_idx.map_err(|e| format!("invalid Wasm: {e}"))?);
                }
            }
            Payload::ExportSection(section) => {
                for export in section {
                    let export = export.map_err(|e| format!("invalid Wasm: {e}"))?;
                    match (export.name, export.kind) {
                        ("_start", ExternalKind::Func) => {
                            if let Some(&type_idx) = func_types.get(export.index as usize)
                                && let Some(ty) = types.get(type_idx as usize)
                                && ty.params().is_empty()
                                && ty.results().is_empty()
                            {
                                has_start = true;
                            }
                        }
                        ("memory", ExternalKind::Memory) => {
                            has_memory = true;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    if !has_start {
        return Err("missing the `_start: [] -> []` command entry point".to_string());
    }
    if !has_memory {
        return Err("missing the exported `memory`".to_string());
    }
    Ok(())
}

/// Validates and transforms a raw, gzipped, or xz-compressed WASI preview 1 guest module offline.
///
/// Decompresses gzip or xz input under the same 10 MiB limit as `deploy`, validates Wasm features,
/// imports, signatures, `_start`, and `memory`, then runs the exact deploy-time program-canister
/// transform against dummy canister id `aaaaa-aa`. Does not execute the guest or talk to the network.
pub fn check_guest(wasm: &[u8]) -> Result<GuestInfo, GuestCheckError> {
    let decompressed = decode_wasm_module(wasm)?;
    validate(&decompressed).map_err(GuestCheckError::InvalidGuest)?;
    let image =
        transform::transform_guest(&decompressed, OFFLINE_CHECK_PRINCIPAL).map_err(GuestCheckError::InvalidGuest)?;
    Ok(GuestInfo {
        vk: Vk::new(module_hash(&decompressed)),
        decompressed_bytes: decompressed.len(),
        transformed_bytes: image.wasm.len(),
        initial_pages: image.initial_pages,
    })
}

/// Internal hooks for the `teevm` canister crate so it shares this exact validation and
/// transformation pipeline without duplicating code.
#[doc(hidden)]
pub mod internal {
    pub use super::{GUEST_MEMORY_LIMIT, GUEST_STDOUT_LIMIT, ProgramImage, validate};

    pub const EMBEDDED_CHACHA_WASM: &[u8] = super::chacha_link::EMBEDDED_CHACHA_WASM;

    pub fn transform_with_chacha(
        wasm: &[u8],
        principal: &[u8],
        export_memory: bool,
        chacha_wasm: &[u8],
    ) -> Result<ProgramImage, String> {
        super::transform::transform_with_chacha(wasm, principal, export_memory, chacha_wasm)
    }

    pub fn check_chacha_layout(wasm: &[u8]) -> Result<(), String> {
        super::chacha_link::chacha_layout::check_layout(wasm)
    }

    pub fn wasi_entries() -> Vec<(
        &'static str,
        &'static [wasm_encoder::ValType],
        &'static [wasm_encoder::ValType],
    )> {
        super::shim::wasi_entries()
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::time::{Duration, Instant};

    use flate2::Compression;
    use flate2::write::GzEncoder;
    #[cfg(feature = "prove")]
    use lzma_rust2::{DICT_SIZE_MIN, XzOptions, XzWriter};
    use wasm_encoder::{
        BlockType, CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction, MemArg,
        MemorySection, MemoryType, Module, RawSection, TypeSection,
    };
    use wasmparser::Imports;

    use super::*;
    use crate::wasm::MAX_WASM_BYTES;

    fn minimal_guest() -> Vec<u8> {
        let mut types = TypeSection::new();
        types.ty().function([], []);
        let mut functions = FunctionSection::new();
        functions.function(0);
        let mut memories = MemorySection::new();
        memories.memory(MemoryType {
            minimum: 1,
            maximum: None,
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        let mut exports = ExportSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        exports.export("_start", ExportKind::Func, 0);
        let mut code = CodeSection::new();
        let mut func = Function::new([]);
        func.instruction(&Instruction::End);
        code.function(&func);

        let mut module = Module::new();
        module.section(&types);
        module.section(&functions);
        module.section(&memories);
        module.section(&exports);
        module.section(&code);
        module.finish()
    }

    fn compact_import_module(discriminator: u8, module_name: &str, items: &[(&str, u32)]) -> Vec<u8> {
        let mut types = TypeSection::new();
        types.ty().function([], [EncValType::I32]);
        types
            .ty()
            .function([EncValType::I32, EncValType::I32], [EncValType::I32]);
        types.ty().function([], []);

        let mut import_bytes = vec![1u8];
        let push_str = |buf: &mut Vec<u8>, s: &str| {
            buf.push(s.len() as u8);
            buf.extend_from_slice(s.as_bytes());
        };
        push_str(&mut import_bytes, module_name);
        import_bytes.push(0x00);
        import_bytes.push(discriminator);
        match discriminator {
            0x7F => {
                import_bytes.push(items.len() as u8);
                for &(name, ty) in items {
                    push_str(&mut import_bytes, name);
                    import_bytes.extend_from_slice(&[0x00, ty as u8]);
                }
            }
            0x7E => {
                let shared_ty = items[0].1;
                import_bytes.extend_from_slice(&[0x00, shared_ty as u8]);
                import_bytes.push(items.len() as u8);
                for &(name, ty) in items {
                    assert_eq!(ty, shared_ty);
                    push_str(&mut import_bytes, name);
                }
            }
            _ => unreachable!(),
        }

        let mut functions = FunctionSection::new();
        functions.function(2);

        let mut memories = MemorySection::new();
        memories.memory(MemoryType {
            minimum: 1,
            maximum: None,
            memory64: false,
            shared: false,
            page_size_log2: None,
        });

        let mut exports = ExportSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        exports.export("_start", ExportKind::Func, items.len() as u32);

        let mut code = CodeSection::new();
        let mut func = Function::new([]);
        func.instruction(&Instruction::End);
        code.function(&func);

        let mut module = Module::new();
        module.section(&types);
        module.section(&RawSection {
            id: 2,
            data: &import_bytes,
        });
        module.section(&functions);
        module.section(&memories);
        module.section(&exports);
        module.section(&code);
        module.finish()
    }

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn check_guest_accepts_raw_and_gzipped_modules() {
        let wasm = minimal_guest();
        let raw_info = check_guest(&wasm).expect("raw guest");
        let gz_info = check_guest(&gzip(&wasm)).expect("gzipped guest");
        assert_eq!(raw_info, gz_info);
        assert_eq!(raw_info.vk, Vk::new(module_hash(&wasm)));
        assert_eq!(raw_info.decompressed_bytes, wasm.len());
        assert!(raw_info.transformed_bytes > raw_info.decompressed_bytes);
        assert_eq!(raw_info.initial_pages, 1);

        #[cfg(feature = "prove")]
        {
            let mut options = XzOptions::with_preset(6);
            options.lzma_options.dict_size = u32::try_from(wasm.len())
                .unwrap_or(u32::MAX)
                .clamp(DICT_SIZE_MIN, options.lzma_options.dict_size);
            let mut encoder = XzWriter::new(Vec::new(), options).unwrap();
            encoder.write_all(&wasm).unwrap();
            let xz_wasm = encoder.finish().unwrap();
            let xz_info = check_guest(&xz_wasm).expect("xz guest");
            assert_eq!(raw_info, xz_info);
        }

        assert!(matches!(
            check_guest(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]),
            Err(GuestCheckError::Decode(ArgumentError::InvalidXz))
        ));
    }

    #[test]
    fn check_guest_accepts_compact_wasi_imports_and_emits_single_imports() {
        let cases: &[(u8, &[(&str, u32)])] = &[
            (0x7F, &[("sched_yield", 0), ("args_sizes_get", 1)]),
            (0x7E, &[("args_sizes_get", 1), ("environ_sizes_get", 1)]),
        ];
        for &(discriminator, items) in cases {
            let wasm = compact_import_module(discriminator, WASI_MODULE, items);
            Validator::new_with_features(WasmFeatures::all())
                .validate_all(&wasm)
                .expect("fixture must be valid Wasm");
            check_guest(&wasm).expect("compact imports must pass check_guest");
            let image = transform::transform_guest(&wasm, OFFLINE_CHECK_PRINCIPAL).expect("transform");
            let mut saw_import_section = false;
            for payload in Parser::new(0).parse_all(&image.wasm) {
                if let Payload::ImportSection(section) = payload.expect("transformed payload") {
                    saw_import_section = true;
                    for group in section {
                        assert!(
                            matches!(group.expect("transformed import"), Imports::Single(_, _)),
                            "transformed output must emit only standard single imports"
                        );
                    }
                }
            }
            assert!(saw_import_section);
        }
    }

    #[test]
    fn check_guest_rejects_oversized_and_invalid_modules() {
        let mut oversized = minimal_guest();
        oversized.resize(MAX_WASM_BYTES + 1, 0);
        assert!(matches!(
            check_guest(&oversized),
            Err(GuestCheckError::Decode(ArgumentError::WasmTooLarge { .. }))
        ));
        assert!(matches!(
            check_guest(&gzip(&oversized)),
            Err(GuestCheckError::Decode(ArgumentError::WasmTooLarge { .. }))
        ));
        assert!(matches!(
            check_guest(b"not wasm"),
            Err(GuestCheckError::Decode(ArgumentError::InvalidWasmMagic))
        ));
    }

    fn function_with_complexity(target: u64) -> Function {
        assert!(target >= 1);
        let pairs = (target - 1) / 51;
        let nops = (target - 1) % 51;
        let mut func = Function::new([]);
        for _ in 0..pairs {
            func.instruction(&Instruction::Block(BlockType::Empty));
            func.instruction(&Instruction::End);
        }
        for _ in 0..nops {
            func.instruction(&Instruction::Nop);
        }
        func.instruction(&Instruction::End);
        func
    }

    fn guest_with_functions(bodies: Vec<Function>) -> Vec<u8> {
        let mut types = TypeSection::new();
        types.ty().function([], []);
        let mut functions = FunctionSection::new();
        for _ in 0..bodies.len() {
            functions.function(0);
        }
        let mut memories = MemorySection::new();
        memories.memory(MemoryType {
            minimum: 1,
            maximum: None,
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        let mut exports = ExportSection::new();
        exports.export("memory", ExportKind::Memory, 0);
        exports.export("_start", ExportKind::Func, 0);
        let mut code = CodeSection::new();
        for body in &bodies {
            code.function(body);
        }
        let mut module = Module::new();
        module.section(&types);
        module.section(&functions);
        module.section(&memories);
        module.section(&exports);
        module.section(&code);
        module.finish()
    }

    #[test]
    fn complexity_limit_accepts_exact_cap_and_rejects_one_over() {
        let at_cap = guest_with_functions(vec![function_with_complexity(1_000_000)]);
        let image = transform::transform_guest(&at_cap, OFFLINE_CHECK_PRINCIPAL).expect("exact cap passes transform");
        assert_eq!(
            transform::max_function_complexity(&image.wasm).expect("measure"),
            (14, 1_000_000)
        );
        check_guest(&at_cap).expect("exact cap passes check_guest");

        let over_cap = guest_with_functions(vec![function_with_complexity(1_000_001)]);
        let err = transform::transform_guest(&over_cap, OFFLINE_CHECK_PRINCIPAL).expect_err("over cap fails transform");
        assert!(err.contains("function 14"), "{err}");
        assert!(err.contains("1000001"), "{err}");
        assert!(err.contains("1000000"), "{err}");

        let check_err = check_guest(&over_cap).expect_err("over cap fails check_guest");
        let check_msg = check_err.to_string();
        assert!(check_msg.contains("function 14"), "{check_msg}");
        assert!(check_msg.contains("1000001"), "{check_msg}");
        assert!(check_msg.contains("1000000"), "{check_msg}");
    }

    #[test]
    fn complexity_limit_reports_multiple_offending_functions() {
        let two_over = guest_with_functions(vec![
            function_with_complexity(1_000_001),
            function_with_complexity(1_000_002),
        ]);
        let err = transform::transform_guest(&two_over, OFFLINE_CHECK_PRINCIPAL).expect_err("two offenders");
        assert!(err.contains("14 (1000001)"), "{err}");
        assert!(err.contains("15 (1000002)"), "{err}");
        assert!(err.contains("1000000"), "{err}");

        let ten_over = guest_with_functions((0..10).map(|i| function_with_complexity(1_000_001 + i)).collect());
        let err = transform::transform_guest(&ten_over, OFFLINE_CHECK_PRINCIPAL).expect_err("ten offenders");
        assert!(err.contains("14 (1000001)"), "{err}");
        assert!(err.contains("21 (1000008)"), "{err}");
        assert!(err.contains("and 2 more"), "{err}");
        assert!(err.contains("1000000"), "{err}");
    }

    #[test]
    fn heavy_memory_function_stays_well_under_complexity_cap() {
        let mem = |offset: u64| MemArg {
            offset,
            align: 0,
            target: wasm_encoder::MemArgTarget::Memory(0),
            ordering: None,
        };
        let mut func = Function::new([]);
        for i in 0..4_386u32 {
            let offset = if i % 2 == 0 { 0 } else { u64::from((i % 16) + 1) };
            match i % 8 {
                0 => {
                    func.instruction(&Instruction::I32Const(0));
                    func.instruction(&Instruction::I32Load8U(mem(offset)));
                    func.instruction(&Instruction::Drop);
                }
                1 => {
                    func.instruction(&Instruction::I32Const(0));
                    func.instruction(&Instruction::I32Load16U(mem(offset)));
                    func.instruction(&Instruction::Drop);
                }
                2 => {
                    func.instruction(&Instruction::I32Const(0));
                    func.instruction(&Instruction::I32Load(mem(offset)));
                    func.instruction(&Instruction::Drop);
                }
                3 => {
                    func.instruction(&Instruction::I32Const(0));
                    func.instruction(&Instruction::I64Load(mem(offset)));
                    func.instruction(&Instruction::Drop);
                }
                4 => {
                    func.instruction(&Instruction::I32Const(0));
                    func.instruction(&Instruction::I32Const(1));
                    func.instruction(&Instruction::I32Store8(mem(offset)));
                }
                5 => {
                    func.instruction(&Instruction::I32Const(0));
                    func.instruction(&Instruction::I32Const(2));
                    func.instruction(&Instruction::I32Store16(mem(offset)));
                }
                6 => {
                    func.instruction(&Instruction::I32Const(0));
                    func.instruction(&Instruction::I32Const(4));
                    func.instruction(&Instruction::I32Store(mem(offset)));
                }
                _ => {
                    func.instruction(&Instruction::I32Const(0));
                    func.instruction(&Instruction::I64Const(8));
                    func.instruction(&Instruction::I64Store(mem(offset)));
                }
            }
        }
        func.instruction(&Instruction::End);

        let guest = guest_with_functions(vec![func]);
        let image = transform::transform_guest(&guest, OFFLINE_CHECK_PRINCIPAL).expect("heavy guest transforms");
        let (max_idx, max_score) = transform::max_function_complexity(&image.wasm).expect("complexity");
        assert_eq!(max_idx, 14);
        assert!(max_score < 25_000, "expected complexity < 25000, got {max_score}");
        let code_size = transform::code_section_size(&image.wasm);
        assert!(
            code_size > 0 && code_size < 128 * 1024,
            "unexpected code section size {code_size}"
        );
    }

    #[test]
    fn heavy_dynamic_memory_function_stays_well_under_complexity_cap() {
        let mem = |offset: u64| MemArg {
            offset,
            align: 0,
            target: wasm_encoder::MemArgTarget::Memory(0),
            ordering: None,
        };
        let mut func = Function::new([(1, EncValType::I32)]);
        for i in 0..4_386u32 {
            let offset = if i % 2 == 0 { 0 } else { u64::from((i % 16) + 1) };
            func.instruction(&Instruction::LocalGet(0));
            func.instruction(&Instruction::I32Const(1));
            func.instruction(&Instruction::I32Add);
            func.instruction(&Instruction::LocalTee(0));
            match i % 8 {
                0 => {
                    func.instruction(&Instruction::I32Load8U(mem(offset)));
                    func.instruction(&Instruction::Drop);
                }
                1 => {
                    func.instruction(&Instruction::I32Load16U(mem(offset)));
                    func.instruction(&Instruction::Drop);
                }
                2 => {
                    func.instruction(&Instruction::I32Load(mem(offset)));
                    func.instruction(&Instruction::Drop);
                }
                3 => {
                    func.instruction(&Instruction::I64Load(mem(offset)));
                    func.instruction(&Instruction::Drop);
                }
                4 => {
                    func.instruction(&Instruction::I32Const(1));
                    func.instruction(&Instruction::I32Store8(mem(offset)));
                }
                5 => {
                    func.instruction(&Instruction::I32Const(2));
                    func.instruction(&Instruction::I32Store16(mem(offset)));
                }
                6 => {
                    func.instruction(&Instruction::I32Const(4));
                    func.instruction(&Instruction::I32Store(mem(offset)));
                }
                _ => {
                    func.instruction(&Instruction::I64Const(8));
                    func.instruction(&Instruction::I64Store(mem(offset)));
                }
            }
        }
        func.instruction(&Instruction::End);

        let guest = guest_with_functions(vec![func]);
        let image =
            transform::transform_guest(&guest, OFFLINE_CHECK_PRINCIPAL).expect("dynamic heavy guest transforms");
        let (max_idx, max_score) = transform::max_function_complexity(&image.wasm).expect("complexity");
        assert_eq!(max_idx, 14);
        assert!(max_score < 100_000, "expected complexity < 100000, got {max_score}");
    }

    #[test]
    fn many_distinct_locals_in_one_block_transforms_in_linear_time() {
        let mem = MemArg {
            offset: 0,
            align: 2,
            target: wasm_encoder::MemArgTarget::Memory(0),
            ordering: None,
        };
        let mut func = Function::new([(9_990, EncValType::I32)]);
        for local in 0..9_990u32 {
            func.instruction(&Instruction::LocalGet(local));
            func.instruction(&Instruction::I32Load(mem));
            func.instruction(&Instruction::Drop);
        }
        // Also follow with many blocks to verify tracked-local maps stay bounded across control flow.
        for _ in 0..1_000 {
            func.instruction(&Instruction::Block(BlockType::Empty));
            func.instruction(&Instruction::End);
        }
        func.instruction(&Instruction::End);

        let guest = guest_with_functions(vec![func]);
        let start = Instant::now();
        let image = transform::transform_guest(&guest, OFFLINE_CHECK_PRINCIPAL)
            .expect("9990 distinct locals transform cleanly");
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(5),
            "expected linear-time transform for 9,990 distinct locals, took {elapsed:?}"
        );
        let (max_idx, max_score) = transform::max_function_complexity(&image.wasm).expect("complexity");
        assert_eq!(max_idx, 14);
        assert!(max_score < 200_000, "expected complexity < 200000, got {max_score}");
    }

    #[test]
    fn crafted_100k_straight_line_loads_stays_linear_on_deploy_path() {
        let mem = |offset: u64| MemArg {
            offset,
            align: 2,
            target: wasm_encoder::MemArgTarget::Memory(0),
            ordering: None,
        };
        // Shape A: 100,000 `local.get $p; i32.load; drop` on one local with increasing offsets.
        let mut single_local = Function::new([(1, EncValType::I32)]);
        for i in 0..100_000u32 {
            single_local.instruction(&Instruction::LocalGet(0));
            single_local.instruction(&Instruction::I32Load(mem(u64::from(i % 1024) * 4)));
            single_local.instruction(&Instruction::Drop);
        }
        single_local.instruction(&Instruction::End);
        let guest_a = guest_with_functions(vec![single_local]);
        let start_a = Instant::now();
        let image_a = transform::transform_guest(&guest_a, OFFLINE_CHECK_PRINCIPAL)
            .expect("100k hoisted single-local loads stay within complexity cap");
        assert!(
            start_a.elapsed() < Duration::from_secs(5),
            "expected linear-time transform for 100k single-local loads, took {:?}",
            start_a.elapsed()
        );
        let (_, score_a) = transform::max_function_complexity(&image_a.wasm).expect("complexity");
        // Single hoisted check covers all 100,000 loads (500,000 base + 11 for one check).
        assert!(score_a < 500_100, "expected hoisted complexity < 500100, got {score_a}");

        // Shape B: 100,000 loads rotating across 1,000 distinct locals and increasing offsets.
        let mut many_locals = Function::new([(1_000, EncValType::I32)]);
        for i in 0..100_000u32 {
            many_locals.instruction(&Instruction::LocalGet(i % 1_000));
            many_locals.instruction(&Instruction::I32Load(mem(u64::from(i % 1024) * 4)));
            many_locals.instruction(&Instruction::Drop);
        }
        many_locals.instruction(&Instruction::End);
        let guest_b = guest_with_functions(vec![many_locals]);
        let start_b = Instant::now();
        let result_b = transform::transform_guest(&guest_b, OFFLINE_CHECK_PRINCIPAL);
        assert!(
            start_b.elapsed() < Duration::from_secs(5),
            "expected linear-time transform for 100k multi-local loads, took {:?}",
            start_b.elapsed()
        );
        assert!(result_b.is_ok() || result_b.unwrap_err().contains("complexity"));
    }

    #[test]
    fn deeply_nested_loops_writing_distinct_locals_stay_linear() {
        let mem = MemArg {
            offset: 0,
            align: 2,
            target: wasm_encoder::MemArgTarget::Memory(0),
            ordering: None,
        };
        // Shape A: 10,000 nested loops each writing a distinct local (no memory accesses).
        let mut no_mem = Function::new([(10_000, EncValType::I32)]);
        for i in 0..10_000u32 {
            no_mem.instruction(&Instruction::Loop(BlockType::Empty));
            no_mem.instruction(&Instruction::I32Const(i as i32));
            no_mem.instruction(&Instruction::LocalSet(i));
        }
        for _ in 0..10_000 {
            no_mem.instruction(&Instruction::End);
        }
        no_mem.instruction(&Instruction::End);
        let guest_a = guest_with_functions(vec![no_mem]);
        let start_a = Instant::now();
        let res_a = transform::transform_guest(&guest_a, OFFLINE_CHECK_PRINCIPAL)
            .expect("10,000 nested loops without memory ops transform cleanly");
        assert!(
            start_a.elapsed() < Duration::from_secs(5),
            "expected linear-time transform for 10,000 nested loops without memory ops, took {:?}",
            start_a.elapsed()
        );
        assert!(!res_a.wasm.is_empty());

        // Shape B: 256 pre-checked locals entering 10,000 nested loops each writing a distinct local,
        // with a scalar load inside the innermost loop so full BoundsTracker indexing runs.
        let mut with_mem = Function::new([(10_000, EncValType::I32)]);
        for i in 0..256u32 {
            with_mem.instruction(&Instruction::LocalGet(i));
            with_mem.instruction(&Instruction::I32Load(mem));
            with_mem.instruction(&Instruction::Drop);
        }
        for i in 0..10_000u32 {
            with_mem.instruction(&Instruction::Loop(BlockType::Empty));
            with_mem.instruction(&Instruction::I32Const(i as i32));
            with_mem.instruction(&Instruction::LocalSet(i));
        }
        with_mem.instruction(&Instruction::LocalGet(0));
        with_mem.instruction(&Instruction::I32Load(mem));
        with_mem.instruction(&Instruction::Drop);
        for _ in 0..10_000 {
            with_mem.instruction(&Instruction::End);
        }
        with_mem.instruction(&Instruction::End);
        let guest_b = guest_with_functions(vec![with_mem]);
        let start_b = Instant::now();
        let res_b = transform::transform_guest(&guest_b, OFFLINE_CHECK_PRINCIPAL)
            .expect("10,000 nested loops with memory ops transform cleanly");
        assert!(
            start_b.elapsed() < Duration::from_secs(5),
            "expected linear-time transform for 10,000 nested loops with memory ops, took {:?}",
            start_b.elapsed()
        );
        assert!(!res_b.wasm.is_empty());

        // Shape C: Bulk memory without scalar loads must not panic on empty hoist table.
        let mut bulk_only = Function::new([]);
        bulk_only.instruction(&Instruction::I32Const(0));
        bulk_only.instruction(&Instruction::I32Const(0));
        bulk_only.instruction(&Instruction::I32Const(16));
        bulk_only.instruction(&Instruction::MemoryFill(0));
        bulk_only.instruction(&Instruction::End);
        let guest_c = guest_with_functions(vec![bulk_only]);
        transform::transform_guest(&guest_c, OFFLINE_CHECK_PRINCIPAL)
            .expect("bulk-only memory function transforms cleanly");
    }

    #[test]
    fn active_element_bounds_are_enforced_during_transform() {
        let build = |table_initial: u64, offset: i32, count: usize| {
            let mut types = TypeSection::new();
            types.ty().function([], []);
            let mut functions = FunctionSection::new();
            functions.function(0);
            functions.function(0);
            let mut tables = wasm_encoder::TableSection::new();
            tables.table(wasm_encoder::TableType {
                element_type: wasm_encoder::RefType::FUNCREF,
                minimum: table_initial,
                maximum: None,
                table64: false,
                shared: false,
            });
            let mut memories = MemorySection::new();
            memories.memory(MemoryType {
                minimum: 1,
                maximum: None,
                memory64: false,
                shared: false,
                page_size_log2: None,
            });
            let mut exports = ExportSection::new();
            exports.export("memory", ExportKind::Memory, 0);
            exports.export("_start", ExportKind::Func, 0);
            let mut elements = wasm_encoder::ElementSection::new();
            let funcs = vec![1u32; count];
            elements.active(
                Some(0),
                &wasm_encoder::ConstExpr::i32_const(offset),
                wasm_encoder::Elements::Functions(funcs.into()),
            );
            let mut code = CodeSection::new();
            for _ in 0..2 {
                let mut f = Function::new([]);
                f.instruction(&Instruction::End);
                code.function(&f);
            }
            let mut module = Module::new();
            module.section(&types);
            module.section(&functions);
            module.section(&tables);
            module.section(&memories);
            module.section(&exports);
            module.section(&elements);
            module.section(&code);
            module.finish()
        };

        // In-bounds active element and empty segment at exact table end succeed.
        check_guest(&build(1, 0, 1)).expect("offset 0 count 1 in size 1 table");
        check_guest(&build(1, 1, 0)).expect("empty segment at offset == table initial");

        // Out-of-bounds active elements fail before canister creation.
        for (size, offset, count) in [(1, 1, 1), (1, 2, 0), (1, -1, 1), (2, 1, 2)] {
            let err = check_guest(&build(size, offset, count))
                .expect_err(&format!("size={size} offset={offset} count={count} must be rejected"));
            assert!(err.to_string().contains("active element"), "unexpected error: {err}");
        }
    }

    #[test]
    fn too_many_functions_is_rejected_before_install() {
        let mut empty = Function::new([]);
        empty.instruction(&Instruction::End);
        let guest = guest_with_functions(vec![empty; 50_000]);
        let err = check_guest(&guest).expect_err("50,000 guest funcs plus shim exceeds IC 50,000 cap");
        assert!(err.to_string().contains("50000"), "{err}");
    }

    #[test]
    fn function_local_count_and_body_size_limits_are_enforced_before_install() {
        // Exact 10,000 locals without scratch locals succeeds.
        let mut at_local_cap = Function::new([(10_000, EncValType::I32)]);
        at_local_cap.instruction(&Instruction::End);
        check_guest(&guest_with_functions(vec![at_local_cap])).expect("10,000 locals passes");

        // 10,001 declared locals fails.
        let mut over_local_cap = Function::new([(10_001, EncValType::I32)]);
        over_local_cap.instruction(&Instruction::End);
        let err = check_guest(&guest_with_functions(vec![over_local_cap])).expect_err("10,001 locals fails");
        assert!(err.to_string().contains("10001 locals"), "{err}");
        assert!(err.to_string().contains("10000"), "{err}");

        // 10,000 declared locals plus a dynamic store (which allocates a transform scratch local) fails.
        let mut scratch_overflow = Function::new([(10_000, EncValType::I32)]);
        scratch_overflow.instruction(&Instruction::LocalGet(0));
        scratch_overflow.instruction(&Instruction::I32Const(1));
        scratch_overflow.instruction(&Instruction::I32Add);
        scratch_overflow.instruction(&Instruction::I32Const(1));
        scratch_overflow.instruction(&Instruction::I32Store(MemArg {
            offset: 0,
            align: 2,
            target: wasm_encoder::MemArgTarget::Memory(0),
            ordering: None,
        }));
        scratch_overflow.instruction(&Instruction::End);
        let err = check_guest(&guest_with_functions(vec![scratch_overflow]))
            .expect_err("10,000 locals + transform scratch local exceeds 10,000");
        assert!(err.to_string().contains("locals"), "{err}");
        assert!(err.to_string().contains("10000"), "{err}");

        // Exact 1,000,000 instructions (999,999 `nop`s + `end`) succeeds.
        let mut at_insn_cap = Function::new([]);
        for _ in 0..999_999 {
            at_insn_cap.instruction(&Instruction::Nop);
        }
        at_insn_cap.instruction(&Instruction::End);
        check_guest(&guest_with_functions(vec![at_insn_cap])).expect("1,000,000 instructions passes");

        // 1,000,001 instructions (1,000,000 `nop`s + `end`) fails.
        let mut over_insn_cap = Function::new([]);
        for _ in 0..1_000_000 {
            over_insn_cap.instruction(&Instruction::Nop);
        }
        over_insn_cap.instruction(&Instruction::End);
        let err = check_guest(&guest_with_functions(vec![over_insn_cap])).expect_err("1,000,001 instructions fails");
        assert!(err.to_string().contains("1000001 instructions"), "{err}");
        assert!(err.to_string().contains("1000000"), "{err}");

        // Valid wide-encoding function: 400,000 `i64.const 128; drop` pairs (~800,001 instructions,
        // > 1,000,000 encoded bytes) must not be falsely rejected.
        let mut wide_valid = Function::new([]);
        for _ in 0..400_000 {
            wide_valid.instruction(&Instruction::I64Const(128));
            wide_valid.instruction(&Instruction::Drop);
        }
        wide_valid.instruction(&Instruction::End);
        let wide_guest = guest_with_functions(vec![wide_valid]);
        assert!(
            wide_guest.len() > 1_000_000,
            "wide valid guest should exceed 1,000,000 encoded bytes, got {}",
            wide_guest.len()
        );
        check_guest(&wide_guest).expect("800,001 instructions with >1,000,000 encoded bytes passes");
    }

    #[test]
    fn reference_type_globals_are_rejected_before_install() {
        for (vt, heap) in [
            (EncValType::FUNCREF, wasm_encoder::HeapType::FUNC),
            (EncValType::EXTERNREF, wasm_encoder::HeapType::EXTERN),
        ] {
            let mut types = TypeSection::new();
            types.ty().function([], []);
            let mut functions = FunctionSection::new();
            functions.function(0);
            let mut memories = MemorySection::new();
            memories.memory(MemoryType {
                minimum: 1,
                maximum: None,
                memory64: false,
                shared: false,
                page_size_log2: None,
            });
            let mut globals = wasm_encoder::GlobalSection::new();
            globals.global(
                wasm_encoder::GlobalType {
                    val_type: vt,
                    mutable: false,
                    shared: false,
                },
                &wasm_encoder::ConstExpr::ref_null(heap),
            );
            let mut exports = ExportSection::new();
            exports.export("memory", ExportKind::Memory, 0);
            exports.export("_start", ExportKind::Func, 0);
            let mut code = CodeSection::new();
            let mut f = Function::new([]);
            f.instruction(&Instruction::End);
            code.function(&f);
            let mut module = Module::new();
            module.section(&types);
            module.section(&functions);
            module.section(&memories);
            module.section(&globals);
            module.section(&exports);
            module.section(&code);
            let wasm = module.finish();

            let err = check_guest(&wasm).expect_err(&format!("{vt:?} global must be rejected"));
            if vt == EncValType::FUNCREF {
                assert!(err.to_string().contains("unsupported global type"), "{vt:?}: {err}");
            }
            let transform_err = transform::transform_guest(&wasm, OFFLINE_CHECK_PRINCIPAL)
                .expect_err(&format!("{vt:?} global must be rejected by transform"));
            assert!(
                transform_err.contains("unsupported global type"),
                "{vt:?}: {transform_err}"
            );
        }
    }
}
