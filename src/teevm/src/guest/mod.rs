//! Guest programs: WASI preview 1 validation and program canister transformation.

mod chacha_link;
#[cfg(test)]
mod ic0_host;
mod shim;
mod transform;

pub(crate) use transform::transform_guest;
#[cfg(not(target_family = "wasm"))]
pub(crate) use transform::transform_guest_for_host;

use wasm_encoder::ValType as EncValType;
use wasmparser::{Encoding, ExternalKind, Parser, Payload, TypeRef, ValidPayload, Validator, WasmFeatures};

pub const GUEST_MEMORY_LIMIT: usize = 64 * 1024 * 1024;
/// Leaves room under the 2 MiB IC response limit for the signatures returned with this stdout.
pub const STDOUT_LIMIT: usize = 1024 * 1024;

const WASI_MODULE: &str = "wasi_snapshot_preview1";

/// Compact imports (`0x7F`/`0x7E`) are intentionally accepted: `into_imports()` expands groups
/// before every WASI namespace, name, and signature check, and `transform_guest` re-encodes them
/// as standard single imports before ICP sees the module. `WIDE_ARITHMETIC` stays excluded because
/// ICP does not support it yet (`wasm_wide_arithmetic(false)` in `dfinity/ic`).
fn wasm_features() -> WasmFeatures {
    WasmFeatures::default().difference(
        WasmFeatures::MULTI_MEMORY
            | WasmFeatures::CUSTOM_PAGE_SIZES
            | WasmFeatures::MEMORY64
            | WasmFeatures::COMPONENT_MODEL
            | WasmFeatures::THREADS
            | WasmFeatures::SHARED_EVERYTHING_THREADS
            | WasmFeatures::GC
            | WasmFeatures::EXCEPTIONS
            | WasmFeatures::LEGACY_EXCEPTIONS
            | WasmFeatures::SIMD
            | WasmFeatures::RELAXED_SIMD
            | WasmFeatures::WIDE_ARITHMETIC,
    )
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

#[cfg(test)]
mod tests {
    use wasm_encoder::{
        CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction, MemorySection, MemoryType,
        Module, RawSection, TypeSection,
    };
    use wasmparser::Imports;

    use super::*;

    fn cat(exit: i32) -> Vec<u8> {
        wat::parse_str(format!(
            r#"(module
                (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "proc_exit" (func $proc_exit (param i32)))
                (memory (export "memory") 1)
                (func (export "_start")
                    (local $n i32)
                    (loop $copy
                        (i32.store (i32.const 0) (i32.const 64))
                        (i32.store (i32.const 4) (i32.const 1024))
                        (drop (call $fd_read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
                        (local.set $n (i32.load (i32.const 8)))
                        (if (local.get $n)
                            (then
                                (i32.store (i32.const 4) (local.get $n))
                                (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
                                (br $copy))))
                    (call $proc_exit (i32.const {exit}))))"#
        ))
        .unwrap()
    }

    const ECHO_ARGS: &str = r#"(module
        (import "wasi_snapshot_preview1" "args_sizes_get" (func $sizes (param i32 i32) (result i32)))
        (import "wasi_snapshot_preview1" "args_get" (func $args (param i32 i32) (result i32)))
        (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
        (memory (export "memory") 1)
        (func (export "_start")
            (drop (call $sizes (i32.const 0) (i32.const 4)))
            (drop (call $args (i32.const 16) (i32.const 256)))
            (i32.store (i32.const 8) (i32.const 256))
            (i32.store (i32.const 12) (i32.load (i32.const 4)))
            (drop (call $fd_write (i32.const 1) (i32.const 8) (i32.const 1) (i32.const 0)))))"#;

    #[test]
    fn accepts_wasi_command() {
        assert_eq!(validate(&cat(0)), Ok(()));
        assert_eq!(validate(&wat::parse_str(ECHO_ARGS).unwrap()), Ok(()));
    }

    #[test]
    fn rejects_invalid_and_non_wasi_modules() {
        let reject = |wat: &str| validate(&wat::parse_str(wat).unwrap()).unwrap_err();

        assert!(validate(b"not wasm").unwrap_err().starts_with("invalid Wasm"));
        assert!(
            reject(r#"(module (import "env" "f" (func)) (memory (export "memory") 1) (func (export "_start")))"#)
                .contains("not from")
        );
        assert!(
            reject(r#"(module (import "wasi_snapshot_preview1" "fd_write" (func (param i32))) (memory (export "memory") 1) (func (export "_start")))"#)
                .contains("wrong signature")
        );
        assert!(
            reject(r#"(module (import "wasi_snapshot_preview1" "nope" (func)) (memory (export "memory") 1) (func (export "_start")))"#)
                .contains("not a WASI preview 1 function")
        );
        assert!(
            reject(r#"(module (import "wasi_snapshot_preview1" "memory" (memory 1)) (func (export "_start")))"#)
                .contains("not a function")
        );
        assert!(reject(r#"(module (memory (export "memory") 1))"#).contains("_start"));
        assert!(
            reject(r#"(module (memory (export "memory") 1) (func (export "_start") (param i32)))"#).contains("_start")
        );
        assert!(reject(r#"(module (func (export "_start")))"#).contains("memory"));
        assert!(
            reject(r#"(module (memory (export "memory") 1) (memory 1) (func (export "_start")))"#)
                .starts_with("invalid Wasm")
        );
        assert!(
            reject(r#"(module (memory (export "memory") i64 1) (func (export "_start")))"#).starts_with("invalid Wasm")
        );
        assert!(
            reject(
                r#"(module (memory (export "memory") 1) (func (export "_start") (drop (v128.const i32x4 0 0 0 0))))"#
            )
            .starts_with("invalid Wasm")
        );
        assert!(
            reject(
                r#"(module (memory (export "memory") 1) (func (export "_start") (drop (i64.add128 (i64.const 0) (i64.const 0) (i64.const 0) (i64.const 0))) (drop)))"#
            )
            .starts_with("invalid Wasm")
        );
    }

    #[test]
    fn wasi_table_is_exactly_preview1() {
        let names: Vec<_> = shim::wasi_entries().into_iter().map(|(name, _, _)| name).collect();
        assert_eq!(
            names,
            [
                "args_get",
                "args_sizes_get",
                "environ_get",
                "environ_sizes_get",
                "clock_res_get",
                "clock_time_get",
                "fd_advise",
                "fd_allocate",
                "fd_close",
                "fd_datasync",
                "fd_fdstat_get",
                "fd_fdstat_set_flags",
                "fd_fdstat_set_rights",
                "fd_filestat_get",
                "fd_filestat_set_size",
                "fd_filestat_set_times",
                "fd_pread",
                "fd_prestat_get",
                "fd_prestat_dir_name",
                "fd_pwrite",
                "fd_read",
                "fd_readdir",
                "fd_renumber",
                "fd_seek",
                "fd_sync",
                "fd_tell",
                "fd_write",
                "path_create_directory",
                "path_filestat_get",
                "path_filestat_set_times",
                "path_link",
                "path_open",
                "path_readlink",
                "path_remove_directory",
                "path_rename",
                "path_symlink",
                "path_unlink_file",
                "poll_oneoff",
                "proc_exit",
                "proc_raise",
                "sched_yield",
                "random_get",
                "sock_accept",
                "sock_recv",
                "sock_send",
                "sock_shutdown",
            ]
        );
    }

    #[test]
    fn every_wasi_function_links() {
        let imports: String = shim::wasi_entries()
            .into_iter()
            .map(|(name, params, results)| {
                let ty = |kw: &str, types: &[EncValType]| {
                    let names: Vec<_> = types.iter().map(|t| format!("{t:?}").to_lowercase()).collect();
                    format!("({kw} {})", names.join(" "))
                };
                format!(
                    r#"(import "wasi_snapshot_preview1" "{name}" (func {} {}))"#,
                    ty("param", params),
                    ty("result", results)
                )
            })
            .collect();
        let wasm = wat::parse_str(format!(
            r#"(module {imports} (memory (export "memory") 1) (func (export "_start")))"#
        ))
        .unwrap();

        assert_eq!(validate(&wasm), Ok(()));
        assert!(transform_guest(&wasm, b"aaaaa-aa").is_ok());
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

    #[test]
    fn accepts_valid_compact_wasi_imports_and_emits_single_imports() {
        let cases: &[(u8, &[(&str, u32)])] = &[
            (0x7F, &[("sched_yield", 0), ("args_sizes_get", 1)]),
            (0x7E, &[("args_sizes_get", 1), ("environ_sizes_get", 1)]),
        ];
        for &(discriminator, items) in cases {
            let wasm = compact_import_module(discriminator, WASI_MODULE, items);
            Validator::new_with_features(WasmFeatures::all())
                .validate_all(&wasm)
                .expect("fixture must be valid Wasm");
            assert_eq!(validate(&wasm), Ok(()));
            let image = transform_guest(&wasm, b"aaaaa-aa").expect("transform must accept compact imports");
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
    fn rejects_disallowed_or_wrong_signature_compact_imports() {
        for discriminator in [0x7F, 0x7E] {
            let wrong_module = compact_import_module(discriminator, "env", &[("sched_yield", 0)]);
            Validator::new_with_features(WasmFeatures::all())
                .validate_all(&wrong_module)
                .expect("wrong-module fixture must be valid Wasm");
            assert!(validate(&wrong_module).unwrap_err().contains("not from"));

            let unknown_fn = compact_import_module(discriminator, WASI_MODULE, &[("args_sizes_get", 1), ("nope", 1)]);
            Validator::new_with_features(WasmFeatures::all())
                .validate_all(&unknown_fn)
                .expect("unknown-fn fixture must be valid Wasm");
            assert!(
                validate(&unknown_fn)
                    .unwrap_err()
                    .contains("not a WASI preview 1 function")
            );
        }

        let wrong_sig_compact1 = compact_import_module(0x7F, WASI_MODULE, &[("sched_yield", 0), ("args_sizes_get", 2)]);
        Validator::new_with_features(WasmFeatures::all())
            .validate_all(&wrong_sig_compact1)
            .expect("wrong-sig compact1 fixture must be valid Wasm");
        assert!(validate(&wrong_sig_compact1).unwrap_err().contains("wrong signature"));

        let wrong_sig_compact2 = compact_import_module(0x7E, WASI_MODULE, &[("sched_yield", 2), ("args_sizes_get", 2)]);
        Validator::new_with_features(WasmFeatures::all())
            .validate_all(&wrong_sig_compact2)
            .expect("wrong-sig compact2 fixture must be valid Wasm");
        assert!(validate(&wrong_sig_compact2).unwrap_err().contains("wrong signature"));
    }
}
