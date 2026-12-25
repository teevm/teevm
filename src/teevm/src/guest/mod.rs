//! Guest programs: WASI preview 1 validation and program canister transformation.
//!
//! The implementation lives in `teevm-core` (behind its opt-in `check-guest` feature) so the
//! canister, Rust clients, WASI component, and CLI share one validator and transformer.

#[cfg(test)]
mod ic0_host;

pub use teevm_core::guest_internal::{GUEST_MEMORY_LIMIT, GUEST_STDOUT_LIMIT as STDOUT_LIMIT, ProgramImage, validate};

const BUILT_CHACHA_WASM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/guest_chacha.wasm"));

pub(crate) fn transform_guest(wasm: &[u8], principal: &[u8]) -> Result<ProgramImage, String> {
    teevm_core::guest_internal::transform_with_chacha(wasm, principal, false, BUILT_CHACHA_WASM)
}

#[cfg(not(target_family = "wasm"))]
pub(crate) fn transform_guest_for_host(wasm: &[u8], principal: &[u8]) -> Result<Vec<u8>, String> {
    Ok(teevm_core::guest_internal::transform_with_chacha(wasm, principal, true, BUILT_CHACHA_WASM)?.wasm)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use rand_core::RngCore;
    use teevm_core::guest_internal::{EMBEDDED_CHACHA_WASM, check_chacha_layout, transform_with_chacha, wasi_entries};
    use teevm_hedge::ZeroizingChaCha20;
    use wasm_encoder::{
        BlockType, CodeSection, ExportKind, ExportSection, Function, FunctionSection, Instruction, MemorySection,
        MemoryType, Module, RawSection, TypeSection, ValType as EncValType,
    };
    use wasmparser::{ElementItems, Imports, Operator, Parser, Payload, Validator, WasmFeatures};

    use super::ic0_host::{Session, stdout};
    use super::*;
    use crate::api::{Error, SignatureScheme};
    use crate::program_canister::{GuestOutput, parse_reply};
    use crate::secrets::DecryptionKey;

    const WASI_MODULE: &str = "wasi_snapshot_preview1";

    fn transform(wasm: &[u8], principal: &[u8], export_memory: bool) -> Result<ProgramImage, String> {
        transform_with_chacha(wasm, principal, export_memory, BUILT_CHACHA_WASM)
    }

    #[test]
    fn shipped_guest_chacha_matches_teevm_core_embedded() {
        check_chacha_layout(BUILT_CHACHA_WASM).expect("shipped guest-chacha");
        assert_eq!(
            BUILT_CHACHA_WASM, EMBEDDED_CHACHA_WASM,
            "clients/rust/teevm-core/src/guest/guest_chacha.wasm drifted from src/guest-chacha"
        );
    }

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
        let names: Vec<_> = wasi_entries().into_iter().map(|(name, _, _)| name).collect();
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
        let imports: String = wasi_entries()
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

    fn open(text: &str) -> Result<Session, String> {
        let image = transform(&wat(text), b"aaaaa-aa", true)?;
        Session::open(&image.wasm, b"aaaaa-aa")
    }

    fn call(session: &mut Session, seed: &[u8; 32], stdin: &[u8]) -> Result<Vec<u8>, String> {
        session.call(seed, stdin)
    }

    fn exec_guest(text: &str) -> Result<Vec<u8>, String> {
        call(&mut open(text)?, &[0; 32], &[])
    }

    fn wat(text: &str) -> Vec<u8> {
        wat::parse_str(text).expect("wat")
    }

    fn input_has_ref_func_elem(wasm: &[u8]) -> bool {
        for payload in Parser::new(0).parse_all(wasm) {
            let Ok(Payload::ElementSection(reader)) = payload else {
                continue;
            };
            for element in reader {
                let ElementItems::Expressions(_, exprs) = element.expect("element").items else {
                    continue;
                };
                for expr in exprs {
                    for op in expr.expect("expr").get_operators_reader() {
                        if matches!(op.expect("op"), Operator::RefFunc { .. }) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    fn ref_funcs(wasm: &[u8]) -> Vec<u32> {
        let mut found = Vec::new();
        for payload in Parser::new(0).parse_all(wasm) {
            match payload.expect("payload") {
                Payload::CodeSectionEntry(body) => {
                    for op in body.get_operators_reader().expect("operators") {
                        if let Operator::RefFunc { function_index } = op.expect("op") {
                            found.push(function_index);
                        }
                    }
                }
                Payload::ElementSection(reader) => {
                    for element in reader {
                        match element.expect("element").items {
                            ElementItems::Functions(funcs) => {
                                for func in funcs {
                                    found.push(func.expect("func"));
                                }
                            }
                            ElementItems::Expressions(_, exprs) => {
                                for expr in exprs {
                                    for op in expr.expect("expr").get_operators_reader() {
                                        if let Operator::RefFunc { function_index } = op.expect("op") {
                                            found.push(function_index);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Payload::GlobalSection(reader) => {
                    for global in reader {
                        for op in global.expect("global").init_expr.get_operators_reader() {
                            if let Operator::RefFunc { function_index } = op.expect("op") {
                                found.push(function_index);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        found
    }

    fn has_table_op(wasm: &[u8], kind: fn(&Operator) -> bool) -> bool {
        for payload in Parser::new(0).parse_all(wasm) {
            let Ok(Payload::CodeSectionEntry(body)) = payload else {
                continue;
            };
            for op in body.get_operators_reader().expect("operators") {
                if kind(&op.expect("op")) {
                    return true;
                }
            }
        }
        false
    }

    #[test]
    fn elem_expressions_remap_ref_func_and_table_ops_cannot_reach_shims() {
        let wasm = wat(r#"(module
                (memory (export "memory") 1)
                (table 2 funcref)
                (func $other)
                (func (export "_start"))
                (elem (offset (i32.const 0)) funcref (item (ref.func $other)))
                (elem declare func $other))"#);
        assert!(
            input_has_ref_func_elem(&wasm),
            "the fixture must use an elem expression"
        );
        let image = transform(&wasm, &[9, 8, 7], false).expect("transform");
        assert!(!has_table_op(&image.wasm, |op| {
            matches!(
                op,
                Operator::TableGet { .. }
                    | Operator::TableSet { .. }
                    | Operator::TableFill { .. }
                    | Operator::TableCopy { .. }
                    | Operator::TableInit { .. }
                    | Operator::TableGrow { .. }
                    | Operator::TableSize { .. }
            )
        }));
        let refs = ref_funcs(&image.wasm);
        assert!(!refs.is_empty());
        for index in refs {
            assert!(
                (image.guest_lo..image.guest_hi).contains(&index),
                "ref.func {index} is outside guest functions {}..{}",
                image.guest_lo,
                image.guest_hi
            );
        }
    }

    #[test]
    fn table_grow_is_rejected() {
        let wasm = wat(r#"(module
                (memory (export "memory") 1)
                (table 1 funcref)
                (func (export "_start")
                    (drop (table.grow (ref.null func) (i32.const 0)))))"#);
        let err = transform(&wasm, &[], false).expect_err("table.grow");
        assert!(err.contains("table instructions"), "{err}");
    }

    #[test]
    fn duplicate_indirect_type_still_checks_exit() {
        let wasm = wat(r#"(module
                (type $a (func))
                (type $b (func))
                (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
                (memory (export "memory") 1)
                (table 1 funcref)
                (func $wrap (type $a)
                    (call $exit (i32.const 0)))
                (func (export "_start")
                    (call_indirect (type $b) (i32.const 0))
                    (unreachable))
                (elem (i32.const 0) $wrap))"#);
        let image = transform(&wasm, &[], false).expect("transform");
        let mut bodies = 0u32;
        let mut saw_exit_check = false;
        for payload in Parser::new(0).parse_all(&image.wasm) {
            let Ok(Payload::CodeSectionEntry(body)) = payload else {
                continue;
            };
            if bodies == 1 {
                for op in body.get_operators_reader().expect("operators") {
                    if matches!(op.expect("op"), Operator::GlobalGet { .. }) {
                        saw_exit_check = true;
                    }
                }
                break;
            }
            bodies += 1;
        }
        assert!(saw_exit_check, "the indirect exit check is missing");
    }

    #[test]
    fn ref_func_cannot_target_an_import() {
        let wasm = wat(r#"(module
                (import "wasi_snapshot_preview1" "fd_write"
                    (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (func (export "_start")
                    (drop (ref.func $fd_write))))"#);
        let err = transform(&wasm, &[], false).expect_err("import ref.func");
        assert!(err.contains("cannot target a shim or import"), "{err}");
    }

    #[test]
    fn a_wasi_command_exports_only_exec_and_inspect() {
        let wasm = wat(r#"(module
                (import "wasi_snapshot_preview1" "fd_write"
                    (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (data (i32.const 64) "hi")
                (func (export "_start")
                    (i32.store (i32.const 0) (i32.const 64))
                    (i32.store (i32.const 4) (i32.const 2))
                    (drop (call $fd_write
                        (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#);
        let image = transform(&wasm, b"aaaaa-aa", false).expect("transform");
        let mut names = Vec::new();
        for payload in Parser::new(0).parse_all(&image.wasm) {
            let Ok(Payload::ExportSection(reader)) = payload else {
                continue;
            };
            for export in reader {
                names.push(export.expect("export").name.to_string());
            }
        }
        assert_eq!(names, ["canister_update exec", "canister_inspect_message"]);
    }

    #[test]
    fn dropped_memory_init_runs_empty_copies_and_traps_the_rest() {
        let print_hi = r#"(module
                (import "wasi_snapshot_preview1" "fd_write"
                    (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (data $blob (i32.const 64) "hi")
                (func (export "_start")
                    (data.drop $blob)
                    (memory.init $blob (i32.const 0) (i32.const 0) (i32.const 0))
                    (i32.store (i32.const 0) (i32.const 64))
                    (i32.store (i32.const 4) (i32.const 2))
                    (drop (call $fd_write
                        (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;
        let at_end = r#"(module
                (import "wasi_snapshot_preview1" "fd_write"
                    (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (data $blob (i32.const 64) "hi")
                (func (export "_start")
                    (data.drop $blob)
                    (memory.init $blob (i32.const 65536) (i32.const 0) (i32.const 0))
                    (i32.store8 (i32.const 8) (i32.const 111))
                    (i32.store8 (i32.const 9) (i32.const 107))
                    (i32.store (i32.const 0) (i32.const 8))
                    (i32.store (i32.const 4) (i32.const 2))
                    (drop (call $fd_write
                        (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;
        let nonzero = r#"(module
                (memory (export "memory") 1)
                (data (i32.const 64) "hi")
                (func (export "_start")
                    (data.drop 0)
                    (memory.init 0 (i32.const 0) (i32.const 0) (i32.const 2))))"#;
        let past_end = r#"(module
                (memory (export "memory") 1)
                (data (i32.const 64) "hi")
                (func (export "_start")
                    (data.drop 0)
                    (memory.init 0 (i32.const 65537) (i32.const 0) (i32.const 0))))"#;
        let copied = exec_guest(print_hi).expect("empty copy");
        assert_eq!(stdout(&copied), b"hi");
        let at_size = exec_guest(at_end).expect("destination equal to memory size");
        assert_eq!(stdout(&at_size), b"ok");
        assert!(exec_guest(nonzero).is_err(), "a dropped segment is empty");
        assert!(exec_guest(past_end).is_err(), "destination past memory size traps");
    }

    #[test]
    fn a_wrapped_store_address_traps() {
        let guest = r#"(module
                (memory (export "memory") 1)
                (func (export "_start")
                    (i32.store8 offset=1 (i32.const -1) (i32.const 42))))"#;
        assert!(exec_guest(guest).is_err(), "a wrapped store must trap");
    }

    fn run_body_with_guard_page(body: &str, alloc_guard: bool) -> Result<Vec<u8>, String> {
        let guard = if alloc_guard {
            r#"(if (call $random_get (i32.const 0) (i32.const 1)) (then unreachable))"#
        } else {
            ""
        };
        let guest = format!(
            r#"(module
                (import "wasi_snapshot_preview1" "random_get" (func $random_get (param i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (data $seg "abcd")
                (func (export "_start")
                    {guard}
                    {body}))"#
        );
        exec_guest(&guest)
    }

    #[test]
    fn outlined_fixed_load_and_store_bounds_and_traps() {
        for addr in [-1i32, -100, i32::MIN] {
            for op in [
                format!("(drop (i32.load8_u (i32.const {addr})))"),
                format!("(drop (i32.load16_u (i32.const {addr})))"),
                format!("(drop (i32.load (i32.const {addr})))"),
                format!("(drop (i64.load (i32.const {addr})))"),
                format!("(i32.store8 (i32.const {addr}) (i32.const 1))"),
                format!("(i32.store16 (i32.const {addr}) (i32.const 1))"),
                format!("(i32.store (i32.const {addr}) (i32.const 1))"),
                format!("(i64.store (i32.const {addr}) (i64.const 1))"),
                format!("(f32.store (i32.const {addr}) (f32.const 1.5))"),
                format!("(f64.store (i32.const {addr}) (f64.const 2.5))"),
            ] {
                assert!(
                    run_body_with_guard_page(&op, true).is_err(),
                    "negative address must trap: {op}"
                );
            }
        }

        for op in [
            "(drop (i32.load offset=8 (i32.const 2147483644)))",
            "(i32.store offset=8 (i32.const 2147483644) (i32.const 7))",
            "(drop (i32.load8_u offset=1 (i32.const -1)))",
            "(i32.store8 offset=1 (i32.const -1) (i32.const 7))",
            "(drop (i32.load offset=4 (i32.const -4)))",
            "(i32.store offset=4 (i32.const -4) (i32.const 7))",
            "(drop (i64.load (i32.const 2147483640)))",
            "(i64.store (i32.const 2147483640) (i64.const 7))",
            "(drop (i64.load offset=2147483644 (i32.const 0)))",
            "(i64.store offset=2147483644 (i32.const 0) (i64.const 7))",
        ] {
            assert!(
                run_body_with_guard_page(op, true).is_err(),
                "wraparound or huge offset must trap: {op}"
            );
        }

        for alloc_guard in [false, true] {
            for op in [
                "(drop (i32.load8_u (i32.const 65536)))",
                "(i32.store8 (i32.const 65536) (i32.const 1))",
                "(drop (i32.load16_u (i32.const 65535)))",
                "(i32.store16 (i32.const 65535) (i32.const 1))",
                "(drop (i32.load (i32.const 65533)))",
                "(i32.store (i32.const 65533) (i32.const 1))",
                "(drop (i64.load (i32.const 65529)))",
                "(i64.store (i32.const 65529) (i64.const 1))",
                "(drop (f32.load (i32.const 65533)))",
                "(f32.store (i32.const 65533) (f32.const 1.0))",
                "(drop (f64.load (i32.const 65529)))",
                "(f64.store (i32.const 65529) (f64.const 1.0))",
                "(drop (i32.load8_u offset=16 (i32.const 65520)))",
                "(i32.store8 offset=16 (i32.const 65520) (i32.const 1))",
                "(drop (i32.load16_u offset=15 (i32.const 65520)))",
                "(i32.store16 offset=15 (i32.const 65520) (i32.const 1))",
                "(drop (i32.load offset=13 (i32.const 65520)))",
                "(i32.store offset=13 (i32.const 65520) (i32.const 1))",
                "(drop (i64.load offset=9 (i32.const 65520)))",
                "(i64.store offset=9 (i32.const 65520) (i64.const 1))",
            ] {
                assert!(
                    run_body_with_guard_page(op, alloc_guard).is_err(),
                    "past-end access must trap (alloc_guard={alloc_guard}): {op}"
                );
            }
        }

        let exact_zero_offset = r#"
            (i32.store8 (i32.const 65535) (i32.const 0x41))
            (i32.store8 (i32.const 100) (i32.load8_u (i32.const 65535)))
            (i32.store16 (i32.const 65534) (i32.const 0x4342))
            (i32.store16 (i32.const 101) (i32.load16_u (i32.const 65534)))
            (i32.store (i32.const 65532) (i32.const 0x47464544))
            (i32.store (i32.const 103) (i32.load (i32.const 65532)))
            (i64.store (i32.const 65528) (i64.const 0x4f4e4d4c4b4a4948))
            (i64.store (i32.const 107) (i64.load (i32.const 65528)))
            (f32.store (i32.const 65532) (f32.reinterpret_i32 (i32.const 0x53525150)))
            (f32.store (i32.const 115) (f32.load (i32.const 65532)))
            (f64.store (i32.const 65528) (f64.reinterpret_i64 (i64.const 0x5b5a595857565554)))
            (f64.store (i32.const 119) (f64.load (i32.const 65528)))
            (i32.store (i32.const 0) (i32.const 100))
            (i32.store (i32.const 4) (i32.const 27))
            (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
        "#;
        let reply = run_body_with_guard_page(exact_zero_offset, true).expect("exact zero-offset boundary");
        assert_eq!(stdout(&reply), b"ABCDEFGHIJKLMNOPQRSTUVWXYZ[");

        let exact_nonzero_offset = r#"
            (i32.store8 offset=15 (i32.const 65520) (i32.const 0x61))
            (i32.store8 (i32.const 100) (i32.load8_u offset=15 (i32.const 65520)))
            (i32.store16 offset=14 (i32.const 65520) (i32.const 0x6362))
            (i32.store16 (i32.const 101) (i32.load16_u offset=14 (i32.const 65520)))
            (i32.store offset=12 (i32.const 65520) (i32.const 0x67666564))
            (i32.store (i32.const 103) (i32.load offset=12 (i32.const 65520)))
            (i64.store offset=8 (i32.const 65520) (i64.const 0x6f6e6d6c6b6a6968))
            (i64.store (i32.const 107) (i64.load offset=8 (i32.const 65520)))
            (f32.store offset=12 (i32.const 65520) (f32.reinterpret_i32 (i32.const 0x73727170)))
            (f32.store (i32.const 115) (f32.load offset=12 (i32.const 65520)))
            (f64.store offset=8 (i32.const 65520) (f64.reinterpret_i64 (i64.const 0x7b7a797877767574)))
            (f64.store (i32.const 119) (f64.load offset=8 (i32.const 65520)))
            (i32.store (i32.const 0) (i32.const 100))
            (i32.store (i32.const 4) (i32.const 27))
            (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
        "#;
        let reply = run_body_with_guard_page(exact_nonzero_offset, true).expect("exact nonzero-offset boundary");
        assert_eq!(stdout(&reply), b"abcdefghijklmnopqrstuvwxyz{");
    }

    #[test]
    fn outlined_bulk_memory_bounds_and_traps() {
        let fill_ok = r#"
            (memory.fill (i32.const 0) (i32.const 0xaa) (i32.const 65536))
            (memory.fill (i32.const 65536) (i32.const 0xaa) (i32.const 0))
            (i32.store8 (i32.const 16) (i32.load8_u (i32.const 0)))
            (i32.store8 (i32.const 17) (i32.load8_u (i32.const 65535)))
            (i32.store (i32.const 0) (i32.const 16))
            (i32.store (i32.const 4) (i32.const 2))
            (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
        "#;
        assert_eq!(
            stdout(&run_body_with_guard_page(fill_ok, true).expect("fill boundary")),
            &[0xaa, 0xaa]
        );

        for op in [
            "(memory.fill (i32.const 1) (i32.const 0xaa) (i32.const 65536))",
            "(memory.fill (i32.const 65537) (i32.const 0xaa) (i32.const 0))",
            "(memory.fill (i32.const -1) (i32.const 0xaa) (i32.const 0))",
            "(memory.fill (i32.const -1) (i32.const 0xaa) (i32.const 1))",
            "(memory.fill (i32.const 0) (i32.const 0xaa) (i32.const -1))",
            "(memory.fill (i32.const 2147483644) (i32.const 0xaa) (i32.const 8))",
            "(memory.fill (i32.const -4) (i32.const 0xaa) (i32.const 4))",
        ] {
            assert!(
                run_body_with_guard_page(op, true).is_err(),
                "out-of-bounds memory.fill must trap: {op}"
            );
        }

        let copy_ok = r#"
            (i32.store (i32.const 32) (i32.const 0x64636261))
            (memory.copy (i32.const 65532) (i32.const 32) (i32.const 4))
            (memory.copy (i32.const 65536) (i32.const 65536) (i32.const 0))
            (i32.store (i32.const 0) (i32.const 65532))
            (i32.store (i32.const 4) (i32.const 4))
            (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
        "#;
        assert_eq!(
            stdout(&run_body_with_guard_page(copy_ok, true).expect("copy boundary")),
            b"abcd"
        );

        for op in [
            "(memory.copy (i32.const 65533) (i32.const 0) (i32.const 4))",
            "(memory.copy (i32.const 65537) (i32.const 0) (i32.const 0))",
            "(memory.copy (i32.const 0) (i32.const 65533) (i32.const 4))",
            "(memory.copy (i32.const 0) (i32.const 65537) (i32.const 0))",
            "(memory.copy (i32.const -1) (i32.const 0) (i32.const 0))",
            "(memory.copy (i32.const 0) (i32.const -1) (i32.const 0))",
            "(memory.copy (i32.const 0) (i32.const 0) (i32.const -1))",
            "(memory.copy (i32.const -4) (i32.const 0) (i32.const 4))",
            "(memory.copy (i32.const 0) (i32.const -4) (i32.const 4))",
            "(memory.copy (i32.const 2147483644) (i32.const 0) (i32.const 8))",
            "(memory.copy (i32.const 0) (i32.const 2147483644) (i32.const 8))",
        ] {
            assert!(
                run_body_with_guard_page(op, true).is_err(),
                "out-of-bounds memory.copy must trap: {op}"
            );
        }

        let init_ok = r#"
            (memory.init $seg (i32.const 65532) (i32.const 0) (i32.const 4))
            (memory.init $seg (i32.const 65536) (i32.const 0) (i32.const 0))
            (i32.store (i32.const 0) (i32.const 65532))
            (i32.store (i32.const 4) (i32.const 4))
            (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
        "#;
        assert_eq!(
            stdout(&run_body_with_guard_page(init_ok, true).expect("init boundary")),
            b"abcd"
        );

        for op in [
            "(memory.init $seg (i32.const 65533) (i32.const 0) (i32.const 4))",
            "(memory.init $seg (i32.const 65537) (i32.const 0) (i32.const 0))",
            "(memory.init $seg (i32.const -1) (i32.const 0) (i32.const 0))",
            "(memory.init $seg (i32.const 0) (i32.const 0) (i32.const -1))",
            "(memory.init $seg (i32.const -2) (i32.const 0) (i32.const 4))",
            "(memory.init $seg (i32.const 2147483644) (i32.const 0) (i32.const 4))",
        ] {
            assert!(
                run_body_with_guard_page(op, true).is_err(),
                "out-of-bounds memory.init must trap: {op}"
            );
        }
    }

    #[test]
    fn outlined_bounds_track_memory_grow_and_guard_page() {
        assert!(
            run_body_with_guard_page("(drop (i32.load8_u (i32.const 65536)))", true).is_err(),
            "access at 65536 before grow must trap even with guard page"
        );

        let after_grow_ok = r#"
            (if (i32.ne (memory.grow (i32.const 1)) (i32.const 1)) (then unreachable))
            (if (call $random_get (i32.const 0) (i32.const 1)) (then unreachable))
            (i32.store8 (i32.const 65536) (i32.const 0x58))
            (i32.store8 (i32.const 131071) (i32.const 0x59))
            (i32.store8 (i32.const 16) (i32.load8_u (i32.const 65536)))
            (i32.store8 (i32.const 17) (i32.load8_u (i32.const 131071)))
            (i32.store (i32.const 0) (i32.const 16))
            (i32.store (i32.const 4) (i32.const 2))
            (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
        "#;
        assert_eq!(
            stdout(&run_body_with_guard_page(after_grow_ok, false).expect("post-grow boundary")),
            b"XY"
        );

        let after_grow_past_end = r#"
            (if (i32.ne (memory.grow (i32.const 1)) (i32.const 1)) (then unreachable))
            (if (call $random_get (i32.const 0) (i32.const 1)) (then unreachable))
            (drop (i32.load8_u (i32.const 131072)))
        "#;
        assert!(
            run_body_with_guard_page(after_grow_past_end, false).is_err(),
            "access at 131072 after grow and guard-page allocation must trap"
        );
    }

    #[test]
    fn transform_guest_for_host_rejects_over_complex_module() {
        let target = 1_000_001u64;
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
        code.function(&func);
        let mut module = Module::new();
        module.section(&types);
        module.section(&functions);
        module.section(&memories);
        module.section(&exports);
        module.section(&code);
        let wasm = module.finish();

        let err = transform_guest_for_host(&wasm, b"aaaaa-aa").expect_err("over-complex host transform");
        assert!(err.contains("function 14"), "{err}");
        assert!(err.contains("1000001"), "{err}");
        assert!(err.contains("1000000"), "{err}");
    }

    #[test]
    fn simd_memory_is_rejected() {
        let wasm = wat(r#"(module
                (memory (export "memory") 1)
                (func (export "_start")
                    (drop (v128.load (i32.const 0)))))"#);
        let err = transform(&wasm, &[], false).expect_err("v128.load");
        assert!(err.contains("simd memory"), "{err}");
    }

    #[test]
    fn table_size_is_rejected() {
        let wasm = wat(r#"(module
                (memory (export "memory") 1)
                (table 1 funcref)
                (func (export "_start")
                    (drop (table.size))))"#);
        let err = transform(&wasm, &[], false).expect_err("table.size");
        assert!(err.contains("table instructions"), "{err}");
    }

    #[test]
    fn call_indirect_cannot_reach_shim_functions() {
        let guest = r#"(module
                (type $t (func (result i32)))
                (import "wasi_snapshot_preview1" "fd_write"
                    (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (table 1 funcref)
                (func $guest (type $t) (i32.const 7))
                (func (export "_start")
                    (i32.store8 (i32.const 8) (call_indirect (type $t) (i32.const 0)))
                    (i32.store (i32.const 0) (i32.const 8))
                    (i32.store (i32.const 4) (i32.const 1))
                    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
                (elem (i32.const 0) $guest))"#;
        let image = transform(&wat(guest), &[], false).expect("transform");
        let refs = ref_funcs(&image.wasm);
        assert!(!refs.is_empty());
        for index in refs {
            assert!(
                (image.guest_lo..image.guest_hi).contains(&index),
                "call_indirect element {index} is a shim"
            );
        }
        assert!(has_table_op(&image.wasm, |op| {
            matches!(op, Operator::CallIndirect { .. })
        }));
        let printed = exec_guest(guest).expect("call_indirect");
        assert_eq!(stdout(&printed), &[7]);
    }

    #[test]
    fn random_get_matches_the_chacha20_crate() {
        let seeds = [
            [0u8; 32],
            [0x5a; 32],
            {
                let mut seed = [0u8; 32];
                for (index, byte) in seed.iter_mut().enumerate() {
                    *byte = index as u8;
                }
                seed
            },
            [0xff; 32],
        ];
        let lengths = [1usize, 3, 63, 64, 65, 100, 200, 257];
        for seed in seeds {
            for len in lengths {
                let guest = format!(
                    r#"(module
                        (import "wasi_snapshot_preview1" "random_get" (func $r (param i32 i32) (result i32)))
                        (import "wasi_snapshot_preview1" "fd_write" (func $w (param i32 i32 i32 i32) (result i32)))
                        (memory (export "memory") 1)
                        (func (export "_start")
                            (if (call $r (i32.const 64) (i32.const {len})) (then unreachable))
                            (i32.store (i32.const 0) (i32.const 64))
                            (i32.store (i32.const 4) (i32.const {len}))
                            (drop (call $w (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#
                );
                let reply = call(&mut open(&guest).expect("open"), &seed, &[]).expect("random_get");
                let mut rng = ZeroizingChaCha20::from_seed(&seed);
                let mut expected = vec![0u8; len];
                rng.fill_bytes(&mut expected);
                assert_eq!(stdout(&reply), expected.as_slice(), "len {len}");
            }
        }
        let continued = r#"(module
                (import "wasi_snapshot_preview1" "random_get" (func $r (param i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "fd_write" (func $w (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (func (export "_start")
                    (if (call $r (i32.const 64) (i32.const 1)) (then unreachable))
                    (if (call $r (i32.const 65) (i32.const 63)) (then unreachable))
                    (if (call $r (i32.const 128) (i32.const 65)) (then unreachable))
                    (if (call $r (i32.const 193) (i32.const 128)) (then unreachable))
                    (i32.store (i32.const 0) (i32.const 64))
                    (i32.store (i32.const 4) (i32.const 257))
                    (drop (call $w (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;
        let seed = [0x5a; 32];
        let reply = call(&mut open(continued).expect("open"), &seed, &[]).expect("continued");
        let mut rng = ZeroizingChaCha20::from_seed(&seed);
        let mut expected = vec![0u8; 257];
        rng.fill_bytes(&mut expected);
        assert_eq!(stdout(&reply), expected.as_slice());
    }

    #[test]
    fn the_next_run_starts_with_clean_memory_globals_and_stable() {
        let guest = r#"(module
                (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (global $g (mut i32) (i32.const 3))
                (data (i32.const 320) "\11\11\11\11\11\11\11\11")
                (func (export "_start")
                    (local $n i32)
                    (i32.store (i32.const 0) (i32.const 320))
                    (i32.store (i32.const 4) (i32.const 8))
                    (drop (call $fd_read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 16)))
                    (local.set $n (i32.load (i32.const 16)))
                    (i32.store8 (i32.const 400) (global.get $g))
                    (i32.store8 (i32.const 401) (i32.load8_u (i32.const 200)))
                    (i32.store8 (i32.const 402) (local.get $n))
                    (i32.store8 (i32.const 403) (i32.load8_u (i32.const 320)))
                    (drop (memory.grow (i32.const 1)))
                    (i32.store8 (i32.const 404) (i32.load8_u (i32.const 65536)))
                    (global.set $g (i32.const 9))
                    (i32.store8 (i32.const 200) (i32.const 171))
                    (i32.store8 (i32.const 65536) (i32.const 205))
                    (i32.store (i32.const 0) (i32.const 400))
                    (i32.store (i32.const 4) (i32.const 5))
                    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;
        let mut session = open(guest).expect("open");
        let first = call(&mut session, &[0; 32], b"SECRET!!").expect("first");
        assert_eq!(stdout(&first), &[3, 0, 8, b'S', 0]);
        let mut low = [0u8; 1];
        let mut high = [0u8; 1];
        session.memory.read(&session.store, 200, &mut low).expect("low");
        session.memory.read(&session.store, 65536, &mut high).expect("high");
        assert_eq!(low, [0]);
        assert_eq!(high, [0]);
        assert_eq!(&session.store.data().stable[..8], &[0; 8]);
        let second = call(&mut session, &[0; 32], &[]).expect("second");
        assert_eq!(stdout(&second), &[3, 0, 0, 0x11, 0]);
    }

    #[test]
    fn guest_clocks_read_zero_and_do_not_import_ic_time() {
        let clocks = r#"(module
            (import "wasi_snapshot_preview1" "clock_time_get" (func $time (param i32 i64 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (func $read (param $id i32) (param $out i32)
                (if (call $time (local.get $id) (i64.const 1) (local.get $out)) (then unreachable)))
            (func (export "_start")
                (call $read (i32.const 0) (i32.const 64))
                (call $read (i32.const 1) (i32.const 72))
                (call $read (i32.const 0) (i32.const 80))
                (call $read (i32.const 1) (i32.const 88))
                (i32.store (i32.const 0) (i32.const 64))
                (i32.store (i32.const 4) (i32.const 32))
                (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;

        let image = transform(&wat(clocks), b"aaaaa-aa", true).expect("transform");
        for payload in Parser::new(0).parse_all(&image.wasm) {
            if let Ok(Payload::ImportSection(reader)) = payload {
                for import in reader.into_imports() {
                    let import = import.expect("import");
                    assert_ne!(import.name, "time", "transformed guest must not import ic0::time");
                }
            }
        }

        let mut session = Session::open(&image.wasm, b"aaaaa-aa").expect("open");
        for seed in [[13; 32], [14; 32]] {
            let reply = call(&mut session, &seed, b"").expect("clocks");
            assert_eq!(stdout(&reply), &[0; 32]);
        }
    }

    #[test]
    fn proc_exit_zero_from_start_succeeds_without_running_entry_twice() {
        let exit_zero = r#"(module
            (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
            (memory (export "memory") 1)
            (func $_start
                (i32.store8 (i32.const 64) (i32.const 65))
                (i32.store (i32.const 0) (i32.const 64))
                (i32.store (i32.const 4) (i32.const 1))
                (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
                (call $exit (i32.const 0)))
            (export "_start" (func $_start))
            (start $_start))"#;

        let reply = exec_guest(exit_zero).expect("proc_exit(0)");
        assert_eq!(stdout(&reply), b"A");
        assert_eq!(parse_reply(&reply), Ok((7, GuestOutput::Stdout(b"A".to_vec()))));

        let exit_nonzero = exit_zero.replace("(call $exit (i32.const 0))", "(call $exit (i32.const 7))");
        let reply = exec_guest(&exit_nonzero).expect("proc_exit(7)");
        assert_eq!(parse_reply(&reply), Ok((7, GuestOutput::Exit(7))));
    }

    #[test]
    fn oversized_stdout_is_output_too_large_while_limit_succeeds() {
        let writer = |chunks: u32| {
            format!(
                r#"(module
                (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
                (memory (export "memory") 1)
                (func (export "_start")
                    (local $i i32)
                    (loop
                        (i32.store (i32.const 0) (i32.const 64))
                        (i32.store (i32.const 4) (i32.const 1024))
                        (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
                        (local.set $i (i32.add (local.get $i) (i32.const 1)))
                        (br_if 0 (i32.lt_u (local.get $i) (i32.const {chunks}))))
                    (call $exit (i32.const 0))))"#
            )
        };

        let at_limit = exec_guest(&writer(1024)).expect("1 MiB stdout");
        assert_eq!(stdout(&at_limit).len(), crate::guest::STDOUT_LIMIT);
        assert_eq!(
            parse_reply(&at_limit),
            Ok((7, GuestOutput::Stdout(vec![0u8; crate::guest::STDOUT_LIMIT])))
        );

        let over_limit = exec_guest(&writer(1025)).expect("oversized stdout");
        assert_eq!(over_limit.len(), 9);
        assert_eq!(over_limit[0], 2);
        let (_, output) = parse_reply(&over_limit).expect("parse oversized reply");
        assert_eq!(output, GuestOutput::OutputTooLarge);
        let schemes = BTreeSet::from([SignatureScheme::Ed25519]);
        assert_eq!(
            crate::sealed_sign::commit_output(&schemes, None, output).err(),
            Some(Error::OutputTooLarge)
        );
    }

    #[test]
    fn reusing_a_nonce_with_other_input_draws_other_randomness() {
        let xor_pad = r#"(module
            (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "random_get" (func $random_get (param i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (func (export "_start")
                (local $n i32) (local $i i32)
                (i32.store (i32.const 0) (i32.const 1024))
                (i32.store (i32.const 4) (i32.const 256))
                (drop (call $fd_read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
                (local.set $n (i32.load (i32.const 8)))
                (drop (call $random_get (i32.const 2048) (local.get $n)))
                (block $done
                    (loop $xor
                        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
                        (i32.store8 (i32.add (i32.const 1024) (local.get $i))
                            (i32.xor (i32.load8_u (i32.add (i32.const 1024) (local.get $i)))
                                     (i32.load8_u (i32.add (i32.const 2048) (local.get $i)))))
                        (local.set $i (i32.add (local.get $i) (i32.const 1)))
                        (br $xor)))
                (i32.store (i32.const 4) (local.get $n))
                (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;

        let secret = b"correct horse battery staple";
        let vk = crate::module_hash(&wat(xor_pad));
        let dk = DecryptionKey::from_bytes([1; 32]);
        let mut session = open(xor_pad).expect("open");
        let mut padded = |private_input: &[u8]| {
            let seed = dk.guest_random_seed(&vk, private_input);
            let reply = call(&mut session, &seed, private_input).expect("xor_pad");
            stdout(&reply).to_vec()
        };

        let victim = padded(secret);
        assert_ne!(victim.as_slice(), secret);
        assert_eq!(padded(secret), victim, "the same inputs must draw the same bytes");

        let attacker_pad = padded(&vec![0; secret.len()]);
        let recovered: Vec<u8> = victim.iter().zip(&attacker_pad).map(|(a, b)| a ^ b).collect();
        assert_ne!(recovered.as_slice(), secret);
    }

    #[test]
    fn argv_prints_guest_nul() {
        let argv = r#"(module
            (import "wasi_snapshot_preview1" "args_sizes_get" (func $sizes (param i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "args_get" (func $get (param i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (func (export "_start")
                (if (call $sizes (i32.const 0) (i32.const 4)) (then unreachable))
                (if (call $get (i32.const 8) (i32.const 64)) (then unreachable))
                (i32.store (i32.const 16) (i32.const 64))
                (i32.store (i32.const 20) (i32.load (i32.const 4)))
                (drop (call $fd_write (i32.const 1) (i32.const 16) (i32.const 1) (i32.const 24)))))"#;

        let reply = exec_guest(argv).expect("argv");
        assert_eq!(stdout(&reply), b"guest\0");
    }

    fn chacha_shell(extra: &str, body: &str) -> String {
        format!(
            r#"(module
                (memory 1)
                {extra}
                (global (mut i32) (i32.const 1048576))
                (data (i32.const 1048576) "expand 32-byte k")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)
                    {body}))"#
        )
    }

    fn reject_chacha(text: &str, message: &str) {
        let err = check_chacha_layout(&wat(text)).expect_err("layout");
        assert!(err.contains(message), "{err}");
    }

    #[test]
    fn chacha_layout_checks() {
        let allowed = chacha_shell(
            "",
            r#"(drop (i64.load offset=1048576 (i32.const 0)))
               (drop (i64.load offset=1048584 (i32.const 0)))
               (drop (i32.load8_u offset=8 (local.get 0)))
               (drop (i32.load offset=0 (local.get 2)))
               (drop (i32.load offset=4 (global.get 0)))
               (memory.fill (i32.add (global.get 0) (i32.const 4)) (i32.const 0) (i32.const 8))
               (memory.copy (local.get 2) (global.get 0) (i32.const 4))"#,
        );
        check_chacha_layout(&wat(&allowed)).expect("allowed accesses");

        let residue = chacha_shell(
            "",
            r#"(local i32)
               (local.set 4 (i32.and (local.get 3) (i32.const 3)))
               (drop (i32.load offset=4
                 (i32.or (i32.add (global.get 0) (i32.const 380)) (local.get 4))))"#,
        );
        check_chacha_layout(&wat(&residue)).expect("stack residue");

        reject_chacha(
            r#"(module
                (import "env" "f" (func))
                (memory 1)
                (global (mut i32) (i32.const 1048576))
                (data (i32.const 1048576) "expand 32-byte k")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "must not import",
        );
        reject_chacha(
            r#"(module
                (memory 1)
                (data (i32.const 1048576) "expand 32-byte k")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "exactly one global",
        );
        reject_chacha(
            r#"(module
                (memory 1)
                (global (mut i32) (i32.const 1048576))
                (global (mut i32) (i32.const 0))
                (data (i32.const 1048576) "expand 32-byte k")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "exactly one global",
        );
        reject_chacha(
            r#"(module
                (memory 1)
                (global i32 (i32.const 1048576))
                (data (i32.const 1048576) "expand 32-byte k")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "mutable i32",
        );
        reject_chacha(
            r#"(module
                (memory 1)
                (global (mut i32) (i32.const 0))
                (data (i32.const 1048576) "expand 32-byte k")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "initialized to 1048576",
        );
        reject_chacha(
            r#"(module
                (memory 1)
                (global (mut i32) (i32.const 1048576))
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "exactly one data segment",
        );
        reject_chacha(
            r#"(module
                (memory 1)
                (global (mut i32) (i32.const 1048576))
                (data (i32.const 1048576) "expand 32-byte k")
                (data (i32.const 0) "x")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "exactly one data segment",
        );
        reject_chacha(
            r#"(module
                (memory 1)
                (global (mut i32) (i32.const 1048576))
                (data "expand 32-byte k")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "must be active",
        );
        reject_chacha(
            r#"(module
                (memory 1)
                (global (mut i32) (i32.const 1048576))
                (data (i32.const 0) "expand 32-byte k")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "active at 1048576",
        );
        reject_chacha(
            r#"(module
                (memory 1)
                (global (mut i32) (i32.const 1048576))
                (data (i32.const 1048576) "expand 32-byte x")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "expand 32-byte k",
        );
        reject_chacha(
            &chacha_shell("", "(drop (i64.load offset=1048592 (i32.const 0)))"),
            "outside the constant pool",
        );
        reject_chacha(
            &chacha_shell("", "(drop (i64.load offset=1048576 (i32.const 1)))"),
            "outside the constant pool",
        );
        reject_chacha(
            &chacha_shell("", "(drop (i32.load offset=0 (i32.const 4)))"),
            "stack pointer, the seed, or the output",
        );
        reject_chacha(
            &chacha_shell(
                "",
                "(drop (i32.load offset=0 (i32.add (i32.const 1048576) (i32.const 0))))",
            ),
            "computed address",
        );
        reject_chacha(
            &chacha_shell("", "(memory.fill (i32.const 8) (i32.const 0) (i32.const 1))"),
            "memory.fill address",
        );
        reject_chacha(
            &chacha_shell("", "(memory.copy (global.get 0) (i32.const 16) (i32.const 1))"),
            "memory.copy address",
        );
        reject_chacha(
            &chacha_shell("", "(drop (i64.load offset=1048588 (i32.const 0)))"),
            "outside the constant pool",
        );
        reject_chacha(
            &chacha_shell("", "(i32.store offset=1048576 (i32.const 0) (i32.const 1))"),
            "must not store into the constant pool",
        );
        reject_chacha(
            &chacha_shell("", "(drop (i32.load offset=0 (i32.and (global.get 0) (i32.const 0))))"),
            "stack pointer, the seed, or the output",
        );
        reject_chacha(
            &chacha_shell(
                "",
                "(drop (i32.load offset=0 (i32.or (global.get 0) (i32.const 1048576))))",
            ),
            "computed address",
        );
        reject_chacha(
            &chacha_shell(
                "",
                r#"(local i32)
                   (local.set 4 (global.get 0))
                   (if (local.get 3)
                     (then (local.set 4 (i32.const 1048576))))
                   (drop (i32.load offset=0 (local.get 4)))"#,
            ),
            "computed address",
        );
        reject_chacha(
            &chacha_shell(
                "",
                r#"(local i32)
                   (if (local.get 3)
                     (then (local.set 4 (i32.const 1048576)))
                     (else (local.set 4 (global.get 0))))
                   (drop (i32.load offset=0 (local.get 4)))"#,
            ),
            "computed address",
        );
        reject_chacha(
            &chacha_shell(
                "",
                r#"(local i32)
                   (block
                     (local.set 4 (i32.const 1048576))
                     (br_if 0 (local.get 3))
                     (local.set 4 (global.get 0)))
                   (drop (i32.load offset=0 (local.get 4)))"#,
            ),
            "computed address",
        );
        reject_chacha(
            &chacha_shell(
                "",
                r#"(local i32)
                   (local.set 4 (global.get 0))
                   (loop
                     (drop (i32.load offset=0 (local.get 4)))
                     (local.set 4 (i32.const 1048576))
                     (br 0))"#,
            ),
            "computed address",
        );
        reject_chacha(
            &chacha_shell(
                "",
                r#"(local i32)
                   (local.set 4 (i32.const 1048576))
                   (if (local.get 3)
                     (then
                       (unreachable)
                       (block)
                       (local.set 4 (global.get 0)))
                     (else))
                   (drop (i32.load offset=0 (local.get 4)))"#,
            ),
            "computed address",
        );
    }

    #[test]
    fn bounds_check_zero_initial_pages_and_grow() {
        // `memory_shape` clamps `(memory 0)` to 1 initial page because the shim uses page 0 as scratch.
        let zero_initial_oob = r#"(module
            (import "wasi_snapshot_preview1" "random_get" (func $random_get (param i32 i32) (result i32)))
            (memory (export "memory") 0)
            (func (export "_start")
                (if (i32.ne (memory.size) (i32.const 1)) (then unreachable))
                (if (call $random_get (i32.const 0) (i32.const 16)) (then unreachable))
                (drop (i32.load8_u (i32.const 65536)))))"#;
        let err = exec_guest(zero_initial_oob).expect_err("past clamped initial page must trap OOB");
        assert!(err.contains("out of bounds"), "{err}");

        let zero_grow_ok = r#"(module
            (import "wasi_snapshot_preview1" "random_get" (func $random_get (param i32 i32) (result i32)))
            (memory (export "memory") 0)
            (func (export "_start")
                (if (i32.ne (memory.size) (i32.const 1)) (then unreachable))
                (if (i32.ne (memory.grow (i32.const 1)) (i32.const 1)) (then unreachable))
                (if (i32.ne (memory.size) (i32.const 2)) (then unreachable))
                (if (call $random_get (i32.const 0) (i32.const 16)) (then unreachable))
                (i32.store8 (i32.const 131071) (i32.const 77))
                (if (i32.ne (i32.load8_u (i32.const 131071)) (i32.const 77)) (then unreachable))))"#;
        exec_guest(zero_grow_ok).expect("grow from clamped zero-page works up to last byte");

        let zero_grow_guard_oob = r#"(module
            (import "wasi_snapshot_preview1" "random_get" (func $random_get (param i32 i32) (result i32)))
            (memory (export "memory") 0)
            (func (export "_start")
                (drop (memory.grow (i32.const 1)))
                (if (call $random_get (i32.const 0) (i32.const 16)) (then unreachable))
                (drop (i32.load8_u (i32.const 131072)))))"#;
        let err = exec_guest(zero_grow_guard_oob).expect_err("guard page past grown memory must trap OOB");
        assert!(err.contains("out of bounds"), "{err}");
    }

    #[test]
    fn bounds_check_large_offset_past_initial_and_past_max() {
        let large_offset = |grow: bool, addr: &str| {
            let grow_op = if grow { "(drop (memory.grow (i32.const 1)))" } else { "" };
            format!(
                r#"(module
                (memory (export "memory") 1)
                (func (export "_start")
                    {grow_op}
                    (drop (i32.load offset=70000 (i32.const {addr})))))"#
            )
        };
        let err = exec_guest(&large_offset(false, "0")).expect_err("offset past initial before grow must trap");
        assert!(err.contains("out of bounds"), "{err}");
        exec_guest(&large_offset(true, "0")).expect("offset past initial succeeds after grow");
        exec_guest(&large_offset(true, "61068")).expect("exact last 4 bytes after grow succeeds");
        for bad in ["61069", "-1", "-2147483648"] {
            let err = exec_guest(&large_offset(true, bad)).expect_err("oob/wrap past grown limit must trap");
            assert!(err.contains("out of bounds"), "addr={bad}: {err}");
        }

        let past_max = r#"(module
            (memory (export "memory") 1)
            (func (export "_start")
                (drop (i32.load offset=67108864 (i32.const 0)))))"#;
        let err = exec_guest(past_max).expect_err("offset past max_bytes must trap");
        assert!(err.contains("out of bounds"), "{err}");
    }

    #[test]
    fn bounds_check_fixed_limits_nonzero_offset_and_guard_page() {
        for grow in [false, true] {
            let limit = if grow { 131_072 } else { 65_536 };
            let grow_op = if grow { "(drop (memory.grow (i32.const 1)))" } else { "" };
            for (op, end) in [
                ("i32.load8_u offset=0", 1),
                ("i32.load16_u offset=0", 2),
                ("i32.load offset=0", 4),
                ("i32.load offset=4", 8),
                ("i64.load offset=8", 16),
                ("i32.load offset=12", 16),
            ] {
                let ok_addr = limit - end;
                let ok_body = format!("{grow_op} (drop ({op} (i32.const {ok_addr})))");
                run_body_with_guard_page(&ok_body, true)
                    .unwrap_or_else(|e| panic!("grow={grow} op={op} ok_addr={ok_addr} failed: {e}"));

                let bad_addr = limit - end + 1;
                let bad_body = format!("{grow_op} (drop ({op} (i32.const {bad_addr})))");
                let err = run_body_with_guard_page(&bad_body, true)
                    .expect_err(&format!("grow={grow} op={op} bad_addr={bad_addr} must trap"));
                assert!(err.contains("out of bounds"), "grow={grow} op={op}: {err}");
            }
        }
    }

    #[test]
    fn bounds_tracker_dataflow_soundness() {
        // 1. Mutating a local after pushing its old value onto the stack must invalidate stack tracking.
        let stack_invalidation = r#"(module
            (memory (export "memory") 1)
            (func (export "_start")
                (local $p i32)
                (local.set $p (i32.const 0))
                (drop (i32.load (local.get $p)))
                (local.set $p (i32.const 65536))
                (local.get $p)
                (local.set $p (i32.const 0))
                (drop (i32.load (local.get $p)))
                (i32.const 42)
                (i32.store)))"#;
        let err = exec_guest(stack_invalidation).expect_err("stale stack slot must still be bounds-checked");
        assert!(err.contains("out of bounds"), "{err}");

        // 2. Mutating a checked local inside an `if` branch must force a recheck after `end`.
        let branch_mutation = r#"(module
            (memory (export "memory") 1)
            (func (export "_start")
                (local $p i32)
                (local.set $p (i32.const 0))
                (drop (i32.load offset=8 (local.get $p)))
                (if (i32.const 1)
                    (then (local.set $p (i32.const 65536))))
                (drop (i32.load (local.get $p)))))"#;
        let err = exec_guest(branch_mutation).expect_err("branch-mutated local must recheck");
        assert!(err.contains("out of bounds"), "{err}");

        // 3. Loop backedge mutation must recheck on iteration 2.
        let loop_mutation = r#"(module
            (memory (export "memory") 1)
            (func (export "_start")
                (local $p i32) (local $i i32)
                (local.set $p (i32.const 0))
                (drop (i32.load (local.get $p)))
                (loop $l
                    (drop (i32.load (local.get $p)))
                    (local.set $p (i32.const 65536))
                    (local.set $i (i32.add (local.get $i) (i32.const 1)))
                    (br_if $l (i32.lt_u (local.get $i) (i32.const 2))))))"#;
        let err = exec_guest(loop_mutation).expect_err("loop-mutated local must trap on iteration 2");
        assert!(err.contains("out of bounds"), "{err}");

        // 4. `if`/`else` meet keeps only the minimum checked end across arms.
        let if_else_meet = r#"(module
            (memory (export "memory") 1)
            (func (export "_start")
                (local $p i32)
                (local.set $p (i32.const 65528))
                (if (i32.const 1)
                    (then (drop (i32.load offset=0 (local.get $p))))
                    (else (drop (i32.load offset=12 (local.get $p)))))
                (drop (i32.load offset=12 (local.get $p)))))"#;
        let err = exec_guest(if_else_meet).expect_err("meet(4, 16) = 4 must recheck end=16");
        assert!(err.contains("out of bounds"), "{err}");

        // 5. Straight-line hoisting must NOT cross a non-memory trapping op like `i32.div_u`.
        let div_before_oob = r#"(module
            (memory (export "memory") 1)
            (func (export "_start")
                (local $p i32) (local $z i32)
                (local.set $p (i32.const 65532))
                (local.set $z (i32.const 0))
                (drop (i32.load offset=0 (local.get $p)))
                (drop (i32.div_u (i32.const 1) (local.get $z)))
                (drop (i32.load offset=8 (local.get $p)))))"#;
        let err = exec_guest(div_before_oob).expect_err("div by zero must trap before later OOB");
        assert!(
            err.contains("divide by zero"),
            "expected integer divide by zero before later OOB, got: {err}"
        );
    }

    #[test]
    fn exit_check_tail_calls_and_active_table_indirect() {
        let guest = r#"(module
            (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
            (memory (export "memory") 1)
            (table 1 funcref)
            (elem (i32.const 0) $via_table)
            (type $sig (func (param i32) (result i32)))
            (func $do_exit (param $code i32) (result i32)
                (call $exit (local.get $code))
                (unreachable))
            (func $tail_end (param $code i32) (result i32)
                (call $do_exit (local.get $code)))
            (func $tail_ret (param $code i32) (result i32)
                (return (call $tail_end (local.get $code))))
            (func $via_table (type $sig)
                (call $tail_ret (local.get 0)))
            (func $unused_same_sig (type $sig)
                (i32.add (local.get 0) (i32.const 1)))
            (func (export "_start")
                (drop (call_indirect (type $sig) (i32.const 42) (i32.const 0)))
                (unreachable)))"#;
        let reply = exec_guest(guest).expect("tail + call_indirect proc_exit");
        assert_eq!(parse_reply(&reply), Ok((7, GuestOutput::Exit(42))));
    }

    #[test]
    fn memory_size_inline_tracks_grow_and_resets_across_runs() {
        let guest = r#"(module
            (import "wasi_snapshot_preview1" "random_get" (func $random_get (param i32 i32) (result i32)))
            (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
            (memory (export "memory") 1)
            (func (export "_start")
                (i32.store8 (i32.const 64) (memory.size))
                (if (call $random_get (i32.const 128) (i32.const 8)) (then unreachable))
                (i32.store8 (i32.const 65) (memory.size))
                (drop (memory.grow (i32.const 2)))
                (i32.store8 (i32.const 66) (memory.size))
                (i32.store (i32.const 0) (i32.const 64))
                (i32.store (i32.const 4) (i32.const 3))
                (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;
        let mut session = open(guest).expect("open");
        for seed in [[1; 32], [2; 32]] {
            let reply = call(&mut session, &seed, b"").expect("run");
            assert_eq!(stdout(&reply), &[1, 1, 3]);
        }
    }

    #[test]
    fn rejects_function_references_and_out_of_bounds_globals() {
        // 1. `ref.as_non_null` (guard-page escape payload via SymStack) is rejected at validation and transform.
        let ref_as_non_null = wat(r#"(module
            (import "wasi_snapshot_preview1" "random_get" (func $random_get (param i32 i32) (result i32)))
            (memory (export "memory") 1)
            (elem declare func $helper)
            (func $helper)
            (func (export "_start")
                (local $addr i32)
                (if (call $random_get (i32.const 128) (i32.const 8)) (then unreachable))
                (local.set $addr (i32.add (i32.const 65535) (memory.size)))
                (local.get $addr)
                (block
                    ref.func $helper
                    ref.as_non_null
                    drop
                    i32.const 0
                    drop
                )
                i32.const 0x1337
                i32.store))"#);
        assert!(validate(&ref_as_non_null).unwrap_err().starts_with("invalid Wasm"));
        assert!(transform(&ref_as_non_null, b"aaaaa-aa", true).is_err());

        // 2. `br_on_null` / `br_on_non_null` (missing BoundsTracker meet-edge payload) are rejected.
        let br_on_null = wat(r#"(module
            (memory (export "memory") 1)
            (func (export "_start")
                (local $p i32)
                (block
                    (local.set $p (i32.const 65536))
                    ref.null func
                    br_on_null 0
                    drop
                    (local.set $p (i32.const 0))
                    (drop (i32.load (local.get $p)))
                )
                (i32.store (local.get $p) (i32.const 0x4242))))"#);
        assert!(validate(&br_on_null).unwrap_err().starts_with("invalid Wasm"));
        assert!(
            transform(&br_on_null, b"aaaaa-aa", true)
                .unwrap_err()
                .contains("typed function reference")
        );

        let br_on_non_null = wat(r#"(module
            (memory (export "memory") 1)
            (elem declare func $helper)
            (func $helper)
            (func (export "_start")
                (block (result (ref func))
                    ref.func $helper
                    br_on_non_null 0
                    unreachable
                )
                drop))"#);
        assert!(validate(&br_on_non_null).unwrap_err().starts_with("invalid Wasm"));
        assert!(
            transform(&br_on_non_null, b"aaaaa-aa", true)
                .unwrap_err()
                .contains("typed function reference")
        );

        // 3. `call_ref` / `return_call_ref` (`proc_exit` unwinding bypass payload) are rejected.
        let call_ref = wat(r#"(module
            (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
            (memory (export "memory") 1)
            (type $t (func))
            (elem declare func $do_exit)
            (func $do_exit (type $t)
                (call $exit (i32.const 42)))
            (func (export "_start")
                ref.func $do_exit
                call_ref $t
                unreachable))"#);
        assert!(validate(&call_ref).unwrap_err().starts_with("invalid Wasm"));
        assert!(
            transform(&call_ref, b"aaaaa-aa", true)
                .unwrap_err()
                .contains("typed function reference")
        );

        let return_call_ref = wat(r#"(module
            (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
            (memory (export "memory") 1)
            (type $t (func))
            (elem declare func $do_exit)
            (func $do_exit (type $t)
                (call $exit (i32.const 42)))
            (func (export "_start")
                ref.func $do_exit
                return_call_ref $t))"#);
        assert!(validate(&return_call_ref).unwrap_err().starts_with("invalid Wasm"));
        assert!(
            transform(&return_call_ref, b"aaaaa-aa", true)
                .unwrap_err()
                .contains("typed function reference")
        );

        // `extended_const` is also excluded by the allowlist.
        let extended_const = wat(r#"(module
            (memory (export "memory") 1)
            (global i32 (i32.add (i32.const 1) (i32.const 2)))
            (func (export "_start")))"#);
        assert!(validate(&extended_const).unwrap_err().starts_with("invalid Wasm"));

        // 4. Out-of-range guest `global.get` and `global.set` are rejected by both validate and transform.
        for op in [Instruction::GlobalGet(0), Instruction::GlobalSet(0)] {
            let mut m = Module::new();
            let mut types = TypeSection::new();
            types.ty().function([], []);
            m.section(&types);
            let mut funcs = FunctionSection::new();
            funcs.function(0);
            m.section(&funcs);
            let mut mems = MemorySection::new();
            mems.memory(MemoryType {
                minimum: 1,
                maximum: Some(1),
                memory64: false,
                shared: false,
                page_size_log2: None,
            });
            m.section(&mems);
            let mut exports = ExportSection::new();
            exports.export("_start", ExportKind::Func, 0);
            exports.export("memory", ExportKind::Memory, 0);
            m.section(&exports);
            let mut code = CodeSection::new();
            let mut f = Function::new([]);
            if matches!(op, Instruction::GlobalSet(_)) {
                f.instruction(&Instruction::I32Const(999));
                f.instruction(&op);
            } else {
                f.instruction(&op);
                f.instruction(&Instruction::Drop);
            }
            f.instruction(&Instruction::End);
            code.function(&f);
            m.section(&code);
            let wasm = m.finish();
            assert!(validate(&wasm).unwrap_err().starts_with("invalid Wasm"));
            assert!(
                transform(&wasm, b"aaaaa-aa", true)
                    .unwrap_err()
                    .contains("global index 0 is out of bounds")
            );
        }
    }
}
