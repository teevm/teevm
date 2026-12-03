//! Guest programs: WASI preview 1 validation and execution in Wasmi.

mod wasi;

use wasmi::{CompilationMode, Config, Engine, ExternType, Module, Store, StoreLimitsBuilder};
use zeroize::Zeroizing;

pub const GUEST_MEMORY_LIMIT: usize = 64 * 1024 * 1024;
/// Leaves room under the 2 MiB IC response limit for the signatures returned with this stdout.
pub const STDOUT_LIMIT: usize = 1024 * 1024;

/// How a guest that started ended.
#[derive(Debug, PartialEq, Eq)]
pub enum GuestError {
    Exit(i32),
    Trap(String),
    OutputTooLarge,
}

pub struct GuestInput {
    /// Private input. Dropping this value zeroizes the host copy.
    ///
    /// `fd_read` copies these bytes into the guest's Wasmi linear memory. That copy is not wiped.
    /// Wasmi does not zero a memory when the store is dropped, and this host does not either.
    pub stdin: Zeroizing<Vec<u8>>,
    /// Passed as `argv[1]`.
    pub argument: Option<String>,
    pub random_seed: [u8; 32],
}

/// A guest that started: its stdout, or how it failed.
#[derive(Debug, PartialEq, Eq)]
pub struct Ran {
    pub stdout: Result<Vec<u8>, GuestError>,
}

/// A module that loaded and passed the WASI command checks. It has not been instantiated.
struct Compiled {
    engine: Engine,
    module: Module,
}

fn engine() -> Engine {
    let mut config = Config::default();
    config
        .consume_fuel(false)
        .compilation_mode(CompilationMode::LazyTranslation)
        .wasm_multi_memory(false)
        .wasm_custom_page_sizes(false);
    Engine::new(&config)
}

/// Accepts only valid WASI preview 1 command modules that the runtime can link.
pub fn validate(wasm: &[u8]) -> Result<(), String> {
    load(wasm).map(drop)
}

/// Loads `wasm` and checks that it is a WASI command. Does not instantiate it or call `_start`.
fn load(wasm: &[u8]) -> Result<Compiled, String> {
    let engine = engine();
    let module = Module::new(&engine, wasm).map_err(|e| format!("invalid Wasm: {e}"))?;
    check_wasi_command(&module)?;
    Ok(Compiled { engine, module })
}

fn check_wasi_command(module: &Module) -> Result<(), String> {
    for import in module.imports() {
        let (namespace, name) = (import.module(), import.name());
        if namespace != wasi::MODULE {
            return Err(format!("import `{namespace}::{name}` is not from `{}`", wasi::MODULE));
        }
        let ExternType::Func(ty) = import.ty() else {
            return Err(format!("import `{namespace}::{name}` is not a function"));
        };
        match wasi::signature(name) {
            Some((params, results)) if ty.params() == params && ty.results() == results => {}
            Some(_) => return Err(format!("import `{namespace}::{name}` has the wrong signature")),
            None => return Err(format!("import `{namespace}::{name}` is not a WASI preview 1 function")),
        }
    }
    match module.get_export("_start") {
        Some(ExternType::Func(ty)) if ty.params().is_empty() && ty.results().is_empty() => {}
        _ => return Err("missing the `_start: [] -> []` command entry point".to_string()),
    }
    match module.get_export("memory") {
        Some(ExternType::Memory(_)) => Ok(()),
        _ => Err("missing the exported `memory`".to_string()),
    }
}

/// Instantiates `compiled` and calls `_start`.
///
/// `Err` means the module never started: it did not link, or it has no `_start` to call. An exit
/// or a trap from the Wasm start function or from `_start` is [`Ran`], because that code ran.
/// `proc_exit(0)` is success.
fn execute(compiled: &Compiled, input: GuestInput) -> Result<Ran, String> {
    let limits = StoreLimitsBuilder::new()
        .memory_size(GUEST_MEMORY_LIMIT)
        .instances(1)
        .memories(1)
        .build();
    let ctx = wasi::WasiCtx::new(input.stdin, input.argument, input.random_seed, STDOUT_LIMIT, limits);
    let mut store = Store::new(&compiled.engine, ctx);
    store.limiter(|ctx| &mut ctx.limits);

    let linker = wasi::linker(&compiled.engine).expect("WASI functions are defined once");
    let result = match linker.instantiate_and_start(&mut store, &compiled.module) {
        // `proc_exit` and traps from the Wasm start function are the guest returning.
        Err(error) if guest_returned(&error) || store.data().stdout_overflow => Err(error),
        Err(error) => return Err(error.to_string()),
        Ok(instance) => match instance.get_typed_func::<(), ()>(&store, "_start") {
            Err(error) => return Err(error.to_string()),
            Ok(start) => start.call(&mut store, ()),
        },
    };

    let ctx = store.into_data();
    let stdout = match result {
        Ok(()) => Ok(ctx.stdout),
        Err(_) if ctx.stdout_overflow => Err(GuestError::OutputTooLarge),
        Err(error) => match error.i32_exit_status() {
            Some(0) => Ok(ctx.stdout),
            Some(code) => Err(GuestError::Exit(code)),
            None => Err(GuestError::Trap(error.to_string())),
        },
    };
    Ok(Ran { stdout })
}

/// An exit status or a trap means guest code ran and came back. A link failure does not.
fn guest_returned(error: &wasmi::Error) -> bool {
    error.i32_exit_status().is_some() || error.as_trap_code().is_some()
}

/// Loads `wasm` and runs its `_start`. Fails, before the guest starts, only if the module does not
/// compile, is not a WASI command, or cannot be instantiated.
pub fn run(wasm: &[u8], input: GuestInput) -> Result<Ran, String> {
    execute(&load(wasm)?, input)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A WASI command that copies stdin to stdout, then exits with status `$exit`.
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
                        ;; iovec at 0: buf = 64, len = 1024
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

    /// A WASI command that prints its arguments, NUL-separated.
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

    fn input(stdin: &[u8], argument: Option<&str>) -> GuestInput {
        GuestInput {
            stdin: Zeroizing::new(stdin.to_vec()),
            argument: argument.map(str::to_string),
            random_seed: [7; 32],
        }
    }

    /// The guest's stdout or how it failed.
    fn stdout(wasm: &[u8], input: GuestInput) -> Result<Vec<u8>, GuestError> {
        run(wasm, input).expect("the guest starts").stdout
    }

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
        assert!(reject(r#"(module (import "wasi_snapshot_preview1" "fd_write" (func (param i32))) (memory (export "memory") 1) (func (export "_start")))"#).contains("wrong signature"));
        assert!(reject(r#"(module (import "wasi_snapshot_preview1" "nope" (func)) (memory (export "memory") 1) (func (export "_start")))"#).contains("not a WASI preview 1 function"));
        assert!(
            reject(r#"(module (import "wasi_snapshot_preview1" "memory" (memory 1)) (func (export "_start")))"#)
                .contains("not a function")
        );
        assert!(reject(r#"(module (memory (export "memory") 1))"#).contains("_start"));
        assert!(
            reject(r#"(module (memory (export "memory") 1) (func (export "_start") (param i32)))"#).contains("_start")
        );
        assert!(reject(r#"(module (func (export "_start")))"#).contains("memory"));
    }

    #[test]
    fn wasi_table_is_exactly_preview1() {
        let names: Vec<_> = wasi::FUNCTIONS.iter().map(|(name, _, _)| *name).collect();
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
        let imports: String = wasi::FUNCTIONS
            .iter()
            .map(|(name, params, results)| {
                let ty = |kw: &str, types: &[wasmi::ValType]| {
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
        assert_eq!(stdout(&wasm, input(b"", None)), Ok(vec![]));
    }

    #[test]
    fn stdin_becomes_stdout() {
        let private = b"the private input".repeat(200);
        assert_eq!(stdout(&cat(0), input(&private, None)), Ok(private));
    }

    #[test]
    fn public_input_is_the_only_argument() {
        let wasm = wat::parse_str(ECHO_ARGS).unwrap();
        assert_eq!(stdout(&wasm, input(b"", Some("cafe"))), Ok(b"guest\0cafe\0".to_vec()));
        assert_eq!(stdout(&wasm, input(b"", None)), Ok(b"guest\0".to_vec()));
    }

    #[test]
    fn every_clock_reads_zero_and_never_advances() {
        // Each call leaves `value: u64, errno: u8` in a slot that starts as all ones. Clocks 0-3 are
        // read twice with busy work in between, then clock 4, which does not exist. After that come
        // the resolutions of clocks 0-4.
        let wasm = wat::parse_str(
            r#"(module
                (import "wasi_snapshot_preview1" "clock_time_get" (func $time (param i32 i64 i32) (result i32)))
                (import "wasi_snapshot_preview1" "clock_res_get" (func $res (param i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (func $read (param $id i32) (param $slot i32)
                    (i64.store (local.get $slot) (i64.const -1))
                    (i32.store8 offset=8 (local.get $slot)
                        (call $time (local.get $id) (i64.const 1) (local.get $slot))))
                (func $resolution (param $id i32) (param $slot i32)
                    (i64.store (local.get $slot) (i64.const -1))
                    (i32.store8 offset=8 (local.get $slot) (call $res (local.get $id) (local.get $slot))))
                (func (export "_start")
                    (local $id i32) (local $spin i32)
                    (loop $clocks
                        (call $read (local.get $id) (i32.add (i32.const 64) (i32.mul (local.get $id) (i32.const 18))))
                        (local.set $spin (i32.const 100000))
                        (loop $busy (br_if $busy (local.tee $spin (i32.sub (local.get $spin) (i32.const 1)))))
                        (call $read (local.get $id) (i32.add (i32.const 73) (i32.mul (local.get $id) (i32.const 18))))
                        (local.set $id (i32.add (local.get $id) (i32.const 1)))
                        (br_if $clocks (i32.lt_u (local.get $id) (i32.const 4))))
                    (call $read (i32.const 4) (i32.const 136))
                    (local.set $id (i32.const 0))
                    (loop $resolutions
                        (call $resolution (local.get $id) (i32.add (i32.const 145) (i32.mul (local.get $id) (i32.const 9))))
                        (local.set $id (i32.add (local.get $id) (i32.const 1)))
                        (br_if $resolutions (i32.le_u (local.get $id) (i32.const 4))))
                    (i32.store (i32.const 0) (i32.const 64))
                    (i32.store (i32.const 4) (i32.const 126))
                    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#,
        )
        .unwrap();

        let frozen = [0; 4 * 2 * 9];
        let one_ns = [1, 0, 0, 0, 0, 0, 0, 0, 0].repeat(4);
        let unknown = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, wasi::ERRNO_INVAL as u8];
        assert_eq!(
            stdout(&wasm, input(b"", None)),
            Ok([frozen.as_slice(), &unknown, &one_ns, &unknown].concat())
        );
    }

    #[test]
    fn nonzero_exit_fails() {
        assert_eq!(stdout(&cat(3), input(b"x", None)), Err(GuestError::Exit(3)));
    }

    #[test]
    fn the_same_inputs_finish_the_same_way() {
        let countdown = wat::parse_str(
            r#"(module (memory (export "memory") 1)
                (func (export "_start") (local $n i32)
                    (local.set $n (i32.const 2000000))
                    (loop $l (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))))"#,
        )
        .unwrap();
        let ran = run(&countdown, input(b"", None)).unwrap();
        assert_eq!(ran.stdout, Ok(vec![]));
        assert_eq!(run(&countdown, input(b"", None)).unwrap().stdout, ran.stdout);
    }

    /// `_start` is the Wasm start function and exits with `proc_exit(0)` after writing one byte.
    fn exit_from_start(status: i32) -> Vec<u8> {
        wat::parse_str(format!(
            r#"(module
                (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
                (memory (export "memory") 1)
                (func $_start
                    (i32.store8 (i32.const 64) (i32.const 65))
                    (i32.store (i32.const 0) (i32.const 64))
                    (i32.store (i32.const 4) (i32.const 1))
                    (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
                    (call $exit (i32.const {status})))
                (export "_start" (func $_start))
                (start $_start))"#
        ))
        .unwrap()
    }

    #[test]
    fn proc_exit_zero_from_start_is_success() {
        let ran = run(&exit_from_start(0), input(b"", None)).unwrap();
        assert_eq!(ran.stdout, Ok(b"A".to_vec()));
    }

    #[test]
    fn proc_exit_nonzero_from_start_is_a_guest_exit() {
        let ran = run(&exit_from_start(4), input(b"", None)).unwrap();
        assert_eq!(ran.stdout, Err(GuestError::Exit(4)));
    }

    #[test]
    fn a_start_section_trap_is_a_guest_failure() {
        let wasm = wat::parse_str(
            r#"(module
                (memory (export "memory") 1)
                (func $trap unreachable)
                (start $trap)
                (func (export "_start")))"#,
        )
        .unwrap();
        assert!(validate(&wasm).is_ok(), "loading does not run the start section");
        let ran = run(&wasm, input(b"", None)).unwrap();
        assert!(matches!(ran.stdout, Err(GuestError::Trap(_))));
    }

    #[test]
    fn a_module_that_does_not_compile_never_starts() {
        assert!(run(b"not wasm", input(b"", None)).is_err());
        let no_start = wat::parse_str(r#"(module (memory (export "memory") 1))"#).unwrap();
        assert!(run(&no_start, input(b"", None)).unwrap_err().contains("_start"));
    }

    #[test]
    fn closed_streams_are_bad_descriptors() {
        // Records eight errnos at 100 and prints them; `$tail` runs after that.
        let guest = |tail: &str| {
            wat::parse_str(format!(
                r#"(module
                    (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
                    (import "wasi_snapshot_preview1" "fd_read" (func $read (param i32 i32 i32 i32) (result i32)))
                    (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
                    (import "wasi_snapshot_preview1" "fd_seek" (func $seek (param i32 i64 i32 i32) (result i32)))
                    (import "wasi_snapshot_preview1" "fd_fdstat_get" (func $fdstat (param i32 i32) (result i32)))
                    (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
                    (memory (export "memory") 1)
                    (func (export "_start")
                        (i32.store (i32.const 0) (i32.const 64))
                        (i32.store (i32.const 4) (i32.const 1))
                        (i32.store8 (i32.const 100) (call $close (i32.const 0)))
                        (i32.store8 (i32.const 101) (call $read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 8)))
                        (i32.store8 (i32.const 102) (call $close (i32.const 0)))
                        (i32.store8 (i32.const 103) (call $fdstat (i32.const 0) (i32.const 200)))
                        (i32.store8 (i32.const 104) (call $close (i32.const 2)))
                        (i32.store8 (i32.const 105) (call $write (i32.const 2) (i32.const 0) (i32.const 1) (i32.const 8)))
                        (i32.store8 (i32.const 106) (call $seek (i32.const 2) (i64.const 0) (i32.const 0) (i32.const 8)))
                        (i32.store8 (i32.const 107) (call $seek (i32.const 1) (i64.const 0) (i32.const 0) (i32.const 8)))
                        (i32.store (i32.const 16) (i32.const 100))
                        (i32.store (i32.const 20) (i32.const 8))
                        (drop (call $write (i32.const 1) (i32.const 16) (i32.const 1) (i32.const 24)))
                        {tail}))"#
            ))
            .unwrap()
        };
        let (ok, badf, spipe) = (0, wasi::ERRNO_BADF as u8, wasi::ERRNO_SPIPE as u8);

        assert_eq!(
            stdout(&guest(""), input(b"x", None)),
            Ok(vec![ok, badf, badf, badf, ok, badf, badf, spipe])
        );
        let write_after_closing_stdout = r#"(drop (call $close (i32.const 1)))
            (call $exit (call $write (i32.const 1) (i32.const 16) (i32.const 1) (i32.const 24)))"#;
        assert_eq!(
            stdout(&guest(write_after_closing_stdout), input(b"x", None)),
            Err(GuestError::Exit(wasi::ERRNO_BADF))
        );
    }

    #[test]
    fn stdout_is_capped() {
        let big = vec![b'a'; STDOUT_LIMIT + 1];
        assert_eq!(stdout(&cat(0), input(&big, None)), Err(GuestError::OutputTooLarge));
    }

    #[test]
    fn memory_growth_is_capped() {
        let wasm = wat::parse_str(
            r#"(module (memory (export "memory") 1)
                (func (export "_start")
                    (if (i32.ne (memory.grow (i32.const 2048)) (i32.const -1)) (then unreachable))))"#,
        )
        .unwrap();
        assert_eq!(stdout(&wasm, input(b"", None)), Ok(vec![]));
    }
}
