//! Guest programs: WASI preview 1 validation and execution in Wasmi.

mod wasi;

use wasmi::{CompilationMode, Config, Engine, Error, ExternType, Module, Store, StoreLimitsBuilder, TrapCode};

/// The most Wasmi fuel one run may have. Ordinary guest code costs 15-27 IC instructions per unit of
/// fuel, but a `call_indirect` loop costs about 111. At that worst case this is 33 billion
/// instructions, which leaves about 15% of the 40 billion instruction limit of the message that runs
/// the guest. Every run gets all of it.
pub const GUEST_FUEL: u64 = 300_000_000;
pub const GUEST_MEMORY_LIMIT: usize = 64 * 1024 * 1024;
/// Leaves room under the 2 MiB IC response limit for the signatures returned with this stdout.
pub const STDOUT_LIMIT: usize = 1024 * 1024;

/// How a guest that started ended.
#[derive(Debug, PartialEq, Eq)]
pub enum GuestError {
    Exit(i32),
    Trap(String),
    OutOfFuel,
    OutputTooLarge,
}

pub struct GuestInput {
    pub stdin: Vec<u8>,
    /// Passed as `argv[1]`.
    pub argument: Option<String>,
    pub random_seed: [u8; 32],
}

/// A guest that started: its stdout or how it failed, and the fuel it burned.
#[derive(Debug, PartialEq, Eq)]
pub struct Ran {
    pub stdout: Result<Vec<u8>, GuestError>,
    /// At most [`GUEST_FUEL`], and all of it when the guest ran out.
    pub fuel_used: u64,
}

fn engine() -> Engine {
    let mut config = Config::default();
    config
        .consume_fuel(true)
        .compilation_mode(CompilationMode::LazyTranslation)
        .wasm_multi_memory(false)
        .wasm_custom_page_sizes(false);
    Engine::new(&config)
}

/// Accepts only valid WASI preview 1 command modules that the runtime can link.
pub fn validate(wasm: &[u8]) -> Result<(), String> {
    let module = Module::new(&engine(), wasm).map_err(|e| format!("invalid Wasm: {e}"))?;
    check_wasi_command(&module)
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

/// Runs the module's `_start` with [`GUEST_FUEL`]. Fails, before the guest starts, only if the
/// module does not compile or is not a WASI command.
pub fn run(wasm: &[u8], input: GuestInput) -> Result<Ran, String> {
    let engine = engine();
    let module = Module::new(&engine, wasm).map_err(|e| e.to_string())?;
    check_wasi_command(&module)?;

    let limits = StoreLimitsBuilder::new()
        .memory_size(GUEST_MEMORY_LIMIT)
        .instances(1)
        .memories(1)
        .build();
    let ctx = wasi::WasiCtx::new(input.stdin, input.argument, input.random_seed, STDOUT_LIMIT, limits);
    let mut store = Store::new(&engine, ctx);
    store.limiter(|ctx| &mut ctx.limits);
    store.set_fuel(GUEST_FUEL).expect("fuel metering is enabled");

    let linker = wasi::linker(&engine).expect("WASI functions are defined once");
    let result = linker
        .instantiate_and_start(&mut store, &module)
        .and_then(|instance| instance.get_typed_func::<(), ()>(&store, "_start"))
        .and_then(|start| start.call(&mut store, ()));

    let fuel_left = store.get_fuel().expect("fuel metering is enabled");
    let ctx = store.into_data();
    let stdout = match result {
        Ok(()) => Ok(ctx.stdout),
        Err(_) if ctx.stdout_overflow => Err(GuestError::OutputTooLarge),
        Err(error) => match error.i32_exit_status() {
            Some(0) => Ok(ctx.stdout),
            Some(code) => Err(GuestError::Exit(code)),
            None => Err(trap(error)),
        },
    };
    // Wasmi stops before an instruction it cannot pay for, which can leave a little fuel unspent.
    let fuel_used = if stdout == Err(GuestError::OutOfFuel) {
        GUEST_FUEL
    } else {
        GUEST_FUEL - fuel_left
    };
    Ok(Ran { stdout, fuel_used })
}

fn trap(error: Error) -> GuestError {
    match error.as_trap_code() {
        Some(TrapCode::OutOfFuel) => GuestError::OutOfFuel,
        _ => GuestError::Trap(error.to_string()),
    }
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
            stdin: stdin.to_vec(),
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
    fn runaway_guest_runs_out_of_fuel_and_burns_all_of_it() {
        let wasm =
            wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "_start") (loop $l (br $l))))"#)
                .unwrap();
        assert_eq!(
            run(&wasm, input(b"", None)),
            Ok(Ran {
                stdout: Err(GuestError::OutOfFuel),
                fuel_used: GUEST_FUEL
            })
        );
    }

    #[test]
    fn a_run_reports_the_fuel_it_burned() {
        // Counts down from two million: at least one unit of fuel per iteration, and well under 25.
        let countdown = wat::parse_str(
            r#"(module (memory (export "memory") 1)
                (func (export "_start") (local $n i32)
                    (local.set $n (i32.const 2000000))
                    (loop $l (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))))"#,
        )
        .unwrap();
        let ran = run(&countdown, input(b"", None)).unwrap();
        assert_eq!(ran.stdout, Ok(vec![]));
        assert!((2_000_000..50_000_000).contains(&ran.fuel_used), "{}", ran.fuel_used);
        assert_eq!(
            run(&countdown, input(b"", None)).unwrap(),
            ran,
            "the same run burns the same fuel"
        );

        let failed = run(&cat(3), input(b"x", None)).unwrap();
        assert_eq!(failed.stdout, Err(GuestError::Exit(3)));
        assert!((1..1_000_000).contains(&failed.fuel_used), "{}", failed.fuel_used);
    }

    #[test]
    fn a_module_that_does_not_compile_never_starts() {
        assert!(run(b"not wasm", input(b"", None)).is_err());
        let no_start = wat::parse_str(r#"(module (memory (export "memory") 1))"#).unwrap();
        assert!(run(&no_start, input(b"", None)).unwrap_err().contains("_start"));
    }

    #[test]
    fn host_calls_pay_fuel() {
        let wasm = wat::parse_str(
            r#"(module
                (import "wasi_snapshot_preview1" "random_get" (func $random (param i32 i32) (result i32)))
                (memory (export "memory") 2)
                (func (export "_start") (loop $l (drop (call $random (i32.const 0) (i32.const 65536))) (br $l))))"#,
        )
        .unwrap();
        assert_eq!(stdout(&wasm, input(b"", None)), Err(GuestError::OutOfFuel));
    }

    #[test]
    fn argument_copies_pay_fuel() {
        let wasm = wat::parse_str(
            r#"(module
                (import "wasi_snapshot_preview1" "args_get" (func $args_get (param i32 i32) (result i32)))
                (memory (export "memory") 32)
                (func (export "_start") (loop $l (drop (call $args_get (i32.const 0) (i32.const 64))) (br $l))))"#,
        )
        .unwrap();
        let large_argument = "00".repeat(500_000);
        assert_eq!(
            stdout(&wasm, input(b"", Some(&large_argument))),
            Err(GuestError::OutOfFuel)
        );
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
