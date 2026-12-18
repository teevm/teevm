//! Hosts for one sha256-preimage run.
//!
//! Preview 1 serves the five imports that guest has.
//! Preview 2 serves the canonical ABI imports in the embedded core module.
//! The read and write records follow that module's glue.

use std::collections::BTreeMap;

use wasmi::{Caller, Error, Extern, Instance, Linker, Memory, Store, StoreLimits, StoreLimitsBuilder};

use crate::fuel::GuestWasm;

const PAGE: usize = 65_536;
const MEMORY_LIMIT: usize = 64 * PAGE;
const STDOUT_LIMIT: usize = 1024 * 1024;

const ERRNO_SUCCESS: i32 = 0;
const ERRNO_BADF: i32 = 8;
const ERRNO_FBIG: i32 = 22;

const STDIN: i32 = 0;
const STDOUT: i32 = 1;
const STDERR: i32 = 2;

const P2_STDIN: i32 = 1;
const P2_STDOUT: i32 = 2;
const P2_STDERR: i32 = 3;

pub struct Finished {
    pub stdout: Vec<u8>,
    pub stderr_bytes: usize,
    /// Fuel consumed after `set_fuel`, including the trap raised by exit.
    pub fuel: u64,
    /// Fuel consumed up to the exit host, before Wasmi raises the exit trap.
    pub fuel_before_trap: Option<u64>,
    pub calls: BTreeMap<&'static str, u64>,
    pub exit_code: i32,
}

struct Ctx {
    stdin: Vec<u8>,
    stdin_at: usize,
    stdout: Vec<u8>,
    stderr_bytes: usize,
    calls: BTreeMap<&'static str, u64>,
    fuel_at_exit: Option<u64>,
    exit_code: Option<i32>,
    limits: StoreLimits,
}

impl Ctx {
    fn new(stdin: &[u8]) -> Self {
        Self {
            stdin: stdin.to_vec(),
            stdin_at: 0,
            stdout: Vec::new(),
            stderr_bytes: 0,
            calls: BTreeMap::new(),
            fuel_at_exit: None,
            exit_code: None,
            limits: StoreLimitsBuilder::new()
                .memory_size(MEMORY_LIMIT)
                .instances(1)
                .memories(1)
                .build(),
        }
    }

    fn note(&mut self, name: &'static str) {
        *self.calls.entry(name).or_insert(0) += 1;
    }
}

pub fn run_preview1(wasm: &GuestWasm, stdin: &[u8]) -> Result<Finished, String> {
    let mut linker = Linker::new(wasm.engine());
    link_preview1(&mut linker).map_err(|error| error.to_string())?;
    run(wasm, linker, stdin, "_start")
}

pub fn run_preview2(wasm: &GuestWasm, stdin: &[u8]) -> Result<Finished, String> {
    let mut linker = Linker::new(wasm.engine());
    link_preview2(&mut linker).map_err(|error| error.to_string())?;
    run(wasm, linker, stdin, "wasi:cli/run@0.2.12#run")
}

fn run(wasm: &GuestWasm, linker: Linker<Ctx>, stdin: &[u8], entry: &str) -> Result<Finished, String> {
    let mut store = Store::new(wasm.engine(), Ctx::new(stdin));
    store.limiter(|ctx| &mut ctx.limits);
    let instance = linker
        .instantiate_and_start(&mut store, wasm.module())
        .map_err(|error| format!("instantiate {entry}: {error}"))?;
    store.set_fuel(u64::MAX).map_err(|error| error.to_string())?;
    let start_fuel = store.get_fuel().map_err(|error| error.to_string())?;
    let call = call_entry(&instance, &mut store, entry)?;
    let end_fuel = store
        .get_fuel()
        .map_err(|error| format!("fuel after {entry}: {error}"))?;
    let ctx = store.into_data();
    let fuel = start_fuel
        .checked_sub(end_fuel)
        .ok_or_else(|| "fuel counter wrapped".to_string())?;
    let fuel_before_trap = match ctx.fuel_at_exit {
        Some(remaining) => Some(
            start_fuel
                .checked_sub(remaining)
                .ok_or_else(|| "fuel counter wrapped before the trap".to_string())?,
        ),
        None => None,
    };
    let exit_code = match call {
        Ok(()) => ctx.exit_code.unwrap_or(0),
        Err(error) => error
            .i32_exit_status()
            .ok_or_else(|| format!("guest trap after {} calls: {error}", ctx.calls.values().sum::<u64>()))?,
    };
    if ctx.stdout.len() > STDOUT_LIMIT {
        return Err("stdout exceeded 1 MiB".to_string());
    }
    Ok(Finished {
        stdout: ctx.stdout,
        stderr_bytes: ctx.stderr_bytes,
        fuel,
        fuel_before_trap,
        calls: ctx.calls,
        exit_code,
    })
}

fn call_entry(instance: &Instance, store: &mut Store<Ctx>, entry: &str) -> Result<Result<(), Error>, String> {
    if let Ok(func) = instance.get_typed_func::<(), ()>(&*store, entry) {
        return Ok(func.call(store, ()));
    }
    let func = instance
        .get_typed_func::<(), i32>(&*store, entry)
        .map_err(|error| format!("entry {entry}: {error}"))?;
    Ok(func.call(store, ()).map(|_| ()))
}

fn link_preview1(linker: &mut Linker<Ctx>) -> Result<(), Error> {
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "environ_sizes_get",
        |mut caller: Caller<'_, Ctx>, count: i32, buf_size: i32| -> Result<i32, Error> {
            caller.data_mut().note("environ_sizes_get");
            let memory = guest_memory(&mut caller)?;
            write_u32(&mut caller, &memory, count, 0)?;
            write_u32(&mut caller, &memory, buf_size, 0)?;
            Ok(ERRNO_SUCCESS)
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "environ_get",
        |mut caller: Caller<'_, Ctx>, _: i32, _: i32| -> Result<i32, Error> {
            caller.data_mut().note("environ_get");
            Ok(ERRNO_SUCCESS)
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_read",
        |mut caller: Caller<'_, Ctx>, fd: i32, iovs: i32, iovs_len: i32, nread: i32| -> Result<i32, Error> {
            caller.data_mut().note("fd_read");
            let memory = guest_memory(&mut caller)?;
            fd_read(&mut caller, &memory, fd, iovs, iovs_len, nread)
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "fd_write",
        |mut caller: Caller<'_, Ctx>, fd: i32, iovs: i32, iovs_len: i32, nwritten: i32| -> Result<i32, Error> {
            caller.data_mut().note("fd_write");
            let memory = guest_memory(&mut caller)?;
            fd_write(&mut caller, &memory, fd, iovs, iovs_len, nwritten)
        },
    )?;
    linker.func_wrap(
        "wasi_snapshot_preview1",
        "proc_exit",
        |mut caller: Caller<'_, Ctx>, code: i32| -> Result<(), Error> {
            caller.data_mut().note("proc_exit");
            exit(&mut caller, code)
        },
    )?;
    Ok(())
}

fn link_preview2(linker: &mut Linker<Ctx>) -> Result<(), Error> {
    drop_fn(linker, "wasi:io/error@0.2.12", "[resource-drop]error")?;
    drop_fn(linker, "wasi:io/poll@0.2.12", "[resource-drop]pollable")?;
    drop_fn(linker, "wasi:io/streams@0.2.12", "[resource-drop]input-stream")?;
    drop_fn(linker, "wasi:io/streams@0.2.12", "[resource-drop]output-stream")?;
    drop_fn(
        linker,
        "wasi:cli/terminal-input@0.2.12",
        "[resource-drop]terminal-input",
    )?;
    drop_fn(
        linker,
        "wasi:cli/terminal-output@0.2.12",
        "[resource-drop]terminal-output",
    )?;
    linker.func_wrap(
        "wasi:cli/environment@0.2.12",
        "get-environment",
        |mut caller: Caller<'_, Ctx>, retptr: i32| -> Result<(), Error> {
            caller.data_mut().note("get-environment");
            let memory = guest_memory(&mut caller)?;
            // Empty `list<tuple<string, string>>`: pointer 0, length 0.
            write_bytes(&mut caller, &memory, retptr, &[0; 8])
        },
    )?;
    linker.func_wrap(
        "wasi:cli/exit@0.2.12",
        "exit",
        |mut caller: Caller<'_, Ctx>, status: i32| -> Result<(), Error> {
            caller.data_mut().note("exit");
            exit(&mut caller, if status == 0 { 0 } else { 1 })
        },
    )?;
    linker.func_wrap(
        "wasi:cli/exit@0.2.12",
        "exit-with-code",
        |mut caller: Caller<'_, Ctx>, code: i32| -> Result<(), Error> {
            caller.data_mut().note("exit-with-code");
            exit(&mut caller, code)
        },
    )?;
    linker.func_wrap(
        "wasi:io/poll@0.2.12",
        "[method]pollable.block",
        |mut caller: Caller<'_, Ctx>, _: i32| -> Result<(), Error> {
            caller.data_mut().note("pollable.block");
            Ok(())
        },
    )?;
    linker.func_wrap(
        "wasi:io/poll@0.2.12",
        "poll",
        |mut caller: Caller<'_, Ctx>, _: i32, _: i32, retptr: i32| -> Result<(), Error> {
            caller.data_mut().note("poll");
            let memory = guest_memory(&mut caller)?;
            write_bytes(&mut caller, &memory, retptr, &[0; 8])
        },
    )?;
    linker.func_wrap(
        "wasi:io/streams@0.2.12",
        "[method]input-stream.read",
        |mut caller: Caller<'_, Ctx>, handle: i32, len: i64, retptr: i32| -> Result<(), Error> {
            caller.data_mut().note("input-stream.read");
            read_stream(&mut caller, handle, len, retptr)
        },
    )?;
    linker.func_wrap(
        "wasi:io/streams@0.2.12",
        "[method]input-stream.subscribe",
        |mut caller: Caller<'_, Ctx>, _: i32| -> Result<i32, Error> {
            caller.data_mut().note("input-stream.subscribe");
            Ok(4)
        },
    )?;
    linker.func_wrap(
        "wasi:io/streams@0.2.12",
        "[method]output-stream.check-write",
        |mut caller: Caller<'_, Ctx>, _: i32, retptr: i32| -> Result<(), Error> {
            caller.data_mut().note("output-stream.check-write");
            let memory = guest_memory(&mut caller)?;
            let mut record = [0u8; 16];
            record[8..16].copy_from_slice(&(STDOUT_LIMIT as u64).to_le_bytes());
            write_bytes(&mut caller, &memory, retptr, &record)
        },
    )?;
    linker.func_wrap(
        "wasi:io/streams@0.2.12",
        "[method]output-stream.write",
        |mut caller: Caller<'_, Ctx>, handle: i32, ptr: i32, len: i32, retptr: i32| -> Result<(), Error> {
            caller.data_mut().note("output-stream.write");
            write_stream(&mut caller, handle, ptr, len, retptr)
        },
    )?;
    linker.func_wrap(
        "wasi:io/streams@0.2.12",
        "[method]output-stream.blocking-flush",
        |mut caller: Caller<'_, Ctx>, _: i32, retptr: i32| -> Result<(), Error> {
            caller.data_mut().note("output-stream.blocking-flush");
            let memory = guest_memory(&mut caller)?;
            write_bytes(&mut caller, &memory, retptr, &[0])
        },
    )?;
    linker.func_wrap(
        "wasi:io/streams@0.2.12",
        "[method]output-stream.subscribe",
        |mut caller: Caller<'_, Ctx>, _: i32| -> Result<i32, Error> {
            caller.data_mut().note("output-stream.subscribe");
            Ok(4)
        },
    )?;
    linker.func_wrap(
        "wasi:cli/stdin@0.2.12",
        "get-stdin",
        |mut caller: Caller<'_, Ctx>| -> Result<i32, Error> {
            caller.data_mut().note("get-stdin");
            Ok(P2_STDIN)
        },
    )?;
    linker.func_wrap(
        "wasi:cli/stdout@0.2.12",
        "get-stdout",
        |mut caller: Caller<'_, Ctx>| -> Result<i32, Error> {
            caller.data_mut().note("get-stdout");
            Ok(P2_STDOUT)
        },
    )?;
    linker.func_wrap(
        "wasi:cli/stderr@0.2.12",
        "get-stderr",
        |mut caller: Caller<'_, Ctx>| -> Result<i32, Error> {
            caller.data_mut().note("get-stderr");
            Ok(P2_STDERR)
        },
    )?;
    none_option(linker, "wasi:cli/terminal-stdin@0.2.12", "get-terminal-stdin")?;
    none_option(linker, "wasi:cli/terminal-stdout@0.2.12", "get-terminal-stdout")?;
    none_option(linker, "wasi:cli/terminal-stderr@0.2.12", "get-terminal-stderr")?;
    linker.func_wrap(
        "wasi:clocks/monotonic-clock@0.2.12",
        "subscribe-duration",
        |mut caller: Caller<'_, Ctx>, _: i64| -> Result<i32, Error> {
            caller.data_mut().note("subscribe-duration");
            Ok(4)
        },
    )?;
    Ok(())
}

fn drop_fn(linker: &mut Linker<Ctx>, module: &'static str, name: &'static str) -> Result<(), Error> {
    linker
        .func_wrap(
            module,
            name,
            move |mut caller: Caller<'_, Ctx>, _: i32| -> Result<(), Error> {
                caller.data_mut().note(name);
                Ok(())
            },
        )
        .map_err(|error| Error::new(error.to_string()))?;
    Ok(())
}

fn none_option(linker: &mut Linker<Ctx>, module: &'static str, name: &'static str) -> Result<(), Error> {
    linker
        .func_wrap(
            module,
            name,
            move |mut caller: Caller<'_, Ctx>, retptr: i32| -> Result<(), Error> {
                caller.data_mut().note(name);
                let memory = guest_memory(&mut caller)?;
                // `option<resource>` discriminant 0 is none.
                write_bytes(&mut caller, &memory, retptr, &[0; 8])
            },
        )
        .map_err(|error| Error::new(error.to_string()))?;
    Ok(())
}

fn exit(caller: &mut Caller<'_, Ctx>, code: i32) -> Result<(), Error> {
    let fuel = caller.get_fuel().ok();
    let ctx = caller.data_mut();
    ctx.fuel_at_exit = fuel;
    ctx.exit_code = Some(code);
    Err(Error::i32_exit(code))
}

fn read_stream(caller: &mut Caller<'_, Ctx>, handle: i32, len: i64, retptr: i32) -> Result<(), Error> {
    if handle != P2_STDIN {
        return Err(Error::new(format!("read on handle {handle}")));
    }
    let want = usize::try_from(len).unwrap_or(0);
    let available = caller.data().stdin.len().saturating_sub(caller.data().stdin_at);
    let n = want.min(available);
    if n == 0 {
        let memory = guest_memory(caller)?;
        let mut record = [0u8; 12];
        record[0] = 1;
        record[4] = 1;
        return write_bytes(caller, &memory, retptr, &record);
    }
    let start = caller.data().stdin_at;
    let bytes = caller.data().stdin[start..start + n].to_vec();
    caller.data_mut().stdin_at = start + n;
    let realloc = caller
        .get_export("cabi_realloc")
        .and_then(Extern::into_func)
        .ok_or_else(|| Error::new("missing cabi_realloc"))?;
    let ptr = realloc
        .typed::<(i32, i32, i32, i32), i32>(&*caller)
        .map_err(|error| Error::new(error.to_string()))?
        .call(
            &mut *caller,
            (0, 0, 1, i32::try_from(n).map_err(|_| Error::new("read length"))?),
        )
        .map_err(|error| Error::new(format!("cabi_realloc: {error}")))?;
    let memory = guest_memory(caller)?;
    write_bytes(caller, &memory, ptr, &bytes)?;
    let mut record = [0u8; 12];
    record[4..8].copy_from_slice(&ptr.to_le_bytes());
    record[8..12].copy_from_slice(&(n as u32).to_le_bytes());
    write_bytes(caller, &memory, retptr, &record)
}

fn write_stream(caller: &mut Caller<'_, Ctx>, handle: i32, ptr: i32, len: i32, retptr: i32) -> Result<(), Error> {
    if handle != P2_STDOUT && handle != P2_STDERR {
        return Err(Error::new(format!("write on handle {handle}")));
    }
    let memory = guest_memory(caller)?;
    let data = read_bytes(caller, &memory, ptr, len)?;
    if handle == P2_STDOUT {
        let ctx = caller.data_mut();
        if ctx.stdout.len().saturating_add(data.len()) > STDOUT_LIMIT {
            return Err(Error::new("stdout exceeded 1 MiB"));
        }
        ctx.stdout.extend_from_slice(&data);
    } else {
        caller.data_mut().stderr_bytes += data.len();
    }
    let memory = guest_memory(caller)?;
    write_bytes(caller, &memory, retptr, &[0])
}

fn fd_read(
    caller: &mut Caller<'_, Ctx>,
    memory: &Memory,
    fd: i32,
    iovs: i32,
    iovs_len: i32,
    nread: i32,
) -> Result<i32, Error> {
    if fd != STDIN {
        return Ok(ERRNO_BADF);
    }
    let vectors = iovecs(caller, memory, iovs, iovs_len)?;
    let mut total = 0usize;
    for (buf, buf_len) in vectors {
        let start = caller.data().stdin_at;
        let n = caller.data().stdin.len().saturating_sub(start).min(buf_len as usize);
        let chunk = caller.data().stdin[start..start + n].to_vec();
        caller.data_mut().stdin_at = start + n;
        write_bytes(caller, memory, buf, &chunk)?;
        total += n;
        if n < buf_len as usize {
            break;
        }
    }
    let total = u32::try_from(total).map_err(|_| Error::new("read overflow"))?;
    write_u32(caller, memory, nread, total)?;
    Ok(ERRNO_SUCCESS)
}

fn fd_write(
    caller: &mut Caller<'_, Ctx>,
    memory: &Memory,
    fd: i32,
    iovs: i32,
    iovs_len: i32,
    nwritten: i32,
) -> Result<i32, Error> {
    if fd == STDIN {
        return Ok(ERRNO_BADF);
    }
    if fd != STDOUT && fd != STDERR {
        return Ok(ERRNO_BADF);
    }
    let vectors = iovecs(caller, memory, iovs, iovs_len)?;
    let mut total = 0u32;
    for (buf, buf_len) in vectors {
        let data = read_bytes(
            caller,
            memory,
            buf,
            i32::try_from(buf_len).map_err(|_| Error::new("iovec"))?,
        )?;
        if fd == STDOUT {
            let ctx = caller.data_mut();
            if ctx.stdout.len().saturating_add(data.len()) > STDOUT_LIMIT {
                return Ok(ERRNO_FBIG);
            }
            ctx.stdout.extend_from_slice(&data);
        } else {
            caller.data_mut().stderr_bytes += data.len();
        }
        total = total.checked_add(buf_len).ok_or_else(|| Error::new("write overflow"))?;
    }
    write_u32(caller, memory, nwritten, total)?;
    Ok(ERRNO_SUCCESS)
}

fn iovecs(caller: &Caller<'_, Ctx>, memory: &Memory, ptr: i32, len: i32) -> Result<Vec<(i32, u32)>, Error> {
    if len < 0 {
        return Err(Error::new("negative iovec length"));
    }
    let bytes = (len as u32).checked_mul(8).ok_or_else(|| Error::new("iovec length"))?;
    let raw = read_bytes(
        caller,
        memory,
        ptr,
        i32::try_from(bytes).map_err(|_| Error::new("iovec"))?,
    )?;
    let mut out = Vec::with_capacity(len as usize);
    for record in raw.chunks(8) {
        let buf = i32::from_le_bytes(record[0..4].try_into().unwrap());
        let buf_len = u32::from_le_bytes(record[4..8].try_into().unwrap());
        out.push((buf, buf_len));
    }
    Ok(out)
}

fn guest_memory(caller: &mut Caller<'_, Ctx>) -> Result<Memory, Error> {
    caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or_else(|| Error::new("missing memory"))
}

fn read_bytes(caller: &Caller<'_, Ctx>, memory: &Memory, ptr: i32, len: i32) -> Result<Vec<u8>, Error> {
    let range = range(ptr, len)?;
    let data = memory.data(caller);
    data.get(range)
        .map(|bytes| bytes.to_vec())
        .ok_or_else(|| Error::new("out of bounds read"))
}

fn write_bytes(caller: &mut Caller<'_, Ctx>, memory: &Memory, ptr: i32, bytes: &[u8]) -> Result<(), Error> {
    let len = i32::try_from(bytes.len()).map_err(|_| Error::new("write length"))?;
    let range = range(ptr, len)?;
    let data = memory.data_mut(caller);
    let dest = data.get_mut(range).ok_or_else(|| Error::new("out of bounds write"))?;
    dest.copy_from_slice(bytes);
    Ok(())
}

fn write_u32(caller: &mut Caller<'_, Ctx>, memory: &Memory, ptr: i32, value: u32) -> Result<(), Error> {
    write_bytes(caller, memory, ptr, &value.to_le_bytes())
}

fn range(ptr: i32, len: i32) -> Result<std::ops::Range<usize>, Error> {
    if len < 0 {
        return Err(Error::new("negative pointer length"));
    }
    let start = usize::try_from(u32::try_from(ptr).map_err(|_| Error::new("negative pointer"))?)
        .map_err(|_| Error::new("pointer"))?;
    let end = start
        .checked_add(len as usize)
        .ok_or_else(|| Error::new("pointer overflow"))?;
    Ok(start..end)
}
