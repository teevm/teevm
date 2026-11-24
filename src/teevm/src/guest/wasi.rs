//! WASI preview 1 host for guest programs.
//!
//! Stdin is the private input, stdout is collected as the committed data, stderr is discarded.
//! There is no filesystem, network, or environment. Every clock reads 0 and never advances, and
//! randomness is seeded, so every replica computes the same result.

use rand_chacha::{
    ChaCha20Rng,
    rand_core::{RngCore, SeedableRng},
};
use wasmi::{Caller, Engine, Error, Extern, Linker, StoreLimits, TrapCode, ValType};

pub const MODULE: &str = "wasi_snapshot_preview1";

// Host calls pay fuel at roughly the IC-instruction rate of guest code (25-40 instructions per
// unit), so the fuel limit also bounds time spent in the host. Measured on the IC: a call costs
// 0.5k-1.6k instructions, `random_get` about 80 per byte, and copying about 1.4 per byte.
const HOST_CALL_FUEL: u64 = 64;
const RANDOM_FUEL_PER_BYTE: u64 = 4;
const IOVEC_FUEL: u64 = 8;
/// For copies a guest can repeat (`args_get`). Copies from stdin and into stdout are bounded by
/// those streams' total size instead.
const COPY_FUEL_PER_BYTE: u64 = 1;

/// `argv[0]`; the public input, when present, is `argv[1]`.
const PROGRAM_NAME: &[u8] = b"guest";

const ERRNO_SUCCESS: i32 = 0;
pub(super) const ERRNO_BADF: i32 = 8;
const ERRNO_FAULT: i32 = 21;
const ERRNO_FBIG: i32 = 22;
pub(super) const ERRNO_INVAL: i32 = 28;
const ERRNO_NOSYS: i32 = 52;
const ERRNO_OVERFLOW: i32 = 61;
pub(super) const ERRNO_SPIPE: i32 = 70;

const CLOCK_REALTIME: i32 = 0;
const CLOCK_MONOTONIC: i32 = 1;
const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;
const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
/// What every clock reads, for the whole run. A guest is a function of its module and inputs, so
/// it never sees wall-clock, IC, or elapsed time.
const GUEST_TIME_NS: u64 = 0;
const CLOCK_RESOLUTION_NS: u64 = 1;
const FILETYPE_CHARACTER_DEVICE: u8 = 2;
const RIGHT_FD_READ: u64 = 1 << 1;
const RIGHT_FD_WRITE: u64 = 1 << 6;

const STDIN: i32 = 0;
const STDOUT: i32 = 1;
const STDERR: i32 = 2;

use ValType::{I32, I64};

/// Every WASI preview 1 function and its core Wasm signature. The linker defines all of them,
/// so a module that only imports from this table always instantiates.
pub(super) const FUNCTIONS: &[(&str, &[ValType], &[ValType])] = &[
    ("args_get", &[I32, I32], &[I32]),
    ("args_sizes_get", &[I32, I32], &[I32]),
    ("environ_get", &[I32, I32], &[I32]),
    ("environ_sizes_get", &[I32, I32], &[I32]),
    ("clock_res_get", &[I32, I32], &[I32]),
    ("clock_time_get", &[I32, I64, I32], &[I32]),
    ("fd_advise", &[I32, I64, I64, I32], &[I32]),
    ("fd_allocate", &[I32, I64, I64], &[I32]),
    ("fd_close", &[I32], &[I32]),
    ("fd_datasync", &[I32], &[I32]),
    ("fd_fdstat_get", &[I32, I32], &[I32]),
    ("fd_fdstat_set_flags", &[I32, I32], &[I32]),
    ("fd_fdstat_set_rights", &[I32, I64, I64], &[I32]),
    ("fd_filestat_get", &[I32, I32], &[I32]),
    ("fd_filestat_set_size", &[I32, I64], &[I32]),
    ("fd_filestat_set_times", &[I32, I64, I64, I32], &[I32]),
    ("fd_pread", &[I32, I32, I32, I64, I32], &[I32]),
    ("fd_prestat_get", &[I32, I32], &[I32]),
    ("fd_prestat_dir_name", &[I32, I32, I32], &[I32]),
    ("fd_pwrite", &[I32, I32, I32, I64, I32], &[I32]),
    ("fd_read", &[I32, I32, I32, I32], &[I32]),
    ("fd_readdir", &[I32, I32, I32, I64, I32], &[I32]),
    ("fd_renumber", &[I32, I32], &[I32]),
    ("fd_seek", &[I32, I64, I32, I32], &[I32]),
    ("fd_sync", &[I32], &[I32]),
    ("fd_tell", &[I32, I32], &[I32]),
    ("fd_write", &[I32, I32, I32, I32], &[I32]),
    ("path_create_directory", &[I32, I32, I32], &[I32]),
    ("path_filestat_get", &[I32, I32, I32, I32, I32], &[I32]),
    ("path_filestat_set_times", &[I32, I32, I32, I32, I64, I64, I32], &[I32]),
    ("path_link", &[I32, I32, I32, I32, I32, I32, I32], &[I32]),
    ("path_open", &[I32, I32, I32, I32, I32, I64, I64, I32, I32], &[I32]),
    ("path_readlink", &[I32, I32, I32, I32, I32, I32], &[I32]),
    ("path_remove_directory", &[I32, I32, I32], &[I32]),
    ("path_rename", &[I32, I32, I32, I32, I32, I32], &[I32]),
    ("path_symlink", &[I32, I32, I32, I32, I32], &[I32]),
    ("path_unlink_file", &[I32, I32, I32], &[I32]),
    ("poll_oneoff", &[I32, I32, I32, I32], &[I32]),
    ("proc_exit", &[I32], &[]),
    ("proc_raise", &[I32], &[I32]),
    ("sched_yield", &[], &[I32]),
    ("random_get", &[I32, I32], &[I32]),
    ("sock_accept", &[I32, I32, I32], &[I32]),
    ("sock_recv", &[I32, I32, I32, I32, I32, I32], &[I32]),
    ("sock_send", &[I32, I32, I32, I32, I32], &[I32]),
    ("sock_shutdown", &[I32, I32], &[I32]),
];

/// The core Wasm signature of the WASI preview 1 function `name`.
pub fn signature(name: &str) -> Option<(&'static [ValType], &'static [ValType])> {
    FUNCTIONS
        .iter()
        .find(|(function, _, _)| *function == name)
        .map(|(_, params, results)| (*params, *results))
}

pub struct WasiCtx {
    args: Vec<Vec<u8>>,
    stdin: Vec<u8>,
    stdin_offset: usize,
    pub stdout: Vec<u8>,
    stdout_limit: usize,
    pub stdout_overflow: bool,
    rng: ChaCha20Rng,
    /// Indexed by stdio descriptor.
    closed: [bool; 3],
    pub limits: StoreLimits,
}

impl WasiCtx {
    pub fn new(
        stdin: Vec<u8>,
        argument: Option<String>,
        random_seed: [u8; 32],
        stdout_limit: usize,
        limits: StoreLimits,
    ) -> Self {
        let args = std::iter::once(PROGRAM_NAME.to_vec())
            .chain(argument.map(String::into_bytes))
            .collect();
        Self {
            args,
            stdin,
            stdin_offset: 0,
            stdout: Vec::new(),
            stdout_limit,
            stdout_overflow: false,
            rng: ChaCha20Rng::from_seed(random_seed),
            closed: [false; 3],
            limits,
        }
    }

    /// `EBADF` unless `fd` is a stdio stream the guest has not closed.
    fn check_open(&self, fd: i32) -> Result<(), Errno> {
        match usize::try_from(fd).ok().and_then(|fd| self.closed.get(fd)) {
            Some(false) => Ok(()),
            _ => Err(ERRNO_BADF),
        }
    }

    /// Bytes `args_get` writes into the argument buffer.
    fn args_size(&self) -> usize {
        self.args.iter().map(|arg| arg.len() + 1).sum()
    }
}

type Errno = i32;

fn errno(result: Result<(), Errno>) -> i32 {
    match result {
        Ok(()) => ERRNO_SUCCESS,
        Err(errno) => errno,
    }
}

/// Runs `f` on the guest's exported linear memory and the host context.
fn with_memory<R>(
    caller: &mut Caller<'_, WasiCtx>,
    f: impl FnOnce(&mut [u8], &mut WasiCtx) -> Result<R, Errno>,
) -> Result<R, Errno> {
    let memory = caller
        .get_export("memory")
        .and_then(Extern::into_memory)
        .ok_or(ERRNO_FAULT)?;
    let (memory, ctx) = memory.data_and_store_mut(caller);
    f(memory, ctx)
}

fn range(ptr: i32, len: u32) -> Result<std::ops::Range<usize>, Errno> {
    let start = ptr as u32 as usize;
    let end = start.checked_add(len as usize).ok_or(ERRNO_FAULT)?;
    Ok(start..end)
}

fn bytes(memory: &[u8], ptr: i32, len: u32) -> Result<&[u8], Errno> {
    memory.get(range(ptr, len)?).ok_or(ERRNO_FAULT)
}

fn bytes_mut(memory: &mut [u8], ptr: i32, len: u32) -> Result<&mut [u8], Errno> {
    memory.get_mut(range(ptr, len)?).ok_or(ERRNO_FAULT)
}

fn write_u32(memory: &mut [u8], ptr: i32, value: u32) -> Result<(), Errno> {
    bytes_mut(memory, ptr, 4)?.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn write_u64(memory: &mut [u8], ptr: i32, value: u64) -> Result<(), Errno> {
    bytes_mut(memory, ptr, 8)?.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

fn offset(ptr: i32, by: usize) -> Result<i32, Errno> {
    let by = u32::try_from(by).map_err(|_| ERRNO_FAULT)?;
    (ptr as u32).checked_add(by).map(|ptr| ptr as i32).ok_or(ERRNO_FAULT)
}

/// Decodes `len` `iovec { buf: u32, buf_len: u32 }` records at `ptr`.
fn iovecs(memory: &[u8], ptr: i32, len: i32) -> Result<Vec<(i32, u32)>, Errno> {
    let size = (len as u32).checked_mul(8).ok_or(ERRNO_INVAL)?;
    let (records, _) = bytes(memory, ptr, size)?.as_chunks::<8>();
    Ok(records
        .iter()
        .map(|&[b0, b1, b2, b3, l0, l1, l2, l3]| {
            (
                u32::from_le_bytes([b0, b1, b2, b3]) as i32,
                u32::from_le_bytes([l0, l1, l2, l3]),
            )
        })
        .collect())
}

fn len_u32(len: usize) -> Result<u32, Errno> {
    u32::try_from(len).map_err(|_| ERRNO_OVERFLOW)
}

/// `EINVAL` unless `id` is one of the four preview 1 clocks.
fn check_clock(id: i32) -> Result<(), Errno> {
    match id {
        CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_PROCESS_CPUTIME_ID | CLOCK_THREAD_CPUTIME_ID => Ok(()),
        _ => Err(ERRNO_INVAL),
    }
}

fn args_sizes_get(memory: &mut [u8], ctx: &WasiCtx, argc: i32, buf_size: i32) -> Result<(), Errno> {
    write_u32(memory, argc, len_u32(ctx.args.len())?)?;
    write_u32(memory, buf_size, len_u32(ctx.args_size())?)
}

fn args_get(memory: &mut [u8], ctx: &WasiCtx, argv: i32, argv_buf: i32) -> Result<(), Errno> {
    let mut cursor = argv_buf;
    for (index, arg) in ctx.args.iter().enumerate() {
        write_u32(memory, offset(argv, index * 4)?, cursor as u32)?;
        let out = bytes_mut(memory, cursor, len_u32(arg.len() + 1)?)?;
        out[..arg.len()].copy_from_slice(arg);
        out[arg.len()] = 0;
        cursor = offset(cursor, arg.len() + 1)?;
    }
    Ok(())
}

fn fd_read(memory: &mut [u8], ctx: &mut WasiCtx, fd: i32, iovs: i32, iovs_len: i32, nread: i32) -> Result<(), Errno> {
    ctx.check_open(fd)?;
    if fd != STDIN {
        return Err(ERRNO_BADF);
    }
    let mut total = 0usize;
    for (buf, buf_len) in iovecs(memory, iovs, iovs_len)? {
        let start = ctx.stdin_offset;
        let n = (ctx.stdin.len() - start).min(buf_len as usize);
        bytes_mut(memory, buf, len_u32(n)?)?.copy_from_slice(&ctx.stdin[start..start + n]);
        ctx.stdin_offset += n;
        total += n;
        if n < buf_len as usize {
            break;
        }
    }
    write_u32(memory, nread, len_u32(total)?)
}

fn fd_write(
    memory: &mut [u8],
    ctx: &mut WasiCtx,
    fd: i32,
    iovs: i32,
    iovs_len: i32,
    nwritten: i32,
) -> Result<(), Errno> {
    ctx.check_open(fd)?;
    if fd == STDIN {
        return Err(ERRNO_BADF);
    }
    let mut total = 0u32;
    for (buf, buf_len) in iovecs(memory, iovs, iovs_len)? {
        let data = bytes(memory, buf, buf_len)?;
        if fd == STDOUT {
            if ctx.stdout.len() + data.len() > ctx.stdout_limit {
                ctx.stdout_overflow = true;
                return Err(ERRNO_FBIG);
            }
            ctx.stdout.extend_from_slice(data);
        }
        total = total.checked_add(buf_len).ok_or(ERRNO_OVERFLOW)?;
    }
    write_u32(memory, nwritten, total)
}

fn fd_fdstat_get(memory: &mut [u8], ctx: &WasiCtx, fd: i32, stat: i32) -> Result<(), Errno> {
    ctx.check_open(fd)?;
    let rights = match fd {
        STDIN => RIGHT_FD_READ,
        STDOUT | STDERR => RIGHT_FD_WRITE,
        _ => return Err(ERRNO_BADF),
    };
    // fdstat { fs_filetype: u8, fs_flags: u16 @2, fs_rights_base: u64 @8, fs_rights_inheriting: u64 @16 }
    let out = bytes_mut(memory, stat, 24)?;
    out.fill(0);
    out[0] = FILETYPE_CHARACTER_DEVICE;
    out[8..16].copy_from_slice(&rights.to_le_bytes());
    Ok(())
}

fn fd_close(ctx: &mut WasiCtx, fd: i32) -> Result<(), Errno> {
    ctx.check_open(fd)?;
    ctx.closed[fd as usize] = true;
    Ok(())
}

fn stdio_seek(ctx: &WasiCtx, fd: i32) -> i32 {
    match ctx.check_open(fd) {
        Ok(()) => ERRNO_SPIPE,
        Err(errno) => errno,
    }
}

fn charge(caller: &mut Caller<'_, WasiCtx>, fuel: u64) -> Result<(), Error> {
    let left = caller.get_fuel()?.checked_sub(fuel);
    caller.set_fuel(left.unwrap_or(0))?;
    left.map(drop).ok_or_else(|| Error::from(TrapCode::OutOfFuel))
}

/// Defines a host function that pays [`HOST_CALL_FUEL`] before running `$body`.
macro_rules! host {
    ($linker:ident, $name:literal, |$caller:ident $(, $arg:tt: $ty:ty)*| -> $ret:ty $body:block) => {
        $linker.func_wrap(
            MODULE,
            $name,
            |mut $caller: Caller<'_, WasiCtx>, $($arg: $ty),*| -> Result<$ret, Error> {
                charge(&mut $caller, HOST_CALL_FUEL)?;
                $body
            },
        )?;
    };
}

macro_rules! unsupported {
    ($linker:ident, $($name:literal ($($param:ty),*);)*) => {
        $( host!($linker, $name, |caller $(, _: $param)*| -> i32 { Ok(ERRNO_NOSYS) }); )*
    };
}

pub fn linker(engine: &Engine) -> Result<Linker<WasiCtx>, Error> {
    let mut linker = Linker::new(engine);

    host!(linker, "args_sizes_get", |caller, argc: i32, buf_size: i32| -> i32 {
        Ok(errno(with_memory(&mut caller, |memory, ctx| {
            args_sizes_get(memory, ctx, argc, buf_size)
        })))
    });
    host!(linker, "args_get", |caller, argv: i32, argv_buf: i32| -> i32 {
        let size = caller.data().args_size() as u64;
        charge(&mut caller, COPY_FUEL_PER_BYTE * size)?;
        Ok(errno(with_memory(&mut caller, |memory, ctx| {
            args_get(memory, ctx, argv, argv_buf)
        })))
    });
    host!(linker, "environ_sizes_get", |caller,
                                        count: i32,
                                        buf_size: i32|
     -> i32 {
        Ok(errno(with_memory(&mut caller, |memory, _| {
            write_u32(memory, count, 0)?;
            write_u32(memory, buf_size, 0)
        })))
    });
    host!(linker, "environ_get", |caller, _: i32, _: i32| -> i32 {
        Ok(ERRNO_SUCCESS)
    });
    host!(linker, "clock_res_get", |caller, id: i32, resolution: i32| -> i32 {
        Ok(errno(with_memory(&mut caller, |memory, _| {
            check_clock(id)?;
            write_u64(memory, resolution, CLOCK_RESOLUTION_NS)
        })))
    });
    host!(linker, "clock_time_get", |caller, id: i32, _: i64, time: i32| -> i32 {
        Ok(errno(with_memory(&mut caller, |memory, _| {
            check_clock(id)?;
            write_u64(memory, time, GUEST_TIME_NS)
        })))
    });
    host!(linker, "fd_read", |caller,
                              fd: i32,
                              iovs: i32,
                              iovs_len: i32,
                              nread: i32|
     -> i32 {
        charge(&mut caller, IOVEC_FUEL * u64::from(iovs_len as u32))?;
        Ok(errno(with_memory(&mut caller, |memory, ctx| {
            fd_read(memory, ctx, fd, iovs, iovs_len, nread)
        })))
    });
    host!(linker, "fd_write", |caller,
                               fd: i32,
                               iovs: i32,
                               iovs_len: i32,
                               nwritten: i32|
     -> i32 {
        charge(&mut caller, IOVEC_FUEL * u64::from(iovs_len as u32))?;
        let result = with_memory(&mut caller, |memory, ctx| {
            fd_write(memory, ctx, fd, iovs, iovs_len, nwritten)
        });
        if caller.data().stdout_overflow {
            return Err(Error::new("guest stdout exceeds the output limit"));
        }
        Ok(errno(result))
    });
    host!(linker, "fd_fdstat_get", |caller, fd: i32, stat: i32| -> i32 {
        Ok(errno(with_memory(&mut caller, |memory, ctx| {
            fd_fdstat_get(memory, ctx, fd, stat)
        })))
    });
    host!(linker, "fd_close", |caller, fd: i32| -> i32 {
        Ok(errno(fd_close(caller.data_mut(), fd)))
    });
    // No preopened directories; wasi-libc stops scanning for preopens at the first EBADF.
    host!(linker, "fd_prestat_get", |caller, _: i32, _: i32| -> i32 {
        Ok(ERRNO_BADF)
    });
    host!(linker, "fd_prestat_dir_name", |caller, _: i32, _: i32, _: i32| -> i32 {
        Ok(ERRNO_BADF)
    });
    host!(linker, "fd_seek", |caller, fd: i32, _: i64, _: i32, _: i32| -> i32 {
        Ok(stdio_seek(caller.data(), fd))
    });
    host!(linker, "fd_tell", |caller, fd: i32, _: i32| -> i32 {
        Ok(stdio_seek(caller.data(), fd))
    });
    host!(linker, "random_get", |caller, buf: i32, buf_len: i32| -> i32 {
        charge(&mut caller, RANDOM_FUEL_PER_BYTE * u64::from(buf_len as u32))?;
        Ok(errno(with_memory(&mut caller, |memory, ctx| {
            ctx.rng.fill_bytes(bytes_mut(memory, buf, buf_len as u32)?);
            Ok(())
        })))
    });
    host!(linker, "sched_yield", |caller| -> i32 { Ok(ERRNO_SUCCESS) });
    host!(linker, "proc_exit", |caller, code: i32| -> () {
        Err(Error::i32_exit(code))
    });

    unsupported!(linker,
        "fd_advise"(i32, i64, i64, i32);
        "fd_allocate"(i32, i64, i64);
        "fd_datasync"(i32);
        "fd_fdstat_set_flags"(i32, i32);
        "fd_fdstat_set_rights"(i32, i64, i64);
        "fd_filestat_get"(i32, i32);
        "fd_filestat_set_size"(i32, i64);
        "fd_filestat_set_times"(i32, i64, i64, i32);
        "fd_pread"(i32, i32, i32, i64, i32);
        "fd_pwrite"(i32, i32, i32, i64, i32);
        "fd_readdir"(i32, i32, i32, i64, i32);
        "fd_renumber"(i32, i32);
        "fd_sync"(i32);
        "path_create_directory"(i32, i32, i32);
        "path_filestat_get"(i32, i32, i32, i32, i32);
        "path_filestat_set_times"(i32, i32, i32, i32, i64, i64, i32);
        "path_link"(i32, i32, i32, i32, i32, i32, i32);
        "path_open"(i32, i32, i32, i32, i32, i64, i64, i32, i32);
        "path_readlink"(i32, i32, i32, i32, i32, i32);
        "path_remove_directory"(i32, i32, i32);
        "path_rename"(i32, i32, i32, i32, i32, i32);
        "path_symlink"(i32, i32, i32, i32, i32);
        "path_unlink_file"(i32, i32, i32);
        "poll_oneoff"(i32, i32, i32, i32);
        "proc_raise"(i32);
        "sock_accept"(i32, i32, i32);
        "sock_recv"(i32, i32, i32, i32, i32, i32);
        "sock_send"(i32, i32, i32, i32, i32);
        "sock_shutdown"(i32, i32);
    );

    Ok(linker)
}
