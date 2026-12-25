//! WASI shim and `exec` for a program canister.
//!
//! The ChaCha20 key and byte counter live in globals.
//! `random_get` calls the `chacha20` crate compiled to Wasm. That code's stack
//! sits on a guard page above `guest_pages` and is wiped before the call returns.
//! Drop flags live in `i64` globals and are reset on every `exec`, so a Wasm `data.drop` is never
//! executed: that bit would survive into the next run.

use wasm_encoder::{BlockType, Function, Instruction, MemArg, ValType};

const PAGE: i32 = 65_536;
const STDOUT_LIMIT: i32 = 1024 * 1024;
const STDIN_MAX: i32 = 2 * 1024 * 1024;
const STDIN_AT: i64 = 0;
const STDOUT_AT: i64 = STDIN_MAX as i64;
const STABLE_PAGES: i64 = (STDIN_MAX as i64 + STDOUT_LIMIT as i64 + 65_535) / 65_536;

const ERRNO_SUCCESS: i32 = 0;
const ERRNO_BADF: i32 = 8;
const ERRNO_FAULT: i32 = 21;
const ERRNO_FBIG: i32 = 22;
const ERRNO_INVAL: i32 = 28;
const ERRNO_NOSYS: i32 = 52;
const ERRNO_OVERFLOW: i32 = 61;
const ERRNO_SPIPE: i32 = 70;

pub(super) const REPLY_STDOUT: i32 = 0;
pub(super) const REPLY_EXIT: i32 = 1;
pub(super) const REPLY_TOO_LARGE: i32 = 2;

const I32: ValType = ValType::I32;
const I64: ValType = ValType::I64;

#[derive(Clone, Copy)]
pub(super) struct Ic0 {
    pub msg_caller_size: u32,
    pub msg_caller_copy: u32,
    pub msg_arg_data_size: u32,
    pub msg_arg_data_copy: u32,
    pub msg_reply_data_append: u32,
    pub msg_reply: u32,
    pub msg_cycles_available128: u32,
    pub msg_cycles_accept128: u32,
    pub canister_cycle_balance128: u32,
    pub performance_counter: u32,
    pub stable64_size: u32,
    pub stable64_grow: u32,
    pub stable64_read: u32,
    pub stable64_write: u32,
    pub count: u32,
}

impl Ic0 {
    pub(super) fn imports() -> Vec<(&'static str, Vec<ValType>, Vec<ValType>)> {
        let row = |name, params: &[ValType], results: &[ValType]| (name, params.to_vec(), results.to_vec());
        vec![
            row("msg_caller_size", &[], &[I32]),
            row("msg_caller_copy", &[I32, I32, I32], &[]),
            row("msg_arg_data_size", &[], &[I32]),
            row("msg_arg_data_copy", &[I32, I32, I32], &[]),
            row("msg_reply_data_append", &[I32, I32], &[]),
            row("msg_reply", &[], &[]),
            row("msg_cycles_available128", &[I32], &[]),
            row("msg_cycles_accept128", &[I64, I64, I32], &[]),
            row("canister_cycle_balance128", &[I32], &[]),
            row("performance_counter", &[I32], &[I64]),
            row("stable64_size", &[], &[I64]),
            row("stable64_grow", &[I64], &[I64]),
            row("stable64_read", &[I64, I64, I64], &[]),
            row("stable64_write", &[I64, I64, I64], &[]),
        ]
    }

    pub(super) fn from_base() -> Self {
        Self {
            msg_caller_size: 0,
            msg_caller_copy: 1,
            msg_arg_data_size: 2,
            msg_arg_data_copy: 3,
            msg_reply_data_append: 4,
            msg_reply: 5,
            msg_cycles_available128: 6,
            msg_cycles_accept128: 7,
            canister_cycle_balance128: 8,
            performance_counter: 9,
            stable64_size: 10,
            stable64_grow: 11,
            stable64_read: 12,
            stable64_write: 13,
            count: 14,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Globals {
    pub exit_code: u32,
    pub exited: u32,
    pub stdout_len: u32,
    pub stdout_overflow: u32,
    pub guest_pages: u32,
    pub stdin_offset: u32,
    pub stdin_len: u32,
    pub closed: u32,
    pub counter: u32,
    pub cache_index: u32,
    pub key: u32,
    pub cache: u32,
    pub chacha_sp: u32,
    pub chacha_base: u32,
    pub guest_bytes: u32,
    pub limit_1: u32,
    pub limit_2: u32,
    pub limit_4: u32,
    pub limit_8: u32,
    pub limit_16: u32,
}

impl Globals {
    pub(super) const FIXED: u32 = 42;

    pub(super) fn at(base: u32) -> Self {
        Self {
            exit_code: base,
            exited: base + 1,
            stdout_len: base + 2,
            stdout_overflow: base + 3,
            guest_pages: base + 4,
            stdin_offset: base + 5,
            stdin_len: base + 6,
            closed: base + 7,
            counter: base + 8,
            cache_index: base + 9,
            key: base + 10,
            cache: base + 18,
            chacha_sp: base + 34,
            chacha_base: base + 35,
            guest_bytes: base + 36,
            limit_1: base + 37,
            limit_2: base + 38,
            limit_4: base + 39,
            limit_8: base + 40,
            limit_16: base + 41,
        }
    }

    pub(super) fn limit_fixed(&self, end: u64) -> Option<u32> {
        match end {
            1 => Some(self.limit_1),
            2 => Some(self.limit_2),
            4 => Some(self.limit_4),
            8 => Some(self.limit_8),
            16 => Some(self.limit_16),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum WasiKind {
    Nosys,
    ArgsSizes,
    ArgsGet,
    EnvironSizes,
    EnvironGet,
    ClockRes,
    ClockTime,
    FdRead,
    FdWrite,
    FdClose,
    FdFdstat,
    FdPrestatGet,
    FdPrestatDirName,
    FdSeek,
    ProcExit,
    RandomGet,
    SchedYield,
}

struct WasiFn {
    name: &'static str,
    params: &'static [ValType],
    results: &'static [ValType],
    kind: WasiKind,
}

fn wasi_table() -> &'static [WasiFn] {
    const R: &[ValType] = &[I32];
    use WasiKind::*;
    &[
        WasiFn {
            name: "args_get",
            params: &[I32, I32],
            results: R,
            kind: ArgsGet,
        },
        WasiFn {
            name: "args_sizes_get",
            params: &[I32, I32],
            results: R,
            kind: ArgsSizes,
        },
        WasiFn {
            name: "environ_get",
            params: &[I32, I32],
            results: R,
            kind: EnvironGet,
        },
        WasiFn {
            name: "environ_sizes_get",
            params: &[I32, I32],
            results: R,
            kind: EnvironSizes,
        },
        WasiFn {
            name: "clock_res_get",
            params: &[I32, I32],
            results: R,
            kind: ClockRes,
        },
        WasiFn {
            name: "clock_time_get",
            params: &[I32, I64, I32],
            results: R,
            kind: ClockTime,
        },
        WasiFn {
            name: "fd_advise",
            params: &[I32, I64, I64, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "fd_allocate",
            params: &[I32, I64, I64],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "fd_close",
            params: &[I32],
            results: R,
            kind: FdClose,
        },
        WasiFn {
            name: "fd_datasync",
            params: &[I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "fd_fdstat_get",
            params: &[I32, I32],
            results: R,
            kind: FdFdstat,
        },
        WasiFn {
            name: "fd_fdstat_set_flags",
            params: &[I32, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "fd_fdstat_set_rights",
            params: &[I32, I64, I64],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "fd_filestat_get",
            params: &[I32, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "fd_filestat_set_size",
            params: &[I32, I64],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "fd_filestat_set_times",
            params: &[I32, I64, I64, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "fd_pread",
            params: &[I32, I32, I32, I64, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "fd_prestat_get",
            params: &[I32, I32],
            results: R,
            kind: FdPrestatGet,
        },
        WasiFn {
            name: "fd_prestat_dir_name",
            params: &[I32, I32, I32],
            results: R,
            kind: FdPrestatDirName,
        },
        WasiFn {
            name: "fd_pwrite",
            params: &[I32, I32, I32, I64, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "fd_read",
            params: &[I32, I32, I32, I32],
            results: R,
            kind: FdRead,
        },
        WasiFn {
            name: "fd_readdir",
            params: &[I32, I32, I32, I64, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "fd_renumber",
            params: &[I32, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "fd_seek",
            params: &[I32, I64, I32, I32],
            results: R,
            kind: FdSeek,
        },
        WasiFn {
            name: "fd_sync",
            params: &[I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "fd_tell",
            params: &[I32, I32],
            results: R,
            kind: FdSeek,
        },
        WasiFn {
            name: "fd_write",
            params: &[I32, I32, I32, I32],
            results: R,
            kind: FdWrite,
        },
        WasiFn {
            name: "path_create_directory",
            params: &[I32, I32, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "path_filestat_get",
            params: &[I32, I32, I32, I32, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "path_filestat_set_times",
            params: &[I32, I32, I32, I32, I64, I64, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "path_link",
            params: &[I32, I32, I32, I32, I32, I32, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "path_open",
            params: &[I32, I32, I32, I32, I32, I64, I64, I32, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "path_readlink",
            params: &[I32, I32, I32, I32, I32, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "path_remove_directory",
            params: &[I32, I32, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "path_rename",
            params: &[I32, I32, I32, I32, I32, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "path_symlink",
            params: &[I32, I32, I32, I32, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "path_unlink_file",
            params: &[I32, I32, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "poll_oneoff",
            params: &[I32, I32, I32, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "proc_exit",
            params: &[I32],
            results: &[],
            kind: ProcExit,
        },
        WasiFn {
            name: "proc_raise",
            params: &[I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "sched_yield",
            params: &[],
            results: R,
            kind: SchedYield,
        },
        WasiFn {
            name: "random_get",
            params: &[I32, I32],
            results: R,
            kind: RandomGet,
        },
        WasiFn {
            name: "sock_accept",
            params: &[I32, I32, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "sock_recv",
            params: &[I32, I32, I32, I32, I32, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "sock_send",
            params: &[I32, I32, I32, I32, I32],
            results: R,
            kind: Nosys,
        },
        WasiFn {
            name: "sock_shutdown",
            params: &[I32, I32],
            results: R,
            kind: Nosys,
        },
    ]
}

pub(super) fn wasi_len() -> u32 {
    wasi_table().len() as u32
}

pub(super) fn wasi_index(name: &str) -> Option<u32> {
    wasi_table()
        .iter()
        .position(|entry| entry.name == name)
        .map(|index| index as u32)
}

pub(super) fn wasi_signature(name: &str) -> Option<(&'static [ValType], &'static [ValType])> {
    wasi_table()
        .iter()
        .find(|entry| entry.name == name)
        .map(|entry| (entry.params, entry.results))
}

pub(super) fn wasi_entries() -> Vec<(&'static str, &'static [ValType], &'static [ValType])> {
    wasi_table()
        .iter()
        .map(|entry| (entry.name, entry.params, entry.results))
        .collect()
}

#[derive(Clone, Copy)]
pub(super) struct Funcs {
    pub base: u32,
    pub memory_grow: u32,
    pub check_range: u32,
    pub memory_fill: u32,
    pub memory_copy: u32,
    pub check_dropped_init: u32,
    pub chacha_block: u32,
    pub exec: u32,
    pub inspect: u32,
    pub count: u32,
}

impl Funcs {
    pub(super) fn plan(base: u32, chacha_wasm: &[u8]) -> Self {
        let memory_grow = base + wasi_len();
        let check_range = memory_grow + 1;
        let memory_fill = check_range + 1;
        let memory_copy = memory_fill + 1;
        let check_dropped_init = memory_copy + 1;
        let chacha_block = check_dropped_init + 1;
        let exec = chacha_block + super::chacha_link::function_count(chacha_wasm);
        let inspect = exec + 1;
        Self {
            base,
            memory_grow,
            check_range,
            memory_fill,
            memory_copy,
            check_dropped_init,
            chacha_block,
            exec,
            inspect,
            count: inspect + 1 - base,
        }
    }

    pub(super) fn wasi(&self, index: u32) -> u32 {
        self.base + index
    }
}

#[derive(Clone)]
pub(super) struct ActiveData {
    pub index: u32,
    pub len: u32,
    pub offset: Vec<u8>,
}

#[derive(Clone)]
pub(super) struct ActiveElem {
    pub index: u32,
    pub table: u32,
    pub len: u32,
    pub offset: Vec<u8>,
}

#[derive(Clone)]
pub(super) struct MutableGlobal {
    pub index: u32,
    pub init: Vec<u8>,
}

pub(super) struct Layout {
    pub ic0: Ic0,
    pub globals: Globals,
    pub funcs: Funcs,
    pub initial_pages: i32,
    pub page_limit: i32,
    pub principal: Vec<u8>,
    pub start: Option<u32>,
    pub entry: u32,
    pub active_data: Vec<ActiveData>,
    pub active_elem: Vec<ActiveElem>,
    pub flag_globals: Vec<u32>,
    pub mutable_globals: Vec<MutableGlobal>,
    /// Data segments in the guest, including passive ones. Elem drop flags start after these.
    pub data_segments: u32,
}

pub(super) struct ShimCode {
    pub sigs: Vec<(Vec<ValType>, Vec<ValType>)>,
    pub bodies: Vec<Function>,
}

pub(super) fn emit(layout: &Layout, chacha_wasm: &[u8]) -> Result<ShimCode, String> {
    let mut sigs = Vec::new();
    let mut bodies = Vec::new();
    let mut push = |params: &[ValType], results: &[ValType], body: Function| {
        sigs.push((params.to_vec(), results.to_vec()));
        bodies.push(body);
    };
    for entry in wasi_table() {
        push(entry.params, entry.results, emit_wasi(layout, entry, chacha_wasm));
    }
    push(&[I32], &[I32], emit_memory_grow(layout));
    push(&[I32, I32], &[I32], emit_check_range(layout));
    push(&[I32, I32, I32], &[], emit_memory_fill(layout));
    push(&[I32, I32, I32], &[], emit_memory_copy(layout));
    push(&[I32, I32, I32], &[], emit_check_dropped_init(layout));
    for func in super::chacha_link::link(
        chacha_wasm,
        layout.funcs.chacha_block,
        layout.globals.chacha_sp,
        layout.globals.chacha_base,
    )? {
        push(&func.params, &func.results, func.body);
    }
    push(&[], &[], emit_exec(layout));
    push(&[], &[], emit_inspect());
    debug_assert_eq!(bodies.len() as u32, layout.funcs.count);
    Ok(ShimCode { sigs, bodies })
}

/// Stack-neutral. Sets drop-flag `bit`.
pub(super) fn flag_set_insns(globals: &[u32], bit: u32) -> Vec<Instruction<'static>> {
    let global = globals[(bit / 64) as usize];
    let mask = (1u64 << (bit % 64)) as i64;
    vec![
        Instruction::GlobalGet(global),
        Instruction::I64Const(mask),
        Instruction::I64Or,
        Instruction::GlobalSet(global),
    ]
}

struct B {
    f: Function,
}

impl B {
    fn new(locals: &[(u32, ValType)]) -> Self {
        Self {
            f: Function::new(locals.to_vec()),
        }
    }

    fn i(&mut self, insn: Instruction<'_>) -> &mut Self {
        self.f.instruction(&insn);
        self
    }

    fn insns(&mut self, insns: &[Instruction<'_>]) -> &mut Self {
        for insn in insns {
            self.f.instruction(insn);
        }
        self
    }

    fn finish(mut self) -> Function {
        self.i(Instruction::End);
        self.f
    }

    fn const_i32(&mut self, value: i32) -> &mut Self {
        self.i(Instruction::I32Const(value))
    }

    fn const_i64(&mut self, value: i64) -> &mut Self {
        self.i(Instruction::I64Const(value))
    }

    fn local_get(&mut self, index: u32) -> &mut Self {
        self.i(Instruction::LocalGet(index))
    }

    fn local_set(&mut self, index: u32) -> &mut Self {
        self.i(Instruction::LocalSet(index))
    }

    fn local_tee(&mut self, index: u32) -> &mut Self {
        self.i(Instruction::LocalTee(index))
    }

    fn global_get(&mut self, index: u32) -> &mut Self {
        self.i(Instruction::GlobalGet(index))
    }

    fn global_set(&mut self, index: u32) -> &mut Self {
        self.i(Instruction::GlobalSet(index))
    }

    fn call(&mut self, index: u32) -> &mut Self {
        self.i(Instruction::Call(index))
    }

    fn ret_i32(&mut self, value: i32) -> &mut Self {
        self.const_i32(value).i(Instruction::Return)
    }

    fn returning(mut self, value: i32) -> Function {
        self.const_i32(value);
        self.i(Instruction::Return);
        self.finish()
    }

    fn raw(&mut self, bytes: &[u8]) -> &mut Self {
        self.f.raw(bytes.iter().copied());
        self
    }
}

fn mem(offset: u64, align: u32) -> MemArg {
    MemArg {
        offset,
        align,
        target: wasm_encoder::MemArgTarget::Memory(0),
        ordering: None,
    }
}

fn emit_wasi(layout: &Layout, entry: &WasiFn, chacha_wasm: &[u8]) -> Function {
    match entry.kind {
        WasiKind::Nosys => B::new(&[]).returning(ERRNO_NOSYS),
        WasiKind::SchedYield | WasiKind::EnvironGet => B::new(&[]).returning(ERRNO_SUCCESS),
        WasiKind::FdPrestatGet | WasiKind::FdPrestatDirName => B::new(&[]).returning(ERRNO_BADF),
        WasiKind::ArgsSizes => emit_args_sizes(layout),
        WasiKind::ArgsGet => emit_args_get(layout),
        WasiKind::EnvironSizes => emit_environ_sizes(layout),
        WasiKind::ClockRes => emit_clock_res(layout),
        WasiKind::ClockTime => emit_clock_time(layout),
        WasiKind::FdClose => emit_fd_close(layout),
        WasiKind::FdFdstat => emit_fd_fdstat(layout),
        WasiKind::FdSeek => emit_fd_seek(layout),
        WasiKind::FdRead => emit_fd_read(layout),
        WasiKind::FdWrite => emit_fd_write(layout),
        WasiKind::ProcExit => emit_proc_exit(layout),
        WasiKind::RandomGet => emit_random_get(layout, chacha_wasm),
    }
}

fn if_exited_ret0(b: &mut B, layout: &Layout) {
    b.global_get(layout.globals.exited);
    b.i(Instruction::If(BlockType::Empty))
        .ret_i32(ERRNO_SUCCESS)
        .i(Instruction::End);
}

/// `ptr + len` must lie in the logical guest. `len` and `tmp` may be the same local.
fn require_guest(b: &mut B, layout: &Layout, ptr: u32, len: u32, tmp: u32) {
    b.local_get(ptr).const_i32(0).i(Instruction::I32LtS);
    b.i(Instruction::If(BlockType::Empty))
        .ret_i32(ERRNO_FAULT)
        .i(Instruction::End);
    b.local_get(len).const_i32(0).i(Instruction::I32LtS);
    b.i(Instruction::If(BlockType::Empty))
        .ret_i32(ERRNO_FAULT)
        .i(Instruction::End);
    b.local_get(ptr)
        .local_get(len)
        .i(Instruction::I32Add)
        .local_tee(tmp)
        .local_get(ptr)
        .i(Instruction::I32LtU);
    b.i(Instruction::If(BlockType::Empty))
        .ret_i32(ERRNO_FAULT)
        .i(Instruction::End);
    b.local_get(tmp)
        .global_get(layout.globals.guest_pages)
        .const_i32(PAGE)
        .i(Instruction::I32Mul)
        .i(Instruction::I32GtU);
    b.i(Instruction::If(BlockType::Empty))
        .ret_i32(ERRNO_FAULT)
        .i(Instruction::End);
}

fn require_open(b: &mut B, layout: &Layout, fd: u32) {
    b.local_get(fd).const_i32(0).i(Instruction::I32LtS);
    b.i(Instruction::If(BlockType::Empty))
        .ret_i32(ERRNO_BADF)
        .i(Instruction::End);
    b.local_get(fd).const_i32(2).i(Instruction::I32GtS);
    b.i(Instruction::If(BlockType::Empty))
        .ret_i32(ERRNO_BADF)
        .i(Instruction::End);
    b.global_get(layout.globals.closed)
        .const_i32(1)
        .local_get(fd)
        .i(Instruction::I32Shl)
        .i(Instruction::I32And);
    b.i(Instruction::If(BlockType::Empty))
        .ret_i32(ERRNO_BADF)
        .i(Instruction::End);
}

fn store_i32_const(b: &mut B, ptr: u32, value: i32) {
    b.local_get(ptr).const_i32(value).i(Instruction::I32Store(mem(0, 2)));
}

fn store_i32_local(b: &mut B, ptr: u32, value: u32) {
    b.local_get(ptr).local_get(value).i(Instruction::I32Store(mem(0, 2)));
}

fn emit_args_sizes(layout: &Layout) -> Function {
    let mut b = B::new(&[(1, I32)]);
    if_exited_ret0(&mut b, layout);
    b.const_i32(4).local_set(2);
    require_guest(&mut b, layout, 0, 2, 2);
    b.const_i32(4).local_set(2);
    require_guest(&mut b, layout, 1, 2, 2);
    store_i32_const(&mut b, 0, 1);
    store_i32_const(&mut b, 1, 6);
    b.returning(ERRNO_SUCCESS)
}

fn emit_args_get(layout: &Layout) -> Function {
    let mut b = B::new(&[(1, I32)]);
    if_exited_ret0(&mut b, layout);
    b.const_i32(4).local_set(2);
    require_guest(&mut b, layout, 0, 2, 2);
    b.const_i32(6).local_set(2);
    require_guest(&mut b, layout, 1, 2, 2);
    store_i32_local(&mut b, 0, 1);
    for (index, byte) in b"guest\0".iter().enumerate() {
        b.local_get(1)
            .const_i32(i32::from(*byte))
            .i(Instruction::I32Store8(mem(index as u64, 0)));
    }
    b.returning(ERRNO_SUCCESS)
}

fn emit_environ_sizes(layout: &Layout) -> Function {
    let mut b = B::new(&[(1, I32)]);
    if_exited_ret0(&mut b, layout);
    b.const_i32(4).local_set(2);
    require_guest(&mut b, layout, 0, 2, 2);
    b.const_i32(4).local_set(2);
    require_guest(&mut b, layout, 1, 2, 2);
    store_i32_const(&mut b, 0, 0);
    store_i32_const(&mut b, 1, 0);
    b.returning(ERRNO_SUCCESS)
}

fn emit_clock_res(layout: &Layout) -> Function {
    let mut b = B::new(&[(1, I32)]);
    if_exited_ret0(&mut b, layout);
    check_clock(&mut b, 0);
    b.const_i32(8).local_set(2);
    require_guest(&mut b, layout, 1, 2, 2);
    b.local_get(1).const_i64(1).i(Instruction::I64Store(mem(0, 3)));
    b.returning(ERRNO_SUCCESS)
}

fn emit_clock_time(layout: &Layout) -> Function {
    // 0 id, 1 precision i64, 2 time, 3 tmp.
    let mut b = B::new(&[(1, I32)]);
    if_exited_ret0(&mut b, layout);
    check_clock(&mut b, 0);
    b.const_i32(8).local_set(3);
    require_guest(&mut b, layout, 2, 3, 3);
    b.local_get(2).const_i64(0).i(Instruction::I64Store(mem(0, 3)));
    b.returning(ERRNO_SUCCESS)
}

fn check_clock(b: &mut B, id: u32) {
    b.local_get(id).const_i32(0).i(Instruction::I32LtS);
    b.i(Instruction::If(BlockType::Empty))
        .ret_i32(ERRNO_INVAL)
        .i(Instruction::End);
    b.local_get(id).const_i32(3).i(Instruction::I32GtS);
    b.i(Instruction::If(BlockType::Empty))
        .ret_i32(ERRNO_INVAL)
        .i(Instruction::End);
}

fn emit_fd_close(layout: &Layout) -> Function {
    let mut b = B::new(&[]);
    if_exited_ret0(&mut b, layout);
    require_open(&mut b, layout, 0);
    b.global_get(layout.globals.closed)
        .const_i32(1)
        .local_get(0)
        .i(Instruction::I32Shl)
        .i(Instruction::I32Or)
        .global_set(layout.globals.closed);
    b.returning(ERRNO_SUCCESS)
}

fn emit_fd_fdstat(layout: &Layout) -> Function {
    // 0 fd, 1 stat, 2 tmp i32, 3 rights i64.
    let mut b = B::new(&[(1, I32), (1, I64)]);
    if_exited_ret0(&mut b, layout);
    require_open(&mut b, layout, 0);
    b.const_i32(24).local_set(2);
    require_guest(&mut b, layout, 1, 2, 2);
    b.local_get(1).const_i32(0).i(Instruction::I32Store(mem(0, 2)));
    b.local_get(1).const_i32(0).i(Instruction::I32Store(mem(4, 2)));
    b.local_get(1).const_i64(0).i(Instruction::I64Store(mem(8, 3)));
    b.local_get(1).const_i64(0).i(Instruction::I64Store(mem(16, 3)));
    b.local_get(1).const_i32(2).i(Instruction::I32Store8(mem(0, 0)));
    b.local_get(0).i(Instruction::I32Eqz);
    b.i(Instruction::If(BlockType::Result(I64)));
    b.const_i64(1 << 1);
    b.i(Instruction::Else);
    b.const_i64(1 << 6);
    b.i(Instruction::End);
    b.local_set(3);
    b.local_get(1).local_get(3).i(Instruction::I64Store(mem(8, 3)));
    b.returning(ERRNO_SUCCESS)
}

fn emit_fd_seek(layout: &Layout) -> Function {
    let mut b = B::new(&[]);
    if_exited_ret0(&mut b, layout);
    b.local_get(0).const_i32(0).i(Instruction::I32LtS);
    b.i(Instruction::If(BlockType::Empty))
        .ret_i32(ERRNO_BADF)
        .i(Instruction::End);
    b.local_get(0).const_i32(2).i(Instruction::I32GtS);
    b.i(Instruction::If(BlockType::Empty))
        .ret_i32(ERRNO_BADF)
        .i(Instruction::End);
    b.global_get(layout.globals.closed)
        .const_i32(1)
        .local_get(0)
        .i(Instruction::I32Shl)
        .i(Instruction::I32And);
    b.i(Instruction::If(BlockType::Result(I32)));
    b.const_i32(ERRNO_BADF);
    b.i(Instruction::Else);
    b.const_i32(ERRNO_SPIPE);
    b.i(Instruction::End);
    b.i(Instruction::Return);
    b.finish()
}

fn emit_proc_exit(layout: &Layout) -> Function {
    let mut b = B::new(&[]);
    b.global_get(layout.globals.exited);
    b.i(Instruction::If(BlockType::Empty))
        .i(Instruction::Return)
        .i(Instruction::End);
    b.local_get(0).global_set(layout.globals.exit_code);
    b.const_i32(1).global_set(layout.globals.exited);
    b.finish()
}

fn set_guest_limits_const(b: &mut B, layout: &Layout, pages: i32) {
    let bytes = pages.wrapping_mul(PAGE);
    b.const_i32(pages).global_set(layout.globals.guest_pages);
    b.const_i32(bytes).global_set(layout.globals.guest_bytes);
    b.const_i32(bytes.wrapping_sub(1)).global_set(layout.globals.limit_1);
    b.const_i32(bytes.wrapping_sub(2)).global_set(layout.globals.limit_2);
    b.const_i32(bytes.wrapping_sub(4)).global_set(layout.globals.limit_4);
    b.const_i32(bytes.wrapping_sub(8)).global_set(layout.globals.limit_8);
    b.const_i32(bytes.wrapping_sub(16)).global_set(layout.globals.limit_16);
}

fn emit_memory_grow(layout: &Layout) -> Function {
    // 0 delta, 1 new logical size, 2 scratch, 3 new byte limit.
    let mut b = B::new(&[(3, I32)]);
    b.local_get(0)
        .global_get(layout.globals.guest_pages)
        .i(Instruction::I32Add)
        .local_tee(1)
        .global_get(layout.globals.guest_pages)
        .i(Instruction::I32LtU);
    b.i(Instruction::If(BlockType::Empty))
        .const_i32(-1)
        .i(Instruction::Return)
        .i(Instruction::End);
    b.local_get(1).const_i32(layout.page_limit).i(Instruction::I32GtU);
    b.i(Instruction::If(BlockType::Empty))
        .const_i32(-1)
        .i(Instruction::Return)
        .i(Instruction::End);
    b.i(Instruction::MemorySize(0)).local_set(2);
    b.local_get(1).local_get(2).i(Instruction::I32GtU);
    b.i(Instruction::If(BlockType::Empty));
    b.local_get(1)
        .local_get(2)
        .i(Instruction::I32Sub)
        .i(Instruction::MemoryGrow(0))
        .const_i32(-1)
        .i(Instruction::I32Eq);
    b.i(Instruction::If(BlockType::Empty))
        .const_i32(-1)
        .i(Instruction::Return)
        .i(Instruction::End);
    b.i(Instruction::End);
    b.global_get(layout.globals.guest_pages).local_set(2);
    b.local_get(1).global_set(layout.globals.guest_pages);
    b.local_get(1)
        .const_i32(16)
        .i(Instruction::I32Shl)
        .local_tee(3)
        .global_set(layout.globals.guest_bytes);
    b.local_get(3)
        .const_i32(1)
        .i(Instruction::I32Sub)
        .global_set(layout.globals.limit_1);
    b.local_get(3)
        .const_i32(2)
        .i(Instruction::I32Sub)
        .global_set(layout.globals.limit_2);
    b.local_get(3)
        .const_i32(4)
        .i(Instruction::I32Sub)
        .global_set(layout.globals.limit_4);
    b.local_get(3)
        .const_i32(8)
        .i(Instruction::I32Sub)
        .global_set(layout.globals.limit_8);
    b.local_get(3)
        .const_i32(16)
        .i(Instruction::I32Sub)
        .global_set(layout.globals.limit_16);
    b.local_get(2);
    b.finish()
}

fn emit_range_trap(b: &mut B, layout: &Layout, addr: u32, len: u32) {
    b.local_get(addr)
        .i(Instruction::I64ExtendI32U)
        .local_get(len)
        .i(Instruction::I64ExtendI32U)
        .i(Instruction::I64Add)
        .global_get(layout.globals.guest_pages)
        .i(Instruction::I64ExtendI32U)
        .const_i64(16)
        .i(Instruction::I64Shl)
        .i(Instruction::I64GtU);
    b.i(Instruction::If(BlockType::Empty))
        .i(Instruction::Unreachable)
        .i(Instruction::End);
}

fn emit_check_range(layout: &Layout) -> Function {
    let mut b = B::new(&[]);
    emit_range_trap(&mut b, layout, 0, 1);
    b.local_get(0);
    b.finish()
}

fn emit_memory_fill(layout: &Layout) -> Function {
    let mut b = B::new(&[]);
    emit_range_trap(&mut b, layout, 0, 2);
    b.local_get(0).local_get(1).local_get(2).i(Instruction::MemoryFill(0));
    b.finish()
}

fn emit_memory_copy(layout: &Layout) -> Function {
    let mut b = B::new(&[]);
    emit_range_trap(&mut b, layout, 0, 2);
    emit_range_trap(&mut b, layout, 1, 2);
    b.local_get(0)
        .local_get(1)
        .local_get(2)
        .i(Instruction::MemoryCopy { src_mem: 0, dst_mem: 0 });
    b.finish()
}

fn emit_check_dropped_init(layout: &Layout) -> Function {
    let mut b = B::new(&[]);
    b.local_get(1).local_get(2).i(Instruction::I32Or);
    b.i(Instruction::If(BlockType::Empty))
        .i(Instruction::Unreachable)
        .i(Instruction::End);
    b.local_get(0)
        .i(Instruction::I64ExtendI32U)
        .global_get(layout.globals.guest_pages)
        .i(Instruction::I64ExtendI32U)
        .const_i64(16)
        .i(Instruction::I64Shl)
        .i(Instruction::I64GtU);
    b.i(Instruction::If(BlockType::Empty))
        .i(Instruction::Unreachable)
        .i(Instruction::End);
    b.finish()
}

fn emit_random_get(layout: &Layout, chacha_wasm: &[u8]) -> Function {
    // 0 buf, 1 len, 2 pages needed, 3 guard page address.
    let mut b = B::new(&[(2, I32)]);
    if_exited_ret0(&mut b, layout);
    require_guest(&mut b, layout, 0, 1, 2);
    b.global_get(layout.globals.guest_pages)
        .const_i32(1)
        .i(Instruction::I32Add)
        .local_tee(2);
    b.i(Instruction::MemorySize(0)).i(Instruction::I32GtU);
    b.i(Instruction::If(BlockType::Empty));
    b.local_get(2)
        .i(Instruction::MemorySize(0))
        .i(Instruction::I32Sub)
        .i(Instruction::MemoryGrow(0))
        .const_i32(-1)
        .i(Instruction::I32Eq);
    b.i(Instruction::If(BlockType::Empty))
        .i(Instruction::Unreachable)
        .i(Instruction::End);
    b.i(Instruction::End);
    b.global_get(layout.globals.guest_pages)
        .const_i32(PAGE)
        .i(Instruction::I32Mul)
        .local_set(3);
    b.local_get(3).global_set(layout.globals.chacha_base);
    b.local_get(3)
        .const_i32(PAGE)
        .i(Instruction::I32Add)
        .global_set(layout.globals.chacha_sp);
    let sigma = super::chacha_link::sigma(chacha_wasm);
    for (index, word) in sigma.as_chunks::<4>().0.iter().enumerate() {
        let word = i32::from_le_bytes(*word);
        b.local_get(3)
            .const_i32((index * 4) as i32)
            .i(Instruction::I32Add)
            .const_i32(word)
            .i(Instruction::I32Store(mem(0, 2)));
    }
    for index in 0..8 {
        b.local_get(3)
            .const_i32(16 + index * 4)
            .i(Instruction::I32Add)
            .global_get(layout.globals.key + u32::try_from(index).unwrap_or(0))
            .i(Instruction::I32Store(mem(0, 2)));
    }
    b.local_get(3)
        .const_i32(16)
        .i(Instruction::I32Add)
        .global_get(layout.globals.counter)
        .local_get(0)
        .local_get(1)
        .call(layout.funcs.chacha_block + super::chacha_link::export_index(chacha_wasm));
    b.global_get(layout.globals.counter)
        .local_get(1)
        .i(Instruction::I64ExtendI32U)
        .i(Instruction::I64Add)
        .global_set(layout.globals.counter);
    b.local_get(3)
        .const_i32(0)
        .const_i32(PAGE)
        .i(Instruction::MemoryFill(0));
    b.returning(ERRNO_SUCCESS)
}

fn emit_fd_read(layout: &Layout) -> Function {
    // 0 fd, 1 iovs, 2 iovs_len, 3 nread, 4 i, 5 buf, 6 len, 7 n, 8 total, 9 tmp.
    let mut b = B::new(&[(6, I32)]);
    if_exited_ret0(&mut b, layout);
    require_open(&mut b, layout, 0);
    b.local_get(0).i(Instruction::I32Eqz).i(Instruction::I32Eqz);
    b.i(Instruction::If(BlockType::Empty))
        .ret_i32(ERRNO_BADF)
        .i(Instruction::End);
    iovec_bytes(&mut b, layout, 1, 2, 9);
    b.const_i32(0).local_set(4);
    b.const_i32(0).local_set(8);
    b.i(Instruction::Block(BlockType::Empty));
    b.i(Instruction::Loop(BlockType::Empty));
    b.local_get(4)
        .local_get(2)
        .i(Instruction::I32GeU)
        .i(Instruction::BrIf(1));
    load_iovec(&mut b, 1, 4, 5, 6, 9);
    b.global_get(layout.globals.stdin_len)
        .global_get(layout.globals.stdin_offset)
        .i(Instruction::I32Sub)
        .local_set(7);
    b.local_get(7).local_get(6).i(Instruction::I32GtU);
    b.i(Instruction::If(BlockType::Empty));
    b.local_get(6).local_set(7);
    b.i(Instruction::End);
    require_guest(&mut b, layout, 5, 7, 9);
    b.local_get(5).i(Instruction::I64ExtendI32U);
    b.const_i64(STDIN_AT)
        .global_get(layout.globals.stdin_offset)
        .i(Instruction::I64ExtendI32U)
        .i(Instruction::I64Add);
    b.local_get(7)
        .i(Instruction::I64ExtendI32U)
        .call(layout.ic0.stable64_read);
    b.global_get(layout.globals.stdin_offset)
        .local_get(7)
        .i(Instruction::I32Add)
        .global_set(layout.globals.stdin_offset);
    add_checked(&mut b, 8, 7, 9, ERRNO_OVERFLOW);
    b.local_get(4).const_i32(1).i(Instruction::I32Add).local_set(4);
    b.local_get(7)
        .local_get(6)
        .i(Instruction::I32LtU)
        .i(Instruction::BrIf(1));
    b.i(Instruction::Br(0));
    b.i(Instruction::End);
    b.i(Instruction::End);
    b.const_i32(4).local_set(9);
    require_guest(&mut b, layout, 3, 9, 9);
    store_i32_local(&mut b, 3, 8);
    b.returning(ERRNO_SUCCESS)
}

fn emit_fd_write(layout: &Layout) -> Function {
    let mut b = B::new(&[(6, I32)]);
    if_exited_ret0(&mut b, layout);
    require_open(&mut b, layout, 0);
    b.local_get(0).i(Instruction::I32Eqz);
    b.i(Instruction::If(BlockType::Empty))
        .ret_i32(ERRNO_BADF)
        .i(Instruction::End);
    iovec_bytes(&mut b, layout, 1, 2, 9);
    b.const_i32(0).local_set(4);
    b.const_i32(0).local_set(8);
    b.i(Instruction::Block(BlockType::Empty));
    b.i(Instruction::Loop(BlockType::Empty));
    b.local_get(4)
        .local_get(2)
        .i(Instruction::I32GeU)
        .i(Instruction::BrIf(1));
    load_iovec(&mut b, 1, 4, 5, 6, 9);
    require_guest(&mut b, layout, 5, 6, 9);
    b.local_get(0).const_i32(1).i(Instruction::I32Eq);
    b.i(Instruction::If(BlockType::Empty));
    b.global_get(layout.globals.stdout_len)
        .local_get(6)
        .i(Instruction::I32Add)
        .local_tee(7)
        .global_get(layout.globals.stdout_len)
        .i(Instruction::I32LtU);
    b.local_get(7)
        .const_i32(STDOUT_LIMIT)
        .i(Instruction::I32GtU)
        .i(Instruction::I32Or);
    b.i(Instruction::If(BlockType::Empty));
    b.const_i32(1).global_set(layout.globals.stdout_overflow);
    b.const_i32(1).global_set(layout.globals.exited);
    b.ret_i32(ERRNO_FBIG);
    b.i(Instruction::End);
    b.const_i64(STDOUT_AT)
        .global_get(layout.globals.stdout_len)
        .i(Instruction::I64ExtendI32U)
        .i(Instruction::I64Add)
        .local_get(5)
        .i(Instruction::I64ExtendI32U)
        .local_get(6)
        .i(Instruction::I64ExtendI32U)
        .call(layout.ic0.stable64_write);
    b.local_get(7).global_set(layout.globals.stdout_len);
    b.i(Instruction::End);
    add_checked(&mut b, 8, 6, 9, ERRNO_OVERFLOW);
    b.local_get(4).const_i32(1).i(Instruction::I32Add).local_set(4);
    b.i(Instruction::Br(0));
    b.i(Instruction::End);
    b.i(Instruction::End);
    b.const_i32(4).local_set(9);
    require_guest(&mut b, layout, 3, 9, 9);
    store_i32_local(&mut b, 3, 8);
    b.returning(ERRNO_SUCCESS)
}

fn iovec_bytes(b: &mut B, layout: &Layout, iovs: u32, iovs_len: u32, tmp: u32) {
    b.local_get(iovs_len)
        .const_i32(8)
        .i(Instruction::I32Mul)
        .local_tee(tmp)
        .local_get(iovs_len)
        .i(Instruction::I32LtU);
    b.i(Instruction::If(BlockType::Empty))
        .ret_i32(ERRNO_INVAL)
        .i(Instruction::End);
    require_guest(b, layout, iovs, tmp, tmp);
}

fn load_iovec(b: &mut B, iovs: u32, index: u32, buf: u32, len: u32, tmp: u32) {
    b.local_get(iovs)
        .local_get(index)
        .const_i32(8)
        .i(Instruction::I32Mul)
        .i(Instruction::I32Add)
        .local_tee(tmp)
        .i(Instruction::I32Load(mem(0, 0)))
        .local_set(buf);
    b.local_get(tmp).i(Instruction::I32Load(mem(4, 0))).local_set(len);
}

fn add_checked(b: &mut B, acc: u32, addend: u32, old: u32, errno: i32) {
    b.local_get(acc).local_set(old);
    b.local_get(old).local_get(addend).i(Instruction::I32Add).local_set(acc);
    b.local_get(acc).local_get(old).i(Instruction::I32LtU);
    b.i(Instruction::If(BlockType::Empty))
        .ret_i32(errno)
        .i(Instruction::End);
}

fn emit_exec(layout: &Layout) -> Function {
    // 0..5 i32 scratch. 6..7 balance at entry, 8..11 used while accepting cycles.
    let mut b = B::new(&[(6, I32), (6, I64)]);
    emit_caller_check(&mut b, layout);
    read_balance(&mut b, layout, 6, 7);
    emit_prepare(&mut b, layout);
    emit_init_guest(&mut b, layout);
    if let Some(start) = layout.start {
        b.call(start);
    }
    b.global_get(layout.globals.exited).i(Instruction::I32Eqz);
    b.i(Instruction::If(BlockType::Empty));
    b.call(layout.entry);
    b.i(Instruction::End);
    emit_wipe(&mut b, layout);
    emit_reply(&mut b, layout);
    b.finish()
}

fn emit_inspect() -> Function {
    B::new(&[]).finish()
}

fn emit_caller_check(b: &mut B, layout: &Layout) {
    let len = i32::try_from(layout.principal.len()).unwrap_or(i32::MAX);
    b.call(layout.ic0.msg_caller_size).const_i32(len).i(Instruction::I32Ne);
    b.i(Instruction::If(BlockType::Empty))
        .i(Instruction::Unreachable)
        .i(Instruction::End);
    b.const_i32(0)
        .const_i32(0)
        .const_i32(len)
        .call(layout.ic0.msg_caller_copy);
    for (index, byte) in layout.principal.iter().enumerate() {
        b.const_i32(index as i32)
            .i(Instruction::I32Load8U(mem(0, 0)))
            .const_i32(i32::from(*byte))
            .i(Instruction::I32Ne);
        b.i(Instruction::If(BlockType::Empty))
            .i(Instruction::Unreachable)
            .i(Instruction::End);
    }
}

fn emit_prepare(b: &mut B, layout: &Layout) {
    for global in [
        layout.globals.exit_code,
        layout.globals.exited,
        layout.globals.stdout_len,
        layout.globals.stdout_overflow,
        layout.globals.stdin_offset,
        layout.globals.stdin_len,
        layout.globals.closed,
    ] {
        b.const_i32(0).global_set(global);
    }
    b.const_i64(0).global_set(layout.globals.counter);
    b.const_i32(64).global_set(layout.globals.cache_index);
    for index in 0..8 {
        b.const_i32(0).global_set(layout.globals.key + index);
    }
    for index in 0..16 {
        b.const_i32(0).global_set(layout.globals.cache + index);
    }
    clear_flags(b, layout);
    set_guest_limits_const(b, layout, layout.initial_pages);
    ensure_stable(b, layout);
    b.call(layout.ic0.msg_arg_data_size).local_set(0);
    b.local_get(0).const_i32(32).i(Instruction::I32LtU);
    b.i(Instruction::If(BlockType::Empty))
        .i(Instruction::Unreachable)
        .i(Instruction::End);
    b.const_i32(0)
        .const_i32(0)
        .const_i32(32)
        .call(layout.ic0.msg_arg_data_copy);
    for index in 0..8 {
        b.const_i32(0)
            .i(Instruction::I32Load(mem(u64::from(index) * 4, 2)))
            .global_set(layout.globals.key + index);
    }
    b.local_get(0)
        .const_i32(32)
        .i(Instruction::I32Sub)
        .local_tee(1)
        .const_i32(STDIN_MAX)
        .i(Instruction::I32GtU);
    b.i(Instruction::If(BlockType::Empty))
        .i(Instruction::Unreachable)
        .i(Instruction::End);
    b.local_get(1).global_set(layout.globals.stdin_len);
    copy_arg_tail_to_stable(b, layout);
    zero_page(b);
}

fn copy_arg_tail_to_stable(b: &mut B, layout: &Layout) {
    b.const_i32(0).local_set(2);
    b.i(Instruction::Block(BlockType::Empty));
    b.i(Instruction::Loop(BlockType::Empty));
    b.local_get(2)
        .local_get(1)
        .i(Instruction::I32GeU)
        .i(Instruction::BrIf(1));
    chunk_len(b, 1, 2, 3, 4096);
    b.const_i32(0)
        .const_i32(32)
        .local_get(2)
        .i(Instruction::I32Add)
        .local_get(3)
        .call(layout.ic0.msg_arg_data_copy);
    b.const_i64(STDIN_AT)
        .local_get(2)
        .i(Instruction::I64ExtendI32U)
        .i(Instruction::I64Add)
        .const_i64(0)
        .local_get(3)
        .i(Instruction::I64ExtendI32U)
        .call(layout.ic0.stable64_write);
    b.local_get(2).local_get(3).i(Instruction::I32Add).local_set(2);
    b.i(Instruction::Br(0));
    b.i(Instruction::End);
    b.i(Instruction::End);
}

fn chunk_len(b: &mut B, total: u32, off: u32, dest: u32, cap: i32) {
    b.local_get(total)
        .local_get(off)
        .i(Instruction::I32Sub)
        .const_i32(cap)
        .i(Instruction::I32GtU);
    b.i(Instruction::If(BlockType::Result(I32)));
    b.const_i32(cap);
    b.i(Instruction::Else);
    b.local_get(total).local_get(off).i(Instruction::I32Sub);
    b.i(Instruction::End);
    b.local_set(dest);
}

fn emit_init_guest(b: &mut B, layout: &Layout) {
    for segment in &layout.active_data {
        b.raw(&segment.offset);
        b.const_i32(0).const_i32(segment.len as i32);
        b.i(Instruction::MemoryInit {
            mem: 0,
            data_index: segment.index,
        });
        b.insns(&flag_set_insns(&layout.flag_globals, segment.index));
    }
    for segment in &layout.active_elem {
        b.raw(&segment.offset);
        b.const_i32(0).const_i32(segment.len as i32);
        b.i(Instruction::TableInit {
            elem_index: segment.index,
            table: segment.table,
        });
        let bit = layout.data_segments + segment.index;
        b.insns(&flag_set_insns(&layout.flag_globals, bit));
    }
    reset_mutable_globals(b, layout);
}

fn emit_wipe(b: &mut B, layout: &Layout) {
    b.const_i32(0)
        .const_i32(0)
        .i(Instruction::MemorySize(0))
        .const_i32(PAGE)
        .i(Instruction::I32Mul)
        .i(Instruction::MemoryFill(0));
    reset_mutable_globals(b, layout);
    b.global_get(layout.globals.stdin_len).local_set(1);
    wipe_stable(b, layout, STDIN_AT, 1);
    for index in 0..8 {
        b.const_i32(0).global_set(layout.globals.key + index);
    }
    for index in 0..16 {
        b.const_i32(0).global_set(layout.globals.cache + index);
    }
    b.const_i64(0).global_set(layout.globals.counter);
    b.const_i32(64).global_set(layout.globals.cache_index);
}

fn wipe_stable(b: &mut B, layout: &Layout, at: i64, len_local: u32) {
    b.const_i32(0).local_set(2);
    b.i(Instruction::Block(BlockType::Empty));
    b.i(Instruction::Loop(BlockType::Empty));
    b.local_get(2)
        .local_get(len_local)
        .i(Instruction::I32GeU)
        .i(Instruction::BrIf(1));
    chunk_len(b, len_local, 2, 3, PAGE);
    b.const_i32(0).const_i32(0).local_get(3).i(Instruction::MemoryFill(0));
    b.const_i64(at)
        .local_get(2)
        .i(Instruction::I64ExtendI32U)
        .i(Instruction::I64Add)
        .const_i64(0)
        .local_get(3)
        .i(Instruction::I64ExtendI32U)
        .call(layout.ic0.stable64_write);
    b.local_get(2).local_get(3).i(Instruction::I32Add).local_set(2);
    b.i(Instruction::Br(0));
    b.i(Instruction::End);
    b.i(Instruction::End);
}

fn emit_reply(b: &mut B, layout: &Layout) {
    b.global_get(layout.globals.stdout_len).local_set(1);
    b.global_get(layout.globals.stdout_overflow);
    b.i(Instruction::If(BlockType::Empty));
    append_byte(b, layout, REPLY_TOO_LARGE);
    wipe_stable(b, layout, STDOUT_AT, 1);
    b.i(Instruction::Else);
    b.global_get(layout.globals.exited);
    b.global_get(layout.globals.exit_code)
        .i(Instruction::I32Eqz)
        .i(Instruction::I32Eqz)
        .i(Instruction::I32And);
    b.i(Instruction::If(BlockType::Empty));
    append_byte(b, layout, REPLY_EXIT);
    b.const_i32(0)
        .global_get(layout.globals.exit_code)
        .i(Instruction::I32Store(mem(0, 2)));
    b.const_i32(0).const_i32(4).call(layout.ic0.msg_reply_data_append);
    wipe_stable(b, layout, STDOUT_AT, 1);
    b.i(Instruction::Else);
    append_byte(b, layout, REPLY_STDOUT);
    stream_stdout(b, layout);
    b.i(Instruction::End);
    b.i(Instruction::End);
    for global in [
        layout.globals.exit_code,
        layout.globals.exited,
        layout.globals.stdout_len,
        layout.globals.stdout_overflow,
        layout.globals.stdin_offset,
        layout.globals.stdin_len,
        layout.globals.closed,
    ] {
        b.const_i32(0).global_set(global);
    }
    set_guest_limits_const(b, layout, layout.initial_pages);
    clear_flags(b, layout);
    accept_spent_plus_margin(b, layout);
    b.const_i32(0).call(layout.ic0.performance_counter).local_set(10);
    b.const_i32(0).local_get(10).i(Instruction::I64Store(mem(0, 3)));
    b.const_i32(0).const_i32(8).call(layout.ic0.msg_reply_data_append);
    zero_page(b);
    b.call(layout.ic0.msg_reply);
}

fn stream_stdout(b: &mut B, layout: &Layout) {
    b.const_i32(0).local_set(2);
    b.i(Instruction::Block(BlockType::Empty));
    b.i(Instruction::Loop(BlockType::Empty));
    b.local_get(2)
        .local_get(1)
        .i(Instruction::I32GeU)
        .i(Instruction::BrIf(1));
    chunk_len(b, 1, 2, 3, 4096);
    b.const_i64(0)
        .const_i64(STDOUT_AT)
        .local_get(2)
        .i(Instruction::I64ExtendI32U)
        .i(Instruction::I64Add)
        .local_get(3)
        .i(Instruction::I64ExtendI32U)
        .call(layout.ic0.stable64_read);
    b.const_i32(0).local_get(3).call(layout.ic0.msg_reply_data_append);
    b.const_i32(0).const_i32(0).local_get(3).i(Instruction::MemoryFill(0));
    b.const_i64(STDOUT_AT)
        .local_get(2)
        .i(Instruction::I64ExtendI32U)
        .i(Instruction::I64Add)
        .const_i64(0)
        .local_get(3)
        .i(Instruction::I64ExtendI32U)
        .call(layout.ic0.stable64_write);
    b.local_get(2).local_get(3).i(Instruction::I32Add).local_set(2);
    b.i(Instruction::Br(0));
    b.i(Instruction::End);
    b.i(Instruction::End);
}

fn append_byte(b: &mut B, layout: &Layout, byte: i32) {
    b.const_i32(0).const_i32(byte).i(Instruction::I32Store8(mem(0, 0)));
    b.const_i32(0).const_i32(1).call(layout.ic0.msg_reply_data_append);
}

fn read_balance(b: &mut B, layout: &Layout, lo: u32, hi: u32) {
    b.const_i32(0).call(layout.ic0.canister_cycle_balance128);
    b.const_i32(0).i(Instruction::I64Load(mem(0, 3))).local_set(lo);
    b.const_i32(8).i(Instruction::I64Load(mem(0, 3))).local_set(hi);
}

fn accept_spent_plus_margin(b: &mut B, layout: &Layout) {
    // 6, 7: balance at entry. 8, 9: balance now, then cycles spent. 10, 11: one-eighth margin, then the sum.
    read_balance(b, layout, 8, 9);
    b.local_get(7).local_get(9).i(Instruction::I64GtU);
    b.local_get(7).local_get(9).i(Instruction::I64Eq);
    b.local_get(6)
        .local_get(8)
        .i(Instruction::I64GeU)
        .i(Instruction::I32And)
        .i(Instruction::I32Or);
    b.i(Instruction::If(BlockType::Empty));
    b.local_get(6).local_get(8).i(Instruction::I64LtU).local_set(4);
    b.local_get(6).local_get(8).i(Instruction::I64Sub).local_set(8);
    b.local_get(7).local_get(9).i(Instruction::I64Sub);
    b.local_get(4)
        .i(Instruction::I64ExtendI32U)
        .i(Instruction::I64Sub)
        .local_set(9);
    b.i(Instruction::Else);
    b.const_i64(0).local_set(8);
    b.const_i64(0).local_set(9);
    b.i(Instruction::End);
    b.local_get(8).const_i64(3).i(Instruction::I64ShrU);
    b.local_get(9)
        .const_i64(7)
        .i(Instruction::I64And)
        .const_i64(61)
        .i(Instruction::I64Shl)
        .i(Instruction::I64Or);
    b.local_set(10);
    b.local_get(9).const_i64(3).i(Instruction::I64ShrU).local_set(11);
    b.local_get(8).local_get(10).i(Instruction::I64Add).local_set(10);
    b.local_get(10).local_get(8).i(Instruction::I64LtU).local_set(4);
    b.local_get(9).local_get(11).i(Instruction::I64Add);
    b.local_get(4)
        .i(Instruction::I64ExtendI32U)
        .i(Instruction::I64Add)
        .local_set(11);
    // Cap the sum at the cycles attached to this call. Available words land in 8, 9.
    b.const_i32(16).call(layout.ic0.msg_cycles_available128);
    b.const_i32(16).i(Instruction::I64Load(mem(0, 3))).local_set(8);
    b.const_i32(24).i(Instruction::I64Load(mem(0, 3))).local_set(9);
    b.local_get(11).local_get(9).i(Instruction::I64GtU);
    b.local_get(11).local_get(9).i(Instruction::I64Eq);
    b.local_get(10)
        .local_get(8)
        .i(Instruction::I64GtU)
        .i(Instruction::I32And)
        .i(Instruction::I32Or);
    b.i(Instruction::If(BlockType::Empty));
    b.local_get(8).local_set(10);
    b.local_get(9).local_set(11);
    b.i(Instruction::End);
    b.local_get(11)
        .local_get(10)
        .const_i32(0)
        .call(layout.ic0.msg_cycles_accept128);
}

fn ensure_stable(b: &mut B, layout: &Layout) {
    b.call(layout.ic0.stable64_size)
        .const_i64(STABLE_PAGES)
        .i(Instruction::I64LtU);
    b.i(Instruction::If(BlockType::Empty));
    b.const_i64(STABLE_PAGES)
        .call(layout.ic0.stable64_size)
        .i(Instruction::I64Sub)
        .call(layout.ic0.stable64_grow)
        .const_i64(-1)
        .i(Instruction::I64Eq);
    b.i(Instruction::If(BlockType::Empty))
        .i(Instruction::Unreachable)
        .i(Instruction::End);
    b.i(Instruction::End);
}

fn zero_page(b: &mut B) {
    b.const_i32(0)
        .const_i32(0)
        .const_i32(PAGE)
        .i(Instruction::MemoryFill(0));
}

fn reset_mutable_globals(b: &mut B, layout: &Layout) {
    for global in &layout.mutable_globals {
        b.raw(&global.init);
        b.global_set(global.index);
    }
}

fn clear_flags(b: &mut B, layout: &Layout) {
    for global in &layout.flag_globals {
        b.const_i64(0).global_set(*global);
    }
}
