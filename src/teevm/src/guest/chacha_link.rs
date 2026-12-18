//! Links the `guest-chacha` wasm, compiled from the `chacha20` crate, into the shim.
//!
//! The crate's stack pointer and its constant pool are relocated onto a guard page
//! the shim allocates above the logical guest memory.

use wasm_encoder::reencode::{self, Reencode};
use wasm_encoder::{Function, Instruction, MemArg, ValType};
use wasmparser::{DataKind, Operator, Parser, Payload};

pub(super) struct Linked {
    pub params: Vec<ValType>,
    pub results: Vec<ValType>,
    pub body: Function,
}

struct Link {
    func_base: u32,
    sp: u32,
    base: u32,
    data_at: u64,
}

impl Reencode for Link {
    type Error = String;

    fn global_index(&mut self, global: u32) -> Result<u32, reencode::Error<String>> {
        if global == 0 {
            Ok(self.sp)
        } else {
            Err(reencode::Error::UserError(format!("guest-chacha uses global {global}")))
        }
    }
}

pub(super) fn sigma() -> [u8; 16] {
    let bytes = constant_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    out
}

pub(super) fn function_count() -> u32 {
    let wasm = include_bytes!(concat!(env!("OUT_DIR"), "/guest_chacha.wasm"));
    u32::try_from(module(wasm).1.len()).unwrap_or(0)
}

pub(super) fn export_index() -> u32 {
    let wasm = include_bytes!(concat!(env!("OUT_DIR"), "/guest_chacha.wasm"));
    module(wasm).0
}

pub(super) fn link(func_base: u32, sp: u32, base: u32) -> Result<Vec<Linked>, String> {
    let wasm = include_bytes!(concat!(env!("OUT_DIR"), "/guest_chacha.wasm"));
    let data_at = data_address(wasm)?;
    let (_, funcs) = module(wasm);
    let mut link = Link {
        func_base,
        sp,
        base,
        data_at,
    };
    let mut out = Vec::with_capacity(funcs.len());
    for (index, (params, body)) in funcs.into_iter().enumerate() {
        let mut locals = Vec::new();
        let mut declared = 0u32;
        for pair in body
            .get_locals_reader()
            .map_err(|err| format!("invalid chacha locals: {err}"))?
        {
            let (count, ty) = pair.map_err(|err| format!("invalid chacha locals: {err}"))?;
            declared = declared.saturating_add(count);
            locals.push((count, val_type(ty)?));
        }
        let scratch_i32 = u32::try_from(params).unwrap_or(0) + declared;
        let scratch_i64 = scratch_i32 + 1;
        locals.push((1, ValType::I32));
        locals.push((1, ValType::I64));
        let mut function = Function::new(locals);
        for op in body
            .get_operators_reader()
            .map_err(|err| format!("invalid chacha function: {err}"))?
        {
            let op = op.map_err(|err| format!("invalid chacha instruction: {err}"))?;
            encode_op(&mut function, &mut link, scratch_i32, scratch_i64, op)?;
        }
        let _ = index;
        out.push(Linked {
            params: vec![ValType::I32; params],
            results: Vec::new(),
            body: function,
        });
    }
    // The exported fill takes the seed, the byte position, the destination, and the length.
    if let Some(fill) = out.get_mut(usize::try_from(export_index()).unwrap_or(usize::MAX)) {
        fill.params = vec![ValType::I32, ValType::I64, ValType::I32, ValType::I32];
    }
    Ok(out)
}

fn constant_bytes() -> Vec<u8> {
    let wasm = include_bytes!(concat!(env!("OUT_DIR"), "/guest_chacha.wasm"));
    let mut found = None;
    for payload in Parser::new(0).parse_all(wasm) {
        let Ok(Payload::DataSection(section)) = payload else {
            continue;
        };
        for data in section {
            let data = data.expect("guest-chacha data");
            found = Some(data.data.to_vec());
        }
    }
    let bytes = found.expect("guest-chacha constant pool");
    assert_eq!(bytes.len(), 16, "guest-chacha constant pool");
    bytes
}

fn data_address(wasm: &[u8]) -> Result<u64, String> {
    let mut address = None;
    for payload in Parser::new(0).parse_all(wasm) {
        let Ok(Payload::DataSection(section)) = payload else {
            continue;
        };
        for data in section {
            let data = data.map_err(|err| format!("invalid chacha data: {err}"))?;
            let DataKind::Active { offset_expr, .. } = data.kind else {
                return Err("guest-chacha data must be active".to_string());
            };
            let mut reader = offset_expr.get_operators_reader();
            let op = reader
                .read()
                .map_err(|err| format!("invalid chacha data offset: {err}"))?;
            let Operator::I32Const { value } = op else {
                return Err("guest-chacha data offset is not an i32".to_string());
            };
            address = Some(i64::from(value) as u64);
        }
    }
    address.ok_or_else(|| "guest-chacha has no constant pool".to_string())
}

/// Export index of `chacha20_fill`, then each function's parameter count and body.
fn module(wasm: &[u8]) -> (u32, Vec<(usize, wasmparser::FunctionBody<'_>)>) {
    let mut export = 0;
    let mut param_counts = Vec::new();
    let mut types = Vec::new();
    let mut bodies = Vec::new();
    for payload in Parser::new(0).parse_all(wasm) {
        match payload.expect("guest-chacha") {
            Payload::TypeSection(section) => {
                for ty in section.into_iter_err_on_gc_types().flatten() {
                    types.push(ty.params().len());
                }
            }
            Payload::FunctionSection(section) => {
                for ty in section.into_iter().flatten() {
                    param_counts.push(*types.get(ty as usize).unwrap_or(&0));
                }
            }
            Payload::ExportSection(section) => {
                for export_item in section.into_iter().flatten() {
                    if export_item.name == "chacha20_fill" {
                        export = export_item.index;
                    }
                }
            }
            Payload::CodeSectionEntry(body) => bodies.push(body),
            _ => {}
        }
    }
    let funcs = param_counts.into_iter().zip(bodies).collect();
    (export, funcs)
}

fn encode_op(
    function: &mut Function,
    link: &mut Link,
    scratch_i32: u32,
    scratch_i64: u32,
    op: Operator<'_>,
) -> Result<(), String> {
    match op {
        Operator::DataDrop { .. } => Ok(()),
        Operator::I32Load { memarg } => load(function, link, memarg, Instruction::I32Load),
        Operator::I64Load { memarg } => load(function, link, memarg, Instruction::I64Load),
        Operator::I32Load8U { memarg } => load(function, link, memarg, Instruction::I32Load8U),
        Operator::I32Load8S { memarg } => load(function, link, memarg, Instruction::I32Load8S),
        Operator::I32Load16U { memarg } => load(function, link, memarg, Instruction::I32Load16U),
        Operator::I64Load8U { memarg } => load(function, link, memarg, Instruction::I64Load8U),
        Operator::I64Load8S { memarg } => load(function, link, memarg, Instruction::I64Load8S),
        Operator::I32Store { memarg } => store(function, link, memarg, scratch_i32, Instruction::I32Store),
        Operator::I64Store { memarg } => store(function, link, memarg, scratch_i64, Instruction::I64Store),
        Operator::I32Store8 { memarg } => store(function, link, memarg, scratch_i32, Instruction::I32Store8),
        Operator::I64Store8 { memarg } => store(function, link, memarg, scratch_i64, Instruction::I64Store8),
        Operator::I32Store16 { memarg } => store(function, link, memarg, scratch_i32, Instruction::I32Store16),
        Operator::I64Store16 { memarg } => store(function, link, memarg, scratch_i64, Instruction::I64Store16),
        Operator::I64Store32 { memarg } => store(function, link, memarg, scratch_i64, Instruction::I64Store32),
        Operator::Call { function_index } => {
            function.instruction(&Instruction::Call(link.func_base + function_index));
            Ok(())
        }
        Operator::CallIndirect { .. } => Err("guest-chacha must not call indirectly".to_string()),
        other => {
            let insn = reencode::utils::instruction(link, other).map_err(|err| err.to_string())?;
            function.instruction(&insn);
            Ok(())
        }
    }
}

fn load(
    function: &mut Function,
    link: &Link,
    memarg: wasmparser::MemArg,
    insn: impl FnOnce(MemArg) -> Instruction<'static>,
) -> Result<(), String> {
    let offset = relocate_address(function, link, memarg)?;
    function.instruction(&insn(arg(memarg, offset)));
    Ok(())
}

fn store(
    function: &mut Function,
    link: &Link,
    memarg: wasmparser::MemArg,
    scratch: u32,
    insn: impl FnOnce(MemArg) -> Instruction<'static>,
) -> Result<(), String> {
    if memarg.offset < link.data_at {
        function.instruction(&insn(arg(memarg, memarg.offset)));
        return Ok(());
    }
    function.instruction(&Instruction::LocalSet(scratch));
    let offset = relocate_address(function, link, memarg)?;
    function.instruction(&Instruction::LocalGet(scratch));
    function.instruction(&insn(arg(memarg, offset)));
    Ok(())
}

fn relocate_address(function: &mut Function, link: &Link, memarg: wasmparser::MemArg) -> Result<u64, String> {
    if memarg.memory != 0 {
        return Err("guest-chacha must use memory 0".to_string());
    }
    if memarg.offset < link.data_at {
        return Ok(memarg.offset);
    }
    let extra = u32::try_from(memarg.offset - link.data_at).map_err(|_| "chacha constant is too far".to_string())?;
    function.instruction(&Instruction::GlobalGet(link.base));
    if extra != 0 {
        function.instruction(&Instruction::I32Const(i32::try_from(extra).unwrap_or(i32::MAX)));
        function.instruction(&Instruction::I32Add);
    }
    function.instruction(&Instruction::I32Add);
    Ok(0)
}

fn arg(memarg: wasmparser::MemArg, offset: u64) -> MemArg {
    MemArg {
        offset,
        align: u32::from(memarg.align),
        memory_index: 0,
    }
}

fn val_type(ty: wasmparser::ValType) -> Result<ValType, String> {
    match ty {
        wasmparser::ValType::I32 => Ok(ValType::I32),
        wasmparser::ValType::I64 => Ok(ValType::I64),
        wasmparser::ValType::F32 => Ok(ValType::F32),
        wasmparser::ValType::F64 => Ok(ValType::F64),
        other => Err(format!("guest-chacha has an unsupported local {other}")),
    }
}
