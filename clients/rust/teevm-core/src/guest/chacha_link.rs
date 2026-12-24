//! Links the `guest-chacha` wasm, compiled from the `chacha20` crate, into the shim.
//!
//! The crate's stack pointer and its constant pool are relocated onto a guard page
//! the shim allocates above the logical guest memory.

use wasm_encoder::reencode::{self, Reencode};
use wasm_encoder::{Function, Instruction, MemArg, ValType};
use wasmparser::{DataKind, Operator, Parser, Payload};

pub(super) const EMBEDDED_CHACHA_WASM: &[u8] = include_bytes!("guest_chacha.wasm");

#[path = "chacha_layout.rs"]
pub(super) mod chacha_layout;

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

pub(super) fn sigma(wasm: &[u8]) -> [u8; 16] {
    let bytes = constant_bytes(wasm);
    let mut out = [0u8; 16];
    out.copy_from_slice(&bytes);
    out
}

pub(super) fn function_count(wasm: &[u8]) -> u32 {
    u32::try_from(module(wasm).1.len()).unwrap_or(0)
}

pub(super) fn export_index(wasm: &[u8]) -> u32 {
    module(wasm).0
}

pub(super) fn link(wasm: &[u8], func_base: u32, sp: u32, base: u32) -> Result<Vec<Linked>, String> {
    chacha_layout::check_layout(wasm)?;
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
    if let Some(fill) = out.get_mut(usize::try_from(export_index(wasm)).unwrap_or(usize::MAX)) {
        fill.params = vec![ValType::I32, ValType::I64, ValType::I32, ValType::I32];
    }
    Ok(out)
}

fn constant_bytes(wasm: &[u8]) -> Vec<u8> {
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
        Operator::I32Load16S { memarg } => load(function, link, memarg, Instruction::I32Load16S),
        Operator::I64Load8U { memarg } => load(function, link, memarg, Instruction::I64Load8U),
        Operator::I64Load8S { memarg } => load(function, link, memarg, Instruction::I64Load8S),
        Operator::I64Load16S { memarg } => load(function, link, memarg, Instruction::I64Load16S),
        Operator::I64Load16U { memarg } => load(function, link, memarg, Instruction::I64Load16U),
        Operator::I64Load32S { memarg } => load(function, link, memarg, Instruction::I64Load32S),
        Operator::I64Load32U { memarg } => load(function, link, memarg, Instruction::I64Load32U),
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
            if is_memory_load_or_store(&other) {
                return Err(format!("guest-chacha load or store is not relocated: {other:?}"));
            }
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
    if memarg.target != wasmparser::MemArgTarget::Memory(0) || memarg.ordering.is_some() {
        return Err("guest-chacha must use memory 0".to_string());
    }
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
    if memarg.target != wasmparser::MemArgTarget::Memory(0) || memarg.ordering.is_some() {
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
        target: wasm_encoder::MemArgTarget::Memory(0),
        ordering: None,
    }
}

fn is_memory_load_or_store(op: &Operator<'_>) -> bool {
    matches!(
        op,
        Operator::I32Load { .. }
            | Operator::I64Load { .. }
            | Operator::F32Load { .. }
            | Operator::F64Load { .. }
            | Operator::I32Load8S { .. }
            | Operator::I32Load8U { .. }
            | Operator::I32Load16S { .. }
            | Operator::I32Load16U { .. }
            | Operator::I64Load8S { .. }
            | Operator::I64Load8U { .. }
            | Operator::I64Load16S { .. }
            | Operator::I64Load16U { .. }
            | Operator::I64Load32S { .. }
            | Operator::I64Load32U { .. }
            | Operator::I32Store { .. }
            | Operator::I64Store { .. }
            | Operator::F32Store { .. }
            | Operator::F64Store { .. }
            | Operator::I32Store8 { .. }
            | Operator::I32Store16 { .. }
            | Operator::I64Store8 { .. }
            | Operator::I64Store16 { .. }
            | Operator::I64Store32 { .. }
            | Operator::V128Load { .. }
            | Operator::V128Load8x8S { .. }
            | Operator::V128Load8x8U { .. }
            | Operator::V128Load16x4S { .. }
            | Operator::V128Load16x4U { .. }
            | Operator::V128Load32x2S { .. }
            | Operator::V128Load32x2U { .. }
            | Operator::V128Load8Splat { .. }
            | Operator::V128Load16Splat { .. }
            | Operator::V128Load32Splat { .. }
            | Operator::V128Load64Splat { .. }
            | Operator::V128Load32Zero { .. }
            | Operator::V128Load64Zero { .. }
            | Operator::V128Store { .. }
            | Operator::V128Load8Lane { .. }
            | Operator::V128Load16Lane { .. }
            | Operator::V128Load32Lane { .. }
            | Operator::V128Load64Lane { .. }
            | Operator::V128Store8Lane { .. }
            | Operator::V128Store16Lane { .. }
            | Operator::V128Store32Lane { .. }
            | Operator::V128Store64Lane { .. }
            | Operator::I32AtomicLoad { .. }
            | Operator::I64AtomicLoad { .. }
            | Operator::I32AtomicLoad8U { .. }
            | Operator::I32AtomicLoad16U { .. }
            | Operator::I64AtomicLoad8U { .. }
            | Operator::I64AtomicLoad16U { .. }
            | Operator::I64AtomicLoad32U { .. }
            | Operator::I32AtomicStore { .. }
            | Operator::I64AtomicStore { .. }
            | Operator::I32AtomicStore8 { .. }
            | Operator::I32AtomicStore16 { .. }
            | Operator::I64AtomicStore8 { .. }
            | Operator::I64AtomicStore16 { .. }
            | Operator::I64AtomicStore32 { .. }
    )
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

#[cfg(test)]
fn encode_op_for_test(op: wasmparser::Operator<'static>) -> Result<Vec<u8>, String> {
    let mut function = Function::new([]);
    let mut link = Link {
        func_base: 0,
        sp: 1,
        base: 9,
        data_at: 1_048_576,
    };
    encode_op(&mut function, &mut link, 0, 1, op)?;
    Ok(function.into_raw_body())
}

#[cfg(test)]
mod tests {
    use super::chacha_layout::check_layout;
    use super::{EMBEDDED_CHACHA_WASM, encode_op_for_test};

    #[test]
    fn embedded_guest_chacha_matches_the_layout() {
        check_layout(EMBEDDED_CHACHA_WASM).expect("embedded guest-chacha");
    }

    fn mem_arg(offset: u64) -> wasmparser::MemArg {
        wasmparser::MemArg {
            align: 0,
            max_align: 0,
            offset,
            target: wasmparser::MemArgTarget::Memory(0),
            ordering: None,
        }
    }

    #[test]
    fn partial_width_loads_are_relocated() {
        for op in [
            wasmparser::Operator::I32Load16S {
                memarg: mem_arg(1_048_576),
            },
            wasmparser::Operator::I64Load16S {
                memarg: mem_arg(1_048_576),
            },
            wasmparser::Operator::I64Load16U {
                memarg: mem_arg(1_048_576),
            },
            wasmparser::Operator::I64Load32S {
                memarg: mem_arg(1_048_576),
            },
            wasmparser::Operator::I64Load32U {
                memarg: mem_arg(1_048_576),
            },
        ] {
            let bytes = encode_op_for_test(op).expect("relocate");
            assert!(bytes.windows(2).any(|word| word == [0x23, 9]), "{bytes:?}");
        }
    }

    #[test]
    fn an_unhandled_load_or_store_is_rejected() {
        for op in [
            wasmparser::Operator::F32Load { memarg: mem_arg(0) },
            wasmparser::Operator::F64Store { memarg: mem_arg(0) },
            wasmparser::Operator::I32AtomicLoad { memarg: mem_arg(0) },
            wasmparser::Operator::V128Load { memarg: mem_arg(0) },
            wasmparser::Operator::V128Store { memarg: mem_arg(0) },
        ] {
            let err = encode_op_for_test(op).expect_err("unhandled memory op");
            assert!(err.contains("not relocated"), "{err}");
        }
    }
}
