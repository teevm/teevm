//! Links the `guest-chacha` wasm, compiled from the `chacha20` crate, into the shim.
//!
//! The crate's stack pointer and its constant pool are relocated onto a guard page
//! the shim allocates above the logical guest memory.

use wasm_encoder::reencode::{self, Reencode};
use wasm_encoder::{Function, Instruction, MemArg, ValType};
use wasmparser::{DataKind, Operator, Parser, Payload};

#[path = "chacha_layout.rs"]
mod chacha_layout;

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
mod tests {
    use super::chacha_layout::check_layout;
    use super::{Link, encode_op};
    use wasm_encoder::Function;

    fn wasm(text: &str) -> Vec<u8> {
        wat::parse_str(text).expect("wat")
    }

    fn shell(extra: &str, body: &str) -> String {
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

    fn reject(text: &str, message: &str) {
        let err = check_layout(&wasm(text)).expect_err("layout");
        assert!(err.contains(message), "{err}");
    }

    #[test]
    fn shipped_guest_chacha_matches_the_layout() {
        let wasm = include_bytes!(concat!(env!("OUT_DIR"), "/guest_chacha.wasm"));
        check_layout(wasm).expect("shipped guest-chacha");
    }

    #[test]
    fn stack_seed_output_and_pool_accesses_are_allowed() {
        let text = shell(
            "",
            r#"(drop (i64.load offset=1048576 (i32.const 0)))
               (drop (i64.load offset=1048584 (i32.const 0)))
               (drop (i32.load8_u offset=8 (local.get 0)))
               (drop (i32.load offset=0 (local.get 2)))
               (drop (i32.load offset=4 (global.get 0)))
               (memory.fill (i32.add (global.get 0) (i32.const 4)) (i32.const 0) (i32.const 8))
               (memory.copy (local.get 2) (global.get 0) (i32.const 4))"#,
        );
        check_layout(&wasm(&text)).expect("allowed accesses");
    }

    #[test]
    fn an_import_is_rejected() {
        reject(
            r#"(module
                (import "env" "f" (func))
                (memory 1)
                (global (mut i32) (i32.const 1048576))
                (data (i32.const 1048576) "expand 32-byte k")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "must not import",
        );
    }

    #[test]
    fn a_missing_global_is_rejected() {
        reject(
            r#"(module
                (memory 1)
                (data (i32.const 1048576) "expand 32-byte k")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "exactly one global",
        );
    }

    #[test]
    fn a_second_global_is_rejected() {
        reject(
            r#"(module
                (memory 1)
                (global (mut i32) (i32.const 1048576))
                (global (mut i32) (i32.const 0))
                (data (i32.const 1048576) "expand 32-byte k")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "exactly one global",
        );
    }

    #[test]
    fn an_immutable_global_is_rejected() {
        reject(
            r#"(module
                (memory 1)
                (global i32 (i32.const 1048576))
                (data (i32.const 1048576) "expand 32-byte k")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "mutable i32",
        );
    }

    #[test]
    fn a_stack_pointer_at_the_wrong_address_is_rejected() {
        reject(
            r#"(module
                (memory 1)
                (global (mut i32) (i32.const 0))
                (data (i32.const 1048576) "expand 32-byte k")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "initialized to 1048576",
        );
    }

    #[test]
    fn a_missing_data_segment_is_rejected() {
        reject(
            r#"(module
                (memory 1)
                (global (mut i32) (i32.const 1048576))
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "exactly one data segment",
        );
    }

    #[test]
    fn a_second_data_segment_is_rejected() {
        reject(
            r#"(module
                (memory 1)
                (global (mut i32) (i32.const 1048576))
                (data (i32.const 1048576) "expand 32-byte k")
                (data (i32.const 0) "x")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "exactly one data segment",
        );
    }

    #[test]
    fn a_passive_data_segment_is_rejected() {
        reject(
            r#"(module
                (memory 1)
                (global (mut i32) (i32.const 1048576))
                (data "expand 32-byte k")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "must be active",
        );
    }

    #[test]
    fn a_data_segment_at_the_wrong_address_is_rejected() {
        reject(
            r#"(module
                (memory 1)
                (global (mut i32) (i32.const 1048576))
                (data (i32.const 0) "expand 32-byte k")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "active at 1048576",
        );
    }

    #[test]
    fn a_data_segment_with_the_wrong_bytes_is_rejected() {
        reject(
            r#"(module
                (memory 1)
                (global (mut i32) (i32.const 1048576))
                (data (i32.const 1048576) "expand 32-byte x")
                (func (export "chacha20_fill") (param i32) (param i64) (param i32) (param i32)))"#,
            "expand 32-byte k",
        );
    }

    #[test]
    fn a_pool_load_past_the_constant_is_rejected() {
        reject(
            &shell("", "(drop (i64.load offset=1048592 (i32.const 0)))"),
            "outside the constant pool",
        );
    }

    #[test]
    fn a_pool_load_from_another_address_is_rejected() {
        reject(
            &shell("", "(drop (i64.load offset=1048576 (i32.const 1)))"),
            "outside the constant pool",
        );
    }

    #[test]
    fn a_small_offset_from_a_constant_address_is_rejected() {
        reject(
            &shell("", "(drop (i32.load offset=0 (i32.const 4)))"),
            "stack pointer, the seed, or the output",
        );
    }

    #[test]
    fn a_computed_constant_pool_address_is_rejected() {
        reject(
            &shell(
                "",
                "(drop (i32.load offset=0 (i32.add (i32.const 1048576) (i32.const 0))))",
            ),
            "computed address",
        );
    }

    #[test]
    fn memory_fill_from_a_constant_is_rejected() {
        reject(
            &shell("", "(memory.fill (i32.const 8) (i32.const 0) (i32.const 1))"),
            "memory.fill address",
        );
    }

    #[test]
    fn memory_copy_from_a_constant_is_rejected() {
        reject(
            &shell("", "(memory.copy (global.get 0) (i32.const 16) (i32.const 1))"),
            "memory.copy address",
        );
    }

    #[test]
    fn a_pool_load_wider_than_the_constant_is_rejected() {
        reject(
            &shell("", "(drop (i64.load offset=1048588 (i32.const 0)))"),
            "outside the constant pool",
        );
    }

    #[test]
    fn a_store_into_the_constant_pool_is_rejected() {
        reject(
            &shell("", "(i32.store offset=1048576 (i32.const 0) (i32.const 1))"),
            "must not store into the constant pool",
        );
    }

    #[test]
    fn a_bitwise_and_of_the_stack_pointer_is_rejected() {
        reject(
            &shell("", "(drop (i32.load offset=0 (i32.and (global.get 0) (i32.const 0))))"),
            "stack pointer, the seed, or the output",
        );
    }

    #[test]
    fn a_bitwise_or_cannot_retarget_the_stack_pointer() {
        reject(
            &shell(
                "",
                "(drop (i32.load offset=0 (i32.or (global.get 0) (i32.const 1048576))))",
            ),
            "computed address",
        );
    }

    #[test]
    fn an_if_joins_locals_from_both_arms() {
        reject(
            &shell(
                "",
                r#"(local i32)
                   (local.set 4 (global.get 0))
                   (if (local.get 3)
                     (then (local.set 4 (i32.const 1048576))))
                   (drop (i32.load offset=0 (local.get 4)))"#,
            ),
            "computed address",
        );
    }

    #[test]
    fn an_if_else_joins_locals_from_both_arms() {
        reject(
            &shell(
                "",
                r#"(local i32)
                   (if (local.get 3)
                     (then (local.set 4 (i32.const 1048576)))
                     (else (local.set 4 (global.get 0))))
                   (drop (i32.load offset=0 (local.get 4)))"#,
            ),
            "computed address",
        );
    }

    #[test]
    fn a_branch_joins_locals_at_the_block_end() {
        reject(
            &shell(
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
    }

    #[test]
    fn a_loop_does_not_trust_a_local_across_the_back_edge() {
        reject(
            &shell(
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
    }

    #[test]
    fn an_unreachable_nested_end_cannot_restore_the_stack_pointer() {
        reject(
            &shell(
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
    fn a_two_bit_residue_or_stays_on_the_stack() {
        let text = shell(
            "",
            r#"(local i32)
               (local.set 4 (i32.and (local.get 3) (i32.const 3)))
               (drop (i32.load offset=4
                 (i32.or (i32.add (global.get 0) (i32.const 380)) (local.get 4))))"#,
        );
        check_layout(&wasm(&text)).expect("stack residue");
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

    fn encode(op: wasmparser::Operator<'static>) -> Result<Vec<u8>, String> {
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
            let bytes = encode(op).expect("relocate");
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
            let err = encode(op).expect_err("unhandled memory op");
            assert!(err.contains("not relocated"), "{err}");
        }
    }
}
