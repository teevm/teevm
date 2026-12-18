//! Layout contract for the `chacha20` crate's wasm32 build.
//!
//! `chacha_link` relocates the stack pointer and the constant pool onto a guard
//! page. These checks reject a build whose addressing no longer matches that move.

use wasmparser::{BlockType, DataKind, Global, MemArg, Operator, Parser, Payload, ValType};

const POOL: u64 = 1_048_576;
const POOL_LEN: u64 = 16;
const SIGMA: &[u8] = b"expand 32-byte k";

pub fn check_layout(wasm: &[u8]) -> Result<(), String> {
    let module = parse(wasm)?;
    check_imports(&module)?;
    check_global(&module)?;
    check_data(&module)?;
    check_addresses(&module)?;
    Ok(())
}

struct Module<'a> {
    imports: usize,
    global: Option<Global<'a>>,
    data: Option<DataSeg<'a>>,
    types: Vec<(Vec<ValType>, Vec<ValType>)>,
    func_types: Vec<u32>,
    export: Option<u32>,
    bodies: Vec<wasmparser::FunctionBody<'a>>,
}

struct DataSeg<'a> {
    offset: i32,
    bytes: &'a [u8],
}

fn parse(wasm: &[u8]) -> Result<Module<'_>, String> {
    let mut module = Module {
        imports: 0,
        global: None,
        data: None,
        types: Vec::new(),
        func_types: Vec::new(),
        export: None,
        bodies: Vec::new(),
    };
    let mut globals = 0usize;
    let mut data_count = 0usize;
    for payload in Parser::new(0).parse_all(wasm) {
        match payload.map_err(|err| format!("guest-chacha wasm is invalid: {err}"))? {
            Payload::ImportSection(section) => {
                for import in section {
                    import.map_err(|err| format!("guest-chacha import is invalid: {err}"))?;
                    module.imports += 1;
                }
            }
            Payload::TypeSection(section) => {
                for ty in section.into_iter_err_on_gc_types() {
                    let ty = ty.map_err(|err| format!("guest-chacha type is invalid: {err}"))?;
                    module.types.push((ty.params().to_vec(), ty.results().to_vec()));
                }
            }
            Payload::FunctionSection(section) => {
                for ty in section {
                    module
                        .func_types
                        .push(ty.map_err(|err| format!("guest-chacha function type is invalid: {err}"))?);
                }
            }
            Payload::GlobalSection(section) => {
                for global in section {
                    globals += 1;
                    module.global = Some(global.map_err(|err| format!("guest-chacha global is invalid: {err}"))?);
                }
            }
            Payload::ExportSection(section) => {
                for export in section {
                    let export = export.map_err(|err| format!("guest-chacha export is invalid: {err}"))?;
                    if export.name == "chacha20_fill" {
                        module.export = Some(export.index);
                    }
                }
            }
            Payload::DataSection(section) => {
                for data in section {
                    data_count += 1;
                    let data = data.map_err(|err| format!("guest-chacha data is invalid: {err}"))?;
                    let DataKind::Active {
                        memory_index,
                        offset_expr,
                    } = data.kind
                    else {
                        return Err("guest-chacha data segment must be active".to_string());
                    };
                    if memory_index != 0 {
                        return Err("guest-chacha data segment must use memory 0".to_string());
                    }
                    module.data = Some(DataSeg {
                        offset: i32_const(offset_expr.get_operators_reader())?,
                        bytes: data.data,
                    });
                }
            }
            Payload::CodeSectionEntry(body) => module.bodies.push(body),
            _ => {}
        }
    }
    if globals != 1 {
        return Err(format!("guest-chacha must have exactly one global, found {globals}"));
    }
    if data_count != 1 {
        return Err(format!(
            "guest-chacha must have exactly one data segment, found {data_count}"
        ));
    }
    Ok(module)
}

fn check_imports(module: &Module<'_>) -> Result<(), String> {
    if module.imports != 0 {
        return Err(format!(
            "guest-chacha must not import anything, found {}",
            module.imports
        ));
    }
    Ok(())
}

fn check_global(module: &Module<'_>) -> Result<(), String> {
    let global = module.global.as_ref().expect("global");
    if global.ty.content_type != ValType::I32 || !global.ty.mutable {
        return Err("guest-chacha stack pointer must be a mutable i32".to_string());
    }
    let init = i32_const(global.init_expr.get_operators_reader())?;
    if init as u64 != POOL {
        return Err(format!(
            "guest-chacha stack pointer must be initialized to {POOL}, found {init}"
        ));
    }
    Ok(())
}

fn check_data(module: &Module<'_>) -> Result<(), String> {
    let data = module.data.as_ref().expect("data");
    if data.offset as u64 != POOL {
        return Err(format!(
            "guest-chacha data segment must be active at {POOL}, found {}",
            data.offset
        ));
    }
    if data.bytes != SIGMA {
        return Err("guest-chacha data segment must be \"expand 32-byte k\"".to_string());
    }
    Ok(())
}

fn i32_const(mut reader: wasmparser::OperatorsReader<'_>) -> Result<i32, String> {
    let op = reader
        .read()
        .map_err(|err| format!("guest-chacha init expression is invalid: {err}"))?;
    let Operator::I32Const { value } = op else {
        return Err("guest-chacha init expression must be i32.const".to_string());
    };
    match reader.read() {
        Ok(Operator::End) => Ok(value),
        _ => Err("guest-chacha init expression must be a single i32.const".to_string()),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum V {
    Sp,
    Seed,
    Out,
    /// The literal `i32.const 0`, the only accepted constant-pool base.
    Zero,
    Const(i32),
    Int,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    I32(V),
    I64,
    Other,
}

fn check_addresses(module: &Module<'_>) -> Result<(), String> {
    let export = module
        .export
        .ok_or_else(|| "guest-chacha must export chacha20_fill".to_string())?;
    let mut seen = vec![None; module.bodies.len()];
    walk(module, export, entry_slots(module, export)?, &mut seen)?;
    let mut index = 0;
    while index < seen.len() {
        if seen[index].is_none() {
            walk(module, index as u32, unknown_params(module, index as u32)?, &mut seen)?;
        }
        index += 1;
    }
    Ok(())
}

fn entry_slots(module: &Module<'_>, func: u32) -> Result<Vec<Slot>, String> {
    let params = signature(module, func)?.0;
    if params.len() >= 3 && params[0] == ValType::I32 && params[2] == ValType::I32 {
        let mut slots = Vec::with_capacity(params.len());
        for (index, ty) in params.iter().enumerate() {
            slots.push(match (index, ty) {
                (0, ValType::I32) => Slot::I32(V::Seed),
                (2, ValType::I32) => Slot::I32(V::Out),
                (_, ValType::I32) => Slot::I32(V::Int),
                (_, ValType::I64) => Slot::I64,
                _ => Slot::Other,
            });
        }
        return Ok(slots);
    }
    unknown_params(module, func)
}

fn unknown_params(module: &Module<'_>, func: u32) -> Result<Vec<Slot>, String> {
    Ok(signature(module, func)?
        .0
        .iter()
        .map(|ty| match ty {
            ValType::I32 => Slot::I32(V::Unknown),
            ValType::I64 => Slot::I64,
            _ => Slot::Other,
        })
        .collect())
}

fn signature<'a>(module: &'a Module<'_>, func: u32) -> Result<(&'a Vec<ValType>, &'a Vec<ValType>), String> {
    let ty = *module
        .func_types
        .get(func as usize)
        .ok_or_else(|| format!("guest-chacha function {func} has no type"))?;
    module
        .types
        .get(ty as usize)
        .map(|(params, results)| (params, results))
        .ok_or_else(|| format!("guest-chacha function {func} type is missing"))
}

fn walk(module: &Module<'_>, func: u32, params: Vec<Slot>, seen: &mut [Option<Vec<Slot>>]) -> Result<(), String> {
    if seen.get(func as usize).and_then(Option::as_ref) == Some(&params) {
        return Ok(());
    }
    if let Some(slot) = seen.get_mut(func as usize) {
        *slot = Some(params.clone());
    }
    let body = module
        .bodies
        .get(func as usize)
        .ok_or_else(|| format!("guest-chacha function {func} has no body"))?;
    let mut locals = params;
    for pair in body
        .get_locals_reader()
        .map_err(|err| format!("guest-chacha locals are invalid: {err}"))?
    {
        let (count, ty) = pair.map_err(|err| format!("guest-chacha locals are invalid: {err}"))?;
        let slot = match ty {
            ValType::I32 => Slot::I32(V::Unknown),
            ValType::I64 => Slot::I64,
            _ => Slot::Other,
        };
        for _ in 0..count {
            locals.push(slot);
        }
    }
    let mut code = Code {
        locals,
        stack: Vec::new(),
        ctrls: vec![Ctrl {
            height: 0,
            params: Vec::new(),
            results: signature(module, func)?.1.iter().copied().map(slot_of_type).collect(),
        }],
        unreachable: false,
    };
    for op in body
        .get_operators_reader()
        .map_err(|err| format!("guest-chacha function is invalid: {err}"))?
    {
        let op = op.map_err(|err| format!("guest-chacha instruction is invalid: {err}"))?;
        if code.unreachable && !matches!(op, Operator::End | Operator::Else) {
            continue;
        }
        step(module, &mut code, &op, seen)?;
    }
    Ok(())
}

struct Code {
    locals: Vec<Slot>,
    stack: Vec<Slot>,
    ctrls: Vec<Ctrl>,
    unreachable: bool,
}

struct Ctrl {
    height: usize,
    params: Vec<Slot>,
    results: Vec<Slot>,
}

fn step(module: &Module<'_>, code: &mut Code, op: &Operator<'_>, seen: &mut [Option<Vec<Slot>>]) -> Result<(), String> {
    let Code {
        locals,
        stack,
        ctrls,
        unreachable,
    } = code;
    match op {
        Operator::Nop | Operator::DataDrop { .. } => Ok(()),
        Operator::Unreachable | Operator::Return => {
            *unreachable = true;
            Ok(())
        }
        Operator::Drop => {
            pop(stack)?;
            Ok(())
        }
        Operator::LocalGet { local_index } => {
            stack.push(*locals.get(*local_index as usize).ok_or("guest-chacha local")?);
            Ok(())
        }
        Operator::LocalSet { local_index } => {
            let value = pop(stack)?;
            *locals.get_mut(*local_index as usize).ok_or("guest-chacha local")? = value;
            Ok(())
        }
        Operator::LocalTee { local_index } => {
            let value = *stack.last().ok_or("guest-chacha stack")?;
            *locals.get_mut(*local_index as usize).ok_or("guest-chacha local")? = value;
            Ok(())
        }
        Operator::GlobalGet { global_index } => {
            if *global_index != 0 {
                return Err(format!("guest-chacha reads global {global_index}"));
            }
            stack.push(Slot::I32(V::Sp));
            Ok(())
        }
        Operator::GlobalSet { global_index } => {
            if *global_index != 0 {
                return Err(format!("guest-chacha writes global {global_index}"));
            }
            let value = pop(stack)?;
            if !matches!(value, Slot::I32(V::Sp)) {
                return Err("guest-chacha stack pointer is not restored from the stack pointer".to_string());
            }
            Ok(())
        }
        Operator::I32Const { value } => {
            stack.push(Slot::I32(if *value == 0 { V::Zero } else { V::Const(*value) }));
            Ok(())
        }
        Operator::I64Const { .. } => {
            stack.push(Slot::I64);
            Ok(())
        }
        Operator::I32Add | Operator::I32Sub | Operator::I32And | Operator::I32Or => {
            let rhs = pop_i32(stack)?;
            let lhs = pop_i32(stack)?;
            stack.push(Slot::I32(pointer_arith(op, lhs, rhs)));
            Ok(())
        }
        Operator::Select => {
            pop(stack)?;
            let right = pop(stack)?;
            let left = pop(stack)?;
            stack.push(merge_slot(left, right));
            Ok(())
        }
        Operator::Call { function_index } => {
            let (params, results) = signature(module, *function_index)?;
            let mut args = Vec::with_capacity(params.len());
            for _ in 0..params.len() {
                args.push(pop(stack)?);
            }
            args.reverse();
            walk(module, *function_index, args, seen)?;
            for ty in results {
                stack.push(slot_of_type(*ty));
            }
            Ok(())
        }
        Operator::Block { blockty } | Operator::Loop { blockty } => {
            push_ctrl(ctrls, stack, *blockty, &module.types)?;
            Ok(())
        }
        Operator::If { blockty } => {
            pop(stack)?;
            push_ctrl(ctrls, stack, *blockty, &module.types)?;
            Ok(())
        }
        Operator::Else => {
            let frame = ctrls.last().ok_or("guest-chacha else")?;
            stack.truncate(frame.height - frame.params.len());
            stack.extend(frame.params.iter().copied());
            *unreachable = false;
            Ok(())
        }
        Operator::End => {
            let frame = ctrls.pop().ok_or("guest-chacha end")?;
            if *unreachable {
                stack.truncate(frame.height - frame.params.len());
                stack.extend(frame.results.iter().copied());
                *unreachable = false;
            } else {
                let mut results = Vec::with_capacity(frame.results.len());
                for _ in 0..frame.results.len() {
                    results.push(pop(stack)?);
                }
                results.reverse();
                stack.truncate(frame.height - frame.params.len());
                stack.extend(results);
            }
            Ok(())
        }
        Operator::Br { .. } => {
            *unreachable = true;
            Ok(())
        }
        Operator::BrIf { .. } => {
            pop(stack)?;
            Ok(())
        }
        Operator::MemoryFill { mem } => {
            if *mem != 0 {
                return Err("guest-chacha memory.fill must use memory 0".to_string());
            }
            pop(stack)?;
            pop(stack)?;
            let dest = pop(stack)?;
            allow_bulk("memory.fill", dest)?;
            Ok(())
        }
        Operator::MemoryCopy { dst_mem, src_mem } => {
            if *dst_mem != 0 || *src_mem != 0 {
                return Err("guest-chacha memory.copy must use memory 0".to_string());
            }
            pop(stack)?;
            let src = pop(stack)?;
            let dest = pop(stack)?;
            allow_bulk("memory.copy", dest)?;
            allow_bulk("memory.copy", src)?;
            Ok(())
        }
        other if is_load(other) => {
            let memarg = memarg(other)?;
            let addr = pop(stack)?;
            allow_access(addr, memarg.offset)?;
            stack.push(if is_i64_mem(other) {
                Slot::I64
            } else {
                Slot::I32(V::Int)
            });
            Ok(())
        }
        other if is_store(other) => {
            let memarg = memarg(other)?;
            pop(stack)?;
            let addr = pop(stack)?;
            allow_access(addr, memarg.offset)?;
            Ok(())
        }
        other => integer_op(other, stack),
    }
}

fn push_ctrl(
    ctrls: &mut Vec<Ctrl>,
    stack: &[Slot],
    ty: BlockType,
    types: &[(Vec<ValType>, Vec<ValType>)],
) -> Result<(), String> {
    let (params, results) = match ty {
        BlockType::Empty => (0, Vec::new()),
        BlockType::Type(val) => (0, vec![slot_of_type(val)]),
        BlockType::FuncType(index) => {
            let (params, results) = types.get(index as usize).ok_or("guest-chacha block type")?;
            (params.len(), results.iter().copied().map(slot_of_type).collect())
        }
    };
    if stack.len() < params {
        return Err("guest-chacha stack".to_string());
    }
    ctrls.push(Ctrl {
        height: stack.len(),
        params: stack[stack.len() - params..].to_vec(),
        results,
    });
    Ok(())
}

fn allow_access(addr: Slot, offset: u64) -> Result<bool, String> {
    let Slot::I32(value) = addr else {
        return Err("guest-chacha memory address must be i32".to_string());
    };
    if value == V::Zero && (POOL..POOL + POOL_LEN).contains(&offset) {
        return Ok(true);
    }
    if offset >= POOL {
        return Err(format!(
            "guest-chacha memory offset {offset} is outside the constant pool"
        ));
    }
    if matches!(value, V::Sp | V::Seed | V::Out) {
        return Ok(false);
    }
    if offset == 0 && pool_address(value) {
        return Err(
            "guest-chacha constant-pool address must be i32.const 0 plus an offset, not a computed address".to_string(),
        );
    }
    Err("guest-chacha address must be the stack pointer, the seed, or the output".to_string())
}

fn pool_address(value: V) -> bool {
    match value {
        V::Const(value) => (POOL..POOL + POOL_LEN).contains(&(value as u64)),
        V::Int | V::Unknown => true,
        V::Sp | V::Seed | V::Out | V::Zero => false,
    }
}

fn allow_bulk(kind: &str, addr: Slot) -> Result<(), String> {
    if matches!(addr, Slot::I32(V::Sp | V::Out)) {
        return Ok(());
    }
    Err(format!(
        "guest-chacha {kind} address must be the stack pointer or the output"
    ))
}

fn pointer_arith(op: &Operator<'_>, lhs: V, rhs: V) -> V {
    let int = |value| matches!(value, V::Int | V::Zero | V::Const(_));
    let folded = match (op, lhs, rhs) {
        (Operator::I32Add, V::Const(lhs), V::Const(rhs)) => Some(V::Const(lhs.wrapping_add(rhs))),
        (Operator::I32Add, V::Const(lhs), V::Zero) => Some(V::Const(lhs)),
        (Operator::I32Add, V::Zero, V::Const(rhs)) => Some(V::Const(rhs)),
        (Operator::I32Sub, V::Const(lhs), V::Const(rhs)) => Some(V::Const(lhs.wrapping_sub(rhs))),
        (Operator::I32Sub, V::Const(lhs), V::Zero) => Some(V::Const(lhs)),
        _ => None,
    };
    if let Some(value) = folded {
        return value;
    }
    match op {
        Operator::I32Add | Operator::I32Sub => match (lhs, rhs) {
            (V::Sp, value) if int(value) => V::Sp,
            (V::Seed, value) if int(value) => V::Seed,
            (V::Out, value) if int(value) => V::Out,
            (value, V::Sp) if int(value) && matches!(op, Operator::I32Add) => V::Sp,
            (value, V::Seed) if int(value) && matches!(op, Operator::I32Add) => V::Seed,
            (value, V::Out) if int(value) && matches!(op, Operator::I32Add) => V::Out,
            (V::Zero, V::Zero) => V::Zero,
            (lhs, rhs) if int(lhs) && int(rhs) => V::Int,
            _ => V::Unknown,
        },
        Operator::I32And | Operator::I32Or => match (lhs, rhs) {
            (V::Sp, value) | (value, V::Sp) if int(value) => V::Sp,
            (V::Out, value) | (value, V::Out) if int(value) => V::Out,
            (V::Seed, value) | (value, V::Seed) if int(value) => V::Seed,
            (lhs, rhs) if int(lhs) && int(rhs) => V::Int,
            _ => V::Unknown,
        },
        _ => V::Unknown,
    }
}

fn integer_op(op: &Operator<'_>, stack: &mut Vec<Slot>) -> Result<(), String> {
    let (pop_n, push_i64, push_n) = match op {
        Operator::I32Eqz
        | Operator::I32Clz
        | Operator::I32Ctz
        | Operator::I32Popcnt
        | Operator::I32Eq
        | Operator::I32Ne
        | Operator::I32LtS
        | Operator::I32LtU
        | Operator::I32GtS
        | Operator::I32GtU
        | Operator::I32LeS
        | Operator::I32LeU
        | Operator::I32GeS
        | Operator::I32GeU
        | Operator::I64Eqz
        | Operator::I64Clz
        | Operator::I64Ctz
        | Operator::I64Popcnt => (
            if matches!(
                op,
                Operator::I32Eqz
                    | Operator::I32Clz
                    | Operator::I32Ctz
                    | Operator::I32Popcnt
                    | Operator::I64Eqz
                    | Operator::I64Clz
                    | Operator::I64Ctz
                    | Operator::I64Popcnt
            ) {
                1
            } else {
                2
            },
            false,
            1,
        ),
        Operator::I64Eq
        | Operator::I64Ne
        | Operator::I64LtS
        | Operator::I64LtU
        | Operator::I64GtS
        | Operator::I64GtU
        | Operator::I64LeS
        | Operator::I64LeU
        | Operator::I64GeS
        | Operator::I64GeU => (2, false, 1),
        Operator::I32Mul
        | Operator::I32Xor
        | Operator::I32Shl
        | Operator::I32ShrS
        | Operator::I32ShrU
        | Operator::I32Rotl
        | Operator::I32Rotr => (2, false, 1),
        Operator::I64Add
        | Operator::I64Sub
        | Operator::I64Mul
        | Operator::I64And
        | Operator::I64Or
        | Operator::I64Xor
        | Operator::I64Shl
        | Operator::I64ShrS
        | Operator::I64ShrU
        | Operator::I64Rotl
        | Operator::I64Rotr => (2, true, 1),
        Operator::I32WrapI64 => (1, false, 1),
        Operator::I64ExtendI32S
        | Operator::I64ExtendI32U
        | Operator::I64Extend32S
        | Operator::I64Extend16S
        | Operator::I64Extend8S => (1, true, 1),
        other => return Err(format!("guest-chacha has an unexpected instruction {other:?}")),
    };
    for _ in 0..pop_n {
        pop(stack)?;
    }
    for _ in 0..push_n {
        stack.push(if push_i64 { Slot::I64 } else { Slot::I32(V::Int) });
    }
    Ok(())
}

fn is_load(op: &Operator<'_>) -> bool {
    matches!(
        op,
        Operator::I32Load { .. }
            | Operator::I64Load { .. }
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
    )
}

fn is_store(op: &Operator<'_>) -> bool {
    matches!(
        op,
        Operator::I32Store { .. }
            | Operator::I64Store { .. }
            | Operator::I32Store8 { .. }
            | Operator::I32Store16 { .. }
            | Operator::I64Store8 { .. }
            | Operator::I64Store16 { .. }
            | Operator::I64Store32 { .. }
    )
}

fn is_i64_mem(op: &Operator<'_>) -> bool {
    matches!(
        op,
        Operator::I64Load { .. }
            | Operator::I64Load8S { .. }
            | Operator::I64Load8U { .. }
            | Operator::I64Load16S { .. }
            | Operator::I64Load16U { .. }
            | Operator::I64Load32S { .. }
            | Operator::I64Load32U { .. }
    )
}

fn memarg<'a>(op: &'a Operator<'a>) -> Result<&'a MemArg, String> {
    match op {
        Operator::I32Load { memarg }
        | Operator::I64Load { memarg }
        | Operator::I32Load8S { memarg }
        | Operator::I32Load8U { memarg }
        | Operator::I32Load16S { memarg }
        | Operator::I32Load16U { memarg }
        | Operator::I64Load8S { memarg }
        | Operator::I64Load8U { memarg }
        | Operator::I64Load16S { memarg }
        | Operator::I64Load16U { memarg }
        | Operator::I64Load32S { memarg }
        | Operator::I64Load32U { memarg }
        | Operator::I32Store { memarg }
        | Operator::I64Store { memarg }
        | Operator::I32Store8 { memarg }
        | Operator::I32Store16 { memarg }
        | Operator::I64Store8 { memarg }
        | Operator::I64Store16 { memarg }
        | Operator::I64Store32 { memarg } => Ok(memarg),
        _ => Err("guest-chacha memory immediate".to_string()),
    }
}

fn slot_of_type(ty: ValType) -> Slot {
    match ty {
        ValType::I32 => Slot::I32(V::Int),
        ValType::I64 => Slot::I64,
        _ => Slot::Other,
    }
}

fn merge_slot(left: Slot, right: Slot) -> Slot {
    match (left, right) {
        (Slot::I32(a), Slot::I32(b)) if a == b => Slot::I32(a),
        (Slot::I32(_), Slot::I32(_)) => Slot::I32(V::Unknown),
        (Slot::I64, Slot::I64) => Slot::I64,
        _ => Slot::Other,
    }
}

fn pop(stack: &mut Vec<Slot>) -> Result<Slot, String> {
    stack.pop().ok_or_else(|| "guest-chacha stack".to_string())
}

fn pop_i32(stack: &mut Vec<Slot>) -> Result<V, String> {
    match pop(stack)? {
        Slot::I32(value) => Ok(value),
        _ => Err("guest-chacha stack".to_string()),
    }
}
