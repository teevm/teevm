//! Layout contract for the `chacha20` crate's wasm32 build.
//!
//! `chacha_link` relocates the stack pointer and the constant pool onto a guard
//! page. These checks reject a build whose addressing no longer matches that move.

use wasmparser::{BlockType, DataKind, Global, Imports, MemArg, Operator, Parser, Payload, ValType};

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
                for group in section {
                    let Imports::Single(_, _) =
                        group.map_err(|err| format!("guest-chacha import is invalid: {err}"))?
                    else {
                        return Err("guest-chacha must not use compact imports".to_string());
                    };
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
    /// Integer whose set bits are contained in this mask.
    Masked(u32),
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
            kind: Kind::Func,
            base: 0,
            params: Vec::new(),
            results: signature(module, func)?.1.iter().copied().map(slot_of_type).collect(),
            entry_locals: Vec::new(),
            branch_locals: None,
            branch_results: None,
            then_locals: None,
            saw_else: false,
            unreachable: false,
            dead: false,
        }],
    };
    let ops = body
        .get_operators_reader()
        .map_err(|err| format!("guest-chacha function is invalid: {err}"))?
        .into_iter()
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("guest-chacha instruction is invalid: {err}"))?;
    exec(module, &mut code, &ops, seen, 0, ops.len())?;
    Ok(())
}

fn exec(
    module: &Module<'_>,
    code: &mut Code,
    ops: &[Operator<'_>],
    seen: &mut [Option<Vec<Slot>>],
    start: usize,
    end: usize,
) -> Result<(), String> {
    let mut ip = start;
    while ip < end {
        ip = exec_one(module, code, ops, seen, ip, end)?;
    }
    Ok(())
}

fn exec_one(
    module: &Module<'_>,
    code: &mut Code,
    ops: &[Operator<'_>],
    seen: &mut [Option<Vec<Slot>>],
    ip: usize,
    end: usize,
) -> Result<usize, String> {
    if let Operator::Loop { blockty } = ops[ip]
        && !code.unreachable()
    {
        let loop_end = match_end(ops, ip)?;
        if loop_end >= end {
            return Err("guest-chacha end".to_string());
        }
        fix_loop(module, code, ops, seen, ip, loop_end, blockty)?;
        return Ok(loop_end + 1);
    }
    step(module, code, &ops[ip], seen)?;
    Ok(ip + 1)
}

fn match_end(ops: &[Operator<'_>], start: usize) -> Result<usize, String> {
    let mut depth = 0i32;
    for (ip, op) in ops.iter().enumerate().skip(start + 1) {
        match op {
            Operator::Block { .. } | Operator::Loop { .. } | Operator::If { .. } => depth += 1,
            Operator::End => {
                if depth == 0 {
                    return Ok(ip);
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    Err("guest-chacha end".to_string())
}

/// Re-evaluates the loop until back-edges no longer widen local classes.
/// A local written on a later iteration is unknown at the header, so a load
/// there cannot keep a class that only the entry edge established.
fn fix_loop(
    module: &Module<'_>,
    code: &mut Code,
    ops: &[Operator<'_>],
    seen: &mut [Option<Vec<Slot>>],
    start: usize,
    end: usize,
    ty: BlockType,
) -> Result<(), String> {
    push_frame(code, ty, &module.types, Kind::Loop)?;
    let frame = code.ctrls.len() - 1;
    let entry_locals = code.locals.clone();
    let entry_stack = code.stack.clone();
    let mut header = entry_locals;
    let fuel = code.locals.len().saturating_mul(64).max(4);
    for _ in 0..fuel {
        code.locals.clone_from(&header);
        code.stack.clone_from(&entry_stack);
        code.ctrls[frame].unreachable = false;
        code.ctrls[frame].branch_locals = None;
        exec(module, code, ops, seen, start + 1, end)?;
        if code.ctrls.len() != frame + 1 {
            return Err("guest-chacha end".to_string());
        }
        let next = match code.ctrls[frame].branch_locals.clone() {
            Some(back) => join_locals(&header, &back),
            None => header.clone(),
        };
        if next == header {
            return close_frame(code);
        }
        header = next;
    }
    Err("guest-chacha loop did not converge".to_string())
}

struct Code {
    locals: Vec<Slot>,
    stack: Vec<Slot>,
    ctrls: Vec<Ctrl>,
}

struct Ctrl {
    kind: Kind,
    /// Stack length below this frame's parameters.
    base: usize,
    params: Vec<Slot>,
    results: Vec<Slot>,
    entry_locals: Vec<Slot>,
    branch_locals: Option<Vec<Slot>>,
    branch_results: Option<Vec<Slot>>,
    then_locals: Option<Vec<Slot>>,
    saw_else: bool,
    unreachable: bool,
    /// Pushed while the enclosing frame was already unreachable.
    dead: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Func,
    Block,
    Loop,
    If,
}

impl Code {
    fn unreachable(&self) -> bool {
        self.ctrls.last().is_some_and(|frame| frame.unreachable)
    }

    fn set_unreachable(&mut self) {
        if let Some(frame) = self.ctrls.last_mut() {
            frame.unreachable = true;
        }
    }
}

fn step(module: &Module<'_>, code: &mut Code, op: &Operator<'_>, seen: &mut [Option<Vec<Slot>>]) -> Result<(), String> {
    if code.unreachable()
        && !matches!(
            op,
            Operator::Block { .. } | Operator::Loop { .. } | Operator::If { .. } | Operator::Else | Operator::End
        )
    {
        return Ok(());
    }
    match op {
        Operator::Nop | Operator::DataDrop { .. } => Ok(()),
        Operator::Unreachable => {
            code.set_unreachable();
            Ok(())
        }
        Operator::Return => {
            let results = code.ctrls.first().map(|frame| frame.results.len()).unwrap_or(0);
            for _ in 0..results {
                pop(&mut code.stack)?;
            }
            code.set_unreachable();
            Ok(())
        }
        Operator::Drop => {
            pop(&mut code.stack)?;
            Ok(())
        }
        Operator::LocalGet { local_index } => {
            let value = *code.locals.get(*local_index as usize).ok_or("guest-chacha local")?;
            code.stack.push(value);
            Ok(())
        }
        Operator::LocalSet { local_index } => {
            let value = pop(&mut code.stack)?;
            *code.locals.get_mut(*local_index as usize).ok_or("guest-chacha local")? = value;
            Ok(())
        }
        Operator::LocalTee { local_index } => {
            let value = *code.stack.last().ok_or("guest-chacha stack")?;
            *code.locals.get_mut(*local_index as usize).ok_or("guest-chacha local")? = value;
            Ok(())
        }
        Operator::GlobalGet { global_index } => {
            if *global_index != 0 {
                return Err(format!("guest-chacha reads global {global_index}"));
            }
            code.stack.push(Slot::I32(V::Sp));
            Ok(())
        }
        Operator::GlobalSet { global_index } => {
            if *global_index != 0 {
                return Err(format!("guest-chacha writes global {global_index}"));
            }
            let value = pop(&mut code.stack)?;
            if !matches!(value, Slot::I32(V::Sp)) {
                return Err("guest-chacha stack pointer is not restored from the stack pointer".to_string());
            }
            Ok(())
        }
        Operator::I32Const { value } => {
            code.stack.push(Slot::I32(const_v(*value)));
            Ok(())
        }
        Operator::I64Const { .. } => {
            code.stack.push(Slot::I64);
            Ok(())
        }
        Operator::I32Add | Operator::I32Sub | Operator::I32And | Operator::I32Or => {
            let rhs = pop_i32(&mut code.stack)?;
            let lhs = pop_i32(&mut code.stack)?;
            code.stack.push(Slot::I32(pointer_arith(op, lhs, rhs)));
            Ok(())
        }
        Operator::Select => {
            pop(&mut code.stack)?;
            let right = pop(&mut code.stack)?;
            let left = pop(&mut code.stack)?;
            code.stack.push(join_slot(left, right));
            Ok(())
        }
        Operator::Call { function_index } => {
            let (params, results) = signature(module, *function_index)?;
            let mut args = Vec::with_capacity(params.len());
            for _ in 0..params.len() {
                args.push(pop(&mut code.stack)?);
            }
            args.reverse();
            walk(module, *function_index, args, seen)?;
            for ty in results {
                code.stack.push(slot_of_type(*ty));
            }
            Ok(())
        }
        Operator::Block { blockty } => push_frame(code, *blockty, &module.types, Kind::Block),
        Operator::Loop { blockty } => push_frame(code, *blockty, &module.types, Kind::Loop),
        Operator::If { blockty } => {
            if !code.unreachable() {
                pop(&mut code.stack)?;
            }
            push_frame(code, *blockty, &module.types, Kind::If)
        }
        Operator::Else => close_else(code),
        Operator::End => close_frame(code),
        Operator::Br { relative_depth } => {
            note_branch(code, *relative_depth)?;
            code.set_unreachable();
            Ok(())
        }
        Operator::BrIf { relative_depth } => {
            pop(&mut code.stack)?;
            note_branch(code, *relative_depth)?;
            Ok(())
        }
        Operator::BrTable { targets } => {
            let mut labels = targets
                .targets()
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| format!("guest-chacha br_table: {err}"))?;
            labels.push(targets.default());
            let depth = *labels.first().ok_or("guest-chacha br_table")?;
            let values = take_label(code, depth)?;
            let locals = code.locals.clone();
            for depth in labels {
                record_branch(code, depth, &locals, &values)?;
            }
            code.set_unreachable();
            Ok(())
        }
        Operator::MemoryFill { mem } => {
            if *mem != 0 {
                return Err("guest-chacha memory.fill must use memory 0".to_string());
            }
            pop(&mut code.stack)?;
            pop(&mut code.stack)?;
            let dest = pop(&mut code.stack)?;
            allow_bulk("memory.fill", dest)?;
            Ok(())
        }
        Operator::MemoryCopy { dst_mem, src_mem } => {
            if *dst_mem != 0 || *src_mem != 0 {
                return Err("guest-chacha memory.copy must use memory 0".to_string());
            }
            pop(&mut code.stack)?;
            let src = pop(&mut code.stack)?;
            let dest = pop(&mut code.stack)?;
            allow_bulk("memory.copy", dest)?;
            allow_bulk("memory.copy", src)?;
            Ok(())
        }
        other if is_load(other) => {
            let memarg = memarg(other)?;
            let addr = pop(&mut code.stack)?;
            allow_access(addr, memarg.offset, access_width(other)?, false)?;
            code.stack.push(if is_i64_mem(other) {
                Slot::I64
            } else {
                Slot::I32(V::Int)
            });
            Ok(())
        }
        other if is_store(other) => {
            let memarg = memarg(other)?;
            pop(&mut code.stack)?;
            let addr = pop(&mut code.stack)?;
            allow_access(addr, memarg.offset, access_width(other)?, true)?;
            Ok(())
        }
        other => integer_op(other, &mut code.stack),
    }
}

fn forget_pointer(slot: Slot) -> Slot {
    match slot {
        Slot::I32(_) => Slot::I32(V::Unknown),
        other => other,
    }
}

fn push_frame(
    code: &mut Code,
    ty: BlockType,
    types: &[(Vec<ValType>, Vec<ValType>)],
    kind: Kind,
) -> Result<(), String> {
    let (param_types, results) = block_parts(ty, types)?;
    let dead = code.unreachable();
    let params = if dead {
        param_types
    } else if code.stack.len() < param_types.len() {
        return Err("guest-chacha stack".to_string());
    } else {
        let start = code.stack.len() - param_types.len();
        if kind == Kind::Loop {
            for slot in &mut code.stack[start..] {
                *slot = forget_pointer(*slot);
            }
        }
        code.stack[start..].to_vec()
    };
    let base = code.stack.len() - if dead { 0 } else { params.len() };
    code.ctrls.push(Ctrl {
        kind,
        base,
        params,
        results,
        entry_locals: code.locals.clone(),
        branch_locals: None,
        branch_results: None,
        then_locals: None,
        saw_else: false,
        unreachable: dead,
        dead,
    });
    Ok(())
}

fn block_parts(ty: BlockType, types: &[(Vec<ValType>, Vec<ValType>)]) -> Result<(Vec<Slot>, Vec<Slot>), String> {
    match ty {
        BlockType::Empty => Ok((Vec::new(), Vec::new())),
        BlockType::Type(val) => Ok((Vec::new(), vec![slot_of_type(val)])),
        BlockType::FuncType(index) => {
            let (params, results) = types.get(index as usize).ok_or("guest-chacha block type")?;
            Ok((
                params.iter().copied().map(slot_of_type).collect(),
                results.iter().copied().map(slot_of_type).collect(),
            ))
        }
    }
}

fn close_else(code: &mut Code) -> Result<(), String> {
    let (dead, base, params, entry, then_reaches) = {
        let frame = code.ctrls.last().ok_or("guest-chacha else")?;
        if frame.kind != Kind::If {
            return Err("guest-chacha else".to_string());
        }
        (
            frame.dead,
            frame.base,
            frame.params.clone(),
            frame.entry_locals.clone(),
            !frame.unreachable,
        )
    };
    if dead {
        let frame = code.ctrls.last_mut().expect("if");
        frame.saw_else = true;
        frame.unreachable = true;
        return Ok(());
    }
    let then_locals = then_reaches.then(|| code.locals.clone());
    {
        let frame = code.ctrls.last_mut().expect("if");
        frame.then_locals = then_locals;
        frame.saw_else = true;
        frame.unreachable = false;
    }
    code.locals = entry;
    code.stack.truncate(base);
    code.stack.extend(params);
    Ok(())
}

fn close_frame(code: &mut Code) -> Result<(), String> {
    let frame = code.ctrls.pop().ok_or("guest-chacha end")?;
    let base = frame.base;
    if frame.dead {
        code.stack.truncate(base);
        code.stack.extend(frame.results);
        return Ok(());
    }
    let fall_through = !frame.unreachable;
    let (locals, reaches, results) = match frame.kind {
        Kind::If => finish_if(code, frame, fall_through)?,
        Kind::Loop => finish_loop(code, frame, fall_through)?,
        Kind::Block | Kind::Func => finish_block(code, frame, fall_through)?,
    };
    if reaches {
        code.locals = locals;
    }
    code.stack.truncate(base);
    code.stack.extend(results);
    if !reaches && let Some(parent) = code.ctrls.last_mut() {
        parent.unreachable = true;
    }
    Ok(())
}

fn finish_block(code: &mut Code, frame: Ctrl, fall_through: bool) -> Result<(Vec<Slot>, bool, Vec<Slot>), String> {
    let mut locals = frame.branch_locals;
    let mut results = frame.branch_results;
    if fall_through {
        locals = Some(join_opt(locals, code.locals.clone()));
        results = Some(join_opt(results, pop_results(code, frame.results.len())?));
    }
    let reaches = locals.is_some();
    let locals = locals.unwrap_or_else(|| code.locals.clone());
    let results = results.unwrap_or(frame.results);
    Ok((locals, reaches, results))
}

fn finish_loop(code: &mut Code, frame: Ctrl, fall_through: bool) -> Result<(Vec<Slot>, bool, Vec<Slot>), String> {
    if fall_through {
        let results = pop_results(code, frame.results.len())?;
        Ok((code.locals.clone(), true, results))
    } else {
        Ok((code.locals.clone(), false, frame.results))
    }
}

fn finish_if(code: &mut Code, frame: Ctrl, fall_through: bool) -> Result<(Vec<Slot>, bool, Vec<Slot>), String> {
    let mut locals = frame.branch_locals;
    if frame.saw_else {
        if let Some(then_locals) = frame.then_locals {
            locals = Some(join_opt(locals, then_locals));
        }
        if fall_through {
            locals = Some(join_opt(locals, code.locals.clone()));
        }
    } else {
        locals = Some(join_opt(locals, frame.entry_locals));
        if fall_through {
            locals = Some(join_opt(locals, code.locals.clone()));
        }
    }
    let results = if fall_through {
        join_opt(frame.branch_results, pop_results(code, frame.results.len())?)
    } else {
        frame.branch_results.unwrap_or(frame.results)
    };
    let reaches = locals.is_some();
    let locals = locals.unwrap_or_else(|| code.locals.clone());
    Ok((locals, reaches, results))
}

fn pop_results(code: &mut Code, count: usize) -> Result<Vec<Slot>, String> {
    let mut results = Vec::with_capacity(count);
    for _ in 0..count {
        results.push(pop(&mut code.stack)?);
    }
    results.reverse();
    Ok(results)
}

fn note_branch(code: &mut Code, depth: u32) -> Result<(), String> {
    let values = take_label(code, depth)?;
    let locals = code.locals.clone();
    record_branch(code, depth, &locals, &values)
}

fn take_label(code: &mut Code, depth: u32) -> Result<Vec<Slot>, String> {
    let count = label_len(code, depth)?;
    pop_results(code, count)
}

fn record_branch(code: &mut Code, depth: u32, locals: &[Slot], values: &[Slot]) -> Result<(), String> {
    let index = frame_index(code, depth)?;
    let frame = &mut code.ctrls[index];
    if frame.dead {
        return Ok(());
    }
    if frame.kind == Kind::Loop {
        frame.branch_locals = Some(join_opt(frame.branch_locals.take(), locals.to_vec()));
        return Ok(());
    }
    frame.branch_locals = Some(join_opt(frame.branch_locals.take(), locals.to_vec()));
    if !values.is_empty() {
        frame.branch_results = Some(join_opt(frame.branch_results.take(), values.to_vec()));
    }
    Ok(())
}

fn label_len(code: &Code, depth: u32) -> Result<usize, String> {
    let frame = &code.ctrls[frame_index(code, depth)?];
    Ok(match frame.kind {
        Kind::Loop => frame.params.len(),
        Kind::Func | Kind::Block | Kind::If => frame.results.len(),
    })
}

fn frame_index(code: &Code, depth: u32) -> Result<usize, String> {
    let depth = depth as usize;
    if depth >= code.ctrls.len() {
        return Err("guest-chacha branch".to_string());
    }
    Ok(code.ctrls.len() - 1 - depth)
}

fn allow_access(addr: Slot, offset: u64, width: u64, store: bool) -> Result<(), String> {
    let Slot::I32(value) = addr else {
        return Err("guest-chacha memory address must be i32".to_string());
    };
    let end = offset.saturating_add(width);
    let pool_end = POOL + POOL_LEN;
    if value == V::Zero && offset >= POOL && end <= pool_end {
        if store {
            return Err("guest-chacha must not store into the constant pool".to_string());
        }
        return Ok(());
    }
    if offset >= POOL || (value == V::Zero && offset < pool_end && end > POOL) {
        return Err(format!(
            "guest-chacha memory offset {offset} is outside the constant pool"
        ));
    }
    if matches!(value, V::Sp | V::Seed | V::Out) {
        return Ok(());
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
        V::Int | V::Unknown | V::Masked(_) => true,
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
    if let Some(value) = fold_const(op, lhs, rhs) {
        return value;
    }
    match op {
        Operator::I32Add | Operator::I32Sub => add_sub(op, lhs, rhs),
        Operator::I32And => and_values(lhs, rhs),
        Operator::I32Or => or_values(lhs, rhs),
        _ => V::Unknown,
    }
}

fn fold_const(op: &Operator<'_>, lhs: V, rhs: V) -> Option<V> {
    let (lhs, rhs) = (exact(lhs)?, exact(rhs)?);
    let value = match op {
        Operator::I32Add => lhs.wrapping_add(rhs),
        Operator::I32Sub => lhs.wrapping_sub(rhs),
        Operator::I32And => lhs & rhs,
        Operator::I32Or => lhs | rhs,
        _ => return None,
    };
    Some(const_v(value))
}

fn add_sub(op: &Operator<'_>, lhs: V, rhs: V) -> V {
    match (lhs, rhs) {
        (V::Sp, value) if int_value(value) => V::Sp,
        (V::Seed, value) if int_value(value) => V::Seed,
        (V::Out, value) if int_value(value) => V::Out,
        (value, V::Sp) if int_value(value) && matches!(op, Operator::I32Add) => V::Sp,
        (value, V::Seed) if int_value(value) && matches!(op, Operator::I32Add) => V::Seed,
        (value, V::Out) if int_value(value) && matches!(op, Operator::I32Add) => V::Out,
        (lhs, rhs) if int_value(lhs) && int_value(rhs) => V::Int,
        _ => V::Unknown,
    }
}

/// `and` with zero yields address 0. `or` keeps a pointer only when the other
/// operand's bits fit in the low two, the alignment residue this build folds
/// into a stack address. Any wider bitwise mix drops the pointer class.
fn and_values(lhs: V, rhs: V) -> V {
    if let Some(value) = pointer_bitwise(lhs, rhs, false) {
        return value;
    }
    match (lhs, rhs) {
        (V::Unknown, _) | (_, V::Unknown) => V::Unknown,
        (V::Int, other) | (other, V::Int) => bits_of(other).map(masked).unwrap_or(V::Int),
        _ => match (bits_of(lhs), bits_of(rhs)) {
            (Some(lhs), Some(rhs)) => masked(lhs & rhs),
            _ => V::Unknown,
        },
    }
}

fn or_values(lhs: V, rhs: V) -> V {
    if let Some(value) = pointer_bitwise(lhs, rhs, true) {
        return value;
    }
    match (lhs, rhs) {
        (V::Unknown, _) | (_, V::Unknown) => V::Unknown,
        (V::Int, _) | (_, V::Int) => V::Int,
        _ => match (bits_of(lhs), bits_of(rhs)) {
            (Some(lhs), Some(rhs)) => masked(lhs | rhs),
            _ => V::Unknown,
        },
    }
}

fn pointer_bitwise(lhs: V, rhs: V, or: bool) -> Option<V> {
    let (pointer, other) = match (lhs, rhs) {
        (value @ (V::Sp | V::Seed | V::Out), other) | (other, value @ (V::Sp | V::Seed | V::Out)) => (value, other),
        _ => return None,
    };
    Some(if or {
        match bits_of(other) {
            Some(bits) if bits & !0b11 == 0 => pointer,
            _ => V::Unknown,
        }
    } else {
        match bits_of(other) {
            Some(u32::MAX) => pointer,
            Some(0) => V::Zero,
            _ => V::Unknown,
        }
    })
}

fn int_value(value: V) -> bool {
    matches!(value, V::Int | V::Zero | V::Const(_) | V::Masked(_))
}

fn exact(value: V) -> Option<i32> {
    match value {
        V::Zero => Some(0),
        V::Const(value) => Some(value),
        V::Masked(_) | V::Int | V::Unknown | V::Sp | V::Seed | V::Out => None,
    }
}

fn bits_of(value: V) -> Option<u32> {
    match value {
        V::Zero => Some(0),
        V::Const(value) => Some(value as u32),
        V::Masked(mask) => Some(mask),
        V::Int | V::Unknown | V::Sp | V::Seed | V::Out => None,
    }
}

fn const_v(value: i32) -> V {
    if value == 0 { V::Zero } else { V::Const(value) }
}

fn masked(mask: u32) -> V {
    if mask == 0 { V::Zero } else { V::Masked(mask) }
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
        | Operator::I64Store32 { memarg } => {
            if memarg.target != wasmparser::MemArgTarget::Memory(0) || memarg.ordering.is_some() {
                return Err("guest-chacha must use memory 0".to_string());
            }
            Ok(memarg)
        }
        _ => Err("guest-chacha memory immediate".to_string()),
    }
}

fn access_width(op: &Operator<'_>) -> Result<u64, String> {
    let width = match op {
        Operator::I32Load8S { .. }
        | Operator::I32Load8U { .. }
        | Operator::I64Load8S { .. }
        | Operator::I64Load8U { .. }
        | Operator::I32Store8 { .. }
        | Operator::I64Store8 { .. } => 1,
        Operator::I32Load16S { .. }
        | Operator::I32Load16U { .. }
        | Operator::I64Load16S { .. }
        | Operator::I64Load16U { .. }
        | Operator::I32Store16 { .. }
        | Operator::I64Store16 { .. } => 2,
        Operator::I32Load { .. }
        | Operator::I64Load32S { .. }
        | Operator::I64Load32U { .. }
        | Operator::I32Store { .. }
        | Operator::I64Store32 { .. } => 4,
        Operator::I64Load { .. } | Operator::I64Store { .. } => 8,
        _ => return Err("guest-chacha memory immediate".to_string()),
    };
    Ok(width)
}

fn slot_of_type(ty: ValType) -> Slot {
    match ty {
        ValType::I32 => Slot::I32(V::Int),
        ValType::I64 => Slot::I64,
        _ => Slot::Other,
    }
}

fn join_slot(left: Slot, right: Slot) -> Slot {
    match (left, right) {
        (Slot::I32(left), Slot::I32(right)) => Slot::I32(join_v(left, right)),
        (Slot::I64, Slot::I64) => Slot::I64,
        _ => Slot::Other,
    }
}

fn join_locals(left: &[Slot], right: &[Slot]) -> Vec<Slot> {
    left.iter()
        .zip(right)
        .map(|(left, right)| join_slot(*left, *right))
        .collect()
}

fn join_opt(left: Option<Vec<Slot>>, right: Vec<Slot>) -> Vec<Slot> {
    match left {
        Some(left) => join_locals(&left, &right),
        None => right,
    }
}

fn join_v(left: V, right: V) -> V {
    if left == right {
        return left;
    }
    match (left, right) {
        (V::Unknown, _) | (_, V::Unknown) | (V::Sp | V::Seed | V::Out, _) | (_, V::Sp | V::Seed | V::Out) => V::Unknown,
        (V::Int, _) | (_, V::Int) => V::Int,
        (V::Zero, V::Const(value)) | (V::Const(value), V::Zero) => masked(value as u32),
        (V::Zero, V::Masked(mask)) | (V::Masked(mask), V::Zero) => V::Masked(mask),
        (V::Const(left), V::Const(right)) => masked((left as u32) | (right as u32)),
        (V::Const(value), V::Masked(mask)) | (V::Masked(mask), V::Const(value)) => masked(mask | (value as u32)),
        (V::Masked(left), V::Masked(right)) => masked(left | right),
        (V::Zero, V::Zero) => V::Zero,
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
