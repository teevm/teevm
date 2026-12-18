//! Turns a WASI command into a program canister Wasm module.

use std::borrow::Cow;
#[cfg(any(test, feature = "spike-measure"))]
use std::io::Write;

#[cfg(any(test, feature = "spike-measure"))]
use flate2::{Compression, GzBuilder};
use wasm_encoder::reencode::{self, Reencode};
use wasm_encoder::{
    CodeSection, ConstExpr, DataCountSection, DataSection, ElementSection, Elements, Encode, EntityType, ExportKind,
    ExportSection, Function, FunctionSection, GlobalSection, GlobalType, ImportSection, Instruction, MemArg,
    MemorySection, MemoryType, Module, RefType, TableSection, TableType, TypeSection, ValType,
};
use wasmparser::{
    DataKind, Element, ElementItems, ElementKind, Encoding, ExternalKind, FunctionBody, Operator, Parser, Payload,
    TypeRef, ValidPayload, Validator, WasmFeatures,
};

use super::shim::{self, ActiveData, ActiveElem, Funcs, Globals, Ic0, Layout, MutableGlobal};

const MAX_TABLES: usize = 4;
const MAX_TABLE_ENTRIES: u64 = 65_536;
const MAX_CODE_SECTION: u32 = 12 * 1024 * 1024;
const WASI: &str = "wasi_snapshot_preview1";

#[derive(Debug)]
pub(crate) struct ProgramImage {
    pub wasm: Vec<u8>,
    pub initial_pages: u32,
    /// First guest function index in the program canister, and the first shim index.
    pub guest_lo: u32,
    pub guest_hi: u32,
}

pub(crate) fn transform_guest(wasm: &[u8], principal: &[u8]) -> Result<ProgramImage, String> {
    transform(wasm, principal, false)
}

struct Guest<'a> {
    types: Vec<wasmparser::FuncType>,
    imports: Vec<(&'a str, u32)>,
    func_types: Vec<u32>,
    tables: Vec<wasmparser::TableType>,
    memory: wasmparser::MemoryType,
    globals: Vec<wasmparser::Global<'a>>,
    start: Option<u32>,
    entry: u32,
    elements: Vec<Element<'a>>,
    data: Vec<wasmparser::Data<'a>>,
    bodies: Vec<FunctionBody<'a>>,
}

struct Map {
    import_count: u32,
    import_names: Vec<String>,
    import_types: Vec<u32>,
    func_types: Vec<u32>,
    direct_call: bool,
    flag_globals: Vec<u32>,
    data_segments: u32,
    funcs: Funcs,
    /// Encoder result types, indexed like the guest type section.
    results: Vec<Vec<ValType>>,
    exited: u32,
    guest_pages: u32,
}

pub(super) fn transform(wasm: &[u8], principal: &[u8], export_memory: bool) -> Result<ProgramImage, String> {
    let guest = parse(wasm)?;
    validate_guest(&guest)?;
    let ic0 = Ic0::from_base();
    let defined = u32::try_from(guest.func_types.len()).map_err(|_| "too many functions".to_string())?;
    let import_count = u32::try_from(guest.imports.len()).map_err(|_| "too many imports".to_string())?;
    let funcs = Funcs::plan(ic0.count + defined);
    let global_base = u32::try_from(guest.globals.len()).map_err(|_| "too many globals".to_string())?;
    let globals = Globals::at(global_base);
    let flag_bits = guest.data.len() + guest.elements.len();
    let flag_words = flag_bits.div_ceil(64);
    if guest.globals.len() + usize::try_from(Globals::FIXED).unwrap_or(usize::MAX) + flag_words > 1000 {
        return Err("the guest needs more than 1,000 globals".to_string());
    }
    let flag_globals = (0..flag_words)
        .map(|index| global_base + Globals::FIXED + u32::try_from(index).unwrap_or(0))
        .collect::<Vec<_>>();
    let mut map = Map {
        import_count,
        import_names: guest.imports.iter().map(|(name, _)| (*name).to_string()).collect(),
        import_types: guest.imports.iter().map(|(_, ty)| *ty).collect(),
        func_types: guest.func_types.clone(),
        direct_call: false,
        flag_globals: flag_globals.clone(),
        data_segments: u32::try_from(guest.data.len()).unwrap_or(0),
        funcs,
        results: Vec::new(),
        exited: globals.exited,
        guest_pages: globals.guest_pages,
    };
    for ty in &guest.types {
        let mut converted = Vec::new();
        for result in ty.results() {
            converted.push(map.val_type(*result).map_err(show)?);
        }
        map.results.push(converted);
    }
    let (initial_pages, page_limit) = memory_shape(&guest.memory)?;
    let prepared = prepare_segments(&guest, &mut map)?;
    let in_set = reachability(&guest)?;
    let extras = block_types(&guest, &in_set, &mut map)?;
    let shim = shim::emit(&Layout {
        ic0,
        globals,
        funcs: map.funcs,
        initial_pages: i32::try_from(initial_pages).unwrap_or(i32::MAX),
        page_limit: i32::try_from(page_limit).unwrap_or(i32::MAX),
        principal: principal.to_vec(),
        start: guest.start.map(|index| map.map_func(index, true)).transpose()?,
        entry: map.map_func(guest.entry, true)?,
        active_data: prepared.active_data.clone(),
        active_elem: prepared.active_elem.clone(),
        flag_globals,
        mutable_globals: prepared.mutable.clone(),
        data_segments: map.data_segments,
    });
    let extra_base = u32::try_from(guest.types.len() + ic0.count as usize + shim.sigs.len())
        .map_err(|_| "too many types".to_string())?;
    let bodies = rewrite_bodies(&guest, &mut map, &in_set, &extras, extra_base)?;
    let image = assemble(&guest, &mut map, &shim, &extras, &bodies, &prepared, export_memory)?;
    validate_image(&image)?;
    check_code_section(&image)?;
    let image = ProgramImage {
        wasm: image,
        initial_pages: u32::try_from(initial_pages).unwrap_or(u32::MAX),
        guest_lo: ic0.count,
        guest_hi: ic0.count + defined,
    };
    if image.guest_hi < image.guest_lo {
        return Err("internal guest function range".to_string());
    }
    Ok(image)
}

struct Prepared {
    active_data: Vec<ActiveData>,
    active_elem: Vec<ActiveElem>,
    mutable: Vec<MutableGlobal>,
    elements: Vec<OwnedElem>,
    global_inits: Vec<Vec<u8>>,
}

struct OwnedElem {
    declared: bool,
    items: OwnedItems,
    /// Active segment: table index and offset expression. Absent means passive.
    active: Option<(u32, Vec<u8>)>,
}

enum OwnedItems {
    Functions(Vec<u32>),
    Expressions(Vec<ConstExpr>),
}

fn parse(wasm: &[u8]) -> Result<Guest<'_>, String> {
    let mut types = Vec::new();
    let mut imports = Vec::new();
    let mut func_types = Vec::new();
    let mut tables = Vec::new();
    let mut memory = None;
    let mut globals = Vec::new();
    let mut start = None;
    let mut entry = None;
    let mut elements = Vec::new();
    let mut data = Vec::new();
    let mut bodies = Vec::new();
    for payload in Parser::new(0).parse_all(wasm) {
        match payload.map_err(|err| format!("invalid Wasm: {err}"))? {
            Payload::Version {
                encoding: Encoding::Module,
                ..
            } => {}
            Payload::Version { .. } => return Err("component modules are not guest programs".to_string()),
            Payload::TypeSection(section) => {
                for ty in section.into_iter_err_on_gc_types() {
                    types.push(ty.map_err(|err| format!("unsupported type: {err}"))?);
                }
            }
            Payload::ImportSection(section) => {
                for import in section {
                    let import = import.map_err(|err| format!("invalid import: {err}"))?;
                    let TypeRef::Func(ty) = import.ty else {
                        return Err(format!("import `{}::{}` is not a function", import.module, import.name));
                    };
                    if import.module != WASI {
                        return Err(format!(
                            "import `{}::{}` is not from `{WASI}`",
                            import.module, import.name
                        ));
                    }
                    imports.push((import.name, ty));
                }
            }
            Payload::FunctionSection(section) => {
                for ty in section {
                    func_types.push(ty.map_err(|err| format!("invalid function type: {err}"))?);
                }
            }
            Payload::TableSection(section) => {
                for table in section {
                    let table = table.map_err(|err| format!("invalid table: {err}"))?;
                    if !matches!(table.init, wasmparser::TableInit::RefNull) {
                        return Err("a table initializer other than ref.null is not supported".to_string());
                    }
                    tables.push(table.ty);
                }
            }
            Payload::MemorySection(section) => {
                for mem in section {
                    if memory.is_some() {
                        return Err("a guest declares more than one memory".to_string());
                    }
                    memory = Some(mem.map_err(|err| format!("invalid memory: {err}"))?);
                }
            }
            Payload::TagSection(_) => return Err("exception tags are not supported".to_string()),
            Payload::GlobalSection(section) => {
                for global in section {
                    globals.push(global.map_err(|err| format!("invalid global: {err}"))?);
                }
            }
            Payload::ExportSection(section) => {
                for export in section {
                    let export = export.map_err(|err| format!("invalid export: {err}"))?;
                    if export.name == "_start" && export.kind == ExternalKind::Func {
                        entry = Some(export.index);
                    }
                }
            }
            Payload::StartSection { func, .. } => start = Some(func),
            Payload::ElementSection(section) => {
                for element in section {
                    elements.push(element.map_err(|err| format!("invalid element: {err}"))?);
                }
            }
            Payload::DataSection(section) => {
                for datum in section {
                    data.push(datum.map_err(|err| format!("invalid data: {err}"))?);
                }
            }
            Payload::CodeSectionStart { .. }
            | Payload::DataCountSection { .. }
            | Payload::CustomSection(_)
            | Payload::End(_) => {}
            Payload::CodeSectionEntry(body) => bodies.push(body),
            _ => return Err("unsupported Wasm section".to_string()),
        }
    }
    if bodies.len() != func_types.len() {
        return Err("function and code sections disagree".to_string());
    }
    let Some(memory) = memory else {
        return Err("missing the exported `memory`".to_string());
    };
    let Some(entry) = entry else {
        return Err("missing the `_start: [] -> []` command entry point".to_string());
    };
    Ok(Guest {
        types,
        imports,
        func_types,
        tables,
        memory,
        globals,
        start,
        entry,
        elements,
        data,
        bodies,
    })
}

fn validate_guest(guest: &Guest<'_>) -> Result<(), String> {
    if guest.tables.len() > MAX_TABLES {
        return Err(format!(
            "a guest declares {} tables, above the cap of {MAX_TABLES}",
            guest.tables.len()
        ));
    }
    for table in &guest.tables {
        if table.table64 || table.shared || !is_funcref(table.element_type) {
            return Err("tables must be fixed funcref tables".to_string());
        }
        if table.initial > MAX_TABLE_ENTRIES || table.maximum.is_some_and(|max| max > MAX_TABLE_ENTRIES) {
            return Err(format!("a table is larger than {MAX_TABLE_ENTRIES} entries"));
        }
    }
    if guest.memory.memory64 || guest.memory.shared || guest.memory.page_size_log2.is_some() {
        return Err("memory must be a single 32-bit wasm memory".to_string());
    }
    let (min, max) = memory_shape(&guest.memory)?;
    if min > max {
        return Err("memory minimum exceeds its maximum".to_string());
    }
    for (name, _) in &guest.imports {
        if shim::wasi_index(name).is_none() {
            return Err(format!("import `{WASI}::{name}` is not a WASI preview 1 function"));
        }
    }
    for global in &guest.globals {
        if global.ty.shared {
            return Err("shared globals are not supported".to_string());
        }
    }
    Ok(())
}

fn is_funcref(ty: wasmparser::RefType) -> bool {
    ty.is_nullable()
        && matches!(
            ty.heap_type(),
            wasmparser::HeapType::Abstract {
                shared: false,
                ty: wasmparser::AbstractHeapType::Func
            }
        )
}

fn memory_shape(memory: &wasmparser::MemoryType) -> Result<(u64, u64), String> {
    let cap = u64::try_from(super::GUEST_MEMORY_LIMIT / 65_536).unwrap_or(1);
    let min = memory.initial.max(1);
    if min > cap {
        return Err(format!("memory minimum {min} pages exceeds the 64 MiB guest limit"));
    }
    let max = memory.maximum.unwrap_or(cap).min(cap);
    if memory.maximum.is_some_and(|max| max < min) {
        return Err("memory minimum exceeds its maximum".to_string());
    }
    Ok((min, max.max(min)))
}

fn prepare_segments(guest: &Guest<'_>, map: &mut Map) -> Result<Prepared, String> {
    let mut active_data = Vec::new();
    for (index, datum) in guest.data.iter().enumerate() {
        if let DataKind::Active {
            memory_index,
            offset_expr,
        } = &datum.kind
        {
            if *memory_index != 0 {
                return Err("data segments must use memory 0".to_string());
            }
            active_data.push(ActiveData {
                index: u32::try_from(index).unwrap_or(0),
                len: u32::try_from(datum.data.len()).map_err(|_| "a data segment is too large".to_string())?,
                offset: encode_expr(map, offset_expr)?,
            });
        }
    }
    let active_elem: Vec<ActiveElem> = Vec::new();
    let mut elements = Vec::new();
    for element in guest.elements.iter() {
        let element = element.clone();
        let (declared, items, active) = match element.kind {
            ElementKind::Passive => (false, own_items(map, element.items)?, None),
            ElementKind::Declared => (true, own_items(map, element.items)?, None),
            ElementKind::Active {
                table_index,
                offset_expr,
            } => (
                false,
                own_items(map, element.items)?,
                Some((table_index.unwrap_or(0), encode_expr(map, &offset_expr)?)),
            ),
        };
        elements.push(OwnedElem {
            declared,
            items,
            active,
        });
    }
    let mut mutable = Vec::new();
    let mut global_inits = Vec::new();
    for (index, global) in guest.globals.iter().enumerate() {
        let init = encode_expr(map, &global.init_expr)?;
        if global.ty.mutable {
            mutable.push(MutableGlobal {
                index: u32::try_from(index).unwrap_or(0),
                init: init.clone(),
            });
        }
        global_inits.push(init);
    }
    Ok(Prepared {
        active_data,
        active_elem,
        mutable,
        elements,
        global_inits,
    })
}

fn own_items(map: &mut Map, items: ElementItems<'_>) -> Result<OwnedItems, String> {
    match items {
        ElementItems::Functions(funcs) => {
            let mut ids = Vec::new();
            for func in funcs {
                let func = func.map_err(|err| format!("invalid element function: {err}"))?;
                ids.push(map.map_func(func, false)?);
            }
            Ok(OwnedItems::Functions(ids))
        }
        ElementItems::Expressions(ty, exprs) => {
            if !is_funcref(ty) {
                return Err("element segments must be funcref".to_string());
            }
            let mut owned = Vec::new();
            for expr in exprs {
                let expr = expr.map_err(|err| format!("invalid element expression: {err}"))?;
                owned.push(ConstExpr::raw(encode_expr(map, &expr)?));
            }
            Ok(OwnedItems::Expressions(owned))
        }
    }
}

fn encode_expr(map: &mut Map, expr: &wasmparser::ConstExpr<'_>) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let mut reader = expr.get_operators_reader();
    while !reader.is_end_then_eof() {
        let op = reader.read().map_err(|err| format!("invalid constant: {err}"))?;
        if matches!(op, Operator::End) {
            break;
        }
        let insn = map.instruction(op).map_err(show)?;
        insn.encode(&mut bytes);
    }
    Ok(bytes)
}

fn reachability(guest: &Guest<'_>) -> Result<Vec<bool>, String> {
    let imports = guest.imports.len();
    let total = imports + guest.bodies.len();
    let mut edges = vec![Vec::new(); total];
    let mut indirect = vec![Vec::new(); total];
    for (index, body) in guest.bodies.iter().enumerate() {
        let func = imports + index;
        for op in body
            .get_operators_reader()
            .map_err(|err| format!("invalid function: {err}"))?
        {
            match op.map_err(|err| format!("invalid instruction: {err}"))? {
                Operator::Call { function_index } | Operator::ReturnCall { function_index } => {
                    edges[func].push(function_index);
                }
                Operator::CallIndirect { type_index, .. } | Operator::ReturnCallIndirect { type_index, .. } => {
                    indirect[func].push(type_index);
                }
                Operator::TableGet { .. }
                | Operator::TableSet { .. }
                | Operator::TableGrow { .. }
                | Operator::TableSize { .. }
                | Operator::TableFill { .. }
                | Operator::TableCopy { .. }
                | Operator::TableInit { .. } => return Err("table instructions are not allowed".to_string()),
                _ => {}
            }
        }
    }
    let mut in_set = vec![false; total];
    for (index, (name, _)) in guest.imports.iter().enumerate() {
        if *name == "proc_exit" || *name == "fd_write" {
            in_set[index] = true;
        }
    }
    let type_of = |func: usize| -> u32 {
        if func < imports {
            guest.imports[func].1
        } else {
            guest.func_types[func - imports]
        }
    };
    loop {
        let mut changed = false;
        for func in 0..total {
            if in_set[func] {
                continue;
            }
            let calls_exit = edges[func]
                .iter()
                .any(|callee| in_set.get(*callee as usize).copied().unwrap_or(false));
            let indirect_exit = indirect[func]
                .iter()
                .any(|ty| (0..total).any(|other| in_set[other] && same_func_type(guest, type_of(other), *ty)));
            if calls_exit || indirect_exit {
                in_set[func] = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    Ok(in_set)
}

fn block_types(guest: &Guest<'_>, in_set: &[bool], map: &mut Map) -> Result<Vec<Vec<ValType>>, String> {
    let mut extras = Vec::new();
    for (index, body) in guest.bodies.iter().enumerate() {
        let func = guest.imports.len() + index;
        if !in_set[func] {
            continue;
        }
        for op in body
            .get_operators_reader()
            .map_err(|err| format!("invalid function: {err}"))?
        {
            let op = op.map_err(|err| format!("invalid instruction: {err}"))?;
            let results = match op {
                Operator::Call { function_index } if in_set.get(function_index as usize).copied().unwrap_or(false) => {
                    map.results_of(function_index)?
                }
                Operator::CallIndirect { type_index, .. } if type_can_exit(guest, in_set, type_index) => {
                    map.type_results(type_index)?
                }
                _ => continue,
            };
            if !results.is_empty() && !extras.iter().any(|existing: &Vec<ValType>| existing == &results) {
                extras.push(results);
            }
        }
    }
    Ok(extras)
}

fn same_func_type(guest: &Guest<'_>, left: u32, right: u32) -> bool {
    let Some(a) = guest.types.get(left as usize) else {
        return false;
    };
    let Some(b) = guest.types.get(right as usize) else {
        return false;
    };
    a.params() == b.params() && a.results() == b.results()
}

fn type_can_exit(guest: &Guest<'_>, in_set: &[bool], ty: u32) -> bool {
    let imports = guest.imports.len();
    (0..imports + guest.func_types.len()).any(|func| {
        let func_ty = if func < imports {
            guest.imports[func].1
        } else {
            guest.func_types[func - imports]
        };
        in_set[func] && same_func_type(guest, func_ty, ty)
    })
}

fn needs_memory_guard(body: &FunctionBody<'_>) -> bool {
    let Ok(reader) = body.get_operators_reader() else {
        return false;
    };
    reader
        .into_iter()
        .flatten()
        .any(|op| is_guarded_memory(&op) || matches!(op, Operator::MemoryInit { .. }))
}

fn is_simd_memory(op: &Operator<'_>) -> bool {
    matches!(
        op,
        Operator::V128Load { .. }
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
    )
}

fn is_guarded_memory(op: &Operator<'_>) -> bool {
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
            | Operator::MemoryFill { .. }
            | Operator::MemoryCopy { .. }
    )
}

fn emit_guarded_memory(function: &mut Function, pages: u32, scratch: u32, op: &Operator<'_>) -> Result<(), String> {
    let addr = scratch;
    let second = scratch + 1;
    let third = scratch + 2;
    let wide = scratch + 3;
    let float32 = scratch + 4;
    let float64 = scratch + 5;
    match op.clone() {
        Operator::MemoryFill { mem } => {
            if mem != 0 {
                return Err("memory.fill must use memory 0".to_string());
            }
            function.instruction(&Instruction::LocalSet(third));
            function.instruction(&Instruction::LocalSet(second));
            function.instruction(&Instruction::LocalSet(addr));
            trap_if_dynamic(function, pages, addr, third);
            function.instruction(&Instruction::LocalGet(addr));
            function.instruction(&Instruction::LocalGet(second));
            function.instruction(&Instruction::LocalGet(third));
            function.instruction(&Instruction::MemoryFill(0));
        }
        Operator::MemoryCopy { dst_mem, src_mem } => {
            if dst_mem != 0 || src_mem != 0 {
                return Err("memory.copy must use memory 0".to_string());
            }
            function.instruction(&Instruction::LocalSet(third));
            function.instruction(&Instruction::LocalSet(second));
            function.instruction(&Instruction::LocalSet(addr));
            trap_if_dynamic(function, pages, addr, third);
            trap_if_dynamic(function, pages, second, third);
            function.instruction(&Instruction::LocalGet(addr));
            function.instruction(&Instruction::LocalGet(second));
            function.instruction(&Instruction::LocalGet(third));
            function.instruction(&Instruction::MemoryCopy { src_mem: 0, dst_mem: 0 });
        }
        other => {
            let (memarg, size, kind) = memory_access(&other)?;
            if memarg.memory != 0 {
                return Err("a guest memory instruction must use memory 0".to_string());
            }
            let offset = i32::try_from(memarg.offset).map_err(|_| "memory offset does not fit in i32".to_string())?;
            if matches!(kind, Access::Load) {
                function.instruction(&Instruction::LocalSet(addr));
            } else {
                function.instruction(&Instruction::LocalSet(value_local(
                    kind, second, wide, float32, float64,
                )));
                function.instruction(&Instruction::LocalSet(addr));
            }
            if offset == 0 {
                trap_if_fixed(function, pages, addr, size);
                function.instruction(&Instruction::LocalGet(addr));
            } else {
                // `i32.add` wraps, so a negative address plus a small offset can look in range.
                function.instruction(&Instruction::LocalGet(addr));
                function.instruction(&Instruction::I32Const(offset));
                function.instruction(&Instruction::I32Add);
                function.instruction(&Instruction::LocalTee(third));
                function.instruction(&Instruction::LocalGet(addr));
                function.instruction(&Instruction::I32LtU);
                function.instruction(&Instruction::If(wasm_encoder::BlockType::Empty));
                function.instruction(&Instruction::Unreachable);
                function.instruction(&Instruction::End);
                trap_if_fixed(function, pages, third, size);
                if matches!(kind, Access::Load) {
                    function.instruction(&Instruction::LocalGet(addr));
                } else {
                    function.instruction(&Instruction::LocalGet(third));
                }
            }
            if !matches!(kind, Access::Load) {
                function.instruction(&Instruction::LocalGet(value_local(
                    kind, second, wide, float32, float64,
                )));
            }
            let store_offset = if offset != 0 && !matches!(kind, Access::Load) {
                0
            } else {
                memarg.offset
            };
            function.instruction(&access_insn(&other, store_offset)?);
        }
    }
    Ok(())
}

fn value_local(kind: Access, i32_local: u32, i64_local: u32, f32_local: u32, f64_local: u32) -> u32 {
    match kind {
        Access::Load | Access::StoreI32 => i32_local,
        Access::StoreI64 => i64_local,
        Access::StoreF32 => f32_local,
        Access::StoreF64 => f64_local,
    }
}

#[derive(Clone, Copy)]
enum Access {
    Load,
    StoreI32,
    StoreI64,
    StoreF32,
    StoreF64,
}

fn memory_access(op: &Operator<'_>) -> Result<(wasmparser::MemArg, i32, Access), String> {
    let load = |memarg, size| Ok((memarg, size, Access::Load));
    match op.clone() {
        Operator::I32Load { memarg }
        | Operator::F32Load { memarg }
        | Operator::I64Load32S { memarg }
        | Operator::I64Load32U { memarg } => load(memarg, 4),
        Operator::I64Load { memarg } | Operator::F64Load { memarg } => load(memarg, 8),
        Operator::I32Load8S { memarg }
        | Operator::I32Load8U { memarg }
        | Operator::I64Load8S { memarg }
        | Operator::I64Load8U { memarg } => load(memarg, 1),
        Operator::I32Load16S { memarg }
        | Operator::I32Load16U { memarg }
        | Operator::I64Load16S { memarg }
        | Operator::I64Load16U { memarg } => load(memarg, 2),
        Operator::I32Store { memarg } => Ok((memarg, 4, Access::StoreI32)),
        Operator::I32Store8 { memarg } => Ok((memarg, 1, Access::StoreI32)),
        Operator::I32Store16 { memarg } => Ok((memarg, 2, Access::StoreI32)),
        Operator::I64Store { memarg } => Ok((memarg, 8, Access::StoreI64)),
        Operator::I64Store8 { memarg } => Ok((memarg, 1, Access::StoreI64)),
        Operator::I64Store16 { memarg } => Ok((memarg, 2, Access::StoreI64)),
        Operator::I64Store32 { memarg } => Ok((memarg, 4, Access::StoreI64)),
        Operator::F32Store { memarg } => Ok((memarg, 4, Access::StoreF32)),
        Operator::F64Store { memarg } => Ok((memarg, 8, Access::StoreF64)),
        _ => Err("unsupported guest memory instruction".to_string()),
    }
}

fn access_insn(op: &Operator<'_>, offset: u64) -> Result<Instruction<'static>, String> {
    let arg = |memarg: wasmparser::MemArg| MemArg {
        offset,
        align: u32::from(memarg.align),
        memory_index: 0,
    };
    let insn = match op.clone() {
        Operator::I32Load { memarg } => Instruction::I32Load(arg(memarg)),
        Operator::I64Load { memarg } => Instruction::I64Load(arg(memarg)),
        Operator::F32Load { memarg } => Instruction::F32Load(arg(memarg)),
        Operator::F64Load { memarg } => Instruction::F64Load(arg(memarg)),
        Operator::I32Load8S { memarg } => Instruction::I32Load8S(arg(memarg)),
        Operator::I32Load8U { memarg } => Instruction::I32Load8U(arg(memarg)),
        Operator::I32Load16S { memarg } => Instruction::I32Load16S(arg(memarg)),
        Operator::I32Load16U { memarg } => Instruction::I32Load16U(arg(memarg)),
        Operator::I64Load8S { memarg } => Instruction::I64Load8S(arg(memarg)),
        Operator::I64Load8U { memarg } => Instruction::I64Load8U(arg(memarg)),
        Operator::I64Load16S { memarg } => Instruction::I64Load16S(arg(memarg)),
        Operator::I64Load16U { memarg } => Instruction::I64Load16U(arg(memarg)),
        Operator::I64Load32S { memarg } => Instruction::I64Load32S(arg(memarg)),
        Operator::I64Load32U { memarg } => Instruction::I64Load32U(arg(memarg)),
        Operator::I32Store { memarg } => Instruction::I32Store(arg(memarg)),
        Operator::I64Store { memarg } => Instruction::I64Store(arg(memarg)),
        Operator::F32Store { memarg } => Instruction::F32Store(arg(memarg)),
        Operator::F64Store { memarg } => Instruction::F64Store(arg(memarg)),
        Operator::I32Store8 { memarg } => Instruction::I32Store8(arg(memarg)),
        Operator::I32Store16 { memarg } => Instruction::I32Store16(arg(memarg)),
        Operator::I64Store8 { memarg } => Instruction::I64Store8(arg(memarg)),
        Operator::I64Store16 { memarg } => Instruction::I64Store16(arg(memarg)),
        Operator::I64Store32 { memarg } => Instruction::I64Store32(arg(memarg)),
        _ => return Err("unsupported guest memory instruction".to_string()),
    };
    Ok(insn)
}

fn trap_if_fixed(function: &mut Function, pages: u32, addr: u32, size: i32) {
    function.instruction(&Instruction::LocalGet(addr));
    function.instruction(&Instruction::I32Const(0));
    function.instruction(&Instruction::I32LtS);
    function.instruction(&Instruction::If(wasm_encoder::BlockType::Empty));
    function.instruction(&Instruction::Unreachable);
    function.instruction(&Instruction::End);
    function.instruction(&Instruction::LocalGet(addr));
    function.instruction(&Instruction::I32Const(size));
    function.instruction(&Instruction::I32Add);
    function.instruction(&Instruction::LocalGet(addr));
    function.instruction(&Instruction::I32LtU);
    function.instruction(&Instruction::If(wasm_encoder::BlockType::Empty));
    function.instruction(&Instruction::Unreachable);
    function.instruction(&Instruction::End);
    function.instruction(&Instruction::LocalGet(addr));
    function.instruction(&Instruction::I32Const(size));
    function.instruction(&Instruction::I32Add);
    function.instruction(&Instruction::GlobalGet(pages));
    function.instruction(&Instruction::I32Const(65_536));
    function.instruction(&Instruction::I32Mul);
    function.instruction(&Instruction::I32GtU);
    function.instruction(&Instruction::If(wasm_encoder::BlockType::Empty));
    function.instruction(&Instruction::Unreachable);
    function.instruction(&Instruction::End);
}

fn trap_if_dynamic(function: &mut Function, pages: u32, addr: u32, len: u32) {
    function.instruction(&Instruction::LocalGet(addr));
    function.instruction(&Instruction::I32Const(0));
    function.instruction(&Instruction::I32LtS);
    function.instruction(&Instruction::If(wasm_encoder::BlockType::Empty));
    function.instruction(&Instruction::Unreachable);
    function.instruction(&Instruction::End);
    function.instruction(&Instruction::LocalGet(len));
    function.instruction(&Instruction::I32Const(0));
    function.instruction(&Instruction::I32LtS);
    function.instruction(&Instruction::If(wasm_encoder::BlockType::Empty));
    function.instruction(&Instruction::Unreachable);
    function.instruction(&Instruction::End);
    function.instruction(&Instruction::LocalGet(addr));
    function.instruction(&Instruction::LocalGet(len));
    function.instruction(&Instruction::I32Add);
    function.instruction(&Instruction::LocalGet(addr));
    function.instruction(&Instruction::I32LtU);
    function.instruction(&Instruction::If(wasm_encoder::BlockType::Empty));
    function.instruction(&Instruction::Unreachable);
    function.instruction(&Instruction::End);
    function.instruction(&Instruction::LocalGet(addr));
    function.instruction(&Instruction::LocalGet(len));
    function.instruction(&Instruction::I32Add);
    function.instruction(&Instruction::GlobalGet(pages));
    function.instruction(&Instruction::I32Const(65_536));
    function.instruction(&Instruction::I32Mul);
    function.instruction(&Instruction::I32GtU);
    function.instruction(&Instruction::If(wasm_encoder::BlockType::Empty));
    function.instruction(&Instruction::Unreachable);
    function.instruction(&Instruction::End);
}

fn emit_memory_init(function: &mut Function, map: &Map, data_index: u32, scratch: u32) {
    let src = scratch + 1;
    let len = scratch + 2;
    function.instruction(&Instruction::LocalSet(len));
    function.instruction(&Instruction::LocalSet(src));
    function.instruction(&Instruction::LocalSet(scratch));
    let global = map.flag_globals[(data_index / 64) as usize];
    let mask = (1u64 << (data_index % 64)) as i64;
    function.instruction(&Instruction::GlobalGet(global));
    function.instruction(&Instruction::I64Const(mask));
    function.instruction(&Instruction::I64And);
    function.instruction(&Instruction::I64Eqz);
    function.instruction(&Instruction::If(wasm_encoder::BlockType::Empty));
    trap_if_dynamic(function, map.guest_pages, scratch, len);
    function.instruction(&Instruction::LocalGet(scratch));
    function.instruction(&Instruction::LocalGet(src));
    function.instruction(&Instruction::LocalGet(len));
    function.instruction(&Instruction::MemoryInit { mem: 0, data_index });
    function.instruction(&Instruction::Else);
    // A dropped segment is empty. Source 0 and length 0 stay in bounds.
    function.instruction(&Instruction::LocalGet(src));
    function.instruction(&Instruction::I32Eqz);
    function.instruction(&Instruction::LocalGet(len));
    function.instruction(&Instruction::I32Eqz);
    function.instruction(&Instruction::I32And);
    function.instruction(&Instruction::LocalGet(scratch));
    function.instruction(&Instruction::I32Const(0));
    function.instruction(&Instruction::I32GeS);
    function.instruction(&Instruction::I32And);
    function.instruction(&Instruction::LocalGet(scratch));
    function.instruction(&Instruction::GlobalGet(map.guest_pages));
    function.instruction(&Instruction::I32Const(65_536));
    function.instruction(&Instruction::I32Mul);
    function.instruction(&Instruction::I32LeU);
    function.instruction(&Instruction::I32And);
    function.instruction(&Instruction::I32Eqz);
    function.instruction(&Instruction::If(wasm_encoder::BlockType::Empty));
    function.instruction(&Instruction::Unreachable);
    function.instruction(&Instruction::End);
    function.instruction(&Instruction::End);
}

fn rewrite_bodies(
    guest: &Guest<'_>,
    map: &mut Map,
    in_set: &[bool],
    extras: &[Vec<ValType>],
    extra_base: u32,
) -> Result<Vec<Function>, String> {
    let mut out = Vec::with_capacity(guest.bodies.len());
    for (index, body) in guest.bodies.iter().enumerate() {
        let old = u32::try_from(guest.imports.len() + index).unwrap_or(0);
        let unwind = in_set[old as usize];
        let func_results = map.results_of(old)?;
        let guards = needs_memory_guard(body);
        let param_count = guest
            .types
            .get(map.func_types[index] as usize)
            .map(|ty| ty.params().len())
            .unwrap_or(0) as u32;
        let mut locals = Vec::new();
        let mut declared = 0u32;
        for pair in body
            .get_locals_reader()
            .map_err(|err| format!("invalid locals: {err}"))?
        {
            let (count, ty) = pair.map_err(|err| format!("invalid locals: {err}"))?;
            declared = declared.saturating_add(count);
            locals.push((count, map.val_type(ty).map_err(show)?));
        }
        let scratch = param_count.saturating_add(declared);
        if guards {
            locals.push((3, ValType::I32));
            locals.push((1, ValType::I64));
            locals.push((1, ValType::F32));
            locals.push((1, ValType::F64));
        }
        let mut function = Function::new(locals);
        for op in body
            .get_operators_reader()
            .map_err(|err| format!("invalid function: {err}"))?
        {
            let op = op.map_err(|err| format!("invalid instruction: {err}"))?;
            match op {
                Operator::Call { function_index }
                    if unwind && in_set.get(function_index as usize).copied().unwrap_or(false) =>
                {
                    let results = map.results_of(function_index)?;
                    let target = map.map_func(function_index, true)?;
                    emit_checked(
                        &mut function,
                        &[Instruction::Call(target)],
                        &results,
                        &func_results,
                        extras,
                        extra_base,
                        map.exited(),
                    )?;
                }
                Operator::CallIndirect {
                    type_index,
                    table_index,
                } if unwind && type_can_exit(guest, in_set, type_index) => {
                    let results = map.type_results(type_index)?;
                    emit_checked(
                        &mut function,
                        &[Instruction::CallIndirect {
                            type_index,
                            table_index,
                        }],
                        &results,
                        &func_results,
                        extras,
                        extra_base,
                        map.exited(),
                    )?;
                }
                Operator::DataDrop { data_index } => {
                    for insn in shim::flag_set_insns(&map.flag_globals, data_index) {
                        function.instruction(&insn);
                    }
                }
                Operator::ElemDrop { elem_index } => {
                    for insn in shim::flag_set_insns(&map.flag_globals, map.data_segments + elem_index) {
                        function.instruction(&insn);
                    }
                }
                Operator::MemoryInit { data_index, mem } => {
                    if mem != 0 {
                        return Err("memory.init must use memory 0".to_string());
                    }
                    if data_index >= map.data_segments {
                        return Err("memory.init uses an unknown data segment".to_string());
                    }
                    emit_memory_init(&mut function, map, data_index, scratch);
                }
                Operator::TableInit { .. } => return Err("table instructions are not allowed".to_string()),
                other => {
                    if is_simd_memory(&other) {
                        return Err("simd memory instructions are not allowed".to_string());
                    }
                    if is_guarded_memory(&other) {
                        emit_guarded_memory(&mut function, map.guest_pages, scratch, &other)?;
                    } else {
                        let insn = map.instruction(other).map_err(show)?;
                        function.instruction(&insn);
                    }
                }
            }
        }
        out.push(function);
    }
    Ok(out)
}

fn emit_checked(
    function: &mut Function,
    call: &[Instruction<'_>],
    call_results: &[ValType],
    func_results: &[ValType],
    extras: &[Vec<ValType>],
    extra_base: u32,
    exited: u32,
) -> Result<(), String> {
    // The call's arguments are already on this frame. A new block cannot pop them, so the
    // call stays outside the check. The `if` type is `[results] -> [results]`: it pops the
    // call results, and the not-exited arm leaves them in place.
    for insn in call {
        function.instruction(insn);
    }
    function.instruction(&Instruction::GlobalGet(exited));
    function.instruction(&Instruction::I32Eqz);
    function.instruction(&Instruction::If(block_type(call_results, extras, extra_base)?));
    function.instruction(&Instruction::Else);
    for _ in call_results {
        function.instruction(&Instruction::Drop);
    }
    for ty in func_results {
        push_zero(function, *ty);
    }
    function.instruction(&Instruction::Return);
    function.instruction(&Instruction::End);
    Ok(())
}

fn block_type(
    results: &[ValType],
    extras: &[Vec<ValType>],
    extra_base: u32,
) -> Result<wasm_encoder::BlockType, String> {
    if results.is_empty() {
        return Ok(wasm_encoder::BlockType::Empty);
    }
    let index = extras
        .iter()
        .position(|existing| existing == results)
        .ok_or_else(|| "missing block type".to_string())?;
    Ok(wasm_encoder::BlockType::FunctionType(
        extra_base + u32::try_from(index).unwrap_or(0),
    ))
}

fn push_zero(function: &mut Function, ty: ValType) {
    let insn = match ty {
        ValType::I32 => Instruction::I32Const(0),
        ValType::I64 => Instruction::I64Const(0),
        ValType::F32 => Instruction::F32Const(wasm_encoder::Ieee32::from(0f32)),
        ValType::F64 => Instruction::F64Const(wasm_encoder::Ieee64::from(0f64)),
        ValType::V128 => Instruction::V128Const(0),
        ValType::Ref(ty) => Instruction::RefNull(ty.heap_type),
    };
    function.instruction(&insn);
}

fn assemble(
    guest: &Guest<'_>,
    map: &mut Map,
    shim_code: &shim::ShimCode,
    extras: &[Vec<ValType>],
    bodies: &[Function],
    prepared: &Prepared,
    export_memory: bool,
) -> Result<Vec<u8>, String> {
    let mut module = Module::new();
    let mut types = TypeSection::new();
    let mut next_type = 0u32;
    for ty in &guest.types {
        types
            .ty()
            .function(map.convert_list(ty.params())?, map.convert_list(ty.results())?);
        next_type += 1;
    }
    let mut ic0_types = Vec::new();
    for (_name, params, results) in Ic0::imports() {
        ic0_types.push(next_type);
        next_type += 1;
        types.ty().function(params, results);
    }
    let mut shim_types = Vec::new();
    for (params, results) in &shim_code.sigs {
        shim_types.push(next_type);
        next_type += 1;
        types.ty().function(params.clone(), results.clone());
    }
    for results in extras {
        types.ty().function(results.clone(), results.clone());
        next_type += 1;
    }
    let _ = next_type;
    module.section(&types);

    let mut imports = ImportSection::new();
    for (index, (name, _, _)) in Ic0::imports().iter().enumerate() {
        imports.import("ic0", name, EntityType::Function(ic0_types[index]));
    }
    module.section(&imports);

    let mut functions = FunctionSection::new();
    for ty in &guest.func_types {
        functions.function(*ty);
    }
    for ty in shim_types {
        functions.function(ty);
    }
    module.section(&functions);

    if !guest.tables.is_empty() {
        let mut tables = TableSection::new();
        for table in &guest.tables {
            let minimum = table.initial;
            let maximum = Some(table.maximum.unwrap_or(minimum));
            tables.table(TableType {
                element_type: RefType::FUNCREF,
                table64: false,
                minimum,
                maximum,
                shared: false,
            });
        }
        module.section(&tables);
    }

    let (minimum, maximum) = memory_shape(&guest.memory)?;
    let mut memories = MemorySection::new();
    memories.memory(MemoryType {
        minimum,
        // One page past the guest cap is the ChaCha20 guard page.
        maximum: Some(maximum.saturating_add(1)),
        memory64: false,
        shared: false,
        page_size_log2: None,
    });
    module.section(&memories);

    let mut globals = GlobalSection::new();
    for (global, init) in guest.globals.iter().zip(&prepared.global_inits) {
        globals.global(
            GlobalType {
                val_type: map.val_type(global.ty.content_type).map_err(show)?,
                mutable: global.ty.mutable,
                shared: false,
            },
            &ConstExpr::raw(init.iter().copied()),
        );
    }
    let initial = i32::try_from(minimum).unwrap_or(i32::MAX);
    for value in [0, 0, 0, 0, initial, 0, 0, 0] {
        push_i32_global(&mut globals, true, value);
    }
    push_i64_global(&mut globals, 0);
    for _ in 0..27 {
        push_i32_global(&mut globals, true, 0);
    }
    for _ in &map.flag_globals {
        push_i64_global(&mut globals, 0);
    }
    module.section(&globals);

    let mut exports = ExportSection::new();
    exports.export("canister_update exec", ExportKind::Func, map.funcs.exec);
    exports.export("canister_inspect_message", ExportKind::Func, map.funcs.inspect);
    if export_memory {
        exports.export("memory", ExportKind::Memory, 0);
    }
    module.section(&exports);

    if !prepared.elements.is_empty() {
        let mut section = ElementSection::new();
        for element in &prepared.elements {
            let items = match &element.items {
                OwnedItems::Functions(ids) => Elements::Functions(Cow::Owned(ids.clone())),
                OwnedItems::Expressions(exprs) => Elements::Expressions(RefType::FUNCREF, Cow::Owned(exprs.clone())),
            };
            if element.declared {
                section.declared(items);
            } else if let Some((table, offset)) = &element.active {
                let table_index = if *table == 0 { None } else { Some(*table) };
                section.active(table_index, &ConstExpr::raw(offset.iter().copied()), items);
            } else {
                section.passive(items);
            }
        }
        module.section(&section);
    }

    if !guest.data.is_empty() {
        module.section(&DataCountSection {
            count: u32::try_from(guest.data.len()).unwrap_or(0),
        });
    }
    let mut code = CodeSection::new();
    for body in bodies {
        code.function(body);
    }
    for body in &shim_code.bodies {
        code.function(body);
    }
    module.section(&code);
    if !guest.data.is_empty() {
        let mut data = DataSection::new();
        for datum in &guest.data {
            data.passive(datum.data.iter().copied());
        }
        module.section(&data);
    }
    Ok(module.finish())
}

fn push_i64_global(globals: &mut GlobalSection, value: i64) {
    globals.global(
        GlobalType {
            val_type: ValType::I64,
            mutable: true,
            shared: false,
        },
        &ConstExpr::i64_const(value),
    );
}

fn push_i32_global(globals: &mut GlobalSection, mutable: bool, value: i32) {
    globals.global(
        GlobalType {
            val_type: ValType::I32,
            mutable,
            shared: false,
        },
        &ConstExpr::i32_const(value),
    );
}

fn validate_image(image: &[u8]) -> Result<(), String> {
    let mut validator = Validator::new_with_features(WasmFeatures::default());
    for payload in Parser::new(0).parse_all(image) {
        let payload = payload.map_err(|err| format!("transformed Wasm is invalid: {err}"))?;
        if let ValidPayload::Func(to_validate, body) = validator
            .payload(&payload)
            .map_err(|err| format!("transformed Wasm is invalid: {err}"))?
        {
            let index = to_validate.index;
            let mut func_validator = to_validate.into_validator(Default::default());
            func_validator
                .validate(&body)
                .map_err(|err| format!("transformed function {index} is invalid: {err}"))?;
        }
    }
    Ok(())
}

fn check_code_section(wasm: &[u8]) -> Result<(), String> {
    for payload in Parser::new(0).parse_all(wasm) {
        if let Ok(Payload::CodeSectionStart { size, .. }) = payload
            && size > MAX_CODE_SECTION
        {
            return Err(format!(
                "transformed code section is {size} bytes, above the {MAX_CODE_SECTION} byte IC limit"
            ));
        }
    }
    Ok(())
}

impl Map {
    fn map_func(&mut self, func: u32, direct_call: bool) -> Result<u32, String> {
        if func < self.import_count {
            if !direct_call {
                return Err("a function reference cannot target a shim or import".to_string());
            }
            let name = self
                .import_names
                .get(func as usize)
                .ok_or_else(|| "missing import".to_string())?;
            let index = shim::wasi_index(name).ok_or_else(|| format!("import `{name}` is not a WASI function"))?;
            return Ok(self.funcs.wasi(index));
        }
        Ok(Ic0::from_base().count + (func - self.import_count))
    }

    fn results_of(&mut self, func: u32) -> Result<Vec<ValType>, String> {
        let ty = if func < self.import_count {
            self.import_types[func as usize]
        } else {
            self.func_types[(func - self.import_count) as usize]
        };
        self.type_results(ty)
    }

    fn type_results(&mut self, ty: u32) -> Result<Vec<ValType>, String> {
        self.results
            .get(ty as usize)
            .cloned()
            .ok_or_else(|| format!("missing type {ty}"))
    }

    fn exited(&self) -> u32 {
        self.exited
    }

    fn convert_list(&mut self, types: &[wasmparser::ValType]) -> Result<Vec<ValType>, String> {
        let mut out = Vec::with_capacity(types.len());
        for ty in types {
            out.push(self.val_type(*ty).map_err(show)?);
        }
        Ok(out)
    }
}

impl Reencode for Map {
    type Error = String;

    fn function_index(&mut self, func: u32) -> Result<u32, reencode::Error<String>> {
        self.map_func(func, self.direct_call)
            .map_err(reencode::Error::UserError)
    }

    fn instruction<'a>(&mut self, op: Operator<'a>) -> Result<Instruction<'a>, reencode::Error<String>> {
        match op {
            Operator::TableGet { .. }
            | Operator::TableSet { .. }
            | Operator::TableGrow { .. }
            | Operator::TableSize { .. }
            | Operator::TableFill { .. }
            | Operator::TableCopy { .. }
            | Operator::TableInit { .. } => Err(reencode::Error::UserError(
                "table instructions are not allowed".to_string(),
            )),
            Operator::MemoryGrow { mem } if mem != 0 => {
                Err(reencode::Error::UserError("memory.grow must use memory 0".to_string()))
            }
            Operator::MemoryGrow { .. } => Ok(Instruction::Call(self.funcs.memory_grow)),
            Operator::MemorySize { mem } if mem != 0 => {
                Err(reencode::Error::UserError("memory.size must use memory 0".to_string()))
            }
            Operator::MemorySize { .. } => Ok(Instruction::Call(self.funcs.memory_size)),
            Operator::Call { function_index } => {
                self.direct_call = true;
                let mapped = self.function_index(function_index);
                self.direct_call = false;
                Ok(Instruction::Call(mapped?))
            }
            Operator::ReturnCall { function_index } => {
                self.direct_call = true;
                let mapped = self.function_index(function_index);
                self.direct_call = false;
                Ok(Instruction::ReturnCall(mapped?))
            }
            other => reencode::utils::instruction(self, other),
        }
    }
}

#[cfg(any(test, feature = "spike-measure"))]
pub fn describe_guest_image(wasm: &[u8]) -> String {
    let validated = super::validate(wasm);
    let validate_line = match &validated {
        Ok(()) => "validate=ok\n".to_string(),
        Err(error) => format!("validate=err {error}\n"),
    };
    const PRINCIPAL: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    let first = transform_guest(wasm, PRINCIPAL);
    let second = transform_guest(wasm, PRINCIPAL);
    let body = match (&first, &second) {
        (Ok(left), Ok(right)) => {
            assert_eq!(left.wasm, right.wasm, "transform is not deterministic");
            let code = code_section_size(&left.wasm);
            let gzip = gzip_like_install(&left.wasm);
            format!(
                "status=ok\ninput_bytes={}\nimage_bytes={}\ncode_section_bytes={code}\ngzip_bytes={}\ninitial_pages={}\nprincipal_len={}\n",
                wasm.len(),
                left.wasm.len(),
                gzip.len(),
                left.initial_pages,
                PRINCIPAL.len()
            )
        }
        (Err(left), Err(right)) => {
            assert_eq!(left, right, "transform error is not deterministic");
            format!("status=err\ninput_bytes={}\nmessage={left}\n", wasm.len())
        }
        _ => panic!("transform succeeded once and failed once"),
    };
    validate_line + &body
}

#[cfg(any(test, feature = "spike-measure"))]
fn code_section_size(wasm: &[u8]) -> u32 {
    for payload in Parser::new(0).parse_all(wasm) {
        if let Ok(Payload::CodeSectionStart { size, .. }) = payload {
            return size;
        }
    }
    panic!("transformed module has no code section");
}

#[cfg(any(test, feature = "spike-measure"))]
fn gzip_like_install(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = GzBuilder::new().mtime(0).write(Vec::new(), Compression::new(9));
    encoder.write_all(bytes).expect("gzip into memory");
    encoder.finish().expect("gzip finish")
}

fn show(err: reencode::Error<String>) -> String {
    match err {
        reencode::Error::UserError(message) => message,
        reencode::Error::ParseError(err) => format!("invalid Wasm: {err}"),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use rand_core::RngCore;
    use teevm_hedge::ZeroizingChaCha20;
    use wasmi::{Caller, Engine, Extern, Func, Linker, Memory, Module, Store};
    use wasmparser::{ElementItems, Operator, Parser, Payload};

    use super::*;

    struct Host {
        caller: Vec<u8>,
        arg: Vec<u8>,
        reply: Vec<u8>,
        stable: Vec<u8>,
    }

    fn wasm_memory(caller: &Caller<'_, Host>) -> Memory {
        match caller.get_export("memory") {
            Some(Extern::Memory(memory)) => memory,
            _ => panic!("the transformed module exports no memory"),
        }
    }

    fn read_mem(caller: &Caller<'_, Host>, src: usize, size: usize) -> Vec<u8> {
        let mut buf = vec![0; size];
        wasm_memory(caller)
            .read(caller, src, &mut buf)
            .expect("wasm memory read");
        buf
    }

    fn write_mem(caller: &mut Caller<'_, Host>, dst: usize, bytes: &[u8]) {
        let memory = wasm_memory(caller);
        memory.write(caller, dst, bytes).expect("wasm memory write");
    }

    fn write_u128(caller: &mut Caller<'_, Host>, dst: usize, value: u128) {
        write_mem(caller, dst, &value.to_le_bytes());
    }

    fn link_ic0(linker: &mut Linker<Host>) {
        linker
            .func_wrap("ic0", "msg_caller_size", |caller: Caller<Host>| {
                caller.data().caller.len() as i32
            })
            .unwrap();
        linker
            .func_wrap(
                "ic0",
                "msg_caller_copy",
                |mut caller: Caller<Host>, dst: i32, offset: i32, size: i32| {
                    let start = offset as usize;
                    let end = start + size as usize;
                    let bytes = caller.data().caller[start..end].to_vec();
                    write_mem(&mut caller, dst as usize, &bytes);
                },
            )
            .unwrap();
        linker
            .func_wrap("ic0", "msg_arg_data_size", |caller: Caller<Host>| {
                caller.data().arg.len() as i32
            })
            .unwrap();
        linker
            .func_wrap(
                "ic0",
                "msg_arg_data_copy",
                |mut caller: Caller<Host>, dst: i32, offset: i32, size: i32| {
                    let start = offset as usize;
                    let end = start + size as usize;
                    let bytes = caller.data().arg[start..end].to_vec();
                    write_mem(&mut caller, dst as usize, &bytes);
                },
            )
            .unwrap();
        linker
            .func_wrap(
                "ic0",
                "msg_reply_data_append",
                |mut caller: Caller<Host>, src: i32, size: i32| {
                    let bytes = read_mem(&caller, src as usize, size as usize);
                    caller.data_mut().reply.extend(bytes);
                },
            )
            .unwrap();
        linker.func_wrap("ic0", "msg_reply", |_: Caller<Host>| ()).unwrap();
        linker
            .func_wrap(
                "ic0",
                "msg_cycles_available128",
                |mut caller: Caller<Host>, dst: i32| write_u128(&mut caller, dst as usize, 0),
            )
            .unwrap();
        linker
            .func_wrap(
                "ic0",
                "msg_cycles_accept128",
                |_: Caller<Host>, _: i64, _: i64, _: i32| (),
            )
            .unwrap();
        linker
            .func_wrap(
                "ic0",
                "canister_cycle_balance128",
                |mut caller: Caller<Host>, dst: i32| write_u128(&mut caller, dst as usize, 1),
            )
            .unwrap();
        linker
            .func_wrap("ic0", "performance_counter", |_: Caller<Host>, _: i32| 7_i64)
            .unwrap();
        linker
            .func_wrap("ic0", "stable64_size", |caller: Caller<Host>| {
                (caller.data().stable.len() / 65_536) as i64
            })
            .unwrap();
        linker
            .func_wrap("ic0", "stable64_grow", |mut caller: Caller<Host>, pages: i64| {
                let old = (caller.data().stable.len() / 65_536) as i64;
                caller.data_mut().stable.resize((old + pages) as usize * 65_536, 0);
                old
            })
            .unwrap();
        linker
            .func_wrap(
                "ic0",
                "stable64_read",
                |mut caller: Caller<Host>, dst: i64, offset: i64, size: i64| {
                    let start = offset as usize;
                    let bytes = caller.data().stable[start..start + size as usize].to_vec();
                    write_mem(&mut caller, dst as usize, &bytes);
                },
            )
            .unwrap();
        linker
            .func_wrap(
                "ic0",
                "stable64_write",
                |mut caller: Caller<Host>, offset: i64, src: i64, size: i64| {
                    let bytes = read_mem(&caller, src as usize, size as usize);
                    let start = offset as usize;
                    caller.data_mut().stable[start..start + bytes.len()].copy_from_slice(&bytes);
                },
            )
            .unwrap();
    }

    struct Session {
        store: Store<Host>,
        memory: Memory,
        exec: Func,
    }

    fn open(text: &str) -> Result<Session, String> {
        let image = transform(&wat(text), b"aaaaa-aa", true)?;
        let engine = Engine::default();
        let module = Module::new(&engine, &image.wasm).map_err(|err| err.to_string())?;
        let mut store = Store::new(
            &engine,
            Host {
                caller: b"aaaaa-aa".to_vec(),
                arg: vec![0; 32],
                reply: Vec::new(),
                stable: Vec::new(),
            },
        );
        let mut linker = Linker::new(&engine);
        link_ic0(&mut linker);
        let instance = linker
            .instantiate_and_start(&mut store, &module)
            .map_err(|err| err.to_string())?;
        let memory = instance.get_memory(&store, "memory").ok_or("missing memory")?;
        let exec = instance
            .get_func(&store, "canister_update exec")
            .ok_or("missing exec")?;
        Ok(Session { store, memory, exec })
    }

    fn call(session: &mut Session, seed: &[u8; 32], stdin: &[u8]) -> Result<Vec<u8>, String> {
        let host = session.store.data_mut();
        host.arg = seed.to_vec();
        host.arg.extend_from_slice(stdin);
        host.reply.clear();
        session
            .exec
            .call(&mut session.store, &[], &mut [])
            .map_err(|err| err.to_string())?;
        Ok(session.store.data().reply.clone())
    }

    fn exec_guest(text: &str) -> Result<Vec<u8>, String> {
        call(&mut open(text)?, &[0; 32], &[])
    }

    fn stdout(reply: &[u8]) -> &[u8] {
        assert!(reply.len() >= 9, "reply {reply:?}");
        assert_eq!(reply[0], 0, "reply {reply:?}");
        assert_eq!(u64::from_le_bytes(reply[reply.len() - 8..].try_into().unwrap()), 7);
        &reply[1..reply.len() - 8]
    }

    fn wat(text: &str) -> Vec<u8> {
        wat::parse_str(text).expect("wat")
    }

    fn input_has_ref_func_elem(wasm: &[u8]) -> bool {
        for payload in Parser::new(0).parse_all(wasm) {
            let Ok(Payload::ElementSection(reader)) = payload else {
                continue;
            };
            for element in reader {
                let ElementItems::Expressions(_, exprs) = element.expect("element").items else {
                    continue;
                };
                for expr in exprs {
                    for op in expr.expect("expr").get_operators_reader() {
                        if matches!(op.expect("op"), Operator::RefFunc { .. }) {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }

    fn ref_funcs(wasm: &[u8]) -> Vec<u32> {
        let mut found = Vec::new();
        for payload in Parser::new(0).parse_all(wasm) {
            match payload.expect("payload") {
                Payload::CodeSectionEntry(body) => {
                    for op in body.get_operators_reader().expect("operators") {
                        if let Operator::RefFunc { function_index } = op.expect("op") {
                            found.push(function_index);
                        }
                    }
                }
                Payload::ElementSection(reader) => {
                    for element in reader {
                        match element.expect("element").items {
                            ElementItems::Functions(funcs) => {
                                for func in funcs {
                                    found.push(func.expect("func"));
                                }
                            }
                            ElementItems::Expressions(_, exprs) => {
                                for expr in exprs {
                                    for op in expr.expect("expr").get_operators_reader() {
                                        if let Operator::RefFunc { function_index } = op.expect("op") {
                                            found.push(function_index);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Payload::GlobalSection(reader) => {
                    for global in reader {
                        for op in global.expect("global").init_expr.get_operators_reader() {
                            if let Operator::RefFunc { function_index } = op.expect("op") {
                                found.push(function_index);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        found
    }

    fn has_table_op(wasm: &[u8], kind: fn(&Operator) -> bool) -> bool {
        for payload in Parser::new(0).parse_all(wasm) {
            let Ok(Payload::CodeSectionEntry(body)) = payload else {
                continue;
            };
            for op in body.get_operators_reader().expect("operators") {
                if kind(&op.expect("op")) {
                    return true;
                }
            }
        }
        false
    }

    #[test]
    fn elem_expressions_remap_ref_func_and_table_ops_cannot_reach_shims() {
        let wasm = wat(r#"(module
                (memory (export "memory") 1)
                (table 2 funcref)
                (func $other)
                (func (export "_start"))
                (elem (offset (i32.const 0)) funcref (item (ref.func $other)))
                (elem declare func $other))"#);
        assert!(
            input_has_ref_func_elem(&wasm),
            "the fixture must use an elem expression"
        );
        let image = transform(&wasm, &[9, 8, 7], false).expect("transform");
        assert!(!has_table_op(&image.wasm, |op| {
            matches!(
                op,
                Operator::TableGet { .. }
                    | Operator::TableSet { .. }
                    | Operator::TableFill { .. }
                    | Operator::TableCopy { .. }
                    | Operator::TableInit { .. }
                    | Operator::TableGrow { .. }
                    | Operator::TableSize { .. }
            )
        }));
        let refs = ref_funcs(&image.wasm);
        assert!(!refs.is_empty());
        for index in refs {
            assert!(
                (image.guest_lo..image.guest_hi).contains(&index),
                "ref.func {index} is outside guest functions {}..{}",
                image.guest_lo,
                image.guest_hi
            );
        }
    }

    #[test]
    fn table_grow_is_rejected() {
        let wasm = wat(r#"(module
                (memory (export "memory") 1)
                (table 1 funcref)
                (func (export "_start")
                    (drop (table.grow (ref.null func) (i32.const 0)))))"#);
        let err = transform(&wasm, &[], false).expect_err("table.grow");
        assert!(err.contains("table instructions"), "{err}");
    }

    #[test]
    fn duplicate_indirect_type_still_checks_exit() {
        let wasm = wat(r#"(module
                (type $a (func))
                (type $b (func))
                (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
                (memory (export "memory") 1)
                (table 1 funcref)
                (func $wrap (type $a)
                    (call $exit (i32.const 0)))
                (func (export "_start")
                    (call_indirect (type $b) (i32.const 0))
                    (unreachable))
                (elem (i32.const 0) $wrap))"#);
        let image = transform(&wasm, &[], false).expect("transform");
        let mut bodies = 0u32;
        let mut saw_exit_check = false;
        for payload in Parser::new(0).parse_all(&image.wasm) {
            let Ok(Payload::CodeSectionEntry(body)) = payload else {
                continue;
            };
            if bodies == 1 {
                for op in body.get_operators_reader().expect("operators") {
                    if matches!(op.expect("op"), Operator::GlobalGet { .. }) {
                        saw_exit_check = true;
                    }
                }
                break;
            }
            bodies += 1;
        }
        assert!(saw_exit_check, "the indirect exit check is missing");
    }

    #[test]
    fn ref_func_cannot_target_an_import() {
        let wasm = wat(r#"(module
                (import "wasi_snapshot_preview1" "fd_write"
                    (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (func (export "_start")
                    (drop (ref.func $fd_write))))"#);
        let err = transform(&wasm, &[], false).expect_err("import ref.func");
        assert!(err.contains("cannot target a shim or import"), "{err}");
    }

    #[test]
    fn a_wasi_command_exports_only_exec_and_inspect() {
        let wasm = wat(r#"(module
                (import "wasi_snapshot_preview1" "fd_write"
                    (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (data (i32.const 64) "hi")
                (func (export "_start")
                    (i32.store (i32.const 0) (i32.const 64))
                    (i32.store (i32.const 4) (i32.const 2))
                    (drop (call $fd_write
                        (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#);
        let image = transform(&wasm, b"aaaaa-aa", false).expect("transform");
        let mut names = Vec::new();
        for payload in Parser::new(0).parse_all(&image.wasm) {
            let Ok(Payload::ExportSection(reader)) = payload else {
                continue;
            };
            for export in reader {
                names.push(export.expect("export").name.to_string());
            }
        }
        assert_eq!(names, ["canister_update exec", "canister_inspect_message"]);
    }

    #[test]
    fn dropped_memory_init_runs_empty_copies_and_traps_the_rest() {
        let print_hi = r#"(module
                (import "wasi_snapshot_preview1" "fd_write"
                    (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (data $blob (i32.const 64) "hi")
                (func (export "_start")
                    (data.drop $blob)
                    (memory.init $blob (i32.const 0) (i32.const 0) (i32.const 0))
                    (i32.store (i32.const 0) (i32.const 64))
                    (i32.store (i32.const 4) (i32.const 2))
                    (drop (call $fd_write
                        (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;
        let at_end = r#"(module
                (import "wasi_snapshot_preview1" "fd_write"
                    (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (data $blob (i32.const 64) "hi")
                (func (export "_start")
                    (data.drop $blob)
                    (memory.init $blob (i32.const 65536) (i32.const 0) (i32.const 0))
                    (i32.store8 (i32.const 8) (i32.const 111))
                    (i32.store8 (i32.const 9) (i32.const 107))
                    (i32.store (i32.const 0) (i32.const 8))
                    (i32.store (i32.const 4) (i32.const 2))
                    (drop (call $fd_write
                        (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;
        let nonzero = r#"(module
                (memory (export "memory") 1)
                (data (i32.const 64) "hi")
                (func (export "_start")
                    (data.drop 0)
                    (memory.init 0 (i32.const 0) (i32.const 0) (i32.const 2))))"#;
        let past_end = r#"(module
                (memory (export "memory") 1)
                (data (i32.const 64) "hi")
                (func (export "_start")
                    (data.drop 0)
                    (memory.init 0 (i32.const 65537) (i32.const 0) (i32.const 0))))"#;
        let copied = exec_guest(print_hi).expect("empty copy");
        assert_eq!(stdout(&copied), b"hi");
        let at_size = exec_guest(at_end).expect("destination equal to memory size");
        assert_eq!(stdout(&at_size), b"ok");
        assert!(exec_guest(nonzero).is_err(), "a dropped segment is empty");
        assert!(exec_guest(past_end).is_err(), "destination past memory size traps");
    }

    #[test]
    fn a_wrapped_store_address_traps() {
        let guest = r#"(module
                (memory (export "memory") 1)
                (func (export "_start")
                    (i32.store8 offset=1 (i32.const -1) (i32.const 42))))"#;
        assert!(exec_guest(guest).is_err(), "a wrapped store must trap");
    }

    #[test]
    fn simd_memory_is_rejected() {
        let wasm = wat(r#"(module
                (memory (export "memory") 1)
                (func (export "_start")
                    (drop (v128.load (i32.const 0)))))"#);
        let err = transform(&wasm, &[], false).expect_err("v128.load");
        assert!(err.contains("simd memory"), "{err}");
    }

    #[test]
    fn table_size_is_rejected() {
        let wasm = wat(r#"(module
                (memory (export "memory") 1)
                (table 1 funcref)
                (func (export "_start")
                    (drop (table.size))))"#);
        let err = transform(&wasm, &[], false).expect_err("table.size");
        assert!(err.contains("table instructions"), "{err}");
    }

    #[test]
    fn call_indirect_cannot_reach_shim_functions() {
        let guest = r#"(module
                (type $t (func (result i32)))
                (import "wasi_snapshot_preview1" "fd_write"
                    (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (table 1 funcref)
                (func $guest (type $t) (i32.const 7))
                (func (export "_start")
                    (i32.store8 (i32.const 8) (call_indirect (type $t) (i32.const 0)))
                    (i32.store (i32.const 0) (i32.const 8))
                    (i32.store (i32.const 4) (i32.const 1))
                    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8))))
                (elem (i32.const 0) $guest))"#;
        let image = transform(&wat(guest), &[], false).expect("transform");
        let refs = ref_funcs(&image.wasm);
        assert!(!refs.is_empty());
        for index in refs {
            assert!(
                (image.guest_lo..image.guest_hi).contains(&index),
                "call_indirect element {index} is a shim"
            );
        }
        assert!(has_table_op(&image.wasm, |op| {
            matches!(op, Operator::CallIndirect { .. })
        }));
        let printed = exec_guest(guest).expect("call_indirect");
        assert_eq!(stdout(&printed), &[7]);
    }

    #[test]
    fn random_get_matches_the_chacha20_crate() {
        let seeds = [
            [0u8; 32],
            [0x5a; 32],
            {
                let mut seed = [0u8; 32];
                for (index, byte) in seed.iter_mut().enumerate() {
                    *byte = index as u8;
                }
                seed
            },
            [0xff; 32],
        ];
        let lengths = [1usize, 3, 63, 64, 65, 100, 200, 257];
        for seed in seeds {
            for len in lengths {
                let guest = format!(
                    r#"(module
                        (import "wasi_snapshot_preview1" "random_get" (func $r (param i32 i32) (result i32)))
                        (import "wasi_snapshot_preview1" "fd_write" (func $w (param i32 i32 i32 i32) (result i32)))
                        (memory (export "memory") 1)
                        (func (export "_start")
                            (if (call $r (i32.const 64) (i32.const {len})) (then unreachable))
                            (i32.store (i32.const 0) (i32.const 64))
                            (i32.store (i32.const 4) (i32.const {len}))
                            (drop (call $w (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#
                );
                let reply = call(&mut open(&guest).expect("open"), &seed, &[]).expect("random_get");
                let mut rng = ZeroizingChaCha20::from_seed(&seed);
                let mut expected = vec![0u8; len];
                rng.fill_bytes(&mut expected);
                assert_eq!(stdout(&reply), expected.as_slice(), "len {len}");
            }
        }
        let continued = r#"(module
                (import "wasi_snapshot_preview1" "random_get" (func $r (param i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "fd_write" (func $w (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (func (export "_start")
                    (if (call $r (i32.const 64) (i32.const 1)) (then unreachable))
                    (if (call $r (i32.const 65) (i32.const 63)) (then unreachable))
                    (if (call $r (i32.const 128) (i32.const 65)) (then unreachable))
                    (if (call $r (i32.const 193) (i32.const 128)) (then unreachable))
                    (i32.store (i32.const 0) (i32.const 64))
                    (i32.store (i32.const 4) (i32.const 257))
                    (drop (call $w (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;
        let seed = [0x5a; 32];
        let reply = call(&mut open(continued).expect("open"), &seed, &[]).expect("continued");
        let mut rng = ZeroizingChaCha20::from_seed(&seed);
        let mut expected = vec![0u8; 257];
        rng.fill_bytes(&mut expected);
        assert_eq!(stdout(&reply), expected.as_slice());
    }

    #[test]
    fn the_next_run_starts_with_clean_memory_globals_and_stable() {
        let guest = r#"(module
                (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
                (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
                (memory (export "memory") 1)
                (global $g (mut i32) (i32.const 3))
                (data (i32.const 320) "\11\11\11\11\11\11\11\11")
                (func (export "_start")
                    (local $n i32)
                    (i32.store (i32.const 0) (i32.const 320))
                    (i32.store (i32.const 4) (i32.const 8))
                    (drop (call $fd_read (i32.const 0) (i32.const 0) (i32.const 1) (i32.const 16)))
                    (local.set $n (i32.load (i32.const 16)))
                    (i32.store8 (i32.const 400) (global.get $g))
                    (i32.store8 (i32.const 401) (i32.load8_u (i32.const 200)))
                    (i32.store8 (i32.const 402) (local.get $n))
                    (i32.store8 (i32.const 403) (i32.load8_u (i32.const 320)))
                    (drop (memory.grow (i32.const 1)))
                    (i32.store8 (i32.const 404) (i32.load8_u (i32.const 65536)))
                    (global.set $g (i32.const 9))
                    (i32.store8 (i32.const 200) (i32.const 171))
                    (i32.store8 (i32.const 65536) (i32.const 205))
                    (i32.store (i32.const 0) (i32.const 400))
                    (i32.store (i32.const 4) (i32.const 5))
                    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))"#;
        let mut session = open(guest).expect("open");
        let first = call(&mut session, &[0; 32], b"SECRET!!").expect("first");
        assert_eq!(stdout(&first), &[3, 0, 8, b'S', 0]);
        let mut low = [0u8; 1];
        let mut high = [0u8; 1];
        session.memory.read(&session.store, 200, &mut low).expect("low");
        session.memory.read(&session.store, 65536, &mut high).expect("high");
        assert_eq!(low, [0]);
        assert_eq!(high, [0]);
        assert_eq!(&session.store.data().stable[..8], &[0; 8]);
        let second = call(&mut session, &[0; 32], &[]).expect("second");
        assert_eq!(stdout(&second), &[3, 0, 0, 0x11, 0]);
    }

    /// Writes one transform of `TEEVM_MEASURE_GUEST` for the WASI preview 2 spike.
    /// Inert in the normal suite.
    #[test]
    fn measure_guest_image_when_asked() {
        let Ok(path) = std::env::var("TEEVM_MEASURE_GUEST") else {
            return;
        };
        let wasm = std::fs::read(&path).unwrap_or_else(|error| panic!("read {path}: {error}"));
        let out = std::env::var("TEEVM_MEASURE_OUT").unwrap_or_else(|_| "/tmp/teevm-measure.txt".to_string());
        std::fs::write(&out, super::describe_guest_image(&wasm)).unwrap_or_else(|error| panic!("write {out}: {error}"));
    }
}
