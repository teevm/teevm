//! Turns a WASI command into a program canister Wasm module.

use std::borrow::Cow;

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
// Matches WASM_FUNCTION_COMPLEXITY_LIMIT and wasm_function_complexity in
// dfinity/ic rs/embedders/src/wasm_utils/validation.rs @ 91557bb73f70a9f98c18613c0e68f4d40c3b6bd8.
const MAX_FUNCTION_COMPLEXITY: u64 = 1_000_000;
const WASI: &str = "wasi_snapshot_preview1";

/// Transformed program-canister Wasm image and layout metadata.
#[derive(Debug)]
pub struct ProgramImage {
    /// Transformed program-canister Wasm bytes.
    pub wasm: Vec<u8>,
    /// Initial linear memory pages (64 KiB each).
    pub initial_pages: u32,
    /// First guest function index in the program canister.
    pub guest_lo: u32,
    /// First shim function index in the program canister.
    pub guest_hi: u32,
}

pub(crate) fn transform_guest(wasm: &[u8], principal: &[u8]) -> Result<ProgramImage, String> {
    transform_with_chacha(wasm, principal, false, super::chacha_link::EMBEDDED_CHACHA_WASM)
}

pub(crate) fn transform_with_chacha(
    wasm: &[u8],
    principal: &[u8],
    export_memory: bool,
    chacha_wasm: &[u8],
) -> Result<ProgramImage, String> {
    transform(wasm, principal, export_memory, chacha_wasm)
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
}

pub(super) fn transform(
    wasm: &[u8],
    principal: &[u8],
    export_memory: bool,
    chacha_wasm: &[u8],
) -> Result<ProgramImage, String> {
    let guest = parse(wasm)?;
    validate_guest(&guest)?;
    let ic0 = Ic0::from_base();
    let defined = u32::try_from(guest.func_types.len()).map_err(|_| "too many functions".to_string())?;
    let import_count = u32::try_from(guest.imports.len()).map_err(|_| "too many imports".to_string())?;
    let funcs = Funcs::plan(ic0.count + defined, chacha_wasm);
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
    let shim = shim::emit(
        &Layout {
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
        },
        chacha_wasm,
    )?;
    let extra_base = u32::try_from(guest.types.len() + ic0.count as usize + shim.sigs.len())
        .map_err(|_| "too many types".to_string())?;
    let bodies = rewrite_bodies(&guest, &mut map, &in_set, &extras, extra_base)?;
    let image = assemble(&guest, &mut map, &shim, &extras, &bodies, &prepared, export_memory)?;
    validate_image(&image)?;
    check_code_section(&image)?;
    check_function_complexity(&image)?;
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
                for import in section.into_imports() {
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

fn needs_memory_scratch(body: &FunctionBody<'_>) -> bool {
    let Ok(reader) = body.get_operators_reader() else {
        return false;
    };
    reader
        .into_iter()
        .flatten()
        .any(|op| is_guarded_store(&op) || matches!(op, Operator::MemoryInit { .. }))
}

fn is_guarded_store(op: &Operator<'_>) -> bool {
    matches!(
        op,
        Operator::I32Store { .. }
            | Operator::I64Store { .. }
            | Operator::F32Store { .. }
            | Operator::F64Store { .. }
            | Operator::I32Store8 { .. }
            | Operator::I32Store16 { .. }
            | Operator::I64Store8 { .. }
            | Operator::I64Store16 { .. }
            | Operator::I64Store32 { .. }
    )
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

fn emit_guarded_memory(function: &mut Function, funcs: &Funcs, scratch: u32, op: &Operator<'_>) -> Result<(), String> {
    let i32_local = scratch;
    let i64_local = scratch + 3;
    let f32_local = scratch + 4;
    let f64_local = scratch + 5;
    match op.clone() {
        Operator::MemoryFill { mem } => {
            if mem != 0 {
                return Err("memory.fill must use memory 0".to_string());
            }
            function.instruction(&Instruction::Call(funcs.memory_fill));
        }
        Operator::MemoryCopy { dst_mem, src_mem } => {
            if dst_mem != 0 || src_mem != 0 {
                return Err("memory.copy must use memory 0".to_string());
            }
            function.instruction(&Instruction::Call(funcs.memory_copy));
        }
        other => {
            let (memarg, size, kind) = memory_access(&other)?;
            if memarg.target != wasmparser::MemArgTarget::Memory(0) || memarg.ordering.is_some() {
                return Err("a guest memory instruction must use memory 0".to_string());
            }
            let offset = i32::try_from(memarg.offset).map_err(|_| "memory offset does not fit in i32".to_string())?;
            if !matches!(kind, Access::Load) {
                function.instruction(&Instruction::LocalSet(value_local(
                    kind, i32_local, i64_local, f32_local, f64_local,
                )));
            }
            if offset == 0 {
                let check = funcs
                    .check_fixed(size)
                    .ok_or_else(|| "unsupported guest memory access width".to_string())?;
                function.instruction(&Instruction::Call(check));
            } else {
                let end_offset = (offset as u32).wrapping_add(size as u32) as i32;
                function.instruction(&Instruction::I32Const(end_offset));
                function.instruction(&Instruction::Call(funcs.check_range));
            }
            if !matches!(kind, Access::Load) {
                function.instruction(&Instruction::LocalGet(value_local(
                    kind, i32_local, i64_local, f32_local, f64_local,
                )));
            }
            function.instruction(&access_insn(&other, memarg.offset)?);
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
        target: wasm_encoder::MemArgTarget::Memory(0),
        ordering: None,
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
    function.instruction(&Instruction::LocalGet(scratch));
    function.instruction(&Instruction::LocalGet(len));
    function.instruction(&Instruction::Call(map.funcs.check_range));
    function.instruction(&Instruction::LocalGet(src));
    function.instruction(&Instruction::LocalGet(len));
    function.instruction(&Instruction::MemoryInit { mem: 0, data_index });
    function.instruction(&Instruction::Else);
    function.instruction(&Instruction::LocalGet(scratch));
    function.instruction(&Instruction::LocalGet(src));
    function.instruction(&Instruction::LocalGet(len));
    function.instruction(&Instruction::Call(map.funcs.check_dropped_init));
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
        let need_scratch = needs_memory_scratch(body);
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
        if need_scratch {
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
                        emit_guarded_memory(&mut function, &map.funcs, scratch, &other)?;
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

fn operator_complexity(op: &Operator<'_>) -> u64 {
    use Operator::*;
    match op {
        Block { .. }
        | Loop { .. }
        | If { .. }
        | Br { .. }
        | BrIf { .. }
        | BrTable { .. }
        | Call { .. }
        | CallIndirect { .. }
        | MemoryGrow { .. } => 50,
        TableGet { .. } => 14,
        RefFunc { .. } => 8,
        RefIsNull => 6,
        I32TruncF32S | I32TruncF32U | I32TruncF64S | I32TruncF64U | I64ExtendI32S | I64ExtendI32U | I64TruncF32S
        | I64TruncF32U | I64TruncF64S | I64TruncF64U | F32ConvertI32S | F32ConvertI32U | F32ConvertI64S
        | F32ConvertI64U | F32DemoteF64 | F64ConvertI32S | F64ConvertI32U | F64ConvertI64S | F64ConvertI64U => 5,
        F32Neg | F32Abs | F64Neg | F64Abs | MemoryCopy { .. } => 4,
        F32Copysign
        | F64Copysign
        | F64Eq
        | I32RemU
        | I32RemS
        | I64RemU
        | I64RemS
        | I32DivU
        | I32DivS
        | I64DivU
        | I64DivS
        | MemoryFill { .. }
        | I32Load { .. }
        | I64Load { .. }
        | F32Load { .. }
        | F64Load { .. }
        | I32Load8S { .. }
        | I32Load8U { .. }
        | I32Load16S { .. }
        | I32Load16U { .. }
        | I64Load8S { .. }
        | I64Load8U { .. }
        | I64Load16S { .. }
        | I64Load16U { .. }
        | I64Load32S { .. }
        | I64Load32U { .. }
        | I32TruncSatF32S
        | I32TruncSatF32U
        | I32TruncSatF64S
        | I32TruncSatF64U
        | I64TruncSatF32S
        | I64TruncSatF32U
        | I64TruncSatF64S
        | I64TruncSatF64U => 3,
        GlobalGet { .. }
        | I32Popcnt
        | I64Popcnt
        | Select
        | MemorySize { .. }
        | I32Store { .. }
        | I32Store16 { .. }
        | I32Store8 { .. }
        | I64Store { .. }
        | I64Store32 { .. }
        | I64Store16 { .. }
        | I64Store8 { .. }
        | F64Store { .. }
        | F32Store { .. }
        | I32Eqz
        | I32Eq
        | I32Ne
        | I32LtS
        | I32LtU
        | I32GtS
        | I32GtU
        | I32LeS
        | I32LeU
        | I32GeS
        | I32GeU
        | I64Eqz
        | I64Eq
        | I64Ne
        | I64LtS
        | I64LtU
        | I64GtS
        | I64GtU
        | I64LeS
        | I64LeU
        | I64GeS
        | I64GeU
        | F32Eq
        | F32Ne
        | F32Lt
        | F32Gt
        | F32Le
        | F32Ge
        | F64Ne
        | F64Lt
        | F64Gt
        | F64Le
        | F64Ge
        | F32Ceil
        | F64Ceil
        | F32Floor
        | F64Floor
        | F32Sqrt
        | F64Sqrt
        | F32Trunc
        | F64Trunc
        | I32ReinterpretF32
        | I64ReinterpretF64
        | F32ReinterpretI32
        | F64ReinterpretI64
        | I32WrapI64
        | I32Extend8S
        | I32Extend16S
        | I64Extend8S
        | I64Extend16S
        | I64Extend32S
        | F64PromoteF32 => 2,
        _ => 1,
    }
}

fn function_complexities(wasm: &[u8]) -> Result<Vec<(u32, u64)>, String> {
    let mut func_index = 0u32;
    let mut scores = Vec::new();
    for payload in Parser::new(0).parse_all(wasm) {
        let payload = payload.map_err(|err| format!("transformed Wasm is invalid: {err}"))?;
        match payload {
            Payload::ImportSection(section) => {
                for import in section.into_imports() {
                    let import = import.map_err(|err| format!("transformed Wasm is invalid: {err}"))?;
                    if matches!(import.ty, TypeRef::Func(_)) {
                        func_index = func_index.saturating_add(1);
                    }
                }
            }
            Payload::CodeSectionEntry(body) => {
                let mut score = 0u64;
                for op in body
                    .get_operators_reader()
                    .map_err(|err| format!("transformed Wasm is invalid: {err}"))?
                {
                    let op = op.map_err(|err| format!("transformed Wasm is invalid: {err}"))?;
                    score = score.saturating_add(operator_complexity(&op));
                }
                scores.push((func_index, score));
                func_index = func_index.saturating_add(1);
            }
            _ => {}
        }
    }
    Ok(scores)
}

fn check_function_complexity(wasm: &[u8]) -> Result<(), String> {
    let offenders: Vec<(u32, u64)> = function_complexities(wasm)?
        .into_iter()
        .filter(|&(_, score)| score > MAX_FUNCTION_COMPLEXITY)
        .collect();
    match offenders.as_slice() {
        [] => Ok(()),
        [(index, score)] => Err(format!(
            "transformed function {index} has complexity {score}, above the {MAX_FUNCTION_COMPLEXITY} IC limit"
        )),
        many => {
            let shown: Vec<String> = many
                .iter()
                .take(8)
                .map(|(index, score)| format!("{index} ({score})"))
                .collect();
            let extra = many.len().saturating_sub(8);
            if extra > 0 {
                Err(format!(
                    "transformed functions {} and {extra} more exceed the {MAX_FUNCTION_COMPLEXITY} IC complexity limit",
                    shown.join(", ")
                ))
            } else {
                Err(format!(
                    "transformed functions {} exceed the {MAX_FUNCTION_COMPLEXITY} IC complexity limit",
                    shown.join(", ")
                ))
            }
        }
    }
}

#[cfg(test)]
pub(super) fn max_function_complexity(wasm: &[u8]) -> Result<(u32, u64), String> {
    Ok(function_complexities(wasm)?
        .into_iter()
        .max_by_key(|&(_, score)| score)
        .unwrap_or((0, 0)))
}

#[cfg(test)]
pub(super) fn code_section_size(wasm: &[u8]) -> u32 {
    for payload in Parser::new(0).parse_all(wasm) {
        if let Ok(Payload::CodeSectionStart { size, .. }) = payload {
            return size;
        }
    }
    0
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

fn show(err: reencode::Error<String>) -> String {
    match err {
        reencode::Error::UserError(message) => message,
        reencode::Error::ParseError(err) => format!("invalid Wasm: {err}"),
        other => other.to_string(),
    }
}
