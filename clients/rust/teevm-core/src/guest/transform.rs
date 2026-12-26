//! Turns a WASI command into a program canister Wasm module.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use wasm_encoder::reencode::{self, Reencode};
use wasm_encoder::{
    CodeSection, ConstExpr, DataCountSection, DataSection, ElementSection, Elements, Encode, EntityType, ExportKind,
    ExportSection, Function, FunctionSection, GlobalSection, GlobalType, ImportSection, Instruction, MemArg,
    MemorySection, MemoryType, Module, RefType, TableSection, TableType, TypeSection, ValType,
};
use wasmparser::{
    DataKind, Element, ElementItems, ElementKind, Encoding, ExternalKind, FunctionBody, Operator, Parser, Payload,
    TypeRef, ValidPayload, Validator,
};

use super::shim::{self, ActiveData, ActiveElem, Funcs, Globals, Ic0, Layout, MutableGlobal};

const MAX_TABLES: usize = 4;
const MAX_TABLE_ENTRIES: u64 = 65_536;
const MAX_FUNCTIONS: usize = 50_000;
const MAX_CODE_SECTION: u32 = 12 * 1024 * 1024;
// Matches WASM_FUNCTION_SIZE_LIMIT, MAX_WASM_FUNCTION_NUM_LOCALS, WASM_FUNCTION_COMPLEXITY_LIMIT,
// and wasm_function_complexity in dfinity/ic rs/embedders/src/wasm_utils/validation.rs.
const MAX_FUNCTION_SIZE: u64 = 1_000_000;
const MAX_FUNCTION_LOCALS: u64 = 10_000;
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
    guest_globals: u32,
    flag_globals: Vec<u32>,
    data_segments: u32,
    funcs: Funcs,
    globals: Globals,
    /// Encoder result types, indexed like the guest type section.
    results: Vec<Vec<ValType>>,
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
        guest_globals: global_base,
        flag_globals: flag_globals.clone(),
        data_segments: u32::try_from(guest.data.len()).unwrap_or(0),
        funcs,
        globals,
        results: Vec::new(),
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
    let table_funcs = active_table_funcs(&guest)?;
    let in_set = reachability(&guest, &table_funcs)?;
    let extras = block_types(&guest, &in_set, &table_funcs, &mut map)?;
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
    let total_functions = usize::try_from(ic0.count)
        .unwrap_or(usize::MAX)
        .saturating_add(guest.func_types.len())
        .saturating_add(shim.bodies.len());
    if total_functions > MAX_FUNCTIONS {
        return Err(format!(
            "transformed module has {total_functions} functions, above the {MAX_FUNCTIONS} IC limit"
        ));
    }
    let extra_base = u32::try_from(guest.types.len() + ic0.count as usize + shim.sigs.len())
        .map_err(|_| "too many types".to_string())?;
    let bodies = rewrite_bodies(
        &guest,
        &mut map,
        &in_set,
        &table_funcs,
        &extras,
        extra_base,
        MemoryBounds {
            initial_bytes: initial_pages * 65_536,
            max_bytes: page_limit * 65_536,
        },
    )?;
    let image = assemble(&guest, &mut map, &shim, &extras, &bodies, &prepared, export_memory)?;
    validate_image(&image)?;
    check_code_section(&image)?;
    check_function_locals_and_size(&image)?;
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

impl OwnedItems {
    fn len(&self) -> usize {
        match self {
            OwnedItems::Functions(items) => items.len(),
            OwnedItems::Expressions(items) => items.len(),
        }
    }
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
        if !matches!(
            global.ty.content_type,
            wasmparser::ValType::I32 | wasmparser::ValType::I64 | wasmparser::ValType::F32 | wasmparser::ValType::F64
        ) {
            return Err(format!("unsupported global type: {:?}", global.ty.content_type));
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
            } => {
                let table_index = table_index.unwrap_or(0);
                let items = own_items(map, element.items)?;
                check_active_elem_bounds(guest, table_index, &offset_expr, items.len())?;
                (false, items, Some((table_index, encode_expr(map, &offset_expr)?)))
            }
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

fn check_active_elem_bounds(
    guest: &Guest<'_>,
    table_index: u32,
    offset_expr: &wasmparser::ConstExpr<'_>,
    item_count: usize,
) -> Result<(), String> {
    let table = guest
        .tables
        .get(table_index as usize)
        .ok_or_else(|| format!("active element references missing table {table_index}"))?;
    let mut reader = offset_expr.get_operators_reader();
    let offset = match (reader.read(), reader.read()) {
        (Ok(Operator::I32Const { value }), Ok(Operator::End)) if reader.eof() => u64::from(value as u32),
        _ => return Err("active element offset must be an i32 constant".to_string()),
    };
    let count = u64::try_from(item_count).unwrap_or(u64::MAX);
    if offset.checked_add(count).is_none_or(|end| end > table.initial) {
        return Err(format!(
            "active element segment at offset {offset} with {count} entries exceeds table {table_index} initial size {}",
            table.initial
        ));
    }
    Ok(())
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

fn active_table_funcs(guest: &Guest<'_>) -> Result<HashSet<u32>, String> {
    let mut set = HashSet::new();
    for element in &guest.elements {
        if !matches!(element.kind, ElementKind::Active { .. }) {
            continue;
        }
        match element.items.clone() {
            ElementItems::Functions(reader) => {
                for func in reader {
                    set.insert(func.map_err(|err| format!("invalid element: {err}"))?);
                }
            }
            ElementItems::Expressions(_, reader) => {
                for expr in reader {
                    let expr = expr.map_err(|err| format!("invalid element: {err}"))?;
                    for op in expr.get_operators_reader() {
                        if let Operator::RefFunc { function_index } =
                            op.map_err(|err| format!("invalid element: {err}"))?
                        {
                            set.insert(function_index);
                        }
                    }
                }
            }
        }
    }
    Ok(set)
}

fn reachability(guest: &Guest<'_>, table_funcs: &HashSet<u32>) -> Result<Vec<bool>, String> {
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
                Operator::BrOnNull { .. }
                | Operator::BrOnNonNull { .. }
                | Operator::CallRef { .. }
                | Operator::ReturnCallRef { .. } => {
                    return Err("typed function reference instructions are not allowed".to_string());
                }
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
            let indirect_exit = indirect[func].iter().any(|ty| {
                table_funcs.iter().any(|&other| {
                    let other = other as usize;
                    in_set.get(other).copied().unwrap_or(false) && same_func_type(guest, type_of(other), *ty)
                })
            });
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

fn block_types(
    guest: &Guest<'_>,
    in_set: &[bool],
    table_funcs: &HashSet<u32>,
    map: &mut Map,
) -> Result<Vec<Vec<ValType>>, String> {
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
                Operator::CallIndirect { type_index, .. } if type_can_exit(guest, in_set, table_funcs, type_index) => {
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

fn type_can_exit(guest: &Guest<'_>, in_set: &[bool], table_funcs: &HashSet<u32>, ty: u32) -> bool {
    let imports = guest.imports.len();
    table_funcs.iter().any(|&func| {
        let func = func as usize;
        let func_ty = if func < imports {
            guest.imports[func].1
        } else {
            guest.func_types[func - imports]
        };
        in_set.get(func).copied().unwrap_or(false) && same_func_type(guest, func_ty, ty)
    })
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

fn is_scalar_memory(op: &Operator<'_>) -> bool {
    is_guarded_memory(op) && !matches!(op, Operator::MemoryFill { .. } | Operator::MemoryCopy { .. })
}

struct LocalTypes {
    params: Vec<ValType>,
    /// Prefix-summed `(end_local_index_exclusive, ValType)` for declared locals.
    runs: Vec<(u32, ValType)>,
}

impl LocalTypes {
    fn is_i32(&self, local_index: u32) -> bool {
        if let Some(&ty) = self.params.get(local_index as usize) {
            return ty == ValType::I32;
        }
        let pos = self.runs.partition_point(|&(end, _)| end <= local_index);
        self.runs.get(pos).is_some_and(|&(_, ty)| ty == ValType::I32)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SymVal {
    Local(u32),
    Const(u32),
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StackSlot {
    Local { index: u32, clock: u32 },
    Const(u32),
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameKind {
    Func,
    Block,
    Loop,
    If,
}

#[derive(Clone, Copy)]
struct StackFrame {
    stack_base: usize,
    param_arity: usize,
    result_arity: usize,
    entry_unreachable: bool,
    unreachable: bool,
}

struct SymStack<'a> {
    local_types: &'a LocalTypes,
    write_clock: HashMap<u32, u32>,
    stack: Vec<StackSlot>,
    frames: Vec<StackFrame>,
}

impl<'a> SymStack<'a> {
    fn new(local_types: &'a LocalTypes) -> Self {
        Self {
            local_types,
            write_clock: HashMap::new(),
            stack: Vec::new(),
            frames: vec![StackFrame {
                stack_base: 0,
                param_arity: 0,
                result_arity: 0,
                entry_unreachable: false,
                unreachable: false,
            }],
        }
    }

    fn is_unreachable(&self) -> bool {
        self.frames.last().is_some_and(|f| f.unreachable)
    }

    fn stack_base(&self) -> usize {
        self.frames.last().map_or(0, |f| f.stack_base)
    }

    fn pop(&mut self) -> SymVal {
        if self.is_unreachable() || self.stack.len() <= self.stack_base() {
            return SymVal::Unknown;
        }
        match self.stack.pop().unwrap_or(StackSlot::Unknown) {
            StackSlot::Local { index, clock } => {
                if self.write_clock.get(&index).copied().unwrap_or(0) == clock {
                    SymVal::Local(index)
                } else {
                    SymVal::Unknown
                }
            }
            StackSlot::Const(c) => SymVal::Const(c),
            StackSlot::Unknown => SymVal::Unknown,
        }
    }

    fn pop_n(&mut self, n: usize) {
        for _ in 0..n {
            self.pop();
        }
    }

    fn push_slot(&mut self, slot: StackSlot) {
        if !self.is_unreachable() {
            self.stack.push(slot);
        }
    }

    fn push_local(&mut self, local_index: u32) {
        if self.local_types.is_i32(local_index) {
            let clock = self.write_clock.get(&local_index).copied().unwrap_or(0);
            self.push_slot(StackSlot::Local {
                index: local_index,
                clock,
            });
        } else {
            self.push_slot(StackSlot::Unknown);
        }
    }

    fn push_unknown(&mut self, n: usize) {
        if !self.is_unreachable() {
            for _ in 0..n {
                self.stack.push(StackSlot::Unknown);
            }
        }
    }

    fn bump_write_clock(&mut self, local_index: u32) {
        let entry = self.write_clock.entry(local_index).or_insert(0);
        *entry = entry.wrapping_add(1);
    }

    fn block_arity(guest: &Guest<'_>, blockty: wasmparser::BlockType) -> (usize, usize) {
        match blockty {
            wasmparser::BlockType::Empty => (0, 0),
            wasmparser::BlockType::Type(_) => (0, 1),
            wasmparser::BlockType::FuncType(ty_idx) => guest
                .types
                .get(ty_idx as usize)
                .map_or((0, 0), |ty| (ty.params().len(), ty.results().len())),
        }
    }

    fn step(&mut self, op: &Operator<'_>, guest: &Guest<'_>) {
        match op {
            Operator::Block { blockty } | Operator::Loop { blockty } => {
                let (params, results) = Self::block_arity(guest, *blockty);
                self.pop_n(params);
                let stack_base = self.stack.len();
                let parent_unreach = self.is_unreachable();
                self.frames.push(StackFrame {
                    stack_base,
                    param_arity: params,
                    result_arity: results,
                    entry_unreachable: parent_unreach,
                    unreachable: parent_unreach,
                });
                self.push_unknown(params);
            }
            Operator::If { blockty } => {
                self.pop();
                let (params, results) = Self::block_arity(guest, *blockty);
                self.pop_n(params);
                let stack_base = self.stack.len();
                let parent_unreach = self.is_unreachable();
                self.frames.push(StackFrame {
                    stack_base,
                    param_arity: params,
                    result_arity: results,
                    entry_unreachable: parent_unreach,
                    unreachable: parent_unreach,
                });
                self.push_unknown(params);
            }
            Operator::Else => {
                if let Some(frame) = self.frames.last_mut() {
                    let base = frame.stack_base;
                    let params = frame.param_arity;
                    frame.unreachable = frame.entry_unreachable;
                    self.stack.truncate(base);
                    self.push_unknown(params);
                }
            }
            Operator::End => {
                if self.frames.len() > 1 {
                    let frame = self.frames.pop().unwrap();
                    self.stack.truncate(frame.stack_base);
                    self.push_unknown(frame.result_arity);
                }
            }
            Operator::Br { .. }
            | Operator::Unreachable
            | Operator::Return
            | Operator::ReturnCall { .. }
            | Operator::ReturnCallIndirect { .. } => {
                if let Some(frame) = self.frames.last_mut() {
                    frame.unreachable = true;
                    let base = frame.stack_base;
                    self.stack.truncate(base);
                }
            }
            Operator::BrIf { .. } => {
                self.pop();
            }
            Operator::BrTable { .. } => {
                self.pop();
                if let Some(frame) = self.frames.last_mut() {
                    frame.unreachable = true;
                    let base = frame.stack_base;
                    self.stack.truncate(base);
                }
            }
            Operator::LocalGet { local_index } => {
                self.push_local(*local_index);
            }
            Operator::LocalSet { local_index } => {
                self.pop();
                self.bump_write_clock(*local_index);
            }
            Operator::LocalTee { local_index } => {
                self.pop();
                self.bump_write_clock(*local_index);
                self.push_local(*local_index);
            }
            Operator::I32Const { value } => {
                self.push_slot(StackSlot::Const(*value as u32));
            }
            Operator::Call { function_index } => {
                let ty_idx = if (*function_index as usize) < guest.imports.len() {
                    guest.imports[*function_index as usize].1
                } else {
                    guest.func_types[*function_index as usize - guest.imports.len()]
                };
                if let Some(ty) = guest.types.get(ty_idx as usize) {
                    self.pop_n(ty.params().len());
                    self.push_unknown(ty.results().len());
                } else {
                    self.stack.truncate(self.stack_base());
                }
            }
            Operator::CallIndirect { type_index, .. } => {
                if let Some(ty) = guest.types.get(*type_index as usize) {
                    self.pop_n(ty.params().len() + 1);
                    self.push_unknown(ty.results().len());
                } else {
                    self.stack.truncate(self.stack_base());
                }
            }
            other => {
                if let Some((pops, pushes)) = simple_stack_effect(other) {
                    self.pop_n(pops);
                    self.push_unknown(pushes);
                } else {
                    self.stack.truncate(self.stack_base());
                }
            }
        }
    }
}

// Cap per-frame tracked locals and per-function map work so control-flow joins stay O(N) bounded.
const MAX_TRACKED_LOCALS: usize = 256;

type CheckedMap = Rc<HashMap<u32, u64>>;

#[derive(Clone)]
struct BlockFrame {
    kind: FrameKind,
    entry_unreachable: bool,
    unreachable: bool,
    saw_else: bool,
    checked: CheckedMap,
    saved_checked: CheckedMap,
    exit_checked: Option<CheckedMap>,
}

fn local_written_in(local_writes: &HashMap<u32, Vec<usize>>, local: u32, start: usize, end: usize) -> bool {
    let Some(writes) = local_writes.get(&local) else {
        return false;
    };
    let pos = writes.partition_point(|&w| w <= start);
    writes.get(pos).is_some_and(|&w| w < end)
}

fn meet_into(dst: &mut Option<CheckedMap>, src: &CheckedMap, empty: &CheckedMap, work_budget: &mut usize) {
    match dst {
        None => *dst = Some(Rc::clone(src)),
        Some(map_rc) => {
            if Rc::ptr_eq(map_rc, src) || map_rc.is_empty() {
                return;
            }
            if src.is_empty() {
                *map_rc = Rc::clone(empty);
                return;
            }
            let cost = map_rc.len();
            if *work_budget < cost {
                *work_budget = 0;
                *map_rc = Rc::clone(empty);
                return;
            }
            *work_budget -= cost;
            Rc::make_mut(map_rc).retain(|k, v| {
                if let Some(&sv) = src.get(k) {
                    *v = (*v).min(sv);
                    true
                } else {
                    false
                }
            });
        }
    }
}

struct BoundsTracker<'a> {
    sym: SymStack<'a>,
    loop_end: HashMap<usize, usize>,
    local_writes: HashMap<u32, Vec<usize>>,
    empty_checked: CheckedMap,
    work_budget: usize,
    frames: Vec<BlockFrame>,
}

impl<'a> BoundsTracker<'a> {
    fn new(ops: &[Operator<'_>], local_types: &'a LocalTypes, has_scalar_mem: bool) -> Self {
        let mut loop_end: HashMap<usize, usize> = HashMap::new();
        let mut local_writes: HashMap<u32, Vec<usize>> = HashMap::new();
        if has_scalar_mem {
            let mut open_kinds: Vec<(bool, usize)> = Vec::new();
            let mut open_loop_depth: usize = 0;
            for (idx, op) in ops.iter().enumerate() {
                match op {
                    Operator::Loop { .. } => {
                        open_kinds.push((true, idx));
                        open_loop_depth += 1;
                    }
                    Operator::Block { .. } | Operator::If { .. } => {
                        open_kinds.push((false, idx));
                    }
                    Operator::End => {
                        if let Some((true, loop_start)) = open_kinds.pop() {
                            open_loop_depth = open_loop_depth.saturating_sub(1);
                            loop_end.insert(loop_start, idx);
                        }
                    }
                    Operator::LocalSet { local_index } | Operator::LocalTee { local_index } if open_loop_depth > 0 => {
                        local_writes.entry(*local_index).or_default().push(idx);
                    }
                    _ => {}
                }
            }
        }
        let empty_checked = Rc::new(HashMap::new());
        Self {
            sym: SymStack::new(local_types),
            loop_end,
            local_writes,
            work_budget: ops.len().saturating_mul(16).max(4_096),
            frames: vec![BlockFrame {
                kind: FrameKind::Func,
                entry_unreachable: false,
                unreachable: false,
                saw_else: false,
                checked: Rc::clone(&empty_checked),
                saved_checked: Rc::clone(&empty_checked),
                exit_checked: None,
            }],
            empty_checked,
        }
    }

    fn charge_work(&mut self, units: usize) -> bool {
        if self.work_budget >= units {
            self.work_budget -= units;
            true
        } else {
            self.work_budget = 0;
            false
        }
    }

    fn is_unreachable(&self) -> bool {
        self.frames.last().is_some_and(|f| f.unreachable)
    }

    fn pop(&mut self) -> SymVal {
        self.sym.pop()
    }

    fn pop_n(&mut self, n: usize) {
        self.sym.pop_n(n);
    }

    fn push_unknown(&mut self, n: usize) {
        self.sym.push_unknown(n);
    }

    fn checked(&self, local_index: u32) -> u64 {
        if self.is_unreachable() {
            return 0;
        }
        self.frames
            .last()
            .and_then(|f| f.checked.get(&local_index).copied())
            .unwrap_or(0)
    }

    fn record_checked(&mut self, local_index: u32, end: u64) {
        if self.is_unreachable() {
            return;
        }
        let Some(frame) = self.frames.last() else {
            return;
        };
        if let Some(&existing) = frame.checked.get(&local_index) {
            if end <= existing {
                return;
            }
        } else if frame.checked.len() >= MAX_TRACKED_LOCALS {
            return;
        }
        if Rc::strong_count(&frame.checked) > 1 {
            let cost = frame.checked.len();
            if !self.charge_work(cost) {
                if let Some(frame) = self.frames.last_mut() {
                    frame.checked = Rc::clone(&self.empty_checked);
                }
                return;
            }
        }
        if let Some(frame) = self.frames.last_mut() {
            Rc::make_mut(&mut frame.checked).insert(local_index, end);
        }
    }

    fn branch_to(&mut self, relative_depth: u32) {
        if self.is_unreachable() {
            return;
        }
        let Some(target_idx) = self.frames.len().checked_sub(1 + relative_depth as usize) else {
            return;
        };
        if target_idx == 0 || self.frames[target_idx].kind == FrameKind::Loop {
            return;
        }
        let last_idx = self.frames.len() - 1;
        let empty = &self.empty_checked;
        let budget = &mut self.work_budget;
        if target_idx == last_idx {
            let frame = &mut self.frames[last_idx];
            let mut exit = frame.exit_checked.take();
            meet_into(&mut exit, &frame.checked, empty, budget);
            frame.exit_checked = exit;
        } else {
            let (left, right) = self.frames.split_at_mut(target_idx + 1);
            meet_into(
                &mut left[target_idx].exit_checked,
                &right.last().unwrap().checked,
                empty,
                budget,
            );
        }
    }

    fn step(&mut self, op_index: usize, op: &Operator<'_>, guest: &Guest<'_>) {
        self.sym.step(op, guest);
        match op {
            Operator::Block { .. } => {
                let (parent_unreach, parent_checked) = self
                    .frames
                    .last()
                    .map(|f| (f.unreachable, Rc::clone(&f.checked)))
                    .unwrap_or_else(|| (false, Rc::clone(&self.empty_checked)));
                self.frames.push(BlockFrame {
                    kind: FrameKind::Block,
                    entry_unreachable: parent_unreach,
                    unreachable: parent_unreach,
                    saw_else: false,
                    checked: parent_checked,
                    saved_checked: Rc::clone(&self.empty_checked),
                    exit_checked: None,
                });
            }
            Operator::Loop { .. } => {
                let (parent_unreach, parent_checked) = self
                    .frames
                    .last()
                    .map(|f| (f.unreachable, Rc::clone(&f.checked)))
                    .unwrap_or_else(|| (false, Rc::clone(&self.empty_checked)));
                let child_checked = if parent_checked.is_empty() {
                    Rc::clone(&self.empty_checked)
                } else if let Some(&end_idx) = self.loop_end.get(&op_index) {
                    if !self.charge_work(parent_checked.len()) {
                        Rc::clone(&self.empty_checked)
                    } else if parent_checked
                        .keys()
                        .any(|&local| local_written_in(&self.local_writes, local, op_index, end_idx))
                    {
                        let filtered = parent_checked
                            .iter()
                            .filter(|&(&local, _)| !local_written_in(&self.local_writes, local, op_index, end_idx))
                            .map(|(&k, &v)| (k, v))
                            .collect::<HashMap<_, _>>();
                        if filtered.is_empty() {
                            Rc::clone(&self.empty_checked)
                        } else {
                            Rc::new(filtered)
                        }
                    } else {
                        parent_checked
                    }
                } else {
                    Rc::clone(&self.empty_checked)
                };
                self.frames.push(BlockFrame {
                    kind: FrameKind::Loop,
                    entry_unreachable: parent_unreach,
                    unreachable: parent_unreach,
                    saw_else: false,
                    checked: child_checked,
                    saved_checked: Rc::clone(&self.empty_checked),
                    exit_checked: None,
                });
            }
            Operator::If { .. } => {
                let (parent_unreach, parent_checked) = self
                    .frames
                    .last()
                    .map(|f| (f.unreachable, Rc::clone(&f.checked)))
                    .unwrap_or_else(|| (false, Rc::clone(&self.empty_checked)));
                self.frames.push(BlockFrame {
                    kind: FrameKind::If,
                    entry_unreachable: parent_unreach,
                    unreachable: parent_unreach,
                    saw_else: false,
                    checked: Rc::clone(&parent_checked),
                    saved_checked: parent_checked,
                    exit_checked: None,
                });
            }
            Operator::Else => {
                let empty = &self.empty_checked;
                let budget = &mut self.work_budget;
                if let Some(frame) = self.frames.last_mut() {
                    if !frame.unreachable {
                        meet_into(&mut frame.exit_checked, &frame.checked, empty, budget);
                    }
                    frame.saw_else = true;
                    frame.unreachable = frame.entry_unreachable;
                    frame.checked = Rc::clone(&frame.saved_checked);
                }
            }
            Operator::End => {
                if self.frames.len() > 1 {
                    let mut frame = self.frames.pop().unwrap();
                    let empty = &self.empty_checked;
                    let budget = &mut self.work_budget;
                    let merged = if frame.kind == FrameKind::Loop {
                        if !frame.unreachable { Some(frame.checked) } else { None }
                    } else {
                        if frame.kind == FrameKind::If && !frame.saw_else && !frame.entry_unreachable {
                            meet_into(&mut frame.exit_checked, &frame.saved_checked, empty, budget);
                        }
                        if !frame.unreachable {
                            meet_into(&mut frame.exit_checked, &frame.checked, empty, budget);
                        }
                        frame.exit_checked
                    };
                    if let Some(parent) = self.frames.last_mut() {
                        match merged {
                            Some(m) => parent.checked = m,
                            None => {
                                parent.checked = Rc::clone(&self.empty_checked);
                                parent.unreachable = true;
                                if let Some(sym_frame) = self.sym.frames.last_mut() {
                                    sym_frame.unreachable = true;
                                    let base = sym_frame.stack_base;
                                    self.sym.stack.truncate(base);
                                }
                            }
                        }
                    }
                }
            }
            Operator::Br { relative_depth } => {
                self.branch_to(*relative_depth);
                if let Some(frame) = self.frames.last_mut() {
                    frame.unreachable = true;
                }
            }
            Operator::BrIf { relative_depth } => {
                self.branch_to(*relative_depth);
            }
            Operator::BrTable { targets } => {
                let mut seen = HashSet::new();
                for target in targets.targets().flatten() {
                    if seen.insert(target) {
                        self.branch_to(target);
                    }
                }
                let default = targets.default();
                if seen.insert(default) {
                    self.branch_to(default);
                }
                if let Some(frame) = self.frames.last_mut() {
                    frame.unreachable = true;
                }
            }
            Operator::Unreachable
            | Operator::Return
            | Operator::ReturnCall { .. }
            | Operator::ReturnCallIndirect { .. } => {
                if let Some(frame) = self.frames.last_mut() {
                    frame.unreachable = true;
                }
            }
            Operator::LocalSet { local_index } | Operator::LocalTee { local_index } => {
                let Some(frame) = self.frames.last() else {
                    return;
                };
                if !frame.checked.contains_key(local_index) {
                    return;
                }
                if Rc::strong_count(&frame.checked) > 1 {
                    let cost = frame.checked.len();
                    if !self.charge_work(cost) {
                        if let Some(frame) = self.frames.last_mut() {
                            frame.checked = Rc::clone(&self.empty_checked);
                        }
                        return;
                    }
                }
                if let Some(frame) = self.frames.last_mut() {
                    Rc::make_mut(&mut frame.checked).remove(local_index);
                }
            }
            _ => {}
        }
    }
}

fn simple_stack_effect(op: &Operator<'_>) -> Option<(usize, usize)> {
    use Operator::*;
    match op {
        Nop | DataDrop { .. } | ElemDrop { .. } => Some((0, 0)),
        I64Const { .. }
        | F32Const { .. }
        | F64Const { .. }
        | GlobalGet { .. }
        | MemorySize { .. }
        | RefNull { .. }
        | RefFunc { .. } => Some((0, 1)),
        Drop | GlobalSet { .. } => Some((1, 0)),
        MemoryGrow { .. }
        | RefIsNull
        | I32Eqz
        | I64Eqz
        | I32Clz
        | I32Ctz
        | I32Popcnt
        | I64Clz
        | I64Ctz
        | I64Popcnt
        | F32Abs
        | F32Neg
        | F32Ceil
        | F32Floor
        | F32Trunc
        | F32Nearest
        | F32Sqrt
        | F64Abs
        | F64Neg
        | F64Ceil
        | F64Floor
        | F64Trunc
        | F64Nearest
        | F64Sqrt
        | I32WrapI64
        | I32TruncF32S
        | I32TruncF32U
        | I32TruncF64S
        | I32TruncF64U
        | I64ExtendI32S
        | I64ExtendI32U
        | I64TruncF32S
        | I64TruncF32U
        | I64TruncF64S
        | I64TruncF64U
        | F32ConvertI32S
        | F32ConvertI32U
        | F32ConvertI64S
        | F32ConvertI64U
        | F32DemoteF64
        | F64ConvertI32S
        | F64ConvertI32U
        | F64ConvertI64S
        | F64ConvertI64U
        | F64PromoteF32
        | I32ReinterpretF32
        | I64ReinterpretF64
        | F32ReinterpretI32
        | F64ReinterpretI64
        | I32Extend8S
        | I32Extend16S
        | I64Extend8S
        | I64Extend16S
        | I64Extend32S
        | I32TruncSatF32S
        | I32TruncSatF32U
        | I32TruncSatF64S
        | I32TruncSatF64U
        | I64TruncSatF32S
        | I64TruncSatF32U
        | I64TruncSatF64S
        | I64TruncSatF64U => Some((1, 1)),
        I32Eq | I32Ne | I32LtS | I32LtU | I32GtS | I32GtU | I32LeS | I32LeU | I32GeS | I32GeU | I64Eq | I64Ne
        | I64LtS | I64LtU | I64GtS | I64GtU | I64LeS | I64LeU | I64GeS | I64GeU | F32Eq | F32Ne | F32Lt | F32Gt
        | F32Le | F32Ge | F64Eq | F64Ne | F64Lt | F64Gt | F64Le | F64Ge | I32Add | I32Sub | I32Mul | I32DivS
        | I32DivU | I32RemS | I32RemU | I32And | I32Or | I32Xor | I32Shl | I32ShrS | I32ShrU | I32Rotl | I32Rotr
        | I64Add | I64Sub | I64Mul | I64DivS | I64DivU | I64RemS | I64RemU | I64And | I64Or | I64Xor | I64Shl
        | I64ShrS | I64ShrU | I64Rotl | I64Rotr | F32Add | F32Sub | F32Mul | F32Div | F32Min | F32Max | F32Copysign
        | F64Add | F64Sub | F64Mul | F64Div | F64Min | F64Max | F64Copysign => Some((2, 1)),
        MemoryFill { .. } | MemoryCopy { .. } | MemoryInit { .. } => Some((3, 0)),
        Select | TypedSelect { .. } => Some((3, 1)),
        _ => None,
    }
}

fn is_non_memory_trap(op: &Operator<'_>) -> bool {
    matches!(
        op,
        Operator::I32DivS
            | Operator::I32DivU
            | Operator::I32RemS
            | Operator::I32RemU
            | Operator::I64DivS
            | Operator::I64DivU
            | Operator::I64RemS
            | Operator::I64RemU
            | Operator::I32TruncF32S
            | Operator::I32TruncF32U
            | Operator::I32TruncF64S
            | Operator::I32TruncF64U
            | Operator::I64TruncF32S
            | Operator::I64TruncF32U
            | Operator::I64TruncF64S
            | Operator::I64TruncF64U
    )
}

#[derive(Clone, Copy)]
struct MemoryBounds {
    initial_bytes: u64,
    max_bytes: u64,
}

#[derive(Clone, Copy)]
struct AccessSite {
    addr: SymVal,
    offset: i32,
    size: i32,
    hoisted_end: u64,
}

fn is_straight_line_barrier(op: &Operator<'_>) -> bool {
    if is_non_memory_trap(op) {
        return true;
    }
    match op {
        Operator::Block { .. }
        | Operator::Loop { .. }
        | Operator::If { .. }
        | Operator::Else
        | Operator::End
        | Operator::Br { .. }
        | Operator::BrIf { .. }
        | Operator::BrTable { .. }
        | Operator::Return
        | Operator::Unreachable
        | Operator::Call { .. }
        | Operator::CallIndirect { .. }
        | Operator::ReturnCall { .. }
        | Operator::ReturnCallIndirect { .. }
        | Operator::MemoryGrow { .. }
        | Operator::MemoryFill { .. }
        | Operator::MemoryCopy { .. }
        | Operator::MemoryInit { .. } => true,
        Operator::LocalGet { .. }
        | Operator::LocalSet { .. }
        | Operator::LocalTee { .. }
        | Operator::I32Const { .. } => false,
        other if is_guarded_memory(other) => false,
        other => simple_stack_effect(other).is_none(),
    }
}

fn precompute_straight_line_hoist(
    ops: &[Operator<'_>],
    local_types: &LocalTypes,
    guest: &Guest<'_>,
    bounds: MemoryBounds,
) -> Vec<u64> {
    let mut sym = SymStack::new(local_types);
    let mut accesses: Vec<Option<(u32, u64)>> = vec![None; ops.len()];
    for (idx, op) in ops.iter().enumerate() {
        if is_guarded_memory(op) {
            match op {
                Operator::MemoryFill { .. } | Operator::MemoryCopy { .. } => sym.pop_n(3),
                other => {
                    if let Ok((memarg, size, kind)) = memory_access(other) {
                        let addr = if matches!(kind, Access::Load) {
                            let a = sym.pop();
                            sym.push_unknown(1);
                            a
                        } else {
                            let _v = sym.pop();
                            sym.pop()
                        };
                        let end = memarg.offset.saturating_add(size as u64);
                        if !sym.is_unreachable()
                            && end <= bounds.max_bytes
                            && let SymVal::Local(b) = addr
                        {
                            accesses[idx] = Some((b, end));
                        }
                    } else {
                        sym.stack.truncate(sym.stack_base());
                    }
                }
            }
        } else {
            sym.step(op, guest);
        }
    }

    let mut hoisted = vec![0u64; ops.len()];
    let mut state: HashMap<u32, (u32, u64, u64)> = HashMap::new();
    let mut epoch: u32 = 1;
    for (i, op) in ops.iter().enumerate().rev() {
        if is_straight_line_barrier(op) {
            epoch = epoch.wrapping_add(1);
            if epoch == 0 {
                state.clear();
                epoch = 1;
            }
            continue;
        }
        match op {
            Operator::LocalSet { local_index } | Operator::LocalTee { local_index } => {
                if let Some(slot) = state.get_mut(local_index) {
                    slot.0 = 0;
                }
            }
            _ => {
                if let Some((b, end)) = accesses[i] {
                    let slot = state.entry(b).or_insert((0, 0, 0));
                    if slot.0 != epoch {
                        *slot = (epoch, 0, 0);
                    }
                    slot.2 = slot.2.max(end);
                    if end <= bounds.initial_bytes {
                        slot.1 = slot.1.max(end);
                    }
                    hoisted[i] = if end <= bounds.initial_bytes { slot.1 } else { slot.2 };
                }
            }
        }
    }
    hoisted
}

struct FuncBuf<'a> {
    locals: Vec<(u32, ValType)>,
    next_local: u32,
    i32_scratch: [Option<u32>; 3],
    i64_scratch: Option<u32>,
    f32_scratch: Option<u32>,
    f64_scratch: Option<u32>,
    insns: Vec<Instruction<'a>>,
}

impl<'a> FuncBuf<'a> {
    fn new(locals: Vec<(u32, ValType)>, next_local: u32) -> Self {
        Self {
            locals,
            next_local,
            i32_scratch: [None; 3],
            i64_scratch: None,
            f32_scratch: None,
            f64_scratch: None,
            insns: Vec::new(),
        }
    }

    fn alloc(&mut self, ty: ValType) -> u32 {
        let idx = self.next_local;
        self.next_local = self.next_local.saturating_add(1);
        if let Some((count, prev_ty)) = self.locals.last_mut()
            && *prev_ty == ty
        {
            *count += 1;
            return idx;
        }
        self.locals.push((1, ty));
        idx
    }

    fn i32_slot(&mut self, slot: usize) -> u32 {
        if let Some(idx) = self.i32_scratch[slot] {
            idx
        } else {
            let idx = self.alloc(ValType::I32);
            self.i32_scratch[slot] = Some(idx);
            idx
        }
    }

    fn value_scratch(&mut self, kind: Access) -> u32 {
        match kind {
            Access::Load | Access::StoreI32 => self.i32_slot(0),
            Access::StoreI64 => {
                if let Some(idx) = self.i64_scratch {
                    idx
                } else {
                    let idx = self.alloc(ValType::I64);
                    self.i64_scratch = Some(idx);
                    idx
                }
            }
            Access::StoreF32 => {
                if let Some(idx) = self.f32_scratch {
                    idx
                } else {
                    let idx = self.alloc(ValType::F32);
                    self.f32_scratch = Some(idx);
                    idx
                }
            }
            Access::StoreF64 => {
                if let Some(idx) = self.f64_scratch {
                    idx
                } else {
                    let idx = self.alloc(ValType::F64);
                    self.f64_scratch = Some(idx);
                    idx
                }
            }
        }
    }

    fn instruction(&mut self, insn: Instruction<'a>) {
        self.insns.push(insn);
    }

    fn finish(self) -> Function {
        let mut function = Function::new(self.locals);
        for insn in &self.insns {
            function.instruction(insn);
        }
        function
    }
}

fn emit_checked_or_elided_bounds<'a>(
    function: &mut FuncBuf<'a>,
    map: &Map,
    bounds: MemoryBounds,
    tracker: &mut BoundsTracker<'_>,
    site: AccessSite,
) -> Result<(), String> {
    let end = (site.offset as u32 as u64) + (site.size as u64);
    if !tracker.is_unreachable() {
        match site.addr {
            SymVal::Const(c) => {
                let total = (c as u64).saturating_add(end);
                if total <= bounds.initial_bytes {
                    return Ok(());
                }
                if total > bounds.max_bytes {
                    function.instruction(Instruction::Drop);
                    function.instruction(Instruction::I32Const(-1));
                    return Ok(());
                }
            }
            SymVal::Local(b) if tracker.checked(b) >= end => {
                return Ok(());
            }
            _ => {}
        }
    }
    let known = match site.addr {
        SymVal::Local(b) => Some(b),
        _ => None,
    };
    let mut check_end = end;
    let mut check_offset = site.offset;
    let mut check_size = site.size;
    if !tracker.is_unreachable()
        && end <= bounds.max_bytes
        && matches!(site.addr, SymVal::Local(_))
        && site.hoisted_end > end
    {
        check_end = site.hoisted_end;
        check_offset = (site.hoisted_end - 1) as i32;
        check_size = 1;
    }
    emit_bounds_check(function, map, known, check_offset, check_size, bounds)?;
    if !tracker.is_unreachable()
        && check_end <= bounds.max_bytes
        && let SymVal::Local(b) = site.addr
    {
        tracker.record_checked(b, check_end);
    }
    Ok(())
}

fn is_pure_store_value(op: &Operator<'_>) -> bool {
    matches!(
        op,
        Operator::I32Const { .. }
            | Operator::I64Const { .. }
            | Operator::F32Const { .. }
            | Operator::F64Const { .. }
            | Operator::LocalGet { .. }
            | Operator::GlobalGet { .. }
    )
}

fn is_scalar_store(op: &Operator<'_>) -> bool {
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

fn emit_bounds_check<'a>(
    function: &mut FuncBuf<'a>,
    map: &Map,
    known_local: Option<u32>,
    offset: i32,
    size: i32,
    bounds: MemoryBounds,
) -> Result<(), String> {
    let end = (offset as u32 as u64) + (size as u64);
    if end > bounds.max_bytes {
        function.instruction(Instruction::Drop);
        function.instruction(Instruction::I32Const(-1));
        return Ok(());
    }
    let src = match known_local {
        Some(local) => local,
        None => {
            let addr_local = function.i32_slot(1);
            function.instruction(Instruction::LocalTee(addr_local));
            addr_local
        }
    };
    function.instruction(Instruction::I32Const(-1));
    function.instruction(Instruction::LocalGet(src));
    if end <= bounds.initial_bytes {
        if let Some(limit) = map.globals.limit_fixed(end) {
            function.instruction(Instruction::GlobalGet(limit));
        } else {
            function.instruction(Instruction::GlobalGet(map.globals.guest_bytes));
            function.instruction(Instruction::I32Const(end as i32));
            function.instruction(Instruction::I32Sub);
        }
    } else {
        function.instruction(Instruction::I32Const(end as i32));
        function.instruction(Instruction::I32Add);
        function.instruction(Instruction::LocalGet(src));
        function.instruction(Instruction::I32Const(i32::MIN));
        function.instruction(Instruction::I32And);
        function.instruction(Instruction::I32Or);
        function.instruction(Instruction::GlobalGet(map.globals.guest_bytes));
    }
    function.instruction(Instruction::I32LeU);
    function.instruction(Instruction::Select);
    Ok(())
}

fn emit_guarded_memory<'a>(
    function: &mut FuncBuf<'a>,
    map: &Map,
    op: &Operator<'_>,
    tracker: &mut BoundsTracker<'_>,
    hoisted_end: u64,
    bounds: MemoryBounds,
) -> Result<(), String> {
    match op {
        Operator::MemoryFill { mem } => {
            if *mem != 0 {
                return Err("memory.fill must use memory 0".to_string());
            }
            tracker.pop_n(3);
            function.instruction(Instruction::Call(map.funcs.memory_fill));
        }
        Operator::MemoryCopy { dst_mem, src_mem } => {
            if *dst_mem != 0 || *src_mem != 0 {
                return Err("memory.copy must use memory 0".to_string());
            }
            tracker.pop_n(3);
            function.instruction(Instruction::Call(map.funcs.memory_copy));
        }
        other => {
            let (memarg, size, kind) = memory_access(other)?;
            if memarg.target != wasmparser::MemArgTarget::Memory(0) || memarg.ordering.is_some() {
                return Err("a guest memory instruction must use memory 0".to_string());
            }
            let offset = i32::try_from(memarg.offset).map_err(|_| "memory offset does not fit in i32".to_string())?;
            let end = memarg.offset + size as u64;
            if matches!(kind, Access::Load) {
                let addr = tracker.pop();
                emit_checked_or_elided_bounds(
                    function,
                    map,
                    bounds,
                    tracker,
                    AccessSite {
                        addr,
                        offset,
                        size,
                        hoisted_end,
                    },
                )?;
                function.instruction(access_insn(other, memarg.offset)?);
                tracker.push_unknown(1);
            } else {
                let _val = tracker.pop();
                let addr = tracker.pop();
                let elided = !tracker.is_unreachable()
                    && match addr {
                        SymVal::Const(c) => (c as u64).saturating_add(end) <= bounds.initial_bytes,
                        SymVal::Local(b) => tracker.checked(b) >= end,
                        SymVal::Unknown => false,
                    };
                if !elided {
                    let vl = function.value_scratch(kind);
                    function.instruction(Instruction::LocalSet(vl));
                    emit_checked_or_elided_bounds(
                        function,
                        map,
                        bounds,
                        tracker,
                        AccessSite {
                            addr,
                            offset,
                            size,
                            hoisted_end,
                        },
                    )?;
                    function.instruction(Instruction::LocalGet(vl));
                }
                function.instruction(access_insn(other, memarg.offset)?);
            }
        }
    }
    Ok(())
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
    let load = |memarg: &wasmparser::MemArg, size| Ok((*memarg, size, Access::Load));
    match op {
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
        Operator::I32Store { memarg } => Ok((*memarg, 4, Access::StoreI32)),
        Operator::I32Store8 { memarg } => Ok((*memarg, 1, Access::StoreI32)),
        Operator::I32Store16 { memarg } => Ok((*memarg, 2, Access::StoreI32)),
        Operator::I64Store { memarg } => Ok((*memarg, 8, Access::StoreI64)),
        Operator::I64Store8 { memarg } => Ok((*memarg, 1, Access::StoreI64)),
        Operator::I64Store16 { memarg } => Ok((*memarg, 2, Access::StoreI64)),
        Operator::I64Store32 { memarg } => Ok((*memarg, 4, Access::StoreI64)),
        Operator::F32Store { memarg } => Ok((*memarg, 4, Access::StoreF32)),
        Operator::F64Store { memarg } => Ok((*memarg, 8, Access::StoreF64)),
        _ => Err("unsupported guest memory instruction".to_string()),
    }
}

fn access_insn(op: &Operator<'_>, offset: u64) -> Result<Instruction<'static>, String> {
    let arg = |memarg: &wasmparser::MemArg| MemArg {
        offset,
        align: u32::from(memarg.align),
        target: wasm_encoder::MemArgTarget::Memory(0),
        ordering: None,
    };
    let insn = match op {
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

fn emit_memory_init<'a>(function: &mut FuncBuf<'a>, map: &Map, data_index: u32) {
    let dst = function.i32_slot(0);
    let src = function.i32_slot(1);
    let len = function.i32_slot(2);
    function.instruction(Instruction::LocalSet(len));
    function.instruction(Instruction::LocalSet(src));
    function.instruction(Instruction::LocalSet(dst));
    let global = map.flag_globals[(data_index / 64) as usize];
    let mask = (1u64 << (data_index % 64)) as i64;
    function.instruction(Instruction::GlobalGet(global));
    function.instruction(Instruction::I64Const(mask));
    function.instruction(Instruction::I64And);
    function.instruction(Instruction::I64Eqz);
    function.instruction(Instruction::If(wasm_encoder::BlockType::Empty));
    function.instruction(Instruction::LocalGet(dst));
    function.instruction(Instruction::LocalGet(len));
    function.instruction(Instruction::Call(map.funcs.check_range));
    function.instruction(Instruction::LocalGet(src));
    function.instruction(Instruction::LocalGet(len));
    function.instruction(Instruction::MemoryInit { mem: 0, data_index });
    function.instruction(Instruction::Else);
    function.instruction(Instruction::LocalGet(dst));
    function.instruction(Instruction::LocalGet(src));
    function.instruction(Instruction::LocalGet(len));
    function.instruction(Instruction::Call(map.funcs.check_dropped_init));
    function.instruction(Instruction::End);
}

fn rewrite_bodies(
    guest: &Guest<'_>,
    map: &mut Map,
    in_set: &[bool],
    table_funcs: &HashSet<u32>,
    extras: &[Vec<ValType>],
    extra_base: u32,
    bounds: MemoryBounds,
) -> Result<Vec<Function>, String> {
    let mut out = Vec::with_capacity(guest.bodies.len());
    for (index, body) in guest.bodies.iter().enumerate() {
        let old = u32::try_from(guest.imports.len() + index).unwrap_or(0);
        let unwind = in_set[old as usize];
        let func_results = map.results_of(old)?;
        let mut param_types = Vec::new();
        if let Some(ty) = guest.types.get(map.func_types[index] as usize) {
            for p in ty.params() {
                param_types.push(map.val_type(*p).map_err(show)?);
            }
        }
        let param_count = param_types.len() as u32;
        let mut locals = Vec::new();
        let mut local_runs = Vec::new();
        let mut declared = 0u32;
        for pair in body
            .get_locals_reader()
            .map_err(|err| format!("invalid locals: {err}"))?
        {
            let (count, ty) = pair.map_err(|err| format!("invalid locals: {err}"))?;
            let vt = map.val_type(ty).map_err(show)?;
            declared = declared.saturating_add(count);
            locals.push((count, vt));
            if count > 0 {
                local_runs.push((param_count.saturating_add(declared), vt));
            }
        }
        let local_types = LocalTypes {
            params: param_types,
            runs: local_runs,
        };
        let scratch = param_count.saturating_add(declared);
        let ops: Vec<Operator<'_>> = body
            .get_operators_reader()
            .map_err(|err| format!("invalid function: {err}"))?
            .into_iter()
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| format!("invalid instruction: {err}"))?;
        let mut function = FuncBuf::new(locals, scratch);
        let has_scalar_mem = ops.iter().any(is_scalar_memory);
        let hoisted_ends = if has_scalar_mem {
            precompute_straight_line_hoist(&ops, &local_types, guest, bounds)
        } else {
            Vec::new()
        };
        let mut tracker = BoundsTracker::new(&ops, &local_types, has_scalar_mem);
        let mut i = 0usize;
        while i < ops.len() {
            if is_pure_store_value(&ops[i]) && i + 1 < ops.len() && is_scalar_store(&ops[i + 1]) {
                let store_op = &ops[i + 1];
                let (memarg, size, _kind) = memory_access(store_op)?;
                if memarg.target != wasmparser::MemArgTarget::Memory(0) || memarg.ordering.is_some() {
                    return Err("a guest memory instruction must use memory 0".to_string());
                }
                let offset =
                    i32::try_from(memarg.offset).map_err(|_| "memory offset does not fit in i32".to_string())?;
                let addr = tracker.pop();
                emit_checked_or_elided_bounds(
                    &mut function,
                    map,
                    bounds,
                    &mut tracker,
                    AccessSite {
                        addr,
                        offset,
                        size,
                        hoisted_end: hoisted_ends.get(i + 1).copied().unwrap_or(0),
                    },
                )?;
                let val_insn = map.instruction(ops[i].clone()).map_err(show)?;
                function.instruction(val_insn);
                function.instruction(access_insn(store_op, memarg.offset)?);
                i += 2;
                continue;
            }
            let op = ops[i].clone();
            match op {
                Operator::Call { function_index }
                    if unwind && in_set.get(function_index as usize).copied().unwrap_or(false) =>
                {
                    let results = map.results_of(function_index)?;
                    let target = map.map_func(function_index, true)?;
                    let is_tail = results == func_results
                        && match ops.get(i + 1) {
                            Some(Operator::Return) => true,
                            Some(Operator::End) if tracker.frames.len() == 1 => true,
                            _ => false,
                        };
                    if is_tail {
                        function.instruction(Instruction::Call(target));
                    } else {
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
                    tracker.step(i, &ops[i], guest);
                }
                Operator::CallIndirect {
                    type_index,
                    table_index,
                } if unwind && type_can_exit(guest, in_set, table_funcs, type_index) => {
                    let results = map.type_results(type_index)?;
                    let is_tail = results == func_results
                        && match ops.get(i + 1) {
                            Some(Operator::Return) => true,
                            Some(Operator::End) if tracker.frames.len() == 1 => true,
                            _ => false,
                        };
                    let insn = Instruction::CallIndirect {
                        type_index,
                        table_index,
                    };
                    if is_tail {
                        function.instruction(insn);
                    } else {
                        emit_checked(
                            &mut function,
                            &[insn],
                            &results,
                            &func_results,
                            extras,
                            extra_base,
                            map.exited(),
                        )?;
                    }
                    tracker.step(i, &ops[i], guest);
                }
                Operator::DataDrop { data_index } => {
                    for insn in shim::flag_set_insns(&map.flag_globals, data_index) {
                        function.instruction(insn);
                    }
                    tracker.step(i, &ops[i], guest);
                }
                Operator::ElemDrop { elem_index } => {
                    for insn in shim::flag_set_insns(&map.flag_globals, map.data_segments + elem_index) {
                        function.instruction(insn);
                    }
                    tracker.step(i, &ops[i], guest);
                }
                Operator::MemoryInit { data_index, mem } => {
                    if mem != 0 {
                        return Err("memory.init must use memory 0".to_string());
                    }
                    if data_index >= map.data_segments {
                        return Err("memory.init uses an unknown data segment".to_string());
                    }
                    emit_memory_init(&mut function, map, data_index);
                    tracker.step(i, &ops[i], guest);
                }
                Operator::TableInit { .. } => return Err("table instructions are not allowed".to_string()),
                other => {
                    if is_simd_memory(&other) {
                        return Err("simd memory instructions are not allowed".to_string());
                    }
                    if is_guarded_memory(&other) {
                        let hoisted_end = hoisted_ends.get(i).copied().unwrap_or(0);
                        emit_guarded_memory(&mut function, map, &other, &mut tracker, hoisted_end, bounds)?;
                    } else {
                        let insn = map.instruction(other).map_err(show)?;
                        function.instruction(insn);
                        tracker.step(i, &ops[i], guest);
                    }
                }
            }
            i += 1;
        }
        out.push(function.finish());
    }
    Ok(out)
}

fn emit_checked<'a>(
    function: &mut FuncBuf<'a>,
    call: &[Instruction<'a>],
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
        function.instruction(insn.clone());
    }
    function.instruction(Instruction::GlobalGet(exited));
    function.instruction(Instruction::If(block_type(call_results, extras, extra_base)?));
    for _ in call_results {
        function.instruction(Instruction::Drop);
    }
    for ty in func_results {
        push_zero(function, *ty);
    }
    function.instruction(Instruction::Return);
    if !call_results.is_empty() {
        function.instruction(Instruction::Else);
    }
    function.instruction(Instruction::End);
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

fn push_zero<'a>(function: &mut FuncBuf<'a>, ty: ValType) {
    let insn = match ty {
        ValType::I32 => Instruction::I32Const(0),
        ValType::I64 => Instruction::I64Const(0),
        ValType::F32 => Instruction::F32Const(wasm_encoder::Ieee32::from(0f32)),
        ValType::F64 => Instruction::F64Const(wasm_encoder::Ieee64::from(0f64)),
        ValType::V128 => Instruction::V128Const(0),
        ValType::Ref(ty) => Instruction::RefNull(ty.heap_type),
    };
    function.instruction(insn);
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
    let initial_bytes = initial.wrapping_mul(65_536);
    for value in [0, 0, 0, 0, initial, 0, 0, 0] {
        push_i32_global(&mut globals, true, value);
    }
    push_i64_global(&mut globals, 0);
    for _ in 0..27 {
        push_i32_global(&mut globals, true, 0);
    }
    for value in [
        initial_bytes,
        initial_bytes.wrapping_sub(1),
        initial_bytes.wrapping_sub(2),
        initial_bytes.wrapping_sub(4),
        initial_bytes.wrapping_sub(8),
        initial_bytes.wrapping_sub(16),
    ] {
        push_i32_global(&mut globals, true, value);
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
    let mut validator = Validator::new_with_features(super::wasm_features());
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

fn check_function_locals_and_size(wasm: &[u8]) -> Result<(), String> {
    let mut func_index = 0u32;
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
                let mut num_locals = 0u64;
                for local in body
                    .get_locals_reader()
                    .map_err(|err| format!("transformed Wasm is invalid: {err}"))?
                {
                    let (count, _) = local.map_err(|err| format!("transformed Wasm is invalid: {err}"))?;
                    num_locals = num_locals.saturating_add(u64::from(count));
                }
                if num_locals > MAX_FUNCTION_LOCALS {
                    return Err(format!(
                        "transformed function {func_index} has {num_locals} locals, above the {MAX_FUNCTION_LOCALS} IC limit"
                    ));
                }
                let mut num_instructions = 0u64;
                for op in body
                    .get_operators_reader()
                    .map_err(|err| format!("transformed Wasm is invalid: {err}"))?
                {
                    op.map_err(|err| format!("transformed Wasm is invalid: {err}"))?;
                    num_instructions = num_instructions.saturating_add(1);
                }
                if num_instructions > MAX_FUNCTION_SIZE {
                    return Err(format!(
                        "transformed function {func_index} has {num_instructions} instructions, above the {MAX_FUNCTION_SIZE} IC limit"
                    ));
                }
                func_index = func_index.saturating_add(1);
            }
            _ => {}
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
        self.globals.exited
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

    fn global_index(&mut self, global: u32) -> Result<u32, reencode::Error<String>> {
        if global >= self.guest_globals {
            return Err(reencode::Error::UserError(format!(
                "global index {global} is out of bounds"
            )));
        }
        Ok(global)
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
            Operator::BrOnNull { .. }
            | Operator::BrOnNonNull { .. }
            | Operator::CallRef { .. }
            | Operator::ReturnCallRef { .. } => Err(reencode::Error::UserError(
                "typed function reference instructions are not allowed".to_string(),
            )),
            Operator::MemoryGrow { mem } if mem != 0 => {
                Err(reencode::Error::UserError("memory.grow must use memory 0".to_string()))
            }
            Operator::MemoryGrow { .. } => Ok(Instruction::Call(self.funcs.memory_grow)),
            Operator::MemorySize { mem } if mem != 0 => {
                Err(reencode::Error::UserError("memory.size must use memory 0".to_string()))
            }
            Operator::MemorySize { .. } => Ok(Instruction::GlobalGet(self.globals.guest_pages)),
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

#[cfg(test)]
mod tests {
    use wasm_encoder::{BlockType, HeapType};

    use super::*;

    fn empty_guest() -> Guest<'static> {
        Guest {
            types: Vec::new(),
            imports: Vec::new(),
            func_types: vec![99],
            tables: Vec::new(),
            memory: wasmparser::MemoryType {
                memory64: false,
                shared: false,
                initial: 1,
                maximum: Some(1),
                page_size_log2: None,
            },
            globals: Vec::new(),
            start: None,
            entry: 0,
            elements: Vec::new(),
            data: Vec::new(),
            bodies: Vec::new(),
        }
    }

    fn module_with_start_body(guest_globals: u32, body: Function) -> Vec<u8> {
        let mut module = Module::new();
        let mut types = TypeSection::new();
        types.ty().function([], []);
        module.section(&types);
        let mut funcs = FunctionSection::new();
        funcs.function(0);
        module.section(&funcs);
        let mut mems = MemorySection::new();
        mems.memory(MemoryType {
            minimum: 1,
            maximum: Some(1),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        module.section(&mems);
        if guest_globals > 0 {
            let mut globals = GlobalSection::new();
            for _ in 0..guest_globals {
                globals.global(
                    GlobalType {
                        val_type: ValType::I32,
                        mutable: true,
                        shared: false,
                    },
                    &ConstExpr::i32_const(0),
                );
            }
            module.section(&globals);
        }
        let mut exports = ExportSection::new();
        exports.export("_start", ExportKind::Func, 0);
        exports.export("memory", ExportKind::Memory, 0);
        module.section(&exports);
        let mut code = CodeSection::new();
        code.function(&body);
        module.section(&code);
        module.finish()
    }

    #[test]
    fn sym_stack_unhandled_opcodes_never_pop_below_stack_base() {
        let guest = empty_guest();
        let local_types = LocalTypes {
            params: vec![ValType::I32],
            runs: Vec::new(),
        };

        for unhandled in [
            Operator::RefAsNonNull,
            Operator::Call { function_index: 0 },
            Operator::CallIndirect {
                type_index: 99,
                table_index: 0,
            },
        ] {
            let mut sym = SymStack::new(&local_types);
            sym.step(&Operator::LocalGet { local_index: 0 }, &guest);
            assert_eq!(sym.stack.len(), 1);

            sym.step(
                &Operator::Block {
                    blockty: wasmparser::BlockType::Empty,
                },
                &guest,
            );
            assert_eq!(sym.stack_base(), 1);

            sym.step(&Operator::I32Const { value: 7 }, &guest);
            assert_eq!(sym.stack.len(), 2);

            sym.step(&unhandled, &guest);
            assert_eq!(
                sym.stack.len(),
                sym.stack_base(),
                "unhandled op must truncate to stack_base, never below it"
            );

            // Follow-up push + drop inside the inner block must not overwrite or leak into stack[0].
            sym.step(&Operator::I32Const { value: 0 }, &guest);
            assert_eq!(sym.stack.len(), 2);
            sym.step(&Operator::Drop, &guest);
            assert_eq!(sym.stack.len(), 1);

            sym.step(&Operator::End, &guest);
            assert_eq!(sym.stack_base(), 0);
            assert_eq!(sym.stack.len(), 1);
            assert_eq!(sym.pop(), SymVal::Local(0));
        }

        // `precompute_straight_line_hoist` must also preserve outer stack slots across inner unhandled ops.
        let ops = [
            Operator::LocalGet { local_index: 0 },
            Operator::Block {
                blockty: wasmparser::BlockType::Empty,
            },
            Operator::RefAsNonNull,
            Operator::I32Const { value: 0 },
            Operator::Drop,
            Operator::End,
            Operator::I32Const { value: 0x1337 },
            Operator::I32Store {
                memarg: wasmparser::MemArg {
                    align: 2,
                    max_align: 2,
                    offset: 0,
                    target: wasmparser::MemArgTarget::Memory(0),
                    ordering: None,
                },
            },
            Operator::End,
        ];
        let bounds = MemoryBounds {
            initial_bytes: 65_536,
            max_bytes: 65_536,
        };
        let hoisted = precompute_straight_line_hoist(&ops, &local_types, &guest, bounds);
        assert_eq!(
            hoisted[7], 4,
            "outer Local(0) address must remain intact after inner block"
        );
    }

    #[test]
    fn transform_rejects_typed_function_reference_ops() {
        let cases: &[(&str, Function)] = &[
            ("br_on_null", {
                let mut f = Function::new([]);
                f.instruction(&Instruction::Block(BlockType::Empty));
                f.instruction(&Instruction::RefNull(HeapType::FUNC));
                f.instruction(&Instruction::BrOnNull(0));
                f.instruction(&Instruction::Drop);
                f.instruction(&Instruction::End);
                f.instruction(&Instruction::End);
                f
            }),
            ("br_on_non_null", {
                let mut f = Function::new([]);
                f.instruction(&Instruction::Block(BlockType::Result(ValType::Ref(RefType {
                    nullable: false,
                    heap_type: HeapType::FUNC,
                }))));
                f.instruction(&Instruction::RefFunc(0));
                f.instruction(&Instruction::BrOnNonNull(0));
                f.instruction(&Instruction::Unreachable);
                f.instruction(&Instruction::End);
                f.instruction(&Instruction::Drop);
                f.instruction(&Instruction::End);
                f
            }),
            ("call_ref", {
                let mut f = Function::new([]);
                f.instruction(&Instruction::RefFunc(0));
                f.instruction(&Instruction::CallRef(0));
                f.instruction(&Instruction::End);
                f
            }),
            ("return_call_ref", {
                let mut f = Function::new([]);
                f.instruction(&Instruction::RefFunc(0));
                f.instruction(&Instruction::ReturnCallRef(0));
                f.instruction(&Instruction::End);
                f
            }),
        ];
        for (name, body) in cases {
            let wasm = module_with_start_body(0, body.clone());
            let err = transform_guest(&wasm, b"aaaaa-aa").expect_err(&format!("{name} must be rejected"));
            assert!(
                err.contains("typed function reference instructions are not allowed"),
                "{name}: unexpected error: {err}"
            );
        }
    }

    #[test]
    fn map_global_index_rejects_out_of_range_guest_globals() {
        // In-range guest global 0 succeeds when 1 guest global is declared.
        let mut valid_body = Function::new([]);
        valid_body.instruction(&Instruction::GlobalGet(0));
        valid_body.instruction(&Instruction::GlobalSet(0));
        valid_body.instruction(&Instruction::End);
        let valid_wasm = module_with_start_body(1, valid_body);
        transform_guest(&valid_wasm, b"aaaaa-aa").expect("valid guest global 0 must transform");

        // Out-of-range guest global.get / global.set in function bodies are rejected by Map::global_index.
        for guest_globals in [0u32, 1u32] {
            for target in [guest_globals, guest_globals + 1] {
                let mut get_body = Function::new([]);
                get_body.instruction(&Instruction::GlobalGet(target));
                get_body.instruction(&Instruction::Drop);
                get_body.instruction(&Instruction::End);
                let err = transform_guest(&module_with_start_body(guest_globals, get_body), b"aaaaa-aa")
                    .expect_err("out-of-range global.get must be rejected");
                assert!(
                    err.contains(&format!("global index {target} is out of bounds")),
                    "{err}"
                );

                let mut set_body = Function::new([]);
                set_body.instruction(&Instruction::I32Const(1));
                set_body.instruction(&Instruction::GlobalSet(target));
                set_body.instruction(&Instruction::End);
                let err = transform_guest(&module_with_start_body(guest_globals, set_body), b"aaaaa-aa")
                    .expect_err("out-of-range global.set must be rejected");
                assert!(
                    err.contains(&format!("global index {target} is out of bounds")),
                    "{err}"
                );
            }
        }

        // Out-of-range global.get inside a constant expression (active data offset) is also rejected.
        let mut m = Module::new();
        let mut types = TypeSection::new();
        types.ty().function([], []);
        m.section(&types);
        let mut funcs = FunctionSection::new();
        funcs.function(0);
        m.section(&funcs);
        let mut mems = MemorySection::new();
        mems.memory(MemoryType {
            minimum: 1,
            maximum: Some(1),
            memory64: false,
            shared: false,
            page_size_log2: None,
        });
        m.section(&mems);
        let mut exports = ExportSection::new();
        exports.export("_start", ExportKind::Func, 0);
        exports.export("memory", ExportKind::Memory, 0);
        m.section(&exports);
        let mut code = CodeSection::new();
        let mut start = Function::new([]);
        start.instruction(&Instruction::End);
        code.function(&start);
        m.section(&code);
        let mut data = DataSection::new();
        data.active(0, &ConstExpr::global_get(0), [1u8]);
        m.section(&data);
        let err = transform_guest(&m.finish(), b"aaaaa-aa").expect_err("out-of-range const global.get must fail");
        assert!(err.contains("global index 0 is out of bounds"), "{err}");
    }
}
