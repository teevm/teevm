//! Pull core modules out of a component binary.
//!
//! A component preamble is `\0asm` plus little-endian version `0x0001_000d`.
//! Section id 1 is one embedded core module, and its payload starts with `\0asm`.

pub struct ComponentParts {
    pub version: u32,
    pub modules: Vec<Vec<u8>>,
    pub custom_bytes: usize,
}

pub fn parts(bytes: &[u8]) -> Result<ComponentParts, String> {
    if bytes.len() < 8 || &bytes[..4] != b"\0asm" {
        return Err("not a Wasm binary".to_string());
    }
    let version = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    if version != 0x0001_000d {
        return Err(format!("version 0x{version:08x} is not a component"));
    }
    let mut modules = Vec::new();
    let mut custom_bytes = 0usize;
    let mut at = 8usize;
    while at < bytes.len() {
        let (id, next) = leb(bytes, at)?;
        let (size, payload_at) = leb(bytes, next)?;
        let end = payload_at
            .checked_add(size)
            .ok_or_else(|| "component section overflows".to_string())?;
        if end > bytes.len() {
            return Err("component section runs past the file".to_string());
        }
        let payload = &bytes[payload_at..end];
        if id == 0 {
            custom_bytes = custom_bytes.saturating_add(payload.len());
        }
        if id == 1 {
            if payload.len() < 8 || &payload[..4] != b"\0asm" {
                return Err("core module section is not a Wasm binary".to_string());
            }
            let inner = u32::from_le_bytes(payload[4..8].try_into().unwrap());
            if inner != 1 {
                return Err(format!("embedded module version 0x{inner:08x} is not core Wasm"));
            }
            modules.push(payload.to_vec());
        }
        at = end;
    }
    Ok(ComponentParts {
        version,
        modules,
        custom_bytes,
    })
}

fn leb(bytes: &[u8], mut at: usize) -> Result<(usize, usize), String> {
    let mut value = 0usize;
    let mut shift = 0;
    loop {
        let byte = *bytes.get(at).ok_or_else(|| "truncated component".to_string())?;
        at += 1;
        value |= usize::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Ok((value, at));
        }
        shift += 7;
        if shift > 28 {
            return Err("component integer is too wide".to_string());
        }
    }
}

pub struct ModuleStats {
    pub bytes: usize,
    pub code_section_bytes: u32,
    pub function_count: u32,
    pub import_count: u32,
    pub imports: Vec<String>,
    pub exports: Vec<String>,
    pub memory_min_pages: Option<u64>,
    pub custom_bytes: usize,
}

pub fn module_stats(bytes: &[u8]) -> Result<ModuleStats, String> {
    let mut code_section_bytes = None;
    let mut function_count = 0u32;
    let mut import_count = 0u32;
    let mut imports = Vec::new();
    let mut exports = Vec::new();
    let mut memory_min_pages = None;
    let mut custom_bytes = 0usize;
    for payload in wasmparser::Parser::new(0).parse_all(bytes) {
        let payload = payload.map_err(|error| error.to_string())?;
        match payload {
            wasmparser::Payload::CodeSectionStart { count, size, .. } => {
                function_count = count;
                code_section_bytes = Some(size);
            }
            wasmparser::Payload::ImportSection(reader) => {
                for import in reader {
                    let import = import.map_err(|error| error.to_string())?;
                    import_count += 1;
                    imports.push(format!("{} {}", import.module, import.name));
                }
            }
            wasmparser::Payload::ExportSection(reader) => {
                for export in reader {
                    let export = export.map_err(|error| error.to_string())?;
                    exports.push(export.name.to_string());
                }
            }
            wasmparser::Payload::MemorySection(reader) => {
                for memory in reader {
                    let memory = memory.map_err(|error| error.to_string())?;
                    memory_min_pages = Some(memory.initial);
                }
            }
            wasmparser::Payload::CustomSection(section) => {
                custom_bytes = custom_bytes.saturating_add(section.data().len());
            }
            _ => {}
        }
    }
    Ok(ModuleStats {
        bytes: bytes.len(),
        code_section_bytes: code_section_bytes.unwrap_or(0),
        function_count,
        import_count,
        imports,
        exports,
        memory_min_pages,
        custom_bytes,
    })
}
