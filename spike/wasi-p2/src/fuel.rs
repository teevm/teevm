//! Wasmi 2.0.4 fuel for one guest entry call.
//!
//! Compilation is eager, and fuel is set only after instantiation, so the
//! counter does not include translation. Wasmi's default operator cost is 1
//! for an ordinary operator and 0 for nop, drop, block, loop, unreachable,
//! return, else, and end. Copies cost one fuel per 64 bytes.

use wasmi::{CompilationMode, Config, Engine, Module};

pub struct GuestWasm {
    engine: Engine,
    module: Module,
}

impl GuestWasm {
    pub fn compile(bytes: &[u8]) -> Result<Self, String> {
        let mut config = Config::default();
        config
            .consume_fuel(true)
            .compilation_mode(CompilationMode::Eager)
            .wasm_multi_memory(false)
            .wasm_custom_page_sizes(false);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, bytes).map_err(|error| error.to_string())?;
        Ok(Self { engine, module })
    }

    pub fn engine(&self) -> &Engine {
        &self.engine
    }

    pub fn module(&self) -> &Module {
        &self.module
    }
}

/// Same engine settings as `guest::engine` in the teeVM crate.
pub fn open_like_deploy(bytes: &[u8]) -> Result<(), String> {
    let mut config = Config::default();
    config
        .consume_fuel(false)
        .compilation_mode(CompilationMode::LazyTranslation)
        .wasm_multi_memory(false)
        .wasm_custom_page_sizes(false);
    let engine = Engine::new(&config);
    Module::new(&engine, bytes)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// Same parser loop as `validate_image` in `transform.rs`.
pub fn parse_like_transform(bytes: &[u8]) -> Result<(), String> {
    let mut validator = wasmparser::Validator::new_with_features(wasmparser::WasmFeatures::default());
    for payload in wasmparser::Parser::new(0).parse_all(bytes) {
        let payload = payload.map_err(|error| error.to_string())?;
        if let wasmparser::ValidPayload::Func(to_validate, body) =
            validator.payload(&payload).map_err(|error| error.to_string())?
        {
            let mut func_validator = to_validate.into_validator(Default::default());
            func_validator.validate(&body).map_err(|error| error.to_string())?;
        }
    }
    Ok(())
}
