//! Minimal Wasmtime `ic0` host for running transformed program-canister Wasm modules in tests.

use wasmtime::{Caller, Engine, Extern, Func, Linker, Memory, Module, Store};

pub struct Host {
    caller: Vec<u8>,
    arg: Vec<u8>,
    reply: Vec<u8>,
    #[allow(dead_code)]
    pub stable: Vec<u8>,
}

pub struct Session {
    pub store: Store<Host>,
    #[allow(dead_code)]
    pub memory: Memory,
    exec: Func,
}

fn wasm_memory(caller: &mut Caller<'_, Host>) -> Memory {
    match caller.get_export("memory") {
        Some(Extern::Memory(memory)) => memory,
        _ => panic!("the transformed module exports no memory"),
    }
}

fn read_mem(caller: &mut Caller<'_, Host>, src: usize, size: usize) -> Vec<u8> {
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
                let bytes = read_mem(&mut caller, src as usize, size as usize);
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
                let bytes = read_mem(&mut caller, src as usize, size as usize);
                let start = offset as usize;
                caller.data_mut().stable[start..start + bytes.len()].copy_from_slice(&bytes);
            },
        )
        .unwrap();
}

impl Session {
    pub fn open(transformed_wasm: &[u8], caller: &[u8]) -> Result<Self, String> {
        let engine = Engine::default();
        let module = Module::new(&engine, transformed_wasm).map_err(|err| err.to_string())?;
        let mut store = Store::new(
            &engine,
            Host {
                caller: caller.to_vec(),
                arg: vec![0; 32],
                reply: Vec::new(),
                stable: Vec::new(),
            },
        );
        let mut linker = Linker::new(&engine);
        link_ic0(&mut linker);
        let instance = linker.instantiate(&mut store, &module).map_err(|err| err.to_string())?;
        let memory = instance.get_memory(&mut store, "memory").ok_or("missing memory")?;
        let exec = instance
            .get_func(&mut store, "canister_update exec")
            .ok_or("missing exec")?;
        Ok(Self { store, memory, exec })
    }

    pub fn call(&mut self, seed: &[u8; 32], stdin: &[u8]) -> Result<Vec<u8>, String> {
        let host = self.store.data_mut();
        host.arg = seed.to_vec();
        host.arg.extend_from_slice(stdin);
        host.reply.clear();
        self.exec
            .call(&mut self.store, &[], &mut [])
            .map_err(|err| format!("{err:#}"))?;
        Ok(self.store.data().reply.clone())
    }
}

pub fn stdout(reply: &[u8]) -> &[u8] {
    assert!(reply.len() >= 9, "reply {reply:?}");
    assert_eq!(reply[0], 0, "reply {reply:?}");
    assert_eq!(u64::from_le_bytes(reply[reply.len() - 8..].try_into().unwrap()), 7);
    &reply[1..reply.len() - 8]
}
