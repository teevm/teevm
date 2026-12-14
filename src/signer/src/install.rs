use std::cell::RefCell;

use candid::Principal;
use ic_stable_structures::Memory as _;

pub const DEFAULT_CYCLES_LEDGER: &str = "um5iw-rqaaa-aaaaq-qaaba-cai";

struct Install {
    credits_ledger: Principal,
    cycles_ledger: Principal,
}

thread_local! {
    static INSTALL: RefCell<Option<Install>> = const { RefCell::new(None) };
}

const CONFIG_MEMORY: u8 = 1;

pub fn persist(credits: Principal, cycles: Principal, origins: &[String]) {
    let mut payload = Vec::new();
    push_principal(&mut payload, credits);
    push_principal(&mut payload, cycles);
    let count = u32::try_from(origins.len()).expect("origin count");
    payload.extend(count.to_be_bytes());
    for origin in origins {
        let len = u16::try_from(origin.len()).expect("origin length");
        payload.extend(len.to_be_bytes());
        payload.extend(origin.as_bytes());
    }
    let mut bytes = Vec::with_capacity(4 + payload.len());
    let len = u32::try_from(payload.len()).expect("config length");
    bytes.extend(len.to_be_bytes());
    bytes.extend(payload);
    let memory = crate::hedge::memory(CONFIG_MEMORY);
    let pages = u64::try_from(bytes.len()).expect("config length").div_ceil(65_536);
    let have = memory.size();
    if have < pages && memory.grow(pages - have) < 0 {
        ic_cdk::trap("config memory");
    }
    memory.write(0, &bytes);
}

pub fn load() -> (Principal, Principal, Vec<String>) {
    let memory = crate::hedge::memory(CONFIG_MEMORY);
    if memory.size() == 0 {
        ic_cdk::trap("install");
    }
    let mut len_buf = [0u8; 4];
    memory.read(0, &mut len_buf);
    let len = u32::from_be_bytes(len_buf) as usize;
    let mut payload = vec![0u8; len];
    memory.read(4, &mut payload);
    parse_config(&payload).unwrap_or_else(|_| ic_cdk::trap("install"))
}

fn push_principal(out: &mut Vec<u8>, principal: Principal) {
    let bytes = principal.as_slice();
    let len = u8::try_from(bytes.len()).expect("principal length");
    out.push(len);
    out.extend(bytes);
}

fn parse_config(mut bytes: &[u8]) -> Result<(Principal, Principal, Vec<String>), ()> {
    let credits = take_principal(&mut bytes)?;
    let cycles = take_principal(&mut bytes)?;
    if bytes.len() < 4 {
        return Err(());
    }
    let count = u32::from_be_bytes(bytes[..4].try_into().map_err(|_| ())?);
    bytes = &bytes[4..];
    let mut origins = Vec::with_capacity(count as usize);
    for _ in 0..count {
        if bytes.len() < 2 {
            return Err(());
        }
        let len = u16::from_be_bytes(bytes[..2].try_into().map_err(|_| ())?) as usize;
        bytes = &bytes[2..];
        if bytes.len() < len {
            return Err(());
        }
        let origin = std::str::from_utf8(&bytes[..len]).map_err(|_| ())?.to_string();
        bytes = &bytes[len..];
        origins.push(origin);
    }
    if bytes.is_empty() {
        Ok((credits, cycles, origins))
    } else {
        Err(())
    }
}

fn take_principal(bytes: &mut &[u8]) -> Result<Principal, ()> {
    let len = *bytes.first().ok_or(())? as usize;
    *bytes = &bytes[1..];
    if bytes.len() < len {
        return Err(());
    }
    let principal = Principal::try_from_slice(&bytes[..len]).map_err(|_| ())?;
    *bytes = &bytes[len..];
    Ok(principal)
}

pub fn set(credits_ledger: Principal, cycles_ledger: Principal) {
    INSTALL.with(|install| {
        *install.borrow_mut() = Some(Install {
            credits_ledger,
            cycles_ledger,
        });
    });
}

pub fn credits_ledger() -> Principal {
    INSTALL.with(|install| {
        install
            .borrow()
            .as_ref()
            .map(|install| install.credits_ledger)
            .unwrap_or_else(|| ic_cdk::trap("install"))
    })
}

pub fn cycles_ledger() -> Principal {
    INSTALL.with(|install| {
        install
            .borrow()
            .as_ref()
            .map(|install| install.cycles_ledger)
            .unwrap_or_else(|| ic_cdk::trap("install"))
    })
}

pub fn default_cycles_ledger() -> Principal {
    Principal::from_text(DEFAULT_CYCLES_LEDGER).unwrap_or_else(|_| ic_cdk::trap("cycles ledger"))
}
