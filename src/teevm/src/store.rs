//! Stable memory: the source of truth for deployed modules, sealed signing seeds, the hedge
//! secret S, and the canister-wide attestation key.

use std::{borrow::Cow, cell::RefCell};

use ic_stable_structures::{
    Cell, DefaultMemoryImpl, StableBTreeMap, Storable,
    memory_manager::{MemoryId, MemoryManager, VirtualMemory},
    storable::Bound,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::api::{PRICES, Prices, SignatureScheme};

/// Module id. Immutable modules use BLAKE3 of the Wasm. Updatable modules use
/// `BLAKE3(scheme_id || public_key)`.
pub type Vk = [u8; 32];

type Memory = VirtualMemory<DefaultMemoryImpl>;

const MODULES_MEMORY: MemoryId = MemoryId::new(0);
const CONFIG_MEMORY: MemoryId = MemoryId::new(1);
const HEDGE_MEMORY: MemoryId = MemoryId::new(3);
const ATTESTATION_KEY_MEMORY: MemoryId = MemoryId::new(4);
const PRICES_MEMORY: MemoryId = MemoryId::new(5);

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum DeployedModule {
    V0(ModuleV0),
    Updatable(UpdatableModule),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ModuleV0 {
    #[serde(with = "serde_bytes")]
    pub wasm: Vec<u8>,
    /// The module's hedged signing seed `SS'` sealed under `DK'`.
    #[serde(with = "serde_bytes")]
    pub sealed_signing_seed: Vec<u8>,
    /// Program canister principal. Empty for legacy pre-canister records until redeployed.
    #[serde(default, with = "serde_bytes")]
    pub canister: Vec<u8>,
}

/// A module whose VK is `BLAKE3(scheme_id || public_key)`. `version` [`u32::MAX`] accepts no
/// later update. A null `previous_hash` means the signature covers the version and the program hash.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct UpdatableModule {
    pub version: u32,
    pub signature_scheme: SignatureScheme,
    #[serde(with = "serde_bytes")]
    pub public_key: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
    /// BLAKE3 of the Wasm this signature replaced. Absent on a first deploy.
    /// Null means the signature is `BLAKE3(u32be(version) || BLAKE3(wasm))`.
    #[serde(default, with = "serde_bytes")]
    pub previous_hash: Option<Vec<u8>>,
    #[serde(with = "serde_bytes")]
    pub wasm: Vec<u8>,
    /// The module's hedged signing seed `SS'` sealed under `DK'`. Derived once from the VK.
    #[serde(with = "serde_bytes")]
    pub sealed_signing_seed: Vec<u8>,
    /// Program canister principal. Empty for legacy pre-canister records until redeployed.
    #[serde(default, with = "serde_bytes")]
    pub canister: Vec<u8>,
    /// BLAKE3 of the guest Wasm. Empty until `canister` is set and `wasm` is cleared.
    #[serde(default, with = "serde_bytes")]
    pub code_hash: Vec<u8>,
}

/// The canister-wide Falcon-1024 (`fn-dsa-1024-v0-4-0`) attestation key pair.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SealedAttestationKey {
    /// 1793-byte Falcon-1024 verifying key returned by `attestation_key`.
    #[serde(with = "serde_bytes")]
    pub public_key: Vec<u8>,
    /// 2305-byte Falcon-1024 secret key sealed under `DK'` at [`crate::signing::ATTESTATION_KEY_PATH`].
    #[serde(with = "serde_bytes")]
    pub sealed_secret_key: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub enum AttestationKeyRecord {
    #[default]
    Unset,
    V0(SealedAttestationKey),
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PricesRecord {
    #[default]
    Default,
    V0(Prices),
}

/// Current stable-memory schema version written by `init` and enforced by `post_upgrade`.
pub const STABLE_FORMAT_VERSION: u32 = 1;

/// A config an earlier canister wrote may also hold prices and omit `stable_format_version`
/// (which decodes as `0`, causing `post_upgrade` to refuse an incompatible in-place upgrade).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub vetkd_key_name: String,
    #[serde(default)]
    pub stable_format_version: u32,
}

fn to_cbor<T: Serialize>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("CBOR encoding into a Vec cannot fail");
    bytes
}

fn from_cbor<T: DeserializeOwned>(bytes: &[u8]) -> T {
    ciborium::from_reader(bytes).expect("stable memory holds a value this canister encoded")
}

macro_rules! cbor_storable {
    ($ty:ty) => {
        impl Storable for $ty {
            fn to_bytes(&self) -> Cow<'_, [u8]> {
                Cow::Owned(to_cbor(self))
            }

            fn into_bytes(self) -> Vec<u8> {
                to_cbor(&self)
            }

            fn from_bytes(bytes: Cow<[u8]>) -> Self {
                from_cbor(&bytes)
            }

            const BOUND: Bound = Bound::Unbounded;
        }
    };
}

cbor_storable!(DeployedModule);
cbor_storable!(Config);
cbor_storable!(AttestationKeyRecord);
cbor_storable!(PricesRecord);

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
struct StoredHedgeRecord {
    record: teevm_hedge::RecordBytes,
}

impl Default for StoredHedgeRecord {
    fn default() -> Self {
        Self {
            record: teevm_hedge::RecordBytes::unset(),
        }
    }
}

impl Storable for StoredHedgeRecord {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(self.record.as_slice())
    }

    fn into_bytes(self) -> Vec<u8> {
        self.record.as_slice().to_vec()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        let record = match teevm_hedge::RecordBytes::decode(bytes.as_ref()) {
            teevm_hedge::Decoded::Unset => teevm_hedge::RecordBytes::unset(),
            teevm_hedge::Decoded::Secret(secret) => teevm_hedge::RecordBytes::provisioned(secret.as_bytes()),
        };
        Self { record }
    }

    const BOUND: Bound = Bound::Bounded {
        max_size: 33,
        is_fixed_size: false,
    };
}

thread_local! {
    static MEMORY_MANAGER: RefCell<MemoryManager<DefaultMemoryImpl>> =
        RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));

    static MODULES: RefCell<StableBTreeMap<Vk, DeployedModule, Memory>> = RefCell::new(
        StableBTreeMap::init(MEMORY_MANAGER.with_borrow(|m| m.get(MODULES_MEMORY))),
    );

    static CONFIG: RefCell<Cell<Config, Memory>> = RefCell::new(
        Cell::init(MEMORY_MANAGER.with_borrow(|m| m.get(CONFIG_MEMORY)), Config::default()),
    );

    static HEDGE: RefCell<Cell<StoredHedgeRecord, Memory>> = RefCell::new(Cell::init(
        MEMORY_MANAGER.with_borrow(|m| m.get(HEDGE_MEMORY)),
        StoredHedgeRecord::default(),
    ));

    static ATTESTATION_KEY: RefCell<Cell<AttestationKeyRecord, Memory>> = RefCell::new(Cell::init(
        MEMORY_MANAGER.with_borrow(|m| m.get(ATTESTATION_KEY_MEMORY)),
        AttestationKeyRecord::default(),
    ));

    static STORED_PRICES: RefCell<Cell<PricesRecord, Memory>> = RefCell::new(Cell::init(
        MEMORY_MANAGER.with_borrow(|m| m.get(PRICES_MEMORY)),
        PricesRecord::default(),
    ));
}

pub fn prices() -> Prices {
    STORED_PRICES.with_borrow(|cell| match *cell.get() {
        PricesRecord::Default => PRICES,
        PricesRecord::V0(prices) => prices,
    })
}

pub fn set_prices(prices: Prices) {
    STORED_PRICES.with_borrow_mut(|cell| cell.set(PricesRecord::V0(prices)));
}

pub fn attestation_key() -> Option<SealedAttestationKey> {
    ATTESTATION_KEY.with_borrow(|cell| match cell.get() {
        AttestationKeyRecord::Unset => None,
        AttestationKeyRecord::V0(key) => Some(key.clone()),
    })
}

/// Stores `key` unless an attestation key is already stored, returning the stored key.
pub fn set_attestation_key_if_absent(key: SealedAttestationKey) -> SealedAttestationKey {
    ATTESTATION_KEY.with_borrow_mut(|cell| match cell.get() {
        AttestationKeyRecord::V0(existing) => existing.clone(),
        AttestationKeyRecord::Unset => {
            cell.set(AttestationKeyRecord::V0(key.clone()));
            key
        }
    })
}

pub struct HedgeSlot;

impl teevm_hedge::canister::HedgeSlot for HedgeSlot {
    fn read(&self) -> teevm_hedge::RecordBytes {
        HEDGE.with_borrow(|cell| cell.get().record.clone())
    }

    fn write(&self, record: &teevm_hedge::RecordBytes) {
        let stored = StoredHedgeRecord { record: record.clone() };
        HEDGE.with_borrow_mut(|cell| {
            let mut old = cell.set(stored);
            old.zeroize();
        });
    }
}

pub fn config() -> Config {
    CONFIG.with_borrow(|cell| cell.get().clone())
}

pub fn set_config(config: Config) {
    CONFIG.with_borrow_mut(|cell| cell.set(config));
}

pub fn get_module(vk: &Vk) -> Option<DeployedModule> {
    MODULES.with_borrow(|modules| modules.get(vk))
}

pub fn contains_module(vk: &Vk) -> bool {
    MODULES.with_borrow(|modules| modules.contains_key(vk))
}

/// Stores `module` under `vk` unless a module is already stored there, keeping its stored fields.
/// Returns whether this call stored `module`.
pub fn insert_module_if_absent(vk: Vk, module: DeployedModule) -> bool {
    MODULES.with_borrow_mut(|modules| {
        if modules.contains_key(&vk) {
            false
        } else {
            modules.insert(vk, module);
            true
        }
    })
}

/// Replaces the module at `vk`. Returns false when `vk` is absent, and does not insert it.
pub fn replace_module(vk: &Vk, module: DeployedModule) -> bool {
    MODULES.with_borrow_mut(|modules| {
        if !modules.contains_key(vk) {
            return false;
        }
        modules.insert(*vk, module);
        true
    })
}

#[cfg(test)]
mod tests {
    use teevm_hedge::canister::HedgeSlot as _;

    use super::*;

    #[test]
    fn deployed_module_cbor_roundtrip() {
        let module = DeployedModule::V0(ModuleV0 {
            wasm: b"\0asm\x01\0\0\0".to_vec(),
            sealed_signing_seed: vec![0x5a; 48],
            canister: Vec::new(),
        });

        let bytes = module.to_bytes().into_owned();
        assert_eq!(DeployedModule::from_bytes(Cow::Owned(bytes.clone())), module);
        assert_eq!(module.clone().into_bytes(), bytes);
    }

    #[test]
    fn cbor_layout_is_a_tagged_enum_with_byte_strings() {
        let module = DeployedModule::V0(ModuleV0 {
            wasm: vec![0xaa, 0xbb],
            sealed_signing_seed: vec![0xcc, 0xdd],
            canister: Vec::new(),
        });
        let value: ciborium::Value = ciborium::from_reader(module.to_bytes().as_ref()).unwrap();

        let outer = value.as_map().unwrap();
        assert_eq!(outer.len(), 1);
        assert_eq!(outer[0].0.as_text(), Some("V0"));
        let fields = outer[0].1.as_map().unwrap();
        let field = |name: &str| {
            fields
                .iter()
                .find(|(k, _)| k.as_text() == Some(name))
                .map(|(_, v)| v)
                .unwrap()
        };
        assert_eq!(field("wasm").as_bytes().map(Vec::as_slice), Some(&[0xaa, 0xbb][..]));
        assert_eq!(
            field("sealed_signing_seed").as_bytes().map(Vec::as_slice),
            Some(&[0xcc, 0xdd][..])
        );
    }

    #[test]
    fn a_config_with_stored_prices_still_decodes() {
        #[derive(Serialize)]
        struct StoredPrices {
            deploy_base: u64,
            prepare: u64,
        }
        #[derive(Serialize)]
        struct ConfigWithPrices {
            vetkd_key_name: String,
            prices: StoredPrices,
        }
        let config: Config = from_cbor(&to_cbor(&ConfigWithPrices {
            vetkd_key_name: "key_1".to_string(),
            prices: StoredPrices {
                deploy_base: 1,
                prepare: 7,
            },
        }));
        assert_eq!(
            config,
            Config {
                vetkd_key_name: "key_1".to_string(),
                stable_format_version: 0,
            }
        );
        assert_eq!(Config::from_bytes(config.to_bytes()), config);

        let current = Config {
            vetkd_key_name: "key_1".to_string(),
            stable_format_version: STABLE_FORMAT_VERSION,
        };
        assert_eq!(Config::from_bytes(current.to_bytes()), current);
    }

    #[test]
    fn insert_module_if_absent_keeps_existing_module() {
        let vk = [3u8; 32];
        assert!(insert_module_if_absent(
            vk,
            DeployedModule::V0(ModuleV0 {
                wasm: vec![1, 2, 3],
                sealed_signing_seed: vec![0x11; 48],
                canister: Vec::new(),
            }),
        ));
        assert!(!insert_module_if_absent(
            vk,
            DeployedModule::V0(ModuleV0 {
                wasm: vec![9, 9, 9],
                sealed_signing_seed: vec![0x99; 48],
                canister: Vec::new(),
            }),
        ));

        let DeployedModule::V0(module) = get_module(&vk).unwrap() else {
            panic!("the stored module is immutable");
        };
        assert_eq!(module.wasm, vec![1, 2, 3]);
        assert_eq!(module.sealed_signing_seed, vec![0x11; 48]);
    }

    #[test]
    fn an_updatable_record_without_previous_hash_decodes() {
        #[derive(Serialize)]
        enum Record {
            Updatable(Module),
        }
        #[derive(Serialize)]
        struct Module {
            version: u32,
            signature_scheme: SignatureScheme,
            #[serde(with = "serde_bytes")]
            public_key: Vec<u8>,
            #[serde(with = "serde_bytes")]
            signature: Vec<u8>,
            #[serde(with = "serde_bytes")]
            wasm: Vec<u8>,
            #[serde(with = "serde_bytes")]
            sealed_signing_seed: Vec<u8>,
        }
        let wasm = b"\0asmlegacy".to_vec();
        let bytes = to_cbor(&Record::Updatable(Module {
            version: 1,
            signature_scheme: SignatureScheme::Ed25519,
            public_key: vec![7; 32],
            signature: vec![9; 64],
            wasm: wasm.clone(),
            sealed_signing_seed: vec![3; 48],
        }));
        let DeployedModule::Updatable(module) = DeployedModule::from_bytes(Cow::Borrowed(&bytes)) else {
            panic!("the record is updatable");
        };
        assert_eq!(module.previous_hash, None);
        assert_eq!(module.wasm, wasm);
        assert_eq!(module.version, 1);
    }

    #[test]
    fn updatable_module_roundtrips_and_replace_keeps_the_key() {
        let vk = [0x91; 32];
        let module = DeployedModule::Updatable(UpdatableModule {
            version: 1,
            signature_scheme: crate::api::SignatureScheme::Ed25519,
            public_key: vec![0x21; 8],
            signature: vec![0x31; 8],
            previous_hash: None,
            wasm: vec![0x01, 0x02],
            sealed_signing_seed: vec![0x44; 8],
            canister: Vec::new(),
            code_hash: Vec::new(),
        });
        assert_eq!(module.to_bytes().len(), module.clone().into_bytes().len());
        assert_eq!(DeployedModule::from_bytes(module.to_bytes()), module);
        assert!(insert_module_if_absent(vk, module.clone()));
        let replaced = DeployedModule::Updatable(UpdatableModule {
            version: 2,
            signature_scheme: crate::api::SignatureScheme::Ed25519,
            public_key: vec![0x21; 8],
            signature: vec![0x32; 8],
            previous_hash: Some(vec![0x66; 32]),
            wasm: vec![0x09],
            sealed_signing_seed: vec![0x44; 8],
            canister: Vec::new(),
            code_hash: Vec::new(),
        });
        assert!(replace_module(&vk, replaced.clone()));
        assert_eq!(get_module(&vk), Some(replaced));
        assert!(!replace_module(&[0x92; 32], module));
    }

    #[test]
    fn hedge_record_encoding_roundtrips() {
        let secret = [0x11; 32];
        for (record, bytes) in [
            (teevm_hedge::RecordBytes::unset(), vec![0]),
            (
                teevm_hedge::RecordBytes::provisioned(&secret),
                [&[1][..], &secret].concat(),
            ),
        ] {
            let stored = StoredHedgeRecord { record: record.clone() };
            let encoded = stored.to_bytes();
            assert!(matches!(encoded, Cow::Borrowed(_)), "to_bytes borrows without a Vec");
            assert_eq!(encoded.as_ref(), bytes.as_slice());
            assert_eq!(stored.clone().into_bytes(), bytes);
            assert_eq!(
                StoredHedgeRecord::from_bytes(Cow::Owned(bytes)).record.as_slice(),
                record.as_slice()
            );
        }
        assert_eq!(
            StoredHedgeRecord::from_bytes(Cow::Borrowed(&[])).record.as_slice(),
            teevm_hedge::RecordBytes::unset().as_slice()
        );
        let Bound::Bounded { max_size, .. } = StoredHedgeRecord::BOUND else {
            panic!("the hedge record is bounded");
        };
        assert_eq!(
            max_size as usize,
            StoredHedgeRecord {
                record: teevm_hedge::RecordBytes::provisioned(&secret),
            }
            .to_bytes()
            .len()
        );
    }

    #[test]
    fn hedge_slot_starts_unset_and_keeps_what_is_written() {
        assert!(!teevm_hedge::canister::is_ready(&HedgeSlot));
        assert!(teevm_hedge::canister::load(&HedgeSlot).is_none());

        HedgeSlot.write(&teevm_hedge::RecordBytes::provisioned(&[0x11; 32]));
        assert!(teevm_hedge::canister::is_ready(&HedgeSlot));
        assert_eq!(teevm_hedge::canister::load(&HedgeSlot).unwrap().as_bytes(), &[0x11; 32]);
    }

    #[test]
    fn attestation_key_cbor_roundtrip_and_byte_string_layout() {
        let unset = AttestationKeyRecord::Unset;
        assert_eq!(AttestationKeyRecord::from_bytes(unset.to_bytes()), unset);

        let key = SealedAttestationKey {
            public_key: vec![0x0a, 0x11, 0x22],
            sealed_secret_key: vec![0x33, 0x44, 0x55],
        };
        let record = AttestationKeyRecord::V0(key);
        let bytes = record.to_bytes().into_owned();
        assert_eq!(AttestationKeyRecord::from_bytes(Cow::Owned(bytes.clone())), record);
        assert_eq!(record.clone().into_bytes(), bytes);

        let value: ciborium::Value = ciborium::from_reader(bytes.as_slice()).unwrap();
        let outer = value.as_map().unwrap();
        assert_eq!(outer.len(), 1);
        assert_eq!(outer[0].0.as_text(), Some("V0"));
        let fields = outer[0].1.as_map().unwrap();
        let field = |name: &str| {
            fields
                .iter()
                .find(|(k, _)| k.as_text() == Some(name))
                .map(|(_, v)| v)
                .unwrap()
        };
        assert_eq!(
            field("public_key").as_bytes().map(Vec::as_slice),
            Some(&[0x0a, 0x11, 0x22][..])
        );
        assert_eq!(
            field("sealed_secret_key").as_bytes().map(Vec::as_slice),
            Some(&[0x33, 0x44, 0x55][..])
        );
    }

    #[test]
    fn attestation_key_starts_unset_and_keeps_existing() {
        assert_eq!(attestation_key(), None);
        let first = SealedAttestationKey {
            public_key: vec![0x0a; 16],
            sealed_secret_key: vec![0xbb; 32],
        };
        let second = SealedAttestationKey {
            public_key: vec![0x0b; 16],
            sealed_secret_key: vec![0xcc; 32],
        };
        assert_eq!(set_attestation_key_if_absent(first.clone()), first);
        assert_eq!(attestation_key(), Some(first.clone()));
        assert_eq!(set_attestation_key_if_absent(second), first);
        assert_eq!(attestation_key(), Some(first));
    }

    #[test]
    fn prices_record_cbor_roundtrip_and_default_fallback() {
        assert_eq!(
            PricesRecord::from_bytes(PricesRecord::Default.to_bytes()),
            PricesRecord::Default
        );

        let custom = Prices {
            prepare: 500_000,
            run_base: 20_000_000,
            run_included_instructions: 500_000_000,
            run_reservation: 200_000_000,
            ..PRICES
        };
        let record = PricesRecord::V0(custom);
        let bytes = record.to_bytes().into_owned();
        assert_eq!(PricesRecord::from_bytes(Cow::Owned(bytes.clone())), record);
        assert_eq!(record.into_bytes(), bytes);

        assert_eq!(prices(), PRICES);
        set_prices(custom);
        assert_eq!(prices(), custom);
        // Reset for any subsequent tests sharing the thread.
        set_prices(PRICES);
    }
}
