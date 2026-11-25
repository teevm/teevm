//! Stable memory: the source of truth for deployed modules and sealed signing keys.

use std::{borrow::Cow, cell::RefCell, ops::Bound as RangeBound};

use ic_stable_structures::{
    Cell, DefaultMemoryImpl, StableBTreeMap, Storable,
    memory_manager::{MemoryId, MemoryManager, VirtualMemory},
    storable::Bound,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::api::{Prices, SignatureAlgorithm};

/// BLAKE3 hash of a deployed Wasm module.
pub type Vk = [u8; 32];

type Memory = VirtualMemory<DefaultMemoryImpl>;

const MODULES_MEMORY: MemoryId = MemoryId::new(0);
const CONFIG_MEMORY: MemoryId = MemoryId::new(1);
const BACKFILL_MEMORY: MemoryId = MemoryId::new(2);

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum DeployedModule {
    V0(ModuleV0),
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ModuleV0 {
    #[serde(with = "serde_bytes")]
    pub wasm: Vec<u8>,
    #[serde(default)]
    pub signing_keys: SigningKeys,
}

/// Signing keys derived for one module. `deploy` fills every slot, and a slot's key pair never
/// changes; an upgrade may reseal its secret under the current at-rest key.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct SigningKeys {
    pub ecdsa_secp256k1: Option<SealedSigningKey>,
    pub schnorr_secp256k1: Option<SealedSigningKey>,
    pub ed25519: Option<SealedSigningKey>,
    pub falcon_1024: Option<SealedSigningKey>,
}

impl SigningKeys {
    pub fn get(&self, algorithm: SignatureAlgorithm) -> Option<&SealedSigningKey> {
        match algorithm {
            SignatureAlgorithm::Ecdsa_Secp256k1 => self.ecdsa_secp256k1.as_ref(),
            SignatureAlgorithm::Schnorr_Secp256k1 => self.schnorr_secp256k1.as_ref(),
            SignatureAlgorithm::Ed25519 => self.ed25519.as_ref(),
            SignatureAlgorithm::Falcon_1024 => self.falcon_1024.as_ref(),
        }
    }

    pub fn insert_if_absent(&mut self, algorithm: SignatureAlgorithm, key: SealedSigningKey) {
        let slot = self.slot_mut(algorithm);
        if slot.is_none() {
            *slot = Some(key);
        }
    }

    fn slot_mut(&mut self, algorithm: SignatureAlgorithm) -> &mut Option<SealedSigningKey> {
        match algorithm {
            SignatureAlgorithm::Ecdsa_Secp256k1 => &mut self.ecdsa_secp256k1,
            SignatureAlgorithm::Schnorr_Secp256k1 => &mut self.schnorr_secp256k1,
            SignatureAlgorithm::Ed25519 => &mut self.ed25519,
            SignatureAlgorithm::Falcon_1024 => &mut self.falcon_1024,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SealedSigningKey {
    #[serde(with = "serde_bytes")]
    pub public_key: Vec<u8>,
    /// The secret key encrypted under the canister decryption key.
    #[serde(with = "serde_bytes")]
    pub sealed_secret: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub vetkd_key_name: String,
    /// A config an older canister wrote has none and gets [`Prices::INITIAL`].
    #[serde(default)]
    pub prices: Prices,
}

/// How far the upgrade backfill has read. `None` means the next batch starts at the first module.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct BackfillCursor {
    pub last_vk: Option<Vk>,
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
cbor_storable!(BackfillCursor);

thread_local! {
    static MEMORY_MANAGER: RefCell<MemoryManager<DefaultMemoryImpl>> =
        RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));

    static MODULES: RefCell<StableBTreeMap<Vk, DeployedModule, Memory>> = RefCell::new(
        StableBTreeMap::init(MEMORY_MANAGER.with_borrow(|m| m.get(MODULES_MEMORY))),
    );

    static CONFIG: RefCell<Cell<Config, Memory>> = RefCell::new(
        Cell::init(MEMORY_MANAGER.with_borrow(|m| m.get(CONFIG_MEMORY)), Config::default()),
    );

    static BACKFILL: RefCell<Cell<BackfillCursor, Memory>> = RefCell::new(Cell::init(
        MEMORY_MANAGER.with_borrow(|m| m.get(BACKFILL_MEMORY)),
        BackfillCursor::default(),
    ));
}

pub fn config() -> Config {
    CONFIG.with_borrow(|cell| cell.get().clone())
}

pub fn set_config(config: Config) {
    CONFIG.with_borrow_mut(|cell| cell.set(config));
}

pub fn prices() -> Prices {
    CONFIG.with_borrow(|cell| cell.get().prices)
}

pub fn set_prices(prices: Prices) {
    set_config(Config { prices, ..config() });
}

pub fn get_module(vk: &Vk) -> Option<DeployedModule> {
    MODULES.with_borrow(|modules| modules.get(vk))
}

pub fn contains_module(vk: &Vk) -> bool {
    MODULES.with_borrow(|modules| modules.contains_key(vk))
}

pub fn backfill_cursor() -> Option<Vk> {
    BACKFILL.with_borrow(|cell| cell.get().last_vk)
}

pub fn set_backfill_cursor(last_vk: Option<Vk>) {
    BACKFILL.with_borrow_mut(|cell| cell.set(BackfillCursor { last_vk }));
}

/// Module VKs strictly after `after`, in order, at most `limit`.
pub fn module_vks_after(after: Option<Vk>, limit: usize) -> Vec<Vk> {
    MODULES.with_borrow(|modules| {
        let range = match after {
            Some(vk) => (RangeBound::Excluded(vk), RangeBound::Unbounded),
            None => (RangeBound::Unbounded, RangeBound::Unbounded),
        };
        modules.keys_range(range).take(limit).collect()
    })
}

/// Stores `module` under `vk` unless a module is already stored there, keeping its signing keys.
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

/// Stores a signing key for `vk` unless one is already stored for `algorithm`.
pub fn insert_signing_key_if_absent(vk: &Vk, algorithm: SignatureAlgorithm, key: SealedSigningKey) {
    write_signing_key(vk, algorithm, key, |_, _| false);
}

/// Stores a signing key for `vk` in an empty slot, or over a stored key with the same public key
/// to reseal that key pair. A different key pair is never replaced.
pub fn insert_or_reseal_signing_key(vk: &Vk, algorithm: SignatureAlgorithm, key: SealedSigningKey) {
    write_signing_key(vk, algorithm, key, |stored, key| stored.public_key == key.public_key);
}

fn write_signing_key(
    vk: &Vk,
    algorithm: SignatureAlgorithm,
    key: SealedSigningKey,
    replaces: impl FnOnce(&SealedSigningKey, &SealedSigningKey) -> bool,
) {
    MODULES.with_borrow_mut(|modules| {
        let Some(mut module) = modules.get(vk) else {
            return;
        };
        let slot = match &mut module {
            DeployedModule::V0(module) => module.signing_keys.slot_mut(algorithm),
        };
        if slot.as_ref().is_none_or(|stored| replaces(stored, &key)) {
            *slot = Some(key);
            modules.insert(*vk, module);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sealed(tag: u8) -> SealedSigningKey {
        SealedSigningKey {
            public_key: vec![tag; 33],
            sealed_secret: vec![tag ^ 0xff; 48],
        }
    }

    #[test]
    fn deployed_module_cbor_roundtrip() {
        let module = DeployedModule::V0(ModuleV0 {
            wasm: b"\0asm\x01\0\0\0".to_vec(),
            signing_keys: SigningKeys {
                ed25519: Some(sealed(7)),
                falcon_1024: Some(sealed(9)),
                ..SigningKeys::default()
            },
        });

        let bytes = module.to_bytes().into_owned();
        assert_eq!(DeployedModule::from_bytes(Cow::Owned(bytes.clone())), module);
        assert_eq!(module.clone().into_bytes(), bytes);
    }

    #[test]
    fn cbor_layout_is_a_tagged_enum_with_byte_strings() {
        let module = DeployedModule::V0(ModuleV0 {
            wasm: vec![0xaa, 0xbb],
            signing_keys: SigningKeys::default(),
        });
        let value: ciborium::Value = ciborium::from_reader(module.to_bytes().as_ref()).unwrap();

        let outer = value.as_map().unwrap();
        assert_eq!(outer.len(), 1);
        assert_eq!(outer[0].0.as_text(), Some("V0"));
        let fields = outer[0].1.as_map().unwrap();
        let wasm = fields
            .iter()
            .find(|(k, _)| k.as_text() == Some("wasm"))
            .map(|(_, v)| v)
            .unwrap();
        assert_eq!(wasm.as_bytes().map(Vec::as_slice), Some(&[0xaa, 0xbb][..]));
    }

    #[test]
    fn config_without_prices_gets_the_initial_prices() {
        #[derive(Serialize)]
        struct OlderConfig {
            vetkd_key_name: String,
        }
        let config: Config = from_cbor(&to_cbor(&OlderConfig {
            vetkd_key_name: "key_1".to_string(),
        }));
        assert_eq!(config.vetkd_key_name, "key_1");
        assert_eq!(config.prices, Prices::INITIAL);

        let changed = Config {
            prices: Prices {
                prepare: 7,
                ..Prices::INITIAL
            },
            ..config
        };
        assert_eq!(Config::from_bytes(changed.to_bytes()), changed);
    }

    #[test]
    fn signing_keys_tolerate_missing_fields() {
        #[derive(Serialize)]
        struct OnlyEd25519 {
            ed25519: Option<SealedSigningKey>,
        }
        let keys: SigningKeys = from_cbor(&to_cbor(&OnlyEd25519 {
            ed25519: Some(sealed(1)),
        }));
        assert_eq!(keys.ed25519, Some(sealed(1)));
        assert_eq!(keys.falcon_1024, None);
    }

    #[test]
    fn signing_key_is_written_once() {
        let vk = [3u8; 32];
        insert_module_if_absent(
            vk,
            DeployedModule::V0(ModuleV0 {
                wasm: vec![1, 2, 3],
                signing_keys: SigningKeys::default(),
            }),
        );

        insert_signing_key_if_absent(&vk, SignatureAlgorithm::Ed25519, sealed(1));
        insert_signing_key_if_absent(&vk, SignatureAlgorithm::Ed25519, sealed(2));
        insert_module_if_absent(
            vk,
            DeployedModule::V0(ModuleV0 {
                wasm: vec![1, 2, 3],
                signing_keys: SigningKeys::default(),
            }),
        );

        let DeployedModule::V0(module) = get_module(&vk).unwrap();
        assert_eq!(module.signing_keys.ed25519, Some(sealed(1)));
        assert_eq!(module.signing_keys.ecdsa_secp256k1, None);
    }

    #[test]
    fn reseal_replaces_only_the_same_key_pair() {
        let vk = [4u8; 32];
        insert_module_if_absent(
            vk,
            DeployedModule::V0(ModuleV0 {
                wasm: vec![4],
                signing_keys: SigningKeys::default(),
            }),
        );
        let stored = || {
            let DeployedModule::V0(module) = get_module(&vk).unwrap();
            module.signing_keys.ed25519
        };
        let resealed = SealedSigningKey {
            sealed_secret: vec![0x55; 48],
            ..sealed(1)
        };

        insert_or_reseal_signing_key(&vk, SignatureAlgorithm::Ed25519, sealed(1));
        assert_eq!(stored(), Some(sealed(1)));
        insert_or_reseal_signing_key(&vk, SignatureAlgorithm::Ed25519, resealed.clone());
        assert_eq!(stored(), Some(resealed.clone()));
        insert_or_reseal_signing_key(&vk, SignatureAlgorithm::Ed25519, sealed(2));
        assert_eq!(stored(), Some(resealed));
    }

    #[test]
    fn backfill_cursor_skips_modules_already_examined() {
        let stored = || {
            DeployedModule::V0(ModuleV0 {
                wasm: vec![1],
                signing_keys: SigningKeys::default(),
            })
        };
        let first = [0xB1; 32];
        let second = [0xB2; 32];
        let third = [0xB3; 32];
        for vk in [second, first, third] {
            insert_module_if_absent(vk, stored());
        }

        let wanted = [first, second, third];
        let mine = |after, limit| {
            module_vks_after(after, limit)
                .into_iter()
                .filter(|vk| wanted.contains(vk))
                .collect::<Vec<_>>()
        };
        assert_eq!(mine(None, 1000), vec![first, second, third]);
        let next = module_vks_after(Some(first), 1);
        assert_eq!(next.len(), 1);
        assert!(next[0] > first);

        set_backfill_cursor(Some(first));
        assert_eq!(backfill_cursor(), Some(first));
        assert_eq!(mine(backfill_cursor(), 1000), vec![second, third]);
        set_backfill_cursor(None);
        assert_eq!(backfill_cursor(), None);
    }
}
