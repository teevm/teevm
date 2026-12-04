//! Stable memory: the source of truth for deployed modules, sealed signing keys, and the hedge
//! secret S.

use std::{borrow::Cow, cell::RefCell, fmt, ops::Bound as RangeBound};

use ic_stable_structures::{
    Cell, DefaultMemoryImpl, StableBTreeMap, Storable,
    memory_manager::{MemoryId, MemoryManager, VirtualMemory},
    storable::Bound,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::api::SignatureScheme;

/// BLAKE3 hash of a deployed Wasm module.
pub type Vk = [u8; 32];

type Memory = VirtualMemory<DefaultMemoryImpl>;

const MODULES_MEMORY: MemoryId = MemoryId::new(0);
const CONFIG_MEMORY: MemoryId = MemoryId::new(1);
const BACKFILL_MEMORY: MemoryId = MemoryId::new(2);
const HEDGE_MEMORY: MemoryId = MemoryId::new(3);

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
    pub fn get(&self, scheme: SignatureScheme) -> Option<&SealedSigningKey> {
        match scheme {
            SignatureScheme::Ecdsa_Secp256k1 => self.ecdsa_secp256k1.as_ref(),
            SignatureScheme::Schnorr_Secp256k1 => self.schnorr_secp256k1.as_ref(),
            SignatureScheme::Ed25519 => self.ed25519.as_ref(),
            SignatureScheme::Falcon_1024 => self.falcon_1024.as_ref(),
        }
    }

    pub fn insert_if_absent(&mut self, scheme: SignatureScheme, key: SealedSigningKey) {
        let slot = self.slot_mut(scheme);
        if slot.is_none() {
            *slot = Some(key);
        }
    }

    fn slot_mut(&mut self, scheme: SignatureScheme) -> &mut Option<SealedSigningKey> {
        match scheme {
            SignatureScheme::Ecdsa_Secp256k1 => &mut self.ecdsa_secp256k1,
            SignatureScheme::Schnorr_Secp256k1 => &mut self.schnorr_secp256k1,
            SignatureScheme::Ed25519 => &mut self.ed25519,
            SignatureScheme::Falcon_1024 => &mut self.falcon_1024,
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

/// A config an earlier canister wrote may also hold prices. Decoding ignores them.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub vetkd_key_name: String,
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

/// The operator's hedge secret S. It is write-once per install.
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub enum HedgeRecord {
    #[default]
    Unset,
    Provisioned([u8; 32]),
}

impl fmt::Debug for HedgeRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unset => f.write_str("Unset"),
            Self::Provisioned(_) => f.write_str("Provisioned([REDACTED])"),
        }
    }
}

const HEDGE_UNSET: u8 = 0;
const HEDGE_PROVISIONED: u8 = 1;

/// Inline tagged buffer for [`HedgeRecord`] so `Storable::to_bytes` borrows directly with no
/// heap allocation carrying S.
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
struct StoredHedgeRecord {
    bytes: [u8; 33],
    len: u8,
}

impl Default for StoredHedgeRecord {
    fn default() -> Self {
        Self::from_record(&HedgeRecord::Unset)
    }
}

impl StoredHedgeRecord {
    fn from_record(record: &HedgeRecord) -> Self {
        let mut bytes = [0u8; 33];
        let len = match record {
            HedgeRecord::Unset => {
                bytes[0] = HEDGE_UNSET;
                1
            }
            HedgeRecord::Provisioned(secret) => {
                bytes[0] = HEDGE_PROVISIONED;
                bytes[1..33].copy_from_slice(secret);
                33
            }
        };
        Self { bytes, len }
    }

    fn to_record(&self) -> HedgeRecord {
        match &self.bytes[..usize::from(self.len)] {
            [] | [HEDGE_UNSET] => HedgeRecord::Unset,
            [HEDGE_PROVISIONED, secret @ ..] => {
                HedgeRecord::Provisioned(secret.try_into().expect("a provisioned hedge record holds 32 bytes"))
            }
            _ => panic!("stable memory holds a hedge record this canister encoded"),
        }
    }
}

impl Storable for StoredHedgeRecord {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Borrowed(&self.bytes[..usize::from(self.len)])
    }

    fn into_bytes(self) -> Vec<u8> {
        self.bytes[..usize::from(self.len)].to_vec()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        let slice = bytes.as_ref();
        match slice {
            [] | [HEDGE_UNSET] => Self::from_record(&HedgeRecord::Unset),
            [HEDGE_PROVISIONED, secret @ ..] => {
                let secret: [u8; 32] = secret.try_into().expect("a provisioned hedge record holds 32 bytes");
                Self::from_record(&HedgeRecord::Provisioned(secret))
            }
            _ => panic!("stable memory holds a hedge record this canister encoded"),
        }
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

    static BACKFILL: RefCell<Cell<BackfillCursor, Memory>> = RefCell::new(Cell::init(
        MEMORY_MANAGER.with_borrow(|m| m.get(BACKFILL_MEMORY)),
        BackfillCursor::default(),
    ));

    static HEDGE: RefCell<Cell<StoredHedgeRecord, Memory>> = RefCell::new(Cell::init(
        MEMORY_MANAGER.with_borrow(|m| m.get(HEDGE_MEMORY)),
        StoredHedgeRecord::default(),
    ));
}

pub fn hedge_record() -> HedgeRecord {
    HEDGE.with_borrow(|cell| cell.get().to_record())
}

pub fn set_hedge_secret(secret: [u8; 32]) {
    let record = HedgeRecord::Provisioned(secret);
    let stored = StoredHedgeRecord::from_record(&record);
    HEDGE.with_borrow_mut(|cell| {
        let mut old = cell.set(stored);
        old.zeroize();
    });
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

/// Stores a signing key for `vk` unless one is already stored for `scheme`.
pub fn insert_signing_key_if_absent(vk: &Vk, scheme: SignatureScheme, key: SealedSigningKey) {
    write_signing_key(vk, scheme, key, |_, _| false);
}

/// Stores a signing key for `vk` in an empty slot, or over a stored key with the same public key
/// to reseal that key pair. A different key pair is never replaced.
pub fn insert_or_reseal_signing_key(vk: &Vk, scheme: SignatureScheme, key: SealedSigningKey) {
    write_signing_key(vk, scheme, key, |stored, key| stored.public_key == key.public_key);
}

fn write_signing_key(
    vk: &Vk,
    scheme: SignatureScheme,
    key: SealedSigningKey,
    replaces: impl FnOnce(&SealedSigningKey, &SealedSigningKey) -> bool,
) {
    MODULES.with_borrow_mut(|modules| {
        let Some(mut module) = modules.get(vk) else {
            return;
        };
        let slot = match &mut module {
            DeployedModule::V0(module) => module.signing_keys.slot_mut(scheme),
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
                vetkd_key_name: "key_1".to_string()
            }
        );
        assert_eq!(Config::from_bytes(config.to_bytes()), config);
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

        insert_signing_key_if_absent(&vk, SignatureScheme::Ed25519, sealed(1));
        insert_signing_key_if_absent(&vk, SignatureScheme::Ed25519, sealed(2));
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

        insert_or_reseal_signing_key(&vk, SignatureScheme::Ed25519, sealed(1));
        assert_eq!(stored(), Some(sealed(1)));
        insert_or_reseal_signing_key(&vk, SignatureScheme::Ed25519, resealed.clone());
        assert_eq!(stored(), Some(resealed.clone()));
        insert_or_reseal_signing_key(&vk, SignatureScheme::Ed25519, sealed(2));
        assert_eq!(stored(), Some(resealed));
    }

    #[test]
    fn hedge_record_encoding_roundtrips() {
        let secret = [0x11; 32];
        for (record, bytes) in [
            (HedgeRecord::Unset, vec![0]),
            (HedgeRecord::Provisioned(secret), [&[1][..], &secret].concat()),
        ] {
            let stored = StoredHedgeRecord::from_record(&record);
            let encoded = stored.to_bytes();
            assert!(matches!(encoded, Cow::Borrowed(_)), "to_bytes borrows without a Vec");
            assert_eq!(encoded.as_ref(), bytes.as_slice(), "{record:?}");
            assert_eq!(stored.clone().into_bytes(), bytes, "{record:?}");
            assert_eq!(StoredHedgeRecord::from_bytes(Cow::Owned(bytes)).to_record(), record);
        }
        assert_eq!(
            StoredHedgeRecord::from_bytes(Cow::Borrowed(&[])).to_record(),
            HedgeRecord::Unset
        );
        let Bound::Bounded { max_size, .. } = StoredHedgeRecord::BOUND else {
            panic!("the hedge record is bounded");
        };
        assert_eq!(
            max_size as usize,
            StoredHedgeRecord::from_record(&HedgeRecord::Provisioned(secret))
                .to_bytes()
                .len()
        );
    }

    #[test]
    fn hedge_record_debug_redacts_the_secret() {
        assert_eq!(
            format!("{:?}", HedgeRecord::Provisioned([0xab; 32])),
            "Provisioned([REDACTED])"
        );
        assert_eq!(format!("{:?}", HedgeRecord::Unset), "Unset");
    }

    #[test]
    fn hedge_record_starts_unset_and_keeps_what_is_written() {
        assert_eq!(hedge_record(), HedgeRecord::Unset);
        set_hedge_secret([0x11; 32]);
        assert_eq!(hedge_record(), HedgeRecord::Provisioned([0x11; 32]));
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
