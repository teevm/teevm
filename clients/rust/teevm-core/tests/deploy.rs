#![cfg(feature = "prove")]

use ed25519_dalek::Signer as _;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde_bytes::ByteBuf;
use std::io::{Read as _, Write as _};
use teevm_core::{
    ArgumentError, DeployRequest, MAX_WASM_BYTES, ModuleMetadata, SignatureScheme, check_against_stored,
    decode_wasm_module, immutable, immutable_auto, module_hash, prepare_wire_wasm, signed_message, updatable_first,
    updatable_replace, updatable_vk, verify_stdout,
};

fn ed_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[0x42; 32])
}

fn sign(version: u32, wasm: &[u8], previous: Option<[u8; 32]>) -> (Vec<u8>, Vec<u8>) {
    let key = ed_key();
    let message = signed_message(version, &module_hash(wasm), previous.as_ref());
    let signature = key.sign(&message).to_bytes().to_vec();
    (key.verifying_key().to_bytes().to_vec(), signature)
}

#[test]
fn immutable_vk_is_the_uncompressed_wasm_hash() {
    let wasm = b"\0asm-not-really";
    let built = immutable(wasm, false).unwrap();
    assert_eq!(built.vk().as_bytes(), &module_hash(wasm));
    assert!(built.request().signed.is_none());
    assert_eq!(built.request().wasm_module.as_slice(), wasm);

    let gzipped = immutable(wasm, true).unwrap();
    assert_eq!(gzipped.vk(), built.vk());
    assert_eq!(&gzipped.request().wasm_module[..2], &[0x1f, 0x8b]);
    let mut decoded = Vec::new();
    GzDecoder::new(gzipped.request().wasm_module.as_slice())
        .read_to_end(&mut decoded)
        .unwrap();
    assert_eq!(decoded, wasm);
}

#[test]
fn updatable_deploy_checks_the_signature_previous_hash_and_stored_version() {
    let wasm = b"module-v1";
    let (public, signature) = sign(1, wasm, None);
    let first = updatable_first(wasm, 1, SignatureScheme::Ed25519, &public, &signature, false).unwrap();
    assert_eq!(first.vk().as_bytes(), &updatable_vk(SignatureScheme::Ed25519, &public));
    assert!(first.request().signed.as_ref().unwrap().previous_hash.is_none());
    assert!(verify_stdout(
        SignatureScheme::Ed25519,
        &public,
        &signed_message(1, &module_hash(wasm), None),
        &signature
    ));
    assert!(check_against_stored(None, &first).is_ok());

    let bad_sig = updatable_first(wasm, 1, SignatureScheme::Ed25519, &public, &[0u8; 64], false).unwrap_err();
    assert_eq!(bad_sig, ArgumentError::DeploySignature);
    assert_eq!(
        updatable_first(wasm, 0, SignatureScheme::Ed25519, &public, &signature, false).unwrap_err(),
        ArgumentError::VersionTooLow { version: 0 }
    );

    let previous = module_hash(wasm);
    let wasm2 = b"module-v1-replaced";
    let (public2, signature2) = sign(1, wasm2, Some(previous));
    assert_eq!(public2, public);
    let replace = updatable_replace(
        wasm2,
        1,
        SignatureScheme::Ed25519,
        &public,
        &signature2,
        previous,
        false,
    )
    .unwrap();
    assert_eq!(replace.vk(), first.vk());
    let stored = ModuleMetadata::Updatable {
        version: 1,
        signature_scheme: SignatureScheme::Ed25519,
        public_key: ByteBuf::from(public.clone()),
        previous_hash: None,
        signature: ByteBuf::from(signature.clone()),
    };
    assert!(check_against_stored(Some(&stored), &replace).is_ok());

    let (_, signature_lower) = sign(1, wasm2, Some(previous));
    let lower = updatable_replace(
        wasm2,
        1,
        SignatureScheme::Ed25519,
        &public,
        &signature_lower,
        previous,
        false,
    )
    .unwrap();
    let newer = ModuleMetadata::Updatable {
        version: 2,
        signature_scheme: SignatureScheme::Ed25519,
        public_key: ByteBuf::from(public.clone()),
        previous_hash: None,
        signature: ByteBuf::from(signature),
    };
    assert_eq!(
        check_against_stored(Some(&newer), &lower).unwrap_err(),
        ArgumentError::VersionLower { current: 2, version: 1 }
    );
    let frozen = ModuleMetadata::Updatable {
        version: u32::MAX,
        signature_scheme: SignatureScheme::Ed25519,
        public_key: ByteBuf::from(public.clone()),
        previous_hash: None,
        signature: ByteBuf::from(vec![0; 64]),
    };
    assert_eq!(
        check_against_stored(Some(&frozen), &replace).unwrap_err(),
        ArgumentError::Frozen
    );
    assert!(check_against_stored(Some(&stored), &first).is_ok());
    let (_, signature_next) = sign(2, wasm2, None);
    let next = updatable_first(wasm2, 2, SignatureScheme::Ed25519, &public, &signature_next, false).unwrap();
    assert_eq!(
        check_against_stored(Some(&stored), &next).unwrap_err(),
        ArgumentError::PreviousHashRequired
    );
    assert_eq!(
        check_against_stored(None, &replace).unwrap_err(),
        ArgumentError::PreviousHashOnFirstDeploy
    );
    assert_eq!(
        check_against_stored(Some(&ModuleMetadata::Immutable), &first).unwrap_err(),
        ArgumentError::SignedForbidden
    );
    assert_eq!(
        check_against_stored(Some(&stored), &immutable(wasm, false).unwrap()).unwrap_err(),
        ArgumentError::SignedRequired
    );
    assert!(check_against_stored(Some(&ModuleMetadata::Immutable), &immutable(wasm, false).unwrap()).is_ok());
    assert!(matches!(
        immutable(&vec![0; MAX_WASM_BYTES + 1], false).unwrap_err(),
        ArgumentError::WasmTooLarge { .. }
    ));
}

#[test]
fn an_exact_signed_retry_is_allowed_even_when_frozen() {
    let wasm = b"module-v1";
    let (public, signature) = sign(1, wasm, None);
    let first = updatable_first(wasm, 1, SignatureScheme::Ed25519, &public, &signature, false).unwrap();
    assert!(check_against_stored(Some(&metadata_from(&first)), &first).is_ok());

    let (frozen_key, frozen_sig) = sign(u32::MAX, wasm, None);
    let frozen_deploy = updatable_first(
        wasm,
        u32::MAX,
        SignatureScheme::Ed25519,
        &frozen_key,
        &frozen_sig,
        false,
    )
    .unwrap();
    let frozen = metadata_from(&frozen_deploy);
    assert!(check_against_stored(Some(&frozen), &frozen_deploy).is_ok());

    let other = b"module-other";
    let (_, other_sig) = sign(u32::MAX, other, None);
    let different = updatable_first(
        other,
        u32::MAX,
        SignatureScheme::Ed25519,
        &frozen_key,
        &other_sig,
        false,
    )
    .unwrap();
    assert_eq!(
        check_against_stored(Some(&frozen), &different).unwrap_err(),
        ArgumentError::Frozen
    );
}

fn metadata_from(deploy: &teevm_core::BuiltDeploy) -> ModuleMetadata {
    let signed = deploy.request().signed.as_ref().unwrap();
    ModuleMetadata::Updatable {
        version: signed.version,
        signature_scheme: signed.signature_scheme,
        public_key: signed.public_key.clone(),
        previous_hash: signed.previous_hash.clone(),
        signature: signed.signature.clone(),
    }
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

#[test]
fn decode_and_prepare_wire_wasm_checks_magic_gzip_and_limits() {
    let tiny = b"\0asm\x01\0\0\0";
    assert_eq!(decode_wasm_module(tiny).unwrap(), tiny);
    let tiny_gz = gzip_bytes(tiny);
    assert!(tiny_gz.len() > tiny.len());
    assert_eq!(decode_wasm_module(&tiny_gz).unwrap(), tiny);

    let (decompressed, wire) = prepare_wire_wasm(tiny).unwrap();
    assert_eq!(decompressed, tiny);
    assert_eq!(wire, tiny, "tiny wasm stays raw when gzip is not strictly smaller");

    let (decompressed_from_gz, wire_from_gz) = prepare_wire_wasm(&tiny_gz).unwrap();
    assert_eq!(decompressed_from_gz, tiny);
    assert_eq!(
        wire_from_gz, tiny,
        "tiny gzipped wasm unwraps to raw when raw is smaller"
    );

    let mut compressible = b"\0asm\x01\0\0\0".to_vec();
    compressible.resize(4096, 0u8);
    let (dec_comp, wire_comp) = prepare_wire_wasm(&compressible).unwrap();
    assert_eq!(dec_comp, compressible);
    assert_eq!(&wire_comp[..2], &[0x1f, 0x8b]);
    assert!(wire_comp.len() < compressible.len());

    let built = immutable_auto(&compressible).unwrap();
    assert_eq!(built.vk().as_bytes(), &module_hash(&compressible));
    let encoded = built.encode_candid().unwrap();
    let (decoded,): (DeployRequest,) = candid::decode_args(&encoded).unwrap();
    assert_eq!(&decoded, built.request());

    assert_eq!(
        decode_wasm_module(b"not-wasm").unwrap_err(),
        ArgumentError::InvalidWasmMagic
    );
    assert_eq!(
        decode_wasm_module(&gzip_bytes(b"not-wasm")).unwrap_err(),
        ArgumentError::InvalidWasmMagic
    );
    assert_eq!(
        decode_wasm_module(&[0x1f, 0x8b, 0x00, 0x01]).unwrap_err(),
        ArgumentError::InvalidGzip
    );

    let mut over = b"\0asm\x01\0\0\0".to_vec();
    over.resize(MAX_WASM_BYTES + 1, 0u8);
    assert!(matches!(
        decode_wasm_module(&over).unwrap_err(),
        ArgumentError::WasmTooLarge { .. }
    ));
    assert!(matches!(
        decode_wasm_module(&gzip_bytes(&over)).unwrap_err(),
        ArgumentError::WasmTooLarge { .. }
    ));
}

#[cfg(feature = "sign")]
#[test]
fn updatable_sign_falcon_builds_and_candid_round_trips() {
    use rand_chacha_03::ChaCha20Rng;
    use rand_chacha_03::rand_core::SeedableRng as _;
    use teevm_core::{generate_falcon_keypair, updatable_sign_falcon, verify_deploy};

    let mut rng = ChaCha20Rng::from_seed([0x33; 32]);
    let pair = generate_falcon_keypair(&mut rng);
    let wasm_v1 = b"\0asm\x01\0\0\0";
    let mut wasm_v2 = b"\0asm\x01\0\0\0".to_vec();
    wasm_v2.resize(4096, 0x42);

    let deploy_v1 = updatable_sign_falcon(wasm_v1, 1, pair.secret_key(), None, &mut rng).unwrap();
    assert_eq!(deploy_v1.vk(), pair.vk());
    assert_eq!(deploy_v1.request().wasm_module.as_slice(), wasm_v1);
    let encoded_v1 = deploy_v1.encode_candid().unwrap();
    let (decoded_v1,): (DeployRequest,) = candid::decode_args(&encoded_v1).unwrap();
    assert_eq!(&decoded_v1, deploy_v1.request());
    let signed_v1 = decoded_v1.signed.as_ref().unwrap();
    assert_eq!(signed_v1.version, 1);
    assert!(signed_v1.previous_hash.is_none());
    assert!(verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        pair.public_key(),
        &signed_message(1, &module_hash(wasm_v1), None),
        &signed_v1.signature
    ));

    let prev_hash = module_hash(wasm_v1);
    let deploy_v2 = updatable_sign_falcon(&wasm_v2, 2, pair.secret_key(), Some(prev_hash), &mut rng).unwrap();
    assert_eq!(deploy_v2.vk(), pair.vk());
    assert_eq!(&deploy_v2.request().wasm_module[..2], &[0x1f, 0x8b]);
    let encoded_v2 = deploy_v2.encode_candid().unwrap();
    let (decoded_v2,): (DeployRequest,) = candid::decode_args(&encoded_v2).unwrap();
    let signed_v2 = decoded_v2.signed.as_ref().unwrap();
    assert_eq!(signed_v2.version, 2);
    assert_eq!(
        signed_v2.previous_hash.as_ref().map(|b| b.as_slice()),
        Some(prev_hash.as_slice())
    );
    assert!(verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        pair.public_key(),
        &signed_message(2, &module_hash(&wasm_v2), Some(&prev_hash)),
        &signed_v2.signature
    ));
}
