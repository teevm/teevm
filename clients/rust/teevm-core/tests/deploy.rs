#![cfg(feature = "prove")]

use ed25519_dalek::Signer as _;
use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use lzma_rust2::{DICT_SIZE_MIN, XzOptions, XzReader, XzWriter};
use serde_bytes::ByteBuf;
use std::io::{Read as _, Write as _};
use teevm_core::{
    ArgumentError, DeployRequest, MAX_INGRESS_ARG_BYTES, MAX_WASM_BYTES, MAX_XZ_MEMORY_KIB, ModuleMetadata,
    SignatureScheme, check_against_stored, decode_wasm_module, immutable, immutable_auto, immutable_xz, module_hash,
    prepare_wire_wasm, signed_message, updatable_first, updatable_replace, updatable_vk, verify_stdout,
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

fn xz_bytes(data: &[u8]) -> Vec<u8> {
    let mut options = XzOptions::with_preset(6);
    options.lzma_options.dict_size = u32::try_from(data.len())
        .unwrap_or(u32::MAX)
        .clamp(DICT_SIZE_MIN, options.lzma_options.dict_size);
    let mut encoder = XzWriter::new(Vec::new(), options).unwrap();
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn xz_stream_with_dict_prop(payload: &[u8], dict_size_prop: u8) -> Vec<u8> {
    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    fn push_vli(out: &mut Vec<u8>, mut value: u64) {
        while value >= 0x80 {
            out.push((value as u8) | 0x80);
            value >>= 7;
        }
        out.push(value as u8);
    }

    assert!(!payload.is_empty() && payload.len() <= 65_536);
    let flags = [0x00, 0x01];
    let mut out = Vec::new();
    out.extend_from_slice(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]);
    out.extend_from_slice(&flags);
    out.extend_from_slice(&crc32(&flags).to_le_bytes());

    let block_header = [0x02, 0x00, 0x21, 0x01, dict_size_prop, 0x00, 0x00, 0x00];
    out.extend_from_slice(&block_header);
    out.extend_from_slice(&crc32(&block_header).to_le_bytes());

    let chunk_len = u16::try_from(payload.len() - 1).unwrap();
    out.push(0x01);
    out.extend_from_slice(&chunk_len.to_be_bytes());
    out.extend_from_slice(payload);
    out.push(0x00);

    let compressed_len = 3 + payload.len() + 1;
    let block_pad = (4 - (compressed_len % 4)) % 4;
    out.resize(out.len() + block_pad, 0);
    out.extend_from_slice(&crc32(payload).to_le_bytes());

    let unpadded_size = (12 + compressed_len + 4) as u64;
    let mut index = vec![0x00, 0x01];
    push_vli(&mut index, unpadded_size);
    push_vli(&mut index, payload.len() as u64);
    while !index.len().is_multiple_of(4) {
        index.push(0);
    }
    let index_crc = crc32(&index);
    index.extend_from_slice(&index_crc.to_le_bytes());
    let backward_size = u32::try_from((index.len() / 4) - 1).unwrap();
    out.extend_from_slice(&index);

    let mut footer_body = [0u8; 6];
    footer_body[..4].copy_from_slice(&backward_size.to_le_bytes());
    footer_body[4..].copy_from_slice(&flags);
    out.extend_from_slice(&crc32(&footer_body).to_le_bytes());
    out.extend_from_slice(&footer_body);
    out.extend_from_slice(b"YZ");
    out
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
    assert!(matches!(
        decode_wasm_module(&xz_bytes(&over)).unwrap_err(),
        ArgumentError::WasmTooLarge { .. }
    ));
}

#[test]
fn decode_prepare_and_immutable_xz_handle_valid_precompressed_corrupt_and_high_dict() {
    let mut raw = b"\0asm\x01\0\0\0".to_vec();
    for i in 0..8192u32 {
        raw.extend_from_slice(&i.to_le_bytes());
    }
    let raw_gz = gzip_bytes(&raw);
    let raw_xz = xz_bytes(&raw);
    assert!(raw_xz.len() < raw_gz.len());

    assert_eq!(decode_wasm_module(&raw_xz).unwrap(), raw);

    let (decompressed, wire) = prepare_wire_wasm(&raw_xz).unwrap();
    assert_eq!(decompressed, raw);
    assert_eq!(wire, raw_xz, "pre-compressed xz is preserved when smaller than gzip");

    let built_auto = immutable_auto(&raw_xz).unwrap();
    assert_eq!(built_auto.vk().as_bytes(), &module_hash(&raw));
    assert_eq!(built_auto.request().wasm_module.as_slice(), raw_xz.as_slice());

    let built_xz = immutable_xz(&raw).unwrap();
    assert_eq!(built_xz.vk().as_bytes(), &module_hash(&raw));
    assert_eq!(
        &built_xz.request().wasm_module[..6],
        &[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]
    );
    let mut decoded = Vec::new();
    XzReader::new_mem_limit(built_xz.request().wasm_module.as_slice(), true, MAX_XZ_MEMORY_KIB)
        .read_to_end(&mut decoded)
        .unwrap();
    assert_eq!(decoded, raw);

    let built_xz_from_xz = immutable_xz(&raw_xz).unwrap();
    assert_eq!(built_xz_from_xz.vk(), built_xz.vk());
    assert_eq!(built_xz_from_xz.request().wasm_module.as_slice(), raw_xz.as_slice());

    let built_xz_from_gz = immutable_xz(&raw_gz).unwrap();
    assert_eq!(built_xz_from_gz.vk(), built_xz.vk());
    assert_eq!(
        &built_xz_from_gz.request().wasm_module[..6],
        &[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]
    );

    let mut trailing = raw_xz.clone();
    trailing.push(0xaa);
    assert_eq!(decode_wasm_module(&trailing).unwrap_err(), ArgumentError::InvalidXz);
    assert_eq!(
        decode_wasm_module(&raw_xz[..raw_xz.len() - 4]).unwrap_err(),
        ArgumentError::InvalidXz
    );
    assert_eq!(
        decode_wasm_module(&[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]).unwrap_err(),
        ArgumentError::InvalidXz
    );
    assert_eq!(
        decode_wasm_module(&xz_bytes(b"not-wasm")).unwrap_err(),
        ArgumentError::InvalidWasmMagic
    );

    let tiny = b"\0asm\x01\0\0\0";
    assert_eq!(decode_wasm_module(&xz_stream_with_dict_prop(tiny, 22)).unwrap(), tiny);
    assert_eq!(decode_wasm_module(&xz_stream_with_dict_prop(tiny, 23)).unwrap(), tiny);

    let stream_16_mib = xz_stream_with_dict_prop(tiny, 24);
    let mut unlimited_decoded = Vec::new();
    XzReader::new(stream_16_mib.as_slice(), true)
        .read_to_end(&mut unlimited_decoded)
        .unwrap();
    assert_eq!(unlimited_decoded, tiny);

    for prop in [24u8, 26, 28, 40] {
        let stream = xz_stream_with_dict_prop(tiny, prop);
        assert_eq!(
            decode_wasm_module(&stream).unwrap_err(),
            ArgumentError::InvalidXz,
            "dict prop {prop} must exceed 16 MiB cap"
        );
    }

    let tiny_xz = xz_bytes(tiny);
    let (dec_tiny, wire_tiny) = prepare_wire_wasm(&tiny_xz).unwrap();
    assert_eq!(dec_tiny, tiny);
    assert_eq!(wire_tiny, tiny);
}

#[test]
fn prepare_wire_wasm_auto_selects_xz_when_gzip_exceeds_ingress_budget() {
    let mut state: u64 = 0x517c_c1b7_2722_0a95;
    let mut bank = Vec::with_capacity(16);
    for _ in 0..16 {
        let mut page = vec![0u8; 40_960];
        for chunk in page.chunks_exact_mut(8) {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            chunk.copy_from_slice(&(state ^ (state >> 33)).to_le_bytes());
        }
        bank.push(page);
    }
    let mut large_raw = b"\0asm\x01\0\0\0".to_vec();
    for block in 0..64usize {
        large_raw.extend_from_slice(&bank[block % bank.len()]);
    }
    assert!(gzip_bytes(&large_raw).len() > MAX_INGRESS_ARG_BYTES);
    let (decompressed, wire) = prepare_wire_wasm(&large_raw).unwrap();
    assert_eq!(decompressed, large_raw);
    assert_eq!(&wire[..6], &[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]);
    assert!(wire.len() < MAX_INGRESS_ARG_BYTES);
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
