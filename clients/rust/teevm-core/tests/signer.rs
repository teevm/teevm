#![cfg(feature = "prove")]

use std::sync::Mutex;

use candid::{CandidType, Principal, decode_one, encode_one};
use fn_dsa::{
    DOMAIN_NONE, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator as _, KeyPairGenerator1024, SigningKey as _,
    SigningKey1024, sign_key_size, signature_size, vrfy_key_size,
};
use pollster::FutureExt as _;
use rand_chacha_03::ChaCha20Rng;
use rand_chacha_03::rand_core::SeedableRng as _;
use serde::Deserialize;
use serde_bytes::ByteBuf;
use teevm_core::{
    ArgumentError, ClientError, MAINNET_SIGNER, MAINNET_SIGNER_PRINCIPAL, SIGNER_MAX_IDENTIFIER_LEN, SignatureScheme,
    SignerClient, Transport, TransportError, VerificationFailure, mainnet_signer, module_hash, signed_message,
    updatable_vk, verify_deploy,
};

#[derive(CandidType, Deserialize, Debug, PartialEq, Eq)]
enum WireScheme {
    #[serde(rename = "fn-dsa-1024-v0-4-0")]
    FnDsa,
    #[serde(rename = "schnorr-secp256k1")]
    Schnorr,
}

#[derive(CandidType, Deserialize, Debug)]
struct WireSignArgs {
    scheme: WireScheme,
    identifier: ByteBuf,
    digest: ByteBuf,
}

#[derive(CandidType, Deserialize, Debug)]
struct WireSignResult {
    public_key: ByteBuf,
    signature: ByteBuf,
}

#[derive(Clone, Copy)]
enum Fault {
    None,
    CorruptPublicKey,
    CorruptSignature,
}

struct MockSignerTransport {
    caller: Principal,
    calls: Mutex<Vec<(Principal, String)>>,
    fault: Fault,
}

impl MockSignerTransport {
    fn new(caller: Principal) -> Self {
        Self {
            caller,
            calls: Mutex::new(Vec::new()),
            fault: Fault::None,
        }
    }

    fn with_fault(caller: Principal, fault: Fault) -> Self {
        Self {
            caller,
            calls: Mutex::new(Vec::new()),
            fault,
        }
    }

    fn calls(&self) -> Vec<(Principal, String)> {
        self.calls.lock().unwrap().clone()
    }

    fn keypair(&self, identifier: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let mut hasher = blake3::Hasher::new();
        hasher.update(self.caller.as_slice());
        hasher.update(b":");
        hasher.update(identifier);
        let seed: [u8; 32] = *hasher.finalize().as_bytes();
        let mut rng = ChaCha20Rng::from_seed(seed);
        let mut sk = vec![0u8; sign_key_size(FN_DSA_LOGN_1024)];
        let mut pk = vec![0u8; vrfy_key_size(FN_DSA_LOGN_1024)];
        let mut generator = Box::new(KeyPairGenerator1024::default());
        generator.keygen(FN_DSA_LOGN_1024, &mut rng, &mut sk, &mut pk);
        (pk, sk)
    }
}

impl Transport for MockSignerTransport {
    fn caller(&self) -> Principal {
        self.caller
    }

    async fn query(&self, _canister: Principal, _method: &str, _args: &[u8]) -> Result<Vec<u8>, TransportError> {
        Err(TransportError::new("unexpected query"))
    }

    async fn update(&self, canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.calls.lock().unwrap().push((canister, method.to_string()));
        match method {
            "fn_dsa_public_key" => {
                let identifier: ByteBuf = decode_one(args).map_err(|e| TransportError::new(e.to_string()))?;
                let (mut pk, _sk) = self.keypair(&identifier);
                if matches!(self.fault, Fault::CorruptPublicKey) {
                    pk.pop();
                }
                encode_one(ByteBuf::from(pk)).map_err(|e| TransportError::new(e.to_string()))
            }
            "sign" => {
                let req: WireSignArgs = decode_one(args).map_err(|e| TransportError::new(e.to_string()))?;
                assert_eq!(req.scheme, WireScheme::FnDsa);
                assert_eq!(req.digest.len(), 32);
                let (mut pk, sk) = self.keypair(&req.identifier);
                let mut key = Box::new(SigningKey1024::decode(&sk).unwrap());
                let mut rng = ChaCha20Rng::from_seed([0x77; 32]);
                let mut sig = vec![0u8; signature_size(FN_DSA_LOGN_1024)];
                key.sign(&mut rng, &DOMAIN_NONE, &HASH_ID_RAW, &req.digest, &mut sig)
                    .unwrap();
                match self.fault {
                    Fault::None => {}
                    Fault::CorruptPublicKey => {
                        pk[0] ^= 0xff;
                    }
                    Fault::CorruptSignature => {
                        sig[40] ^= 0x01;
                    }
                }
                encode_one(WireSignResult {
                    public_key: ByteBuf::from(pk),
                    signature: ByteBuf::from(sig),
                })
                .map_err(|e| TransportError::new(e.to_string()))
            }
            other => Err(TransportError::new(format!("unexpected method {other}"))),
        }
    }
}

fn caller() -> Principal {
    Principal::self_authenticating([0x21; 32])
}

#[test]
fn mainnet_signer_constant_matches_principal() {
    assert_eq!(MAINNET_SIGNER, "7rqb7-fqaaa-aaaay-aafsa-cai");
    assert_eq!(MAINNET_SIGNER_PRINCIPAL.to_text(), MAINNET_SIGNER);
    assert_eq!(mainnet_signer(), MAINNET_SIGNER_PRINCIPAL);
}

#[test]
fn signer_client_public_key_and_sign_verify_and_single_call_deploy() {
    let transport = MockSignerTransport::new(caller());
    let client = SignerClient::new(transport, mainnet_signer());

    let pk = client.fn_dsa_public_key(b"my-app").block_on().unwrap();
    assert_eq!(pk.len(), 1793);

    let wasm_v1 = b"\0asm\x01\0\0\0v1";
    let wasm_v2 = b"\0asm\x01\0\0\0v2";
    let hash_v1 = module_hash(wasm_v1);
    let hash_v2 = module_hash(wasm_v2);
    let digest_v1 = signed_message(1, &hash_v1, None);

    let signed = client.sign_fn_dsa(b"my-app", &digest_v1).block_on().unwrap();
    assert_eq!(signed.public_key, pk);
    assert_eq!(signed.signature.len(), 1280);
    assert_eq!(
        signed.vk().as_bytes(),
        &updatable_vk(SignatureScheme::Fn_Dsa_1024_V0_4_0, &pk)
    );
    assert!(verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &signed.public_key,
        &digest_v1,
        &signed.signature,
    ));

    let signed_msg = client
        .sign_deploy_message(b"my-app", 2, &hash_v2, Some(&hash_v1))
        .block_on()
        .unwrap();
    let digest_v2 = signed_message(2, &hash_v2, Some(&hash_v1));
    assert!(verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &signed_msg.public_key,
        &digest_v2,
        &signed_msg.signature,
    ));

    let transport_deploy = MockSignerTransport::new(caller());
    let deploy_client = SignerClient::new(transport_deploy, mainnet_signer());
    let first = deploy_client
        .sign_updatable_deploy(wasm_v1, b"my-app", 1, None)
        .block_on()
        .unwrap();
    assert_eq!(
        teevm_core::encoded_signed_deploy_len(
            first.request().wasm_module.as_slice(),
            1,
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            None,
        )
        .unwrap(),
        first.encode_candid().unwrap().len(),
    );
    assert_eq!(first.vk().as_bytes(), signed.vk().as_bytes());
    let first_signed = first.request().signed.as_ref().unwrap();
    assert_eq!(first_signed.version, 1);
    assert_eq!(first_signed.signature_scheme, SignatureScheme::Fn_Dsa_1024_V0_4_0);
    assert!(first_signed.previous_hash.is_none());
    assert!(verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &first_signed.public_key,
        &digest_v1,
        &first_signed.signature,
    ));

    let replace = deploy_client
        .sign_updatable_deploy(wasm_v2, b"my-app", 2, Some(hash_v1))
        .block_on()
        .unwrap();
    assert_eq!(
        teevm_core::encoded_signed_deploy_len(
            replace.request().wasm_module.as_slice(),
            2,
            SignatureScheme::Fn_Dsa_1024_V0_4_0,
            Some(hash_v1),
        )
        .unwrap(),
        replace.encode_candid().unwrap().len(),
    );
    assert_eq!(replace.vk(), first.vk());
    let replace_signed = replace.request().signed.as_ref().unwrap();
    assert_eq!(replace_signed.version, 2);
    assert_eq!(
        replace_signed.previous_hash.as_ref().map(|b| b.as_slice()),
        Some(hash_v1.as_slice())
    );
    assert!(verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &replace_signed.public_key,
        &digest_v2,
        &replace_signed.signature,
    ));

    let mut wrong_digest = digest_v2;
    wrong_digest[0] ^= 1;
    assert!(!verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &replace_signed.public_key,
        &wrong_digest,
        &replace_signed.signature,
    ));
    let mut tampered_sig = replace_signed.signature.to_vec();
    tampered_sig[20] ^= 1;
    assert!(!verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &replace_signed.public_key,
        &digest_v2,
        &tampered_sig,
    ));
    let other_pk = client.fn_dsa_public_key(b"other-app").block_on().unwrap();
    assert_ne!(other_pk, replace_signed.public_key.as_slice());
    assert!(!verify_deploy(
        SignatureScheme::Fn_Dsa_1024_V0_4_0,
        &other_pk,
        &digest_v2,
        &replace_signed.signature,
    ));
}

#[test]
fn signer_client_rejects_bad_arguments_and_corrupt_replies_without_wasting_calls() {
    let anon = SignerClient::new(MockSignerTransport::new(Principal::anonymous()), mainnet_signer());
    assert_eq!(
        anon.fn_dsa_public_key(b"id").block_on().unwrap_err(),
        ClientError::Argument(ArgumentError::Anonymous)
    );
    assert_eq!(
        anon.sign_fn_dsa(b"id", &[1u8; 32]).block_on().unwrap_err(),
        ClientError::Argument(ArgumentError::Anonymous)
    );

    let client = SignerClient::new(MockSignerTransport::new(caller()), mainnet_signer());
    let overlong = vec![b'a'; SIGNER_MAX_IDENTIFIER_LEN + 1];
    assert_eq!(
        client.fn_dsa_public_key(&overlong).block_on().unwrap_err(),
        ClientError::Argument(ArgumentError::IdentifierTooLarge {
            got: SIGNER_MAX_IDENTIFIER_LEN + 1,
            limit: SIGNER_MAX_IDENTIFIER_LEN,
        })
    );
    assert_eq!(
        client
            .sign_deploy_message(b"id", 0, &[2u8; 32], None)
            .block_on()
            .unwrap_err(),
        ClientError::Argument(ArgumentError::VersionTooLow { version: 0 })
    );
    assert_eq!(
        client
            .sign_updatable_deploy(b"not-wasm", b"id", 1, None)
            .block_on()
            .unwrap_err(),
        ClientError::Argument(ArgumentError::InvalidWasmMagic)
    );

    let bad_pk_client = SignerClient::new(
        MockSignerTransport::with_fault(caller(), Fault::CorruptPublicKey),
        mainnet_signer(),
    );
    assert_eq!(
        bad_pk_client.fn_dsa_public_key(b"id").block_on().unwrap_err(),
        ClientError::Verification(VerificationFailure::PublicKey {
            scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0,
        })
    );
    assert_eq!(
        bad_pk_client.sign_fn_dsa(b"id", &[3u8; 32]).block_on().unwrap_err(),
        ClientError::Verification(VerificationFailure::PublicKey {
            scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0,
        })
    );

    let bad_sig_client = SignerClient::new(
        MockSignerTransport::with_fault(caller(), Fault::CorruptSignature),
        mainnet_signer(),
    );
    assert_eq!(
        bad_sig_client.sign_fn_dsa(b"id", &[3u8; 32]).block_on().unwrap_err(),
        ClientError::Verification(VerificationFailure::Signature {
            scheme: SignatureScheme::Fn_Dsa_1024_V0_4_0,
        })
    );

    struct CountingTransport(MockSignerTransport);
    impl Transport for &CountingTransport {
        fn caller(&self) -> Principal {
            self.0.caller()
        }
        async fn query(&self, c: Principal, m: &str, a: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.0.query(c, m, a).await
        }
        async fn update(&self, c: Principal, m: &str, a: &[u8]) -> Result<Vec<u8>, TransportError> {
            self.0.update(c, m, a).await
        }
    }
    let counting = CountingTransport(MockSignerTransport::new(caller()));
    let counted_client = SignerClient::new(&counting, mainnet_signer());
    counted_client
        .sign_updatable_deploy(b"\0asm\x01\0\0\0", b"app", 1, None)
        .block_on()
        .unwrap();
    assert_eq!(counting.0.calls(), vec![(mainnet_signer(), "sign".to_string())]);
}
