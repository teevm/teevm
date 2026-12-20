#![cfg(feature = "prove")]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use candid::{Principal, encode_args};
use ed25519_dalek::Signer as _;
use fn_dsa::{
    DomainContext, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator as _, KeyPairGenerator1024, SigningKey as _,
    SigningKey1024, sign_key_size, signature_size, vrfy_key_size,
};
use hpke::{
    Deserializable as _, Kem as _, OpModeR, Serializable as _, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::MlKem1024P384,
};
use ic_verify_bls_signature::PrivateKey;
use rand_chacha_03::ChaCha20Rng as FalconRng;
use rand_chacha_03::rand_core::SeedableRng as _;
use rand_chacha_010::ChaCha20Rng;
use rand_chacha_010::rand_core::SeedableRng as _;
use serde_bytes::ByteBuf;
use teevm_core::{
    ArgumentError, AttestationKeyResponse, AttestationKeyResult, Client, ClientError, Clock, Nonce,
    PUBLIC_KEYS_CONTEXT, PrepareRequest, PrepareResponse, PrepareResult, PublicKeyRequest, PublicKeyResponse,
    PublicKeyResult, RootKey, RunOptions, RunRequest, RunResponse, RunResult, STDOUT_LIMIT, SignatureScheme,
    SigningNonce, Transport, TransportError, VerificationFailure, Vk, attestation_key_hash, public_keys_message,
};

type Kem = MlKem1024P384;

struct FixedClock;

impl Clock for FixedClock {
    fn unix_time_ns(&self) -> u128 {
        0
    }
}

type CallLog = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

struct Mock {
    caller: Principal,
    log: CallLog,
    replies: BTreeMap<String, Vec<u8>>,
}

impl Transport for Mock {
    fn caller(&self) -> Principal {
        self.caller
    }

    async fn query(&self, _canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.take(method, args)
    }

    async fn update(&self, _canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.take(method, args)
    }
}

impl Mock {
    fn take(&self, method: &str, args: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.log.lock().unwrap().push((method.to_string(), args.to_vec()));
        self.replies
            .get(method)
            .cloned()
            .ok_or_else(|| TransportError::new(method))
    }
}

fn info(vk: &[u8; 32], nonce: &[u8; 32], caller: &[u8]) -> Vec<u8> {
    let mut out = teevm_core::PRIVATE_INPUT_INFO.to_vec();
    out.extend_from_slice(vk);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&u32::try_from(caller.len()).unwrap().to_be_bytes());
    out.extend_from_slice(caller);
    out
}

fn falcon_pair(seed: u8) -> (Vec<u8>, Vec<u8>) {
    let mut secret = vec![0u8; sign_key_size(FN_DSA_LOGN_1024)];
    let mut public = vec![0u8; vrfy_key_size(FN_DSA_LOGN_1024)];
    let mut rng = FalconRng::from_seed([seed; 32]);
    KeyPairGenerator1024::default().keygen(FN_DSA_LOGN_1024, &mut rng, &mut secret, &mut public);
    (secret, public)
}

fn falcon_sign_with_context(secret: &[u8], context: &[u8], message: &[u8]) -> Vec<u8> {
    let mut key = SigningKey1024::decode(secret).unwrap();
    let mut signature = vec![0u8; signature_size(FN_DSA_LOGN_1024)];
    let mut rng = FalconRng::from_seed([9u8; 32]);
    key.sign(&mut rng, &DomainContext(context), &HASH_ID_RAW, message, &mut signature)
        .unwrap();
    signature
}

fn falcon_sign(secret: &[u8], message: &[u8]) -> Vec<u8> {
    falcon_sign_with_context(secret, PUBLIC_KEYS_CONTEXT, message)
}

fn certificate(public_key: &[u8], canister: &Principal) -> (RootKey, Vec<u8>) {
    let secret = PrivateKey::deserialize(&[0x11; 32]).unwrap();
    let root = RootKey::from_der(common::der_of(&secret)).unwrap();
    let tree = common::outer_tree(canister, &attestation_key_hash(public_key), 0);
    (root, common::signed_tree(&tree, &secret, None))
}

struct Ready {
    canister: Principal,
    caller: Principal,
    secret: <Kem as hpke::Kem>::PrivateKey,
    vk: Vk,
    nonce: Nonce,
    signing_nonce: SigningNonce,
    plaintext: Vec<u8>,
    expected: Vec<u8>,
    signature: Vec<u8>,
    public_key: Vec<u8>,
}

impl Ready {
    fn new() -> Self {
        let ed = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
        let expected = b"digested".to_vec();
        Self {
            canister: Principal::from_slice(&[0x0a, 0x0b]),
            caller: Principal::self_authenticating([7u8; 32]),
            secret: <Kem as hpke::Kem>::PrivateKey::from_bytes(&[9u8; 32]).unwrap(),
            vk: Vk::new([2u8; 32]),
            nonce: Nonce::new([3u8; 32]),
            signing_nonce: SigningNonce::new([4u8; 32]),
            plaintext: b"secret".to_vec(),
            expected: expected.clone(),
            signature: ed.sign(&expected).to_bytes().to_vec(),
            public_key: ed.verifying_key().to_bytes().to_vec(),
        }
    }
}

fn open_client(ready: &Ready, run: RunResult) -> (Client<Mock, FixedClock>, CallLog) {
    let (attestation_secret, attestation_public) = falcon_pair(2);
    let (root, certificate) = certificate(&attestation_public, &ready.canister);
    let mut keys = BTreeMap::new();
    keys.insert(SignatureScheme::Ed25519, ready.public_key.clone());
    let message = public_keys_message(&ready.vk, &ready.signing_nonce, ready.canister.as_slice(), &keys).unwrap();
    let attestation = falcon_sign(&attestation_secret, &message);
    let encryption_key = Kem::sk_to_pk(&ready.secret).to_bytes().to_vec();
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut replies = BTreeMap::new();
    replies.insert(
        "attestation_key".to_string(),
        encode_args((AttestationKeyResult::Ok(AttestationKeyResponse {
            public_key: ByteBuf::from(attestation_public),
            certificate: ByteBuf::from(certificate),
        }),))
        .unwrap(),
    );
    replies.insert(
        "public_keys".to_string(),
        encode_args((PublicKeyResult::Ok(PublicKeyResponse {
            keys: keys
                .into_iter()
                .map(|(scheme, key)| (scheme, ByteBuf::from(key)))
                .collect(),
            attestation: ByteBuf::from(attestation),
        }),))
        .unwrap(),
    );
    replies.insert(
        "prepare".to_string(),
        encode_args((PrepareResult::Ok(PrepareResponse {
            encryption_key: ByteBuf::from(encryption_key),
        }),))
        .unwrap(),
    );
    replies.insert("run".to_string(), encode_args((run,)).unwrap());
    let mock = Mock {
        caller: ready.caller,
        log: Arc::clone(&log),
        replies,
    };
    (
        Client::new(mock, FixedClock, ready.canister, Principal::from_slice(&[4]), root),
        log,
    )
}

fn options(ready: &Ready) -> RunOptions {
    let mut schemes = BTreeSet::new();
    schemes.insert(SignatureScheme::Ed25519);
    RunOptions {
        nonce: Some(ready.nonce),
        signing_nonce: Some(ready.signing_nonce),
        schemes: Some(schemes),
        expected_stdout: Some(ready.expected.clone()),
    }
}

fn run_ready(
    client: &Client<Mock, FixedClock>,
    ready: &Ready,
    options: RunOptions,
    rng: &mut ChaCha20Rng,
) -> Result<teevm_core::VerifiedRun, ClientError> {
    pollster::block_on(client.run_with(ready.vk, &ready.plaintext, options, rng))
}

fn run_reply(committed: Vec<u8>, signatures: BTreeMap<SignatureScheme, ByteBuf>) -> RunResult {
    Ok(RunResponse {
        committed: ByteBuf::from(committed),
        signatures,
    })
}

fn ed_sig(signature: &[u8]) -> BTreeMap<SignatureScheme, ByteBuf> {
    let mut signatures = BTreeMap::new();
    signatures.insert(SignatureScheme::Ed25519, ByteBuf::from(signature.to_vec()));
    signatures
}

#[test]
fn a_bad_certificate_does_not_start_the_paid_run() {
    let caller = Principal::self_authenticating([7u8; 32]);
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut replies = BTreeMap::new();
    replies.insert(
        "attestation_key".to_string(),
        encode_args((AttestationKeyResult::Ok(AttestationKeyResponse {
            public_key: ByteBuf::from(vec![0; 1793]),
            certificate: ByteBuf::from(b"not a certificate".to_vec()),
        }),))
        .unwrap(),
    );
    let client = Client::new(
        Mock {
            caller,
            log: Arc::clone(&log),
            replies,
        },
        FixedClock,
        Principal::from_slice(&[1, 2, 3]),
        Principal::from_slice(&[4]),
        RootKey::mainnet(),
    );
    let mut schemes = BTreeSet::new();
    schemes.insert(SignatureScheme::Ed25519);
    let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
    let error = pollster::block_on(client.run_with(
        Vk::new([2; 32]),
        b"secret",
        RunOptions {
            nonce: Some(Nonce::new([3; 32])),
            signing_nonce: Some(SigningNonce::new([4; 32])),
            schemes: Some(schemes),
            expected_stdout: Some(b"digested".to_vec()),
        },
        &mut rng,
    ))
    .unwrap_err();
    assert!(matches!(
        error,
        ClientError::Verification(VerificationFailure::Certificate)
    ));
    let calls = log.lock().unwrap();
    assert_eq!(
        calls.iter().map(|(method, _)| method.as_str()).collect::<Vec<_>>(),
        ["attestation_key"]
    );
}

#[test]
fn an_oversized_expected_stdout_is_rejected_before_prepare() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let client = Client::new(
        Mock {
            caller: Principal::self_authenticating([7u8; 32]),
            log: Arc::clone(&log),
            replies: BTreeMap::new(),
        },
        FixedClock,
        Principal::from_slice(&[1]),
        Principal::from_slice(&[2]),
        RootKey::mainnet(),
    );
    let mut schemes = BTreeSet::new();
    schemes.insert(SignatureScheme::Ed25519);
    let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
    let error = pollster::block_on(client.run_with(
        [0u8; 32],
        b"secret",
        RunOptions {
            schemes: Some(schemes),
            expected_stdout: Some(vec![0; STDOUT_LIMIT + 1]),
            ..RunOptions::default()
        },
        &mut rng,
    ))
    .unwrap_err();
    assert_eq!(
        error,
        ClientError::Argument(ArgumentError::StdoutTooLarge {
            got: STDOUT_LIMIT + 1,
            limit: STDOUT_LIMIT,
        })
    );
    assert!(log.lock().unwrap().is_empty());
}

#[test]
fn run_seals_to_the_caller_and_rejects_a_bad_reply() {
    let ready = Ready::new();
    let (client, log) = open_client(&ready, run_reply(ready.expected.clone(), ed_sig(&ready.signature)));
    let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
    let verified = run_ready(&client, &ready, options(&ready), &mut rng).unwrap();
    assert_eq!(verified.committed(), ready.expected.as_slice());
    let calls = log.lock().unwrap();
    let run_args = calls.iter().find(|(method, _)| method == "run").unwrap();
    let (request,): (RunRequest,) = candid::decode_args(&run_args.1).unwrap();
    assert_eq!(
        request.committed.as_ref().map(|bytes| bytes.as_slice()),
        Some(ready.expected.as_slice())
    );
    let bound = info(ready.vk.as_bytes(), ready.nonce.as_bytes(), ready.caller.as_slice());
    let (enc, ciphertext) = request.encrypted_input.split_at(1665);
    let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(enc).unwrap();
    let opened = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeR::Base,
        &ready.secret,
        &enc,
        &bound,
        ciphertext,
        &[],
    )
    .unwrap();
    assert_eq!(opened, b"secret");
    drop(calls);

    let (client, _) = open_client(&ready, run_reply(b"other".to_vec(), ed_sig(&ready.signature)));
    let error = run_ready(&client, &ready, options(&ready), &mut rng).unwrap_err();
    assert!(matches!(error, ClientError::Verification(VerificationFailure::Stdout)));

    let mut flipped = ready.signature.clone();
    flipped[0] ^= 1;
    let (client, _) = open_client(&ready, run_reply(ready.expected.clone(), ed_sig(&flipped)));
    let error = run_ready(&client, &ready, options(&ready), &mut rng).unwrap_err();
    assert!(matches!(
        error,
        ClientError::Verification(VerificationFailure::Signature {
            scheme: SignatureScheme::Ed25519
        })
    ));

    let (client, _) = open_client(&ready, run_reply(ready.expected.clone(), BTreeMap::new()));
    let error = run_ready(&client, &ready, options(&ready), &mut rng).unwrap_err();
    assert!(matches!(
        error,
        ClientError::Verification(VerificationFailure::Signature {
            scheme: SignatureScheme::Ed25519
        })
    ));

    let mut extra = ed_sig(&ready.signature);
    extra.insert(SignatureScheme::Schnorr_Secp256k1, ByteBuf::from(vec![0; 64]));
    let (client, _) = open_client(&ready, run_reply(ready.expected.clone(), extra));
    let error = run_ready(&client, &ready, options(&ready), &mut rng).unwrap_err();
    assert!(matches!(
        error,
        ClientError::Verification(VerificationFailure::Signature {
            scheme: SignatureScheme::Schnorr_Secp256k1
        })
    ));
}

#[test]
fn omitted_expected_stdout_skips_the_match_and_still_checks_signatures() {
    let ready = Ready::new();
    let (client, log) = open_client(&ready, run_reply(ready.expected.clone(), ed_sig(&ready.signature)));
    let mut request = options(&ready);
    request.expected_stdout = None;
    let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
    let verified = run_ready(&client, &ready, request.clone(), &mut rng).unwrap();
    assert_eq!(verified.committed(), ready.expected.as_slice());
    assert_eq!(verified.attestation().len(), 1280);
    let calls = log.lock().unwrap();
    let run_args = calls.iter().find(|(method, _)| method == "run").unwrap();
    let (decoded,): (RunRequest,) = candid::decode_args(&run_args.1).unwrap();
    assert_eq!(decoded.committed, None);
    drop(calls);

    let mut flipped = ready.signature.clone();
    flipped[0] ^= 1;
    let (client, _) = open_client(&ready, run_reply(ready.expected.clone(), ed_sig(&flipped)));
    let error = run_ready(&client, &ready, request, &mut rng).unwrap_err();
    assert!(matches!(
        error,
        ClientError::Verification(VerificationFailure::Signature {
            scheme: SignatureScheme::Ed25519
        })
    ));
}

#[test]
fn ecdsa_rejects_omitted_expected_stdout_before_prepare() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let client = Client::new(
        Mock {
            caller: Principal::self_authenticating([7u8; 32]),
            log: Arc::clone(&log),
            replies: BTreeMap::new(),
        },
        FixedClock,
        Principal::from_slice(&[1]),
        Principal::from_slice(&[2]),
        RootKey::mainnet(),
    );
    let mut schemes = BTreeSet::new();
    schemes.insert(SignatureScheme::Ecdsa_Secp256k1);
    let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
    let error = pollster::block_on(client.run_with(
        [0u8; 32],
        b"secret",
        RunOptions {
            schemes: Some(schemes),
            expected_stdout: None,
            ..RunOptions::default()
        },
        &mut rng,
    ))
    .unwrap_err();
    assert_eq!(error, ClientError::Argument(ArgumentError::EcdsaRequired));
    assert!(log.lock().unwrap().is_empty());
}

#[test]
fn default_run_uses_falcon_zero_signing_nonce_and_fresh_prepare_nonces() {
    let canister = Principal::from_slice(&[0x0a, 0x0b]);
    let caller = Principal::self_authenticating([7u8; 32]);
    let secret = <Kem as hpke::Kem>::PrivateKey::from_bytes(&[9u8; 32]).unwrap();
    let vk = Vk::new([2u8; 32]);
    let expected = b"default-output".to_vec();

    let (attestation_secret, attestation_public) = falcon_pair(2);
    let (stdout_secret, stdout_public) = falcon_pair(5);
    let (root, certificate) = certificate(&attestation_public, &canister);
    let mut keys = BTreeMap::new();
    keys.insert(SignatureScheme::Fn_Dsa_1024_V0_4_0, stdout_public);
    let message = public_keys_message(&vk, &SigningNonce::zeros(), canister.as_slice(), &keys).unwrap();
    let attestation = falcon_sign(&attestation_secret, &message);
    let stdout_sig = falcon_sign_with_context(&stdout_secret, b"", &expected);
    let mut signatures = BTreeMap::new();
    signatures.insert(SignatureScheme::Fn_Dsa_1024_V0_4_0, ByteBuf::from(stdout_sig));
    let encryption_key = Kem::sk_to_pk(&secret).to_bytes().to_vec();

    let log = Arc::new(Mutex::new(Vec::new()));
    let mut replies = BTreeMap::new();
    replies.insert(
        "attestation_key".to_string(),
        encode_args((AttestationKeyResult::Ok(AttestationKeyResponse {
            public_key: ByteBuf::from(attestation_public),
            certificate: ByteBuf::from(certificate),
        }),))
        .unwrap(),
    );
    replies.insert(
        "public_keys".to_string(),
        encode_args((PublicKeyResult::Ok(PublicKeyResponse {
            keys: keys
                .into_iter()
                .map(|(scheme, key)| (scheme, ByteBuf::from(key)))
                .collect(),
            attestation: ByteBuf::from(attestation),
        }),))
        .unwrap(),
    );
    replies.insert(
        "prepare".to_string(),
        encode_args((PrepareResult::Ok(PrepareResponse {
            encryption_key: ByteBuf::from(encryption_key),
        }),))
        .unwrap(),
    );
    replies.insert(
        "run".to_string(),
        encode_args((run_reply(expected.clone(), signatures),)).unwrap(),
    );

    let client = Client::new(
        Mock {
            caller,
            log: Arc::clone(&log),
            replies,
        },
        FixedClock,
        canister,
        Principal::from_slice(&[4]),
        root,
    );
    let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
    let first = pollster::block_on(client.run(vk, b"secret", &mut rng)).unwrap();
    let second = pollster::block_on(client.run(vk, b"secret", &mut rng)).unwrap();

    for verified in [&first, &second] {
        assert_eq!(verified.committed(), expected.as_slice());
        assert_eq!(
            verified.signatures().keys().copied().collect::<Vec<_>>(),
            vec![SignatureScheme::Fn_Dsa_1024_V0_4_0]
        );
        assert_eq!(
            verified.public_keys().keys().copied().collect::<Vec<_>>(),
            vec![SignatureScheme::Fn_Dsa_1024_V0_4_0]
        );
    }

    let calls = log.lock().unwrap();
    let pub_key_reqs: Vec<PublicKeyRequest> = calls
        .iter()
        .filter(|(method, _)| method == "public_keys")
        .map(|(_, args)| candid::decode_args::<(PublicKeyRequest,)>(args).unwrap().0)
        .collect();
    let prepare_reqs: Vec<PrepareRequest> = calls
        .iter()
        .filter(|(method, _)| method == "prepare")
        .map(|(_, args)| candid::decode_args::<(PrepareRequest,)>(args).unwrap().0)
        .collect();
    let run_reqs: Vec<RunRequest> = calls
        .iter()
        .filter(|(method, _)| method == "run")
        .map(|(_, args)| candid::decode_args::<(RunRequest,)>(args).unwrap().0)
        .collect();

    assert_eq!(pub_key_reqs.len(), 2);
    assert_eq!(prepare_reqs.len(), 2);
    assert_eq!(run_reqs.len(), 2);

    let expected_schemes = SignatureScheme::default_set();
    for ((pk_req, prep_req), run_req) in pub_key_reqs.iter().zip(&prepare_reqs).zip(&run_reqs) {
        assert_eq!(pk_req.signing_nonce.as_slice(), &[0u8; 32]);
        assert_eq!(pk_req.schemes, expected_schemes);
        assert_eq!(run_req.signing_nonce.as_slice(), &[0u8; 32]);
        assert_eq!(run_req.schemes, expected_schemes);
        assert_eq!(run_req.committed, None);
        assert_eq!(prep_req.nonce.as_slice(), run_req.nonce.as_slice());

        let nonce: [u8; 32] = run_req.nonce.as_slice().try_into().unwrap();
        let bound = info(vk.as_bytes(), &nonce, caller.as_slice());
        let (enc, ciphertext) = run_req.encrypted_input.split_at(1665);
        let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(enc).unwrap();
        let opened = hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeR::Base,
            &secret,
            &enc,
            &bound,
            ciphertext,
            &[],
        )
        .unwrap();
        assert_eq!(opened, b"secret");
    }
    assert_ne!(run_reqs[0].nonce.as_slice(), run_reqs[1].nonce.as_slice());
}

#[test]
fn anonymous_paid_calls_do_not_reach_the_replica() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let client = Client::new(
        Mock {
            caller: Principal::anonymous(),
            log: Arc::clone(&log),
            replies: BTreeMap::new(),
        },
        FixedClock,
        Principal::from_slice(&[1]),
        Principal::from_slice(&[2]),
        RootKey::mainnet(),
    );
    let error = pollster::block_on(client.prepare(Vk::new([0; 32]), Nonce::new([1; 32]))).unwrap_err();
    assert_eq!(error, ClientError::Argument(ArgumentError::Anonymous));
    assert!(log.lock().unwrap().is_empty());
}

#[test]
fn pinned_client_skips_attestation_key_query_and_rejects_key_swap() {
    let ready = Ready::new();
    let (attestation_secret, attestation_public) = falcon_pair(11);
    let (_, other_public) = falcon_pair(12);
    let (root, cert) = certificate(&attestation_public, &ready.canister);

    let keys_map = BTreeMap::from([(SignatureScheme::Ed25519, ready.public_key.clone())]);
    let message = public_keys_message(&ready.vk, &ready.signing_nonce, ready.canister.as_slice(), &keys_map).unwrap();
    let attestation = falcon_sign(&attestation_secret, &message);

    // Deliberately omit an "attestation_key" reply from the mock transport so any
    // cold-start attestation_key() call would fail with a transport error.
    let mut replies = BTreeMap::new();
    replies.insert(
        "public_keys".to_string(),
        encode_args((PublicKeyResult::Ok(PublicKeyResponse {
            keys: BTreeMap::from([(SignatureScheme::Ed25519, ByteBuf::from(ready.public_key.clone()))]),
            attestation: ByteBuf::from(attestation),
        }),))
        .unwrap(),
    );

    let log = Arc::new(Mutex::new(Vec::new()));
    let pinned = teevm_core::AttestationKey::from_bytes(attestation_public.clone()).unwrap();
    let other = teevm_core::AttestationKey::from_bytes(other_public.clone()).unwrap();

    let client = Client::new(
        Mock {
            caller: ready.caller,
            log: Arc::clone(&log),
            replies: replies.clone(),
        },
        FixedClock,
        ready.canister,
        Principal::from_slice(&[2]),
        root.clone(),
    )
    .with_pinned_attestation_key(pinned.clone());

    let verified = pollster::block_on(client.public_keys(
        ready.vk,
        ready.signing_nonce,
        &BTreeSet::from([SignatureScheme::Ed25519]),
    ))
    .unwrap();
    assert_eq!(verified.keys()[&SignatureScheme::Ed25519], ready.public_key);
    let calls: Vec<String> = log.lock().unwrap().iter().map(|(m, _)| m.clone()).collect();
    assert_eq!(calls, vec!["public_keys"]);

    // Key rotation list accepts when the canister key is in the list.
    let rotated = Client::new(
        Mock {
            caller: ready.caller,
            log: Arc::new(Mutex::new(Vec::new())),
            replies: replies.clone(),
        },
        FixedClock,
        ready.canister,
        Principal::from_slice(&[2]),
        root.clone(),
    )
    .with_pinned_attestation_keys([other.clone(), pinned.clone()]);
    assert!(
        pollster::block_on(rotated.public_keys(
            ready.vk,
            ready.signing_nonce,
            &BTreeSet::from([SignatureScheme::Ed25519]),
        ))
        .is_ok()
    );

    // Unexpected key swap on public_keys is rejected.
    let swapped = Client::new(
        Mock {
            caller: ready.caller,
            log: Arc::new(Mutex::new(Vec::new())),
            replies: replies.clone(),
        },
        FixedClock,
        ready.canister,
        Principal::from_slice(&[2]),
        root.clone(),
    )
    .with_pinned_attestation_key(other.clone());
    assert_eq!(
        pollster::block_on(swapped.public_keys(
            ready.vk,
            ready.signing_nonce,
            &BTreeSet::from([SignatureScheme::Ed25519]),
        ))
        .unwrap_err(),
        ClientError::Verification(VerificationFailure::Attestation)
    );

    // Explicit attestation_key() call verifies IC cert AND enforces the pin.
    let mut cert_replies = replies.clone();
    cert_replies.insert(
        "attestation_key".to_string(),
        encode_args((AttestationKeyResult::Ok(AttestationKeyResponse {
            public_key: ByteBuf::from(attestation_public.clone()),
            certificate: ByteBuf::from(cert.clone()),
        }),))
        .unwrap(),
    );
    let cert_client_matching = Client::new(
        Mock {
            caller: ready.caller,
            log: Arc::new(Mutex::new(Vec::new())),
            replies: cert_replies.clone(),
        },
        FixedClock,
        ready.canister,
        Principal::from_slice(&[2]),
        root.clone(),
    )
    .with_pinned_attestation_key(pinned);
    assert_eq!(
        pollster::block_on(cert_client_matching.attestation_key())
            .unwrap()
            .public_key(),
        attestation_public.as_slice()
    );

    let cert_client_mismatch = Client::new(
        Mock {
            caller: ready.caller,
            log: Arc::new(Mutex::new(Vec::new())),
            replies: cert_replies.clone(),
        },
        FixedClock,
        ready.canister,
        Principal::from_slice(&[2]),
        root.clone(),
    )
    .with_pinned_attestation_key(other);
    assert_eq!(
        pollster::block_on(cert_client_mismatch.attestation_key()).unwrap_err(),
        ClientError::Verification(VerificationFailure::AttestationKeyMismatch)
    );

    // Opting into IC-certificate mode accepts the certified key even without matching a pin.
    let ic_cert_client = cert_client_mismatch.with_ic_certificate_attestation();
    assert_eq!(
        pollster::block_on(ic_cert_client.attestation_key())
            .unwrap()
            .public_key(),
        attestation_public.as_slice()
    );
}
