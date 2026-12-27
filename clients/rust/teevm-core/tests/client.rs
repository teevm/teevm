#![cfg(feature = "prove")]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use candid::{Int, Nat, Principal, encode_args};
use ed25519_dalek::Signer as _;
use fn_dsa::{
    DomainContext, FN_DSA_LOGN_1024, HASH_ID_RAW, KeyPairGenerator as _, KeyPairGenerator1024, SigningKey as _,
    SigningKey1024, sign_key_size, signature_size, vrfy_key_size,
};
use hpke::{
    Deserializable as _, Kem as _, OpModeR, Serializable as _, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::MlKem1024P384,
};
use rand_chacha_03::ChaCha20Rng as FalconRng;
use rand_chacha_03::rand_core::SeedableRng as _;
use rand_chacha_010::ChaCha20Rng;
use rand_chacha_010::rand_core::SeedableRng as _;
use serde_bytes::ByteBuf;
use teevm_core::{
    ArgumentError, Client, ClientError, DepositAddressResult, LedgerError, MAINNET_ATTESTATION_KEY,
    MAX_CLAIM_TRANSACTIONS, Nonce, PINNED_ATTESTATION_KEY, PUBLIC_KEYS_CONTEXT, PrepareRequest, PrepareResponse,
    PrepareResult, PublicKeyRequest, PublicKeyResponse, PublicKeyResult, Purchase, PurchaseResponse, PurchaseResult,
    RunOptions, RunRequest, RunResponse, RunResult, STDOUT_LIMIT, SignatureScheme, SigningNonce, Transport,
    TransportError, VerificationFailure, Vk, public_keys_message, validate_tx_hash, validate_tx_hashes,
};

type Kem = MlKem1024P384;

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

fn test_pin_is_falcon_pair_2() -> bool {
    let (_, expected) = falcon_pair(2);
    PINNED_ATTESTATION_KEY.as_slice() == expected.as_slice()
}

fn open_client(ready: &Ready, run: RunResult) -> (Client<Mock>, CallLog) {
    let (attestation_secret, _) = falcon_pair(2);
    let mut keys = BTreeMap::new();
    keys.insert(SignatureScheme::Ed25519, ready.public_key.clone());
    let message = public_keys_message(&ready.vk, &ready.signing_nonce, ready.canister.as_slice(), &keys).unwrap();
    let attestation = falcon_sign(&attestation_secret, &message);
    let encryption_key = Kem::sk_to_pk(&ready.secret).to_bytes().to_vec();
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut replies = BTreeMap::new();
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
    (Client::new(mock, ready.canister, Principal::from_slice(&[4])), log)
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
    client: &Client<Mock>,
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
fn a_bad_attestation_does_not_start_prepare_or_run() {
    let ready = Ready::new();
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut replies = BTreeMap::new();
    replies.insert(
        "public_keys".to_string(),
        encode_args((PublicKeyResult::Ok(PublicKeyResponse {
            keys: BTreeMap::from([(SignatureScheme::Ed25519, ByteBuf::from(ready.public_key.clone()))]),
            attestation: ByteBuf::from(vec![0u8; 1280]),
        }),))
        .unwrap(),
    );
    let client = Client::new(
        Mock {
            caller: ready.caller,
            log: Arc::clone(&log),
            replies,
        },
        ready.canister,
        Principal::from_slice(&[4]),
    );
    let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
    let error = run_ready(&client, &ready, options(&ready), &mut rng).unwrap_err();
    assert_eq!(error, ClientError::Verification(VerificationFailure::Attestation));
    let calls = log.lock().unwrap();
    assert_eq!(
        calls.iter().map(|(method, _)| method.as_str()).collect::<Vec<_>>(),
        ["public_keys"]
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
        Principal::from_slice(&[1]),
        Principal::from_slice(&[2]),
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
    if !test_pin_is_falcon_pair_2() {
        return;
    }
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
    if !test_pin_is_falcon_pair_2() {
        return;
    }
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
        Principal::from_slice(&[1]),
        Principal::from_slice(&[2]),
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
    if !test_pin_is_falcon_pair_2() {
        return;
    }
    let canister = Principal::from_slice(&[0x0a, 0x0b]);
    let caller = Principal::self_authenticating([7u8; 32]);
    let secret = <Kem as hpke::Kem>::PrivateKey::from_bytes(&[9u8; 32]).unwrap();
    let vk = Vk::new([2u8; 32]);
    let expected = b"default-output".to_vec();

    let (attestation_secret, _) = falcon_pair(2);
    let (stdout_secret, stdout_public) = falcon_pair(5);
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
        canister,
        Principal::from_slice(&[4]),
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
        Principal::from_slice(&[1]),
        Principal::from_slice(&[2]),
    );
    let error = pollster::block_on(client.prepare(Vk::new([0; 32]), Nonce::new([1; 32]))).unwrap_err();
    assert_eq!(error, ClientError::Argument(ArgumentError::Anonymous));
    assert!(log.lock().unwrap().is_empty());
}

#[test]
fn pinned_client_skips_attestation_key_query_and_rejects_key_swap() {
    let ready = Ready::new();
    let (attestation_secret, _) = falcon_pair(2);
    let (wrong_secret, _) = falcon_pair(11);

    let keys_map = BTreeMap::from([(SignatureScheme::Ed25519, ready.public_key.clone())]);
    let message = public_keys_message(&ready.vk, &ready.signing_nonce, ready.canister.as_slice(), &keys_map).unwrap();

    // Wrong key is always rejected against this build's PINNED_ATTESTATION_KEY without querying attestation_key.
    let wrong_log = Arc::new(Mutex::new(Vec::new()));
    let wrong_replies = BTreeMap::from([(
        "public_keys".to_string(),
        encode_args((PublicKeyResult::Ok(PublicKeyResponse {
            keys: BTreeMap::from([(SignatureScheme::Ed25519, ByteBuf::from(ready.public_key.clone()))]),
            attestation: ByteBuf::from(falcon_sign(&wrong_secret, &message)),
        }),))
        .unwrap(),
    )]);
    let wrong_client = Client::new(
        Mock {
            caller: ready.caller,
            log: Arc::clone(&wrong_log),
            replies: wrong_replies,
        },
        ready.canister,
        Principal::from_slice(&[2]),
    );
    assert_eq!(
        pollster::block_on(wrong_client.public_keys(
            ready.vk,
            ready.signing_nonce,
            &BTreeSet::from([SignatureScheme::Ed25519]),
        ))
        .unwrap_err(),
        ClientError::Verification(VerificationFailure::Attestation)
    );
    let calls: Vec<String> = wrong_log.lock().unwrap().iter().map(|(m, _)| m.clone()).collect();
    assert_eq!(calls, vec!["public_keys"]);

    if !test_pin_is_falcon_pair_2() {
        if !cfg!(feature = "test-overrides") {
            assert_eq!(PINNED_ATTESTATION_KEY, MAINNET_ATTESTATION_KEY);
        }
        return;
    }

    // Matching build-time pinned key verifies directly with only a public_keys call.
    let ok_log = Arc::new(Mutex::new(Vec::new()));
    let ok_replies = BTreeMap::from([(
        "public_keys".to_string(),
        encode_args((PublicKeyResult::Ok(PublicKeyResponse {
            keys: BTreeMap::from([(SignatureScheme::Ed25519, ByteBuf::from(ready.public_key.clone()))]),
            attestation: ByteBuf::from(falcon_sign(&attestation_secret, &message)),
        }),))
        .unwrap(),
    )]);
    let ok_client = Client::new(
        Mock {
            caller: ready.caller,
            log: Arc::clone(&ok_log),
            replies: ok_replies,
        },
        ready.canister,
        Principal::from_slice(&[2]),
    );
    let verified = pollster::block_on(ok_client.public_keys(
        ready.vk,
        ready.signing_nonce,
        &BTreeSet::from([SignatureScheme::Ed25519]),
    ))
    .unwrap();
    assert_eq!(verified.keys()[&SignatureScheme::Ed25519], ready.public_key);
    let ok_calls: Vec<String> = ok_log.lock().unwrap().iter().map(|(m, _)| m.clone()).collect();
    assert_eq!(ok_calls, vec!["public_keys"]);
}

struct RecordedCall {
    is_update: bool,
    canister: Principal,
    method: String,
    args: Vec<u8>,
}

struct LedgerMock {
    caller: Principal,
    calls: Arc<Mutex<Vec<RecordedCall>>>,
    replies: BTreeMap<String, Vec<u8>>,
}

impl Transport for LedgerMock {
    fn caller(&self) -> Principal {
        self.caller
    }

    async fn query(&self, canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.record(false, canister, method, args)
    }

    async fn update(&self, canister: Principal, method: &str, args: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.record(true, canister, method, args)
    }
}

impl LedgerMock {
    fn record(
        &self,
        is_update: bool,
        canister: Principal,
        method: &str,
        args: &[u8],
    ) -> Result<Vec<u8>, TransportError> {
        self.calls.lock().unwrap().push(RecordedCall {
            is_update,
            canister,
            method: method.to_string(),
            args: args.to_vec(),
        });
        self.replies
            .get(method)
            .cloned()
            .ok_or_else(|| TransportError::new(method))
    }
}

#[test]
fn deposit_address_calls_ledger_update_and_handles_errors() {
    let caller = Principal::self_authenticating([7u8; 32]);
    let teevm = Principal::from_slice(&[1]);
    let ledger = Principal::from_slice(&[2]);
    let expected = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf".to_string();

    let calls = Arc::new(Mutex::new(Vec::new()));
    let client = Client::new(
        LedgerMock {
            caller,
            calls: Arc::clone(&calls),
            replies: BTreeMap::from([(
                "deposit_address".to_string(),
                encode_args((DepositAddressResult::Ok(expected.clone()),)).unwrap(),
            )]),
        },
        teevm,
        ledger,
    );
    let address = pollster::block_on(client.deposit_address()).unwrap();
    assert_eq!(address, expected);
    let recorded = calls.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert!(recorded[0].is_update);
    assert_eq!(recorded[0].canister, ledger);
    assert_eq!(recorded[0].method, "deposit_address");
    assert_eq!(recorded[0].args, encode_args(()).unwrap());
    drop(recorded);

    let err_client = Client::new(
        LedgerMock {
            caller,
            calls: Arc::new(Mutex::new(Vec::new())),
            replies: BTreeMap::from([(
                "deposit_address".to_string(),
                encode_args((DepositAddressResult::Err(LedgerError::NotAccepted(
                    "Ethereum payments are not configured".to_string(),
                )),))
                .unwrap(),
            )]),
        },
        teevm,
        ledger,
    );
    assert_eq!(
        pollster::block_on(err_client.deposit_address()).unwrap_err(),
        ClientError::Ledger(LedgerError::NotAccepted(
            "Ethereum payments are not configured".to_string()
        ))
    );

    let anon_calls = Arc::new(Mutex::new(Vec::new()));
    let anon_client = Client::new(
        LedgerMock {
            caller: Principal::anonymous(),
            calls: Arc::clone(&anon_calls),
            replies: BTreeMap::new(),
        },
        teevm,
        ledger,
    );
    assert_eq!(
        pollster::block_on(anon_client.deposit_address()).unwrap_err(),
        ClientError::Argument(ArgumentError::Anonymous)
    );
    assert!(anon_calls.lock().unwrap().is_empty());
}

#[test]
fn claim_deposits_validates_locally_and_decodes_purchase_and_errors() {
    let caller = Principal::self_authenticating([7u8; 32]);
    let teevm = Principal::from_slice(&[1]);
    let ledger = Principal::from_slice(&[2]);
    let tx_upper = format!("0x{}", "AB".repeat(32));
    let tx_lower = format!("0x{}", "ab".repeat(32));
    let tx_two = format!("0x{}", "cd".repeat(32));

    assert_eq!(validate_tx_hash(&tx_upper), Ok(tx_lower.clone()));
    for bad in [
        "",
        "0x",
        "0x12",
        &"ab".repeat(32),
        &format!("0X{}", "ab".repeat(32)),
        &format!("0x{}", "ab".repeat(31)),
        &format!("0x{}a", "ab".repeat(32)),
        &format!("0x{}zz", "ab".repeat(31)),
        &format!("0x{}é", "a".repeat(62)),
    ] {
        assert_eq!(validate_tx_hash(bad), Err(ArgumentError::InvalidTxHash), "{bad}");
    }

    let twenty: Vec<String> = (0..MAX_CLAIM_TRANSACTIONS)
        .map(|index| format!("0x{index:064x}"))
        .collect();
    let mut twenty_with_dup = twenty.clone();
    twenty_with_dup.push(twenty[0].to_ascii_uppercase().replace("0X", "0x"));
    assert_eq!(validate_tx_hashes(&twenty_with_dup).unwrap(), twenty);

    let twenty_one: Vec<String> = (0..=MAX_CLAIM_TRANSACTIONS)
        .map(|index| format!("0x{index:064x}"))
        .collect();
    assert_eq!(
        validate_tx_hashes(&twenty_one).unwrap_err(),
        ArgumentError::TooManyTxHashes {
            got: MAX_CLAIM_TRANSACTIONS + 1,
            limit: MAX_CLAIM_TRANSACTIONS,
        }
    );

    let local_calls = Arc::new(Mutex::new(Vec::new()));
    let local_client = Client::new(
        LedgerMock {
            caller,
            calls: Arc::clone(&local_calls),
            replies: BTreeMap::new(),
        },
        teevm,
        ledger,
    );
    assert_eq!(
        pollster::block_on(local_client.claim_deposits::<&str>(&[])).unwrap_err(),
        ClientError::Argument(ArgumentError::EmptyTxHashes)
    );
    assert_eq!(
        pollster::block_on(local_client.claim_deposits(&["0x12"])).unwrap_err(),
        ClientError::Argument(ArgumentError::InvalidTxHash)
    );
    assert_eq!(
        pollster::block_on(local_client.claim_deposits(&twenty_one)).unwrap_err(),
        ClientError::Argument(ArgumentError::TooManyTxHashes {
            got: MAX_CLAIM_TRANSACTIONS + 1,
            limit: MAX_CLAIM_TRANSACTIONS,
        })
    );
    assert!(local_calls.lock().unwrap().is_empty());

    let anon_calls = Arc::new(Mutex::new(Vec::new()));
    let anon_client = Client::new(
        LedgerMock {
            caller: Principal::anonymous(),
            calls: Arc::clone(&anon_calls),
            replies: BTreeMap::new(),
        },
        teevm,
        ledger,
    );
    assert_eq!(
        pollster::block_on(anon_client.claim_deposits(&[&tx_lower])).unwrap_err(),
        ClientError::Argument(ArgumentError::Anonymous)
    );
    assert!(anon_calls.lock().unwrap().is_empty());

    let calls = Arc::new(Mutex::new(Vec::new()));
    let client = Client::new(
        LedgerMock {
            caller,
            calls: Arc::clone(&calls),
            replies: BTreeMap::from([(
                "claim_deposits".to_string(),
                encode_args((PurchaseResult::Ok(PurchaseResponse {
                    credited: Nat::from(1_000_000_000u64),
                    balance: Int::from(1_250_000_000i64),
                }),))
                .unwrap(),
            )]),
        },
        teevm,
        ledger,
    );
    let purchase = pollster::block_on(client.claim_deposits(&[&tx_upper, &tx_two, &tx_lower])).unwrap();
    assert_eq!(
        purchase,
        Purchase {
            credited: 1_000_000_000,
            balance: 1_250_000_000,
        }
    );
    let recorded = calls.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert!(recorded[0].is_update);
    assert_eq!(recorded[0].canister, ledger);
    assert_eq!(recorded[0].method, "claim_deposits");
    let (sent_hashes,): (Vec<String>,) = candid::decode_args(&recorded[0].args).unwrap();
    assert_eq!(sent_hashes, vec![tx_lower.clone(), tx_two]);
    drop(recorded);

    for ledger_error in [
        LedgerError::NoAccount,
        LedgerError::NothingToClaim,
        LedgerError::PurchaseTooSmall(Nat::from(600_000_000u64)),
        LedgerError::NotAccepted("disabled".to_string()),
        LedgerError::PaymentFailed("rpc failed".to_string()),
        LedgerError::InvalidArgument("bad".to_string()),
        LedgerError::Unauthorized("denied".to_string()),
    ] {
        let err_client = Client::new(
            LedgerMock {
                caller,
                calls: Arc::new(Mutex::new(Vec::new())),
                replies: BTreeMap::from([(
                    "claim_deposits".to_string(),
                    encode_args((PurchaseResult::Err(ledger_error.clone()),)).unwrap(),
                )]),
            },
            teevm,
            ledger,
        );
        let got = pollster::block_on(err_client.claim_deposits(&[&tx_lower])).unwrap_err();
        assert_eq!(got, ClientError::Ledger(ledger_error.clone()));
        if let LedgerError::PurchaseTooSmall(_) = ledger_error {
            assert!(got.to_string().contains("600000000"), "{got}");
        }
    }

    let overflow_client = Client::new(
        LedgerMock {
            caller,
            calls: Arc::new(Mutex::new(Vec::new())),
            replies: BTreeMap::from([(
                "claim_deposits".to_string(),
                encode_args((PurchaseResult::Ok(PurchaseResponse {
                    credited: Nat::from(u128::from(u64::MAX) + 1),
                    balance: Int::from(1i64),
                }),))
                .unwrap(),
            )]),
        },
        teevm,
        ledger,
    );
    assert_eq!(
        pollster::block_on(overflow_client.claim_deposits(&[&tx_lower])).unwrap_err(),
        ClientError::BalanceRange
    );
}
