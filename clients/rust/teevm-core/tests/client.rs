use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use candid::{Principal, encode_args};
use ed25519_dalek::Signer as _;
use hpke::{
    Deserializable as _, Kem as _, OpModeR, Serializable as _, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::MlKem1024P384,
};
use rand_chacha_010::ChaCha20Rng;
use rand_chacha_010::rand_core::SeedableRng as _;
use serde_bytes::ByteBuf;
use teevm_core::{
    ArgumentError, AttestationKeyResponse, AttestationKeyResult, Client, ClientError, Clock, Nonce, PRIVATE_INPUT_INFO,
    PrepareResponse, PrepareResult, RootKey, RunInput, RunRequest, RunResponse, RunResult, SignatureScheme,
    SigningNonce, Transport, TransportError, VerificationFailure, Vk,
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
    let mut out = PRIVATE_INPUT_INFO.to_vec();
    out.extend_from_slice(vk);
    out.extend_from_slice(nonce);
    out.extend_from_slice(&u32::try_from(caller.len()).unwrap().to_be_bytes());
    out.extend_from_slice(caller);
    out
}

#[test]
fn anonymous_paid_calls_do_not_reach_the_replica() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let mock = Mock {
        caller: Principal::anonymous(),
        log: Arc::clone(&log),
        replies: BTreeMap::new(),
    };
    let client = Client::new(
        mock,
        FixedClock,
        Principal::from_slice(&[1]),
        Principal::from_slice(&[2]),
        RootKey::mainnet(),
    );
    let error = pollster::block_on(client.prepare(&Vk::new([0; 32]), &Nonce::new([1; 32]))).unwrap_err();
    assert_eq!(error, ClientError::Argument(ArgumentError::Anonymous));
    assert!(log.lock().unwrap().is_empty());
}

#[test]
fn run_seals_to_the_caller_and_rejects_a_bad_certificate() {
    let caller = Principal::self_authenticating([7u8; 32]);
    let secret = <Kem as hpke::Kem>::PrivateKey::from_bytes(&[9u8; 32]).unwrap();
    let public = Kem::sk_to_pk(&secret).to_bytes().to_vec();
    let vk = Vk::new([2u8; 32]);
    let nonce = Nonce::new([3u8; 32]);
    let signing_nonce = SigningNonce::new([4u8; 32]);
    let expected = b"digested".to_vec();
    let ed = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
    let signature = ed.sign(&expected).to_bytes();
    let mut signatures = BTreeMap::new();
    signatures.insert(SignatureScheme::Ed25519, ByteBuf::from(signature.to_vec()));

    let prepare = PrepareResult::Ok(PrepareResponse {
        encryption_key: ByteBuf::from(public),
    });
    let run = RunResult::Ok(RunResponse {
        committed: ByteBuf::from(expected.clone()),
        signatures,
    });
    let log = Arc::new(Mutex::new(Vec::new()));
    let mut replies = BTreeMap::new();
    replies.insert("prepare".to_string(), encode_args((prepare,)).unwrap());
    replies.insert("run".to_string(), encode_args((run,)).unwrap());
    replies.insert(
        "attestation_key".to_string(),
        encode_args((AttestationKeyResult::Ok(AttestationKeyResponse {
            public_key: ByteBuf::from(vec![0; 1793]),
            certificate: ByteBuf::from(b"not a certificate".to_vec()),
        }),))
        .unwrap(),
    );
    let mock = Mock {
        caller,
        log: Arc::clone(&log),
        replies,
    };
    let client = Client::new(
        mock,
        FixedClock,
        Principal::from_slice(&[1, 2, 3]),
        Principal::from_slice(&[4]),
        RootKey::mainnet(),
    );
    let mut schemes = BTreeSet::new();
    schemes.insert(SignatureScheme::Ed25519);
    let input = RunInput {
        vk,
        nonce,
        signing_nonce,
        plaintext: b"secret".to_vec(),
        schemes,
        expected_stdout: expected,
    };
    let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
    let error = pollster::block_on(client.run(&input, &mut rng)).unwrap_err();
    assert!(matches!(
        error,
        ClientError::Verification(VerificationFailure::Certificate)
    ));

    let calls = log.lock().unwrap();
    let run_args = calls.iter().find(|(method, _)| method == "run").unwrap();
    let (request,): (RunRequest,) = candid::decode_args(&run_args.1).unwrap();
    let bound = info(vk.as_bytes(), nonce.as_bytes(), caller.as_slice());
    let (enc, ciphertext) = request.encrypted_input.split_at(1665);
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
    assert!(request.signing_nonce.as_slice() == signing_nonce.as_bytes());
}
