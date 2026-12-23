//! Guest execution tests on Wasmtime 52 using the program-canister WASI shim without PocketIC.
//!
//! They need the `btc-sighash` WASI guest build; `scripts/test.sh` builds it and runs everything.

#[path = "../src/guest/ic0_host.rs"]
mod ic0_host;

use std::path::PathBuf;

use bitcoin::{
    Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
    consensus::{deserialize, serialize},
    hashes::{Hash as _, hash160, sha256},
    key::XOnlyPublicKey,
    locktime::absolute::LockTime,
    opcodes::all::{OP_CHECKSIG, OP_DUP, OP_EQUALVERIFY, OP_HASH160},
    script::Builder as ScriptBuilder,
    secp256k1::{self, Message, PublicKey as SecpPublicKey, ecdsa::Signature as SecpSignature, schnorr},
    sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType},
    taproot::{LeafVersion, TapLeafHash, TaprootBuilder},
    transaction::Version,
};
use bitcoinconsensus::Utxo;
use ic0_host::{Session, stdout};
use teevm::{api::SignatureScheme, signing};

const CALLER: &[u8] = b"aaaaa-aa";
const MODULE_SEED: [u8; 32] = [0x42; 32];
const SIGNING_NONCE: [u8; 32] = [0x51; 32];

fn btc_sighash_guest() -> Vec<u8> {
    let path = std::env::var_os("BTC_SIGHASH_WASM")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../target")
                .join("wasm32-wasip1/release/btc-sighash.wasm")
        });
    std::fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "cannot read {}: {error}; run scripts/test.sh or set BTC_SIGHASH_WASM",
            path.display()
        )
    })
}

fn open_btc_sighash() -> Session {
    let wasm = teevm::transform_guest_for_host(&btc_sighash_guest(), CALLER).expect("transform btc-sighash");
    Session::open(&wasm, CALLER).expect("instantiate btc-sighash")
}

fn run_and_sign(
    session: &mut Session,
    seed_tag: u8,
    stdin: &[u8],
    scheme: SignatureScheme,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let reply = session.call(&[seed_tag; 32], stdin).expect("guest exec");
    let committed = stdout(&reply).to_vec();
    let mixed = signing::mix_signing_nonce(&MODULE_SEED, scheme, &SIGNING_NONCE);
    let pair = signing::derive(scheme, &mixed);
    let aux = signing::signing_aux(&[seed_tag; 32], scheme);
    let signature = signing::sign(scheme, &pair.secret_key, &committed, &aux).expect("sign stdout");
    assert!(
        signing::verify(scheme, &pair.public_key, &committed, &signature),
        "{scheme:?} signature does not verify over raw stdout"
    );
    (committed, pair.public_key, signature)
}

fn push_bytes_u32(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap().to_le_bytes());
    out.extend_from_slice(bytes);
}

fn encode_bip143_input(
    tx_bytes: &[u8],
    input_index: u32,
    amount: u64,
    script_code: &[u8],
    sighash_type: u32,
) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(0);
    push_bytes_u32(&mut buf, tx_bytes);
    buf.extend_from_slice(&input_index.to_le_bytes());
    buf.extend_from_slice(&amount.to_le_bytes());
    push_bytes_u32(&mut buf, script_code);
    buf.extend_from_slice(&sighash_type.to_le_bytes());
    buf
}

fn encode_bip341_keypath_input(tx_bytes: &[u8], input_index: u32, hash_type: u8, prevouts: &[(u64, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(1);
    push_bytes_u32(&mut buf, tx_bytes);
    buf.extend_from_slice(&input_index.to_le_bytes());
    buf.push(hash_type);
    buf.extend_from_slice(&u32::try_from(prevouts.len()).unwrap().to_le_bytes());
    for (amount, spk) in prevouts {
        buf.extend_from_slice(&amount.to_le_bytes());
        push_bytes_u32(&mut buf, spk);
    }
    buf
}

struct TapscriptSighashInput<'a> {
    mode: u8,
    tx_bytes: &'a [u8],
    input_index: u32,
    hash_type: u8,
    prevouts: &'a [(u64, &'a [u8])],
    leaf_version: u8,
    tapscript: &'a [u8],
    codesep_pos: u32,
}

fn encode_bip342_tapscript_input(input: &TapscriptSighashInput<'_>) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.push(input.mode);
    push_bytes_u32(&mut buf, input.tx_bytes);
    buf.extend_from_slice(&input.input_index.to_le_bytes());
    buf.push(input.hash_type);
    buf.extend_from_slice(&u32::try_from(input.prevouts.len()).unwrap().to_le_bytes());
    for (amount, spk) in input.prevouts {
        buf.extend_from_slice(&amount.to_le_bytes());
        push_bytes_u32(&mut buf, spk);
    }
    buf.push(input.leaf_version);
    push_bytes_u32(&mut buf, input.tapscript);
    buf.extend_from_slice(&input.codesep_pos.to_le_bytes());
    buf
}

#[test]
fn btc_sighash_vectors_through_guest() {
    let mut session = open_btc_sighash();
    let secp = secp256k1::Secp256k1::verification_only();

    {
        let tx_bytes = hex::decode(
            "0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffff\
             ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206\
             000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42db\
             ee7e4dbe6a21b2d50ce2f0167faa815988ac11000000",
        )
        .unwrap();
        let amount = 600_000_000u64;
        let script_pubkey = ScriptBuf::from_bytes(hex::decode("00141d0f172a0ecb48aee1be1f2687d2963ae33f71a1").unwrap());
        let script_code = hex::decode("76a9141d0f172a0ecb48aee1be1f2687d2963ae33f71a188ac").unwrap();
        let expected = "c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670";

        let stdin = encode_bip143_input(&tx_bytes, 1, amount, &script_code, 1);
        let (committed, _, _) = run_and_sign(&mut session, 0xc0, &stdin, SignatureScheme::Ecdsa_Secp256k1);
        assert_eq!(hex::encode(&committed), expected);

        let tx: Transaction = deserialize(&tx_bytes).unwrap();
        let mut cache = SighashCache::new(&tx);
        let rust_btc = cache
            .p2wpkh_signature_hash(1, &script_pubkey, Amount::from_sat(amount), EcdsaSighashType::All)
            .unwrap();
        assert_eq!(committed.as_slice(), rust_btc.to_byte_array().as_slice());
    }

    {
        let tx_bytes = hex::decode(
            "0100000002fe3dc9208094f3ffd12645477b3dc56f60ec4fa8e6f5d67c565d1c6b9216b36e0000000000ffffffff\
             0815cf020f013ed6cf91d29f4202e8a58726b1ac6c79da47c23d1bee0a6925f80000000000ffffffff0100f2052a\
             010000001976a914a30741f8145e5acadf23f751864167f32e0963f788ac00000000",
        )
        .unwrap();
        let amount = 4_900_000_000u64;
        let tx: Transaction = deserialize(&tx_bytes).unwrap();

        let cases = [
            (
                "21026dccc749adc2a9d0d89497ac511f760f45c47dc5ed9cf352a58ac706453880aeadab210255a9626aebf5e29c0e6538428ba0d1dcf6ca98ffdf086aa8ced5e0d0215ea465ac",
                "82dde6e4f1e94d02c2b7ad03d2115d691f48d064e9d52f58194a6637e4194391",
                0xc1u8,
            ),
            (
                "210255a9626aebf5e29c0e6538428ba0d1dcf6ca98ffdf086aa8ced5e0d0215ea465ac",
                "fef7bd749cce710c5c052bd796df1af0d935e59cea63736268bcbe2d2134fc47",
                0xc2u8,
            ),
        ];

        for (script_hex, expected, nonce_tag) in cases {
            let script_code = hex::decode(script_hex).unwrap();
            let stdin = encode_bip143_input(&tx_bytes, 1, amount, &script_code, 3);
            let (committed, _, _) = run_and_sign(&mut session, nonce_tag, &stdin, SignatureScheme::Ecdsa_Secp256k1);
            assert_eq!(hex::encode(&committed), expected);

            let mut cache = SighashCache::new(&tx);
            let rust_btc = cache
                .p2wsh_signature_hash(
                    1,
                    &ScriptBuf::from_bytes(script_code),
                    Amount::from_sat(amount),
                    EcdsaSighashType::Single,
                )
                .unwrap();
            assert_eq!(committed.as_slice(), rust_btc.to_byte_array().as_slice());
        }
    }

    {
        let tx_bytes = hex::decode(
            "02000000097de20cbff686da83a54981d2b9bab3586f4ca7e48f57f5b55963115f3b334e9c010000000000000000\
             d7b7cab57b1393ace2d064f4d4a2cb8af6def61273e127517d44759b6dafdd990000000000fffffffff8e1f58338\
             4333689228c5d28eac13366be082dc57441760d957275419a418420000000000fffffffff0689180aa63b30cb162\
             a73c6d2a38b7eeda2a83ece74310fda0843ad604853b0100000000feffffffaa5202bdf6d8ccd2ee0f0202afbbb7\
             461d9264a25e5bfd3c5a52ee1239e0ba6c0000000000feffffff956149bdc66faa968eb2be2d2faa29718acbfe39\
             41215893a2a3446d32acd050000000000000000000e664b9773b88c09c32cb70a2a3e4da0ced63b7ba3b22f8485\
             31bbb1d5d5f4c94010000000000000000e9aa6b8e6c9de67619e6a3924ae25696bb7b694bb677a632a74ef7eadfd\
             4eabf0000000000ffffffffa778eb6a263dc090464cd125c466b5a99667720b1c110468831d058aa1b82af1010000\
             0000ffffffff0200ca9a3b000000001976a91406afd46bcdfd22ef94ac122aa11f241244a37ecc88ac807840cb00\
             00000020ac9a87f5594be208f8532db38cff670c450ed2fea8fcdefcc9a663f78bab962b0065cd1d",
        )
        .unwrap();
        let utxos: Vec<(u64, Vec<u8>)> = vec![
            (
                420_000_000,
                hex::decode("512053a1f6e454df1aa2776a2814a721372d6258050de330b3c6d10ee8f4e0dda343").unwrap(),
            ),
            (
                462_000_000,
                hex::decode("5120147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3").unwrap(),
            ),
            (
                294_000_000,
                hex::decode("76a914751e76e8199196d454941c45d1b3a323f1433bd688ac").unwrap(),
            ),
            (
                504_000_000,
                hex::decode("5120e4d810fd50586274face62b8a807eb9719cef49c04177cc6b76a9a4251d5450e").unwrap(),
            ),
            (
                630_000_000,
                hex::decode("512091b64d5324723a985170e4dc5a0f84c041804f2cd12660fa5dec09fc21783605").unwrap(),
            ),
            (
                378_000_000,
                hex::decode("00147dd65592d0ab2fe0d0257d571abf032cd9db93dc").unwrap(),
            ),
            (
                672_000_000,
                hex::decode("512075169f4001aa68f15bbed28b218df1d0a62cbbcf1188c6665110c293c907b831").unwrap(),
            ),
            (
                546_000_000,
                hex::decode("5120712447206d7a5238acc7ff53fbe94a3b64539ad291c7cdbc490b7577e4b17df5").unwrap(),
            ),
            (
                588_000_000,
                hex::decode("512077e30a5522dd9f894c3f8b8bd4c4b2cf82ca7da8a3ea6a239655c39c050ab220").unwrap(),
            ),
        ];
        let prevout_refs: Vec<(u64, &[u8])> = utxos.iter().map(|(a, s)| (*a, s.as_slice())).collect();
        let tx_outs: Vec<TxOut> = utxos
            .iter()
            .map(|(a, s)| TxOut {
                value: Amount::from_sat(*a),
                script_pubkey: ScriptBuf::from_bytes(s.clone()),
            })
            .collect();
        let tx: Transaction = deserialize(&tx_bytes).unwrap();

        let vectors = [
            (
                0u32,
                0x03u8,
                TapSighashType::Single,
                "2514a6272f85cfa0f45eb907fcb0d121b808ed37c6ea160a5a9046ed5526d555",
            ),
            (
                1,
                0x83,
                TapSighashType::SinglePlusAnyoneCanPay,
                "325a644af47e8a5a2591cda0ab0723978537318f10e6a63d4eed783b96a71a4d",
            ),
            (
                3,
                0x01,
                TapSighashType::All,
                "bf013ea93474aa67815b1b6cc441d23b64fa310911d991e713cd34c7f5d46669",
            ),
            (
                4,
                0x00,
                TapSighashType::Default,
                "4f900a0bae3f1446fd48490c2958b5a023228f01661cda3496a11da502a7f7ef",
            ),
            (
                6,
                0x02,
                TapSighashType::None,
                "15f25c298eb5cdc7eb1d638dd2d45c97c4c59dcaec6679cfc16ad84f30876b85",
            ),
            (
                7,
                0x82,
                TapSighashType::NonePlusAnyoneCanPay,
                "cd292de50313804dabe4685e83f923d2969577191a3e1d2882220dca88cbeb10",
            ),
            (
                8,
                0x81,
                TapSighashType::AllPlusAnyoneCanPay,
                "cccb739eca6c13a8a89e6e5cd317ffe55669bbda23f2fd37b0f18755e008edd2",
            ),
        ];

        for (i, (input_index, hash_type_byte, tap_ht, expected)) in vectors.into_iter().enumerate() {
            let stdin = encode_bip341_keypath_input(&tx_bytes, input_index, hash_type_byte, &prevout_refs);
            let (committed, _, _) =
                run_and_sign(&mut session, 0xc3 + i as u8, &stdin, SignatureScheme::Schnorr_Secp256k1);
            assert_eq!(hex::encode(&committed), expected, "BIP-341 vector {i}");

            let mut cache = SighashCache::new(&tx);
            let rust_btc = cache
                .taproot_key_spend_signature_hash(input_index as usize, &Prevouts::All(&tx_outs), tap_ht)
                .unwrap();
            assert_eq!(committed.as_slice(), rust_btc.to_byte_array().as_slice());
        }
    }

    {
        struct TapscriptVector {
            tx_hex: &'static str,
            input_index: u32,
            prevouts_hex: &'static [&'static str],
            witness_sig_hex: &'static str,
            tapscript_hex: &'static str,
            ht_byte: u8,
            tap_ht: TapSighashType,
        }

        let tapscript_vectors = [
            TapscriptVector {
                tx_hex: "0100000001ddb2d1de17f84bb3312c77e5e74a859e98747a5c2b4f50e6647c7a8807bcae70850000000057f30da7019a51c600000000001600140e8e3fbf119e09a5fc3f68e7b55bdfc60c826e0706020000",
                input_index: 0,
                prevouts_hex: &[
                    "7a0f67010000000022512016fc48af8fffaf17dd21d4db6786ace85d6ce29e1782411bf675e522aab4dcce",
                ],
                witness_sig_hex: "b8e59e357c2346aef8739cd1e484db442ba1fd6fdde5f90bfea507673d0595e45c79871c307dc2de988ab4830dd87fe2f1731a07bfb84a913b3209c8995d740a",
                tapscript_hex: "20e6454fcf98cd3d7a537d3703a89786aa0b8f93cb25cd246a035259bd81963ca1ac",
                ht_byte: 0x00,
                tap_ht: TapSighashType::Default,
            },
            TapscriptVector {
                tx_hex: "d998923e01bbf0669b77628b7b1b09916390e2652a19d81974fd743ea91e828b3a0dfd767e3a000000008cacf8c50176fd6200000000001976a914372319cd886a7ebbba82b245433db332d4d8da7a88ac3bef0848",
                input_index: 0,
                prevouts_hex: &[
                    "e2ff5101000000002251208eafa4b30086c92a46d11e6f07fc1ccaf97c6a08c24a10a6f94168d624b9eda7",
                ],
                witness_sig_hex: "ea891536a99136d8b7e49123badc80574e14466a13bf5ffda04af1f051e4b1a9f2e9b59936bfa60bf74c25072c0e61d7056102bfed6097beef81cd0ddfd8c53201",
                tapscript_hex: "20b9e0b1e94451375dc6d27fa12c5a5e5c96bae7bb8cba7a81b02413942c837492ac",
                ht_byte: 0x01,
                tap_ht: TapSighashType::All,
            },
            TapscriptVector {
                tx_hex: "a9325e89012f2f3956ee8f92af56fe14143724a2e11497a2a1e799e21067dbaed072b6718c0301000000eff73dbb0197c67100000000001600145b36ef2f9073484572ad8151963058bedccde43cc5040000",
                input_index: 0,
                prevouts_hex: &[
                    "3c8b4f01000000002251201db5ca092bb4c6b7d6fb5c0e510b55c108227510d87b03096f8faeb2b4b37e49",
                ],
                witness_sig_hex: "5924020feceb93b6383c4d0e2848a1ab55bac33799fa778cf545fca043a68e208c85f881c262cd0d401cfb6dfcd9129ae46fcaab64a6f42f44cf430a92ae266602",
                tapscript_hex: "20a5881c7d8e1e63d35964b5de86ac16f5174592f78c24ea1cdeadfa26c3d03c70ac",
                ht_byte: 0x02,
                tap_ht: TapSighashType::None,
            },
            TapscriptVector {
                tx_hex: "0100000001ef3d424333772f3a6faf02ee3a3e1549528c323f2d14561fa8a7428994f8c330f000000000eba6094b023f95b10100000000160014e6b66ae0a3ef58ff8fddb11ccd4b38476fb54b8158020000000000001600142518e01f07e65cb73c1c0295f6dcae64b0e3e7d24b000000",
                input_index: 0,
                prevouts_hex: &[
                    "8b67b3010000000022512061756be82e4de96ebc062776069f8156e9e70fa8b1f9c580457a74071381b70f",
                ],
                witness_sig_hex: "cc52327650e36a2eca83ea59b9009405c56c095310618c9e02abad412d7c2960c13caa9d5bb121222984ccb981b5d925e68088d168599e84e37b5f9ab546462b03",
                tapscript_hex: "2058846598e47111c091fd8bde79c5078b074ce2ec0aa2d1c25e19d22dcc203a1dac",
                ht_byte: 0x03,
                tap_ht: TapSighashType::Single,
            },
            TapscriptVector {
                tx_hex: "7adf833502a92dfe4b65a7bee4183a9853bcd600e582fb0ef4d568fcd55776497a9acbc28ceb01000000bf9e609287447e56572b7bf9514ce0399f9569ae114ce38e74e3ffc3fe384adf020b57aeef00000000d62ff98802cce2a2000000000017a9141dfd93168508ec47fa61c3ef08339f580beefe7e875802000000000000160014443290f2a242ecc85ccc736cdd189d591c79e3beffd6f43c",
                input_index: 0,
                prevouts_hex: &[
                    "8d6c3e00000000002251201d76fccd4e33c686530ec7c775a22b12955fa496bfb92a22e12fc9cba8460409",
                    "cfb9660000000000225120f40c5394393ae3524546d8a858e2856de82209b3ea6313f73bbd398966d76773",
                ],
                witness_sig_hex: "2d21b1b7b61b529e4513f603f56fb327112b203e9b68ecef4ecd2fc11aa12571daa6b2ffe022650fa145c2462a1f587869cdf4006aa0b49e603cc439e1e1013e81",
                tapscript_hex: "20391dcc7e2924162e93a41859b03033bbe72280c7853adbd9255f530af886baedad51",
                ht_byte: 0x81,
                tap_ht: TapSighashType::AllPlusAnyoneCanPay,
            },
            TapscriptVector {
                tx_hex: "0200000001745c5bf9b9cc590b021c19df533c4851efd1906f6dfa4a0f057510f1c36e1340000100000054cdc68c0360013c000000000016001449447fb3f07af22184ecb441024edcb652f2eb805802000000000000160014868dc3a7110e3d3ab3e731089bbaea7800549b93580200000000000017a9149e5d9e5fe330d1c8cad60ea80b1f64d1bc410f27878e000000",
                input_index: 0,
                prevouts_hex: &[
                    "280c3f0000000000225120fe066d422ab6708f10263a69dc6d6b2b96b7450d649e850af3b9e6a910678c38",
                ],
                witness_sig_hex: "31316b61fa632d96b2e65ff059f5b5c2e1f74766c96e1ee4f2de222114fd85fbe770eaaa8b9bdfe12e5b09cf74aaab099c3e8bcabe32e5c49e2dbce71d592f3382",
                tapscript_hex: "20bade137beb79d7f0065baeecca9951a7cf97398ba6681aa235fc6f2c42f1cc80ac",
                ht_byte: 0x82,
                tap_ht: TapSighashType::NonePlusAnyoneCanPay,
            },
        ];

        for (i, vec) in tapscript_vectors.iter().enumerate() {
            let tx_bytes = hex::decode(vec.tx_hex).unwrap();
            let tx: Transaction = deserialize(&tx_bytes).unwrap();
            let tx_outs: Vec<TxOut> = vec
                .prevouts_hex
                .iter()
                .map(|p| deserialize(&hex::decode(p).unwrap()).unwrap())
                .collect();
            let prevout_refs: Vec<(u64, &[u8])> = tx_outs
                .iter()
                .map(|o| (o.value.to_sat(), o.script_pubkey.as_bytes()))
                .collect();
            let tapscript = hex::decode(vec.tapscript_hex).unwrap();
            let stdin = encode_bip342_tapscript_input(&TapscriptSighashInput {
                mode: 2,
                tx_bytes: &tx_bytes,
                input_index: vec.input_index,
                hash_type: vec.ht_byte,
                prevouts: &prevout_refs,
                leaf_version: 0xc0,
                tapscript: &tapscript,
                codesep_pos: u32::MAX,
            });

            let (committed, _, _) =
                run_and_sign(&mut session, 0xd0 + i as u8, &stdin, SignatureScheme::Schnorr_Secp256k1);
            assert_eq!(committed.len(), 32);

            let leaf_hash = TapLeafHash::from_script(&ScriptBuf::from_bytes(tapscript.clone()), LeafVersion::TapScript);
            let mut cache = SighashCache::new(&tx);
            let rust_btc = cache
                .taproot_script_spend_signature_hash(
                    vec.input_index as usize,
                    &Prevouts::All(&tx_outs),
                    leaf_hash,
                    vec.tap_ht,
                )
                .unwrap();
            assert_eq!(
                committed.as_slice(),
                rust_btc.to_byte_array().as_slice(),
                "tapscript vector {i} mismatched rust-bitcoin"
            );

            let wit_sig = hex::decode(vec.witness_sig_hex).unwrap();
            let xonly_pk = XOnlyPublicKey::from_slice(&tapscript[1..33]).unwrap();
            let sig = schnorr::Signature::from_slice(&wit_sig[..64]).unwrap();
            let msg = Message::from_digest(committed.as_slice().try_into().unwrap());
            assert!(
                secp.verify_schnorr(&sig, &msg, &xonly_pk).is_ok(),
                "Core witness signature did not verify over guest sighash for vector {i}"
            );
        }
    }
}

fn dummy_outpoint(tag: u8) -> OutPoint {
    OutPoint {
        txid: bitcoin::Txid::from_byte_array([tag; 32]),
        vout: 0,
    }
}

fn receiver_script(tag: u8) -> ScriptBuf {
    let mut bytes = vec![0x00, 0x14];
    bytes.extend_from_slice(&[tag; 20]);
    ScriptBuf::from_bytes(bytes)
}

#[test]
fn bitcoin_end_to_end_spends_verify_under_libbitcoinconsensus() {
    let mut session = open_btc_sighash();
    let secp = secp256k1::Secp256k1::verification_only();

    let ecdsa_pk_bytes = signing::derive(
        SignatureScheme::Ecdsa_Secp256k1,
        &signing::mix_signing_nonce(&MODULE_SEED, SignatureScheme::Ecdsa_Secp256k1, &SIGNING_NONCE),
    )
    .public_key;
    let bip340_pk_bytes = signing::derive(
        SignatureScheme::Schnorr_Secp256k1,
        &signing::mix_signing_nonce(&MODULE_SEED, SignatureScheme::Schnorr_Secp256k1, &SIGNING_NONCE),
    )
    .public_key;
    assert_eq!(ecdsa_pk_bytes.len(), 33);
    assert_eq!(bip340_pk_bytes.len(), 32);

    {
        let pubkey_hash = hash160::Hash::hash(&ecdsa_pk_bytes);
        let mut spk_bytes = vec![0x00, 0x14];
        spk_bytes.extend_from_slice(pubkey_hash.as_byte_array());
        let spk = ScriptBuf::from_bytes(spk_bytes);

        let script_code = ScriptBuilder::new()
            .push_opcode(OP_DUP)
            .push_opcode(OP_HASH160)
            .push_slice(pubkey_hash.as_byte_array())
            .push_opcode(OP_EQUALVERIFY)
            .push_opcode(OP_CHECKSIG)
            .into_script();

        let spent_amount = 100_000u64;
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: dummy_outpoint(0x11),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(90_000),
                script_pubkey: receiver_script(0xaa),
            }],
        };
        let unsigned_bytes = serialize(&tx);

        let stdin = encode_bip143_input(&unsigned_bytes, 0, spent_amount, script_code.as_bytes(), 1);
        let sighash = SighashCache::new(&tx)
            .p2wpkh_signature_hash(0, &spk, Amount::from_sat(spent_amount), EcdsaSighashType::All)
            .unwrap();
        let (committed, _, sig) = run_and_sign(&mut session, 0xe0, &stdin, SignatureScheme::Ecdsa_Secp256k1);
        assert_eq!(committed.len(), 32);
        assert_eq!(committed.as_slice(), sighash.as_byte_array().as_slice());

        let compact_sig = SecpSignature::from_compact(&sig).unwrap();
        let mut der_sig = compact_sig.serialize_der().to_vec();
        der_sig.push(EcdsaSighashType::All as u8);
        tx.input[0].witness.push(der_sig);
        tx.input[0].witness.push(&ecdsa_pk_bytes);

        let signed_bytes = serialize(&tx);
        bitcoinconsensus::verify(spk.as_bytes(), spent_amount, &signed_bytes, None, 0)
            .expect("P2WPKH spend must verify under libbitcoinconsensus");

        let mut tampered = tx.clone();
        tampered.output[0].value = Amount::from_sat(89_999);
        assert!(
            bitcoinconsensus::verify(spk.as_bytes(), spent_amount, &serialize(&tampered), None, 0).is_err(),
            "tampered P2WPKH output must be rejected by libbitcoinconsensus"
        );
    }

    {
        let secp_pk = SecpPublicKey::from_slice(&ecdsa_pk_bytes).unwrap();
        let witness_script = ScriptBuilder::new()
            .push_slice(secp_pk.serialize())
            .push_opcode(OP_CHECKSIG)
            .into_script();
        let script_hash = sha256::Hash::hash(witness_script.as_bytes());
        let mut spk_bytes = vec![0x00, 0x20];
        spk_bytes.extend_from_slice(script_hash.as_byte_array());
        let spk = ScriptBuf::from_bytes(spk_bytes);

        let spent_amount = 200_000u64;
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: dummy_outpoint(0x22),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(190_000),
                script_pubkey: receiver_script(0xbb),
            }],
        };
        let unsigned_bytes = serialize(&tx);

        let stdin = encode_bip143_input(&unsigned_bytes, 0, spent_amount, witness_script.as_bytes(), 1);
        let sighash = SighashCache::new(&tx)
            .p2wsh_signature_hash(
                0,
                &witness_script,
                Amount::from_sat(spent_amount),
                EcdsaSighashType::All,
            )
            .unwrap();
        let (committed, _, sig) = run_and_sign(&mut session, 0xe1, &stdin, SignatureScheme::Ecdsa_Secp256k1);
        assert_eq!(committed.len(), 32);
        assert_eq!(committed.as_slice(), sighash.as_byte_array().as_slice());

        let compact_sig = SecpSignature::from_compact(&sig).unwrap();
        let mut der_sig = compact_sig.serialize_der().to_vec();
        der_sig.push(EcdsaSighashType::All as u8);
        tx.input[0].witness.push(der_sig);
        tx.input[0].witness.push(witness_script.as_bytes());

        let signed_bytes = serialize(&tx);
        bitcoinconsensus::verify(spk.as_bytes(), spent_amount, &signed_bytes, None, 0)
            .expect("P2WSH spend must verify under libbitcoinconsensus");

        let mut tampered = tx.clone();
        tampered.output[0].script_pubkey = receiver_script(0xcc);
        assert!(
            bitcoinconsensus::verify(spk.as_bytes(), spent_amount, &serialize(&tampered), None, 0).is_err(),
            "tampered P2WSH output must be rejected by libbitcoinconsensus"
        );
    }

    {
        let nums_internal_key = XOnlyPublicKey::from_slice(
            &hex::decode("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0").unwrap(),
        )
        .unwrap();
        let leaf_xonly = XOnlyPublicKey::from_slice(&bip340_pk_bytes).unwrap();
        let leaf_script = ScriptBuilder::new()
            .push_slice(leaf_xonly.serialize())
            .push_opcode(OP_CHECKSIG)
            .into_script();
        assert_eq!(leaf_script.as_bytes().len(), 34);
        assert_eq!(leaf_script.as_bytes()[0], 0x20);
        assert_eq!(leaf_script.as_bytes()[33], 0xac);

        let spend_info = TaprootBuilder::new()
            .add_leaf(0, leaf_script.clone())
            .unwrap()
            .finalize(&secp, nums_internal_key)
            .unwrap();
        let control_block = spend_info
            .control_block(&(leaf_script.clone(), LeafVersion::TapScript))
            .unwrap();
        let spk = ScriptBuf::new_p2tr_tweaked(spend_info.output_key());

        let spent_amount = 300_000u64;
        let base_tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: dummy_outpoint(0x33),
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(290_000),
                script_pubkey: receiver_script(0xdd),
            }],
        };
        let unsigned_bytes = serialize(&base_tx);
        let prevouts = [(spent_amount, spk.as_bytes())];
        let utxos = [Utxo {
            script_pubkey: spk.as_bytes().as_ptr(),
            script_pubkey_len: spk.as_bytes().len() as u32,
            value: spent_amount as i64,
        }];

        let stdin_default = encode_bip342_tapscript_input(&TapscriptSighashInput {
            mode: 2,
            tx_bytes: &unsigned_bytes,
            input_index: 0,
            hash_type: 0x00,
            prevouts: &prevouts,
            leaf_version: 0xc0,
            tapscript: leaf_script.as_bytes(),
            codesep_pos: u32::MAX,
        });
        let (committed_default, _, sig_default) =
            run_and_sign(&mut session, 0xe2, &stdin_default, SignatureScheme::Schnorr_Secp256k1);
        assert_eq!(committed_default.len(), 32);
        assert_eq!(sig_default.len(), 64);

        let mut tx_default = base_tx.clone();
        tx_default.input[0].witness.push(sig_default.as_slice());
        tx_default.input[0].witness.push(leaf_script.as_bytes());
        tx_default.input[0].witness.push(control_block.serialize());
        bitcoinconsensus::verify(spk.as_bytes(), spent_amount, &serialize(&tx_default), Some(&utxos), 0)
            .expect("Taproot script-path SIGHASH_DEFAULT spend must verify under libbitcoinconsensus");

        let stdin_all = encode_bip342_tapscript_input(&TapscriptSighashInput {
            mode: 2,
            tx_bytes: &unsigned_bytes,
            input_index: 0,
            hash_type: 0x01,
            prevouts: &prevouts,
            leaf_version: 0xc0,
            tapscript: leaf_script.as_bytes(),
            codesep_pos: u32::MAX,
        });
        let (_, _, sig_all) = run_and_sign(&mut session, 0xe3, &stdin_all, SignatureScheme::Schnorr_Secp256k1);
        let mut sig65 = sig_all;
        sig65.push(TapSighashType::All as u8);
        let mut tx_all = base_tx.clone();
        tx_all.input[0].witness.push(sig65);
        tx_all.input[0].witness.push(leaf_script.as_bytes());
        tx_all.input[0].witness.push(control_block.serialize());
        bitcoinconsensus::verify(spk.as_bytes(), spent_amount, &serialize(&tx_all), Some(&utxos), 0)
            .expect("Taproot script-path SIGHASH_ALL spend must verify under libbitcoinconsensus");

        let mut tampered = tx_default.clone();
        tampered.output[0].value = Amount::from_sat(289_999);
        assert!(
            bitcoinconsensus::verify(spk.as_bytes(), spent_amount, &serialize(&tampered), Some(&utxos), 0).is_err(),
            "tampered Taproot output must be rejected by libbitcoinconsensus"
        );

        let stdin_newline = encode_bip342_tapscript_input(&TapscriptSighashInput {
            mode: 3,
            tx_bytes: &unsigned_bytes,
            input_index: 0,
            hash_type: 0x00,
            prevouts: &prevouts,
            leaf_version: 0xc0,
            tapscript: leaf_script.as_bytes(),
            codesep_pos: u32::MAX,
        });
        let (committed_newline, _, sig_newline) =
            run_and_sign(&mut session, 0xe4, &stdin_newline, SignatureScheme::Schnorr_Secp256k1);
        assert_eq!(committed_newline.len(), 33);
        assert_eq!(committed_newline[..32], committed_default[..]);
        assert_eq!(committed_newline[32], b'\n');

        let mut tx_newline = base_tx.clone();
        tx_newline.input[0].witness.push(sig_newline.as_slice());
        tx_newline.input[0].witness.push(leaf_script.as_bytes());
        tx_newline.input[0].witness.push(control_block.serialize());
        assert!(
            bitcoinconsensus::verify(spk.as_bytes(), spent_amount, &serialize(&tx_newline), Some(&utxos), 0).is_err(),
            "BIP-340 signature over `sighash || \\n` must be rejected by libbitcoinconsensus"
        );
    }
}
