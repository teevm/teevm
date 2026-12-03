//! TEST-ONLY teeVM guest: computes Bitcoin BIP-143 and BIP-341/342 sighashes from stdin and writes
//! the raw 32-byte digest to stdout (no trailing newline, except in mode 3 which tests the
//! `sighash || \n` failure case).
//!
//! # Test-only warning
//!
//! Do NOT deploy this guest in production or lock coins to its keys. It reads the sighash type
//! (and transaction without policy checks) directly from stdin so one test fixture can cover all
//! BIP-143/341/342 vectors; real guests must hard-code the sighash type and enforce spending
//! policy before emitting a sighash.

use std::io::{Read, Write};

use sha2::{Digest, Sha256};

const MODE_BIP143: u8 = 0;
const MODE_BIP341_KEYPATH: u8 = 1;
const MODE_BIP342_TAPSCRIPT: u8 = 2;
const MODE_BIP342_TAPSCRIPT_WITH_NEWLINE: u8 = 3;

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> &'a [u8] {
        let end = self.pos.checked_add(n).expect("reader overflow");
        assert!(end <= self.buf.len(), "unexpected EOF at {} (need {n})", self.pos);
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        slice
    }

    fn u8(&mut self) -> u8 {
        self.take(1)[0]
    }

    fn u16_le(&mut self) -> u16 {
        u16::from_le_bytes(self.take(2).try_into().unwrap())
    }

    fn u32_le(&mut self) -> u32 {
        u32::from_le_bytes(self.take(4).try_into().unwrap())
    }

    fn u64_le(&mut self) -> u64 {
        u64::from_le_bytes(self.take(8).try_into().unwrap())
    }

    fn bytes_u32(&mut self) -> &'a [u8] {
        let len = self.u32_le() as usize;
        self.take(len)
    }

    fn compact_size(&mut self) -> usize {
        let first = self.u8();
        match first {
            0..=0xfc => first as usize,
            0xfd => self.u16_le() as usize,
            0xfe => self.u32_le() as usize,
            0xff => usize::try_from(self.u64_le()).expect("compact size fits usize"),
        }
    }
}

fn write_compact_size(out: &mut Vec<u8>, n: usize) {
    if n < 0xfd {
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(0xfd);
        out.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        out.push(0xfe);
        out.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        out.push(0xff);
        out.extend_from_slice(&(n as u64).to_le_bytes());
    }
}

fn hash_compact_size(hasher: &mut Sha256, n: usize) {
    let mut buf = Vec::with_capacity(9);
    write_compact_size(&mut buf, n);
    hasher.update(&buf);
}

fn double_sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(Sha256::digest(data)).into()
}

fn tagged_hasher(tag: &[u8]) -> Sha256 {
    let tag_hash = Sha256::digest(tag);
    let mut hasher = Sha256::new();
    hasher.update(tag_hash);
    hasher.update(tag_hash);
    hasher
}

struct TxInput<'a> {
    outpoint: &'a [u8],
    sequence: u32,
}

struct TxOutput<'a> {
    value: u64,
    script_pubkey: &'a [u8],
}

struct Transaction<'a> {
    version: u32,
    inputs: Vec<TxInput<'a>>,
    outputs: Vec<TxOutput<'a>>,
    lock_time: u32,
}

fn parse_tx(bytes: &[u8]) -> Transaction<'_> {
    let mut r = Reader::new(bytes);
    let version = r.u32_le();

    // Detect BIP-141 segwit marker (0x00) + flag (0x01).
    let segwit = bytes.get(r.pos..r.pos + 2) == Some(&[0x00, 0x01]);
    if segwit {
        r.take(2);
    }

    let in_count = r.compact_size();
    let mut inputs = Vec::with_capacity(in_count);
    for _ in 0..in_count {
        let outpoint = r.take(36);
        let script_sig_len = r.compact_size();
        let _script_sig = r.take(script_sig_len);
        let sequence = r.u32_le();
        inputs.push(TxInput { outpoint, sequence });
    }

    let out_count = r.compact_size();
    let mut outputs = Vec::with_capacity(out_count);
    for _ in 0..out_count {
        let value = r.u64_le();
        let spk_len = r.compact_size();
        let script_pubkey = r.take(spk_len);
        outputs.push(TxOutput { value, script_pubkey });
    }

    if segwit {
        for _ in 0..in_count {
            let stack_items = r.compact_size();
            for _ in 0..stack_items {
                let item_len = r.compact_size();
                let _item = r.take(item_len);
            }
        }
    }

    let lock_time = r.u32_le();
    assert_eq!(r.pos, bytes.len(), "trailing bytes in transaction");

    Transaction {
        version,
        inputs,
        outputs,
        lock_time,
    }
}

fn bip143_sighash(
    tx: &Transaction<'_>,
    input_index: usize,
    amount: u64,
    script_code: &[u8],
    sighash_type: u32,
) -> [u8; 32] {
    let base_type = sighash_type & 0x1f;
    let anyonecanpay = (sighash_type & 0x80) != 0;

    let hash_prevouts = if !anyonecanpay {
        let mut h = Sha256::new();
        for inp in &tx.inputs {
            h.update(inp.outpoint);
        }
        Sha256::digest(h.finalize()).into()
    } else {
        [0u8; 32]
    };

    let hash_sequence = if !anyonecanpay && base_type != 3 && base_type != 2 {
        let mut h = Sha256::new();
        for inp in &tx.inputs {
            h.update(inp.sequence.to_le_bytes());
        }
        Sha256::digest(h.finalize()).into()
    } else {
        [0u8; 32]
    };

    let hash_outputs = if base_type != 3 && base_type != 2 {
        let mut h = Sha256::new();
        for out in &tx.outputs {
            h.update(out.value.to_le_bytes());
            hash_compact_size(&mut h, out.script_pubkey.len());
            h.update(out.script_pubkey);
        }
        Sha256::digest(h.finalize()).into()
    } else if base_type == 3 && input_index < tx.outputs.len() {
        let out = &tx.outputs[input_index];
        let mut h = Sha256::new();
        h.update(out.value.to_le_bytes());
        hash_compact_size(&mut h, out.script_pubkey.len());
        h.update(out.script_pubkey);
        Sha256::digest(h.finalize()).into()
    } else {
        [0u8; 32]
    };

    let inp = &tx.inputs[input_index];
    let mut preimage = Vec::with_capacity(156 + script_code.len());
    preimage.extend_from_slice(&tx.version.to_le_bytes());
    preimage.extend_from_slice(&hash_prevouts);
    preimage.extend_from_slice(&hash_sequence);
    preimage.extend_from_slice(inp.outpoint);
    write_compact_size(&mut preimage, script_code.len());
    preimage.extend_from_slice(script_code);
    preimage.extend_from_slice(&amount.to_le_bytes());
    preimage.extend_from_slice(&inp.sequence.to_le_bytes());
    preimage.extend_from_slice(&hash_outputs);
    preimage.extend_from_slice(&tx.lock_time.to_le_bytes());
    preimage.extend_from_slice(&sighash_type.to_le_bytes());
    double_sha256(&preimage)
}

fn bip341_sighash(
    tx: &Transaction<'_>,
    prevouts: &[(u64, &[u8])],
    input_index: usize,
    hash_type: u8,
    tapscript_ext: Option<(u8, &[u8], u32)>,
) -> [u8; 32] {
    assert_eq!(prevouts.len(), tx.inputs.len(), "prevouts count must match inputs");
    assert!(
        matches!(hash_type, 0x00 | 0x01 | 0x02 | 0x03 | 0x81 | 0x82 | 0x83),
        "invalid BIP-341 hash_type 0x{hash_type:02x}"
    );

    let output_type = if hash_type == 0x00 { 0x01 } else { hash_type & 0x03 };
    let input_type = hash_type & 0x80;
    let ext_flag: u8 = u8::from(tapscript_ext.is_some());

    let mut h = tagged_hasher(b"TapSighash");
    // Epoch 0x00
    h.update([0x00]);
    // Control
    h.update([hash_type]);
    // Transaction data
    h.update(tx.version.to_le_bytes());
    h.update(tx.lock_time.to_le_bytes());

    if input_type != 0x80 {
        let mut sha_prevouts = Sha256::new();
        let mut sha_amounts = Sha256::new();
        let mut sha_scriptpubkeys = Sha256::new();
        let mut sha_sequences = Sha256::new();

        for (inp, (amount, spk)) in tx.inputs.iter().zip(prevouts) {
            sha_prevouts.update(inp.outpoint);
            sha_amounts.update(amount.to_le_bytes());
            hash_compact_size(&mut sha_scriptpubkeys, spk.len());
            sha_scriptpubkeys.update(spk);
            sha_sequences.update(inp.sequence.to_le_bytes());
        }

        h.update(sha_prevouts.finalize());
        h.update(sha_amounts.finalize());
        h.update(sha_scriptpubkeys.finalize());
        h.update(sha_sequences.finalize());
    }

    if output_type == 0x01 {
        let mut sha_outputs = Sha256::new();
        for out in &tx.outputs {
            sha_outputs.update(out.value.to_le_bytes());
            hash_compact_size(&mut sha_outputs, out.script_pubkey.len());
            sha_outputs.update(out.script_pubkey);
        }
        h.update(sha_outputs.finalize());
    }

    // Data about this input (no annex)
    let spend_type = ext_flag << 1;
    h.update([spend_type]);

    if input_type == 0x80 {
        let inp = &tx.inputs[input_index];
        let (amount, spk) = prevouts[input_index];
        h.update(inp.outpoint);
        h.update(amount.to_le_bytes());
        hash_compact_size(&mut h, spk.len());
        h.update(spk);
        h.update(inp.sequence.to_le_bytes());
    } else {
        h.update((input_index as u32).to_le_bytes());
    }

    // Data about this output
    if output_type == 0x03 {
        let out = &tx.outputs[input_index];
        let mut sha_single = Sha256::new();
        sha_single.update(out.value.to_le_bytes());
        hash_compact_size(&mut sha_single, out.script_pubkey.len());
        sha_single.update(out.script_pubkey);
        h.update(sha_single.finalize());
    }

    // BIP-342 tapscript extension
    if let Some((leaf_version, tapscript, codesep_pos)) = tapscript_ext {
        let mut leaf_h = tagged_hasher(b"TapLeaf");
        leaf_h.update([leaf_version]);
        hash_compact_size(&mut leaf_h, tapscript.len());
        leaf_h.update(tapscript);
        let tapleaf_hash = leaf_h.finalize();

        h.update(tapleaf_hash);
        // key_version = 0x00
        h.update([0x00]);
        h.update(codesep_pos.to_le_bytes());
    }

    h.finalize().into()
}

fn read_prevouts<'a>(r: &mut Reader<'a>) -> Vec<(u64, &'a [u8])> {
    let count = r.u32_le() as usize;
    let mut prevouts = Vec::with_capacity(count);
    for _ in 0..count {
        let amount = r.u64_le();
        let spk = r.bytes_u32();
        prevouts.push((amount, spk));
    }
    prevouts
}

fn main() {
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).expect("read stdin");
    let mut r = Reader::new(&input);
    let mode = r.u8();
    let tx_bytes = r.bytes_u32();
    let tx = parse_tx(tx_bytes);
    let input_index = r.u32_le() as usize;

    let mut stdout = std::io::stdout();
    match mode {
        MODE_BIP143 => {
            let amount = r.u64_le();
            let script_code = r.bytes_u32();
            // Test-only: reading sighash_type from stdin lets one guest exercise all BIP vectors.
            // Real guests must hard-code the sighash type so callers cannot request ANYONECANPAY|NONE.
            let sighash_type = r.u32_le();
            assert_eq!(r.pos, input.len(), "trailing bytes in BIP-143 input");
            let digest = bip143_sighash(&tx, input_index, amount, script_code, sighash_type);
            stdout.write_all(&digest).expect("write sighash");
        }
        MODE_BIP341_KEYPATH => {
            // Test-only: real guests must hard-code the sighash type (never read it from input).
            let hash_type = r.u8();
            let prevouts = read_prevouts(&mut r);
            assert_eq!(r.pos, input.len(), "trailing bytes in BIP-341 input");
            let digest = bip341_sighash(&tx, &prevouts, input_index, hash_type, None);
            stdout.write_all(&digest).expect("write sighash");
        }
        MODE_BIP342_TAPSCRIPT | MODE_BIP342_TAPSCRIPT_WITH_NEWLINE => {
            // Test-only: real guests must hard-code the sighash type (never read it from input).
            let hash_type = r.u8();
            let prevouts = read_prevouts(&mut r);
            let leaf_version = r.u8();
            let tapscript = r.bytes_u32();
            let codesep_pos = r.u32_le();
            assert_eq!(r.pos, input.len(), "trailing bytes in BIP-342 input");
            let digest = bip341_sighash(
                &tx,
                &prevouts,
                input_index,
                hash_type,
                Some((leaf_version, tapscript, codesep_pos)),
            );
            stdout.write_all(&digest).expect("write sighash");
            if mode == MODE_BIP342_TAPSCRIPT_WITH_NEWLINE {
                stdout.write_all(b"\n").expect("write newline");
            }
        }
        other => panic!("unknown mode {other}"),
    }
}
