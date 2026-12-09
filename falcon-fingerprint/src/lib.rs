//! Same checks as `signing::tests::signing_is_deterministic` and
//! `signing::tests::falcon_golden_vectors_are_bound_to_the_implementation_tag`.
//!
//! `cargo test -p teevm` pulls dev-dependencies that do not build for `wasm32-wasip1`.
//! This crate links the teevm library alone, so CI can run the fingerprint under wasmtime.

#[test]
fn signing_is_deterministic() {
    assert_eq!(
        teevm::signing::deterministic_signing_fingerprints()
            .each_ref()
            .map(String::as_str),
        teevm::signing::DETERMINISTIC_SIGNING_FINGERPRINTS
    );
    assert_eq!(
        teevm::signing::deterministic_attestation_fingerprint(),
        teevm::signing::DETERMINISTIC_ATTESTATION_FINGERPRINT
    );
}

#[test]
fn falcon_golden_vectors_are_bound_to_the_implementation_tag() {
    let raw = include_str!("../../src/teevm/testdata/fn-dsa-1024-v0-4-0.txt");
    let mut blocks = raw.split("\n\n").filter(|block| !block.trim().is_empty());
    let header = parse_fields(blocks.next().expect("golden header"));
    assert_eq!(header["implementation"], teevm::signing::FN_DSA_IMPL_TAG);
    assert_eq!(header["scheme"], teevm::api::SignatureScheme::Fn_Dsa_1024_V0_4_0.id());
    assert_eq!(
        header["context"],
        std::str::from_utf8(teevm::signing::FN_DSA_SIGNING_CONTEXT).unwrap()
    );
    assert_eq!(header["salt-context"], teevm::signing::FALCON_SIGNING_SEED_CONTEXT);
    assert!(teevm::signing::FALCON_SIGNING_SEED_CONTEXT.contains(teevm::signing::FN_DSA_IMPL_TAG));
    let aux: [u8; 32] = decode_hex(header["aux-rand"]).try_into().unwrap();

    let scheme = teevm::api::SignatureScheme::Fn_Dsa_1024_V0_4_0;
    let vectors: Vec<_> = blocks.map(parse_fields).collect();
    assert!(vectors.len() >= 4, "expected at least 4 golden vectors");

    for fields in vectors {
        let name = fields["name"];
        let seed: [u8; 32] = decode_hex(fields["seed"]).try_into().unwrap();
        let message = decode_hex(fields["message"]);
        let pair = teevm::signing::derive(scheme, &seed);
        let signature = teevm::signing::sign(scheme, &pair.secret_key, &message, &aux).unwrap();
        assert_eq!(hex(&pair.public_key), fields["vk"], "{name}");
        assert_eq!(hex(&signature), fields["sig"], "{name}");
        assert!(
            teevm::signing::verify(scheme, &pair.public_key, &message, &signature),
            "{name}"
        );
    }
}

#[cfg(test)]
fn parse_fields(text: &str) -> std::collections::BTreeMap<&str, &str> {
    text.lines()
        .filter(|line| !line.is_empty())
        .map(|line| line.split_once('=').expect("golden field"))
        .collect()
}

#[cfg(test)]
fn decode_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&text[index..index + 2], 16).expect("hex"))
        .collect()
}

#[cfg(test)]
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}
