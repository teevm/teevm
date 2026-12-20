import json
from pathlib import Path
from typing import Any

import pytest

import teevm

PEM = b"""-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIMjE/+EsQZBcWJL1P3h+q7VFdimC7UNK38OvJb4RgdLD
-----END PRIVATE KEY-----
"""

PROVE = hasattr(teevm, "TeevmClient")
prove_only = pytest.mark.skipif(not PROVE, reason="needs the default prove feature")

PINNED_VERIFY_API = {
    "ATTESTATION_KEY_LEN",
    "MAINNET_ATTESTATION_KEY",
    "MAINNET_TEEVM",
    "PINNED_ATTESTATION_KEY",
    "ArgumentError",
    "TeevmError",
    "VerificationError",
    "Nonce",
    "SignatureScheme",
    "SigningNonce",
    "VerifiedPublicKeys",
    "VerifiedRun",
    "Vk",
    "module_hash",
    "signed_message",
    "updatable_vk",
    "verify_pinned_proof",
    "verify_public_keys",
    "verify_stdout",
}

PROVE_API = {
    "MAINNET_LEDGER",
    "MAINNET_ROOT_KEY",
    "MAINNET_URL",
    "MAX_WASM_BYTES",
    "ROOT_KEY_LEN",
    "STDOUT_LIMIT",
    "BalanceRangeError",
    "CanisterError",
    "DecodeError",
    "IdentityError",
    "LedgerError",
    "PrepareError",
    "SealError",
    "TransportError",
    "BuiltDeploy",
    "Identity",
    "ModuleMetadata",
    "Prices",
    "RootKey",
    "TeevmClient",
    "identity_ed25519",
    "identity_from_pem",
    "identity_secp256k1",
    "immutable",
    "updatable_first",
    "updatable_replace",
}

VECTOR = json.loads((Path(__file__).parent / "proof_vector.json").read_text())
SCHEMES = {scheme.id: scheme for scheme in teevm.SignatureScheme.all()}
ED25519 = teevm.SignatureScheme.ED25519
TEST_PIN_ACTIVE = teevm.PINNED_ATTESTATION_KEY == bytes.fromhex(VECTOR["attestation_key"])
requires_test_pin = pytest.mark.skipif(
    not TEST_PIN_ACTIVE,
    reason="requires build compiled with TEEVM_ATTESTATION_KEY matching proof_vector.json",
)


def _scheme_map(entries: dict[str, str]) -> dict[teevm.SignatureScheme, bytes]:
    return {SCHEMES[scheme]: bytes.fromhex(value) for scheme, value in entries.items()}


def _vector(field: str) -> bytes:
    return bytes.fromhex(VECTOR[field])


def _ed25519(field: str) -> bytes:
    return bytes.fromhex(VECTOR[field]["ed25519"])


def _pinned_proof(**changes: Any) -> dict[str, Any]:
    proof: dict[str, Any] = {
        "vk": _vector("vk"),
        "signing_nonce": _vector("signing_nonce"),
        "public_keys": _scheme_map(VECTOR["public_keys"]),
        "attestation": _vector("attestation"),
        "committed": _vector("committed"),
        "signatures": _scheme_map(VECTOR["signatures"]),
        "canister_id": VECTOR["canister_id"],
    }
    proof.update(changes)
    return proof


def _flip(data: bytes, index: int) -> bytes:
    flipped = bytearray(data)
    flipped[index] ^= 1
    return bytes(flipped)


def test_public_surface_matches_the_build() -> None:
    expected = PINNED_VERIFY_API | (PROVE_API if PROVE else set())
    all_known = PINNED_VERIFY_API | PROVE_API
    assert set(teevm.__all__) == expected
    assert {name for name in all_known if hasattr(teevm, name)} == expected
    assert not hasattr(teevm, "verify_attestation_key")
    assert not hasattr(teevm, "verify_proof")
    assert not hasattr(teevm, "AttestationKey")


def test_pinned_mainnet_attestation_key_constants() -> None:
    expected_key = bytes.fromhex(
        (
            Path(__file__).resolve().parents[2]
            / "rust"
            / "teevm-core"
            / "src"
            / "mainnet_attestation_key.hex"
        )
        .read_text()
        .strip()
    )
    assert teevm.ATTESTATION_KEY_LEN == 1793
    assert len(teevm.MAINNET_ATTESTATION_KEY) == 1793
    assert teevm.MAINNET_ATTESTATION_KEY == expected_key
    assert len(teevm.PINNED_ATTESTATION_KEY) == 1793


@prove_only
def test_mainnet_teevm_matches_the_client() -> None:
    identity = teevm.identity_ed25519(bytes([5]) * 32)
    client = teevm.TeevmClient.mainnet(identity)
    assert client.teevm() == teevm.MAINNET_TEEVM
    assert not hasattr(teevm.TeevmClient, "attestation_key")
    assert not hasattr(teevm.TeevmClient, "pinned_attestation_keys")


@prove_only
def test_identities_are_distinct_and_pem_parses() -> None:
    ed = teevm.identity_ed25519(bytes([1]) * 32)
    ed_again = teevm.identity_ed25519(bytes([1]) * 32)
    assert ed.principal() == ed_again.principal()
    assert ed.principal() != teevm.identity_ed25519(bytes([2]) * 32).principal()

    secp = teevm.identity_secp256k1(bytes([1]) * 32)
    assert secp.principal() != ed.principal()
    with pytest.raises(teevm.IdentityError):
        teevm.identity_secp256k1(bytes(32))

    from_pem = teevm.identity_from_pem(PEM)
    assert from_pem.principal() != ed.principal()


@prove_only
def test_identity_rejects_wrong_secret_length() -> None:
    with pytest.raises(teevm.ArgumentError):
        teevm.identity_ed25519(b"short")
    with pytest.raises(teevm.ArgumentError):
        teevm.identity_secp256k1(b"short")


def test_ids_require_32_bytes() -> None:
    raw = bytes(range(32))
    assert teevm.Vk.parse(raw).as_bytes() == raw
    assert teevm.Nonce.parse(raw).as_bytes() == raw
    assert teevm.SigningNonce.parse(raw).as_bytes() == raw
    with pytest.raises(teevm.ArgumentError):
        teevm.Vk.parse(b"short")
    with pytest.raises(teevm.ArgumentError):
        teevm.Nonce.parse(b"short")
    with pytest.raises(teevm.ArgumentError):
        teevm.SigningNonce.parse(b"short")


@prove_only
def test_root_key_length_and_mainnet() -> None:
    mainnet = teevm.RootKey.mainnet()
    assert mainnet.as_bytes() == teevm.MAINNET_ROOT_KEY
    assert len(mainnet.as_bytes()) == teevm.ROOT_KEY_LEN
    parsed = teevm.RootKey.from_der(teevm.MAINNET_ROOT_KEY)
    assert parsed.as_bytes() == mainnet.as_bytes()
    with pytest.raises(teevm.ArgumentError):
        teevm.RootKey.from_der(b"short")


@prove_only
def test_immutable_vk_matches_module_hash() -> None:
    wasm = b"\x00asm\x01\x00\x00\x00"
    built = teevm.immutable(wasm)
    assert built.vk().as_bytes() == teevm.module_hash(wasm)
    gzipped = teevm.immutable(wasm, True)
    assert gzipped.vk().as_bytes() == built.vk().as_bytes()


def test_signature_scheme_ids() -> None:
    ids = [scheme.id for scheme in teevm.SignatureScheme.all()]
    assert ids == [
        "ecdsa-secp256k1",
        "schnorr-secp256k1",
        "ed25519",
        "fn-dsa-1024-v0-4-0",
    ]


def test_verify_stdout_rejects_wrong_lengths() -> None:
    assert not teevm.verify_stdout(
        teevm.SignatureScheme.ED25519,
        b"short",
        b"stdout",
        b"short",
    )


@prove_only
def test_prepare_error_is_a_teevm_error() -> None:
    assert issubclass(teevm.PrepareError, teevm.TeevmError)
    error = teevm.PrepareError("module not found", b"key")
    assert isinstance(error, teevm.TeevmError)
    assert error.encryption_key == b"key"
    with pytest.raises(teevm.TeevmError):
        raise error


def test_ids_accept_hex() -> None:
    raw = bytes(range(32))
    hex_id = raw.hex()
    prefixed = "0x" + hex_id

    assert teevm.Vk.parse(hex_id).as_bytes() == raw
    assert teevm.Vk.parse(prefixed).as_bytes() == raw
    assert bytes(teevm.Vk.parse(hex_id)) == raw
    assert teevm.Nonce.parse(hex_id).as_bytes() == raw
    assert teevm.Nonce.parse(prefixed).as_bytes() == raw
    assert teevm.SigningNonce.parse(hex_id).as_bytes() == raw
    assert teevm.SigningNonce.parse(prefixed).as_bytes() == raw

    assert not teevm.verify_public_keys(
        hex_id,
        prefixed,
        {teevm.SignatureScheme.ED25519: bytes(32)},
        bytes(1280),
        canister_id=teevm.MAINNET_TEEVM,
    )


@prove_only
def test_run_rejects_bad_ids_before_the_network() -> None:
    hex_id = bytes(range(32)).hex()
    prefixed = "0x" + hex_id
    client = teevm.TeevmClient.mainnet(teevm.identity_ed25519(bytes([4]) * 32))
    with pytest.raises(teevm.ArgumentError, match="ecdsa-secp256k1"):
        client.run(
            hex_id,
            b"input",
            nonce=prefixed,
            signing_nonce=hex_id,
            schemes=[teevm.SignatureScheme.ECDSA_SECP256K1],
        )

    with pytest.raises(teevm.ArgumentError, match="hex"):
        client.run("zz", b"input")
    with pytest.raises(teevm.ArgumentError, match="hex"):
        client.run(hex_id, b"input", nonce="zz")
    with pytest.raises(teevm.ArgumentError, match="hex"):
        client.run(hex_id, b"input", signing_nonce="zz")


@prove_only
def test_run_rejects_ecdsa_without_expected_stdout() -> None:
    identity = teevm.identity_ed25519(bytes([4]) * 32)
    client = teevm.TeevmClient.mainnet(identity)
    with pytest.raises(teevm.ArgumentError):
        client.run(
            bytes(32),
            b"input",
            schemes=[teevm.SignatureScheme.ECDSA_SECP256K1],
        )


@prove_only
def test_custom_client_rejects_bad_url_and_ids() -> None:
    identity = teevm.identity_ed25519(bytes([3]) * 32)
    root = teevm.RootKey.mainnet()
    custom = getattr(teevm.TeevmClient, "custom", None)
    if custom is None:
        pytest.skip("custom is a test-overrides constructor")
    with pytest.raises(teevm.TransportError):
        custom("not a url", teevm.MAINNET_TEEVM, teevm.MAINNET_LEDGER, root, identity)
    with pytest.raises(teevm.ArgumentError):
        custom(teevm.MAINNET_URL, "not-a-principal", teevm.MAINNET_LEDGER, root, identity)


def test_mainnet_build_rejects_test_vector() -> None:
    if TEST_PIN_ACTIVE:
        pytest.skip("running under test-vector pin")
    assert teevm.PINNED_ATTESTATION_KEY == teevm.MAINNET_ATTESTATION_KEY
    with pytest.raises(teevm.VerificationError):
        teevm.verify_pinned_proof(**_pinned_proof())


@requires_test_pin
def test_verify_pinned_proof_accepts_vector_under_baked_key() -> None:
    proof = _pinned_proof()
    verified = teevm.verify_pinned_proof(**proof)
    assert isinstance(verified, teevm.VerifiedRun)
    assert verified.committed() == proof["committed"]
    assert verified.signatures() == proof["signatures"]
    assert verified.public_keys() == proof["public_keys"]
    assert verified.attestation() == proof["attestation"]

    assert teevm.verify_public_keys(
        proof["vk"],
        proof["signing_nonce"],
        proof["public_keys"],
        proof["attestation"],
        canister_id=proof["canister_id"],
    )
    assert not teevm.verify_public_keys(
        proof["vk"],
        proof["signing_nonce"],
        proof["public_keys"],
        proof["attestation"],
    )


PINNED_TAMPERED = {
    "canister id": {"canister_id": teevm.MAINNET_TEEVM},
    "default mainnet canister": {"canister_id": None},
    "scheme public key": {"public_keys": {ED25519: _flip(_ed25519("public_keys"), 0)}},
    "vk": {"vk": bytes([0x12]) * 32},
    "signing nonce": {"signing_nonce": bytes(32)},
    "attestation": {"attestation": _flip(_vector("attestation"), 10)},
    "no scheme keys": {"public_keys": {}, "signatures": {}},
    "missing signature": {"signatures": {}},
    "extra signature": {
        "signatures": {
            **_scheme_map(VECTOR["signatures"]),
            teevm.SignatureScheme.SCHNORR_SECP256K1: bytes(64),
        }
    },
    "signature": {"signatures": {ED25519: _flip(_ed25519("signatures"), 5)}},
    "stdout": {"committed": _flip(_vector("committed"), 0)},
}


@pytest.mark.parametrize("changes", PINNED_TAMPERED.values(), ids=PINNED_TAMPERED.keys())
def test_verify_pinned_proof_rejects_tampering(changes: dict[str, Any]) -> None:
    with pytest.raises(teevm.VerificationError):
        teevm.verify_pinned_proof(**_pinned_proof(**changes))


def test_verify_pinned_proof_rejects_malformed_arguments() -> None:
    with pytest.raises(teevm.ArgumentError):
        teevm.verify_pinned_proof(**_pinned_proof(canister_id="not-a-principal"))
    with pytest.raises(teevm.ArgumentError):
        teevm.verify_pinned_proof(**_pinned_proof(vk=b"short"))
    with pytest.raises(teevm.ArgumentError):
        teevm.verify_pinned_proof(**_pinned_proof(signing_nonce="zz"))
