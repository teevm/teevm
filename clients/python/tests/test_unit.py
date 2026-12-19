import pytest

import teevm

PEM = b"""-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIMjE/+EsQZBcWJL1P3h+q7VFdimC7UNK38OvJb4RgdLD
-----END PRIVATE KEY-----
"""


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


def test_root_key_length_and_mainnet() -> None:
    mainnet = teevm.RootKey.mainnet()
    assert mainnet.as_bytes() == teevm.MAINNET_ROOT_KEY
    assert len(mainnet.as_bytes()) == teevm.ROOT_KEY_LEN
    parsed = teevm.RootKey.from_der(teevm.MAINNET_ROOT_KEY)
    assert parsed.as_bytes() == mainnet.as_bytes()
    with pytest.raises(teevm.ArgumentError):
        teevm.RootKey.from_der(b"short")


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
        bytes(1793),
        hex_id,
        prefixed,
        teevm.MAINNET_TEEVM,
        {teevm.SignatureScheme.ED25519: bytes(32)},
        bytes(1280),
    )

    identity = teevm.identity_ed25519(bytes([4]) * 32)
    client = teevm.TeevmClient.mainnet(identity)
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


def test_run_rejects_ecdsa_without_expected_stdout() -> None:
    identity = teevm.identity_ed25519(bytes([4]) * 32)
    client = teevm.TeevmClient.mainnet(identity)
    with pytest.raises(teevm.ArgumentError):
        client.run(
            bytes(32),
            b"input",
            schemes=[teevm.SignatureScheme.ECDSA_SECP256K1],
        )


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
