import hashlib
import json
import os
import select
import subprocess
import time
from pathlib import Path

import pytest

import teevm

if not hasattr(teevm, "TeevmClient"):
    pytest.skip("needs the default prove feature", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[1]
HARNESS = Path(
    os.environ.get(
        "TEEVM_PYTHON_POCKET",
        ROOT / "target" / "debug" / "teevm-python-pocket",
    )
)


def test_pocketic_deploys_runs_verifies_and_rejects_tampering() -> None:
    proc = subprocess.Popen(
        [str(HARNESS)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        info = _read_fixture(proc)
        identity = teevm.identity_ed25519(bytes.fromhex(info["identity_seed"]))
        root = teevm.RootKey.from_der(bytes.fromhex(info["root_key"]))
        attestation_key = bytes.fromhex(info["attestation_key"])
        attestation_cert = bytes.fromhex(info["attestation_certificate"])
        attestation_time_ns = int(info["attestation_time_ns"])
        client = teevm.TeevmClient.custom(
            info["url"],
            info["teevm"],
            info["ledger"],
            root,
            attestation_key,
            identity,
        )
        wrong_pin_client = teevm.TeevmClient.custom(
            info["url"],
            info["teevm"],
            info["ledger"],
            root,
            teevm.MAINNET_ATTESTATION_KEY,
            identity,
        )
        guest = Path(info["guest"]).read_bytes()
        _exercise(
            client,
            wrong_pin_client,
            guest,
            info["teevm"],
            root,
            attestation_key,
            attestation_cert,
            attestation_time_ns,
        )
    finally:
        if proc.stdin is not None:
            proc.stdin.close()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def _read_fixture(proc: subprocess.Popen[str]) -> dict[str, str]:
    assert proc.stdout is not None
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        ready, _, _ = select.select([proc.stdout], [], [], max(remaining, 0))
        if not ready:
            break
        line = proc.stdout.readline()
        if not line:
            stderr = proc.stderr.read() if proc.stderr is not None else ""
            raise AssertionError(f"pocket fixture produced no JSON: {stderr}")
        if line.startswith("{"):
            return json.loads(line)
    proc.kill()
    stderr = proc.stderr.read() if proc.stderr is not None else ""
    raise AssertionError(f"pocket fixture startup timed out: {stderr}")


def _exercise(
    client: teevm.TeevmClient,
    wrong_pin_client: teevm.TeevmClient,
    guest: bytes,
    teevm_id: str,
    root: teevm.RootKey,
    attestation_key: bytes,
    attestation_cert: bytes,
    attestation_time_ns: int,
) -> None:
    assert client.ledger_balance() == 1_000 * 100_000_000
    prices = client.prices()
    assert prices.deploy_base == 70 * 100_000_000 // 100
    assert prices.prepare == 100_000_000 // 100
    assert prices.public_key == 100_000_000 // 100

    vk = client.deploy(guest)
    assert vk.as_bytes() == teevm.module_hash(guest)
    metadata = client.module_metadata(vk)
    assert metadata.kind == "immutable"

    # Offline certificate check against the attestation key+certificate verified during setup.
    assert len(attestation_key) == 1793
    verified = teevm.verify_attestation_key(
        attestation_key,
        attestation_cert,
        teevm_id,
        root,
        attestation_time_ns,
    )
    assert verified.public_key() == attestation_key

    tampered_key = bytearray(attestation_key)
    tampered_key[10] ^= 1
    try:
        teevm.verify_attestation_key(
            bytes(tampered_key),
            attestation_cert,
            teevm_id,
            root,
            attestation_time_ns,
        )
        raise AssertionError("tampered attestation key verified")
    except teevm.VerificationError:
        pass

    signing_nonce = teevm.SigningNonce.parse(bytes([0x51]) * 32)
    schemes = teevm.SignatureScheme.all()
    keys = client.public_keys(vk, signing_nonce, schemes)
    with pytest.raises(teevm.VerificationError):
        wrong_pin_client.public_keys(vk, signing_nonce, schemes)

    assert teevm.verify_public_keys(
        attestation_key,
        vk,
        signing_nonce,
        teevm_id,
        keys.keys(),
        keys.attestation(),
    )
    bad_attestation = bytearray(keys.attestation())
    bad_attestation[6] ^= 1
    assert not teevm.verify_public_keys(
        attestation_key,
        vk,
        signing_nonce,
        teevm_id,
        keys.keys(),
        bytes(bad_attestation),
    )

    nonce = teevm.Nonce.parse(bytes([0x09]) * 32)
    encryption_key = client.prepare(vk, nonce)
    assert len(encryption_key) == 1665

    plaintext = b"hello teevm"
    expected = hashlib.sha256(plaintext).digest()
    default_ran = client.run(vk.as_bytes().hex(), plaintext)
    assert default_ran.committed() == expected
    assert set(default_ran.signatures().keys()) == {teevm.SignatureScheme.FN_DSA_1024_V0_4_0}
    assert teevm.verify_public_keys(
        attestation_key,
        vk.as_bytes().hex(),
        bytes(32).hex(),
        teevm_id,
        default_ran.public_keys(),
        default_ran.attestation(),
    )

    ran = client.run(
        vk,
        plaintext,
        nonce=nonce,
        signing_nonce=signing_nonce,
        schemes=schemes,
        expected_stdout=expected,
    )
    assert ran.committed() == expected
    for scheme in schemes:
        signature = ran.signatures()[scheme]
        public_key = ran.public_keys()[scheme]
        assert teevm.verify_stdout(scheme, public_key, ran.committed(), signature)
        flipped = bytearray(signature)
        flipped[0] ^= 1
        assert not teevm.verify_stdout(scheme, public_key, ran.committed(), bytes(flipped))

    _exercise_verify_proof(
        attestation_key,
        attestation_cert,
        attestation_time_ns,
        vk,
        signing_nonce,
        ran,
        teevm_id,
        root,
    )

    open_nonce = teevm.Nonce.parse(bytes([0x0a]) * 32)
    open_signing = teevm.SigningNonce.parse(bytes([0x52]) * 32)
    opened = client.run(
        vk,
        plaintext,
        nonce=open_nonce,
        signing_nonce=open_signing,
        schemes=[teevm.SignatureScheme.ED25519],
    )
    assert opened.committed() == expected
    assert teevm.verify_stdout(
        teevm.SignatureScheme.ED25519,
        opened.public_keys()[teevm.SignatureScheme.ED25519],
        opened.committed(),
        opened.signatures()[teevm.SignatureScheme.ED25519],
    )
    assert teevm.verify_public_keys(
        attestation_key,
        vk,
        open_signing,
        teevm_id,
        opened.public_keys(),
        opened.attestation(),
    )
    try:
        client.run(
            vk,
            plaintext,
            nonce=teevm.Nonce.parse(bytes([0x0b]) * 32),
            signing_nonce=open_signing,
            schemes=[teevm.SignatureScheme.ECDSA_SECP256K1],
        )
        raise AssertionError("ECDSA run accepted a missing expected_stdout")
    except teevm.ArgumentError:
        pass

    balance = client.ledger_balance()
    assert 0 < balance < 1_000 * 100_000_000


def _exercise_verify_proof(
    attestation_key: bytes,
    attestation_cert: bytes,
    attestation_time_ns: int,
    vk: teevm.Vk,
    signing_nonce: teevm.SigningNonce,
    ran: teevm.VerifiedRun,
    teevm_id: str,
    root: teevm.RootKey,
) -> None:
    proof = {
        "attestation_key": attestation_key,
        "certificate": attestation_cert,
        "canister_id": teevm_id,
        "now_ns": attestation_time_ns,
        "vk": vk,
        "signing_nonce": signing_nonce,
        "public_keys": ran.public_keys(),
        "attestation": ran.attestation(),
        "committed": ran.committed(),
        "signatures": ran.signatures(),
        "root_key": root,
    }
    verified = teevm.verify_proof(**proof)
    assert verified.committed() == ran.committed()
    assert verified.signatures() == ran.signatures()
    assert verified.public_keys() == ran.public_keys()
    assert verified.attestation() == ran.attestation()

    pinned = teevm.verify_pinned_proof(
        vk,
        signing_nonce,
        ran.public_keys(),
        ran.attestation(),
        ran.committed(),
        ran.signatures(),
        canister_id=teevm_id,
        attestation_key=attestation_key,
    )
    assert pinned.committed() == ran.committed()

    falcon = teevm.SignatureScheme.FN_DSA_1024_V0_4_0
    tampered = {
        "certificate": _flip(attestation_cert, -1),
        "attestation": _flip(ran.attestation(), 6),
        "signatures": {**ran.signatures(), falcon: _flip(ran.signatures()[falcon], 0)},
        "committed": _flip(ran.committed(), 0),
    }
    for field, value in tampered.items():
        try:
            teevm.verify_proof(**{**proof, field: value})
        except teevm.VerificationError:
            continue
        raise AssertionError(f"verify_proof accepted a tampered {field}")


def _flip(data: bytes, index: int) -> bytes:
    flipped = bytearray(data)
    flipped[index] ^= 1
    return bytes(flipped)
