import hashlib
import json
import os
import select
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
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
        guest = Path(info["guest"]).read_bytes()

        # 1. A wheel built with MAINNET_ATTESTATION_KEY rejects PocketIC's public_keys attestation.
        assert teevm.PINNED_ATTESTATION_KEY == teevm.MAINNET_ATTESTATION_KEY
        mainnet_pinned = teevm.TeevmClient.custom(
            info["url"],
            info["teevm"],
            info["ledger"],
            root,
            identity,
        )
        vk = mainnet_pinned.deploy(guest)
        with pytest.raises(teevm.VerificationError):
            mainnet_pinned.public_keys(
                vk,
                teevm.SigningNonce.parse(bytes([0x51]) * 32),
                [teevm.SignatureScheme.ED25519],
            )

        # 2. Build a separate wheel with PocketIC's setup-verified attestation key baked into
        # PINNED_ATTESTATION_KEY and exercise the live canister in a fresh Python process
        # without mutating the active environment's installed package.
        build_env = {**os.environ, "TEEVM_ATTESTATION_KEY": info["attestation_key"]}
        with tempfile.TemporaryDirectory(prefix="teevm-pocket-wheel-") as tmpdir:
            tmp = Path(tmpdir)
            wheel_dir = tmp / "wheels"
            wheel_dir.mkdir()
            maturin = Path(sys.executable).with_name("maturin")
            maturin_bin = str(maturin) if maturin.is_file() else (shutil.which("maturin") or "maturin")
            subprocess.run(
                [
                    maturin_bin,
                    "build",
                    "--locked",
                    "--features",
                    "test-overrides",
                    "--interpreter",
                    sys.executable,
                    "--out",
                    str(wheel_dir),
                ],
                cwd=str(ROOT),
                env=build_env,
                check=True,
            )
            wheels = list(wheel_dir.glob("teevm-*.whl"))
            assert len(wheels) == 1, f"expected one built wheel, got {wheels}"
            pkg_dir = tmp / "pkg"
            with zipfile.ZipFile(wheels[0]) as zf:
                zf.extractall(pkg_dir)
            child_env = {
                **os.environ,
                "PYTHONPATH": os.pathsep.join(
                    p for p in [str(pkg_dir), os.environ.get("PYTHONPATH", "")] if p
                ),
                "TEEVM_POCKET_INFO": json.dumps(info),
            }
            subprocess.run(
                [sys.executable, str(Path(__file__)), "--exercise-live"],
                env=child_env,
                check=True,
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


def _exercise_live(info: dict[str, str]) -> None:
    expected_key = bytes.fromhex(info["attestation_key"])
    assert teevm.PINNED_ATTESTATION_KEY == expected_key

    identity = teevm.identity_ed25519(bytes.fromhex(info["identity_seed"]))
    root = teevm.RootKey.from_der(bytes.fromhex(info["root_key"]))
    teevm_id = info["teevm"]
    guest = Path(info["guest"]).read_bytes()
    client = teevm.TeevmClient.custom(
        info["url"],
        teevm_id,
        info["ledger"],
        root,
        identity,
    )

    start_balance = client.ledger_balance()
    assert 0 < start_balance < 1_000 * 100_000_000
    prices = client.prices()
    assert prices.deploy_base == 70 * 100_000_000 // 100
    assert prices.prepare == 100_000_000 // 100
    assert prices.public_key == 100_000_000 // 100

    vk = client.deploy(guest)
    assert vk.as_bytes() == teevm.module_hash(guest)
    metadata = client.module_metadata(vk)
    assert metadata.kind == "immutable"

    signing_nonce = teevm.SigningNonce.parse(bytes([0x51]) * 32)
    schemes = teevm.SignatureScheme.all()
    keys = client.public_keys(vk, signing_nonce, schemes)
    assert teevm.verify_public_keys(
        vk,
        signing_nonce,
        keys.keys(),
        keys.attestation(),
        canister_id=teevm_id,
    )
    bad_attestation = bytearray(keys.attestation())
    bad_attestation[6] ^= 1
    assert not teevm.verify_public_keys(
        vk,
        signing_nonce,
        keys.keys(),
        bytes(bad_attestation),
        canister_id=teevm_id,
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
        vk.as_bytes().hex(),
        bytes(32).hex(),
        default_ran.public_keys(),
        default_ran.attestation(),
        canister_id=teevm_id,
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

    pinned = teevm.verify_pinned_proof(
        vk,
        signing_nonce,
        ran.public_keys(),
        ran.attestation(),
        ran.committed(),
        ran.signatures(),
        canister_id=teevm_id,
    )
    assert pinned.committed() == ran.committed()
    tampered_committed = bytearray(ran.committed())
    tampered_committed[0] ^= 1
    with pytest.raises(teevm.VerificationError):
        teevm.verify_pinned_proof(
            vk,
            signing_nonce,
            ran.public_keys(),
            ran.attestation(),
            bytes(tampered_committed),
            ran.signatures(),
            canister_id=teevm_id,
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
    with pytest.raises(teevm.ArgumentError):
        client.run(
            vk,
            plaintext,
            nonce=teevm.Nonce.parse(bytes([0x0b]) * 32),
            signing_nonce=open_signing,
            schemes=[teevm.SignatureScheme.ECDSA_SECP256K1],
        )

    end_balance = client.ledger_balance()
    assert 0 < end_balance < start_balance


if __name__ == "__main__":
    if "--exercise-live" in sys.argv:
        _exercise_live(json.loads(os.environ["TEEVM_POCKET_INFO"]))
