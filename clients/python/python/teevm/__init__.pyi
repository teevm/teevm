"""Python client for teeVM.

A build without default features is a pinned offline verifier. It omits
``TeevmClient``, ``Identity``, ``Prices``, ``ModuleMetadata``, ``BuiltDeploy``,
the ``identity_*`` functions, the deploy builders, ``MAINNET_URL``,
``MAINNET_LEDGER``, ``STDOUT_LIMIT``, ``MAX_WASM_BYTES``, and (unless
``ic-cert`` is enabled) ``RootKey``, ``VerifiedAttestationKey``,
``verify_attestation_key``, ``verify_proof``, ``MAINNET_ROOT_KEY``,
``ROOT_KEY_LEN``, and ``CERTIFICATE_MAX_AGE``, plus every exception
except ``TeevmError``, ``ArgumentError``, and ``VerificationError``.
"""

from typing import Iterable, Optional, Sequence

ATTESTATION_KEY_LEN: int
"""Length in bytes of a Falcon-1024 attestation verifying key (1793)."""

CERTIFICATE_MAX_AGE: int
"""Five minutes, in nanoseconds. Default certificate age limit."""

MAX_WASM_BYTES: int
"""Maximum uncompressed Wasm length accepted by the deploy builders."""

MAINNET_ATTESTATION_KEY: bytes
"""Hardcoded mainnet Falcon-1024 attestation verifying key for ``MAINNET_TEEVM``."""

MAINNET_LEDGER: str
"""Mainnet credit-ledger canister id."""

MAINNET_ROOT_KEY: bytes
"""DER-encoded BLS12-381 root public key of Internet Computer mainnet."""

MAINNET_TEEVM: str
"""Mainnet teeVM canister id."""

MAINNET_URL: str
"""Internet Computer mainnet HTTP endpoint used by ``TeevmClient.mainnet``."""

PINNED_ATTESTATION_KEY: bytes
"""Default pinned Falcon-1024 attestation verifying key for this build."""

ROOT_KEY_LEN: int
"""Length in bytes of a DER-encoded IC BLS12-381 root public key."""

STDOUT_LIMIT: int
"""Maximum ``expected_stdout`` length accepted by ``TeevmClient.run`` when it is present."""

class TeevmError(Exception):
    """Failure from a teeVM client call."""

class ArgumentError(TeevmError):
    """Rejected client argument."""

class IdentityError(TeevmError):
    """Failure to build an identity."""

class TransportError(TeevmError):
    """Transport or URL failure."""

class DecodeError(TeevmError):
    """Candid encode or decode failed."""

class CanisterError(TeevmError):
    """teeVM canister returned an error."""

class PrepareError(TeevmError):
    """``prepare`` returned an error.

    ``encryption_key`` is set when the canister included a key.
    """

    encryption_key: Optional[bytes]
    def __init__(self, message: str, encryption_key: Optional[bytes] = None) -> None:
        """Creates a prepare error. ``encryption_key`` is optional."""

class LedgerError(TeevmError):
    """Ledger ``balance_of`` returned an error."""

class SealError(TeevmError):
    """HPKE seal failure."""

class VerificationError(TeevmError):
    """An offline check failed."""

class BalanceRangeError(TeevmError):
    """Ledger balance did not fit in a signed 64-bit integer."""

class Identity:
    """Caller identity used to sign IC HTTP requests."""

    def principal(self) -> str:
        """Principal of this identity, in text form."""

class AttestationKey:
    """Validated 1793-byte Falcon-1024 attestation verifying key of a teeVM canister."""

    @staticmethod
    def mainnet() -> AttestationKey:
        """Hardcoded mainnet Falcon-1024 attestation verifying key."""

    @staticmethod
    def pinned() -> AttestationKey:
        """Default pinned Falcon-1024 attestation verifying key for this build."""

    @staticmethod
    def from_bytes(bytes: bytes) -> AttestationKey:
        """Builds an attestation key from 1793 raw Falcon-1024 verifying key bytes."""

    def as_bytes(self) -> bytes:
        """Raw 1793-byte Falcon-1024 verifying key."""

    def certified_data_hash(self) -> bytes:
        """SHA-256 commitment written to canister ``certified_data``."""

    def __bytes__(self) -> bytes:
        """Raw 1793-byte Falcon-1024 verifying key."""

class RootKey:
    """DER-encoded BLS12-381 root public key of an Internet Computer network."""

    @staticmethod
    def mainnet() -> RootKey:
        """Root key of Internet Computer mainnet."""

    @staticmethod
    def from_der(bytes: bytes) -> RootKey:
        """Builds a root key from 133 DER bytes."""

    def as_bytes(self) -> bytes:
        """DER bytes of this root key."""

class Vk:
    """32-byte module identifier."""

    @staticmethod
    def parse(value: Vk | bytes | str) -> Vk:
        """Parses a VK from 32 bytes or 64 hex characters."""

    def as_bytes(self) -> bytes:
        """VK bytes."""

    def __bytes__(self) -> bytes:
        """VK bytes."""

class Nonce:
    """32-byte prepare nonce. Selects the HPKE input key."""

    @staticmethod
    def parse(value: Nonce | bytes | str) -> Nonce:
        """Parses a prepare nonce from 32 bytes or 64 hex characters."""

    def as_bytes(self) -> bytes:
        """Nonce bytes."""

    def __bytes__(self) -> bytes:
        """Nonce bytes."""

class SigningNonce:
    """32-byte public label mixed into signing-key derivation."""

    @staticmethod
    def parse(value: SigningNonce | bytes | str) -> SigningNonce:
        """Parses a signing nonce from 32 bytes or 64 hex characters."""

    def as_bytes(self) -> bytes:
        """Signing-nonce bytes."""

    def __bytes__(self) -> bytes:
        """Signing-nonce bytes."""

class SignatureScheme:
    """Signature scheme requested from ``public_keys`` and ``run``."""

    ECDSA_SECP256K1: SignatureScheme
    """ECDSA secp256k1 over a 32-byte prehash."""

    SCHNORR_SECP256K1: SignatureScheme
    """BIP-340 Schnorr secp256k1."""

    ED25519: SignatureScheme
    """Pure Ed25519."""

    FN_DSA_1024_V0_4_0: SignatureScheme
    """fn-dsa 0.4.0, degree 1024."""

    @property
    def id(self) -> str:
        """Official scheme string, for example ``ed25519``."""

    @staticmethod
    def all() -> list[SignatureScheme]:
        """Every supported signature scheme."""

class Prices:
    """Paid-method prices in microcents."""

    @property
    def deploy_base(self) -> int:
        """Fixed ``deploy`` charge."""

    @property
    def deploy_per_byte(self) -> int:
        """Extra ``deploy`` charge per Wasm byte."""

    @property
    def prepare(self) -> int:
        """Fixed ``prepare`` charge."""

    @property
    def public_key(self) -> int:
        """Charge for one ``public_keys`` scheme."""

    @property
    def run_base(self) -> int:
        """Fixed ``run`` charge."""

    @property
    def run_instruction_numerator(self) -> int:
        """Numerator of the ``run`` instruction price."""

    @property
    def run_instruction_denominator(self) -> int:
        """Denominator of the ``run`` instruction price."""

class ModuleMetadata:
    """Uncertified ``module_metadata`` result."""

    @property
    def kind(self) -> str:
        """``immutable`` or ``updatable``."""

    @property
    def version(self) -> Optional[int]:
        """Stored version. ``None`` for an immutable module."""

    @property
    def signature_scheme(self) -> Optional[SignatureScheme]:
        """Developer scheme. ``None`` for an immutable module."""

    @property
    def public_key(self) -> Optional[bytes]:
        """Developer verifying key. ``None`` for an immutable module."""

    @property
    def previous_hash(self) -> Optional[bytes]:
        """BLAKE3 of the Wasm this signature replaced. ``None`` on the first stored deploy."""

    @property
    def signature(self) -> Optional[bytes]:
        """Developer signature. ``None`` for an immutable module."""

class BuiltDeploy:
    """A deploy request whose VK, signature, and ``previous_hash`` shape have been checked."""

    def vk(self) -> Vk:
        """VK that this request must produce."""

class VerifiedAttestationKey:
    """Falcon-1024 attestation key after the IC certificate check."""

    def public_key(self) -> bytes:
        """Certified Falcon-1024 verifying key, 1793 bytes."""

    def certificate(self) -> bytes:
        """CBOR IC certificate from the same ``attestation_key`` reply."""

class VerifiedPublicKeys:
    """Scheme public keys after the Falcon attestation check."""

    def keys(self) -> dict[SignatureScheme, bytes]:
        """Attested scheme public keys."""

    def attestation(self) -> bytes:
        """Falcon-1024 attestation bytes from the ``public_keys`` reply."""

class VerifiedRun:
    """Guest stdout whose signatures verified under the attested scheme keys."""

    def committed(self) -> bytes:
        """Guest stdout. Signatures cover these bytes."""

    def signatures(self) -> dict[SignatureScheme, bytes]:
        """Stdout signatures."""

    def public_keys(self) -> dict[SignatureScheme, bytes]:
        """Attested scheme public keys used to check the signatures."""

    def attestation(self) -> bytes:
        """Falcon-1024 attestation of the scheme public keys."""

class TeevmClient:
    """Native teeVM client.

    Methods block until the replica replies. Paid methods need a non-anonymous
    identity with a ledger credit account.
    """

    @staticmethod
    def mainnet(
        identity: Identity,
        *,
        attestation_key: AttestationKey | bytes | None = None,
        attestation_keys: Sequence[AttestationKey | bytes] | None = None,
        use_ic_certificate: bool = False,
    ) -> TeevmClient:
        """Mainnet canister ids, ``https://ic0.app``, the mainnet IC root key, and pinned mainnet attestation key."""

    def caller(self) -> str:
        """Principal of this client's identity."""

    def teevm(self) -> str:
        """teeVM canister id."""

    def ledger(self) -> str:
        """Credit ledger canister id."""

    def root_key(self) -> RootKey:
        """IC root key pinned by this client."""

    def pinned_attestation_keys(self) -> Optional[list[AttestationKey]]:
        """Pinned attestation keys used by this client, or ``None`` in IC-certificate mode."""

    def prices(self) -> Prices:
        """Uncertified ``prices`` query."""

    def ledger_balance(self) -> int:
        """Caller's ledger balance in microcents."""

    def module_metadata(self, vk: Vk | bytes | str) -> ModuleMetadata:
        """Uncertified ``module_metadata`` query."""

    def attestation_key(self) -> VerifiedAttestationKey:
        """Fetches the canister attestation key and checks its IC certificate."""

    def public_keys(
        self,
        vk: Vk | bytes | str,
        signing_nonce: SigningNonce | bytes | str | None = None,
        schemes: Iterable[SignatureScheme] | None = None,
    ) -> VerifiedPublicKeys:
        """Fetches scheme public keys and checks the Falcon attestation.

        ``signing_nonce`` defaults to 32 zero bytes. ``schemes`` defaults to Falcon-1024.
        """

    def prepare(self, vk: Vk | bytes | str, nonce: Nonce | bytes | str) -> bytes:
        """Returns the HPKE encryption key for ``(vk, nonce)``."""

    def deploy(self, wasm: bytes, gzip: bool = False) -> Vk:
        """Deploys ``wasm`` as an immutable module and returns the VK."""

    def deploy_built(self, built: BuiltDeploy) -> Vk:
        """Deploys ``built`` and returns the VK."""

    def run(
        self,
        vk: Vk | bytes | str,
        plaintext: bytes,
        *,
        nonce: Nonce | bytes | str | None = None,
        signing_nonce: SigningNonce | bytes | str | None = None,
        schemes: Iterable[SignatureScheme] | None = None,
        expected_stdout: Optional[bytes] = None,
    ) -> VerifiedRun:
        """Seals ``plaintext``, runs the guest, and verifies stdout.

        ``nonce`` defaults to a fresh prepare nonce. ``signing_nonce`` defaults
        to 32 zero bytes. ``schemes`` defaults to Falcon-1024. ECDSA requires
        ``expected_stdout``.
        """

def identity_from_pem(pem: bytes) -> Identity:
    """PKCS#8 PEM for Ed25519 or secp256k1. ``icp identity new`` writes secp256k1."""

def identity_ed25519(secret: bytes) -> Identity:
    """Ed25519 seed, RFC 8032. The seed must be 32 bytes."""

def identity_secp256k1(secret: bytes) -> Identity:
    """secp256k1 identity from a 32-byte secret."""

def immutable(wasm: bytes, gzip: bool = False) -> BuiltDeploy:
    """Immutable deploy. ``gzip`` wraps the Wasm. The VK is BLAKE3 of the uncompressed bytes."""

def updatable_first(
    wasm: bytes,
    version: int,
    scheme: SignatureScheme,
    public_key: bytes,
    signature: bytes,
    gzip: bool = False,
) -> BuiltDeploy:
    """First developer-signed deploy. ``previous_hash`` is absent. ``version`` is at least 1."""

def updatable_replace(
    wasm: bytes,
    version: int,
    scheme: SignatureScheme,
    public_key: bytes,
    signature: bytes,
    previous_hash: bytes,
    gzip: bool = False,
) -> BuiltDeploy:
    """Replacement. ``previous_hash`` is BLAKE3 of the Wasm stored at this VK."""

def module_hash(wasm: bytes) -> bytes:
    """BLAKE3 of the raw Wasm bytes. Immutable VKs use this digest."""

def updatable_vk(scheme: SignatureScheme, public_key: bytes) -> bytes:
    """``BLAKE3(scheme_id || public_key)``. Updatable VKs use this digest."""

def signed_message(
    version: int,
    new_hash: bytes,
    previous_hash: Optional[bytes] = None,
) -> bytes:
    """Message a developer signs for an updatable deploy."""

def verify_attestation_key(
    public_key: bytes,
    certificate: bytes,
    canister_id: str,
    root_key: RootKey,
    now_ns: int,
    max_age_ns: int = CERTIFICATE_MAX_AGE,
) -> VerifiedAttestationKey:
    """Checks an ``attestation_key`` reply against the IC root key."""

def verify_public_keys(
    attestation_key: AttestationKey | bytes | None,
    vk: Vk | bytes | str,
    signing_nonce: SigningNonce | bytes | str,
    canister_id: Optional[str],
    keys: dict[SignatureScheme, bytes],
    attestation: bytes,
    *,
    attestation_keys: Sequence[AttestationKey | bytes] | None = None,
) -> bool:
    """Verifies a ``public_keys`` attestation under one or more canister attestation keys."""

def verify_stdout(
    scheme: SignatureScheme,
    public_key: bytes,
    message: bytes,
    signature: bytes,
) -> bool:
    """Verifies a stdout signature. The message is the raw stdout."""

def verify_pinned_proof(
    vk: Vk | bytes | str,
    signing_nonce: SigningNonce | bytes | str,
    public_keys: dict[SignatureScheme, bytes],
    attestation: bytes,
    committed: bytes,
    signatures: dict[SignatureScheme, bytes],
    *,
    canister_id: Optional[str] = None,
    attestation_key: AttestationKey | bytes | None = None,
    attestation_keys: Sequence[AttestationKey | bytes] | None = None,
) -> VerifiedRun:
    """Checks a whole run offline under pinned attestation key(s): attestation, then every stdout signature.

    Needs no IC certificate, IC root key, or wall clock. ``canister_id`` defaults to
    ``MAINNET_TEEVM``. ``attestation_key`` / ``attestation_keys`` default to
    ``PINNED_ATTESTATION_KEY``.
    """

def verify_proof(
    attestation_key: bytes,
    certificate: bytes,
    canister_id: str,
    now_ns: int,
    vk: Vk | bytes | str,
    signing_nonce: SigningNonce | bytes | str,
    public_keys: dict[SignatureScheme, bytes],
    attestation: bytes,
    committed: bytes,
    signatures: dict[SignatureScheme, bytes],
    *,
    root_key: Optional[RootKey] = None,
    max_age_ns: int = CERTIFICATE_MAX_AGE,
) -> VerifiedRun:
    """Checks a whole run offline: certificate, attestation, then every stdout signature.

    ``root_key`` defaults to the mainnet IC root key. Every scheme in
    ``public_keys`` needs a valid signature in ``signatures``, and
    ``signatures`` must hold no other scheme. Raises ``VerificationError``
    at the first check that fails.
    """
