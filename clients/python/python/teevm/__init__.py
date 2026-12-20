"""Python client for teeVM.

This package wraps the native ``teevm-client`` and ``teevm-core`` crates.
Network methods block until the replica replies.

A build without default features (``maturin develop --no-default-features``)
is a pinned offline verifier. It keeps the ids, ``AttestationKey``, the pinned
mainnet attestation key, ``verify_public_keys``, ``verify_stdout``, and
``verify_pinned_proof``, and leaves out IC certificate / BLS / CBOR verification,
``TeevmClient``, identities, and the deploy builders. Enable ``--features ic-cert``
to include ``RootKey``, ``verify_attestation_key``, and ``verify_proof``.
"""

from teevm import _native
from teevm._native import *  # noqa: F403

__all__ = list(_native.__all__)
