"""Python client for teeVM.

This package wraps the native ``teevm-client`` and ``teevm-core`` crates.
Network methods block until the replica replies.

A build without default features (``maturin develop --no-default-features``)
is a pinned offline verifier. It keeps the ids, the build-time
``PINNED_ATTESTATION_KEY``, ``verify_public_keys``, ``verify_stdout``, and
``verify_pinned_proof``, and leaves out IC certificate / BLS / CBOR verification,
``TeevmClient``, identities, and the deploy builders.
"""

from teevm import _native
from teevm._native import *  # noqa: F403

__all__ = list(_native.__all__)
