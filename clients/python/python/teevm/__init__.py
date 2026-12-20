"""Python client for teeVM.

This package wraps the native ``teevm-client`` and ``teevm-core`` crates.
Network methods block until the replica replies.

A build without default features (``maturin develop --no-default-features``)
is an offline verifier. It keeps the ids, ``RootKey``, the ``verify_*``
functions, and ``verify_proof``, and leaves out ``TeevmClient``, identities,
and the deploy builders.
"""

from teevm import _native
from teevm._native import *  # noqa: F403

__all__ = list(_native.__all__)
