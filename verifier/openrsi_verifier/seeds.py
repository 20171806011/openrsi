"""Deterministic public & HMAC/procedural anti-cheat seed derivation."""

from __future__ import annotations

import hashlib
import hmac
import os

import numpy as np


def public_seed(task_id: str) -> bytes:
    """Return canonical public calibration seed for a given task_id."""
    return hashlib.sha256(f"openrsi:v1:public:{task_id}".encode("utf-8")).digest()


def derive_seeds(
    task_id: str,
    code_sha256: str,
    hmac_secret: str | None = None,
    run_nonce: bytes | None = None,
) -> tuple[bytes, bytes, str]:
    """Derive (public_seed, anti_cheat_seed, seed_commitment).

    When ``hmac_secret`` is provided, uses HMAC-SHA256(hmac_secret, task_id:code_sha256).
    Otherwise uses a per-run ``run_nonce`` (or fresh ``os.urandom(32)``) generated on
    the host outside the untrusted sandbox.
    """
    pub = public_seed(task_id)
    if hmac_secret is not None and hmac_secret != "":
        key = hmac_secret.encode("utf-8")
    else:
        key = run_nonce if run_nonce is not None else os.urandom(32)
    anti_cheat = hmac.new(
        key,
        f"{task_id}:{code_sha256}".encode("utf-8"),
        hashlib.sha256,
    ).digest()
    commitment = hashlib.sha256(pub + anti_cheat).hexdigest()
    return pub, anti_cheat, commitment


def seed_to_rng(seed_bytes: bytes) -> np.random.Generator:
    """Convert 32-byte digest into a deterministic NumPy PCG64 Generator."""
    return np.random.default_rng(int.from_bytes(seed_bytes[:16], "big"))


def seed_to_int(seed_bytes: bytes) -> int:
    """Convert seed digest to an unsigned 32-bit integer seed."""
    return int.from_bytes(seed_bytes[:4], "big")
