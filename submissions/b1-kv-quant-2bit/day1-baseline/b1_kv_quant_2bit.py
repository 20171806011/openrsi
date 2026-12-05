"""Genuine WHT + 2-bit Lloyd-Max baseline for b1-kv-quant-2bit."""

import math
import struct
import numpy as np

_THRESHOLDS = np.array([-0.9815988, 0.0, 0.9815988], dtype=np.float64)
_CENTROIDS = np.array([-1.5104176, -0.4527800, 0.4527800, 1.5104176], dtype=np.float64)


def _fwht_rows(x: np.ndarray) -> np.ndarray:
    """Orthonormal Walsh-Hadamard transform along last axis (power-of-2 d)."""
    out = x.astype(np.float64, copy=True)
    n, d = out.shape
    h = 1
    while h < d:
        reshaped = out.reshape(n, d // (2 * h), 2, h)
        a = reshaped[:, :, 0, :].copy()
        b = reshaped[:, :, 1, :].copy()
        reshaped[:, :, 0, :] = a + b
        reshaped[:, :, 1, :] = a - b
        h *= 2
    out *= 1.0 / math.sqrt(d)
    return out


def compress_keys(keys: np.ndarray) -> bytes:
    n_keys, d = keys.shape
    k_rot = _fwht_rows(keys)
    sigma = float(np.sqrt(np.mean(k_rot * k_rot)))
    if sigma < 1e-12:
        sigma = 1e-12
    z = k_rot / sigma
    codes = np.digitize(z, _THRESHOLDS).astype(np.uint8)
    codes_flat = codes.reshape(-1, 4)
    packed = (
        (codes_flat[:, 0] << 6)
        | (codes_flat[:, 1] << 4)
        | (codes_flat[:, 2] << 2)
        | codes_flat[:, 3]
    ).astype(np.uint8)
    header = struct.pack("<IIf", n_keys, d, sigma)
    return header + packed.tobytes()


def estimate_scores(payload: bytes, queries: np.ndarray) -> np.ndarray:
    n_keys, d, sigma = struct.unpack("<IIf", payload[:12])
    packed = np.frombuffer(payload[12:], dtype=np.uint8)
    c0 = (packed >> 6) & 3
    c1 = (packed >> 4) & 3
    c2 = (packed >> 2) & 3
    c3 = packed & 3
    codes = np.stack([c0, c1, c2, c3], axis=1).reshape(n_keys, d)
    k_rot_hat = _CENTROIDS[codes] * sigma
    q_rot = _fwht_rows(queries)
    return ((q_rot @ k_rot_hat.T) / math.sqrt(d)).astype(np.float32)
