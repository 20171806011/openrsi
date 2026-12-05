"""Genuine Quest 4-bit bounding-box baseline for b1-sparse-routing."""

import struct
import numpy as np


def build_index(blocks: np.ndarray) -> bytes:
    n_blocks, _, d = blocks.shape
    mn = blocks.min(axis=1).astype(np.float32)
    mx = blocks.max(axis=1).astype(np.float32)
    offset = mn.min(axis=1)
    scale = np.maximum((mx.max(axis=1) - offset) / 15.0, 1e-6)
    offset_f16 = offset.astype(np.float16)
    scale_f16 = scale.astype(np.float16)
    off = offset_f16.astype(np.float32)[:, None]
    sc = np.maximum(scale_f16.astype(np.float32)[:, None], 1e-6)
    q_mn = np.clip(np.floor((mn - off) / sc), 0, 15).astype(np.uint8)
    q_mx = np.clip(np.ceil((mx - off) / sc), 0, 15).astype(np.uint8)
    packed = ((q_mn << 4) | q_mx).astype(np.uint8)
    header = struct.pack("<III", n_blocks, d, 0)
    return header + offset_f16.tobytes() + scale_f16.tobytes() + packed.tobytes()


def select_blocks(index: bytes, query: np.ndarray, k_budget: int) -> list[int]:
    n_blocks, d, _ = struct.unpack("<III", index[:12])
    pos = 12
    n_f16 = n_blocks * 2
    offset = np.frombuffer(index[pos : pos + n_f16], dtype=np.float16).astype(np.float32)[:, None]
    pos += n_f16
    scale = np.frombuffer(index[pos : pos + n_f16], dtype=np.float16).astype(np.float32)[:, None]
    pos += n_f16
    packed = np.frombuffer(index[pos : pos + n_blocks * d], dtype=np.uint8).reshape(n_blocks, d)
    mn_hat = offset + ((packed >> 4) & 0x0F).astype(np.float32) * scale
    mx_hat = offset + (packed & 0x0F).astype(np.float32) * scale
    q = query.astype(np.float32)[None, :]
    scores = np.sum(np.maximum(mn_hat * q, mx_hat * q), axis=1)
    top_idx = np.argsort(scores)[-k_budget:][::-1]
    return [int(x) for x in top_idx.tolist()]
