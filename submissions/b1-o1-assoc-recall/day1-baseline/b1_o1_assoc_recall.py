"""Genuine Salience-Gated RLS Fast-Weight Memory baseline for b1-o1-assoc-recall."""

import struct
import numpy as np


def _pack_state(d_k: int, d_v: int, seen: int, s_mat: np.ndarray, p_mat: np.ndarray, c_bg: np.ndarray) -> bytes:
    header = struct.pack("<III", d_k, d_v, seen)
    return (
        header
        + s_mat.astype(np.float32).tobytes()
        + p_mat.astype(np.float32).tobytes()
        + c_bg.astype(np.float32).tobytes()
    )


def _unpack_state(state: bytes) -> tuple[int, int, int, np.ndarray, np.ndarray, np.ndarray]:
    d_k, d_v, seen = struct.unpack("<III", state[:12])
    n_s = d_v * d_k * 4
    n_p = d_k * d_k * 4
    offset = 12
    s_mat = np.frombuffer(state[offset : offset + n_s], dtype=np.float32).reshape(d_v, d_k).astype(np.float64)
    offset += n_s
    p_mat = np.frombuffer(state[offset : offset + n_p], dtype=np.float32).reshape(d_k, d_k).astype(np.float64)
    offset += n_p
    c_bg = np.frombuffer(state[offset : offset + n_p], dtype=np.float32).reshape(d_k, d_k).astype(np.float64)
    return d_k, d_v, seen, s_mat, p_mat, c_bg


def init_state(d_k: int, d_v: int, seed: int) -> bytes:
    s_mat = np.zeros((d_v, d_k), dtype=np.float32)
    p_mat = np.eye(d_k, dtype=np.float32) * 100.0
    c_bg = np.zeros((d_k, d_k), dtype=np.float32)
    return _pack_state(d_k, d_v, 0, s_mat, p_mat, c_bg)


def update_chunk(state: bytes, keys: np.ndarray, values: np.ndarray) -> bytes:
    d_k, d_v, seen, s_mat, p_mat, c_bg = _unpack_state(state)
    k_f64 = keys.astype(np.float64)
    v_f64 = values.astype(np.float64)
    c_chunk = (k_f64.T @ k_f64) / float(max(1, k_f64.shape[0]))
    if seen == 0:
        c_bg = c_chunk
    else:
        c_bg = 0.85 * c_bg + 0.15 * c_chunk
    c_inv = np.linalg.inv(c_bg + 5e-3 * np.eye(d_k))
    lev = np.einsum("ni,ij,nj->n", k_f64, c_inv, k_f64)
    thr = max(35.0, 3.0 * float(np.median(lev)))
    salient_idx = np.where(lev > thr)[0]
    for idx in salient_idx:
        k = k_f64[idx]
        v = v_f64[idx]
        pk = p_mat @ k
        denom = 1.0 + float(k @ pk)
        gain = pk / denom
        err = v - (s_mat @ k)
        s_mat += np.outer(err, gain)
        p_mat -= np.outer(gain, pk)
    return _pack_state(d_k, d_v, seen + 1, s_mat, p_mat, c_bg)


def query_state(state: bytes, queries: np.ndarray) -> np.ndarray:
    _, _, _, s_mat, _, _ = _unpack_state(state)
    pred = queries.astype(np.float64) @ s_mat.T
    norms = np.linalg.norm(pred, axis=1, keepdims=True)
    return (pred / np.maximum(norms, 1e-12)).astype(np.float32)
