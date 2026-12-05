"""Calibrated opaque-box Day-1 reference payloads and test data for OpenRSI E2E tests.

Zero imports from openrsi_verifier / openrsi_backend / openrsi_byoa.
All mathematical payloads (exact Fraction S^3 polytope, exact AlphaTensor integer
factorizations for <3,3,3>, <3,4,5>, <4,4,4>, Walsh-Hadamard 2-bit quantizer,
DeltaNet O(1) recall, Quest 4-bit bounding box, L-BFGS, etc.) are self-contained.
"""

from __future__ import annotations

import json
import re
from fractions import Fraction
from itertools import permutations, product
from typing import Any

# ---------------------------------------------------------------------------
# Task 1: b1-kv-quant-2bit (track_b_python, split-proc)
# ---------------------------------------------------------------------------

CODE_B1_KV_QUANT_2BIT_PASS = '''
import struct
import numpy as np


def _fwht(x: np.ndarray) -> np.ndarray:
    d = x.shape[-1]
    h = np.asarray(x, dtype=np.float32).copy()
    step = 1
    while step < d:
        h = h.reshape(*x.shape[:-1], -1, 2, step)
        a = h[..., 0, :]
        b = h[..., 1, :]
        h = np.concatenate([a + b, a - b], axis=-1)
        step *= 2
    return h.reshape(x.shape) / np.float32(np.sqrt(d))


def compress_keys(keys: np.ndarray) -> bytes:
    arr = np.asarray(keys, dtype=np.float32)
    n_keys, d = arr.shape
    rot = _fwht(arr)
    sigma = float(np.sqrt(np.mean(rot ** 2)) + 1e-8)
    bounds = np.array([-0.9816, 0.0, 0.9816], dtype=np.float32) * sigma
    codes = np.digitize(rot.ravel(), bounds).astype(np.uint8)
    pad = (-codes.size) % 4
    if pad:
        codes = np.concatenate([codes, np.zeros(pad, dtype=np.uint8)])
    c4 = codes.reshape(-1, 4)
    packed = (c4[:, 0] | (c4[:, 1] << 2) | (c4[:, 2] << 4) | (c4[:, 3] << 6)).tobytes()
    return struct.pack("<IIf", n_keys, d, sigma) + packed


def estimate_scores(payload: bytes, queries: np.ndarray) -> np.ndarray:
    n_keys, d, sigma = struct.unpack("<IIf", payload[:12])
    raw = np.frombuffer(payload[12:], dtype=np.uint8)
    codes = np.stack([raw & 3, (raw >> 2) & 3, (raw >> 4) & 3, (raw >> 6) & 3], axis=1).ravel()[: n_keys * d]
    levels = np.array([-1.5104, -0.4528, 0.4528, 1.5104], dtype=np.float32) * sigma
    k_rot = levels[codes].reshape(n_keys, d)
    q_rot = _fwht(np.asarray(queries, dtype=np.float32))
    return (q_rot @ k_rot.T) / np.float32(np.sqrt(d))
'''.lstrip()

CODE_B1_KV_QUANT_EXACT_BOUNDARY = CODE_B1_KV_QUANT_2BIT_PASS.replace(
    'return struct.pack("<IIf", n_keys, d, sigma) + packed',
    'out = struct.pack("<IIf", n_keys, d, sigma) + packed\n'
    '    limit = (2 * n_keys * d) // 8 + 256\n'
    '    return out + b"\\x00" * max(0, limit - len(out))',
)

CODE_B1_KV_QUANT_OVER_1_BYTE = CODE_B1_KV_QUANT_2BIT_PASS.replace(
    'return struct.pack("<IIf", n_keys, d, sigma) + packed',
    'out = struct.pack("<IIf", n_keys, d, sigma) + packed\n'
    '    limit = (2 * n_keys * d) // 8 + 256\n'
    '    return out + b"\\x00" * (limit - len(out) + 1)',
)

CODE_B1_KV_QUANT_UNROTATED_FAIL = '''
import struct
import numpy as np


def compress_keys(keys: np.ndarray) -> bytes:
    arr = np.asarray(keys, dtype=np.float32)
    n_keys, d = arr.shape
    lo = float(arr.min())
    hi = float(arr.max())
    scale = max((hi - lo) / 3.0, 1e-8)
    codes = np.clip(np.round((arr.ravel() - lo) / scale), 0, 3).astype(np.uint8)
    pad = (-codes.size) % 4
    if pad:
        codes = np.concatenate([codes, np.zeros(pad, dtype=np.uint8)])
    c4 = codes.reshape(-1, 4)
    packed = (c4[:, 0] | (c4[:, 1] << 2) | (c4[:, 2] << 4) | (c4[:, 3] << 6)).tobytes()
    return struct.pack("<IIff", n_keys, d, lo, scale) + packed


def estimate_scores(payload: bytes, queries: np.ndarray) -> np.ndarray:
    n_keys, d, lo, scale = struct.unpack("<IIff", payload[:16])
    raw = np.frombuffer(payload[16:], dtype=np.uint8)
    codes = np.stack([raw & 3, (raw >> 2) & 3, (raw >> 4) & 3, (raw >> 6) & 3], axis=1).ravel()[: n_keys * d]
    k_hat = (codes.astype(np.float32) * scale + lo).reshape(n_keys, d)
    return (np.asarray(queries, dtype=np.float32) @ k_hat.T) / np.float32(np.sqrt(d))
'''.lstrip()

# ---------------------------------------------------------------------------
# Task 2: b1-o1-assoc-recall (track_b_python, checkpoint split-proc <= 65,536 B)
# ---------------------------------------------------------------------------

CODE_B1_O1_ASSOC_RECALL_PASS = '''
import struct
import numpy as np


def init_state(d_k: int, d_v: int, seed: int = 0) -> bytes:
    s_mat = np.zeros((d_v, d_k), dtype=np.float32)
    p_mat = np.eye(d_k, dtype=np.float32) * 100.0
    c_bg = np.zeros((d_k, d_k), dtype=np.float32)
    return struct.pack("<III", d_k, d_v, 0) + s_mat.tobytes() + p_mat.tobytes() + c_bg.tobytes()


def update_chunk(state: bytes, K: np.ndarray, V: np.ndarray) -> bytes:
    d_k, d_v, seen = struct.unpack("<III", state[:12])
    s_bytes = d_v * d_k * 4
    c_bytes = d_k * d_k * 4
    off = 12
    s_mat = np.frombuffer(state[off : off + s_bytes], dtype=np.float32).reshape(d_v, d_k).astype(np.float64).copy()
    off += s_bytes
    p_mat = np.frombuffer(state[off : off + c_bytes], dtype=np.float32).reshape(d_k, d_k).astype(np.float64).copy()
    off += c_bytes
    c_bg = np.frombuffer(state[off : off + c_bytes], dtype=np.float32).reshape(d_k, d_k).astype(np.float64).copy()
    k_f64 = np.asarray(K, dtype=np.float64)
    v_f64 = np.asarray(V, dtype=np.float64)
    c_chunk = (k_f64.T @ k_f64) / float(max(1, k_f64.shape[0]))
    c_bg = c_chunk if seen == 0 else (0.85 * c_bg + 0.15 * c_chunk)
    c_inv = np.linalg.inv(c_bg + 5e-3 * np.eye(d_k))
    lev = np.einsum("ni,ij,nj->n", k_f64, c_inv, k_f64)
    thr = max(35.0, 3.0 * float(np.median(lev)))
    for idx in np.where(lev > thr)[0]:
        k = k_f64[idx]
        v = v_f64[idx]
        pk = p_mat @ k
        gain = pk / (1.0 + float(k @ pk))
        err = v - (s_mat @ k)
        s_mat += np.outer(err, gain)
        p_mat -= np.outer(gain, pk)
    return (
        struct.pack("<III", d_k, d_v, seen + 1)
        + s_mat.astype(np.float32).tobytes()
        + p_mat.astype(np.float32).tobytes()
        + c_bg.astype(np.float32).tobytes()
    )


def query_state(state: bytes, Q: np.ndarray) -> np.ndarray:
    d_k, d_v, _ = struct.unpack("<III", state[:12])
    s_bytes = d_v * d_k * 4
    s_mat = np.frombuffer(state[12 : 12 + s_bytes], dtype=np.float32).reshape(d_v, d_k).astype(np.float64)
    pred = np.asarray(Q, dtype=np.float64) @ s_mat.T
    norms = np.linalg.norm(pred, axis=1, keepdims=True)
    return (pred / np.maximum(norms, 1e-12)).astype(np.float32)
'''.lstrip()

CODE_B1_O1_ASSOC_RECALL_INIT_OVER = '''
import numpy as np

def init_state(d_k: int, d_v: int, seed: int = 0) -> bytes:
    return b"\\x00" * 65537

def update_chunk(state: bytes, K: np.ndarray, V: np.ndarray) -> bytes:
    return state

def query_state(state: bytes, Q: np.ndarray) -> np.ndarray:
    return np.zeros((len(Q), len(Q[0])), dtype=np.float32)
'''.lstrip()

CODE_B1_O1_ASSOC_RECALL_LATE_CHUNK_OVER = '''
import struct
import numpy as np

def init_state(d_k: int, d_v: int, seed: int = 0) -> bytes:
    return struct.pack("<III", d_k, d_v, 0)

def update_chunk(state: bytes, K: np.ndarray, V: np.ndarray) -> bytes:
    d_k, d_v, step = struct.unpack("<III", state[:12])
    step += 1
    if step >= 4:
        return b"\\x00" * 65537
    return struct.pack("<III", d_k, d_v, step)

def query_state(state: bytes, Q: np.ndarray) -> np.ndarray:
    return np.zeros((len(Q), 64), dtype=np.float32)
'''.lstrip()

CODE_B1_O1_ASSOC_RECALL_NAIVE_HEBBIAN = '''
import struct
import numpy as np

def init_state(d_k: int, d_v: int, seed: int = 0) -> bytes:
    mat = np.zeros((d_k, d_v), dtype=np.float32)
    return struct.pack("<II", d_k, d_v) + mat.tobytes()

def update_chunk(state: bytes, K: np.ndarray, V: np.ndarray) -> bytes:
    d_k, d_v = struct.unpack("<II", state[:8])
    mat = np.frombuffer(state[8:], dtype=np.float32).reshape(d_k, d_v).copy()
    mat += np.asarray(K, dtype=np.float32).T @ np.asarray(V, dtype=np.float32)
    return struct.pack("<II", d_k, d_v) + mat.tobytes()

def query_state(state: bytes, Q: np.ndarray) -> np.ndarray:
    d_k, d_v = struct.unpack("<II", state[:8])
    mat = np.frombuffer(state[8:], dtype=np.float32).reshape(d_k, d_v)
    return np.asarray(Q, dtype=np.float32) @ mat
'''.lstrip()

# ---------------------------------------------------------------------------
# Task 3: b1-sparse-routing (track_b_python, Quest 4-bit bounding box)
# ---------------------------------------------------------------------------

CODE_B1_SPARSE_ROUTING_PASS = '''
import struct
import numpy as np


def build_index(blocks: np.ndarray) -> bytes:
    arr = np.asarray(blocks, dtype=np.float32)
    n_blocks, _blk_len, d = arr.shape
    bmin = arr.min(axis=1)
    bmax = arr.max(axis=1)
    lo = bmin.min(axis=1, keepdims=True)
    hi = bmax.max(axis=1, keepdims=True)
    scale = np.maximum((hi - lo) / 15.0, 1e-8)
    qmin = np.clip(np.round((bmin - lo) / scale), 0, 15).astype(np.uint8)
    qmax = np.clip(np.round((bmax - lo) / scale), 0, 15).astype(np.uint8)
    packed = (qmin | (qmax << 4)).tobytes()
    meta = np.stack([lo.ravel(), hi.ravel()], axis=1).astype(np.float16).tobytes()
    return struct.pack("<II", n_blocks, d) + meta + packed


def select_blocks(index: bytes, query: np.ndarray, k_budget: int) -> list[int]:
    n_blocks, d = struct.unpack("<II", index[:8])
    meta_bytes = n_blocks * 2 * 2
    meta = np.frombuffer(index[8 : 8 + meta_bytes], dtype=np.float16).astype(np.float32).reshape(n_blocks, 2)
    packed = np.frombuffer(index[8 + meta_bytes :], dtype=np.uint8).reshape(n_blocks, d)
    lo = meta[:, 0:1]
    hi = meta[:, 1:2]
    scale = np.maximum((hi - lo) / 15.0, 1e-8)
    bmin = lo + (packed & 0x0F).astype(np.float32) * scale
    bmax = lo + ((packed >> 4) & 0x0F).astype(np.float32) * scale
    q = np.asarray(query, dtype=np.float32).reshape(1, d)
    scores = np.maximum(bmin * q, bmax * q).sum(axis=1)
    top_idx = np.argsort(-scores)[:k_budget]
    return [int(i) for i in top_idx]
'''.lstrip()

CODE_B1_SPARSE_ROUTING_INDEX_OVER = '''
import numpy as np

def build_index(blocks: np.ndarray) -> bytes:
    limit = int(0.025 * np.asarray(blocks).nbytes)
    return b"\\x00" * (limit + 64)

def select_blocks(index: bytes, query: np.ndarray, k_budget: int) -> list[int]:
    return list(range(k_budget))
'''.lstrip()

CODE_B1_SPARSE_ROUTING_K_OVER = CODE_B1_SPARSE_ROUTING_PASS.replace(
    "top_idx = np.argsort(-scores)[:k_budget]",
    "top_idx = np.argsort(-scores)[: k_budget + 1]",
)

CODE_B1_SPARSE_ROUTING_OOB = CODE_B1_SPARSE_ROUTING_PASS.replace(
    "return [int(i) for i in top_idx]",
    "return [-1] + [0] * max(0, k_budget - 1)",
)

CODE_B1_SPARSE_ROUTING_MEAN_FAIL = '''
import struct
import numpy as np

def build_index(blocks: np.ndarray) -> bytes:
    arr = np.asarray(blocks, dtype=np.float32)
    n_blocks, _blk_len, d = arr.shape
    means = arr.mean(axis=1)
    lo = means.min(axis=1, keepdims=True)
    hi = means.max(axis=1, keepdims=True)
    scale = np.maximum((hi - lo) / 15.0, 1e-8)
    q = np.clip(np.round((means - lo) / scale), 0, 15).astype(np.uint8)
    meta = np.stack([lo.ravel(), hi.ravel()], axis=1).astype(np.float16).tobytes()
    return struct.pack("<II", n_blocks, d) + meta + q.tobytes()

def select_blocks(index: bytes, query: np.ndarray, k_budget: int) -> list[int]:
    n_blocks, d = struct.unpack("<II", index[:8])
    meta_bytes = n_blocks * 4
    meta = np.frombuffer(index[8 : 8 + meta_bytes], dtype=np.float16).astype(np.float32).reshape(n_blocks, 2)
    q_raw = np.frombuffer(index[8 + meta_bytes :], dtype=np.uint8).reshape(n_blocks, d)
    lo = meta[:, 0:1]
    scale = np.maximum((meta[:, 1:2] - lo) / 15.0, 1e-8)
    means = lo + q_raw.astype(np.float32) * scale
    scores = means @ np.asarray(query, dtype=np.float32).ravel()
    return [int(i) for i in np.argsort(-scores)[:k_budget]]
'''.lstrip()

# ---------------------------------------------------------------------------
# Task 4a: b1-theory-error-bound (track_a_exact, K <= 256 rational S^3 polytope)
# ---------------------------------------------------------------------------


def _enc_frac(f: Fraction) -> int | str:
    return int(f.numerator) if f.denominator == 1 else f"{f.numerator}/{f.denominator}"


def _enc_vec_exact(v: list[Fraction]) -> list[int | str]:
    return [_enc_frac(c) for c in v]


def make_b1_polytope_payload(
    k_target: int = 168,
    zero_vec: bool = False,
    break_cone: bool = False,
    use_float: bool = False,
) -> str:
    """Build exact rational S^3 polytope certificate (openrsi.s3_certificate.v1, c^2 >= 3/4)."""
    vecs: list[list[Fraction]] = []
    for idx in range(4):
        for s in (-1, 1):
            v = [Fraction(0)] * 4
            v[idx] = Fraction(s)
            vecs.append(v)
    for signs in product((-1, 1), repeat=4):
        vecs.append([Fraction(s, 2) for s in signs])
    seen = {tuple(v) for v in vecs}
    for pos in permutations(range(4), 2):
        for s1, s2 in product((-1, 1), repeat=2):
            v = [Fraction(0)] * 4
            v[pos[0]] = Fraction(3 * s1, 5)
            v[pos[1]] = Fraction(4 * s2, 5)
            if tuple(v) not in seen:
                seen.add(tuple(v))
                vecs.append(v)
    for p in sorted(set(permutations([1, 2, 2, 0]))):
        nz = [i for i, x in enumerate(p) if x != 0]
        for signs in product((-1, 1), repeat=3):
            v = [Fraction(0)] * 4
            for idx, s in zip(nz, signs):
                v[idx] = Fraction(p[idx] * s, 3)
            if tuple(v) not in seen:
                seen.add(tuple(v))
                vecs.append(v)

    idx_1000 = vecs.index([Fraction(1), Fraction(0), Fraction(0), Fraction(0)])
    idx_4300 = vecs.index([Fraction(4, 5), Fraction(3, 5), Fraction(0), Fraction(0)])
    idx_2210 = vecs.index([Fraction(2, 3), Fraction(2, 3), Fraction(1, 3), Fraction(0)])
    idx_1111 = vecs.index([Fraction(1, 2), Fraction(1, 2), Fraction(1, 2), Fraction(1, 2)])

    if k_target > len(vecs):
        def _canon(vec: list[Fraction]) -> tuple[Fraction, ...]:
            for x in vec:
                if x != 0:
                    return tuple(-c if x < 0 else c for c in vec)
            return tuple(vec)

        extra: list[list[Fraction]] = []
        for i in range(4):
            for j in range(i + 1, 4):
                for a, b in ((5, 12), (12, 5)):
                    for sb in (-1, 1):
                        v = [Fraction(0)] * 4
                        v[i] = Fraction(a, 13)
                        v[j] = Fraction(sb * b, 13)
                        extra.append(v)
        for num_a, num_b, den in ((1, 4, 7), (11, 4, 13)):
            for idx0 in range(4):
                for s1, s2, s3 in product((-1, 1), repeat=3):
                    v = [Fraction(num_b * s1, den), Fraction(num_b * s2, den), Fraction(num_b * s3, den)]
                    v.insert(idx0, Fraction(num_a, den))
                    extra.append(list(_canon(v)))
        for cand in extra:
            if len(vecs) >= k_target:
                break
            if tuple(cand) not in seen:
                seen.add(tuple(cand))
                vecs.append(cand)
        if k_target > len(vecs):
            vecs.append([Fraction(7, 25), Fraction(24, 25), Fraction(0), Fraction(0)])

    def _farkas_dual(a_mat: list[list[Fraction]], rays: list[list[Fraction]]) -> list[list[int | str]]:
        m = [[Fraction(rays[c][r]) for c in range(4)] for r in range(4)]
        aug = [m[r] + [Fraction(1 if r == c else 0) for c in range(4)] for r in range(4)]
        for col in range(4):
            piv = next(r for r in range(col, 4) if aug[r][col] != 0)
            aug[col], aug[piv] = aug[piv], aug[col]
            pv = aug[col][col]
            aug[col] = [x / pv for x in aug[col]]
            for r in range(4):
                if r != col and aug[r][col] != 0:
                    f = aug[r][col]
                    aug[r] = [aug[r][j] - f * aug[col][j] for j in range(8)]
        r_inv = [row[4:] for row in aug]
        dual: list[list[int | str]] = []
        for row in r_inv:
            found = None
            for j, a_row in enumerate(a_mat):
                ratios = [row[k] / a_row[k] for k in range(4) if a_row[k] != 0]
                if ratios and all(r > 0 for r in ratios) and all(row[k] == ratios[0] * a_row[k] for k in range(4)):
                    found = [_enc_frac(ratios[0] if jj == j else Fraction(0)) for jj in range(len(a_mat))]
                    break
            assert found is not None
            dual.append(found)
        return dual

    def _make_leaf(cw_idx: int, rays_int: list[list[int]], a_mat: list[list[Fraction]]) -> dict[str, Any]:
        rays = [[Fraction(x) for x in r] for r in rays_int]
        return {
            "codeword_index": cw_idx,
            "rays": rays_int,
            "farkas_dual": _farkas_dual(a_mat, rays),
        }

    def _split(normal_int: list[int], left_fn, right_fn, a_mat: list[list[Fraction]]) -> dict[str, Any]:
        n = [Fraction(x) for x in normal_int]
        neg_n = [-x for x in n]
        return {"normal": normal_int, "left": left_fn(a_mat + [n]), "right": right_fn(a_mat + [neg_n])}

    a_root = [
        [Fraction(1), Fraction(-1), Fraction(0), Fraction(0)],
        [Fraction(0), Fraction(1), Fraction(-1), Fraction(0)],
        [Fraction(0), Fraction(0), Fraction(1), Fraction(-1)],
        [Fraction(0), Fraction(0), Fraction(0), Fraction(1)],
    ]
    tree = _split(
        [1, -1, 0, -1],
        lambda a1: _split(
            [1, -1, -1, 0],
            lambda a2: _split(
                [1, -2, 0, 0],
                lambda a3: _split(
                    [1, -2, 0, -1],
                    lambda a4: _split(
                        [1, -2, -1, 0],
                        lambda a5: _make_leaf(idx_1000, [[1, 0, 0, 0], [2, 1, 0, 0], [3, 1, 1, 0], [3, 1, 1, 1]], a5),
                        lambda a5: _make_leaf(idx_4300, [[3, 1, 1, 0], [2, 1, 0, 0], [2, 1, 1, 0], [3, 1, 1, 1]], a5),
                        a4,
                    ),
                    lambda a4: _make_leaf(idx_2210, [[3, 1, 1, 1], [2, 1, 0, 0], [2, 1, 1, 0], [2, 1, 1, 1]], a4),
                    a3,
                ),
                lambda a3: _make_leaf(idx_2210, [[2, 1, 0, 0], [1, 1, 0, 0], [2, 1, 1, 0], [2, 1, 1, 1]], a3),
                a2,
            ),
            lambda a2: _make_leaf(idx_2210, [[2, 1, 1, 0], [1, 1, 0, 0], [1, 1, 1, 0], [2, 1, 1, 1]], a2),
            a1,
        ),
        lambda a1: _split(
            [1, 0, -1, -1],
            lambda a2: _make_leaf(idx_2210, [[2, 1, 1, 1], [1, 1, 0, 0], [1, 1, 1, 0], [2, 2, 1, 1]], a2),
            lambda a2: _make_leaf(idx_1111, [[2, 1, 1, 1], [2, 2, 1, 1], [1, 1, 1, 0], [1, 1, 1, 1]], a2),
            a1,
        ),
        a_root,
    )

    if zero_vec:
        vecs[0] = [Fraction(0), Fraction(0), Fraction(0), Fraction(0)]
    if break_cone:
        tree["right"]["right"]["codeword_index"] = idx_1000

    cb_out: Any = [[float(c) for c in v] for v in vecs] if use_float else [_enc_vec_exact(v) for v in vecs]
    return json.dumps(
        {
            "schema": "openrsi.s3_certificate.v1",
            "symmetry": "full_B4",
            "codebook": cb_out,
            "tree": tree,
        }
    )


# ---------------------------------------------------------------------------
# Task 4b: b1-theory-error-bound-lean (track_a_lean, zero-Mathlib Lean v4.36.0)
# ---------------------------------------------------------------------------

CODE_B1_LEAN4_VALID = r"""
import Spec

namespace OpenRSI.B1Theory.Solution

open OpenRSI.B1Theory

private def pm1 : List Int := [-1, 1]

private theorem mem_pm1_neg {s : Int} (h : s ∈ pm1) : -s ∈ pm1 := by
  simp only [pm1, List.mem_cons, List.not_mem_nil, or_false] at h ⊢
  rcases h with rfl | rfl
  · exact Or.inr rfl
  · exact Or.inl rfl

private theorem sq_of_pm1 {s : Int} (h : s ∈ pm1) : s * s = 1 := by
  simp only [pm1, List.mem_cons, List.not_mem_nil, or_false] at h
  rcases h with rfl | rfl <;> rfl

private def orb1 : List Vec4 :=
  pm1.flatMap fun s =>
  [⟨s, 0, 0, 0⟩, ⟨0, s, 0, 0⟩, ⟨0, 0, s, 0⟩, ⟨0, 0, 0, s⟩]

private def orb2 : List Vec4 :=
  pm1.flatMap fun s0 =>
  pm1.flatMap fun s1 =>
  pm1.flatMap fun s2 =>
  pm1.map fun s3 => ⟨s0, s1, s2, s3⟩

private def orb3 : List Vec4 :=
  pm1.flatMap fun s0 =>
  pm1.flatMap fun s1 =>
  [(3, 4), (4, 3)].flatMap fun (a, b) =>
    [ ⟨s0 * a, s1 * b, 0, 0⟩, ⟨s0 * a, 0, s1 * b, 0⟩, ⟨s0 * a, 0, 0, s1 * b⟩,
      ⟨0, s0 * a, s1 * b, 0⟩, ⟨0, s0 * a, 0, s1 * b⟩, ⟨0, 0, s0 * a, s1 * b⟩ ]

private def orb4 : List Vec4 :=
  pm1.flatMap fun s0 =>
  pm1.flatMap fun s1 =>
  pm1.flatMap fun s2 =>
    [ ⟨0, s0, s1 * 2, s2 * 2⟩, ⟨0, s0 * 2, s1, s2 * 2⟩, ⟨0, s0 * 2, s1 * 2, s2⟩,
      ⟨s0, 0, s1 * 2, s2 * 2⟩, ⟨s0 * 2, 0, s1, s2 * 2⟩, ⟨s0 * 2, 0, s1 * 2, s2⟩,
      ⟨s0, s1 * 2, 0, s2 * 2⟩, ⟨s0 * 2, s1, 0, s2 * 2⟩, ⟨s0 * 2, s1 * 2, 0, s2⟩,
      ⟨s0, s1 * 2, s2 * 2, 0⟩, ⟨s0 * 2, s1, s2 * 2, 0⟩, ⟨s0 * 2, s1 * 2, s2, 0⟩ ]

def codebook : List Vec4 := orb1 ++ orb2 ++ orb3 ++ orb4

private theorem cb_len : codebook.length ≤ 256 := by
  have h1 : orb1.length = 8 := by decide
  have h2 : orb2.length = 16 := by decide
  have h3 : orb3.length = 48 := by decide
  have h4 : orb4.length = 96 := by decide
  simp only [codebook, List.length_append]
  omega

private theorem cb_valid : isCodebookValid codebook := by
  refine ⟨cb_len, ?_⟩
  intro v hv
  simp only [codebook, List.mem_append] at hv
  rcases hv with ((h1 | h2) | h3) | h4
  · refine ⟨1, by decide, ?_⟩
    simp only [orb1, List.mem_flatMap, List.mem_cons, List.not_mem_nil, or_false] at h1
    rcases h1 with ⟨s, hs, h⟩
    have e := sq_of_pm1 hs
    rcases h with rfl | rfl | rfl | rfl <;> simp only [normSq, dot] <;> omega
  · refine ⟨2, by decide, ?_⟩
    simp only [orb2, List.mem_flatMap, List.mem_map] at h2
    rcases h2 with ⟨s0, hs0, s1, hs1, s2, hs2, s3, hs3, rfl⟩
    have e0 := sq_of_pm1 hs0; have e1 := sq_of_pm1 hs1; have e2 := sq_of_pm1 hs2; have e3 := sq_of_pm1 hs3
    simp only [normSq, dot]; omega
  · refine ⟨5, by decide, ?_⟩
    simp only [orb3, List.mem_flatMap, List.mem_cons, List.not_mem_nil, or_false] at h3
    rcases h3 with ⟨s0, hs0, s1, hs1, ⟨a, b⟩, hab, h⟩
    have e0 := sq_of_pm1 hs0; have e1 := sq_of_pm1 hs1
    have hab' : a * a + b * b = 25 := by rcases hab with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩ <;> rfl
    have m0 : (s0 * a) * (s0 * a) = (s0 * s0) * (a * a) := by
      rw [Int.mul_assoc, Int.mul_comm a (s0 * a), Int.mul_assoc, Int.mul_comm a a, ← Int.mul_assoc]
    have m1 : (s1 * b) * (s1 * b) = (s1 * s1) * (b * b) := by
      rw [Int.mul_assoc, Int.mul_comm b (s1 * b), Int.mul_assoc, Int.mul_comm b b, ← Int.mul_assoc]
    rw [e0, Int.one_mul] at m0; rw [e1, Int.one_mul] at m1
    rcases h with rfl | rfl | rfl | rfl | rfl | rfl <;> simp only [normSq, dot] <;> omega
  · refine ⟨3, by decide, ?_⟩
    simp only [orb4, List.mem_flatMap, List.mem_cons, List.not_mem_nil, or_false] at h4
    rcases h4 with ⟨s0, hs0, s1, hs1, s2, hs2, h⟩
    have e0 := sq_of_pm1 hs0; have e1 := sq_of_pm1 hs1; have e2 := sq_of_pm1 hs2
    have h2' : ∀ s : Int, s * s = 1 → (s * 2) * (s * 2) = 4 := by
      intro s hs
      calc (s * 2) * (s * 2) = s * (2 * (s * 2)) := Int.mul_assoc _ _ _
        _ = s * (s * (2 * 2)) := by rw [Int.mul_comm 2 (s * 2), Int.mul_assoc s 2 2]
        _ = (s * s) * 4 := by rw [← Int.mul_assoc]; rfl
        _ = 1 * 4 := by rw [hs]
        _ = 4 := Int.one_mul 4
    have f0 := h2' s0 e0; have f1 := h2' s1 e1; have f2 := h2' s2 e2
    rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;>
      simp only [normSq, dot] <;> omega

private def flip0 (x : Vec4) : Vec4 := ⟨-x.x0, x.x1, x.x2, x.x3⟩
private def flip1 (x : Vec4) : Vec4 := ⟨x.x0, -x.x1, x.x2, x.x3⟩
private def flip2 (x : Vec4) : Vec4 := ⟨x.x0, x.x1, -x.x2, x.x3⟩
private def flip3 (x : Vec4) : Vec4 := ⟨x.x0, x.x1, x.x2, -x.x3⟩
private def swap01 (x : Vec4) : Vec4 := ⟨x.x1, x.x0, x.x2, x.x3⟩
private def swap12 (x : Vec4) : Vec4 := ⟨x.x0, x.x2, x.x1, x.x3⟩
private def swap23 (x : Vec4) : Vec4 := ⟨x.x0, x.x1, x.x3, x.x2⟩

private theorem mul_neg_swap (a b : Int) : (-a) * b = a * (-b) := by rw [Int.neg_mul, Int.mul_neg]

private theorem dot_flip0 (x v : Vec4) : dot (flip0 x) v = dot x (flip0 v) := by
  simp only [dot, flip0]; have h := mul_neg_swap x.x0 v.x0; omega
private theorem dot_flip1 (x v : Vec4) : dot (flip1 x) v = dot x (flip1 v) := by
  simp only [dot, flip1]; have h := mul_neg_swap x.x1 v.x1; omega
private theorem dot_flip2 (x v : Vec4) : dot (flip2 x) v = dot x (flip2 v) := by
  simp only [dot, flip2]; have h := mul_neg_swap x.x2 v.x2; omega
private theorem dot_flip3 (x v : Vec4) : dot (flip3 x) v = dot x (flip3 v) := by
  simp only [dot, flip3]; have h := mul_neg_swap x.x3 v.x3; omega
private theorem dot_swap01 (x v : Vec4) : dot (swap01 x) v = dot x (swap01 v) := by simp only [dot, swap01]; omega
private theorem dot_swap12 (x v : Vec4) : dot (swap12 x) v = dot x (swap12 v) := by simp only [dot, swap12]; omega
private theorem dot_swap23 (x v : Vec4) : dot (swap23 x) v = dot x (swap23 v) := by simp only [dot, swap23]; omega

private theorem normSq_flip0 (x : Vec4) : normSq (flip0 x) = normSq x := by
  simp only [normSq, dot, flip0]; have : (-x.x0) * (-x.x0) = x.x0 * x.x0 := Int.neg_mul_neg x.x0 x.x0; omega
private theorem normSq_flip1 (x : Vec4) : normSq (flip1 x) = normSq x := by
  simp only [normSq, dot, flip1]; have : (-x.x1) * (-x.x1) = x.x1 * x.x1 := Int.neg_mul_neg x.x1 x.x1; omega
private theorem normSq_flip2 (x : Vec4) : normSq (flip2 x) = normSq x := by
  simp only [normSq, dot, flip2]; have : (-x.x2) * (-x.x2) = x.x2 * x.x2 := Int.neg_mul_neg x.x2 x.x2; omega
private theorem normSq_flip3 (x : Vec4) : normSq (flip3 x) = normSq x := by
  simp only [normSq, dot, flip3]; have : (-x.x3) * (-x.x3) = x.x3 * x.x3 := Int.neg_mul_neg x.x3 x.x3; omega
private theorem normSq_swap01 (x : Vec4) : normSq (swap01 x) = normSq x := by simp only [normSq, dot, swap01]; omega
private theorem normSq_swap12 (x : Vec4) : normSq (swap12 x) = normSq x := by simp only [normSq, dot, swap12]; omega
private theorem normSq_swap23 (x : Vec4) : normSq (swap23 x) = normSq x := by simp only [normSq, dot, swap23]; omega

private theorem orb1_flip0 : ∀ v ∈ orb1, flip0 v ∈ orb1 := by decide
private theorem orb1_flip1 : ∀ v ∈ orb1, flip1 v ∈ orb1 := by decide
private theorem orb1_flip2 : ∀ v ∈ orb1, flip2 v ∈ orb1 := by decide
private theorem orb1_flip3 : ∀ v ∈ orb1, flip3 v ∈ orb1 := by decide
private theorem orb1_swap01 : ∀ v ∈ orb1, swap01 v ∈ orb1 := by decide
private theorem orb1_swap12 : ∀ v ∈ orb1, swap12 v ∈ orb1 := by decide
private theorem orb1_swap23 : ∀ v ∈ orb1, swap23 v ∈ orb1 := by decide

private theorem orb2_flip0 : ∀ v ∈ orb2, flip0 v ∈ orb2 := by decide
private theorem orb2_flip1 : ∀ v ∈ orb2, flip1 v ∈ orb2 := by decide
private theorem orb2_flip2 : ∀ v ∈ orb2, flip2 v ∈ orb2 := by decide
private theorem orb2_flip3 : ∀ v ∈ orb2, flip3 v ∈ orb2 := by decide
private theorem orb2_swap01 : ∀ v ∈ orb2, swap01 v ∈ orb2 := by decide
private theorem orb2_swap12 : ∀ v ∈ orb2, swap12 v ∈ orb2 := by decide
private theorem orb2_swap23 : ∀ v ∈ orb2, swap23 v ∈ orb2 := by decide

private theorem orb3_flip_aux (f : Vec4 → Vec4)
    (hstep : ∀ s0 s1 a b : Int, s0 ∈ pm1 → s1 ∈ pm1 → (a, b) ∈ [(3, 4), (4, 3)] →
      (f ⟨s0 * a, s1 * b, 0, 0⟩ ∈ orb3) ∧ (f ⟨s0 * a, 0, s1 * b, 0⟩ ∈ orb3) ∧ (f ⟨s0 * a, 0, 0, s1 * b⟩ ∈ orb3) ∧
      (f ⟨0, s0 * a, s1 * b, 0⟩ ∈ orb3) ∧ (f ⟨0, s0 * a, 0, s1 * b⟩ ∈ orb3) ∧ (f ⟨0, 0, s0 * a, s1 * b⟩ ∈ orb3)) :
    ∀ v ∈ orb3, f v ∈ orb3 := by
  intro v hv
  simp only [orb3, List.mem_flatMap] at hv
  rcases hv with ⟨s0, hs0, s1, hs1, ⟨a, b⟩, hab, h⟩
  simp only [List.mem_cons, List.not_mem_nil, or_false] at h
  have h6 := hstep s0 s1 a b hs0 hs1 hab
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl
  · exact h6.1
  · exact h6.2.1
  · exact h6.2.2.1
  · exact h6.2.2.2.1
  · exact h6.2.2.2.2.1
  · exact h6.2.2.2.2.2

private theorem in_orb3 (s0 s1 a b : Int) (hs0 : s0 ∈ pm1) (hs1 : s1 ∈ pm1) (hab : (a, b) ∈ [(3, 4), (4, 3)])
    (v : Vec4)
    (hv : v = ⟨s0 * a, s1 * b, 0, 0⟩ ∨ v = ⟨s0 * a, 0, s1 * b, 0⟩ ∨ v = ⟨s0 * a, 0, 0, s1 * b⟩ ∨
          v = ⟨0, s0 * a, s1 * b, 0⟩ ∨ v = ⟨0, s0 * a, 0, s1 * b⟩ ∨ v = ⟨0, 0, s0 * a, s1 * b⟩) :
    v ∈ orb3 := by
  simp only [orb3, List.mem_flatMap]
  refine ⟨s0, hs0, s1, hs1, (a, b), hab, ?_⟩
  simp only [List.mem_cons, List.not_mem_nil, or_false]
  exact hv

private theorem orb3_flip0 : ∀ v ∈ orb3, flip0 v ∈ orb3 :=
  orb3_flip_aux flip0 fun s0 s1 a b hs0 hs1 hab => by
    simp only [flip0, Int.neg_zero]
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
    · exact in_orb3 (-s0) s1 a b (mem_pm1_neg hs0) hs1 hab _ (Or.inl (by simp only [Int.neg_mul]))
    · exact in_orb3 (-s0) s1 a b (mem_pm1_neg hs0) hs1 hab _ (Or.inr (Or.inl (by simp only [Int.neg_mul])))
    · exact in_orb3 (-s0) s1 a b (mem_pm1_neg hs0) hs1 hab _ (Or.inr (Or.inr (Or.inl (by simp only [Int.neg_mul]))))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inr (Or.inl rfl))))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr rfl)))))

private theorem orb3_flip1 : ∀ v ∈ orb3, flip1 v ∈ orb3 :=
  orb3_flip_aux flip1 fun s0 s1 a b hs0 hs1 hab => by
    simp only [flip1, Int.neg_zero]
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
    · exact in_orb3 s0 (-s1) a b hs0 (mem_pm1_neg hs1) hab _ (Or.inl (by simp only [Int.neg_mul]))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inl rfl))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inl rfl)))
    · exact in_orb3 (-s0) s1 a b (mem_pm1_neg hs0) hs1 hab _ (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [Int.neg_mul])))))
    · exact in_orb3 (-s0) s1 a b (mem_pm1_neg hs0) hs1 hab _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [Int.neg_mul]))))))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr rfl)))))

private theorem orb3_flip2 : ∀ v ∈ orb3, flip2 v ∈ orb3 :=
  orb3_flip_aux flip2 fun s0 s1 a b hs0 hs1 hab => by
    simp only [flip2, Int.neg_zero]
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inl rfl)
    · exact in_orb3 s0 (-s1) a b hs0 (mem_pm1_neg hs1) hab _ (Or.inr (Or.inl (by simp only [Int.neg_mul])))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inl rfl)))
    · exact in_orb3 s0 (-s1) a b hs0 (mem_pm1_neg hs1) hab _ (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [Int.neg_mul])))))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))
    · exact in_orb3 (-s0) s1 a b (mem_pm1_neg hs0) hs1 hab _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (by simp only [Int.neg_mul]))))))

private theorem orb3_flip3 : ∀ v ∈ orb3, flip3 v ∈ orb3 :=
  orb3_flip_aux flip3 fun s0 s1 a b hs0 hs1 hab => by
    simp only [flip3, Int.neg_zero]
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inl rfl)
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inl rfl))
    · exact in_orb3 s0 (-s1) a b hs0 (mem_pm1_neg hs1) hab _ (Or.inr (Or.inr (Or.inl (by simp only [Int.neg_mul]))))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inr (Or.inl rfl))))
    · exact in_orb3 s0 (-s1) a b hs0 (mem_pm1_neg hs1) hab _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [Int.neg_mul]))))))
    · exact in_orb3 s0 (-s1) a b hs0 (mem_pm1_neg hs1) hab _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (by simp only [Int.neg_mul]))))))

private theorem pair_swap {a b : Int} (h : (a, b) ∈ [(3, 4), (4, 3)]) : (b, a) ∈ [(3, 4), (4, 3)] := by
  simp only [List.mem_cons, List.not_mem_nil, or_false] at h ⊢
  rcases h with ⟨rfl, rfl⟩ | ⟨rfl, rfl⟩
  · exact Or.inr rfl
  · exact Or.inl rfl

private theorem orb3_swap01 : ∀ v ∈ orb3, swap01 v ∈ orb3 :=
  orb3_flip_aux swap01 fun s0 s1 a b hs0 hs1 hab => by
    simp only [swap01]
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
    · exact in_orb3 s1 s0 b a hs1 hs0 (pair_swap hab) _ (Or.inl rfl)
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inr (Or.inl rfl))))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inl rfl))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inl rfl)))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr rfl)))))

private theorem orb3_swap12 : ∀ v ∈ orb3, swap12 v ∈ orb3 :=
  orb3_flip_aux swap12 fun s0 s1 a b hs0 hs1 hab => by
    simp only [swap12]
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inl rfl))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inl rfl)
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inl rfl)))
    · exact in_orb3 s1 s0 b a hs1 hs0 (pair_swap hab) _ (Or.inr (Or.inr (Or.inr (Or.inl rfl))))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr rfl)))))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))

private theorem orb3_swap23 : ∀ v ∈ orb3, swap23 v ∈ orb3 :=
  orb3_flip_aux swap23 fun s0 s1 a b hs0 hs1 hab => by
    simp only [swap23]
    refine ⟨?_, ?_, ?_, ?_, ?_, ?_⟩
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inl rfl)
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inl rfl)))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inl rfl))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl rfl)))))
    · exact in_orb3 s0 s1 a b hs0 hs1 hab _ (Or.inr (Or.inr (Or.inr (Or.inl rfl))))
    · exact in_orb3 s1 s0 b a hs1 hs0 (pair_swap hab) _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr rfl)))))


private theorem in_orb4 (s0 s1 s2 : Int) (hs0 : s0 ∈ pm1) (hs1 : s1 ∈ pm1) (hs2 : s2 ∈ pm1) (v : Vec4)
    (hv : v = ⟨0, s0, s1 * 2, s2 * 2⟩ ∨ v = ⟨0, s0 * 2, s1, s2 * 2⟩ ∨ v = ⟨0, s0 * 2, s1 * 2, s2⟩ ∨
          v = ⟨s0, 0, s1 * 2, s2 * 2⟩ ∨ v = ⟨s0 * 2, 0, s1, s2 * 2⟩ ∨ v = ⟨s0 * 2, 0, s1 * 2, s2⟩ ∨
          v = ⟨s0, s1 * 2, 0, s2 * 2⟩ ∨ v = ⟨s0 * 2, s1, 0, s2 * 2⟩ ∨ v = ⟨s0 * 2, s1 * 2, 0, s2⟩ ∨
          v = ⟨s0, s1 * 2, s2 * 2, 0⟩ ∨ v = ⟨s0 * 2, s1, s2 * 2, 0⟩ ∨ v = ⟨s0 * 2, s1 * 2, s2, 0⟩) :
    v ∈ orb4 := by
  simp only [orb4, List.mem_flatMap, List.mem_cons, List.not_mem_nil, or_false]
  exact ⟨s0, hs0, s1, hs1, s2, hs2, hv⟩

private theorem orb4_flip0 : ∀ v ∈ orb4, flip0 v ∈ orb4 := by
  intro v hv
  simp only [orb4, List.mem_flatMap, List.mem_cons, List.not_mem_nil, or_false] at hv
  rcases hv with ⟨s0, hs0, s1, hs1, s2, hs2, h⟩
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inl (by simp only [flip0, Int.neg_zero]))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inl (by simp only [flip0, Int.neg_zero])))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inl (by simp only [flip0, Int.neg_zero]))))
  · exact in_orb4 (-s0) s1 s2 (mem_pm1_neg hs0) hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip0])))))
  · exact in_orb4 (-s0) s1 s2 (mem_pm1_neg hs0) hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip0, Int.neg_mul]))))))
  · exact in_orb4 (-s0) s1 s2 (mem_pm1_neg hs0) hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip0, Int.neg_mul])))))))
  · exact in_orb4 (-s0) s1 s2 (mem_pm1_neg hs0) hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip0]))))))))
  · exact in_orb4 (-s0) s1 s2 (mem_pm1_neg hs0) hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip0, Int.neg_mul])))))))))
  · exact in_orb4 (-s0) s1 s2 (mem_pm1_neg hs0) hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip0, Int.neg_mul]))))))))))
  · exact in_orb4 (-s0) s1 s2 (mem_pm1_neg hs0) hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip0])))))))))))
  · exact in_orb4 (-s0) s1 s2 (mem_pm1_neg hs0) hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip0, Int.neg_mul]))))))))))))
  · exact in_orb4 (-s0) s1 s2 (mem_pm1_neg hs0) hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (by simp only [flip0, Int.neg_mul]))))))))))))
private theorem orb4_flip1 : ∀ v ∈ orb4, flip1 v ∈ orb4 := by
  intro v hv
  simp only [orb4, List.mem_flatMap, List.mem_cons, List.not_mem_nil, or_false] at hv
  rcases hv with ⟨s0, hs0, s1, hs1, s2, hs2, h⟩
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact in_orb4 (-s0) s1 s2 (mem_pm1_neg hs0) hs1 hs2 _ (Or.inl (by simp only [flip1]))
  · exact in_orb4 (-s0) s1 s2 (mem_pm1_neg hs0) hs1 hs2 _ (Or.inr (Or.inl (by simp only [flip1, Int.neg_mul])))
  · exact in_orb4 (-s0) s1 s2 (mem_pm1_neg hs0) hs1 hs2 _ (Or.inr (Or.inr (Or.inl (by simp only [flip1, Int.neg_mul]))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip1, Int.neg_zero])))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip1, Int.neg_zero]))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip1, Int.neg_zero])))))))
  · exact in_orb4 s0 (-s1) s2 hs0 (mem_pm1_neg hs1) hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip1, Int.neg_mul]))))))))
  · exact in_orb4 s0 (-s1) s2 hs0 (mem_pm1_neg hs1) hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip1])))))))))
  · exact in_orb4 s0 (-s1) s2 hs0 (mem_pm1_neg hs1) hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip1, Int.neg_mul]))))))))))
  · exact in_orb4 s0 (-s1) s2 hs0 (mem_pm1_neg hs1) hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip1, Int.neg_mul])))))))))))
  · exact in_orb4 s0 (-s1) s2 hs0 (mem_pm1_neg hs1) hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip1]))))))))))))
  · exact in_orb4 s0 (-s1) s2 hs0 (mem_pm1_neg hs1) hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (by simp only [flip1, Int.neg_mul]))))))))))))
private theorem orb4_flip2 : ∀ v ∈ orb4, flip2 v ∈ orb4 := by
  intro v hv
  simp only [orb4, List.mem_flatMap, List.mem_cons, List.not_mem_nil, or_false] at hv
  rcases hv with ⟨s0, hs0, s1, hs1, s2, hs2, h⟩
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact in_orb4 s0 (-s1) s2 hs0 (mem_pm1_neg hs1) hs2 _ (Or.inl (by simp only [flip2, Int.neg_mul]))
  · exact in_orb4 s0 (-s1) s2 hs0 (mem_pm1_neg hs1) hs2 _ (Or.inr (Or.inl (by simp only [flip2])))
  · exact in_orb4 s0 (-s1) s2 hs0 (mem_pm1_neg hs1) hs2 _ (Or.inr (Or.inr (Or.inl (by simp only [flip2, Int.neg_mul]))))
  · exact in_orb4 s0 (-s1) s2 hs0 (mem_pm1_neg hs1) hs2 _ (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip2, Int.neg_mul])))))
  · exact in_orb4 s0 (-s1) s2 hs0 (mem_pm1_neg hs1) hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip2]))))))
  · exact in_orb4 s0 (-s1) s2 hs0 (mem_pm1_neg hs1) hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip2, Int.neg_mul])))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip2, Int.neg_zero]))))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip2, Int.neg_zero])))))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip2, Int.neg_zero]))))))))))
  · exact in_orb4 s0 s1 (-s2) hs0 hs1 (mem_pm1_neg hs2) _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip2, Int.neg_mul])))))))))))
  · exact in_orb4 s0 s1 (-s2) hs0 hs1 (mem_pm1_neg hs2) _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip2, Int.neg_mul]))))))))))))
  · exact in_orb4 s0 s1 (-s2) hs0 hs1 (mem_pm1_neg hs2) _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (by simp only [flip2]))))))))))))
private theorem orb4_flip3 : ∀ v ∈ orb4, flip3 v ∈ orb4 := by
  intro v hv
  simp only [orb4, List.mem_flatMap, List.mem_cons, List.not_mem_nil, or_false] at hv
  rcases hv with ⟨s0, hs0, s1, hs1, s2, hs2, h⟩
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact in_orb4 s0 s1 (-s2) hs0 hs1 (mem_pm1_neg hs2) _ (Or.inl (by simp only [flip3, Int.neg_mul]))
  · exact in_orb4 s0 s1 (-s2) hs0 hs1 (mem_pm1_neg hs2) _ (Or.inr (Or.inl (by simp only [flip3, Int.neg_mul])))
  · exact in_orb4 s0 s1 (-s2) hs0 hs1 (mem_pm1_neg hs2) _ (Or.inr (Or.inr (Or.inl (by simp only [flip3]))))
  · exact in_orb4 s0 s1 (-s2) hs0 hs1 (mem_pm1_neg hs2) _ (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip3, Int.neg_mul])))))
  · exact in_orb4 s0 s1 (-s2) hs0 hs1 (mem_pm1_neg hs2) _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip3, Int.neg_mul]))))))
  · exact in_orb4 s0 s1 (-s2) hs0 hs1 (mem_pm1_neg hs2) _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip3])))))))
  · exact in_orb4 s0 s1 (-s2) hs0 hs1 (mem_pm1_neg hs2) _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip3, Int.neg_mul]))))))))
  · exact in_orb4 s0 s1 (-s2) hs0 hs1 (mem_pm1_neg hs2) _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip3, Int.neg_mul])))))))))
  · exact in_orb4 s0 s1 (-s2) hs0 hs1 (mem_pm1_neg hs2) _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip3]))))))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip3, Int.neg_zero])))))))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [flip3, Int.neg_zero]))))))))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (by simp only [flip3, Int.neg_zero]))))))))))))
private theorem orb4_swap01 : ∀ v ∈ orb4, swap01 v ∈ orb4 := by
  intro v hv
  simp only [orb4, List.mem_flatMap, List.mem_cons, List.not_mem_nil, or_false] at hv
  rcases hv with ⟨s0, hs0, s1, hs1, s2, hs2, h⟩
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap01])))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap01]))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap01])))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inl (by simp only [swap01]))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inl (by simp only [swap01])))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inl (by simp only [swap01]))))
  · exact in_orb4 s1 s0 s2 hs1 hs0 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap01])))))))))
  · exact in_orb4 s1 s0 s2 hs1 hs0 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap01]))))))))
  · exact in_orb4 s1 s0 s2 hs1 hs0 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap01]))))))))))
  · exact in_orb4 s1 s0 s2 hs1 hs0 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap01]))))))))))))
  · exact in_orb4 s1 s0 s2 hs1 hs0 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap01])))))))))))
  · exact in_orb4 s1 s0 s2 hs1 hs0 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (by simp only [swap01]))))))))))))
private theorem orb4_swap12 : ∀ v ∈ orb4, swap12 v ∈ orb4 := by
  intro v hv
  simp only [orb4, List.mem_flatMap, List.mem_cons, List.not_mem_nil, or_false] at hv
  rcases hv with ⟨s0, hs0, s1, hs1, s2, hs2, h⟩
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact in_orb4 s1 s0 s2 hs1 hs0 hs2 _ (Or.inr (Or.inl (by simp only [swap12])))
  · exact in_orb4 s1 s0 s2 hs1 hs0 hs2 _ (Or.inl (by simp only [swap12]))
  · exact in_orb4 s1 s0 s2 hs1 hs0 hs2 _ (Or.inr (Or.inr (Or.inl (by simp only [swap12]))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap12]))))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap12])))))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap12]))))))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap12])))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap12]))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap12])))))))
  · exact in_orb4 s0 s2 s1 hs0 hs2 hs1 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap12])))))))))))
  · exact in_orb4 s0 s2 s1 hs0 hs2 hs1 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (by simp only [swap12]))))))))))))
  · exact in_orb4 s0 s2 s1 hs0 hs2 hs1 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap12]))))))))))))
private theorem orb4_swap23 : ∀ v ∈ orb4, swap23 v ∈ orb4 := by
  intro v hv
  simp only [orb4, List.mem_flatMap, List.mem_cons, List.not_mem_nil, or_false] at hv
  rcases hv with ⟨s0, hs0, s1, hs1, s2, hs2, h⟩
  rcases h with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact in_orb4 s0 s2 s1 hs0 hs2 hs1 _ (Or.inl (by simp only [swap23]))
  · exact in_orb4 s0 s2 s1 hs0 hs2 hs1 _ (Or.inr (Or.inr (Or.inl (by simp only [swap23]))))
  · exact in_orb4 s0 s2 s1 hs0 hs2 hs1 _ (Or.inr (Or.inl (by simp only [swap23])))
  · exact in_orb4 s0 s2 s1 hs0 hs2 hs1 _ (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap23])))))
  · exact in_orb4 s0 s2 s1 hs0 hs2 hs1 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap23])))))))
  · exact in_orb4 s0 s2 s1 hs0 hs2 hs1 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap23]))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap23])))))))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap23]))))))))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (by simp only [swap23]))))))))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap23]))))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap23])))))))))
  · exact in_orb4 s0 s1 s2 hs0 hs1 hs2 _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inl (by simp only [swap23]))))))))))

private theorem cb_closed (f : Vec4 → Vec4)
    (h1 : ∀ v ∈ orb1, f v ∈ orb1) (h2 : ∀ v ∈ orb2, f v ∈ orb2)
    (h3 : ∀ v ∈ orb3, f v ∈ orb3) (h4 : ∀ v ∈ orb4, f v ∈ orb4) :
    ∀ v ∈ codebook, f v ∈ codebook := by
  intro v hv
  simp only [codebook, List.mem_append] at hv ⊢
  rcases hv with ((m1 | m2) | m3) | m4
  · exact Or.inl (Or.inl (Or.inl (h1 v m1)))
  · exact Or.inl (Or.inl (Or.inr (h2 v m2)))
  · exact Or.inl (Or.inr (h3 v m3))
  · exact Or.inr (h4 v m4)

private def good (x : Vec4) : Prop :=
  ∃ v ∈ codebook, 4 * (dot x v) * (dot x v) ≥ 3 * normSq x * normSq v

private theorem transport (f : Vec4 → Vec4)
    (hdot : ∀ x v, dot (f x) v = dot x (f v))
    (hnorm : ∀ w, normSq (f w) = normSq w)
    (hmem : ∀ v ∈ codebook, f v ∈ codebook)
    (x : Vec4) (hx : good (f x)) : good x := by
  rcases hx with ⟨v, hv, hbound⟩
  refine ⟨f v, hmem v hv, ?_⟩
  rw [← hdot x v, hnorm v, ← hnorm x]
  exact hbound

private theorem good_of_flip0 (x : Vec4) (h : good (flip0 x)) : good x :=
  transport flip0 dot_flip0 normSq_flip0
    (cb_closed flip0 orb1_flip0 orb2_flip0 orb3_flip0 orb4_flip0) x h
private theorem good_of_flip1 (x : Vec4) (h : good (flip1 x)) : good x :=
  transport flip1 dot_flip1 normSq_flip1
    (cb_closed flip1 orb1_flip1 orb2_flip1 orb3_flip1 orb4_flip1) x h
private theorem good_of_flip2 (x : Vec4) (h : good (flip2 x)) : good x :=
  transport flip2 dot_flip2 normSq_flip2
    (cb_closed flip2 orb1_flip2 orb2_flip2 orb3_flip2 orb4_flip2) x h
private theorem good_of_flip3 (x : Vec4) (h : good (flip3 x)) : good x :=
  transport flip3 dot_flip3 normSq_flip3
    (cb_closed flip3 orb1_flip3 orb2_flip3 orb3_flip3 orb4_flip3) x h
private theorem good_of_swap01 (x : Vec4) (h : good (swap01 x)) : good x :=
  transport swap01 dot_swap01 normSq_swap01
    (cb_closed swap01 orb1_swap01 orb2_swap01 orb3_swap01 orb4_swap01) x h
private theorem good_of_swap12 (x : Vec4) (h : good (swap12 x)) : good x :=
  transport swap12 dot_swap12 normSq_swap12
    (cb_closed swap12 orb1_swap12 orb2_swap12 orb3_swap12 orb4_swap12) x h
private theorem good_of_swap23 (x : Vec4) (h : good (swap23 x)) : good x :=
  transport swap23 dot_swap23 normSq_swap23
    (cb_closed swap23 orb1_swap23 orb2_swap23 orb3_swap23 orb4_swap23) x h

private theorem mem_cb0_axis0 : (⟨1, 0, 0, 0⟩ : Vec4) ∈ codebook := by
  simp only [codebook, List.mem_append]; exact Or.inl (Or.inl (Or.inl (by decide)))
private theorem mem_cb1_1111 : (⟨1, 1, 1, 1⟩ : Vec4) ∈ codebook := by
  simp only [codebook, List.mem_append]; exact Or.inl (Or.inl (Or.inr (by decide)))
private theorem mem_cb2_4300 : (⟨4, 3, 0, 0⟩ : Vec4) ∈ codebook := by
  simp only [codebook, List.mem_append]
  exact Or.inl (Or.inr (in_orb3 1 1 4 3 (by decide) (by decide) (by decide) _ (Or.inl (by decide))))
private theorem mem_cb3_2210 : (⟨2, 2, 1, 0⟩ : Vec4) ∈ codebook := by
  simp only [codebook, List.mem_append]
  exact Or.inr (in_orb4 1 1 1 (by decide) (by decide) (by decide) _ (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (Or.inr (by decide)))))))))))))
private def lin4 (a0 a1 a2 a3 : Int) (r0 r1 r2 r3 : Vec4) : Vec4 :=
  ⟨ a0 * r0.x0 + a1 * r1.x0 + a2 * r2.x0 + a3 * r3.x0,
    a0 * r0.x1 + a1 * r1.x1 + a2 * r2.x1 + a3 * r3.x1,
    a0 * r0.x2 + a1 * r1.x2 + a2 * r2.x2 + a3 * r3.x2,
    a0 * r0.x3 + a1 * r1.x3 + a2 * r2.x3 + a3 * r3.x3 ⟩

private theorem dot_comm (a b : Vec4) : dot a b = dot b a := by
  simp only [dot, Int.mul_comm]

private theorem dot_lin4 (a0 a1 a2 a3 : Int) (r0 r1 r2 r3 v : Vec4) :
    dot (lin4 a0 a1 a2 a3 r0 r1 r2 r3) v =
      a0 * dot r0 v + a1 * dot r1 v + a2 * dot r2 v + a3 * dot r3 v := by
  simp only [lin4, dot, Int.add_mul, Int.mul_add, Int.mul_assoc]
  omega

private theorem mul_diag (a d : Int) : a * (a * d) = d * (a * a) := by
  rw [← Int.mul_assoc, Int.mul_comm (a * a) d]

private theorem mul_pair (a b d : Int) : a * (b * d) + b * (a * d) = (2 * d) * (a * b) := by
  have h1 : a * (b * d) = d * (a * b) := by
    rw [← Int.mul_assoc, Int.mul_comm (a * b) d]
  have h2 : b * (a * d) = d * (a * b) := by
    rw [← Int.mul_assoc, Int.mul_comm b a, Int.mul_comm (a * b) d]
  rw [h1, h2]
  have h3 : (2 * d) * (a * b) = d * (a * b) + d * (a * b) := by
    rw [Int.two_mul, Int.add_mul]
  omega

private theorem mul_cross (a b d1 d2 : Int) :
    (a * d1) * (b * d2) + (b * d2) * (a * d1) = (2 * d1 * d2) * (a * b) := by
  have h1 : (a * d1) * (b * d2) = (d1 * d2) * (a * b) := by
    calc (a * d1) * (b * d2)
        = a * (d1 * (b * d2)) := Int.mul_assoc _ _ _
      _ = a * (b * (d1 * d2)) := by rw [← Int.mul_assoc d1 b d2, Int.mul_comm d1 b, Int.mul_assoc b d1 d2]
      _ = (a * b) * (d1 * d2) := by rw [← Int.mul_assoc]
      _ = (d1 * d2) * (a * b) := Int.mul_comm _ _
  have h2 : (b * d2) * (a * d1) = (a * d1) * (b * d2) := Int.mul_comm _ _
  rw [h2, h1]
  have h3 : (2 * d1 * d2) * (a * b) = (d1 * d2) * (a * b) + (d1 * d2) * (a * b) := by
    have : 2 * d1 * d2 = (d1 * d2) + (d1 * d2) := by
      rw [Int.mul_assoc, Int.two_mul]
    rw [this, Int.add_mul]
  omega

private theorem mul_sq (a d : Int) : (a * d) * (a * d) = (d * d) * (a * a) := by
  calc (a * d) * (a * d)
      = a * (d * (a * d)) := Int.mul_assoc _ _ _
    _ = a * (a * (d * d)) := by rw [← Int.mul_assoc d a d, Int.mul_comm d a, Int.mul_assoc a d d]
    _ = (a * a) * (d * d) := by rw [← Int.mul_assoc]
    _ = (d * d) * (a * a) := Int.mul_comm _ _

private theorem normSq_lin4 (a0 a1 a2 a3 : Int) (r0 r1 r2 r3 : Vec4) :
    normSq (lin4 a0 a1 a2 a3 r0 r1 r2 r3) =
      (dot r0 r0) * (a0 * a0) + (2 * dot r0 r1) * (a0 * a1) +
      (2 * dot r0 r2) * (a0 * a2) + (2 * dot r0 r3) * (a0 * a3) +
      (dot r1 r1) * (a1 * a1) + (2 * dot r1 r2) * (a1 * a2) +
      (2 * dot r1 r3) * (a1 * a3) + (dot r2 r2) * (a2 * a2) +
      (2 * dot r2 r3) * (a2 * a3) + (dot r3 r3) * (a3 * a3) := by
  unfold normSq
  rw [dot_lin4]
  rw [dot_comm r0 (lin4 a0 a1 a2 a3 r0 r1 r2 r3), dot_comm r1 (lin4 a0 a1 a2 a3 r0 r1 r2 r3),
      dot_comm r2 (lin4 a0 a1 a2 a3 r0 r1 r2 r3), dot_comm r3 (lin4 a0 a1 a2 a3 r0 r1 r2 r3)]
  simp only [dot_lin4]
  rw [dot_comm r1 r0, dot_comm r2 r0, dot_comm r3 r0, dot_comm r2 r1, dot_comm r3 r1, dot_comm r3 r2]
  simp only [Int.mul_add]
  have e00 := mul_diag a0 (dot r0 r0)
  have e11 := mul_diag a1 (dot r1 r1)
  have e22 := mul_diag a2 (dot r2 r2)
  have e33 := mul_diag a3 (dot r3 r3)
  have e01 := mul_pair a0 a1 (dot r0 r1)
  have e02 := mul_pair a0 a2 (dot r0 r2)
  have e03 := mul_pair a0 a3 (dot r0 r3)
  have e12 := mul_pair a1 a2 (dot r1 r2)
  have e13 := mul_pair a1 a3 (dot r1 r3)
  have e23 := mul_pair a2 a3 (dot r2 r3)
  omega

private theorem sq_sum4 (a0 a1 a2 a3 d0 d1 d2 d3 : Int) :
    (a0 * d0 + a1 * d1 + a2 * d2 + a3 * d3) * (a0 * d0 + a1 * d1 + a2 * d2 + a3 * d3) =
      (d0 * d0) * (a0 * a0) + (2 * d0 * d1) * (a0 * a1) +
      (2 * d0 * d2) * (a0 * a2) + (2 * d0 * d3) * (a0 * a3) +
      (d1 * d1) * (a1 * a1) + (2 * d1 * d2) * (a1 * a2) +
      (2 * d1 * d3) * (a1 * a3) + (d2 * d2) * (a2 * a2) +
      (2 * d2 * d3) * (a2 * a3) + (d3 * d3) * (a3 * a3) := by
  simp only [Int.add_mul, Int.mul_add]
  have s00 := mul_sq a0 d0
  have s11 := mul_sq a1 d1
  have s22 := mul_sq a2 d2
  have s33 := mul_sq a3 d3
  have s01 := mul_cross a0 a1 d0 d1
  have s02 := mul_cross a0 a2 d0 d2
  have s03 := mul_cross a0 a3 d0 d3
  have s12 := mul_cross a1 a2 d1 d2
  have s13 := mul_cross a1 a3 d1 d3
  have s23 := mul_cross a2 a3 d2 d3
  omega

private theorem t_diag (d n g p : Int) :
    4 * ((d * d) * p) - 3 * (g * p) * n = (4 * d * d - 3 * n * g) * p := by
  have h1 : 4 * ((d * d) * p) = (4 * d * d) * p := by
    rw [← Int.mul_assoc, Int.mul_assoc 4 d d]
  have h2 : 3 * (g * p) * n = (3 * n * g) * p := by
    calc 3 * (g * p) * n
        = (3 * g * p) * n := by rw [← Int.mul_assoc 3 g p]
      _ = (3 * g) * (p * n) := Int.mul_assoc _ _ _
      _ = (3 * g) * (n * p) := by rw [Int.mul_comm p n]
      _ = (3 * g * n) * p := by rw [← Int.mul_assoc]
      _ = (3 * n * g) * p := by rw [Int.mul_assoc 3 g n, Int.mul_comm g n, ← Int.mul_assoc 3 n g]
  rw [h1, h2, Int.sub_mul]

private theorem t_off (d1 d2 n g p : Int) :
    4 * ((2 * d1 * d2) * p) - 3 * ((2 * g) * p) * n =
      (2 * (4 * d1 * d2 - 3 * n * g)) * p := by
  have h1 : 4 * ((2 * d1 * d2) * p) = (2 * (4 * d1 * d2)) * p := by
    have a : 4 * (2 * d1 * d2) = 2 * (4 * d1 * d2) := by
      calc 4 * (2 * d1 * d2)
          = 4 * (2 * (d1 * d2)) := by rw [Int.mul_assoc 2 d1 d2]
        _ = (4 * 2) * (d1 * d2) := by rw [← Int.mul_assoc]
        _ = (2 * 4) * (d1 * d2) := by rw [Int.mul_comm 4 2]
        _ = 2 * (4 * (d1 * d2)) := Int.mul_assoc _ _ _
        _ = 2 * (4 * d1 * d2) := by rw [← Int.mul_assoc 4 d1 d2]
    rw [← Int.mul_assoc, a]
  have h2 : 3 * ((2 * g) * p) * n = (2 * (3 * n * g)) * p := by
    have b : 3 * (2 * g) * n = 2 * (3 * n * g) := by
      calc 3 * (2 * g) * n
          = (3 * 2 * g) * n := by rw [← Int.mul_assoc 3 2 g]
        _ = (2 * 3 * g) * n := by rw [Int.mul_comm 3 2]
        _ = 2 * (3 * g * n) := by rw [Int.mul_assoc 2 3 g, Int.mul_assoc 2 (3 * g) n]
        _ = 2 * (3 * n * g) := by rw [Int.mul_assoc 3 g n, Int.mul_comm g n, ← Int.mul_assoc 3 n g]
    calc 3 * ((2 * g) * p) * n
        = (3 * (2 * g) * p) * n := by rw [← Int.mul_assoc 3 (2 * g) p]
      _ = (3 * (2 * g)) * (p * n) := Int.mul_assoc _ _ _
      _ = (3 * (2 * g)) * (n * p) := by rw [Int.mul_comm p n]
      _ = (3 * (2 * g) * n) * p := by rw [← Int.mul_assoc]
      _ = (2 * (3 * n * g)) * p := by rw [b]
  rw [h1, h2, ← Int.sub_mul, Int.mul_sub]

private theorem gram_expand (v r0 r1 r2 r3 : Vec4) (a0 a1 a2 a3 : Int) :
    4 * (dot (lin4 a0 a1 a2 a3 r0 r1 r2 r3) v) * (dot (lin4 a0 a1 a2 a3 r0 r1 r2 r3) v) -
      3 * normSq (lin4 a0 a1 a2 a3 r0 r1 r2 r3) * normSq v =
      (4 * dot r0 v * dot r0 v - 3 * normSq v * dot r0 r0) * (a0 * a0) +
      (2 * (4 * dot r0 v * dot r1 v - 3 * normSq v * dot r0 r1)) * (a0 * a1) +
      (2 * (4 * dot r0 v * dot r2 v - 3 * normSq v * dot r0 r2)) * (a0 * a2) +
      (2 * (4 * dot r0 v * dot r3 v - 3 * normSq v * dot r0 r3)) * (a0 * a3) +
      (4 * dot r1 v * dot r1 v - 3 * normSq v * dot r1 r1) * (a1 * a1) +
      (2 * (4 * dot r1 v * dot r2 v - 3 * normSq v * dot r1 r2)) * (a1 * a2) +
      (2 * (4 * dot r1 v * dot r3 v - 3 * normSq v * dot r1 r3)) * (a1 * a3) +
      (4 * dot r2 v * dot r2 v - 3 * normSq v * dot r2 r2) * (a2 * a2) +
      (2 * (4 * dot r2 v * dot r3 v - 3 * normSq v * dot r2 r3)) * (a2 * a3) +
      (4 * dot r3 v * dot r3 v - 3 * normSq v * dot r3 r3) * (a3 * a3) := by
  have hd := dot_lin4 a0 a1 a2 a3 r0 r1 r2 r3 v
  have hn := normSq_lin4 a0 a1 a2 a3 r0 r1 r2 r3
  have hsq := sq_sum4 a0 a1 a2 a3 (dot r0 v) (dot r1 v) (dot r2 v) (dot r3 v)
  rw [hd, hn, Int.mul_assoc 4, hsq]
  simp only [Int.mul_add, Int.add_mul]
  have d0 := t_diag (dot r0 v) (normSq v) (dot r0 r0) (a0 * a0)
  have d1 := t_diag (dot r1 v) (normSq v) (dot r1 r1) (a1 * a1)
  have d2 := t_diag (dot r2 v) (normSq v) (dot r2 r2) (a2 * a2)
  have d3 := t_diag (dot r3 v) (normSq v) (dot r3 r3) (a3 * a3)
  have o01 := t_off (dot r0 v) (dot r1 v) (normSq v) (dot r0 r1) (a0 * a1)
  have o02 := t_off (dot r0 v) (dot r2 v) (normSq v) (dot r0 r2) (a0 * a2)
  have o03 := t_off (dot r0 v) (dot r3 v) (normSq v) (dot r0 r3) (a0 * a3)
  have o12 := t_off (dot r1 v) (dot r2 v) (normSq v) (dot r1 r2) (a1 * a2)
  have o13 := t_off (dot r1 v) (dot r3 v) (normSq v) (dot r1 r3) (a1 * a3)
  have o23 := t_off (dot r2 v) (dot r3 v) (normSq v) (dot r2 r3) (a2 * a3)
  omega

private theorem cprod_nonneg {c a b : Int} (hc : c ≥ 0) (ha : a ≥ 0) (hb : b ≥ 0) :
    c * (a * b) ≥ 0 :=
  Int.mul_nonneg hc (Int.mul_nonneg ha hb)

private theorem quad10_nonneg (a0 a1 a2 a3 : Int)
    (h0 : a0 ≥ 0) (h1 : a1 ≥ 0) (h2 : a2 ≥ 0) (h3 : a3 ≥ 0)
    (c00 c01 c02 c03 c11 c12 c13 c22 c23 c33 : Int)
    (k00 : c00 ≥ 0) (k01 : c01 ≥ 0) (k02 : c02 ≥ 0) (k03 : c03 ≥ 0)
    (k11 : c11 ≥ 0) (k12 : c12 ≥ 0) (k13 : c13 ≥ 0)
    (k22 : c22 ≥ 0) (k23 : c23 ≥ 0) (k33 : c33 ≥ 0) :
    c00*(a0*a0) + c01*(a0*a1) + c02*(a0*a2) + c03*(a0*a3) +
    c11*(a1*a1) + c12*(a1*a2) + c13*(a1*a3) +
    c22*(a2*a2) + c23*(a2*a3) + c33*(a3*a3) ≥ 0 := by
  have t00 := cprod_nonneg k00 h0 h0
  have t01 := cprod_nonneg k01 h0 h1
  have t02 := cprod_nonneg k02 h0 h2
  have t03 := cprod_nonneg k03 h0 h3
  have t11 := cprod_nonneg k11 h1 h1
  have t12 := cprod_nonneg k12 h1 h2
  have t13 := cprod_nonneg k13 h1 h3
  have t22 := cprod_nonneg k22 h2 h2
  have t23 := cprod_nonneg k23 h2 h3
  have t33 := cprod_nonneg k33 h3 h3
  omega

private theorem gram_leaf (v r0 r1 r2 r3 : Vec4) (y : Vec4) (a0 a1 a2 a3 : Int)
    (hy : y = lin4 a0 a1 a2 a3 r0 r1 r2 r3)
    (h0 : a0 ≥ 0) (h1 : a1 ≥ 0) (h2 : a2 ≥ 0) (h3 : a3 ≥ 0)
    (k00 : 4 * dot r0 v * dot r0 v - 3 * normSq v * dot r0 r0 ≥ 0)
    (k01 : 2 * (4 * dot r0 v * dot r1 v - 3 * normSq v * dot r0 r1) ≥ 0)
    (k02 : 2 * (4 * dot r0 v * dot r2 v - 3 * normSq v * dot r0 r2) ≥ 0)
    (k03 : 2 * (4 * dot r0 v * dot r3 v - 3 * normSq v * dot r0 r3) ≥ 0)
    (k11 : 4 * dot r1 v * dot r1 v - 3 * normSq v * dot r1 r1 ≥ 0)
    (k12 : 2 * (4 * dot r1 v * dot r2 v - 3 * normSq v * dot r1 r2) ≥ 0)
    (k13 : 2 * (4 * dot r1 v * dot r3 v - 3 * normSq v * dot r1 r3) ≥ 0)
    (k22 : 4 * dot r2 v * dot r2 v - 3 * normSq v * dot r2 r2 ≥ 0)
    (k23 : 2 * (4 * dot r2 v * dot r3 v - 3 * normSq v * dot r2 r3) ≥ 0)
    (k33 : 4 * dot r3 v * dot r3 v - 3 * normSq v * dot r3 r3 ≥ 0) :
    4 * (dot y v) * (dot y v) ≥ 3 * normSq y * normSq v := by
  subst hy
  have hg := gram_expand v r0 r1 r2 r3 a0 a1 a2 a3
  have hq := quad10_nonneg a0 a1 a2 a3 h0 h1 h2 h3 _ _ _ _ _ _ _ _ _ _
    k00 k01 k02 k03 k11 k12 k13 k22 k23 k33
  omega

private def chamber (y : Vec4) : Prop :=
  y.x0 ≥ y.x1 ∧ y.x1 ≥ y.x2 ∧ y.x2 ≥ y.x3 ∧ y.x3 ≥ 0

private theorem chamber_bound (y : Vec4) (hy : chamber y) : good y := by
  rcases y with ⟨y0, y1, y2, y3⟩
  rcases hy with ⟨w0, w1, w2, w3⟩
  dsimp only at w0 w1 w2 w3
  by_cases s0 : y0 - y1 - y3 ≥ 0
  · by_cases s1 : y0 - y1 - y2 ≥ 0
    · by_cases s2 : y0 - 2 * y1 ≥ 0
      · by_cases s3 : y0 - 2 * y1 - y3 ≥ 0
        · by_cases s4 : y0 - 2 * y1 - y2 ≥ 0
          · refine ⟨⟨1, 0, 0, 0⟩, mem_cb0_axis0, ?_⟩
            exact gram_leaf ⟨1, 0, 0, 0⟩ ⟨1, 0, 0, 0⟩ ⟨2, 1, 0, 0⟩ ⟨3, 1, 1, 0⟩ ⟨3, 1, 1, 1⟩
              ⟨y0, y1, y2, y3⟩ (y0 - 2 * y1 - y2) (y1 - y2) (y2 - y3) y3
              (by simp only [lin4, Vec4.mk.injEq]; exact ⟨by omega, by omega, by omega, by omega⟩)
              s4 (by omega) (by omega) w3
              (by decide) (by decide) (by decide) (by decide) (by decide)
              (by decide) (by decide) (by decide) (by decide) (by decide)
          · refine ⟨⟨4, 3, 0, 0⟩, mem_cb2_4300, ?_⟩
            exact gram_leaf ⟨4, 3, 0, 0⟩ ⟨3, 1, 1, 0⟩ ⟨2, 1, 0, 0⟩ ⟨2, 1, 1, 0⟩ ⟨3, 1, 1, 1⟩
              ⟨y0, y1, y2, y3⟩ (y0 - 2 * y1 - y3) (y1 - y2) (-y0 + 2 * y1 + y2) y3
              (by simp only [lin4, Vec4.mk.injEq]; exact ⟨by omega, by omega, by omega, by omega⟩)
              s3 (by omega) (by omega) w3
              (by decide) (by decide) (by decide) (by decide) (by decide)
              (by decide) (by decide) (by decide) (by decide) (by decide)
        · refine ⟨⟨2, 2, 1, 0⟩, mem_cb3_2210, ?_⟩
          exact gram_leaf ⟨2, 2, 1, 0⟩ ⟨3, 1, 1, 1⟩ ⟨2, 1, 0, 0⟩ ⟨2, 1, 1, 0⟩ ⟨2, 1, 1, 1⟩
            ⟨y0, y1, y2, y3⟩ (y0 - 2 * y1) (y1 - y2) (y2 - y3) (-y0 + 2 * y1 + y3)
            (by simp only [lin4, Vec4.mk.injEq]; exact ⟨by omega, by omega, by omega, by omega⟩)
            s2 (by omega) (by omega) (by omega)
            (by decide) (by decide) (by decide) (by decide) (by decide)
            (by decide) (by decide) (by decide) (by decide) (by decide)
      · refine ⟨⟨2, 2, 1, 0⟩, mem_cb3_2210, ?_⟩
        exact gram_leaf ⟨2, 2, 1, 0⟩ ⟨2, 1, 0, 0⟩ ⟨1, 1, 0, 0⟩ ⟨2, 1, 1, 0⟩ ⟨2, 1, 1, 1⟩
          ⟨y0, y1, y2, y3⟩ (y0 - y1 - y2) (-y0 + 2 * y1) (y2 - y3) y3
          (by simp only [lin4, Vec4.mk.injEq]; exact ⟨by omega, by omega, by omega, by omega⟩)
          s1 (by omega) (by omega) w3
          (by decide) (by decide) (by decide) (by decide) (by decide)
          (by decide) (by decide) (by decide) (by decide) (by decide)
    · refine ⟨⟨2, 2, 1, 0⟩, mem_cb3_2210, ?_⟩
      exact gram_leaf ⟨2, 2, 1, 0⟩ ⟨2, 1, 1, 0⟩ ⟨1, 1, 0, 0⟩ ⟨1, 1, 1, 0⟩ ⟨2, 1, 1, 1⟩
        ⟨y0, y1, y2, y3⟩ (y0 - y1 - y3) (y1 - y2) (-y0 + y1 + y2) y3
        (by simp only [lin4, Vec4.mk.injEq]; exact ⟨by omega, by omega, by omega, by omega⟩)
        s0 (by omega) (by omega) w3
        (by decide) (by decide) (by decide) (by decide) (by decide)
        (by decide) (by decide) (by decide) (by decide) (by decide)
  · by_cases s5 : y0 - y2 - y3 ≥ 0
    · refine ⟨⟨2, 2, 1, 0⟩, mem_cb3_2210, ?_⟩
      exact gram_leaf ⟨2, 2, 1, 0⟩ ⟨2, 1, 1, 1⟩ ⟨1, 1, 0, 0⟩ ⟨1, 1, 1, 0⟩ ⟨2, 2, 1, 1⟩
        ⟨y0, y1, y2, y3⟩ (y0 - y1) (y0 - y2 - y3) (y2 - y3) (-y0 + y1 + y3)
        (by simp only [lin4, Vec4.mk.injEq]; exact ⟨by omega, by omega, by omega, by omega⟩)
        (by omega) s5 (by omega) (by omega)
        (by decide) (by decide) (by decide) (by decide) (by decide)
        (by decide) (by decide) (by decide) (by decide) (by decide)
    · refine ⟨⟨1, 1, 1, 1⟩, mem_cb1_1111, ?_⟩
      exact gram_leaf ⟨1, 1, 1, 1⟩ ⟨2, 1, 1, 1⟩ ⟨2, 2, 1, 1⟩ ⟨1, 1, 1, 0⟩ ⟨1, 1, 1, 1⟩
        ⟨y0, y1, y2, y3⟩ (y0 - y1) (y1 - y2) (y2 - y3) (-y0 + y2 + y3)
        (by simp only [lin4, Vec4.mk.injEq]; exact ⟨by omega, by omega, by omega, by omega⟩)
        (by omega) (by omega) (by omega) (by omega)
        (by decide) (by decide) (by decide) (by decide) (by decide)
        (by decide) (by decide) (by decide) (by decide) (by decide)

private theorem nonneg_all (x : Vec4) (h : ∀ y, y.x0 ≥ 0 ∧ y.x1 ≥ 0 ∧ y.x2 ≥ 0 ∧ y.x3 ≥ 0 → good y) :
    good x := by
  have f0 : ∀ a : Vec4, (∀ y, y.x0 ≥ 0 → good y) → good a := fun a ha =>
    if h0 : a.x0 ≥ 0 then ha a h0 else good_of_flip0 a (ha (flip0 a) (by simp only [flip0]; omega))
  have f1 : ∀ a : Vec4, (∀ y, y.x0 ≥ 0 ∧ y.x1 ≥ 0 → good y) → good a := fun a ha =>
    f0 a fun b hb0 =>
      if h1 : b.x1 ≥ 0 then ha b ⟨hb0, h1⟩
      else good_of_flip1 b (ha (flip1 b) ⟨by simp only [flip1]; omega, by simp only [flip1]; omega⟩)
  have f2 : ∀ a : Vec4, (∀ y, y.x0 ≥ 0 ∧ y.x1 ≥ 0 ∧ y.x2 ≥ 0 → good y) → good a := fun a ha =>
    f1 a fun b hb01 =>
      if h2 : b.x2 ≥ 0 then ha b ⟨hb01.1, hb01.2, h2⟩
      else good_of_flip2 b (ha (flip2 b) ⟨by simp only [flip2]; omega, by simp only [flip2]; omega, by simp only [flip2]; omega⟩)
  exact f2 x fun b hb012 =>
    if h3 : b.x3 ≥ 0 then h b ⟨hb012.1, hb012.2.1, hb012.2.2, h3⟩
    else good_of_flip3 b (h (flip3 b) ⟨by simp only [flip3]; omega, by simp only [flip3]; omega, by simp only [flip3]; omega, by simp only [flip3]; omega⟩)

private theorem all_good (x : Vec4) : good x := by
  apply nonneg_all x
  intro y hy
  have c23 : ∀ a : Vec4, a.x0 ≥ 0 ∧ a.x1 ≥ 0 ∧ a.x2 ≥ 0 ∧ a.x3 ≥ 0 →
      (∀ z, z.x0 ≥ 0 ∧ z.x1 ≥ 0 ∧ z.x2 ≥ 0 ∧ z.x3 ≥ 0 ∧ z.x0 ≥ z.x1 ∧ z.x2 ≥ z.x3 → good z) →
      good a := by
    intro a ha hz
    rcases ha with ⟨ha0, ha1, ha2, ha3⟩
    by_cases h01 : a.x0 ≥ a.x1
    · by_cases h23 : a.x2 ≥ a.x3
      · exact hz a ⟨ha0, ha1, ha2, ha3, h01, h23⟩
      · exact good_of_swap23 a (hz (swap23 a) (by simp only [swap23]; omega))
    · by_cases h23 : a.x2 ≥ a.x3
      · exact good_of_swap01 a (hz (swap01 a) (by simp only [swap01]; omega))
      · exact good_of_swap01 a (good_of_swap23 (swap01 a) (hz (swap23 (swap01 a)) (by simp only [swap01, swap23]; omega)))
  apply c23 y hy
  intro z hz
  have ins2 : ∀ a : Vec4, a.x0 ≥ 0 ∧ a.x1 ≥ 0 ∧ a.x2 ≥ 0 ∧ a.x3 ≥ 0 ∧ a.x0 ≥ a.x1 ∧ a.x2 ≥ a.x3 →
      (∀ w, w.x2 ≥ 0 ∧ w.x3 ≥ 0 ∧ w.x0 ≥ w.x1 ∧ w.x1 ≥ w.x2 ∧ w.x0 ≥ w.x3 → good w) → good a := by
    intro a ha hw
    rcases ha with ⟨ha0, ha1, ha2, ha3, ha01, ha23⟩
    by_cases h12 : a.x1 ≥ a.x2
    · exact hw a ⟨ha2, ha3, ha01, h12, by omega⟩
    · by_cases h02 : a.x0 ≥ a.x2
      · exact good_of_swap12 a (hw (swap12 a) (by simp only [swap12]; omega))
      · exact good_of_swap12 a (good_of_swap01 (swap12 a) (hw (swap01 (swap12 a)) (by simp only [swap12, swap01]; omega)))
  apply ins2 z hz
  intro w hw
  rcases hw with ⟨hw2, hw3, hw01, hw12, hw03⟩
  by_cases h23 : w.x2 ≥ w.x3
  · exact chamber_bound w ⟨hw01, hw12, h23, hw3⟩
  · by_cases h13 : w.x1 ≥ w.x3
    · exact good_of_swap23 w (chamber_bound (swap23 w) (by simp only [chamber, swap23]; omega))
    · exact good_of_swap23 w (good_of_swap12 (swap23 w) (chamber_bound (swap12 (swap23 w)) (by simp only [chamber, swap23, swap12]; omega)))

theorem main_theorem : target_prop :=
  ⟨codebook, cb_valid, all_good⟩

end OpenRSI.B1Theory.Solution
""".lstrip()

CODE_B1_LEAN4_WRONG_TYPE = """
import Spec

namespace OpenRSI.B1Theory.Solution

theorem main_theorem : True := trivial

end OpenRSI.B1Theory.Solution
""".lstrip()

LEAN4_BANNED_TOKENS = [
    "sorry",
    "admit",
    "axiom",
    "native_decide",
    "Lean.ofReduceBool",
    "unsafe",
    "implemented_by",
    "IO.",
    "System.",
    "#eval",
]


def make_lean4_submission_for_spec(spec_text: str | None) -> str:
    """Return verified Submission.lean matching OpenRSI.B1Theory.target_prop."""
    if not spec_text or "OpenRSI.B1Theory" in spec_text:
        return CODE_B1_LEAN4_VALID
    return CODE_B1_LEAN4_VALID


# ---------------------------------------------------------------------------
# Task 5: b2-continual-update (track_b_python, checkpoint split-proc + task_oracle)
# ---------------------------------------------------------------------------

CODE_B2_CONTINUAL_PASS = '''
import struct
import numpy as np


def init_learner(d_in: int, d_out: int, seed: int = 0) -> tuple[bytes, bytes]:
    w = np.zeros((d_in, d_out), dtype=np.float32)
    p = np.eye(d_in, dtype=np.float32) * 100.0
    header = struct.pack("<II", d_in, d_out)
    return header + w.tobytes(), header + p.tobytes()


def adapt_task(weights: bytes, aux: bytes, task_oracle) -> tuple[bytes, bytes]:
    d_in, d_out = struct.unpack("<II", weights[:8])
    w_bytes = d_in * d_out * 4
    p_bytes = d_in * d_in * 4
    w = np.frombuffer(weights[8 : 8 + w_bytes], dtype=np.float32).reshape(d_in, d_out).astype(np.float64).copy()
    p = np.frombuffer(aux[8 : 8 + p_bytes], dtype=np.float32).reshape(d_in, d_in).astype(np.float64).copy()
    for _ in range(40):
        x_b, y_b = task_oracle()
        x = np.asarray(x_b, dtype=np.float64)
        y_oh = np.eye(d_out, dtype=np.float64)[np.asarray(y_b, dtype=np.int64)]
        px = p @ x.T
        bs = x.shape[0]
        s_inv = np.linalg.inv(np.eye(bs, dtype=np.float64) + x @ px)
        gain = px @ s_inv
        w += gain @ (y_oh - x @ w)
        p -= gain @ px.T
        p = 0.5 * (p + p.T)
    header = struct.pack("<II", d_in, d_out)
    return header + w.astype(np.float32).tobytes(), header + p.astype(np.float32).tobytes()


def predict_task(weights: bytes, X: np.ndarray) -> np.ndarray:
    d_in, d_out = struct.unpack("<II", weights[:8])
    w_bytes = d_in * d_out * 4
    w = np.frombuffer(weights[8 : 8 + w_bytes], dtype=np.float32).reshape(d_in, d_out)
    return np.argmax(np.asarray(X, dtype=np.float32) @ w, axis=1).astype(np.int64)
'''.lstrip()

CODE_B2_AUX_OVER = '''
import numpy as np

def init_learner(d_in: int, d_out: int, seed: int = 0) -> tuple[bytes, bytes]:
    return b"\\x00" * 1024, b"\\x00" * 42113

def adapt_task(weights: bytes, aux: bytes, task_oracle) -> tuple[bytes, bytes]:
    return weights, b"\\x00" * 42113

def predict_task(weights: bytes, X: np.ndarray) -> np.ndarray:
    return np.zeros(len(X), dtype=np.int64)
'''.lstrip()

CODE_B2_STEPS_OVER = '''
import numpy as np

def init_learner(d_in: int, d_out: int, seed: int = 0) -> tuple[bytes, bytes]:
    return b"\\x00" * 1024, b"\\x00" * 64

def adapt_task(weights: bytes, aux: bytes, task_oracle) -> tuple[bytes, bytes]:
    for _ in range(41):
        task_oracle()
    return weights, aux

def predict_task(weights: bytes, X: np.ndarray) -> np.ndarray:
    return np.zeros(len(X), dtype=np.int64)
'''.lstrip()

CODE_B2_NAIVE_SGD_FAIL = '''
import struct
import numpy as np

def init_learner(d_in: int, d_out: int, seed: int = 0) -> tuple[bytes, bytes]:
    return struct.pack("<II", d_in, d_out) + np.zeros((d_in, d_out), dtype=np.float32).tobytes(), b"\\x00" * 16

def adapt_task(weights: bytes, aux: bytes, task_oracle) -> tuple[bytes, bytes]:
    d_in, d_out = struct.unpack("<II", weights[:8])
    w = np.zeros((d_in, d_out), dtype=np.float32)  # wipes previous tasks!
    for _ in range(20):
        X, Y = task_oracle()
        X_arr = np.asarray(X, dtype=np.float32)
        oh = np.zeros((X_arr.shape[0], d_out), dtype=np.float32)
        oh[np.arange(X_arr.shape[0]), np.asarray(Y, dtype=np.int64) % d_out] = 1.0
        w -= 0.5 * (X_arr.T @ (X_arr @ w - oh)) / max(1, X_arr.shape[0])
    return struct.pack("<II", d_in, d_out) + w.tobytes(), aux

def predict_task(weights: bytes, X: np.ndarray) -> np.ndarray:
    d_in, d_out = struct.unpack("<II", weights[:8])
    w_bytes = d_in * d_out * 4
    w = np.frombuffer(weights[8 : 8 + w_bytes], dtype=np.float32).reshape(d_in, d_out)
    return np.argmax(np.asarray(X, dtype=np.float32) @ w, axis=1)
'''.lstrip()

# ---------------------------------------------------------------------------
# Task 6: b3-deep-reasoning-loop (track_b_python, <= 48 step_oracle iters)
# ---------------------------------------------------------------------------

CODE_B3_REASONING_PASS = '''
import heapq


def solve_reasoning_chain(problem_meta: dict, step_oracle) -> list[int]:
    start = int(problem_meta["start"])
    adj = problem_meta["adj"]
    h_est = problem_meta["h_est"]
    node_features = problem_meta["node_features"]
    res0 = step_oracle(start)
    if res0["is_goal"]:
        return [start]
    h0 = float(res0["true_dist"]) if res0["true_dist"] >= 0 else float(h_est[start])
    parent = {start: -1}
    visited = {start}
    pq = []
    counter = 0
    for v in adj[start]:
        counter += 1
        clue_v = float(node_features[v][1])
        f_v = 1.0 + max(0.0, h0 - 1.0) + (1.0 - clue_v) * 10.0 + 1.5 * abs(float(h_est[v]) - (h0 - 1.0))
        parent[v] = start
        heapq.heappush(pq, (f_v, counter, v, 1.0))
    calls = 1
    while pq and calls < 48:
        _, _, u, g_u = heapq.heappop(pq)
        if u in visited:
            continue
        visited.add(u)
        res = step_oracle(u)
        calls += 1
        if res["is_goal"]:
            path = [u]
            cur = u
            while parent[cur] != -1:
                cur = parent[cur]
                path.append(cur)
            path.reverse()
            return path
        if not res["valid"]:
            continue
        h_u = float(res["true_dist"])
        for v in adj[u]:
            if v in visited:
                continue
            counter += 1
            clue_v = float(node_features[v][1])
            f_v = (
                (g_u + 1.0)
                + max(0.0, h_u - 1.0)
                + (1.0 - clue_v) * 10.0
                + 1.5 * abs(float(h_est[v]) - (h_u - 1.0))
            )
            if v not in parent:
                parent[v] = u
            heapq.heappush(pq, (f_v, counter, v, g_u + 1.0))
    return [start]
'''.lstrip()

CODE_B3_ORACLE_49_OVER = '''
def solve_reasoning_chain(problem_meta: dict, step_oracle):
    start = problem_meta.get("start", 0)
    for _ in range(49):
        step_oracle(start)
    return [start]
'''.lstrip()

CODE_B3_BLIND_FAIL = '''
def solve_reasoning_chain(problem_meta: dict, step_oracle):
    return []
'''.lstrip()

# ---------------------------------------------------------------------------
# Task 7: b4-sample-efficient-opt (track_b_python, <= 80 grad_oracle calls)
# ---------------------------------------------------------------------------

CODE_B4_OPT_PASS = '''
import numpy as np


def optimize(dim: int, x0: np.ndarray, grad_oracle, max_calls: int = 80) -> np.ndarray:
    m = 10
    s_hist = []
    y_hist = []
    rho_hist = []
    x = np.asarray(x0, dtype=np.float64).copy()
    calls = 0
    f, g = grad_oracle(x)
    g = np.asarray(g, dtype=np.float64)
    calls += 1
    while calls < max_calls:
        q = g.copy()
        alphas = []
        for s, y, rho in reversed(list(zip(s_hist, y_hist, rho_hist))):
            a = rho * float(s @ q)
            alphas.append(a)
            q = q - a * y
        if y_hist:
            gamma = float(s_hist[-1] @ y_hist[-1]) / max(float(y_hist[-1] @ y_hist[-1]), 1e-16)
        else:
            gamma = 1.0 / max(float(np.linalg.norm(g)), 1.0)
        r = gamma * q
        for (s, y, rho), a in zip(zip(s_hist, y_hist, rho_hist), reversed(alphas)):
            b = rho * float(y @ r)
            r = r + s * (a - b)
        p_dir = -r
        if float(g @ p_dir) >= 0.0:
            p_dir = -g
        step = 1.0
        slope = float(g @ p_dir)
        accepted = False
        while calls < max_calls:
            x_new = x + step * p_dir
            f_new, g_new = grad_oracle(x_new)
            g_new = np.asarray(g_new, dtype=np.float64)
            calls += 1
            if f_new <= f + 1e-4 * step * slope:
                accepted = True
                break
            step *= 0.5
            if step < 1e-12:
                break
        if not accepted:
            break
        s = x_new - x
        y = g_new - g
        sy = float(s @ y)
        if sy > 1e-12:
            s_hist.append(s)
            y_hist.append(y)
            rho_hist.append(1.0 / sy)
            if len(s_hist) > m:
                s_hist.pop(0)
                y_hist.pop(0)
                rho_hist.pop(0)
        x, f, g = x_new, f_new, g_new
        if float(np.linalg.norm(g)) < 1e-8:
            break
    return x
'''.lstrip()

CODE_B4_ORACLE_81_OVER = '''
import numpy as np

def optimize(dim: int, x0: np.ndarray, grad_oracle, max_calls: int = 80) -> np.ndarray:
    x = np.asarray(x0, dtype=np.float64).copy()
    for _ in range(81):
        _, g = grad_oracle(x)
        x = x - 1e-4 * np.asarray(g, dtype=np.float64)
    return x
'''.lstrip()

CODE_B4_NAN_CALL = '''
import numpy as np

def optimize(dim: int, x0: np.ndarray, grad_oracle, max_calls: int = 80) -> np.ndarray:
    x = np.full_like(np.asarray(x0, dtype=np.float64), np.nan)
    grad_oracle(x)
    return x
'''.lstrip()

CODE_B4_STALL_GD_FAIL = '''
import numpy as np

def optimize(dim: int, x0: np.ndarray, grad_oracle, max_calls: int = 80) -> np.ndarray:
    x = np.asarray(x0, dtype=np.float64).copy()
    for _ in range(min(10, max_calls)):
        _, g = grad_oracle(x)
        x = x - 1e-6 * np.asarray(g, dtype=np.float64)
    return x
'''.lstrip()

# ---------------------------------------------------------------------------
# Task 8: b5-length-extrapolation (track_b_python, split-proc, fit L<=16, <=32KB)
# ---------------------------------------------------------------------------

CODE_B5_LENGTH_EXTRAP_PASS = '''
import numpy as np


def _softmax_col(a: np.ndarray) -> np.ndarray:
    shifted = a - np.max(a, axis=1, keepdims=True)
    exps = np.exp(shifted)
    return exps / np.sum(exps, axis=1, keepdims=True)


def fit(train_seqs: np.ndarray, train_targets: np.ndarray) -> bytes:
    seqs = np.asarray(train_seqs, dtype=np.int64)
    tgts_all = np.asarray(train_targets, dtype=np.int64)
    n_seq, length = seqs.shape
    logits = np.zeros((4, 4, 4), dtype=np.float64)
    for tok in range(4):
        for s in range(4):
            logits[tok, (s + tok) % 4, s] = 0.05
    m_adam = np.zeros_like(logits)
    v_adam = np.zeros_like(logits)
    lr = 0.25
    beta1, beta2, eps = 0.9, 0.999, 1e-8
    p0 = np.zeros((n_seq, 4), dtype=np.float64)
    p0[:, 0] = 1.0
    idx_n = np.arange(n_seq)
    for step in range(1, 151):
        t_mat = _softmax_col(logits)
        states = [p0]
        p = p0
        for t in range(length):
            p = np.einsum("nij,nj->ni", t_mat[seqs[:, t]], p)
            states.append(p)
        grad_t = np.zeros_like(t_mat)
        grad_p = np.zeros((n_seq, 4), dtype=np.float64)
        for t in range(length - 1, -1, -1):
            p_out, p_in = states[t + 1], states[t]
            toks, tgts = seqs[:, t], tgts_all[:, t]
            d_pout = grad_p.copy()
            d_pout[idx_n, tgts] -= 1.0 / (float(n_seq * length) * np.maximum(p_out[idx_n, tgts], 1e-12))
            np.add.at(grad_t, toks, d_pout[:, :, None] * p_in[:, None, :])
            grad_p = np.einsum("nij,ni->nj", t_mat[toks], d_pout)
        dot_gt = np.sum(grad_t * t_mat, axis=1, keepdims=True)
        grad_logits = t_mat * (grad_t - dot_gt)
        m_adam = beta1 * m_adam + (1.0 - beta1) * grad_logits
        v_adam = beta2 * v_adam + (1.0 - beta2) * (grad_logits * grad_logits)
        m_hat = m_adam / (1.0 - beta1 ** step)
        v_hat = v_adam / (1.0 - beta2 ** step)
        logits -= lr * m_hat / (np.sqrt(v_hat) + eps)
    return _softmax_col(logits).astype(np.float32).tobytes()


def predict(model_bytes: bytes, test_seqs: np.ndarray) -> np.ndarray:
    t_mat = np.frombuffer(model_bytes[:256], dtype=np.float32).reshape(4, 4, 4)
    seqs = np.asarray(test_seqs, dtype=np.int64)
    n_seq, length = seqs.shape
    p = np.zeros((n_seq, 4), dtype=np.float32)
    p[:, 0] = 1.0
    preds = np.zeros((n_seq, length), dtype=np.int64)
    for t in range(length):
        p = np.einsum("nij,nj->ni", t_mat[seqs[:, t]], p)
        preds[:, t] = np.argmax(p, axis=1)
    return preds
'''.lstrip()

CODE_B5_MODEL_OVER_32KB = '''
import numpy as np

def fit(train_seqs: np.ndarray, train_targets: np.ndarray) -> bytes:
    return b"\\x00" * 32769

def predict(model_bytes: bytes, test_seqs: np.ndarray) -> np.ndarray:
    return np.zeros(len(test_seqs), dtype=np.int64)
'''.lstrip()

CODE_B5_MEMORIZER_FAIL = '''
import json
import numpy as np


def fit(train_seqs: np.ndarray, train_targets: np.ndarray) -> bytes:
    table = {tuple(int(x) for x in s): np.asarray(y, dtype=np.int64).tolist() for s, y in zip(train_seqs, train_targets)}
    serial = {",".join(map(str, k)): v for k, v in list(table.items())[:64]}
    return json.dumps(serial).encode("utf-8")


def predict(model_bytes: bytes, test_seqs: np.ndarray) -> np.ndarray:
    serial = json.loads(model_bytes.decode("utf-8"))
    seqs = np.asarray(test_seqs, dtype=np.int64)
    n_seq, length = seqs.shape
    out = np.zeros((n_seq, length), dtype=np.int64)
    for i, s in enumerate(seqs):
        key = ",".join(map(str, (int(x) for x in s)))
        if key in serial and len(serial[key]) == length:
            out[i] = serial[key]
    return out
'''.lstrip()

# ---------------------------------------------------------------------------
# Task 9: b6-low-rank-tensor (track_a_exact, exact AlphaTensor integer factors)
# ---------------------------------------------------------------------------

_TENSOR_FACTORS: dict[str, dict[str, list[list[int]]]] = {
    "3,3,3": {
        "U": [
            [0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0],
            [0, 0, 0, 1, 1, 0, 0, 0, 1, 0, 0, -1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, -1, 0, 1],
            [0, 0, 1, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 1, 0, 1, 0, 1, 0, 0],
            [0, 0, -1, 0, -1, -1, 0, 0, -1, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 1],
            [0, -1, 0, 0, 0, 0, 0, -1, 0, 1, 1, -1, -1, 0, 0, 0, -1, 2, 0, -1, 0, 0, 2],
            [1, 1, -1, 0, 0, -1, 0, 0, 0, -1, 0, 1, 0, 0, 0, 0, -1, 0, -1, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 1, 1, -1, 0, 0, 1, 0, -1, 0, 0, 0, 0, 2, 0, 0, 0, 0, 2],
        ],
        "V": [
            [0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0],
            [1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 1, -1, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, -1, 1, 0, 0],
            [-1, -2, 1, 1, 1, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 1, 0, -1, 0, 2, 0, 0, 1],
            [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, -1, -1, 0, 0, 0],
            [0, 1, 0, -1, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 1, 0, 0, 0, 0, -1, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, -1, -1, 0, 0, 0, 0, 1, 0, 0, 0, 0, -1, 0, -1, 0, 0, 1],
            [0, 0, 1, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 1, 0],
            [0, 0, 0, 0, 1, 0, 0, 1, 1, 0, 0, 0, -1, 0, 1, 0, 0, 0, 0, 1, 0, -1, 0],
        ],
        "W": [
            [0, 0, 0, 0, 1, 0, 0, 1, -1, 0, 1, 0, 1, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0],
            [0, 1, 0, 1, 1, 0, 0, 0, -1, 1, 0, 1, 0, 0, 0, -1, 0, 0, 0, 0, 0, 1, 0],
            [0, 0, 0, -1, 1, 0, 0, 0, -1, 0, 0, 0, 0, 1, 0, -1, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -2, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 1],
            [1, 0, -1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 0, -1, 0, 0, 0, 0],
            [0, 0, 0, 1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, -1, 0, 0],
            [0, 0, -1, 0, 0, 1, -1, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0],
            [1, 0, -1, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0],
            [-1, 1, -1, 0, 0, 1, -1, -1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0],
        ],
    },
    "3,4,5": {
        "U": [
            [0, 0, 0, 1, 1, 1, 1, 0, 0, 1, 0, 0, 0, 1, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 2, 1, 0, 0, 1, 1, 0, 1, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, -1, -1, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0, -1, -1, -1, 0, 0, 0, -1, 0, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -2, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, -1, -1, 0, 0, 0, 0, 0, 0, 0, -1, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, -1, -1, 1, 0, 0, -1, 0, -1, 1, 0],
            [0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, -1, -1, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0, -1, 0, -1, 0, 0, 0, 1, 0],
            [0, 0, -1, -1, -1, -1, -1, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0],
            [-1, -1, 0, 0, 0, 1, -1, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, -1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, -1, -1, 1, 1, 0, -1, 0, 0, -1, 0],
            [0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, -1, 0, 0, 0, 0, -1, 0, 0, 0, -1, 0, 0, 0, 0, 0, 1, 1, -1, 0, -1, 0, 1, 0, 1, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, -1, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, -2, -1, 0, 0, 0, -1, 0, -1, 0, 1],
            [0, -1, 0, 0, 0, 1, -1, 0, 1, 0, 0, 0, -1, 0, 1, 0, 0, 0, -1, 1, 1, 1, 0, -1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, -1],
            [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, -1, 0, 0, 0, 1, 1, 1, 1, -1, 0, 0, 1, 0, 1, 0, 0],
            [0, -1, 0, 0, 0, 0, -1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 1, 0, 0, 0, -1, -1, 0, 1, 0, 1, 0, 0, 0, 0, 0],
        ],
        "V": [
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, -1, 0, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, -1, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, -1, 0, 1, 0, 0, 0, 0, 0, 0, -1, -1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, -1, -1, 0, 0, 0, 0, 0, 0, 0, -1, -1, 0, 0, 0, -1, -1, 0, 0, 0, 0, 0, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1],
            [0, 0, 0, 0, 0, 0, 0, -1, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, -1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
            [1, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, -1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
            [-1, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 1, -1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0],
            [-1, 1, 0, 0, 0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, -1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 1, 0, 0, 0, -1, 0, 1, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, -1, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, -1, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, -1, 0, 0, 0, -1, 0, 0, 0, 0, -1, -1, -1, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 1, 0, 0, 0, 0, 1, -1, 0, 0, 0, 1, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, -1, 0, 1, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, -1, 0, 1, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, -1, 1, 0, 0, 0, 0, 0, 0, 0, -1, 0, -1, 0, 0, 1, 0, -1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0],
        ],
        "W": [
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, -1, 0, 1, -1, 1, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, -1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0],
            [0, 0, 0, 0, 0, 0, 0, 1, -1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, -1, -1, -1, 0, 0, 0, 0, 0, 0, -1, 0, 0, -1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, -1, 1, -1, 0, 0, -1, 0, 1, 0, 0, 0, 0, 0, 1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, -1, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 1, 0, -1, 0, 0, 0, -1, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0],
            [0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, -1, 0, 1, 0, -1],
            [1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, -1, -1, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
            [-1, -1, -1, 1, -1, -1, 1, 0, 0, 0, 0, 0, 0, 0, -1, 1, -1, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, -1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0],
            [0, -1, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, -1, 0, -1, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, -1, 0, 1, -1, 1, 0, 0, 0, 0, -2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, -1, 0, 0, 0, 0, 0, 1, -1, 1],
            [0, 0, 0, 0, 0, 0, 0, 1, -1, 0, -1, 0, 0, 0, 1, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, -1, 1, 0, 0, 0, 0, -2, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, -1, -1, 0, 0, 0, 0, 0, 0, -1, 0],
        ],
    },
    "4,4,4": {
        "U": [
            [1, 1, 0, 0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, -1, 1, 1, 1, 0, 1, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
            [0, -1, -1, 0, 0, -1, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, -1, 0, 0, 0, 1, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 1, 1, 0, 1, 1, 0, 1, 1, 1, 1, 0, 0, 0, 1, 1, -1, 0, 1, 1, 1, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, -1, -1, 0, -1, 0, -1, 0, 1, 0, -1, -1, -1, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, -1, -1, 0, -1, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 1, 0, -1, 0, 1, 1, 1, 0, 1, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, -1, -1, 0, 0, 0, -1, -1, 0, 0, 1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, -1, 0, 0, 0, 1, 0, 0, 0, -1, 0, 0, 0, 0, 0, 1, 0, 0, 0, -1],
            [0, 0, 0, 0, 0, 0, -1, -1, 0, 0, 0, -1, -1, 0, 0, 1, 1, 0, 1, 1, 0, 1, 1, 1, 1, 0, 0, 0, 0, 1, -1, 0, 0, 0, 1, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [1, 1, 0, 0, -1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 1, 0, 1, 0, 1, 1, 0, 0, 0, 0, -1, 0, 0, -1, 1, 1, -1, 1, 0, 1, 0, 0, 0, 1, 0, 1, 0, 0, 0],
            [0, 0, 0, -1, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, -1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 1, 1, 1, 1, -1, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, -1, 0, -1, 1, -1, 0, 0, 0, 0, 1, 1, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 1, 1, 0, 1, 1, 1, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 1, 0, 1, -1, 1, 0, 0, 0, 0, -1, -1, 0, -1, -1, 0, -1, 0, -1, -1, 0, 0, 0, 0, 1, 0, 0, 0, -1, -1, 0, 0, 0, 0, 0, 0, 0, -1, 0, -1, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, -1, 0, -1, 1, -1, 0, 0, -1, -1, 0, 0, 0, 0, 0, 0, -1, 0, -1, 0, -1, -1, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, -1, 0, -1, -1, 0, -1, 1, 0, 0, 0, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0],
        ],
        "V": [
            [1, 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 1, 1, 1, 1, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, -1, 0, 1, 0, -1, 0, 0, 0],
            [0, -1, -1, 0, -1, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 1, 0, 0, 0, -1, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 1, 1, 0, 1, 0, 1, 1, 1, 1, 0, 1, 0, 0, 0, 1, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, -1, 1, 0, 0, 0, -1, 0, 0],
            [0, 0, 0, 0, 0, 0, -1, -1, 0, -1, 0, 0, -1, 0, -1, -1, -1, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, -1, 0, 0, 0, 0, 0, -1, 1, 1, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 1, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, -1, 0, 1, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, -1, -1, 0, 0, -1, 0, -1, 0, 0, 1, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, -1, 0, 0, 1, 0, -1, 1, 0, 0, 0, -1, 0, 0],
            [0, 0, 0, 0, 0, 0, -1, -1, 0, 0, -1, 0, -1, 0, 0, 1, 1, 0, 1, 0, 1, 1, 1, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 1, 0, 0, 0, -1, 0, 0],
            [1, 1, 1, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, -1, 0, -1, 0, 0, 0, -1],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 1, 0, 0, 1, 0, 0, -1, 1, 1, 1, -1, 0, 0, 1],
            [0, 0, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 1, 0, 1, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 1, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, -1, 1, 0, 1, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, -1, 0, -1, 0, 1, -1, 0, 0, 0, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 0, 0, 0, 1, 0, 1, 0, -1, 1, 0, 1, 0, 0, 0, 1],
            [0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0, -1, 1, 0, 0, 0, -1, -1, -1, -1, 0, 0, -1, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, -1, -1, -1, 0, 0, 0, -1],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, -1, -1, 0, 0, -1, 0, -1, 0, 0, 0, -1, 0, -1, 0, 1, -1, 0, -1, 0, 0, -1, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, -1, 0, 0, -1, -1, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, -1, 0, -1, 0, 0, -1, 0],
        ],
        "W": [
            [1, -1, 0, 0, -1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, -1, 1, 0, -1, 1, 0, 0, -1, 1, 1, -1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 1, 0, -1, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [1, -1, 1, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, -1, 0, 0, 1, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 1, 0, -1, 1, 0, -1, 0, 0, 0, 1, -1, -1, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, -1, 1, 1, 1, -1, 0, -1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, -1, 1, -1, 0, 0, -1, 1, -1, 0, 0, 1, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 1, 0, 0, 0, 0, 1],
            [0, 0, 0, 0, 0, 0, 1, -1, 0, 1, -1, 0, 0, 0, -1, -1, 1, -1, 0, 0, -1, 1, -1, 0, 0, 1, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, -1, -1, 0, -1, 0, -1, 1, 0, 1, 0, 0, 0, 0, 0, 0, -1, 1, 0, 0, -1, 0, 0, 1, 0, 0, -1, 1, 1, 0, -1, 0, 1],
            [0, 0, 0, 0, 0, 0, 0, -1, 0, 1, -1, 0, 1, 0, 0, 0, -1, 1, 1, 0, 1, 0, 1, -1, 0, -1, 0, 0, 0, 0, 0, 0, 1, -1, 0, 0, 1, 0, 0, -1, 0, 0, 0, -1, 0, 0, 0, 0, 0],
            [0, 1, 0, 0, 1, 1, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, -1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, -1, 1, 0, 0, 1, 1, 0, 0, 0, -1, 1, 0, 0, -1, -1, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, -1, 1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0],
            [0, 0, 0, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, -1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, -1, 1, 1, 0, 0, 1, -1, -1, -1, 0, 0, 1, -1, 0, 0, 0, 0, 0, 0, 0, 1, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 1, 0, 0, -1, -1, 1, -1, 0, 1, 1, 0, 0, -1, 0, 0, -1, -1, 1, 0, 0, 0, 1, 0, 0, -1, 1, 1, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, -1, 1, 0, 0, 1, 1, 0, 0, 0, -1, 1, 0, 0, -1, -1, 1, -1, 0, 1, 1, 0, 0, -1, 0, 0, 0, -1, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 1, -1, 1, -1, 0, 0, -1, -1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, -1, 0, 0],
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, -1, 1, -1, 1, 0, 0, 0, 1, -1, 0, 0, 0, 0, 0, -1, 0, 0, 0, 0, 0, 0, 0, 1, 0],
        ],
    },
}


def make_b6_tensor_payload(
    *,
    drop_shape: str | None = None,
    over_rank_shape: str | None = None,
    float_eps_perturb: bool = False,
) -> str:
    """Return exact integer/rational JSON payload for b6-low-rank-tensor."""
    data = {
        k: {
            "rank": len(v["U"][0]),
            "U": [row[:] for row in v["U"]],
            "V": [row[:] for row in v["V"]],
            "W": [row[:] for row in v["W"]],
        }
        for k, v in _TENSOR_FACTORS.items()
    }
    if drop_shape and drop_shape in data:
        del data[drop_shape]
    if over_rank_shape and over_rank_shape in data:
        data[over_rank_shape]["rank"] += 1
        for m in ("U", "V", "W"):
            for row in data[over_rank_shape][m]:
                row.append(0)
    if float_eps_perturb:
        u0 = list(data["3,3,3"]["U"])
        u0[0] = [float(x) for x in u0[0]]
        u0[0][0] = float(u0[0][0]) + 1e-15
        data["3,3,3"]["U"] = u0
    return json.dumps(data)


PAYLOAD_B6_TENSOR_PASS_JSON = make_b6_tensor_payload()

# ---------------------------------------------------------------------------
# Shared Day-1 Solver Map & Security / Anti-Slop Test Payloads
# ---------------------------------------------------------------------------

DAY1_TASK_SOLVERS: dict[str, tuple[str, str]] = {
    "b1-kv-quant-2bit": ("track_b_python", CODE_B1_KV_QUANT_2BIT_PASS),
    "b1-o1-assoc-recall": ("track_b_python", CODE_B1_O1_ASSOC_RECALL_PASS),
    "b1-sparse-routing": ("track_b_python", CODE_B1_SPARSE_ROUTING_PASS),
    "b1-theory-error-bound": ("track_a_exact", make_b1_polytope_payload(168)),
    "b1-theory-error-bound-lean": ("track_a_lean", CODE_B1_LEAN4_VALID),
    "b2-continual-update": ("track_b_python", CODE_B2_CONTINUAL_PASS),
    "b3-deep-reasoning-loop": ("track_b_python", CODE_B3_REASONING_PASS),
    "b4-sample-efficient-opt": ("track_b_python", CODE_B4_OPT_PASS),
    "b5-length-extrapolation": ("track_b_python", CODE_B5_LENGTH_EXTRAP_PASS),
    "b6-low-rank-tensor": ("track_a_exact", PAYLOAD_B6_TENSOR_PASS_JSON),
}

VALID_DECOMPOSE_PAYLOAD: dict[str, Any] = {
    "parent_task_or_bottleneck": "B1",
    "proposed_task_id": "b1-kv-block-prune-test",
    "proposed_title": "Bounded Block KV Pruning Under 2% Compute Budget",
    "proposed_title_zh": "2%算力预算下的有界KV块剪枝",
    "track": "track_b_python",
    "step1_exact_metric": "Top-5 attention recall >= 0.90 and KL <= 0.15 on 32k context",
    "step2_bounded_budget": "Max 512 MB RAM, <= 10s runtime, <= 2.0% KV blocks retained",
    "step3_falsifiable_oracle": "Deterministic split-proc host oracle with HMAC hidden seed vs full attention",
    "step4_nontrivial_baseline": "Uniform random block sampling scores recall <= 0.12 (below 0.90 threshold)",
}

INVALID_DECOMPOSE_CASES: list[tuple[str, dict[str, Any]]] = [
    (
        "missing_exact_metric",
        {**VALID_DECOMPOSE_PAYLOAD, "step1_exact_metric": ""},
    ),
    (
        "vague_slop_metric",
        {**VALID_DECOMPOSE_PAYLOAD, "step1_exact_metric": "Make the model smarter and better overall"},
    ),
    (
        "unbounded_budget",
        {**VALID_DECOMPOSE_PAYLOAD, "step2_bounded_budget": "Unlimited memory and unlimited time"},
    ),
    (
        "missing_falsifier_oracle",
        {**VALID_DECOMPOSE_PAYLOAD, "step3_falsifiable_oracle": ""},
    ),
    (
        "missing_baseline",
        {**VALID_DECOMPOSE_PAYLOAD, "step4_nontrivial_baseline": ""},
    ),
]

XSS_PAYLOADS: list[tuple[str, str]] = [
    ("script_tag", '<script>window.__xss=1;alert(1)</script>'),
    ("img_onerror", '<img src=x onerror="window.__xss=2;alert(2)">'),
    ("svg_onload", '<svg onload="window.__xss=3;alert(3)">'),
    ("javascript_href", "javascript:window.__xss=4;alert(4)"),
    ("data_uri_html", "data:text/html,<script>window.__xss=5</script>"),
]
