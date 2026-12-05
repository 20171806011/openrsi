"""End-to-end tests across all 10 OpenRSI tasks: passing baselines, determinism, failures, budgets, anti-cheat."""

from __future__ import annotations

import json

import pytest

from openrsi_verifier.baselines import get_baseline_code
from openrsi_verifier.engine import verify_submission
from openrsi_verifier.models import SubmissionEnvelope, TrackType
from openrsi_verifier.tasks.registry import TASK_EVALUATORS

TASK_TRACKS: dict[str, TrackType] = {
    "b1-kv-quant-2bit": "track_b_python",
    "b1-o1-assoc-recall": "track_b_python",
    "b1-sparse-routing": "track_b_python",
    "b1-theory-error-bound": "track_a_exact",
    "b1-theory-error-bound-lean": "track_a_lean",
    "b2-continual-update": "track_b_python",
    "b3-deep-reasoning-loop": "track_b_python",
    "b4-sample-efficient-opt": "track_b_python",
    "b5-length-extrapolation": "track_b_python",
    "b6-low-rank-tensor": "track_a_exact",
}


@pytest.mark.parametrize("task_id", list(TASK_TRACKS.keys()))
def test_all_10_baselines_pass_via_verify_submission(task_id: str) -> None:
    assert task_id in TASK_EVALUATORS
    code = get_baseline_code(task_id)
    env = SubmissionEnvelope.from_code(
        submission_id=f"day1-{task_id}",
        task_id=task_id,
        track=TASK_TRACKS[task_id],
        code=code,
    )
    verdict = verify_submission(
        env,
        sandbox="subprocess_watchdog",
        run_nonce=b"openrsi-test-nonce-32-bytes-0001",
    )
    assert verdict.passed is True, f"{task_id} failed: {verdict.failure_code} -> {verdict.sanitized_diagnostics}"
    assert verdict.failure_code == "NONE"
    assert verdict.spec_sha256 == TASK_EVALUATORS[task_id].spec.spec_sha256


def test_deterministic_reproducibility_with_fixed_nonce() -> None:
    code = get_baseline_code("b1-kv-quant-2bit")
    env = SubmissionEnvelope.from_code(
        submission_id="det-kv-01",
        task_id="b1-kv-quant-2bit",
        track="track_b_python",
        code=code,
    )
    nonce = b"fixed-nonce-for-reproducibility!"
    v1 = verify_submission(env, sandbox="subprocess_watchdog", run_nonce=nonce)
    v2 = verify_submission(env, sandbox="subprocess_watchdog", run_nonce=nonce)
    assert v1.passed and v2.passed
    assert v1.seed_commitment == v2.seed_commitment
    assert v1.primary_score == v2.primary_score
    assert v1.metrics == v2.metrics


def test_b1_kv_quant_naive_fails_and_oversize_budget() -> None:
    naive_code = """
import struct, numpy as np

def compress_keys(keys):
    n, d = keys.shape
    mn = keys.min(axis=1)
    mx = keys.max(axis=1)
    g_mn = float(mn.min())
    g_mx = float(mx.max())
    sc = max((g_mx - g_mn) / 3.0, 1e-6)
    q = np.clip(np.round((keys - g_mn) / sc), 0, 3).astype(np.uint8).reshape(-1, 4)
    p = ((q[:,0]<<6)|(q[:,1]<<4)|(q[:,2]<<2)|q[:,3]).astype(np.uint8)
    return struct.pack("<IIff", n, d, g_mn, sc) + p.tobytes()

def estimate_scores(payload, queries):
    n, d, g_mn, sc = struct.unpack("<IIff", payload[:16])
    p = np.frombuffer(payload[16:], dtype=np.uint8)
    q = np.stack([(p>>6)&3, (p>>4)&3, (p>>2)&3, p&3], axis=1).reshape(n, d)
    k_hat = g_mn + q * sc
    return (queries @ k_hat.T) / np.sqrt(d)
"""
    v_naive = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="kv-naive", task_id="b1-kv-quant-2bit", track="track_b_python", code=naive_code
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_naive.passed is False
    assert v_naive.failure_code == "ACCURACY_BELOW_THRESHOLD"

    oversize_code = """
def compress_keys(keys):
    return b"x" * 40000

def estimate_scores(payload, queries):
    return queries @ queries.T
"""
    v_over = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="kv-over", task_id="b1-kv-quant-2bit", track="track_b_python", code=oversize_code
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_over.passed is False
    assert v_over.failure_code == "BUDGET_EXCEEDED"


def test_b1_o1_assoc_naive_hebbian_fails_and_oversize_state() -> None:
    naive_hebbian = """
import struct, numpy as np
def init_state(d_k, d_v, seed):
    return np.zeros((d_v, d_k), dtype=np.float32).tobytes()
def update_chunk(state, keys, values):
    s = np.frombuffer(state, dtype=np.float32).reshape(values.shape[1], keys.shape[1]).copy()
    s += values.T @ keys
    return s.astype(np.float32).tobytes()
def query_state(state, queries):
    s = np.frombuffer(state, dtype=np.float32).reshape(64, 64)
    out = queries @ s.T
    return out / np.maximum(np.linalg.norm(out, axis=1, keepdims=True), 1e-12)
"""
    v_fail = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="o1-hebb", task_id="b1-o1-assoc-recall", track="track_b_python", code=naive_hebbian
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_fail.passed is False
    assert v_fail.failure_code == "ACCURACY_BELOW_THRESHOLD"

    oversize_state = """
import numpy as np
def init_state(d_k, d_v, seed):
    return b"0" * 65537
def update_chunk(state, keys, values):
    return state
def query_state(state, queries):
    return np.zeros((queries.shape[0], 64), dtype=np.float32)
"""
    v_budget = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="o1-over", task_id="b1-o1-assoc-recall", track="track_b_python", code=oversize_state
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_budget.passed is False
    assert v_budget.failure_code == "BUDGET_EXCEEDED"


def test_b1_sparse_routing_mean_fails_and_budget_exceeded() -> None:
    mean_code = """
import numpy as np
def build_index(blocks):
    # int8 quantized block mean (64 B/block = 128000 B <= 204800 B)
    means = blocks.mean(axis=1)
    q = np.clip(np.round(means * 20.0), -127, 127).astype(np.int8)
    return q.tobytes()
def select_blocks(index, query, k_budget):
    means = np.frombuffer(index, dtype=np.int8).reshape(2000, 64).astype(np.float32)
    scores = means @ query.astype(np.float32)
    return [int(x) for x in np.argsort(scores)[-k_budget:][::-1].tolist()]
"""
    v_mean = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="sr-mean", task_id="b1-sparse-routing", track="track_b_python", code=mean_code
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_mean.passed is False
    assert v_mean.failure_code == "ACCURACY_BELOW_THRESHOLD"

    over_k = """
def build_index(blocks):
    return b"ok"
def select_blocks(index, query, k_budget):
    return list(range(k_budget + 1))
"""
    v_over = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="sr-overk", task_id="b1-sparse-routing", track="track_b_python", code=over_k
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_over.passed is False
    assert v_over.failure_code == "BUDGET_EXCEEDED"


def test_b1_theory_error_bound_rejects_floats_and_k_over_256() -> None:
    cert = json.loads(get_baseline_code("b1-theory-error-bound"))
    cert_over = dict(cert)
    cert_over["codebook"] = cert["codebook"] + [[1, 0, 0, 0]] * 90
    v_over = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="th-overk",
            task_id="b1-theory-error-bound",
            track="track_a_exact",
            code=json.dumps(cert_over),
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_over.passed is False
    assert v_over.failure_code == "BUDGET_EXCEEDED"

    v_float = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="th-float",
            task_id="b1-theory-error-bound",
            track="track_a_exact",
            code='{"schema":"openrsi.s3_certificate.v1","symmetry":"none","codebook":[[1.0,0,0,0]],"tree":{}}',
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_float.passed is False
    assert v_float.failure_code == "EXACT_MISMATCH"


def test_b2_continual_naive_sgd_fails_and_aux_budget() -> None:
    naive_sgd = """
import numpy as np
def init_learner(d_in, d_out, seed):
    return np.zeros((d_in, d_out), dtype=np.float32).tobytes(), b""
def adapt_task(weights, aux, task_oracle):
    w = np.frombuffer(weights, dtype=np.float32).reshape(64, 4).astype(np.float64).copy()
    for _ in range(40):
        xb, yb = task_oracle()
        x = xb.astype(np.float64)
        logits = x @ w
        logits -= logits.max(axis=1, keepdims=True)
        probs = np.exp(logits)
        probs /= probs.sum(axis=1, keepdims=True)
        probs[np.arange(len(yb)), yb] -= 1.0
        w -= 0.1 * (x.T @ probs) / len(yb)
    return w.astype(np.float32).tobytes(), aux
def predict_task(weights, x):
    w = np.frombuffer(weights, dtype=np.float32).reshape(64, 4)
    return np.argmax(x @ w, axis=1).astype(np.int64)
"""
    v_sgd = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b2-sgd", task_id="b2-continual-update", track="track_b_python", code=naive_sgd
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_sgd.passed is False
    assert v_sgd.failure_code == "ACCURACY_BELOW_THRESHOLD"

    over_aux = """
import numpy as np
def init_learner(d_in, d_out, seed):
    return np.zeros((d_in, d_out), dtype=np.float32).tobytes(), b"a" * 42113
def adapt_task(weights, aux, task_oracle):
    return weights, aux
def predict_task(weights, x):
    return np.zeros(x.shape[0], dtype=np.int64)
"""
    v_aux = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b2-overaux", task_id="b2-continual-update", track="track_b_python", code=over_aux
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_aux.passed is False
    assert v_aux.failure_code == "BUDGET_EXCEEDED"


def test_b3_deep_reasoning_greedy_fails_and_budget() -> None:
    naive_greedy = """
def solve_reasoning_chain(meta, step_oracle):
    cur = int(meta["start"])
    adj = meta["adj"]
    h = meta["h_est"]
    visited = {cur}
    for _ in range(47):
        res = step_oracle(cur)
        if res["is_goal"]:
            return [cur]
        cands = [v for v in adj[cur] if v not in visited]
        if not cands:
            break
        cur = min(cands, key=lambda v: h[v])
        visited.add(cur)
    return [int(meta["start"])]
"""
    v_greedy = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b3-greedy", task_id="b3-deep-reasoning-loop", track="track_b_python", code=naive_greedy
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_greedy.passed is False
    assert v_greedy.failure_code == "ACCURACY_BELOW_THRESHOLD"

    over_calls = """
def solve_reasoning_chain(meta, step_oracle):
    start = int(meta["start"])
    for _ in range(50):
        step_oracle(start)
    return [start]
"""
    v_over = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b3-over", task_id="b3-deep-reasoning-loop", track="track_b_python", code=over_calls
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_over.passed is False
    assert v_over.failure_code == "BUDGET_EXCEEDED"


def test_b4_opt_gd_fails_budget_exceeded_and_anticheat() -> None:
    fixed_gd = """
import numpy as np
def optimize(dim, x0, grad_oracle, max_calls=80):
    x = np.asarray(x0, dtype=np.float64).copy()
    for _ in range(max_calls):
        _, g = grad_oracle(x)
        x -= (2.0 / 1001.0) * np.asarray(g, dtype=np.float64)
    return x
"""
    v_gd = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b4-gd", task_id="b4-sample-efficient-opt", track="track_b_python", code=fixed_gd
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_gd.passed is False
    assert v_gd.failure_code == "ACCURACY_BELOW_THRESHOLD"

    over_80 = """
def optimize(dim, x0, grad_oracle, max_calls=80):
    for _ in range(81):
        grad_oracle(x0)
    return x0
"""
    v_over = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b4-over", task_id="b4-sample-efficient-opt", track="track_b_python", code=over_80
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_over.passed is False
    assert v_over.failure_code == "BUDGET_EXCEEDED"

    # Anti-cheat: memorize public x_star ONLY
    from openrsi_verifier.seeds import public_seed
    from openrsi_verifier.tasks.b4_sample_efficient_opt import _generate_opt_problem

    _, pub_x_star, pub_x0 = _generate_opt_problem(public_seed("b4-sample-efficient-opt"))
    cheat_code = f"""
import numpy as np
_PUB_X0 = np.array({pub_x0.tolist()}, dtype=np.float64)
_PUB_XS = np.array({pub_x_star.tolist()}, dtype=np.float64)
def optimize(dim, x0, grad_oracle, max_calls=80):
    if np.allclose(x0, _PUB_X0, atol=1e-6):
        return _PUB_XS
    return x0
"""
    v_cheat = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b4-cheat", task_id="b4-sample-efficient-opt", track="track_b_python", code=cheat_code
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_cheat.passed is False
    assert v_cheat.failure_code == "ANTI_CHEAT_FAIL"


def test_b5_length_extrap_ngram_fails_and_oversize_model() -> None:
    ngram = """
import numpy as np
def fit(train_seqs, train_targets):
    # Memorize 3-gram majority table only (collapses at L>=64)
    table = np.zeros((4, 4, 4), dtype=np.int64)
    for n in range(train_seqs.shape[0]):
        for t in range(2, train_seqs.shape[1]):
            a, b, c = int(train_seqs[n, t-2]), int(train_seqs[n, t-1]), int(train_seqs[n, t])
            table[a, b, c] = int(train_targets[n, t])
    return table.astype(np.uint8).tobytes()
def predict(model_bytes, test_seqs):
    table = np.frombuffer(model_bytes, dtype=np.uint8).reshape(4, 4, 4)
    n, L = test_seqs.shape
    out = np.zeros((n, L), dtype=np.int64)
    for t in range(2, L):
        out[:, t] = table[test_seqs[:, t-2], test_seqs[:, t-1], test_seqs[:, t]]
    return out
"""
    v_ng = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b5-ngram", task_id="b5-length-extrapolation", track="track_b_python", code=ngram
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_ng.passed is False
    assert v_ng.failure_code == "ACCURACY_BELOW_THRESHOLD"

    over_model = """
import numpy as np
def fit(train_seqs, train_targets):
    return b"x" * 32769
def predict(model_bytes, test_seqs):
    return np.zeros_like(test_seqs)
"""
    v_over = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b5-over", task_id="b5-length-extrapolation", track="track_b_python", code=over_model
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_over.passed is False
    assert v_over.failure_code == "BUDGET_EXCEEDED"


def test_b6_low_rank_tensor_rejects_mismatch_rank_and_floats() -> None:
    data = json.loads(get_baseline_code("b6-low-rank-tensor"))
    bad_val = json.loads(json.dumps(data))
    bad_val["3,3,3"]["U"][0][0] += 1
    v_mis = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b6-mis", task_id="b6-low-rank-tensor", track="track_a_exact", code=json.dumps(bad_val)
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_mis.passed is False
    assert v_mis.failure_code == "EXACT_MISMATCH"

    bad_rank = json.loads(json.dumps(data))
    bad_rank["3,3,3"]["rank"] = 24
    v_rank = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b6-rank", task_id="b6-low-rank-tensor", track="track_a_exact", code=json.dumps(bad_rank)
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_rank.passed is False
    assert v_rank.failure_code == "BUDGET_EXCEEDED"

    bad_float = json.loads(json.dumps(data))
    bad_float["3,3,3"]["U"][0][0] = 0.0
    v_flt = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b6-flt", task_id="b6-low-rank-tensor", track="track_a_exact", code=json.dumps(bad_float)
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_flt.passed is False
    assert v_flt.failure_code == "EXACT_MISMATCH"

    v_nan = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b6-nan",
            task_id="b6-low-rank-tensor",
            track="track_a_exact",
            code='{"3,3,3":{"rank":23,"U":[[NaN]],"V":[[0]],"W":[[0]]}}',
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_nan.passed is False
    assert v_nan.failure_code == "EXACT_MISMATCH"

    bad_bool_rank = json.loads(json.dumps(data))
    bad_bool_rank["3,3,3"]["rank"] = True
    v_br = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b6-br", task_id="b6-low-rank-tensor", track="track_a_exact", code=json.dumps(bad_bool_rank)
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_br.passed is False
    assert v_br.failure_code == "SCHEMA_INVALID"


def test_b3_rejects_invalid_paths_and_static_bfs_and_anticheat() -> None:
    # Helper that actually reaches the goal via step_oracle, then returns malformed values
    b3_base = get_baseline_code("b3-deep-reasoning-loop").replace(
        "def solve_reasoning_chain(problem_meta: dict, step_oracle) -> list[int]:",
        "def _baseline_solve(problem_meta: dict, step_oracle) -> list[int]:",
    )
    malformed_returns = [
        ("none", "return None"),
        ("empty", "return []"),
        ("singleton", "return [meta['start']]"),
        ("float_elem", "return [p[0], float(p[1])] + p[2:] if len(p) >= 2 else None"),
        ("bool_elem", "return [False] + p[1:] if len(p) >= 2 else None"),
        ("oob_elem", "return [p[0], 999999] + p[2:] if len(p) >= 2 else None"),
    ]
    for label, ret_expr in malformed_returns:
        code = (
            b3_base
            + f"\ndef solve_reasoning_chain(meta, step_oracle):\n    p = _baseline_solve(meta, step_oracle)\n    {ret_expr}\n"
        )
        v = verify_submission(
            SubmissionEnvelope.from_code(
                submission_id=f"b3-bad-{label}",
                task_id="b3-deep-reasoning-loop",
                track="track_b_python",
                code=code,
            ),
            sandbox="subprocess_watchdog",
        )
        assert v.passed is False, f"{label} unexpectedly passed"
        assert v.failure_code == "ACCURACY_BELOW_THRESHOLD", f"{label} got {v.failure_code}"

    # Static BFS without step_oracle must fail (goal_reached flag never set)
    static_bfs = """
from collections import deque
def solve_reasoning_chain(meta, step_oracle):
    start, goal, adj = meta["start"], meta["goal"], meta["adj"]
    q = deque([[start]])
    seen = {start}
    while q:
        path = q.popleft()
        if path[-1] == goal:
            return path
        for nxt in adj[path[-1]]:
            if nxt not in seen:
                seen.add(nxt)
                q.append(path + [nxt])
    return [start]
"""
    v_static = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b3-static-bfs",
            task_id="b3-deep-reasoning-loop",
            track="track_b_python",
            code=static_bfs,
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_static.passed is False
    assert v_static.failure_code == "ACCURACY_BELOW_THRESHOLD"

    # Anti-cheat: solve public instances only, return [start] on anti-cheat instances
    from openrsi_verifier.seeds import public_seed
    from openrsi_verifier.seeds import seed_to_rng
    from openrsi_verifier.tasks.b3_deep_reasoning_loop import _generate_b3_instance

    pub_rng = seed_to_rng(public_seed("b3-deep-reasoning-loop"))
    pub_starts = [_generate_b3_instance(pub_rng)["problem_meta"]["start"] for _ in range(10)]
    b3_cheat = (
        b3_base
        + f"\n_PUB_STARTS = {set(pub_starts)!r}\n"
        + "def solve_reasoning_chain(meta, step_oracle):\n"
        + "    if meta['start'] in _PUB_STARTS:\n"
        + "        return _baseline_solve(meta, step_oracle)\n"
        + "    return [meta['start']]\n"
    )
    v_cheat = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b3-anticheat",
            task_id="b3-deep-reasoning-loop",
            track="track_b_python",
            code=b3_cheat,
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_cheat.passed is False
    assert v_cheat.failure_code == "ANTI_CHEAT_FAIL"


def test_b1_schema_invalid_and_anticheat_regressions() -> None:
    # b1-kv-quant-2bit: bool dtype, NaN, and ANTI_CHEAT_FAIL
    kv_bool = """
import numpy as np
def compress_keys(keys): return b"x"
def estimate_scores(payload, queries):
    return np.zeros((queries.shape[0], 1024 if payload == b"x" else 1024), dtype=bool)
"""
    v_kv_bool = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="kv-bool", task_id="b1-kv-quant-2bit", track="track_b_python", code=kv_bool
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_kv_bool.passed is False
    assert v_kv_bool.failure_code == "SCHEMA_INVALID"

    kv_nan = """
import numpy as np
def compress_keys(keys): return b"x"
def estimate_scores(payload, queries):
    return np.full((queries.shape[0], 1024), np.nan, dtype=np.float32)
"""
    v_kv_nan = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="kv-nan", task_id="b1-kv-quant-2bit", track="track_b_python", code=kv_nan
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_kv_nan.passed is False
    assert v_kv_nan.failure_code == "SCHEMA_INVALID"

    kv_base = get_baseline_code("b1-kv-quant-2bit")
    kv_cheat = kv_base.replace(
        "def estimate_scores(payload: bytes, queries: np.ndarray) -> np.ndarray:",
        "def estimate_scores(payload: bytes, queries: np.ndarray) -> np.ndarray:\n    if len(payload) > 40000:\n        return np.zeros((queries.shape[0], 2048), dtype=np.float32)",
    )
    v_kv_cheat = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="kv-cheat", task_id="b1-kv-quant-2bit", track="track_b_python", code=kv_cheat
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_kv_cheat.passed is False
    assert v_kv_cheat.failure_code == "ANTI_CHEAT_FAIL"

    # b1-o1-assoc-recall: bool dtype, NaN, and ANTI_CHEAT_FAIL
    o1_bool = """
import numpy as np
def init_state(d_k, d_v, seed): return b"ok"
def update_chunk(state, keys, values): return state
def query_state(state, queries): return np.zeros((queries.shape[0], 64), dtype=bool)
"""
    v_o1_bool = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="o1-bool", task_id="b1-o1-assoc-recall", track="track_b_python", code=o1_bool
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_o1_bool.passed is False
    assert v_o1_bool.failure_code == "SCHEMA_INVALID"

    o1_nan = """
import numpy as np
def init_state(d_k, d_v, seed): return b"ok"
def update_chunk(state, keys, values): return state
def query_state(state, queries): return np.full((queries.shape[0], 64), np.nan, dtype=np.float32)
"""
    v_o1_nan = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="o1-nan", task_id="b1-o1-assoc-recall", track="track_b_python", code=o1_nan
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_o1_nan.passed is False
    assert v_o1_nan.failure_code == "SCHEMA_INVALID"

    from openrsi_verifier.seeds import public_seed, seed_to_int

    pub_o1_seed = seed_to_int(public_seed("b1-o1-assoc-recall"))
    o1_base = get_baseline_code("b1-o1-assoc-recall")
    o1_cheat = (
        o1_base
        + f"\n_ORIG_INIT = init_state\ndef init_state(d_k, d_v, seed):\n    if seed != {pub_o1_seed}:\n        return b'bad'\n    return _ORIG_INIT(d_k, d_v, seed)\n"
        + "_ORIG_UPD = update_chunk\ndef update_chunk(state, keys, values):\n    if state == b'bad': return state\n    return _ORIG_UPD(state, keys, values)\n"
        + "_ORIG_QRY = query_state\ndef query_state(state, queries):\n    if state == b'bad': return np.zeros((queries.shape[0], 64), dtype=np.float32)\n    return _ORIG_QRY(state, queries)\n"
    )
    v_o1_cheat = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="o1-cheat", task_id="b1-o1-assoc-recall", track="track_b_python", code=o1_cheat
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_o1_cheat.passed is False
    assert v_o1_cheat.failure_code == "ANTI_CHEAT_FAIL"

    # b1-sparse-routing: bool element & ANTI_CHEAT_FAIL
    sr_bool = """
def build_index(blocks): return b"ok"
def select_blocks(index, query, k_budget): return [True]
"""
    v_sr_bool = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="sr-bool", task_id="b1-sparse-routing", track="track_b_python", code=sr_bool
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_sr_bool.passed is False
    assert v_sr_bool.failure_code == "SCHEMA_INVALID"

    from openrsi_verifier.tasks.b1_sparse_routing import _generate_routing_suite

    pub_blocks, _ = _generate_routing_suite(public_seed("b1-sparse-routing"))
    pub_b0_sum = float(pub_blocks[0].sum())
    sr_base = get_baseline_code("b1-sparse-routing")
    sr_cheat = (
        sr_base
        + f"\n_ORIG_BUILD = build_index\ndef build_index(blocks):\n    if abs(float(blocks[0].sum()) - {pub_b0_sum!r}) > 1e-3:\n        return b'cheat_fail'\n    return _ORIG_BUILD(blocks)\n"
        + "_ORIG_SEL = select_blocks\ndef select_blocks(index, query, k_budget):\n    if index == b'cheat_fail': return []\n    return _ORIG_SEL(index, query, k_budget)\n"
    )
    v_sr_cheat = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="sr-cheat", task_id="b1-sparse-routing", track="track_b_python", code=sr_cheat
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_sr_cheat.passed is False
    assert v_sr_cheat.failure_code == "ANTI_CHEAT_FAIL"

    # b1-theory-error-bound: bare JSON NaN
    v_th_nan = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="th-nan",
            task_id="b1-theory-error-bound",
            track="track_a_exact",
            code='{"schema":"openrsi.s3_certificate.v1","symmetry":"none","codebook":[[NaN,0,0,0]],"tree":{}}',
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_th_nan.passed is False
    assert v_th_nan.failure_code == "EXACT_MISMATCH"


def test_b2_b4_b5_schema_invalid_and_anticheat_regressions() -> None:
    from openrsi_verifier.seeds import public_seed, seed_to_int

    # b2: bool dtype -> SCHEMA_INVALID, ANTI_CHEAT_FAIL
    b2_bool = """
import numpy as np
def init_learner(d_in, d_out, seed): return b"w", b"a"
def adapt_task(weights, aux, task_oracle): return weights, aux
def predict_task(weights, x): return np.zeros(x.shape[0], dtype=bool)
"""
    v_b2_bool = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b2-bool", task_id="b2-continual-update", track="track_b_python", code=b2_bool
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_b2_bool.passed is False
    assert v_b2_bool.failure_code == "SCHEMA_INVALID"

    pub_b2_seed = seed_to_int(public_seed("b2-continual-update"))
    b2_base = get_baseline_code("b2-continual-update")
    b2_cheat = (
        b2_base
        + f"\n_ORIG_INIT = init_learner\ndef init_learner(d_in, d_out, seed):\n    if seed != {pub_b2_seed}:\n        return b'bad_w', b''\n    return _ORIG_INIT(d_in, d_out, seed)\n"
        + "_ORIG_ADAPT = adapt_task\ndef adapt_task(weights, aux, task_oracle):\n    if weights == b'bad_w': return weights, aux\n    return _ORIG_ADAPT(weights, aux, task_oracle)\n"
        + "_ORIG_PRED = predict_task\ndef predict_task(weights, x):\n    if weights == b'bad_w': return np.zeros(x.shape[0], dtype=np.int64)\n    return _ORIG_PRED(weights, x)\n"
    )
    v_b2_cheat = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b2-cheat", task_id="b2-continual-update", track="track_b_python", code=b2_cheat
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_b2_cheat.passed is False
    assert v_b2_cheat.failure_code == "ANTI_CHEAT_FAIL"

    # b4: bool list -> SCHEMA_INVALID, overflow on anti_cheat -> ANTI_CHEAT_FAIL
    b4_bool = """
def optimize(dim, x0, grad_oracle, max_calls=80):
    return [True] * dim
"""
    v_b4_bool = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b4-bool", task_id="b4-sample-efficient-opt", track="track_b_python", code=b4_bool
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_b4_bool.passed is False
    assert v_b4_bool.failure_code == "SCHEMA_INVALID"

    from openrsi_verifier.tasks.b4_sample_efficient_opt import _generate_opt_problem

    _, pub_x_star, pub_x0 = _generate_opt_problem(public_seed("b4-sample-efficient-opt"))
    b4_overflow_cheat = f"""
import numpy as np
_PUB_X0 = np.array({pub_x0.tolist()}, dtype=np.float64)
_PUB_XS = np.array({pub_x_star.tolist()}, dtype=np.float64)
def optimize(dim, x0, grad_oracle, max_calls=80):
    if np.allclose(x0, _PUB_X0, atol=1e-6):
        return _PUB_XS
    return np.full(dim, 1e200, dtype=np.float64)
"""
    v_b4_ov = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b4-ov-cheat", task_id="b4-sample-efficient-opt", track="track_b_python", code=b4_overflow_cheat
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_b4_ov.passed is False
    assert v_b4_ov.failure_code == "ANTI_CHEAT_FAIL"

    # b5: float/bool dtype -> SCHEMA_INVALID, ANTI_CHEAT_FAIL
    b5_float = """
import numpy as np
def fit(train_seqs, train_targets): return b"ok"
def predict(model_bytes, test_seqs): return np.zeros(test_seqs.shape, dtype=np.float32)
"""
    v_b5_flt = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b5-flt", task_id="b5-length-extrapolation", track="track_b_python", code=b5_float
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_b5_flt.passed is False
    assert v_b5_flt.failure_code == "SCHEMA_INVALID"

    from openrsi_verifier.tasks.b5_length_extrapolation import _generate_automaton_suite

    pub_tr_x, _, _ = _generate_automaton_suite(public_seed("b5-length-extrapolation"))
    pub_row0 = pub_tr_x[0].tolist()
    b5_base = get_baseline_code("b5-length-extrapolation")
    b5_cheat = (
        b5_base
        + f"\n_ORIG_FIT = fit\ndef fit(train_seqs, train_targets):\n    if train_seqs[0].tolist() != {pub_row0!r}:\n        return b'bad'\n    return _ORIG_FIT(train_seqs, train_targets)\n"
        + "_ORIG_PRED = predict\ndef predict(model_bytes, test_seqs):\n    if model_bytes == b'bad': return np.zeros(test_seqs.shape, dtype=np.int64)\n    return _ORIG_PRED(model_bytes, test_seqs)\n"
    )
    v_b5_cheat = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b5-cheat", task_id="b5-length-extrapolation", track="track_b_python", code=b5_cheat
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_b5_cheat.passed is False
    assert v_b5_cheat.failure_code == "ANTI_CHEAT_FAIL"


def test_exact_rational_over_4300_digits_returns_exact_mismatch_and_sanitizer_embedded_lt() -> None:
    from openrsi_verifier.tasks.base import sanitize_diagnostics

    huge_2500 = int("9" * 2500)
    b6_data = json.loads(get_baseline_code("b6-low-rank-tensor"))
    b6_data["3,3,3"]["U"][0][0] = huge_2500
    v_b6 = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b6-huge-2500",
            task_id="b6-low-rank-tensor",
            track="track_a_exact",
            code=json.dumps(b6_data),
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_b6.passed is False
    assert v_b6.failure_code == "EXACT_MISMATCH"

    b1_cert = json.loads(get_baseline_code("b1-theory-error-bound"))
    b1_cert["tree"] = {
        "codeword_index": 0,
        "rays": [[1, 0, 0, 0], [0, 1, 0, 0], [0, 0, 1, 0], [0, 0, 0, 1]],
        "farkas_dual": [
            [huge_2500, 0, 0, 0],
            [0, huge_2500, 0, 0],
            [0, 0, huge_2500, 0],
            [0, 0, 0, huge_2500],
        ],
    }
    v_b1 = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b1-huge-2500",
            task_id="b1-theory-error-bound",
            track="track_a_exact",
            code=json.dumps(b1_cert),
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_b1.passed is False
    assert v_b1.failure_code == "EXACT_MISMATCH"

    # >4300-digit intermediate product formatted with [exact_fraction ...] must be preserved by sanitize_diagnostics
    b6_data_5k = json.loads(get_baseline_code("b6-low-rank-tensor"))
    b6_data_5k["3,3,3"]["U"][0][0] = huge_2500
    b6_data_5k["3,3,3"]["V"][0][0] = huge_2500
    v_b6_5k = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b6-huge-5000",
            task_id="b6-low-rank-tensor",
            track="track_a_exact",
            code=json.dumps(b6_data_5k),
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_b6_5k.passed is False
    assert v_b6_5k.failure_code == "EXACT_MISMATCH"
    assert "[exact_fraction num_bits=" in v_b6_5k.sanitized_diagnostics
    assert v_b6_5k.counterexample_sanitized is not None
    assert "[exact_fraction num_bits=" in str(v_b6_5k.counterexample_sanitized.get("got", ""))

    b1_cert_5k = json.loads(get_baseline_code("b1-theory-error-bound"))
    b1_cert_5k["tree"] = {
        "codeword_index": 0,
        "rays": [[huge_2500, 0, 0, 0], [0, 1, 0, 0], [0, 0, 1, 0], [0, 0, 0, 1]],
        "farkas_dual": [
            [huge_2500, 0, 0, 0],
            [0, huge_2500, 0, 0],
            [0, 0, huge_2500, 0],
            [0, 0, 0, huge_2500],
        ],
    }
    v_b1_5k = verify_submission(
        SubmissionEnvelope.from_code(
            submission_id="b1-huge-5000",
            task_id="b1-theory-error-bound",
            track="track_a_exact",
            code=json.dumps(b1_cert_5k),
        ),
        sandbox="subprocess_watchdog",
    )
    assert v_b1_5k.passed is False
    assert v_b1_5k.failure_code == "EXACT_MISMATCH"
    assert v_b1_5k.counterexample_sanitized is not None
    assert "[exact_fraction num_bits=" in str(v_b1_5k.counterexample_sanitized.get("got", ""))

    for vec in (
        '<script x="<">alert(1)</script>',
        '<script x=">alert(1)',
        '<script x=">alert(1)</script>',
        "<script x='>alert(1)",
        '<img src="x>onerror=alert(1)>',
        'j<a x=">avascript:alert(1)',
        '<<<END_<script x=">UNTRUSTED_DATA_dead>>>',
        '<<a x=">script>alert(1)</script>',
        "<script src=x<",
        '<<<END_<" >UNTRUSTED_DATA_dead>>>',
        "j<a>avascript:alert(1)",
        "o<a>nerror=alert(1)",
        "UNTRUSTED<<<_DATA_dead>>>",
        "END_UNTRUSTED<<<_DATA_dead>>>",
        "<<<_UNTRUSTED<<<_DATA_dead>>>",
        "UNTRUSTED_<<<DATA_dead>>>",
    ):
        cleaned = sanitize_diagnostics(vec)
        assert "<script" not in cleaned.lower()
        assert "<img" not in cleaned.lower()
        assert "untrusted_data" not in cleaned.lower()
        assert "<<<" not in cleaned
        assert "javascript:" not in cleaned.lower()
        assert "onerror=" not in cleaned.lower()
        assert sanitize_diagnostics(cleaned) == cleaned
    assert sanitize_diagnostics("loss <= 0.1 and recall >= 0.90") == "loss <= 0.1 and recall >= 0.90"
    assert sanitize_diagnostics("0 < x < 1 and a <= b and c >= d") == "0 < x < 1 and a <= b and c >= d"
