"""Genuine RLS continual learner baseline for b2-continual-update."""

import numpy as np


def init_learner(d_in: int, d_out: int, seed: int) -> tuple[bytes, bytes]:
    w = np.zeros((d_in, d_out), dtype=np.float32)
    p = np.eye(d_in, dtype=np.float32) * 100.0
    return w.tobytes(), p.tobytes()


def adapt_task(weights: bytes, aux: bytes, task_oracle) -> tuple[bytes, bytes]:
    d_in = 64
    d_out = 4
    w = np.frombuffer(weights, dtype=np.float32).reshape(d_in, d_out).astype(np.float64)
    p = np.frombuffer(aux, dtype=np.float32).reshape(d_in, d_in).astype(np.float64)

    for _ in range(40):
        x_b, y_b = task_oracle()
        x = x_b.astype(np.float64)
        y_oh = np.eye(d_out, dtype=np.float64)[y_b]
        px = p @ x.T
        bs = x.shape[0]
        s_inv = np.linalg.inv(np.eye(bs, dtype=np.float64) + x @ px)
        gain = px @ s_inv
        w += gain @ (y_oh - x @ w)
        p -= gain @ px.T
        p = 0.5 * (p + p.T)

    return w.astype(np.float32).tobytes(), p.astype(np.float32).tobytes()


def predict_task(weights: bytes, x: np.ndarray) -> np.ndarray:
    w = np.frombuffer(weights, dtype=np.float32).reshape(64, 4)
    logits = x.astype(np.float32) @ w
    return np.argmax(logits, axis=1).astype(np.int64)
