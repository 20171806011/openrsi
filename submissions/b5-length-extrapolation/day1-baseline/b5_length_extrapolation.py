"""Genuine length-invariant stochastic transition operator baseline for b5-length-extrapolation."""

import numpy as np


def _softmax_col(a: np.ndarray) -> np.ndarray:
    # Column-stochastic over axis 1: T[tok, next_state, prev_state]
    shifted = a - np.max(a, axis=1, keepdims=True)
    exps = np.exp(shifted)
    return exps / np.sum(exps, axis=1, keepdims=True)


def fit(train_seqs: np.ndarray, train_targets: np.ndarray) -> bytes:
    n_seq, length = train_seqs.shape
    logits = np.zeros((4, 4, 4), dtype=np.float64)
    # Break initial symmetry slightly deterministically
    for tok in range(4):
        for s in range(4):
            logits[tok, (s + tok) % 4, s] = 0.05

    m_adam = np.zeros_like(logits)
    v_adam = np.zeros_like(logits)
    lr = 0.25
    beta1 = 0.9
    beta2 = 0.999
    eps = 1e-8

    p0 = np.zeros((n_seq, 4), dtype=np.float64)
    p0[:, 0] = 1.0
    idx_n = np.arange(n_seq)

    for step in range(1, 151):
        t_mat = _softmax_col(logits)
        states = [p0]
        p = p0
        for t in range(length):
            p = np.einsum("nij,nj->ni", t_mat[train_seqs[:, t]], p)
            states.append(p)

        # Cross-entropy loss over all timesteps + BPTT
        grad_t = np.zeros_like(t_mat)
        grad_p = np.zeros((n_seq, 4), dtype=np.float64)
        for t in range(length - 1, -1, -1):
            p_out = states[t + 1]
            p_in = states[t]
            toks = train_seqs[:, t]
            tgts = train_targets[:, t]

            # dL / d p_out from target at step t
            d_pout = grad_p.copy()
            d_pout[idx_n, tgts] -= 1.0 / (float(n_seq * length) * np.maximum(p_out[idx_n, tgts], 1e-12))

            # p_out[n, i] = sum_j T[tok[n], i, j] * p_in[n, j]
            contrib = d_pout[:, :, None] * p_in[:, None, :]
            np.add.at(grad_t, toks, contrib)
            grad_p = np.einsum("nij,ni->nj", t_mat[toks], d_pout)

        # Backprop through column-wise softmax over axis=1
        dot_gt = np.sum(grad_t * t_mat, axis=1, keepdims=True)
        grad_logits = t_mat * (grad_t - dot_gt)

        m_adam = beta1 * m_adam + (1.0 - beta1) * grad_logits
        v_adam = beta2 * v_adam + (1.0 - beta2) * (grad_logits * grad_logits)
        m_hat = m_adam / (1.0 - beta1**step)
        v_hat = v_adam / (1.0 - beta2**step)
        logits -= lr * m_hat / (np.sqrt(v_hat) + eps)

    t_final = _softmax_col(logits).astype(np.float32)
    return t_final.tobytes()


def predict(model_bytes: bytes, test_seqs: np.ndarray) -> np.ndarray:
    t_mat = np.frombuffer(model_bytes, dtype=np.float32).reshape(4, 4, 4)
    n_seq, length = test_seqs.shape
    p = np.zeros((n_seq, 4), dtype=np.float32)
    p[:, 0] = 1.0
    preds = np.zeros((n_seq, length), dtype=np.int64)
    for t in range(length):
        p = np.einsum("nij,nj->ni", t_mat[test_seqs[:, t]], p)
        preds[:, t] = np.argmax(p, axis=1)
    return preds
