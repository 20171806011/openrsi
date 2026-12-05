"""Genuine L-BFGS (m=10) baseline for b4-sample-efficient-opt."""

import numpy as np


def optimize(dim: int, x0: np.ndarray, grad_oracle, max_calls: int = 80) -> np.ndarray:
    m_hist = 10
    x = np.asarray(x0, dtype=np.float64).copy()
    calls = 0

    f, g = grad_oracle(x)
    calls += 1
    g = np.asarray(g, dtype=np.float64)

    best_x = x.copy()
    best_f = float(f)

    s_hist: list[np.ndarray] = []
    y_hist: list[np.ndarray] = []
    rho_hist: list[float] = []
    gamma = 1.0 / max(1.0, float(np.linalg.norm(g)))

    while calls < max_calls:
        g_norm = float(np.linalg.norm(g))
        if g_norm < 1e-10:
            break

        # Two-loop L-BFGS direction
        q = g.copy()
        alphas: list[float] = [0.0] * len(s_hist)
        for i in range(len(s_hist) - 1, -1, -1):
            a = rho_hist[i] * float(np.dot(s_hist[i], q))
            alphas[i] = a
            q = q - a * y_hist[i]
        r = gamma * q
        for i in range(len(s_hist)):
            b = rho_hist[i] * float(np.dot(y_hist[i], r))
            r = r + s_hist[i] * (alphas[i] - b)
        p = -r
        if float(np.dot(g, p)) >= 0.0:
            p = -g

        # Armijo backtracking line search
        slope = float(np.dot(g, p))
        alpha = 1.0
        accepted = False
        f_new = f
        g_new = g
        x_new = x
        for _ in range(20):
            if calls >= max_calls:
                break
            cand_x = x + alpha * p
            f_cand, g_cand = grad_oracle(cand_x)
            calls += 1
            g_cand_arr = np.asarray(g_cand, dtype=np.float64)
            if f_cand < best_f:
                best_f = float(f_cand)
                best_x = cand_x.copy()
            if f_cand <= f + 1e-4 * alpha * slope:
                x_new = cand_x
                f_new = float(f_cand)
                g_new = g_cand_arr
                accepted = True
                break
            alpha *= 0.5

        if not accepted:
            break

        s = x_new - x
        y = g_new - g
        ys = float(np.dot(y, s))
        sn = float(np.linalg.norm(s))
        yn = float(np.linalg.norm(y))
        if ys > 1e-12 * sn * yn:
            if len(s_hist) >= m_hist:
                s_hist.pop(0)
                y_hist.pop(0)
                rho_hist.pop(0)
            s_hist.append(s)
            y_hist.append(y)
            rho_hist.append(1.0 / ys)
            yy = float(np.dot(y, y))
            if yy > 1e-18:
                gamma = ys / yy

        x = x_new
        f = f_new
        g = g_new

    return best_x
