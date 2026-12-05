"""Genuine Informed A* baseline for b3-deep-reasoning-loop."""

import heapq


def solve_reasoning_chain(problem_meta: dict, step_oracle) -> list[int]:
    start = int(problem_meta["start"])
    goal = int(problem_meta["goal"])
    adj = problem_meta["adj"]
    h_est = problem_meta["h_est"]
    node_features = problem_meta["node_features"]

    res0 = step_oracle(start)
    if res0["is_goal"]:
        return [start]
    h0 = float(res0["true_dist"]) if res0["true_dist"] >= 0 else float(h_est[start])

    parent = {start: -1}
    visited = {start}
    pq: list[tuple[float, int, int, float]] = []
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
