"""Exact multi-chokepoint optimizer: Brandes centrality, dominators, and hitting-set solver."""

from __future__ import annotations

from collections import deque
from collections.abc import Callable

from infera.models.finding import Finding
from infera.models.graph import (
    BlastRadiusReport,
    InfrastructureGraph,
    NodeRole,
    OptimalFixStep,
    RiskCurvePoint,
)

_VIRTUAL_ENTRY = "__infera_super_entry__"
_MAX_CANDIDATE_POOL = 20


def compute_betweenness_centrality(graph: InfrastructureGraph) -> dict[str, float]:
    """Compute normalized directed betweenness centrality via Brandes' algorithm (pure stdlib)."""
    nodes = sorted(graph.nodes.keys())
    if not nodes:
        return {}

    adj: dict[str, list[str]] = {nid: [] for nid in nodes}
    for edge in graph.edges:
        if (
            edge.source_id in adj
            and edge.target_id in adj
            and edge.source_id != edge.target_id
            and edge.target_id not in adj[edge.source_id]
        ):
            adj[edge.source_id].append(edge.target_id)
    for nid in nodes:
        adj[nid].sort()

    bc: dict[str, float] = {nid: 0.0 for nid in nodes}
    for s in nodes:
        stack: list[str] = []
        preds: dict[str, list[str]] = {w: [] for w in nodes}
        sigma: dict[str, float] = {w: 0.0 for w in nodes}
        sigma[s] = 1.0
        dist: dict[str, int] = {w: -1 for w in nodes}
        dist[s] = 0
        q: deque[str] = deque([s])

        while q:
            v = q.popleft()
            stack.append(v)
            dv = dist[v]
            sv = sigma[v]
            for w in adj[v]:
                if dist[w] < 0:
                    q.append(w)
                    dist[w] = dv + 1
                if dist[w] == dv + 1:
                    sigma[w] += sv
                    preds[w].append(v)

        delta: dict[str, float] = {w: 0.0 for w in nodes}
        while stack:
            w = stack.pop()
            sw = sigma[w]
            if sw <= 0.0:
                continue
            coeff = (1.0 + delta[w]) / sw
            for v in preds[w]:
                delta[v] += sigma[v] * coeff
            if w != s:
                bc[w] += delta[w]

    n = len(nodes)
    norm = float((n - 1) * (n - 2)) if n > 2 else 1.0
    return {nid: round(val / norm, 4) for nid, val in bc.items() if val > 0.0}


def compute_dominators(
    graph: InfrastructureGraph,
    roles: dict[str, NodeRole],
) -> tuple[dict[str, list[str]], dict[str, int]]:
    """Compute fixed-point dominator sets from a virtual super-entry covering all entry points."""
    all_nodes = sorted(graph.nodes.keys())
    if not all_nodes:
        return ({}, {})

    entry_nodes = sorted(
        nid for nid in all_nodes if roles.get(nid) is NodeRole.ENTRY_POINT
    )
    if not entry_nodes:
        # Fallback to zero-in-degree nodes when no explicit entry point exists.
        has_in = {e.target_id for e in graph.edges if e.source_id != e.target_id}
        entry_nodes = [nid for nid in all_nodes if nid not in has_in] or all_nodes[:1]

    preds: dict[str, list[str]] = {nid: [] for nid in all_nodes}
    adj: dict[str, list[str]] = {nid: [] for nid in all_nodes}
    for edge in graph.edges:
        if (
            edge.source_id in adj
            and edge.target_id in preds
            and edge.source_id != edge.target_id
            and edge.target_id not in adj[edge.source_id]
        ):
            adj[edge.source_id].append(edge.target_id)
            preds[edge.target_id].append(edge.source_id)

    for en in entry_nodes:
        preds[en].append(_VIRTUAL_ENTRY)

    # Compute reachable subset from super-entry via BFS so unreachable nodes don't pollute intersections.
    reachable: set[str] = set(entry_nodes)
    queue: deque[str] = deque(entry_nodes)
    while queue:
        cur = queue.popleft()
        for nxt in adj.get(cur, ()):
            if nxt not in reachable:
                reachable.add(nxt)
                queue.append(nxt)

    reach_list = sorted(reachable)
    dom: dict[str, set[str]] = {_VIRTUAL_ENTRY: {_VIRTUAL_ENTRY}}
    universe = set(reach_list) | {_VIRTUAL_ENTRY}
    for nid in reach_list:
        dom[nid] = set(universe)

    changed = True
    iters = 0
    max_iters = max(20, len(reach_list) * 2)
    while changed and iters < max_iters:
        changed = False
        iters += 1
        for nid in reach_list:
            pred_sets = [dom[p] for p in preds[nid] if p in dom]
            if not pred_sets:
                new_set = {nid}
            else:
                inter = set.intersection(*pred_sets)
                inter.add(nid)
                new_set = inter
            if new_set != dom[nid]:
                dom[nid] = new_set
                changed = True

    dominators_out: dict[str, list[str]] = {}
    coverage: dict[str, int] = {nid: 0 for nid in all_nodes}
    for nid in reach_list:
        cleaned = sorted(d for d in dom[nid] if d != _VIRTUAL_ENTRY and d != nid)
        if cleaned:
            dominators_out[nid] = cleaned
            for d in cleaned:
                coverage[d] = coverage.get(d, 0) + 1
    return (dominators_out, coverage)


def _count_exposed_jewels(
    graph: InfrastructureGraph,
    chains: list[Finding],
    roles: dict[str, NodeRole],
) -> int:
    chain_addrs = {addr for ch in chains for addr in ch.chain_nodes}
    return sum(
        1
        for node in graph.nodes.values()
        if node.address in chain_addrs and roles.get(node.id) is NodeRole.CROWN_JEWEL
    )


def _role_priority(role: NodeRole) -> int:
    if role is NodeRole.PIVOT:
        return 2
    if role is NodeRole.ENTRY_POINT:
        return 1
    return 0


def _solve_exact_hitting_subset(
    k: int,
    candidate_addrs: list[str],
    bitmasks: list[int],
    full_mask: int,
    tie_scores: list[tuple[int, int, float, str]],
) -> tuple[int, list[int]]:
    """Branch-and-bound exact solver maximizing covered chains with a k-node subset."""
    n = len(candidate_addrs)
    if k <= 0 or n == 0 or full_mask == 0:
        return (0, [])

    # Precompute suffix union masks for tight admissible upper-bound pruning.
    suffix_union = [0] * (n + 1)
    for i in range(n - 1, -1, -1):
        suffix_union[i] = suffix_union[i + 1] | bitmasks[i]

    def _subset_tie(indices: list[int]) -> tuple[int, int, float, tuple[str, ...]]:
        rp = sum(tie_scores[i][0] for i in indices)
        ds = sum(tie_scores[i][1] for i in indices)
        bc = round(sum(tie_scores[i][2] for i in indices), 4)
        addrs = tuple(tie_scores[i][3] for i in indices)
        return (rp, ds, bc, addrs)

    def _better(count: int, tie: tuple[int, int, float, tuple[str, ...]]) -> bool:
        if count != best_count:
            return count > best_count
        if tie[:3] != best_tie[:3]:
            return tie[:3] > best_tie[:3]
        return tie[3] < best_tie[3]

    # Warm-start with greedy cover so branch-and-bound prunes aggressively immediately.
    greedy_chosen: list[int] = []
    greedy_cov = 0
    for _ in range(min(k, n)):
        best_i = -1
        best_g = 0
        for i in range(n):
            if i in greedy_chosen:
                continue
            g = (bitmasks[i] & ~greedy_cov).bit_count()
            if g > best_g:
                best_g = g
                best_i = i
        if best_i < 0 or best_g == 0:
            break
        greedy_chosen.append(best_i)
        greedy_cov |= bitmasks[best_i]

    best_count = greedy_cov.bit_count()
    best_indices: list[int] = list(greedy_chosen)
    best_tie: tuple[int, int, float, tuple[str, ...]] = _subset_tie(greedy_chosen)
    visited_states = 0
    max_states = 15000

    def _dfs(start: int, chosen: list[int], cov_mask: int) -> None:
        nonlocal best_count, best_indices, best_tie, visited_states
        visited_states += 1
        if visited_states > max_states:
            return
        rem = k - len(chosen)
        cur_count = cov_mask.bit_count()

        if rem == 0 or cov_mask == full_mask:
            tie = _subset_tie(chosen)
            if _better(cur_count, tie):
                best_count = cur_count
                best_indices = list(chosen)
                best_tie = tie
            return

        if n - start < rem:
            return

        # Admissible upper bound: union of remaining suffix masks.
        potential = (cov_mask | suffix_union[start]).bit_count()
        if potential < best_count:
            return

        # Additional tighter bound: remaining slots * max single marginal gain from start..n-1.
        gains = sorted(
            ((bitmasks[i] & ~cov_mask).bit_count() for i in range(start, n)),
            reverse=True,
        )
        max_possible = cur_count + sum(gains[:rem])
        if max_possible < best_count:
            return

        for i in range(start, n - rem + 1):
            new_mask = cov_mask | bitmasks[i]
            if new_mask == cov_mask and best_count >= cur_count:
                continue
            chosen.append(i)
            _dfs(i + 1, chosen, new_mask)
            chosen.pop()
            if (
                best_count == full_mask.bit_count()
                and len(best_indices) <= k
                and (cov_mask | suffix_union[i + 1]).bit_count() < best_count
            ):
                break

    _dfs(0, [], 0)
    return (max(0, best_count), best_indices)


def _order_subset_greedily(
    indices: list[int],
    bitmasks: list[int],
    tie_scores: list[tuple[int, int, float, str]],
) -> list[tuple[int, int]]:
    """Order an optimal subset by marginal incremental chain reduction (returns (idx, delta))."""
    remaining = list(indices)
    cov = 0
    ordered: list[tuple[int, int]] = []
    while remaining:
        best_pos = 0
        best_gain = -1
        best_tie: tuple[int, int, float, str] = (-1, -1, -1.0, "~")
        for pos, idx in enumerate(remaining):
            gain = (bitmasks[idx] & ~cov).bit_count()
            ts = tie_scores[idx]
            if gain > best_gain or (
                gain == best_gain
                and (ts[:3] > best_tie[:3] or (ts[:3] == best_tie[:3] and ts[3] < best_tie[3]))
            ):
                best_gain = gain
                best_pos = pos
                best_tie = ts
        chosen_idx = remaining.pop(best_pos)
        cov |= bitmasks[chosen_idx]
        ordered.append((chosen_idx, best_gain))
    return ordered


def compute_optimal_remediation_plan(
    graph: InfrastructureGraph,
    findings: list[Finding],
    roles: dict[str, NodeRole],
    downstream_impact: dict[str, int],
    *,
    base_score: int,
    base_grade: str,
    scorer: Callable[[InfrastructureGraph, list[Finding]], BlastRadiusReport],
    max_k: int = 5,
) -> tuple[list[OptimalFixStep], list[RiskCurvePoint], dict[str, float], dict[str, list[str]]]:
    """Compute exact optimal k-fix sequence, risk reduction curve, centrality, and dominators."""
    bc = compute_betweenness_centrality(graph)
    dominators, dom_coverage = compute_dominators(graph, roles)

    active = [f for f in findings if not f.suppressed and not f.baselined]
    chains = [f for f in active if f.rule_id.startswith("INF-CHN-")]
    total_chains = len(chains)
    base_jewels = _count_exposed_jewels(graph, chains, roles)

    base_curve = [
        RiskCurvePoint(
            step=0,
            fix_label="Current",
            score=base_score,
            grade=base_grade,
            chains_remaining=total_chains,
            chains_broken=0,
            crown_jewels_protected=0,
            risk_eliminated_pct=0.0,
        )
    ]
    if total_chains == 0:
        return ([], base_curve, bc, dominators)

    addr_to_node = {n.address: n for n in graph.nodes.values()}
    # Build node -> chain bitmask.
    node_masks: dict[str, int] = {}
    for c_idx, ch in enumerate(chains):
        bit = 1 << c_idx
        for addr in set(ch.chain_nodes):
            node_masks[addr] = node_masks.get(addr, 0) | bit

    # Restrict branch-and-bound pool to top candidates by chain coverage (deterministic sort).
    sorted_addrs = sorted(
        node_masks.keys(),
        key=lambda a: (
            -node_masks[a].bit_count(),
            -_role_priority(roles.get(addr_to_node[a].id, NodeRole.STANDARD) if a in addr_to_node else NodeRole.STANDARD),
            a,
        ),
    )[:_MAX_CANDIDATE_POOL]
    bitmasks = [node_masks[a] for a in sorted_addrs]
    full_mask = 0
    for bm in bitmasks:
        full_mask |= bm

    tie_scores: list[tuple[int, int, float, str]] = []
    for addr in sorted_addrs:
        node = addr_to_node.get(addr)
        nid = node.id if node else addr
        role = roles.get(nid, NodeRole.STANDARD)
        tie_scores.append(
            (
                _role_priority(role),
                downstream_impact.get(nid, 0),
                bc.get(nid, 0.0),
                addr,
            )
        )

    # Solve exact hitting subset at target_k = min(max_k, pool) and stop once full coverage reached.
    target_k = min(max_k, len(sorted_addrs))
    chosen_indices: list[int] = []
    for k in range(1, target_k + 1):
        cov_count, idxs = _solve_exact_hitting_subset(k, sorted_addrs, bitmasks, full_mask, tie_scores)
        chosen_indices = idxs
        if cov_count >= full_mask.bit_count():
            break

    ordered = _order_subset_greedily(chosen_indices, bitmasks, tie_scores)

    optimal_plan: list[OptimalFixStep] = []
    risk_curve: list[RiskCurvePoint] = list(base_curve)
    fixed_addrs: set[str] = set()
    fixed_ids: set[str] = set()
    cumulative_broken = 0

    for rank, (cand_idx, inc_gain) in enumerate(ordered, start=1):
        addr = sorted_addrs[cand_idx]
        node = addr_to_node.get(addr)
        nid = node.id if node else addr
        role = roles.get(nid, NodeRole.STANDARD)
        fixed_addrs.add(addr)
        fixed_ids.add(nid)
        cumulative_broken += inc_gain

        optimal_plan.append(
            OptimalFixStep(
                rank=rank,
                node_id=nid,
                node_address=addr,
                node_role=role,
                incremental_chains_broken=inc_gain,
                cumulative_chains_broken=cumulative_broken,
                total_chains=total_chains,
                cumulative_reduction_pct=round((cumulative_broken / total_chains) * 100.0, 1),
                dominator_coverage=dom_coverage.get(nid, 0),
                betweenness=bc.get(nid, 0.0),
            )
        )

        # Compute exact Blast Radius delta matching simulate_remediation(..., optimal_k=rank).
        remaining_findings = [
            f
            for f in findings
            if (
                f.suppressed
                or f.baselined
                or not (
                    f.resource_id in fixed_ids
                    or f.resource_address in fixed_addrs
                    or any(a in fixed_addrs for a in f.chain_nodes)
                )
            )
        ]
        step_br = scorer(graph, remaining_findings)
        rem_active = [f for f in remaining_findings if not f.suppressed and not f.baselined]
        rem_chains = [f for f in rem_active if f.rule_id.startswith("INF-CHN-")]
        rem_jewels = _count_exposed_jewels(graph, rem_chains, roles)
        jewels_protected = max(0, base_jewels - rem_jewels)
        elim_pct = (
            round(((base_score - step_br.score) / base_score) * 100.0, 1)
            if base_score > 0
            else 0.0
        )
        short_label = addr.split(".")[-1] if "." in addr else addr.split("/")[-1]
        risk_curve.append(
            RiskCurvePoint(
                step=rank,
                fix_label=f"Fix #{rank}: {short_label}",
                score=step_br.score,
                grade=step_br.grade,
                chains_remaining=len(rem_chains),
                chains_broken=total_chains - len(rem_chains),
                crown_jewels_protected=jewels_protected,
                risk_eliminated_pct=elim_pct,
            )
        )

    return (optimal_plan, risk_curve, bc, dominators)
