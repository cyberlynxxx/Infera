"""Self-contained offline 5-tab HTML security dashboard & live workbench (Apple HIG)."""

from __future__ import annotations

import html
import json
import math
from typing import Any

from infera import __version__
from infera.bom import classify_vex_state, generate_ai_bom
from infera.compliance.frameworks import evaluate_compliance, get_rule_frameworks
from infera.engine.autofix import _CODE_FIX_RULE_IDS, _TF_FIX_SPECS, _YAML_FIX_SPECS
from infera.engine.runner import ScanResult
from infera.models.finding import Severity
from infera.models.graph import NodeRole
from infera.reporters.diagram_reporter import render_mermaid_diagram
from infera.reporters.pr_comment import render_pr_comment
from infera.rules import build_default_registry

_AUTOFIX_RULE_IDS: frozenset[str] = (
    frozenset(_TF_FIX_SPECS.keys())
    | frozenset(_YAML_FIX_SPECS.keys())
    | _CODE_FIX_RULE_IDS
)

_LANE_X: dict[int, int] = {
    0: 60,   # Entry Points
    1: 496,  # Pivots & Chokepoints
    2: 932,  # Crown Jewels
}
_NODE_W = 248
_NODE_H = 66
_LANE_Y_START = 96
_LANE_Y_STEP = 96


def _role_lane(role: NodeRole) -> int:
    if role is NodeRole.ENTRY_POINT:
        return 0
    if role is NodeRole.CROWN_JEWEL:
        return 2
    return 1


def _build_graph_payload(
    result: ScanResult,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], int, int]:
    graph = result.graph
    br = result.blast_radius

    chain_records: list[dict[str, Any]] = []
    chain_node_addrs: set[str] = set()
    chain_edge_pairs: set[tuple[str, str]] = set()

    for idx, ch in enumerate(result.attack_chain_findings):
        addrs = list(ch.chain_nodes)
        chain_node_addrs.update(addrs)
        for i in range(len(addrs) - 1):
            chain_edge_pairs.add((addrs[i], addrs[i + 1]))
        chain_records.append(
            {
                "id": f"chain-{idx}",
                "ruleId": ch.rule_id,
                "title": ch.title,
                "severity": ch.severity.value,
                "nodes": addrs,
                "resource": ch.resource_address,
            }
        )

    chokepoint_addrs: set[str] = {cp.node_address for cp in br.chokepoints}
    severity_by_addr: dict[str, Severity] = {}
    for f in result.active_findings:
        prev = severity_by_addr.get(f.resource_address)
        if prev is None or f.severity.rank > prev.rank:
            severity_by_addr[f.resource_address] = f.severity

    connected_ids: set[str] = set()
    for e in graph.edges:
        connected_ids.add(e.source_id)
        connected_ids.add(e.target_id)

    selected_nodes = [
        n
        for n in graph.nodes.values()
        if n.address in chain_node_addrs or n.id in connected_ids
    ]
    if not selected_nodes:
        selected_nodes = list(graph.nodes.values())[:24]

    lanes: dict[int, list[Any]] = {0: [], 1: [], 2: []}
    for node in selected_nodes:
        role = br.node_roles.get(node.id, NodeRole.STANDARD)
        lanes[_role_lane(role)].append(node)

    for lane_nodes in lanes.values():
        lane_nodes.sort(
            key=lambda n: (
                0 if n.address in chokepoint_addrs else 1,
                0 if n.address in chain_node_addrs else 1,
                -br.downstream_impact.get(n.id, 0),
                n.address,
            )
        )

    max_rows = max((len(v) for v in lanes.values()), default=1)
    svg_w = _LANE_X[2] + _NODE_W + 60
    svg_h = max(480, _LANE_Y_START + max(1, max_rows) * _LANE_Y_STEP + 56)

    nodes_out: list[dict[str, Any]] = []
    selected_ids: set[str] = set()

    for lane_idx, lane_nodes in lanes.items():
        base_x = _LANE_X[lane_idx]
        for row_idx, node in enumerate(lane_nodes):
            selected_ids.add(node.id)
            sev = severity_by_addr.get(node.address)
            role = br.node_roles.get(node.id, NodeRole.STANDARD)
            nodes_out.append(
                {
                    "id": node.id,
                    "address": node.address,
                    "label": node.name,
                    "type": node.resource_type,
                    "provider": node.provider.value,
                    "repo": node.repo_root,
                    "file": f"{node.location.file_path}:{node.location.start_line}",
                    "severity": sev.value if sev else "ok",
                    "role": role.value,
                    "lane": lane_idx,
                    "inChain": node.address in chain_node_addrs,
                    "isChokepoint": node.address in chokepoint_addrs,
                    "downstream": br.downstream_impact.get(node.id, 0),
                    "x": base_x,
                    "y": _LANE_Y_START + row_idx * _LANE_Y_STEP,
                    "w": _NODE_W,
                    "h": _NODE_H,
                }
            )

    edges_out: list[dict[str, Any]] = []
    for e in graph.edges:
        if e.source_id not in selected_ids or e.target_id not in selected_ids:
            continue
        src_node = graph.nodes[e.source_id]
        tgt_node = graph.nodes[e.target_id]
        in_chain = (
            (src_node.address, tgt_node.address) in chain_edge_pairs
            or (tgt_node.address, src_node.address) in chain_edge_pairs
            or (
                src_node.address in chain_node_addrs
                and tgt_node.address in chain_node_addrs
            )
        )
        edges_out.append(
            {
                "source": e.source_id,
                "target": e.target_id,
                "sourceAddress": src_node.address,
                "targetAddress": tgt_node.address,
                "label": e.label,
                "edgeType": e.edge_type.value,
                "inChain": in_chain,
            }
        )

    return (nodes_out, edges_out, chain_records, svg_w, svg_h)


def _build_gauge_ticks() -> str:
    cx, cy, r_in, r_out = 110.0, 108.0, 82.0, 88.0
    ticks: list[str] = []
    for i in range(41):
        deg = 150.0 + (240.0 * i / 40.0)
        rad = math.radians(deg)
        major = i % 10 == 0
        ri = r_in - (3.0 if major else 0.0)
        x1 = cx + ri * math.cos(rad)
        y1 = cy + ri * math.sin(rad)
        x2 = cx + r_out * math.cos(rad)
        y2 = cy + r_out * math.sin(rad)
        cls = "gauge-tick major" if major else "gauge-tick"
        ticks.append(
            f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" class="{cls}" />'
        )
    return "".join(ticks)


def _short_framework_name(fkey: str) -> str:
    return {
        "owasp": "OWASP LLM",
        "atlas": "MITRE ATLAS",
        "nist": "NIST AI RMF",
        "eu-ai-act": "EU AI Act",
        "iso42001": "ISO 42001",
    }.get(fkey, fkey.upper())


def _format_elapsed(ms: int) -> str:
    if ms >= 1000:
        return f"{ms / 1000.0:.1f}s"
    return f"{ms} ms"


def _safe_json(obj: Any) -> str:
    return json.dumps(obj).replace("</", "<\\/")


def render_html_report(
    result: ScanResult,
    *,
    workbench_mode: bool = False,
    csrf_token: str = "",
    bom_data: dict[str, Any] | None = None,
) -> str:
    """Render a 100% offline, single-file Apple HIG 5-tab security dashboard."""
    active = result.active_findings
    counts = {sev: sum(1 for f in active if f.severity is sev) for sev in Severity}
    total_active = len(active)
    br = result.blast_radius
    graph_nodes, graph_edges, chain_records, svg_w, svg_h = _build_graph_payload(result)
    comp_report = evaluate_compliance(result, build_default_registry(), framework="all")
    bom = bom_data if bom_data is not None else generate_ai_bom(result)

    all_findings_data: list[dict[str, Any]] = []
    for f in result.findings:
        extra = get_rule_frameworks(f.rule_id)
        fws: list[str] = []
        if f.compliance.owasp_llm:
            fws.append("owasp")
        if f.compliance.mitre_atlas:
            fws.append("atlas")
        if extra.get("nist"):
            fws.append("nist")
        if extra.get("eu_ai_act"):
            fws.append("eu-ai-act")
        if extra.get("iso42001"):
            fws.append("iso42001")

        vex_state, _vex_just, vex_detail = classify_vex_state(f, result)
        vex_label = (
            "Exploitable in Chain"
            if vex_state == "exploitable"
            else ("Not Affected" if vex_state == "not_affected" else "Isolated")
        )
        all_findings_data.append(
            {
                "ruleId": f.rule_id,
                "title": f.title,
                "severity": f.severity.value,
                "provider": f.provider.value,
                "resource": f.resource_address,
                "location": f"{f.location.file_path}:{f.location.start_line}",
                "description": f.description,
                "evidence": f.evidence,
                "owasp": f.compliance.owasp_llm,
                "atlas": f.compliance.mitre_atlas,
                "nist": extra.get("nist", []),
                "euAiAct": extra.get("eu_ai_act", []),
                "iso42001": extra.get("iso42001", []),
                "frameworks": fws,
                "autoFixable": f.rule_id in _AUTOFIX_RULE_IDS,
                "steps": f.remediation.steps,
                "patch": f.remediation.patch_snippet,
                "chainNodes": f.chain_nodes,
                "taintTrace": f.taint_trace,
                "confidence": f.confidence.value,
                "codeSnippet": f.code_snippet.model_dump(mode="json") if f.code_snippet else None,
                "vexState": vex_state,
                "vexLabel": vex_label,
                "vexDetail": vex_detail,
                "status": (
                    "suppressed"
                    if f.suppressed
                    else ("baselined" if f.baselined else "active")
                ),
            }
        )

    chokepoints_data = [cp.model_dump(mode="json") for cp in br.chokepoints]
    narratives_data = [n.model_dump(mode="json") for n in result.narratives]
    compliance_data = [
        {
            **fw.model_dump(mode="json"),
            "short_name": _short_framework_name(fw.framework_key),
        }
        for fw in comp_report.frameworks
    ]

    safe_nodes = _safe_json(graph_nodes)
    safe_edges = _safe_json(graph_edges)
    safe_chains = _safe_json(chain_records)
    safe_findings = _safe_json(all_findings_data)
    safe_chokepoints = _safe_json(chokepoints_data)
    safe_opt_plan = _safe_json([s.model_dump(mode="json") for s in br.optimal_plan])
    safe_risk_curve = _safe_json([pt.model_dump(mode="json") for pt in br.risk_curve])
    safe_compliance = _safe_json(compliance_data)
    safe_narratives = _safe_json(narratives_data)
    safe_bom = _safe_json(bom)
    safe_pr_md = _safe_json(render_pr_comment(result))
    safe_mermaid = _safe_json(render_mermaid_diagram(result))

    target_esc = html.escape(result.target_path)
    version_esc = html.escape(__version__)
    elapsed_str = _format_elapsed(result.elapsed_ms)
    providers = sorted({f.provider.value for f in result.findings})
    provider_opts = "".join(
        f'<option value="{html.escape(p)}">{html.escape(p.upper())}</option>'
        for p in providers
    )
    chain_opts = "".join(
        f'<option value="{html.escape(ch["id"])}">{html.escape(ch["ruleId"])} — {html.escape(ch["title"][:42])}</option>'
        for ch in chain_records
    )

    arc_len = 293.2
    arc_filled = round((br.score / 100.0) * arc_len, 1)
    gauge_cls = (
        "crit"
        if br.score >= 80
        else ("high" if br.score >= 60 else ("med" if br.score >= 40 else "ok"))
    )
    ticks_svg = _build_gauge_ticks()

    denom = max(1, total_active)
    pct_crit = round((counts[Severity.CRITICAL] / denom) * 100.0, 2)
    pct_high = round((counts[Severity.HIGH] / denom) * 100.0, 2)
    pct_med = round((counts[Severity.MEDIUM] / denom) * 100.0, 2)
    pct_low = round((counts[Severity.LOW] / denom) * 100.0, 2)

    suppressed_count = len(result.suppressed_findings)
    baselined_count = len(result.baselined_findings)
    rescan_btn = (
        '<button class="icon-btn" id="rescan-btn" title="Rescan target paths">Rescan</button>'
        if workbench_mode
        else ""
    )
    mode_js = "true" if workbench_mode else "false"
    csrf_js = json.dumps(csrf_token)

    return f"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>infera — Security Report ({target_esc})</title>
<style>
  :root,
  html[data-theme="dark"] {{
    --bg: #050507;
    --bg-spot: rgba(255, 255, 255, 0.035);
    --surface: #0D0D11;
    --surface-top: #131319;
    --surface-elev: #131319;
    --surface-hover: #1B1B24;
    --surface-topbar: rgba(9, 9, 12, 0.80);
    --surface-glass: rgba(16, 16, 22, 0.88);
    --surface-code: #070709;
    --hairline: rgba(255, 255, 255, 0.07);
    --hairline-top: rgba(255, 255, 255, 0.12);
    --hairline-bottom: rgba(255, 255, 255, 0.04);
    --hairline-strong: rgba(255, 255, 255, 0.16);
    --specular: inset 0 1px 0 rgba(255, 255, 255, 0.10);
    --shadow-card: 0 8px 28px rgba(0, 0, 0, 0.45);
    --shadow-float: 0 14px 36px rgba(0, 0, 0, 0.62);
    --text: #F5F5F7;
    --text-secondary: rgba(245, 245, 247, 0.72);
    --text-tertiary: rgba(245, 245, 247, 0.48);
    --seg-bg: rgba(255, 255, 255, 0.06);
    --seg-pill: #25252D;
    --dot-grid: rgba(255, 255, 255, 0.075);
    --track: rgba(255, 255, 255, 0.09);
    --crit: #FF453A; --crit-bg: rgba(255, 69, 58, 0.14); --crit-ring: rgba(255, 69, 58, 0.34); --crit-glow: rgba(255, 69, 58, 0.15);
    --high: #FF9F0A; --high-bg: rgba(255, 159, 10, 0.14); --high-ring: rgba(255, 159, 10, 0.32); --high-glow: rgba(255, 159, 10, 0.13);
    --med: #FFD60A; --med-bg: rgba(255, 214, 10, 0.12); --med-ring: rgba(255, 214, 10, 0.30); --med-glow: rgba(255, 214, 10, 0.11);
    --accent: #0A84FF; --accent-bg: rgba(10, 132, 255, 0.13); --accent-ring: rgba(10, 132, 255, 0.32);
    --ok: #30D158; --ok-bg: rgba(48, 209, 88, 0.14); --ok-ring: rgba(48, 209, 88, 0.32); --ok-glow: rgba(48, 209, 88, 0.12);
    --jewel: #BF5AF2; --jewel-bg: rgba(191, 90, 242, 0.14); --jewel-ring: rgba(191, 90, 242, 0.32);
    --edge-default: rgba(255, 255, 255, 0.22); --node-fill: #131319; --node-fill-chain: #1B1316;
    --code-text: #E5E5EA;
  }}
  html[data-theme="light"] {{
    --bg: #F5F5F7;
    --bg-spot: rgba(255, 255, 255, 0.75);
    --surface: #FFFFFF;
    --surface-top: #FFFFFF;
    --surface-elev: #F8F8FA;
    --surface-hover: #EFEFF4;
    --surface-topbar: rgba(245, 245, 247, 0.84);
    --surface-glass: rgba(255, 255, 255, 0.90);
    --surface-code: #141417;
    --hairline: rgba(0, 0, 0, 0.07);
    --hairline-top: rgba(0, 0, 0, 0.05);
    --hairline-bottom: rgba(0, 0, 0, 0.10);
    --hairline-strong: rgba(0, 0, 0, 0.15);
    --specular: inset 0 1px 0 rgba(255, 255, 255, 0.95);
    --shadow-card: 0 2px 14px rgba(0, 0, 0, 0.045);
    --shadow-float: 0 12px 30px rgba(0, 0, 0, 0.12);
    --text: #1D1D1F;
    --text-secondary: rgba(29, 29, 31, 0.70);
    --text-tertiary: rgba(29, 29, 31, 0.46);
    --seg-bg: rgba(0, 0, 0, 0.06);
    --seg-pill: #FFFFFF;
    --dot-grid: rgba(0, 0, 0, 0.09);
    --track: rgba(0, 0, 0, 0.07);
    --crit: #D70015; --crit-bg: rgba(215, 0, 21, 0.08); --crit-ring: rgba(215, 0, 21, 0.24); --crit-glow: rgba(215, 0, 21, 0.09);
    --high: #C93400; --high-bg: rgba(201, 52, 0, 0.08); --high-ring: rgba(201, 52, 0, 0.22); --high-glow: rgba(201, 52, 0, 0.08);
    --med: #B25000; --med-bg: rgba(178, 80, 0, 0.08); --med-ring: rgba(178, 80, 0, 0.22); --med-glow: rgba(178, 80, 0, 0.07);
    --accent: #0066CC; --accent-bg: rgba(0, 102, 204, 0.08); --accent-ring: rgba(0, 102, 204, 0.24);
    --ok: #1E8E3E; --ok-bg: rgba(30, 142, 62, 0.09); --ok-ring: rgba(30, 142, 62, 0.24); --ok-glow: rgba(30, 142, 62, 0.08);
    --jewel: #8944AB; --jewel-bg: rgba(137, 68, 171, 0.09); --jewel-ring: rgba(137, 68, 171, 0.24);
    --edge-default: rgba(0, 0, 0, 0.22); --node-fill: #FFFFFF; --node-fill-chain: #FFF6F5;
    --code-text: #F2F2F7;
  }}
  * {{ box-sizing: border-box; }}
  html, body {{ margin: 0; padding: 0; background-color: var(--bg); color: var(--text); }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "SF Pro Text", system-ui, sans-serif;
    font-size: 13.5px; line-height: 1.48; -webkit-font-smoothing: antialiased; overflow-x: hidden;
    background-image: radial-gradient(ellipse 80% 420px at 50% -120px, var(--bg-spot), transparent 72%);
    background-repeat: no-repeat;
  }}
  .mono {{ font-family: "SF Mono", ui-monospace, Menlo, Consolas, monospace; font-size: 12px; }}
  /* v5.5 Command Palette, Risk Curve, Heatmap, Minimap & Syntax Highlighter */
  .cmdk-backdrop {{ position: fixed; inset: 0; background: rgba(0,0,0,0.58); backdrop-filter: blur(8px); -webkit-backdrop-filter: blur(8px); z-index: 300; display: none; align-items: flex-start; justify-content: center; padding-top: 12vh; }}
  .cmdk-backdrop.open {{ display: flex; }}
  .cmdk-modal {{ width: min(620px, 92vw); background: var(--surface-glass); backdrop-filter: blur(28px) saturate(180%); border: 1px solid var(--hairline-strong); border-radius: 16px; box-shadow: var(--shadow-float); overflow: hidden; }}
  .cmdk-input {{ width: 100%; padding: 14px 18px; border: 0; border-bottom: 1px solid var(--hairline); background: transparent; color: var(--text); font-size: 14.5px; outline: none; font-family: inherit; }}
  .cmdk-list {{ max-height: 360px; overflow-y: auto; padding: 6px; }}
  .cmdk-item {{ width: 100%; display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 9px 12px; border: 0; background: transparent; color: var(--text); border-radius: 9px; cursor: pointer; text-align: left; font-family: inherit; font-size: 13px; }}
  .cmdk-item:hover, .cmdk-item.active {{ background: var(--accent-bg); color: var(--text); }}
  .cmdk-cat {{ font-size: 10.5px; color: var(--text-tertiary); text-transform: uppercase; letter-spacing: 0.05em; }}
  .heatmap-strip {{ display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 10px; }}
  .heatmap-cell {{ background: var(--surface); border: 1px solid var(--hairline); border-radius: 12px; padding: 10px 12px; text-align: left; cursor: pointer; color: var(--text); font-family: inherit; }}
  .heatmap-cell:hover {{ border-color: var(--hairline-strong); background: var(--surface-hover); }}
  .heatmap-bar {{ display: flex; height: 6px; border-radius: 99px; overflow: hidden; background: var(--track); margin-top: 8px; gap: 1px; }}
  .graph-minimap {{ position: absolute; right: 14px; bottom: 14px; width: 168px; height: 106px; background: var(--surface-glass); backdrop-filter: blur(18px); border: 1px solid var(--hairline-strong); border-radius: 10px; box-shadow: var(--shadow-float); overflow: hidden; cursor: pointer; z-index: 12; }}
  .sim-delta-banner {{ position: absolute; top: 64px; left: 50%; transform: translateX(-50%); background: var(--surface-glass); backdrop-filter: blur(18px); border: 1px solid var(--ok-ring); color: var(--text); padding: 6px 14px; border-radius: 999px; font-size: 12px; display: none; align-items: center; gap: 10px; z-index: 14; box-shadow: var(--shadow-float); white-space: nowrap; }}
  .sim-delta-banner.open {{ display: flex; }}
  .graph-search-input {{ height: 28px; width: 150px; padding: 0 10px; border-radius: 7px; border: 1px solid var(--hairline); background: var(--surface); color: var(--text); font-size: 12px; outline: none; }}
  .graph-search-input:focus {{ border-color: var(--accent-ring); }}
  .graph-edge.sim-broken {{ stroke: var(--ok) !important; stroke-dasharray: 5 4; opacity: 0.9 !important; }}
  .syn-kw {{ color: #BF5AF2; font-weight: 560; }}
  .syn-str {{ color: #30D158; }}
  .syn-num {{ color: #FF9F0A; }}
  .syn-com {{ color: rgba(245,245,247,0.42); font-style: italic; }}
  html[data-theme="light"] .syn-kw {{ color: #7C3AED; }}
  html[data-theme="light"] .syn-str {{ color: #15803D; }}
  html[data-theme="light"] .syn-num {{ color: #C2410C; }}
  .src-frame {{ background: var(--surface-code); border: 1px solid var(--hairline); border-radius: 10px; overflow: hidden; margin-top: 10px; font-size: 11.5px; line-height: 1.55; }}
  .src-line {{ display: flex; padding: 1px 10px; white-space: pre; overflow-x: auto; }}
  .src-line.hl {{ background: rgba(255,69,58,0.16); border-left: 2px solid var(--crit); }}
  .src-ln {{ width: 36px; flex: 0 0 36px; color: var(--text-tertiary); user-select: none; }}
  .diff-sbs {{ display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 8px; }}
  .diff-col {{ background: var(--surface-code); border: 1px solid var(--hairline); border-radius: 8px; padding: 8px 10px; overflow-x: auto; font-size: 11.5px; }}
  .diff-rem {{ color: var(--crit); background: var(--crit-bg); padding: 1px 4px; border-radius: 3px; }}
  .diff-add {{ color: var(--ok); background: var(--ok-bg); padding: 1px 4px; border-radius: 3px; }}
  @media (max-width: 960px) {{ .heatmap-strip {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }} .diff-sbs {{ grid-template-columns: 1fr; }} }}
  .tabular {{ font-variant-numeric: tabular-nums; }}

  /* Top Bar */
  .topbar {{
    position: sticky; top: 0; z-index: 40; height: 56px; width: 100%;
    display: grid; grid-template-columns: minmax(0, 1fr) auto minmax(0, 1fr); align-items: center; gap: 12px;
    padding: 0 18px; background: var(--surface-topbar);
    backdrop-filter: blur(26px) saturate(180%); -webkit-backdrop-filter: blur(26px) saturate(180%);
    border-bottom: 1px solid var(--hairline); overflow: hidden;
  }}
  .brand {{ display: flex; align-items: center; gap: 8px; min-width: 0; overflow: hidden; }}
  .brand-mark {{ width: 20px; height: 20px; flex-shrink: 0; color: var(--text); }}
  .brand-name {{ font-size: 14.5px; font-weight: 660; letter-spacing: -0.025em; flex-shrink: 0; }}
  .ver-pill {{
    font-size: 10px; font-weight: 600; color: var(--text-secondary); flex-shrink: 0;
    background: var(--seg-bg); border: 1px solid var(--hairline); border-radius: 999px; padding: 1px 6px;
  }}
  .target-label {{
    color: var(--text-tertiary); font-size: 11.5px; white-space: nowrap; overflow: hidden;
    text-overflow: ellipsis; padding-left: 8px; border-left: 1px solid var(--hairline); max-width: 130px; min-width: 0;
  }}
  .segmented {{
    position: relative; display: inline-flex; align-items: center; background: var(--seg-bg);
    border: 1px solid var(--hairline); border-radius: 10px; padding: 3px; gap: 1px; flex-shrink: 0;
  }}
  .seg-indicator {{
    position: absolute; top: 3px; left: 3px; height: calc(100% - 6px);
    background: var(--seg-pill); border: 1px solid var(--hairline-strong); border-radius: 7px;
    box-shadow: 0 1px 4px rgba(0, 0, 0, 0.22);
    transition: transform 0.28s cubic-bezier(0.22, 1, 0.36, 1), width 0.28s cubic-bezier(0.22, 1, 0.36, 1);
    pointer-events: none;
  }}
  .seg-btn {{
    position: relative; z-index: 1; appearance: none; border: 0; background: transparent;
    color: var(--text-secondary); font: inherit; font-size: 12px; font-weight: 560;
    padding: 5px 10px; border-radius: 7px; cursor: pointer; white-space: nowrap;
  }}
  .seg-btn:hover, .seg-btn.active {{ color: var(--text); }}
  .topbar-right {{ display: flex; align-items: center; justify-content: flex-end; gap: 6px; min-width: 0; flex-shrink: 0; }}
  .meta-strip {{
    font-size: 11px; color: var(--text-tertiary); white-space: nowrap; flex-shrink: 0;
    padding: 3px 8px; border-radius: 999px; background: var(--seg-bg); border: 1px solid var(--hairline);
  }}
  .icon-btn {{
    display: inline-flex; align-items: center; justify-content: center; gap: 5px; flex-shrink: 0;
    height: 30px; padding: 0 10px; border-radius: 8px; border: 1px solid var(--hairline);
    background: var(--surface-elev); color: var(--text-secondary); font: inherit; font-size: 11.5px;
    font-weight: 560; cursor: pointer; white-space: nowrap;
    box-shadow: var(--specular);
    transition: background 0.15s ease, color 0.15s ease, border-color 0.15s ease;
  }}
  .icon-btn.square {{ width: 30px; padding: 0; }}
  .icon-btn:hover {{ background: var(--surface-hover); color: var(--text); border-color: var(--hairline-strong); }}
  .icon-btn svg {{ width: 13.5px; height: 13.5px; flex-shrink: 0; }}

  main {{ max-width: 1400px; margin: 0 auto; padding: 20px 22px 48px; }}
  .tab-panel {{ display: none; }}
  .tab-panel.active {{ display: block; }}

  .sim-banner {{
    display: none; align-items: center; justify-content: space-between; gap: 12px;
    margin-bottom: 14px; padding: 10px 16px; border-radius: 12px;
    background: var(--ok-bg); border: 1px solid var(--ok-ring); color: var(--text); font-size: 12.5px;
  }}
  .sim-banner.open {{ display: flex; }}

  /* Cards with specular depth */
  .card {{
    background: linear-gradient(180deg, var(--surface-top) 0%, var(--surface) 100%);
    border: 1px solid var(--hairline);
    border-top-color: var(--hairline-top);
    border-bottom-color: var(--hairline-bottom);
    box-shadow: var(--specular), var(--shadow-card);
    border-radius: 16px; padding: 20px 22px;
  }}
  .card-title-row {{ display: flex; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 14px; }}
  .card-label {{ font-size: 11px; font-weight: 640; text-transform: uppercase; letter-spacing: 0.06em; color: var(--text-tertiary); }}
  .card-heading {{ margin: 0; font-size: 15.5px; font-weight: 640; letter-spacing: -0.02em; }}
  .card-sub {{ color: var(--text-secondary); font-size: 12px; }}

  .bento {{ display: grid; grid-template-columns: repeat(12, minmax(0, 1fr)); gap: 14px; }}
  .span-5 {{ grid-column: span 5; }}
  .span-7 {{ grid-column: span 7; }}
  .span-12 {{ grid-column: span 12; }}

  /* Blast Radius Card */
  .gauge-card {{ display: flex; flex-direction: column; justify-content: space-between; position: relative; overflow: hidden; }}
  .gauge-glow {{
    position: absolute; top: 38px; left: 50%; transform: translateX(-50%);
    width: 240px; height: 170px; border-radius: 50%; pointer-events: none;
    background: radial-gradient(circle, var(--crit-glow) 0%, transparent 70%);
    transition: background 0.4s ease;
  }}
  .gauge-glow.crit {{ background: radial-gradient(circle, var(--crit-glow) 0%, transparent 70%); }}
  .gauge-glow.high {{ background: radial-gradient(circle, var(--high-glow) 0%, transparent 70%); }}
  .gauge-glow.med {{ background: radial-gradient(circle, var(--med-glow) 0%, transparent 70%); }}
  .gauge-glow.ok {{ background: radial-gradient(circle, var(--ok-glow) 0%, transparent 70%); }}
  .gauge-wrap {{ position: relative; z-index: 1; display: flex; flex-direction: column; align-items: center; justify-content: center; padding: 0 0 6px; }}
  .gauge-svg {{ width: 218px; height: 152px; overflow: visible; }}
  .gauge-track {{ fill: none; stroke: var(--track); stroke-width: 11; stroke-linecap: round; }}
  .gauge-arc {{ fill: none; stroke-width: 11; stroke-linecap: round; transition: stroke-dasharray 0.45s cubic-bezier(0.22, 1, 0.36, 1), stroke 0.3s ease; }}
  .gauge-arc.crit {{ stroke: var(--crit); }}
  .gauge-arc.high {{ stroke: var(--high); }}
  .gauge-arc.med {{ stroke: var(--med); }}
  .gauge-arc.ok {{ stroke: var(--ok); }}
  .gauge-tick {{ stroke: var(--text-tertiary); stroke-width: 1; opacity: 0.42; }}
  .gauge-tick.major {{ stroke-width: 1.5; opacity: 0.85; }}
  .gauge-score {{ font-size: 56px; font-weight: 680; letter-spacing: -0.04em; fill: var(--text); }}
  .gauge-denom {{ font-size: 10px; fill: var(--text-tertiary); font-weight: 600; letter-spacing: 0.08em; }}
  .mini-stats {{
    position: relative; z-index: 1;
    display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 0;
    padding-top: 12px; border-top: 1px solid var(--hairline); text-align: center;
  }}
  .mini-stat-cell {{ padding: 2px 8px; border-right: 1px solid var(--hairline); }}
  .mini-stat-cell:last-child {{ border-right: 0; }}
  .mini-stat-label {{ display: inline-flex; align-items: center; gap: 5px; font-size: 11px; color: var(--text-secondary); font-weight: 500; }}
  .mini-stat-val {{ font-size: 21px; font-weight: 650; letter-spacing: -0.025em; margin-top: 2px; }}

  /* Findings & Attack Surface */
  .surface-card {{ display: flex; flex-direction: column; justify-content: space-between; }}
  .stacked-bar {{ display: flex; height: 9px; border-radius: 999px; overflow: hidden; background: var(--track); gap: 2px; margin: 2px 0 16px; }}
  .seg-crit {{ background: var(--crit); }}
  .seg-high {{ background: var(--high); }}
  .seg-med {{ background: var(--med); }}
  .seg-low {{ background: var(--accent); }}
  .sev-grid {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; margin-bottom: 16px; }}
  .sev-tile {{
    position: relative; overflow: hidden; appearance: none; text-align: left;
    border: 1px solid var(--hairline); background: var(--surface-elev);
    border-radius: 12px; padding: 13px 13px 11px; cursor: pointer; color: var(--text);
    box-shadow: var(--specular);
    transition: transform 0.16s cubic-bezier(0.22, 1, 0.36, 1), background 0.16s ease, border-color 0.16s ease;
  }}
  .sev-tile::before {{ content: ""; position: absolute; top: 0; left: 0; right: 0; height: 2px; background: var(--accent); opacity: 0.9; }}
  .sev-tile.t-crit::before {{ background: var(--crit); }}
  .sev-tile.t-high::before {{ background: var(--high); }}
  .sev-tile.t-med::before {{ background: var(--med); }}
  .sev-tile.t-low::before {{ background: var(--accent); }}
  .sev-tile:hover {{ transform: translateY(-1px); background: var(--surface-hover); border-color: var(--hairline-strong); }}
  .sev-head {{ display: flex; align-items: center; gap: 6px; font-size: 11.5px; font-weight: 560; color: var(--text-secondary); }}
  .sev-dot {{ width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; }}
  .sev-num {{ font-size: 32px; font-weight: 670; letter-spacing: -0.03em; margin-top: 6px; line-height: 1.05; }}
  .sev-pct {{ font-size: 11px; color: var(--text-tertiary); margin-top: 4px; }}
  .surface-foot {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; padding-top: 12px; border-top: 1px solid var(--hairline); }}
  .foot-item-label {{ font-size: 11px; color: var(--text-tertiary); font-weight: 500; }}
  .foot-item-val {{ font-size: 19px; font-weight: 640; letter-spacing: -0.02em; margin-top: 2px; }}

  /* Pills */
  .pill {{
    display: inline-flex; align-items: center; gap: 5px; padding: 2px 8px; border-radius: 999px;
    font-size: 10.5px; font-weight: 600; border: 1px solid transparent; white-space: nowrap;
  }}
  .pill-crit {{ color: var(--crit); background: var(--crit-bg); border-color: var(--crit-ring); }}
  .pill-high {{ color: var(--high); background: var(--high-bg); border-color: var(--high-ring); }}
  .pill-med {{ color: var(--med); background: var(--med-bg); border-color: var(--med-ring); }}
  .pill-low, .pill-accent {{ color: var(--accent); background: var(--accent-bg); border-color: var(--accent-ring); }}
  .pill-ok, .pill-pass {{ color: var(--ok); background: var(--ok-bg); border-color: var(--ok-ring); }}
  .pill-jewel {{ color: var(--jewel); background: var(--jewel-bg); border-color: var(--jewel-ring); }}
  .pill-neutral {{ color: var(--text-secondary); background: var(--seg-bg); border-color: var(--hairline); }}

  /* Tables & Chokepoint Action Pills */
  .table-wrap {{ width: 100%; overflow-x: auto; }}
  table.clean-table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  table.clean-table th {{
    text-align: left; font-size: 10.5px; font-weight: 620; text-transform: uppercase; letter-spacing: 0.06em;
    color: var(--text-tertiary); padding: 0 12px 10px; border-bottom: 1px solid var(--hairline); white-space: nowrap;
  }}
  table.clean-table td {{ padding: 12px 12px; border-bottom: 1px solid var(--hairline); vertical-align: middle; }}
  table.clean-table tr:last-child td {{ border-bottom: 0; }}
  table.clean-table tbody tr:hover {{ background: rgba(255, 255, 255, 0.025); }}
  html[data-theme="light"] table.clean-table tbody tr:hover {{ background: var(--surface-elev); }}
  .rank-num {{ color: var(--text-tertiary); font-weight: 600; width: 38px; }}
  .roi-cell {{ display: flex; align-items: center; gap: 10px; min-width: 190px; }}
  .bar-track {{ flex: 1; height: 6px; border-radius: 999px; background: var(--track); overflow: hidden; }}
  .bar-fill {{ height: 100%; border-radius: 999px; background: linear-gradient(90deg, var(--accent), #5AC8FA); }}
  .bar-fill.roi {{ background: linear-gradient(90deg, var(--high), var(--crit)); }}
  .bar-fill.ok {{ background: var(--ok); }}
  .bar-fill.med {{ background: var(--med); }}
  .bar-fill.crit {{ background: var(--crit); }}

  .action-pill {{
    display: inline-flex; align-items: center; gap: 5px; appearance: none;
    background: var(--seg-bg); border: 1px solid var(--hairline-strong); color: var(--text);
    font: inherit; font-size: 11.5px; font-weight: 560; padding: 5px 10px; border-radius: 999px;
    cursor: pointer; white-space: nowrap; margin-left: 4px;
    transition: background 0.15s ease, border-color 0.15s ease, color 0.15s ease;
  }}
  .action-pill svg {{ width: 12px; height: 12px; flex-shrink: 0; opacity: 0.85; }}
  .action-pill:hover {{ background: var(--accent-bg); border-color: var(--accent-ring); color: var(--accent); }}
  .action-pill.active-sim {{ background: var(--ok-bg); border-color: var(--ok-ring); color: var(--ok); }}
  .link-btn {{
    appearance: none; background: var(--seg-bg); border: 1px solid var(--hairline-strong); color: var(--accent);
    font: inherit; font-size: 11.5px; font-weight: 560; padding: 5px 10px; border-radius: 999px;
    cursor: pointer; white-space: nowrap;
  }}
  .link-btn:hover {{ background: var(--accent-bg); border-color: var(--accent-ring); }}

  .comp-snap-grid {{ display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 12px; }}
  .comp-snap-card {{
    appearance: none; text-align: left;
    background: linear-gradient(180deg, var(--surface-top) 0%, var(--surface) 100%);
    border: 1px solid var(--hairline); border-top-color: var(--hairline-top);
    box-shadow: var(--specular), var(--shadow-card); border-radius: 14px; padding: 15px 16px;
    cursor: pointer; color: var(--text); transition: transform 0.15s ease, border-color 0.15s ease;
  }}
  .comp-snap-card:hover {{ transform: translateY(-1px); border-color: var(--hairline-strong); }}
  .comp-snap-name {{ font-size: 11.5px; font-weight: 600; color: var(--text-secondary); }}
  .comp-snap-pct {{ font-size: 25px; font-weight: 670; letter-spacing: -0.03em; margin: 5px 0 9px; }}
  .comp-snap-meta {{ font-size: 11px; color: var(--text-tertiary); margin-top: 7px; }}

  /* Deep-Zoom Interactive Graph Tab */
  .graph-shell {{
    position: relative; height: calc(100vh - 114px); min-height: 580px; max-height: 820px;
    border: 1px solid var(--hairline); border-top-color: var(--hairline-top);
    border-radius: 16px; background-color: var(--surface);
    background-image: radial-gradient(circle, var(--dot-grid) 1.15px, transparent 1.15px);
    background-size: 22px 22px; overflow: hidden; box-shadow: var(--specular), var(--shadow-card);
  }}
  .graph-toolbar {{
    position: absolute; top: 14px; left: 14px; z-index: 12; display: flex; align-items: center;
    gap: 6px; padding: 5px 8px; background: var(--surface-glass);
    backdrop-filter: blur(20px) saturate(160%); -webkit-backdrop-filter: blur(20px) saturate(160%);
    border: 1px solid var(--hairline-strong); border-radius: 12px; box-shadow: var(--shadow-float);
    flex-wrap: wrap; max-width: calc(100% - 28px);
  }}
  .graph-zoom-bar {{
    position: absolute; bottom: 14px; left: 14px; z-index: 12; display: flex; align-items: center;
    gap: 4px; padding: 5px 7px; background: var(--surface-glass);
    backdrop-filter: blur(20px) saturate(160%); -webkit-backdrop-filter: blur(20px) saturate(160%);
    border: 1px solid var(--hairline-strong); border-radius: 12px; box-shadow: var(--shadow-float);
  }}
  .graph-tool-btn {{
    appearance: none; height: 28px; min-width: 28px; padding: 0 9px; border-radius: 7px;
    border: 1px solid transparent; background: transparent; color: var(--text-secondary);
    font: inherit; font-size: 12px; font-weight: 560; cursor: pointer;
    display: inline-flex; align-items: center; justify-content: center; gap: 5px; white-space: nowrap;
  }}
  .graph-tool-btn:hover {{ background: var(--surface-hover); color: var(--text); }}
  .graph-tool-btn.active {{ background: var(--seg-pill); color: var(--text); border-color: var(--hairline-strong); }}
  .graph-tool-btn.active-amber {{ background: var(--high-bg); color: var(--high); border-color: var(--high-ring); }}
  .zoom-pct {{
    min-width: 48px; text-align: center; font-size: 11.5px; font-weight: 600; color: var(--text);
    padding: 0 4px; user-select: none;
  }}
  .graph-sep {{ width: 1px; height: 18px; background: var(--hairline-strong); margin: 0 2px; }}
  .graph-select {{
    height: 28px; background: var(--surface-elev); color: var(--text); border: 1px solid var(--hairline);
    border-radius: 7px; padding: 0 8px; font: inherit; font-size: 12px; max-width: 290px;
  }}
  .graph-legend {{
    position: absolute; bottom: 14px; right: 14px; z-index: 10; display: flex; align-items: center;
    gap: 12px; padding: 6px 12px; background: var(--surface-glass);
    backdrop-filter: blur(20px); border: 1px solid var(--hairline); border-radius: 10px;
    font-size: 11px; color: var(--text-secondary);
    transition: right 0.28s cubic-bezier(0.22, 1, 0.36, 1);
  }}
  .graph-shell.drawer-open .graph-legend {{ right: 382px; }}
  .legend-item {{ display: inline-flex; align-items: center; gap: 5px; white-space: nowrap; }}
  .legend-dash {{ width: 12px; height: 10px; border: 1.5px dashed var(--high); border-radius: 3px; display: inline-block; }}
  .graph-viewport {{ width: 100%; height: 100%; cursor: grab; touch-action: none; }}
  .graph-viewport.dragging {{ cursor: grabbing; }}
  #attack-graph {{ width: 100%; height: 100%; display: block; user-select: none; }}
  .lane-header-text {{ fill: var(--text-tertiary); font-size: 11px; font-weight: 650; letter-spacing: 0.09em; text-transform: uppercase; }}
  .lane-divider {{ stroke: var(--hairline-strong); stroke-dasharray: 4 6; opacity: 0.55; }}
  .graph-edge {{ fill: none; stroke: var(--edge-default); stroke-width: 1.4; opacity: 0.22; transition: opacity 0.2s ease, stroke 0.2s ease, stroke-width 0.2s ease; }}
  .graph-edge.chain {{ stroke: var(--crit); stroke-width: 1.6; opacity: 0.14; }}
  .graph-edge.focused-chain {{ stroke: var(--crit); stroke-width: 2.1; opacity: 0.62; }}
  .graph-edge.active-flow {{ stroke: var(--crit); stroke-width: 2.5; opacity: 1; stroke-dasharray: 7 5; animation: edgeFlow 1.05s linear infinite; }}
  .graph-edge.hover-hi {{ stroke: var(--accent); stroke-width: 2.4; opacity: 1; }}
  .graph-edge.sim-broken {{ stroke: var(--ok); stroke-dasharray: 3 5; opacity: 0.35; }}
  .graph-edge.dim {{ opacity: 0.07; }}
  @keyframes edgeFlow {{ from {{ stroke-dashoffset: 24; }} to {{ stroke-dashoffset: 0; }} }}
  .node-g {{ cursor: pointer; transition: opacity 0.2s ease; }}
  .node-g.dim {{ opacity: 0.20; }}
  .node-g.sim-fixed {{ opacity: 0.50; }}
  .node-rect {{ fill: var(--node-fill); stroke: var(--hairline-strong); stroke-width: 1.25; }}
  .node-rect.chain {{ fill: var(--node-fill-chain); }}
  .node-rect.role-entry_point {{ stroke: var(--crit-ring); }}
  .node-rect.role-pivot {{ stroke: var(--high-ring); }}
  .node-rect.role-crown_jewel {{ stroke: var(--jewel-ring); }}
  .node-rect.selected {{ stroke: var(--accent); stroke-width: 2.4; }}
  .cp-ring {{ fill: none; stroke: var(--high); stroke-width: 1.5; stroke-dasharray: 5 4; opacity: 0.92; }}
  .node-title {{ fill: var(--text); font-size: 13px; font-weight: 650; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", system-ui, sans-serif; }}
  .node-sub {{ fill: var(--text-tertiary); font-size: 11px; font-weight: 500; font-family: "SF Mono", ui-monospace, Menlo, Consolas, monospace; }}
  .node-badge-text {{ font-size: 9.5px; font-weight: 700; letter-spacing: 0.04em; }}

  .inspector-drawer {{
    position: absolute; top: 14px; right: 14px; bottom: 14px; width: 356px; z-index: 15;
    background: var(--surface-glass); backdrop-filter: blur(24px) saturate(180%);
    -webkit-backdrop-filter: blur(24px) saturate(180%);
    border: 1px solid var(--hairline-strong); border-radius: 14px; box-shadow: var(--shadow-float);
    padding: 18px; display: flex; flex-direction: column; overflow-y: auto;
    transform: translateX(384px); opacity: 0; pointer-events: none;
    transition: transform 0.28s cubic-bezier(0.22, 1, 0.36, 1), opacity 0.22s ease;
  }}
  .inspector-drawer.open {{ transform: translateX(0); opacity: 1; pointer-events: auto; }}
  .drawer-head {{ display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; padding-bottom: 14px; border-bottom: 1px solid var(--hairline); }}
  .drawer-title {{ font-size: 13px; font-weight: 650; word-break: break-word; margin: 2px 0 0; }}
  .drawer-sec {{ padding: 14px 0; border-bottom: 1px solid var(--hairline); }}
  .drawer-sec:last-child {{ border-bottom: 0; padding-bottom: 0; }}
  .drawer-kv {{ display: flex; justify-content: space-between; gap: 12px; font-size: 12px; margin-bottom: 7px; }}
  .drawer-k {{ color: var(--text-tertiary); }}
  .drawer-v {{ color: var(--text); text-align: right; word-break: break-word; }}
  .drawer-list {{ display: flex; flex-direction: column; gap: 6px; margin-top: 8px; }}
  .drawer-chip {{
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    padding: 6px 9px; background: var(--surface-elev); border: 1px solid var(--hairline);
    border-radius: 8px; font-size: 11.5px;
  }}
  .phase-item {{ padding: 8px 10px; background: var(--surface-elev); border: 1px solid var(--hairline); border-radius: 8px; margin-top: 6px; font-size: 11.5px; }}
  .drawer-cta {{
    appearance: none; width: 100%; height: 34px; border: 0; border-radius: 9px;
    background: var(--accent); color: #FFFFFF; font: inherit; font-size: 12.5px;
    font-weight: 600; cursor: pointer; margin-top: 8px;
  }}
  .drawer-cta.secondary {{ background: var(--surface-elev); color: var(--text); border: 1px solid var(--hairline-strong); }}

  /* Findings Explorer */
  .explorer-bar {{ display: flex; align-items: center; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }}
  .search-wrap {{ position: relative; flex: 1; min-width: 220px; }}
  .search-wrap svg {{ position: absolute; left: 11px; top: 50%; transform: translateY(-50%); width: 14px; height: 14px; color: var(--text-tertiary); pointer-events: none; }}
  .search-input {{
    width: 100%; height: 34px; padding: 0 36px 0 34px; border-radius: 9px;
    border: 1px solid var(--hairline); background: var(--surface-elev); color: var(--text);
    font: inherit; font-size: 12.5px; outline: none;
  }}
  .search-input:focus {{ border-color: var(--accent); }}
  .kbd-hint {{ position: absolute; right: 9px; top: 50%; transform: translateY(-50%); font-size: 10.5px; color: var(--text-tertiary); border: 1px solid var(--hairline); border-radius: 4px; padding: 0 5px; line-height: 17px; }}
  .sev-pills {{ display: inline-flex; align-items: center; gap: 3px; background: var(--seg-bg); border: 1px solid var(--hairline); border-radius: 9px; padding: 3px; }}
  .filter-pill {{ appearance: none; border: 0; background: transparent; color: var(--text-secondary); font: inherit; font-size: 11.5px; font-weight: 560; padding: 4px 10px; border-radius: 6px; cursor: pointer; }}
  .filter-pill:hover {{ color: var(--text); }}
  .filter-pill.active {{ background: var(--seg-pill); color: var(--text); box-shadow: 0 1px 2px rgba(0, 0, 0, 0.16); }}
  .filter-select {{ height: 34px; padding: 0 10px; border-radius: 9px; border: 1px solid var(--hairline); background: var(--surface-elev); color: var(--text); font: inherit; font-size: 12.5px; }}
  .findings-list {{ border: 1px solid var(--hairline); border-radius: 14px; background: var(--surface); overflow: hidden; box-shadow: var(--shadow-card); }}
  .finding-row {{ border-bottom: 1px solid var(--hairline); }}
  .finding-row:last-child {{ border-bottom: 0; }}
  .finding-summary {{
    width: 100%; appearance: none; border: 0; background: transparent; color: var(--text);
    font: inherit; text-align: left; display: grid; grid-template-columns: 10px 108px minmax(0, 1fr) auto 18px;
    align-items: center; gap: 12px; padding: 13px 16px; cursor: pointer;
  }}
  .finding-summary:hover {{ background: var(--surface-elev); }}
  .finding-main {{ min-width: 0; }}
  .finding-title {{ font-size: 13.5px; font-weight: 580; letter-spacing: -0.01em; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }}
  .finding-sub {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: 3px; color: var(--text-tertiary); font-size: 11.5px; }}
  .finding-badges {{ display: flex; align-items: center; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }}
  .chevron {{ width: 15px; height: 15px; color: var(--text-tertiary); transition: transform 0.2s cubic-bezier(0.22, 1, 0.36, 1); }}
  .finding-row.open .chevron {{ transform: rotate(90deg); }}
  .finding-body {{ display: none; padding: 0 16px 18px 40px; background: var(--surface-elev); border-top: 1px solid var(--hairline); }}
  .finding-row.open .finding-body {{ display: block; }}
  .finding-grid {{ display: grid; grid-template-columns: minmax(0, 1.15fr) minmax(0, 1fr); gap: 18px; padding-top: 14px; }}
  .finding-desc {{ font-size: 12.5px; color: var(--text-secondary); margin: 0 0 10px; }}
  .finding-evidence {{ font-size: 12px; padding: 8px 10px; background: var(--surface); border: 1px solid var(--hairline); border-radius: 8px; color: var(--text); word-break: break-word; }}
  .finding-tags {{ display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }}
  .steps-list {{ margin: 6px 0 12px; padding-left: 18px; color: var(--text-secondary); font-size: 12.5px; }}
  .code-box {{ background: var(--surface-code); border: 1px solid var(--hairline); border-radius: 10px; overflow: hidden; }}
  .code-head {{ display: flex; align-items: center; justify-content: space-between; padding: 6px 10px; border-bottom: 1px solid rgba(255, 255, 255, 0.08); font-size: 11px; color: rgba(245, 245, 247, 0.55); }}
  .copy-btn {{ appearance: none; border: 1px solid rgba(255, 255, 255, 0.14); background: rgba(255, 255, 255, 0.06); color: #F5F5F7; font: inherit; font-size: 11px; font-weight: 550; padding: 2px 8px; border-radius: 6px; cursor: pointer; }}
  .code-box pre {{ margin: 0; padding: 12px; color: var(--code-text); overflow-x: auto; font-family: "SF Mono", ui-monospace, Menlo, Consolas, monospace; font-size: 12px; line-height: 1.5; }}
  .empty-state {{ padding: 36px 20px; text-align: center; color: var(--text-tertiary); font-size: 13px; }}

  .comp-summary-strip {{ display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; margin: 14px 0 16px; }}
  .comp-stat {{ background: var(--surface-elev); border: 1px solid var(--hairline); border-radius: 12px; padding: 12px 16px; }}
  .comp-stat-label {{ font-size: 11px; color: var(--text-tertiary); text-transform: uppercase; letter-spacing: 0.05em; }}
  .comp-stat-val {{ font-size: 24px; font-weight: 660; letter-spacing: -0.025em; margin-top: 3px; }}
  .rule-jump-btn {{
    appearance: none; border: 1px solid var(--crit-ring); background: var(--crit-bg); color: var(--crit);
    font-family: "SF Mono", ui-monospace, Menlo, Consolas, monospace; font-size: 11px; font-weight: 600;
    padding: 2px 7px; border-radius: 6px; cursor: pointer; margin: 2px 4px 2px 0;
  }}

  /* Modal */
  .modal-backdrop {{
    display: none; position: fixed; inset: 0; z-index: 60; background: rgba(0, 0, 0, 0.62);
    align-items: center; justify-content: center; padding: 20px;
  }}
  .modal-backdrop.open {{ display: flex; }}
  .modal-card {{
    width: min(760px, 100%); max-height: 80vh; display: flex; flex-direction: column;
    background: var(--surface); border: 1px solid var(--hairline-strong); border-radius: 16px;
    padding: 20px; box-shadow: var(--shadow-float);
  }}
  .modal-card pre {{ flex: 1; overflow: auto; background: var(--surface-code); color: var(--code-text); border-radius: 10px; padding: 12px; font-family: "SF Mono", ui-monospace, monospace; font-size: 12px; }}

  @media (max-width: 1380px) {{
    .target-label {{ display: none; }}
  }}
  @media (max-width: 1360px) {{
    .meta-strip {{ display: none; }}
  }}
  @media (max-width: 1220px) {{
    .topbar {{ display: flex; justify-content: space-between; padding: 0 14px; gap: 8px; }}
    .span-5, .span-7 {{ grid-column: span 12; }}
    .comp-snap-grid {{ grid-template-columns: repeat(3, minmax(0, 1fr)); }}
    .finding-grid {{ grid-template-columns: 1fr; }}
    .graph-legend {{ display: none; }}
  }}
  @media (max-width: 780px) {{
    main {{ padding: 16px 14px 40px; }}
    .sev-grid, .surface-foot, .comp-summary-strip {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    .comp-snap-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    .finding-summary {{ grid-template-columns: 10px 92px minmax(0, 1fr) 16px; }}
    .finding-badges {{ display: none; }}
  }}
  @media print {{
    :root, html[data-theme="dark"], html[data-theme="light"] {{
      --bg: #FFFFFF; --surface: #FFFFFF; --surface-top: #FFFFFF; --surface-elev: #F7F7F8; --surface-code: #F4F4F6; --code-text: #1D1D1F;
      --text: #1D1D1F; --text-secondary: #48484A; --text-tertiary: #6E6E73;
      --hairline: rgba(0, 0, 0, 0.12); --hairline-strong: rgba(0, 0, 0, 0.22);
      --crit: #B30012; --high: #A63B00; --med: #8A4B00; --accent: #0055B3; --ok: #146C2E; --jewel: #6E328A;
      --shadow-card: none; --shadow-float: none; --specular: none;
    }}
    body {{ background: #FFFFFF; color: #1D1D1F; background-image: none; }}
    .topbar, .graph-toolbar, .graph-zoom-bar, .graph-legend, .inspector-drawer, .explorer-bar, .copy-btn, .action-pill, .link-btn, .sim-banner, .gauge-glow {{ display: none !important; }}
    .tab-panel {{ display: block !important; page-break-after: always; }}
    .tab-panel:last-child {{ page-break-after: auto; }}
    .finding-body {{ display: block !important; }}
    .graph-shell {{ height: 520px; max-height: none; background-image: none; }}
  }}
</style>
</head>
<body>
<header class="topbar">
  <div class="brand">
    <svg class="brand-mark" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
      <polygon points="12 2.5 20.5 7.4 20.5 16.6 12 21.5 3.5 16.6 3.5 7.4" />
      <circle cx="12" cy="8.4" r="1.4" fill="currentColor" stroke="none" />
      <circle cx="8.6" cy="14.6" r="1.4" fill="currentColor" stroke="none" />
      <circle cx="15.4" cy="14.6" r="1.4" fill="currentColor" stroke="none" />
      <line x1="12" y1="9.8" x2="9.4" y2="13.4" stroke-width="1.4" />
      <line x1="12" y1="9.8" x2="14.6" y2="13.4" stroke-width="1.4" />
      <line x1="10" y1="14.6" x2="14" y2="14.6" stroke-width="1.4" />
    </svg>
    <span class="brand-name">infera</span>
    <span class="ver-pill mono">v{version_esc}</span>
    <span class="target-label mono" title="{target_esc}">{target_esc}</span>
  </div>

  <nav class="segmented" role="tablist" aria-label="Report views">
    <div class="seg-indicator" id="seg-indicator"></div>
    <button class="seg-btn active" role="tab" data-tab="overview">Overview</button>
    <button class="seg-btn" role="tab" data-tab="graph">Attack Graph</button>
    <button class="seg-btn" role="tab" data-tab="findings">Findings</button>
    <button class="seg-btn" role="tab" data-tab="compliance">Compliance</button>
    <button class="seg-btn" role="tab" data-tab="bom">AI-BOM</button>
  </nav>

  <div class="topbar-right">
    <span class="meta-strip mono tabular">{result.rule_count} rules &middot; {elapsed_str}</span>
    <button class="icon-btn" id="cmdk-trigger" title="Open Command Palette (Cmd+K / Ctrl+K)" aria-label="Open Command Palette">
      <span>Search</span>
      <span class="kbd-hint mono" style="position:static;transform:none;margin-left:4px">&#8984;K</span>
    </button>
    <button class="icon-btn" id="copy-pr-btn" title="Copy Markdown PR comment" aria-label="Copy PR Comment">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <rect x="9" y="9" width="12" height="12" rx="2" />
        <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
      </svg>
      <span>PR Comment</span>
    </button>
    {rescan_btn}
    <button class="icon-btn square" id="theme-toggle" title="Toggle appearance" aria-label="Toggle light and dark theme">
      <svg id="theme-icon-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
        <circle cx="12" cy="12" r="4" />
        <line x1="12" y1="2.5" x2="12" y2="5" /><line x1="12" y1="19" x2="12" y2="21.5" />
        <line x1="4.9" y1="4.9" x2="6.7" y2="6.7" /><line x1="17.3" y1="17.3" x2="19.1" y2="19.1" />
        <line x1="2.5" y1="12" x2="5" y2="12" /><line x1="19" y1="12" x2="21.5" y2="12" />
        <line x1="4.9" y1="19.1" x2="6.7" y2="17.3" /><line x1="17.3" y1="6.7" x2="19.1" y2="4.9" />
      </svg>
      <svg id="theme-icon-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" style="display:none">
        <path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5z" />
      </svg>
    </button>
    <button class="icon-btn" id="print-btn" title="Export or print PDF">
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
        <polyline points="6 9 6 3 18 3 18 9" />
        <path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2" />
        <rect x="6" y="14" width="12" height="7" rx="1" />
      </svg>
      <span>Export PDF</span>
    </button>
  </div>
</header>

<main>
  <div class="sim-banner" id="sim-banner">
    <div id="sim-banner-text" class="mono"></div>
    <button class="link-btn" onclick="resetSimulation()">Reset Simulation</button>
  </div>

  <!-- TAB 1: OVERVIEW -->
  <section id="tab-overview" class="tab-panel active">
    <div class="bento">
      <div class="card gauge-card span-5">
        <div class="gauge-glow {gauge_cls}" id="gauge-glow"></div>
        <div class="card-title-row" style="position:relative;z-index:1">
          <span class="card-label">Blast Radius</span>
          <span class="pill pill-{gauge_cls} mono" id="gauge-grade-pill">GRADE {html.escape(br.grade)}</span>
        </div>
        <div class="gauge-wrap">
          <svg class="gauge-svg" viewBox="0 0 220 156" aria-label="Blast radius score {br.score} out of 100">
            {ticks_svg}
            <path d="M 49.4 143 A 70 70 0 1 1 170.6 143" class="gauge-track" />
            <path id="gauge-arc" d="M 49.4 143 A 70 70 0 1 1 170.6 143" class="gauge-arc {gauge_cls}" stroke-dasharray="{arc_filled} {arc_len}" />
            <text id="gauge-score-text" x="110" y="106" text-anchor="middle" class="gauge-score tabular">{br.score}</text>
            <text x="110" y="134" text-anchor="middle" class="gauge-denom mono">EXPOSURE INDEX</text>
          </svg>
        </div>
        <div class="mini-stats">
          <div class="mini-stat-cell"><div class="mini-stat-label"><span class="sev-dot" style="background:var(--crit)"></span>Entry Points</div><div class="mini-stat-val tabular">{br.entry_point_count}</div></div>
          <div class="mini-stat-cell"><div class="mini-stat-label"><span class="sev-dot" style="background:var(--high)"></span>Pivots</div><div class="mini-stat-val tabular">{br.pivot_count}</div></div>
          <div class="mini-stat-cell"><div class="mini-stat-label"><span class="sev-dot" style="background:var(--jewel)"></span>Crown Jewels</div><div class="mini-stat-val tabular">{br.crown_jewel_count}</div></div>
        </div>
      </div>

      <div class="card surface-card span-7">
        <div>
          <div class="card-title-row">
            <span class="card-label">Findings &amp; Attack Surface</span>
            <span class="card-sub mono tabular">{result.scanned_files} files &middot; {result.resource_count} resources &middot; {result.edge_count} edges</span>
          </div>
          <div class="stacked-bar" aria-label="Severity distribution">
            {f'<div class="seg-crit" style="width:{pct_crit}%"></div>' if pct_crit > 0 else ''}
            {f'<div class="seg-high" style="width:{pct_high}%"></div>' if pct_high > 0 else ''}
            {f'<div class="seg-med" style="width:{pct_med}%"></div>' if pct_med > 0 else ''}
            {f'<div class="seg-low" style="width:{pct_low}%"></div>' if pct_low > 0 else ''}
          </div>
          <div class="sev-grid">
            <button class="sev-tile t-crit" data-jump-sev="critical"><div class="sev-head"><span class="sev-dot" style="background:var(--crit)"></span>Critical</div><div class="sev-num tabular">{counts[Severity.CRITICAL]}</div><div class="sev-pct tabular">{pct_crit:.0f}% of active</div></button>
            <button class="sev-tile t-high" data-jump-sev="high"><div class="sev-head"><span class="sev-dot" style="background:var(--high)"></span>High</div><div class="sev-num tabular">{counts[Severity.HIGH]}</div><div class="sev-pct tabular">{pct_high:.0f}% of active</div></button>
            <button class="sev-tile t-med" data-jump-sev="medium"><div class="sev-head"><span class="sev-dot" style="background:var(--med)"></span>Medium</div><div class="sev-num tabular">{counts[Severity.MEDIUM]}</div><div class="sev-pct tabular">{pct_med:.0f}% of active</div></button>
            <button class="sev-tile t-low" data-jump-sev="low"><div class="sev-head"><span class="sev-dot" style="background:var(--accent)"></span>Low</div><div class="sev-num tabular">{counts[Severity.LOW]}</div><div class="sev-pct tabular">{pct_low:.0f}% of active</div></button>
          </div>
        </div>
        <div class="surface-foot">
          <div><div class="foot-item-label">Attack Chains</div><div class="foot-item-val tabular" id="ov-chains-val">{br.total_chains}</div></div>
          <div><div class="foot-item-label">Active Findings</div><div class="foot-item-val tabular">{total_active}</div></div>
          <div><div class="foot-item-label">Baselined</div><div class="foot-item-val tabular">{baselined_count}</div></div>
          <div><div class="foot-item-label">Suppressed</div><div class="foot-item-val tabular">{suppressed_count}</div></div>
        </div>
      </div>

      <div class="card span-12" id="opt-curve-card">
        <div class="card-title-row" style="flex-wrap:wrap">
          <div><span class="card-label">Exact Minimum Hitting-Set</span><h2 class="card-heading" style="margin-top:2px">Optimal Remediation Curve</h2></div>
          <div style="display:flex;gap:8px;align-items:center">
            <button type="button" class="action-pill" id="btn-sim-opt3">Simulate Optimal Top-3</button>
          </div>
        </div>
        <svg id="opt-curve-svg" viewBox="0 0 880 185" width="100%" style="display:block;max-height:190px" aria-label="Optimal risk reduction curve"></svg>
      </div>

      <div class="card span-12">
        <div class="card-title-row">
          <div><span class="card-label">Top Chokepoints</span><h2 class="card-heading" style="margin-top:2px">Remediation ROI</h2></div>
          <span class="card-sub">Simulate Fix previews in-memory blast-radius reduction</span>
        </div>
        <div class="table-wrap">
          <table class="clean-table">
            <thead>
              <tr><th>Rank</th><th>Resource</th><th>Role</th><th>Path Reduction</th><th style="text-align:right">Downstream Jewels</th><th style="text-align:right">Actions</th></tr>
            </thead>
            <tbody id="chokepoint-tbody"></tbody>
          </table>
        </div>
      </div>

      <div class="span-12"><div class="heatmap-strip" id="comp-heatmap-strip"></div></div>
      <div class="span-12"><div class="comp-snap-grid" id="comp-snap-grid"></div></div>
    </div>
  </section>

  <!-- TAB 2: INTERACTIVE DEEP-ZOOM ATTACK GRAPH -->
  <section id="tab-graph" class="tab-panel">
    <div class="graph-shell" id="graph-shell">
      <div class="graph-toolbar">
        <div class="sev-pills" id="g-mode-pills" role="group" aria-label="Graph layout mode">
          <button class="filter-pill" data-gmode="focused">Focused Chain</button>
          <button class="filter-pill" data-gmode="all">Swimlane</button>
          <button class="filter-pill" data-gmode="tree">Hierarchical Tree</button>
          <button class="filter-pill" data-gmode="chokepoints">Chokepoints</button>
        </div>
        <div class="graph-sep"></div>
        <input type="text" class="graph-search-input mono" id="graph-search" placeholder="Find node..." aria-label="Search graph node" />
        <div class="graph-sep"></div>
        <select class="graph-select" id="g-chain-select" aria-label="Filter by attack chain">
          <option value="">All Attack Paths</option>
          {chain_opts}
        </select>
        <div class="graph-sep"></div>
        <button class="graph-tool-btn active-amber" id="g-chokepoints" title="Highlight chokepoint rings">Chokepoint Rings</button>
        <div class="graph-sep"></div>
        <button class="graph-tool-btn" id="g-copy-mermaid" title="Copy Mermaid flowchart diagram">Copy Mermaid</button>
      </div>
      <div class="sim-delta-banner mono" id="sim-delta-banner">
        <span id="sim-delta-text"></span>
        <button type="button" class="link-btn" onclick="resetSimulation()">Reset</button>
      </div>
      <div class="graph-viewport" id="graph-viewport">
        <svg id="attack-graph" width="100%" height="100%" xmlns="http://www.w3.org/2000/svg">
          <defs>
            <marker id="arrow-def" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto" markerUnits="strokeWidth"><path d="M1,1 L7,4 L1,7 z" fill="var(--edge-default)" /></marker>
            <marker id="arrow-chain" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto" markerUnits="strokeWidth"><path d="M1,1 L7,4 L1,7 z" fill="var(--crit)" /></marker>
            <marker id="arrow-hover" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto" markerUnits="strokeWidth"><path d="M1,1 L7,4 L1,7 z" fill="var(--accent)" /></marker>
          </defs>
          <g id="graph-pan-zoom"></g>
        </svg>
      </div>
      <div class="graph-zoom-bar">
        <button class="graph-tool-btn" id="g-zoom-out" title="Zoom out" aria-label="Zoom out">&minus;</button>
        <span class="zoom-pct mono tabular" id="g-zoom-pct">100%</span>
        <button class="graph-tool-btn" id="g-zoom-in" title="Zoom in" aria-label="Zoom in">+</button>
        <div class="graph-sep"></div>
        <button class="graph-tool-btn mono" id="g-zoom-100" title="Readable 1:1 scale">1:1</button>
        <button class="graph-tool-btn" id="g-focus-top" title="Focus top chokepoint chain">Focus Top Chain</button>
        <button class="graph-tool-btn" id="g-fit" title="Fit all visible nodes">Fit All</button>
      </div>
      <div class="graph-legend">
        <span class="legend-item"><span class="sev-dot" style="background:var(--crit)"></span>Entry Point</span>
        <span class="legend-item"><span class="sev-dot" style="background:var(--high)"></span>Pivot</span>
        <span class="legend-item"><span class="sev-dot" style="background:var(--jewel)"></span>Crown Jewel</span>
        <span class="legend-item"><span class="legend-dash"></span>Chokepoint</span>
      </div>
      <div class="graph-minimap" id="graph-minimap" title="Click minimap to pan">
        <svg id="graph-minimap-svg" width="168" height="106" viewBox="0 0 168 106"></svg>
      </div>
      <aside class="inspector-drawer" id="node-inspector" aria-label="Node inspector">
        <div class="drawer-head">
          <div><div class="card-label" id="ins-role-label">Inspector</div><h3 class="drawer-title mono" id="ins-title">Select a node</h3></div>
          <button class="icon-btn square" id="ins-close" title="Close inspector" aria-label="Close inspector">&times;</button>
        </div>
        <div id="ins-body"></div>
      </aside>
    </div>
  </section>

  <!-- TAB 3: FINDINGS & AUTO-FIX EXPLORER -->
  <section id="tab-findings" class="tab-panel">
    <div class="explorer-bar">
      <div class="search-wrap">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><line x1="20" y1="20" x2="16.2" y2="16.2"/></svg>
        <input type="text" id="f-q" class="search-input" placeholder="Search rule, resource, file, or framework..." />
        <span class="kbd-hint mono">/</span>
      </div>
      <div class="sev-pills" id="f-sev-pills" role="group" aria-label="Filter by severity">
        <button class="filter-pill active" data-sev="">All</button>
        <button class="filter-pill" data-sev="critical">Critical</button>
        <button class="filter-pill" data-sev="high">High</button>
        <button class="filter-pill" data-sev="medium">Medium</button>
        <button class="filter-pill" data-sev="low">Low</button>
      </div>
      <select id="f-prov" class="filter-select" aria-label="Filter by provider"><option value="">All Providers</option>{provider_opts}</select>
      <select id="f-fw" class="filter-select" aria-label="Filter by framework">
        <option value="">All Frameworks</option>
        <option value="owasp">OWASP LLM</option>
        <option value="atlas">MITRE ATLAS</option>
        <option value="nist">NIST AI RMF</option>
        <option value="eu-ai-act">EU AI Act</option>
        <option value="iso42001">ISO 42001</option>
      </select>
      <select id="f-status" class="filter-select" aria-label="Filter by status">
        <option value="active">Active</option>
        <option value="">All Statuses</option>
        <option value="baselined">Baselined</option>
        <option value="suppressed">Suppressed</option>
      </select>
      <span class="card-sub mono tabular" id="f-count"></span>
    </div>
    <div class="findings-list" id="findings-list"></div>
  </section>

  <!-- TAB 4: COMPLIANCE MATRIX -->
  <section id="tab-compliance" class="tab-panel">
    <div class="card">
      <div class="card-title-row" style="flex-wrap:wrap">
        <div><span class="card-label">Governance Mapping</span><h2 class="card-heading" style="margin-top:2px">Compliance Matrix</h2></div>
        <div class="sev-pills" id="comp-fw-pills"></div>
      </div>
      <div class="comp-summary-strip" id="comp-summary-strip"></div>
      <div class="table-wrap">
        <table class="clean-table">
          <thead><tr><th>Framework</th><th>Control</th><th>Status</th><th>Failing Rules</th><th>Sample Locations</th></tr></thead>
          <tbody id="comp-tbody"></tbody>
        </table>
      </div>
    </div>
  </section>

  <!-- TAB 5: CYCLONEDX 1.6 AI-BOM -->
  <section id="tab-bom" class="tab-panel">
    <div class="card">
      <div class="card-title-row" style="flex-wrap:wrap">
        <div><span class="card-label">CycloneDX 1.6</span><h2 class="card-heading" style="margin-top:2px">AI Bill of Materials</h2></div>
        <button class="icon-btn" id="bom-export-btn">Export CycloneDX JSON</button>
      </div>
      <div class="explorer-bar">
        <div class="search-wrap"><input type="text" id="bom-q" class="search-input" style="padding-left:12px" placeholder="Search model, SDK, MCP server, vector DB..." /></div>
        <select id="bom-type" class="filter-select" aria-label="Filter by component type">
          <option value="">All Types</option>
          <option value="machine-learning-model">Models</option>
          <option value="library">Libraries / SDKs</option>
          <option value="application">Applications / MCP</option>
          <option value="data">Data / Vector DBs</option>
        </select>
        <span class="card-sub mono tabular" id="bom-count"></span>
      </div>
      <div class="table-wrap">
        <table class="clean-table">
          <thead><tr><th>Type</th><th>Component</th><th>Version</th><th>Risk Count</th><th>Source</th></tr></thead>
          <tbody id="bom-tbody"></tbody>
        </table>
      </div>
    </div>
  </section>
</main>

<div class="cmdk-backdrop" id="cmdk-modal" role="dialog" aria-modal="true" aria-label="Command palette">
  <div class="cmdk-modal">
    <input type="text" class="cmdk-input" id="cmdk-input" placeholder="Search nodes, rules, attack chains, controls, or actions..." autocomplete="off" />
    <div class="cmdk-list" id="cmdk-list"></div>
  </div>
</div>

<div class="modal-backdrop" id="fix-modal">
  <div class="modal-card">
    <div class="card-title-row">
      <h3 class="card-heading" id="fix-modal-title">Auto-Fix Preview</h3>
      <button class="icon-btn square" onclick="closeFixModal()">&times;</button>
    </div>
    <pre id="fix-modal-pre"></pre>
    <div style="display:flex;justify-content:flex-end;gap:8px;margin-top:12px">
      <button class="link-btn" onclick="closeFixModal()">Close</button>
      <button class="drawer-cta" style="width:auto;padding:0 16px;margin-top:0" id="fix-modal-apply-btn">Apply Safe Fix</button>
    </div>
  </div>
</div>

<script>
const GRAPH_NODES = {safe_nodes};
const GRAPH_EDGES = {safe_edges};
const CHAINS = {safe_chains};
const FINDINGS = {safe_findings};
const CHOKEPOINTS = {safe_chokepoints};
const OPTIMAL_PLAN = {safe_opt_plan};
const RISK_CURVE = {safe_risk_curve};
const COMPLIANCE = {safe_compliance};
const NARRATIVES = {safe_narratives};
const AI_BOM = {safe_bom};
const PR_COMMENT_MD = {safe_pr_md};
const MERMAID_GRAPH = {safe_mermaid};
const SVG_BASE_W = {svg_w};
const SVG_BASE_H = {svg_h};
const BASE_SCORE = {br.score};
const BASE_GRADE = {json.dumps(br.grade)};
const BASE_CHAINS = {br.total_chains};
const ARC_LEN = {arc_len};
const WORKBENCH_MODE = {mode_js};
const CSRF_TOKEN = {csrf_js};
const THEME_KEY = "infera-theme";

const ROLE_LABELS = {{ entry_point: "Entry Point", pivot: "Pivot", crown_jewel: "Crown Jewel", standard: "Resource" }};
const ROLE_PILL_CLS = {{ entry_point: "pill-crit", pivot: "pill-high", crown_jewel: "pill-jewel", standard: "pill-neutral" }};
const SEV_COLOR = {{ critical: "var(--crit)", high: "var(--high)", medium: "var(--med)", low: "var(--accent)", ok: "var(--ok)" }};

const ICON_SIM = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>';
const ICON_CHECK = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>';
const ICON_GRAPH = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><line x1="8.2" y1="7.4" x2="10.8" y2="15.8"/><line x1="15.8" y1="7.4" x2="13.2" y2="15.8"/></svg>';

const MIN_ZOOM = 0.25;
const MAX_ZOOM = 12.0;

let activeTab = "overview";
let activeSevFilter = "";
let activeCompFw = "all";
let showChokepoints = true;
let activeChainId = "";
let selectedNodeId = null;
let hoveredNodeId = null;
let graphViewMode = (GRAPH_NODES.length > 15 && CHAINS.length > 0) ? "focused" : "all";
let currentRenderNodes = [];
let currentRenderEdges = [];
let currentLayoutH = SVG_BASE_H;
let simulatedNodes = new Set();
let pendingFixRule = null;

let gScale = 1, gTx = 0, gTy = 0, isDragging = false, dragStartX = 0, dragStartY = 0, camAnimId = null;

function esc(s) {{
  return String(s ?? "").replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}}
function gradeFor(score) {{
  return score >= 80 ? "F" : (score >= 60 ? "D" : (score >= 40 ? "C" : (score >= 20 ? "B" : "A")));
}}
function gaugeClsFor(score) {{
  return score >= 80 ? "crit" : (score >= 60 ? "high" : (score >= 40 ? "med" : "ok"));
}}

function applyTheme(theme) {{
  const resolved = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", resolved);
  const sun = document.getElementById("theme-icon-sun");
  const moon = document.getElementById("theme-icon-moon");
  if (sun && moon) {{
    sun.style.display = resolved === "dark" ? "block" : "none";
    moon.style.display = resolved === "light" ? "block" : "none";
  }}
  try {{ localStorage.setItem(THEME_KEY, resolved); }} catch (_) {{}}
}}

function initTheme() {{
  let stored = null;
  try {{ stored = localStorage.getItem(THEME_KEY); }} catch (_) {{}}
  applyTheme(stored || "dark");
  document.getElementById("theme-toggle").addEventListener("click", () => {{
    applyTheme(document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark");
  }});
  document.getElementById("print-btn").addEventListener("click", () => window.print());
  const copyPrBtn = document.getElementById("copy-pr-btn");
  if (copyPrBtn) {{
    copyPrBtn.addEventListener("click", () => {{
      const lbl = copyPrBtn.querySelector("span");
      const done = () => {{ if (lbl) lbl.textContent = "Copied"; setTimeout(() => {{ if (lbl) lbl.textContent = "PR Comment"; }}, 1400); }};
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(PR_COMMENT_MD).then(done).catch(() => done());
      else done();
    }});
  }}
  const rescanBtn = document.getElementById("rescan-btn");
  if (rescanBtn) {{
    rescanBtn.addEventListener("click", async () => {{
      rescanBtn.textContent = "Scanning...";
      await fetch("/api/rescan", {{ method: "POST", headers: {{ "X-Infera-Token": CSRF_TOKEN }} }});
      window.location.reload();
    }});
  }}
}}

function positionSegIndicator() {{
  const btn = document.querySelector(`.seg-btn[data-tab="${{activeTab}}"]`);
  const ind = document.getElementById("seg-indicator");
  if (!btn || !ind) return;
  ind.style.width = btn.offsetWidth + "px";
  ind.style.transform = `translateX(${{btn.offsetLeft - 3}}px)`;
}}

function switchTab(tab) {{
  activeTab = tab;
  document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));
  document.querySelectorAll(".seg-btn").forEach(b => b.classList.remove("active"));
  document.getElementById("tab-" + tab)?.classList.add("active");
  document.querySelector(`.seg-btn[data-tab="${{tab}}"]`)?.classList.add("active");
  positionSegIndicator();
  if (tab === "graph") {{
    renderGraph();
    requestAnimationFrame(() => fitVisibleGraph(false));
  }}
}}

function initTabs() {{
  document.querySelectorAll(".seg-btn").forEach(btn => btn.addEventListener("click", () => switchTab(btn.dataset.tab)));
  window.addEventListener("resize", positionSegIndicator);
  requestAnimationFrame(positionSegIndicator);
}}

/* What-If Simulation */
async function toggleSimNode(addr) {{
  if (simulatedNodes.has(addr)) simulatedNodes.delete(addr);
  else simulatedNodes.add(addr);
  await updateSimulationUI();
}}

async function resetSimulation() {{
  simulatedNodes.clear();
  await updateSimulationUI();
}}

async function updateSimulationUI() {{
  const banner = document.getElementById("sim-banner");
  const arc = document.getElementById("gauge-arc");
  const glow = document.getElementById("gauge-glow");
  const scoreEl = document.getElementById("gauge-score-text");
  const gradePill = document.getElementById("gauge-grade-pill");
  const chainsVal = document.getElementById("ov-chains-val");

  if (!simulatedNodes.size) {{
    banner.classList.remove("open");
    const cls = gaugeClsFor(BASE_SCORE);
    arc.setAttribute("class", "gauge-arc " + cls);
    if (glow) glow.className = "gauge-glow " + cls;
    arc.setAttribute("stroke-dasharray", `${{((BASE_SCORE / 100) * ARC_LEN).toFixed(1)}} ${{ARC_LEN}}`);
    scoreEl.textContent = String(BASE_SCORE);
    gradePill.className = "pill mono pill-" + cls;
    gradePill.textContent = "GRADE " + BASE_GRADE;
    chainsVal.textContent = String(BASE_CHAINS);
    renderChokepoints();
    renderGraph();
    return;
  }}

  let afterScore = BASE_SCORE, afterGrade = BASE_GRADE, afterChains = BASE_CHAINS, broken = 0, redPct = 0;
  if (WORKBENCH_MODE) {{
    const res = await fetch("/api/simulate", {{
      method: "POST",
      headers: {{ "Content-Type": "application/json", "X-Infera-Token": CSRF_TOKEN }},
      body: JSON.stringify({{ fix_nodes: Array.from(simulatedNodes) }})
    }});
    if (res.ok) {{
      const d = await res.json();
      afterScore = d.after_score; afterGrade = d.after_grade; afterChains = d.after_chains;
      broken = d.chains_broken; redPct = d.reduction_pct;
    }}
  }} else {{
    const remChains = CHAINS.filter(c => !c.nodes.some(n => simulatedNodes.has(n)));
    broken = CHAINS.length - remChains.length;
    afterChains = remChains.length;
    redPct = CHAINS.length > 0 ? Math.round((broken / CHAINS.length) * 100) : 0;
    afterScore = Math.max(0, Math.round(BASE_SCORE * (1 - (redPct * 0.75) / 100)));
    afterGrade = gradeFor(afterScore);
  }}

  const cls = gaugeClsFor(afterScore);
  arc.setAttribute("class", "gauge-arc " + cls);
  if (glow) glow.className = "gauge-glow " + cls;
  arc.setAttribute("stroke-dasharray", `${{((afterScore / 100) * ARC_LEN).toFixed(1)}} ${{ARC_LEN}}`);
  scoreEl.textContent = String(afterScore);
  gradePill.className = "pill mono pill-" + cls;
  gradePill.textContent = "GRADE " + afterGrade;
  chainsVal.textContent = String(afterChains);
  document.getElementById("sim-banner-text").textContent =
    `What-If active (${{simulatedNodes.size}} simulated): score ${{BASE_SCORE}} -> ${{afterScore}} (${{redPct}}% reduction), ${{broken}} chain(s) broken`;
  banner.classList.add("open");
  renderChokepoints();
  renderGraph();
}}

function renderChokepoints() {{
  const tbody = document.getElementById("chokepoint-tbody");
  if (!CHOKEPOINTS.length) {{
    tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No multi-hop attack chain chokepoints detected.</td></tr>';
    return;
  }}
  tbody.innerHTML = CHOKEPOINTS.slice(0, 5).map((cp, idx) => {{
    const rank = String(idx + 1).padStart(2, "0");
    const roleCls = ROLE_PILL_CLS[cp.node_role] || "pill-neutral";
    const roleLbl = ROLE_LABELS[cp.node_role] || cp.node_role;
    const pct = Math.max(0, Math.min(100, Number(cp.reduction_pct || 0)));
    const isSim = simulatedNodes.has(cp.node_address);
    return `
      <tr>
        <td class="rank-num mono tabular">${{rank}}</td>
        <td><div class="mono" style="font-weight:600;color:var(--text)">${{esc(cp.node_address)}}</div><div style="font-size:11.5px;color:var(--text-tertiary);margin-top:2px">${{esc(cp.summary)}}</div></td>
        <td><span class="pill ${{roleCls}}">${{esc(roleLbl)}}</span></td>
        <td><div class="roi-cell"><div class="bar-track"><div class="bar-fill roi" style="width:${{Math.max(4, pct)}}%"></div></div><span class="mono tabular" style="min-width:42px;text-align:right;font-weight:600">${{pct.toFixed(0)}}%</span></div></td>
        <td class="mono tabular" style="text-align:right;font-weight:600">${{cp.downstream_crown_jewels}}</td>
        <td style="text-align:right;white-space:nowrap">
          <button class="action-pill ${{isSim ? 'active-sim' : ''}}" onclick="toggleSimNode('${{esc(cp.node_address)}}')">${{isSim ? ICON_CHECK + 'Simulated' : ICON_SIM + 'Simulate Fix'}}</button>
          <button class="action-pill" onclick="inspectNodeFromOverview('${{esc(cp.node_id)}}')">${{ICON_GRAPH}}Graph</button>
        </td>
      </tr>`;
  }}).join("");
}}

function renderComplianceSnapshot() {{
  document.getElementById("comp-snap-grid").innerHTML = COMPLIANCE.map(fw => {{
    const pct = Number(fw.pass_percentage || 0);
    const barCls = pct >= 80 ? "ok" : (pct >= 50 ? "med" : "crit");
    return `<button class="comp-snap-card" onclick="jumpToCompliance('${{esc(fw.framework_key)}}')">
      <div class="comp-snap-name">${{esc(fw.short_name)}}</div>
      <div class="comp-snap-pct tabular">${{pct.toFixed(0)}}%</div>
      <div class="bar-track"><div class="bar-fill ${{barCls}}" style="width:${{pct}}%"></div></div>
      <div class="comp-snap-meta mono tabular">${{fw.passed_controls}}/${{fw.total_controls}} passed &middot; ${{fw.failed_controls}} failed</div>
    </button>`;
  }}).join("");
}}

function inspectNodeFromOverview(nodeId) {{
  const target = GRAPH_NODES.find(n => n.id === nodeId);
  if (!target) {{ switchTab("graph"); return; }}
  const relChain = CHAINS.find(c => c.nodes.includes(target.address));
  activeChainId = relChain ? relChain.id : "";
  const sel = document.getElementById("g-chain-select");
  if (sel) sel.value = activeChainId;
  if (graphViewMode === "chokepoints" && !target.isChokepoint) graphViewMode = "focused";
  selectedNodeId = nodeId;
  switchTab("graph");
  openInspector(nodeId);
  requestAnimationFrame(() => {{
    if (activeChainId) focusChainById(activeChainId, true);
    else focusNodeById(nodeId, true);
  }});
}}
function jumpToFindings(opts) {{
  if (opts.sev !== undefined) {{
    activeSevFilter = opts.sev;
    document.querySelectorAll("#f-sev-pills .filter-pill").forEach(p => p.classList.toggle("active", p.dataset.sev === activeSevFilter));
  }}
  if (opts.query !== undefined) document.getElementById("f-q").value = opts.query;
  if (opts.status !== undefined) document.getElementById("f-status").value = opts.status;
  renderFindings(); switchTab("findings");
}}
function jumpToCompliance(fwKey) {{ activeCompFw = fwKey; renderCompliance(); switchTab("compliance"); }}

/* Deep-Zoom Readable Attack Graph */
function roleIconPath(role) {{
  if (role === "entry_point") return '<circle cx="8" cy="8" r="5.5" fill="none" stroke="currentColor" stroke-width="1.5"/><line x1="2.5" y1="8" x2="13.5" y2="8" stroke="currentColor" stroke-width="1.3"/>';
  if (role === "crown_jewel") return '<rect x="3.5" y="7" width="9" height="6.2" rx="1.6" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" fill="none" stroke="currentColor" stroke-width="1.5"/>';
  if (role === "pivot") return '<polygon points="8,2 14,8 8,14 2,8" fill="none" stroke="currentColor" stroke-width="1.5"/>';
  return '<rect x="3" y="3" width="10" height="10" rx="2" fill="none" stroke="currentColor" stroke-width="1.5"/>';
}}

function computeGraphSubset() {{
  let nodes = GRAPH_NODES;
  let edges = GRAPH_EDGES;
  const selChain = activeChainId ? CHAINS.find(c => c.id === activeChainId) : null;

  if (graphViewMode === "chokepoints") {{
    const cpAddrs = new Set(CHOKEPOINTS.map(c => c.node_address));
    if (selChain) selChain.nodes.forEach(a => cpAddrs.add(a));
    if (selectedNodeId) {{
      const sn = GRAPH_NODES.find(n => n.id === selectedNodeId);
      if (sn) cpAddrs.add(sn.address);
    }}
    nodes = GRAPH_NODES.filter(n => cpAddrs.has(n.address));
    const ids = new Set(nodes.map(n => n.id));
    edges = GRAPH_EDGES.filter(e => ids.has(e.source) && ids.has(e.target));
  }} else if (graphViewMode === "focused") {{
    const keepAddrs = new Set();
    if (selChain) selChain.nodes.forEach(a => keepAddrs.add(a));
    if (selectedNodeId) {{
      const sn = GRAPH_NODES.find(n => n.id === selectedNodeId);
      if (sn) keepAddrs.add(sn.address);
    }}
    const topCpAddr = CHOKEPOINTS.length ? CHOKEPOINTS[0].node_address : null;
    const rankedChains = [...CHAINS].sort((a, b) => {{
      const aTop = topCpAddr && a.nodes.includes(topCpAddr) ? 0 : 1;
      const bTop = topCpAddr && b.nodes.includes(topCpAddr) ? 0 : 1;
      if (aTop !== bTop) return aTop - bTop;
      const sevOrder = {{ critical: 0, high: 1, medium: 2, low: 3 }};
      return (sevOrder[a.severity] ?? 4) - (sevOrder[b.severity] ?? 4);
    }});
    for (const ch of rankedChains) {{
      if (keepAddrs.size >= 14 && ch !== selChain) break;
      ch.nodes.forEach(a => keepAddrs.add(a));
    }}
    if (!keepAddrs.size) GRAPH_NODES.slice(0, 12).forEach(n => keepAddrs.add(n.address));
    nodes = GRAPH_NODES.filter(n => keepAddrs.has(n.address));
    const ids = new Set(nodes.map(n => n.id));
    edges = GRAPH_EDGES.filter(e => ids.has(e.source) && ids.has(e.target));
  }}

  // Re-pack into crisp, compact 3-column coordinates with generous spacing.
  const lanes = {{ 0: [], 1: [], 2: [] }};
  nodes.forEach(n => lanes[n.lane].push({{ ...n }}));
  const laneX = [60, 496, 932];
  let maxRows = 1;
  const packed = [];
  for (let l = 0; l < 3; l++) {{
    lanes[l].sort((a, b) => (a.isChokepoint ? 0 : 1) - (b.isChokepoint ? 0 : 1) || (b.downstream - a.downstream) || a.address.localeCompare(b.address));
    maxRows = Math.max(maxRows, lanes[l].length);
    lanes[l].forEach((n, rowIdx) => {{
      n.x = laneX[l];
      n.y = 96 + rowIdx * 96;
      packed.push(n);
    }});
  }}
  return {{ nodes: packed, edges, height: Math.max(480, 96 + maxRows * 96 + 56) }};
}}

function updateZoomReadout() {{
  const el = document.getElementById("g-zoom-pct");
  if (el) el.textContent = `${{Math.round(gScale * 100)}}%`;
}}
function updateGraphTransform() {{
  const g = document.getElementById("graph-pan-zoom");
  if (g) g.setAttribute("transform", `translate(${{gTx.toFixed(2)}}, ${{gTy.toFixed(2)}}) scale(${{gScale.toFixed(4)}})`);
  updateZoomReadout();
  renderMinimap();
}}
function cancelCameraAnim() {{
  if (camAnimId !== null) {{ cancelAnimationFrame(camAnimId); camAnimId = null; }}
}}
function animateCameraTo(targetScale, targetTx, targetTy, duration = 360) {{
  cancelCameraAnim();
  const s0 = gScale, x0 = gTx, y0 = gTy;
  const s1 = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, targetScale));
  const t0 = performance.now();
  function step(now) {{
    const p = Math.min(1, (now - t0) / duration);
    const e = 1 - Math.pow(1 - p, 3);
    gScale = s0 + (s1 - s0) * e;
    gTx = x0 + (targetTx - x0) * e;
    gTy = y0 + (targetTy - y0) * e;
    updateGraphTransform();
    if (p < 1) camAnimId = requestAnimationFrame(step);
    else camAnimId = null;
  }}
  camAnimId = requestAnimationFrame(step);
}}

function usableViewportRect() {{
  const vp = document.getElementById("graph-viewport");
  const rect = vp ? vp.getBoundingClientRect() : {{ width: 1000, height: 600 }};
  const drawerOpen = document.getElementById("node-inspector")?.classList.contains("open");
  return {{ w: Math.max(260, rect.width - (drawerOpen ? 372 : 0)), h: Math.max(260, rect.height), fullW: rect.width, fullH: rect.height }};
}}

function fitNodesBounds(targetNodes, animate = true, maxScale = 1.15) {{
  if (!targetNodes.length) return;
  const {{ w, h }} = usableViewportRect();
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  targetNodes.forEach(n => {{
    minX = Math.min(minX, n.x - 18); minY = Math.min(minY, n.y - 46);
    maxX = Math.max(maxX, n.x + n.w + 18); maxY = Math.max(maxY, n.y + n.h + 24);
  }});
  const bw = Math.max(100, maxX - minX);
  const bh = Math.max(100, maxY - minY);
  const padX = 56, padTop = 66, padBottom = 64;
  const sc = Math.max(MIN_ZOOM, Math.min(maxScale, Math.min((w - padX * 2) / bw, (h - padTop - padBottom) / bh)));
  const tx = (w - bw * sc) / 2 - minX * sc;
  const ty = padTop + (h - padTop - padBottom - bh * sc) / 2 - minY * sc;
  if (animate) animateCameraTo(sc, tx, ty);
  else {{ cancelCameraAnim(); gScale = sc; gTx = tx; gTy = ty; updateGraphTransform(); }}
}}
function fitVisibleGraph(animate = true) {{
  fitNodesBounds(currentRenderNodes.length ? currentRenderNodes : GRAPH_NODES, animate, 1.15);
}}
function fitGraph() {{ fitVisibleGraph(true); }}

function focusNodeById(nodeId, animate = true) {{
  const n = currentRenderNodes.find(x => x.id === nodeId);
  if (!n) return;
  const {{ w, h }} = usableViewportRect();
  const sc = Math.max(1.0, Math.min(1.45, Math.min((w - 160) / (n.w * 2.2), (h - 160) / (n.h * 3.0))));
  const tx = w / 2 - (n.x + n.w / 2) * sc;
  const ty = h / 2 - (n.y + n.h / 2) * sc;
  if (animate) animateCameraTo(sc, tx, ty);
  else {{ gScale = sc; gTx = tx; gTy = ty; updateGraphTransform(); }}
}}

function focusChainById(chainId, animate = true) {{
  const ch = CHAINS.find(c => c.id === chainId);
  if (!ch) {{ fitVisibleGraph(animate); return; }}
  const addrSet = new Set(ch.nodes);
  const nodes = currentRenderNodes.filter(n => addrSet.has(n.address));
  fitNodesBounds(nodes.length ? nodes : currentRenderNodes, animate, 1.25);
}}

function zoomAroundCenter(factor) {{
  const {{ w, h }} = usableViewportRect();
  const cx = w / 2, cy = h / 2;
  const next = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, gScale * factor));
  const tx = cx - (cx - gTx) * (next / gScale);
  const ty = cy - (cy - gTy) * (next / gScale);
  animateCameraTo(next, tx, ty, 180);
}}

function renderGraph() {{
  const container = document.getElementById("graph-pan-zoom");
  if (!container) return;
  document.querySelectorAll("#g-mode-pills .filter-pill").forEach(p => p.classList.toggle("active", p.dataset.gmode === graphViewMode));

  const sub = computeGraphSubset();
  currentRenderNodes = sub.nodes;
  currentRenderEdges = sub.edges;
  currentLayoutH = sub.height;
  if (graphViewMode === "tree") {{
    const byLane = {{ 0: [], 1: [], 2: [] }};
    currentRenderNodes.forEach(n => byLane[n.lane].push(n));
    [0, 1, 2].forEach(l => {{
      const row = byLane[l];
      const totalW = Math.max(1, row.length) * 276;
      const startX = Math.max(40, (1240 - totalW) / 2);
      row.forEach((n, idx) => {{ n.x = startX + idx * 276; n.y = 92 + l * 168; }});
    }});
    currentLayoutH = 620;
  }}

  const ns = "http://www.w3.org/2000/svg";
  container.innerHTML = "";
  const nodeMap = Object.create(null);
  currentRenderNodes.forEach(n => nodeMap[n.id] = n);

  const selectedChain = CHAINS.find(c => c.id === activeChainId) || null;
  const chainNodeSet = selectedChain ? new Set(selectedChain.nodes) : null;
  const chainPairSet = new Set();
  if (selectedChain) {{
    for (let i = 0; i < selectedChain.nodes.length - 1; i++) {{
      chainPairSet.add(selectedChain.nodes[i] + "->" + selectedChain.nodes[i + 1]);
      chainPairSet.add(selectedChain.nodes[i + 1] + "->" + selectedChain.nodes[i]);
    }}
  }}
  const focusAddr = hoveredNodeId && nodeMap[hoveredNodeId] ? nodeMap[hoveredNodeId].address : (selectedNodeId && nodeMap[selectedNodeId] ? nodeMap[selectedNodeId].address : null);

  [{{ x: 60, label: "Entry Points" }}, {{ x: 496, label: "Pivots & Chokepoints" }}, {{ x: 932, label: "Crown Jewels" }}].forEach((lane, idx) => {{
    const txt = document.createElementNS(ns, "text");
    txt.setAttribute("x", lane.x + 124); txt.setAttribute("y", 64);
    txt.setAttribute("text-anchor", "middle"); txt.setAttribute("class", "lane-header-text");
    txt.textContent = lane.label; container.appendChild(txt);
    if (idx < 2) {{
      const ln = document.createElementNS(ns, "line");
      ln.setAttribute("x1", lane.x + 342); ln.setAttribute("y1", 46);
      ln.setAttribute("x2", lane.x + 342); ln.setAttribute("y2", currentLayoutH - 28);
      ln.setAttribute("class", "lane-divider"); container.appendChild(ln);
    }}
  }});

  currentRenderEdges.forEach(edge => {{
    const s = nodeMap[edge.source], t = nodeMap[edge.target];
    if (!s || !t) return;
    let x1, y1, x2, y2, cx1, cy1, cx2, cy2;
    if (s.lane === t.lane) {{
      x1 = s.x + s.w; y1 = s.y + s.h / 2; x2 = t.x + t.w; y2 = t.y + t.h / 2;
      cx1 = x1 + 64; cy1 = y1; cx2 = x2 + 64; cy2 = y2;
    }} else if (s.x < t.x) {{
      x1 = s.x + s.w; y1 = s.y + s.h / 2; x2 = t.x - 2; y2 = t.y + t.h / 2;
      const dx = Math.max(76, (x2 - x1) * 0.5); cx1 = x1 + dx; cy1 = y1; cx2 = x2 - dx; cy2 = y2;
    }} else {{
      x1 = s.x; y1 = s.y + s.h / 2; x2 = t.x + t.w + 2; y2 = t.y + t.h / 2;
      const dx = Math.max(76, (x1 - x2) * 0.5); cx1 = x1 - dx; cy1 = y1; cx2 = x2 + dx; cy2 = y2;
    }}
    const simBroken = simulatedNodes.has(edge.sourceAddress) || simulatedNodes.has(edge.targetAddress);
    const isSel = chainPairSet.has(edge.sourceAddress + "->" + edge.targetAddress);
    const isHoverEdge = focusAddr && (edge.sourceAddress === focusAddr || edge.targetAddress === focusAddr);
    const path = document.createElementNS(ns, "path");
    path.setAttribute("d", `M ${{x1}} ${{y1}} C ${{cx1}} ${{cy1}}, ${{cx2}} ${{cy2}}, ${{x2}} ${{y2}}`);
    let cls = "graph-edge";
    let marker = "url(#arrow-def)";
    if (simBroken) {{ cls += " sim-broken"; }}
    else if (selectedChain) {{
      if (isSel) {{ cls += " active-flow"; marker = "url(#arrow-chain)"; }}
      else cls += " dim";
    }} else if (hoveredNodeId) {{
      if (isHoverEdge) {{ cls += " hover-hi"; marker = "url(#arrow-hover)"; }}
      else cls += " dim";
    }} else if (edge.inChain) {{
      cls += graphViewMode === "focused" ? " focused-chain" : " chain";
      marker = "url(#arrow-chain)";
    }}
    path.setAttribute("class", cls);
    path.setAttribute("marker-end", marker);
    const title = document.createElementNS(ns, "title");
    title.textContent = `${{edge.sourceAddress}} —[${{edge.label}}]→ ${{edge.targetAddress}}`;
    path.appendChild(title); container.appendChild(path);
  }});

  currentRenderNodes.forEach(n => {{
    const g = document.createElementNS(ns, "g");
    const simFixed = simulatedNodes.has(n.address);
    const dimmed = chainNodeSet && !chainNodeSet.has(n.address);
    g.setAttribute("class", "node-g" + (dimmed ? " dim" : "") + (simFixed ? " sim-fixed" : ""));
    g.setAttribute("transform", `translate(${{n.x}}, ${{n.y}})`);
    if (showChokepoints && n.isChokepoint && !simFixed) {{
      const ring = document.createElementNS(ns, "rect");
      ring.setAttribute("x", -5); ring.setAttribute("y", -5);
      ring.setAttribute("width", n.w + 10); ring.setAttribute("height", n.h + 10);
      ring.setAttribute("rx", 16); ring.setAttribute("class", "cp-ring"); g.appendChild(ring);
    }}
    const rect = document.createElementNS(ns, "rect");
    rect.setAttribute("width", n.w); rect.setAttribute("height", n.h); rect.setAttribute("rx", 12);
    rect.setAttribute("class", `node-rect role-${{n.role}}${{n.inChain ? " chain" : ""}}${{selectedNodeId === n.id ? " selected" : ""}}`);
    g.appendChild(rect);
    const roleColor = n.role === "entry_point" ? "var(--crit)" : (n.role === "crown_jewel" ? "var(--jewel)" : (n.role === "pivot" ? "var(--high)" : "var(--text-tertiary)"));
    const iconG = document.createElementNS(ns, "g");
    iconG.setAttribute("transform", "translate(14, 15)"); iconG.style.color = roleColor;
    iconG.innerHTML = roleIconPath(n.role); g.appendChild(iconG);
    const t1 = document.createElementNS(ns, "text");
    t1.setAttribute("x", 36); t1.setAttribute("y", 27); t1.setAttribute("class", "node-title");
    t1.textContent = n.label.length > 22 ? n.label.slice(0, 20) + "…" : n.label; g.appendChild(t1);
    const t2 = document.createElementNS(ns, "text");
    t2.setAttribute("x", 14); t2.setAttribute("y", 49); t2.setAttribute("class", "node-sub");
    t2.textContent = n.type.length > 24 ? n.type.slice(0, 22) + "…" : n.type; g.appendChild(t2);
    if (simFixed) {{
      const b = document.createElementNS(ns, "text");
      b.setAttribute("x", n.w - 12); b.setAttribute("y", 49); b.setAttribute("text-anchor", "end");
      b.setAttribute("class", "node-badge-text"); b.setAttribute("fill", "var(--ok)"); b.textContent = "FIXED"; g.appendChild(b);
    }} else if (n.isChokepoint && showChokepoints) {{
      const b = document.createElementNS(ns, "text");
      b.setAttribute("x", n.w - 12); b.setAttribute("y", 49); b.setAttribute("text-anchor", "end");
      b.setAttribute("class", "node-badge-text"); b.setAttribute("fill", "var(--high)"); b.textContent = "CHOKE"; g.appendChild(b);
    }}
    g.addEventListener("mouseenter", () => {{ hoveredNodeId = n.id; if (!selectedChain) renderGraph(); }});
    g.addEventListener("mouseleave", () => {{ hoveredNodeId = null; if (!selectedChain) renderGraph(); }});
    g.addEventListener("click", ev => {{ ev.stopPropagation(); selectedNodeId = n.id; renderGraph(); openInspector(n.id); }});
    g.addEventListener("dblclick", ev => {{ ev.stopPropagation(); selectedNodeId = n.id; openInspector(n.id); focusNodeById(n.id, true); }});
    container.appendChild(g);
  }});
  updateGraphTransform();
}}

function setDrawerOpen(isOpen) {{
  document.getElementById("node-inspector").classList.toggle("open", isOpen);
  document.getElementById("graph-shell").classList.toggle("drawer-open", isOpen);
}}

function openChainNarrative(chain) {{
  const narr = NARRATIVES.find(n => n.chain_rule_id === chain.ruleId && n.resource_address === chain.resource)
    || NARRATIVES.find(n => n.chain_rule_id === chain.ruleId);
  document.getElementById("ins-role-label").textContent = "Kill-Chain Narrative";
  document.getElementById("ins-title").textContent = chain.ruleId;
  const phasesHtml = narr ? narr.phases.map(p => `<div class="phase-item"><div class="mono" style="font-weight:600;color:var(--high)">${{esc(p.phase)}} &middot; ${{esc(p.technique)}}</div><div class="mono" style="margin-top:2px">${{esc(p.resource)}}</div><div style="color:var(--text-secondary);margin-top:2px">${{esc(p.detail)}}</div></div>`).join("") : '<div class="empty-state">No narrative available.</div>';
  const checksHtml = narr ? narr.blue_team_checks.map(c => `<div class="phase-item mono" style="color:var(--text-secondary)">${{esc(c)}}</div>`).join("") : "";
  document.getElementById("ins-body").innerHTML = `
    <div class="drawer-sec"><div style="font-weight:600;margin-bottom:6px">${{esc(chain.title)}}</div><div class="card-label">MITRE ATLAS Phases</div>${{phasesHtml}}</div>
    <div class="drawer-sec"><div class="card-label">Blue Team Verification</div>${{checksHtml}}</div>`;
  setDrawerOpen(true);
}}

function openInspector(nodeId) {{
  const node = GRAPH_NODES.find(n => n.id === nodeId);
  if (!node) return;
  document.getElementById("ins-role-label").textContent = ROLE_LABELS[node.role] || "Resource";
  document.getElementById("ins-title").textContent = node.address;
  const incoming = GRAPH_EDGES.filter(e => e.target === node.id);
  const outgoing = GRAPH_EDGES.filter(e => e.source === node.id);
  const relFindings = FINDINGS.filter(f => f.resource === node.address && f.status === "active");
  const cp = CHOKEPOINTS.find(c => c.node_id === node.id);
  const isSim = simulatedNodes.has(node.address);
  const relNarr = NARRATIVES.find(n => n.resource_address === node.address);

  const edgeRows = (items, dirKey) => items.length
    ? items.map(e => `<div class="drawer-chip"><span class="mono" style="overflow:hidden;text-overflow:ellipsis">${{esc(e[dirKey])}}</span><span style="color:var(--text-tertiary);flex-shrink:0">${{esc(e.label)}}</span></div>`).join("")
    : `<div style="font-size:12px;color:var(--text-tertiary);margin-top:4px">None</div>`;
  const findingRows = relFindings.length
    ? relFindings.map(f => `<div class="drawer-chip"><span class="mono" style="font-weight:600">${{esc(f.ruleId)}}</span><span class="pill pill-${{f.severity === 'critical' ? 'crit' : (f.severity === 'medium' ? 'med' : f.severity)}}">${{esc(f.severity)}}</span></div>`).join("")
    : `<div style="font-size:12px;color:var(--text-tertiary);margin-top:4px">No active findings</div>`;
  const narrBlock = relNarr ? `<div class="drawer-sec"><div class="card-label">Kill-Chain Narrative (${{esc(relNarr.chain_rule_id)}})</div>${{relNarr.phases.map(p => `<div class="phase-item"><div class="mono" style="color:var(--high);font-weight:600">${{esc(p.phase)}} &middot; ${{esc(p.technique)}}</div><div style="color:var(--text-secondary)">${{esc(p.detail)}}</div></div>`).join("")}}</div>` : "";

  document.getElementById("ins-body").innerHTML = `
    <div class="drawer-sec">
      <div class="drawer-kv"><span class="drawer-k">Type</span><span class="drawer-v mono">${{esc(node.type)}}</span></div>
      <div class="drawer-kv"><span class="drawer-k">Provider</span><span class="drawer-v">${{esc(node.provider.toUpperCase())}}</span></div>
      ${{node.repo ? `<div class="drawer-kv"><span class="drawer-k">Repository</span><span class="drawer-v mono">${{esc(node.repo)}}</span></div>` : ""}}
      <div class="drawer-kv"><span class="drawer-k">Location</span><span class="drawer-v mono">${{esc(node.file)}}</span></div>
      <div class="drawer-kv"><span class="drawer-k">Downstream Jewels</span><span class="drawer-v mono tabular">${{node.downstream}}</span></div>
      ${{cp ? `<div class="drawer-kv"><span class="drawer-k">Path Reduction</span><span class="drawer-v mono tabular" style="color:var(--high);font-weight:600">${{Number(cp.reduction_pct).toFixed(0)}}%</span></div>` : ""}}
    </div>
    <div class="drawer-sec"><div class="card-label">Incoming Paths (${{incoming.length}})</div><div class="drawer-list">${{edgeRows(incoming, "sourceAddress")}}</div></div>
    <div class="drawer-sec"><div class="card-label">Outgoing Paths (${{outgoing.length}})</div><div class="drawer-list">${{edgeRows(outgoing, "targetAddress")}}</div></div>
    ${{narrBlock}}
    <div class="drawer-sec">
      <div class="card-label">Active Findings (${{relFindings.length}})</div>
      <div class="drawer-list">${{findingRows}}</div>
      <button class="drawer-cta secondary" onclick="toggleSimNode('${{esc(node.address)}}').then(() => openInspector('${{esc(node.id)}}'))">${{isSim ? 'Remove Simulation' : 'Simulate Fix'}}</button>
      <button class="drawer-cta" onclick="jumpToFindings({{ query: '${{esc(node.address)}}', sev: '', status: 'active' }})">View Remediation</button>
    </div>`;
  setDrawerOpen(true);
}}
function closeInspector() {{ selectedNodeId = null; setDrawerOpen(false); renderGraph(); }}

function initGraphControls() {{
  const vp = document.getElementById("graph-viewport");
  vp.addEventListener("wheel", ev => {{
    ev.preventDefault();
    cancelCameraAnim();
    const rect = vp.getBoundingClientRect();
    const mx = ev.clientX - rect.left, my = ev.clientY - rect.top;
    const next = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, gScale * (ev.deltaY < 0 ? 1.15 : 0.87)));
    gTx = mx - (mx - gTx) * (next / gScale);
    gTy = my - (my - gTy) * (next / gScale);
    gScale = next;
    updateGraphTransform();
  }}, {{ passive: false }});
  vp.addEventListener("mousedown", ev => {{
    if (ev.button !== 0) return;
    cancelCameraAnim();
    isDragging = true; dragStartX = ev.clientX - gTx; dragStartY = ev.clientY - gTy;
    vp.classList.add("dragging");
  }});
  window.addEventListener("mousemove", ev => {{ if (!isDragging) return; gTx = ev.clientX - dragStartX; gTy = ev.clientY - dragStartY; updateGraphTransform(); }});
  window.addEventListener("mouseup", () => {{ isDragging = false; vp.classList.remove("dragging"); }});

  document.getElementById("g-zoom-in").addEventListener("click", () => zoomAroundCenter(1.35));
  document.getElementById("g-zoom-out").addEventListener("click", () => zoomAroundCenter(0.74));
  document.getElementById("g-zoom-100").addEventListener("click", () => {{
    const {{ w, h }} = usableViewportRect();
    const nodes = currentRenderNodes;
    if (!nodes.length) return;
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    nodes.forEach(n => {{ minX = Math.min(minX, n.x); minY = Math.min(minY, n.y); maxX = Math.max(maxX, n.x + n.w); maxY = Math.max(maxY, n.y + n.h); }});
    animateCameraTo(1.0, w / 2 - ((minX + maxX) / 2), h / 2 - ((minY + maxY) / 2));
  }});
  document.getElementById("g-fit").addEventListener("click", () => fitVisibleGraph(true));
  document.getElementById("g-focus-top").addEventListener("click", () => {{
    const topCp = CHOKEPOINTS.length ? CHOKEPOINTS[0] : null;
    const ch = (topCp && CHAINS.find(c => c.nodes.includes(topCp.node_address))) || CHAINS[0];
    if (!ch) {{ fitVisibleGraph(true); return; }}
    activeChainId = ch.id;
    document.getElementById("g-chain-select").value = ch.id;
    if (graphViewMode === "chokepoints") graphViewMode = "focused";
    renderGraph();
    openChainNarrative(ch);
    requestAnimationFrame(() => focusChainById(ch.id, true));
  }});
  document.querySelectorAll("#g-mode-pills .filter-pill").forEach(pill => pill.addEventListener("click", () => {{
    graphViewMode = pill.dataset.gmode;
    renderGraph();
    requestAnimationFrame(() => fitVisibleGraph(true));
  }}));
  document.getElementById("g-chokepoints").addEventListener("click", ev => {{
    showChokepoints = !showChokepoints;
    ev.currentTarget.classList.toggle("active-amber", showChokepoints);
    renderGraph();
  }});
  const copyMmdBtn = document.getElementById("g-copy-mermaid");
  if (copyMmdBtn) {{
    copyMmdBtn.addEventListener("click", () => {{
      const done = () => {{ copyMmdBtn.textContent = "Copied"; setTimeout(() => {{ copyMmdBtn.textContent = "Copy Mermaid"; }}, 1400); }};
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(MERMAID_GRAPH).then(done).catch(() => done());
      else done();
    }});
  }}
  document.getElementById("g-chain-select").addEventListener("change", ev => {{
    activeChainId = ev.target.value;
    renderGraph();
    const ch = CHAINS.find(c => c.id === activeChainId);
    if (ch) {{ openChainNarrative(ch); requestAnimationFrame(() => focusChainById(ch.id, true)); }}
    else {{ closeInspector(); requestAnimationFrame(() => fitVisibleGraph(true)); }}
  }});
  document.getElementById("ins-close").addEventListener("click", closeInspector);
}}

/* Findings Explorer */
function pillClassForSev(sev) {{
  return sev === "critical" ? "pill-crit" : (sev === "high" ? "pill-high" : (sev === "medium" ? "pill-med" : "pill-low"));
}}
function renderFindings() {{
  const prov = document.getElementById("f-prov").value;
  const fw = document.getElementById("f-fw").value;
  const st = document.getElementById("f-status").value;
  const q = document.getElementById("f-q").value.trim().toLowerCase();
  const rows = FINDINGS.filter(f => {{
    if (activeSevFilter && f.severity !== activeSevFilter) return false;
    if (prov && f.provider !== prov) return false;
    if (fw && !f.frameworks.includes(fw)) return false;
    if (st && f.status !== st) return false;
    if (q) {{
      const hay = [f.ruleId, f.title, f.resource, f.location, f.evidence, ...f.owasp, ...f.atlas, ...f.nist, ...f.euAiAct, ...f.iso42001].join(" ").toLowerCase();
      if (!hay.includes(q)) return false;
    }}
    return true;
  }});
  document.getElementById("f-count").textContent = `${{rows.length}} shown`;
  const list = document.getElementById("findings-list");
  if (!rows.length) {{ list.innerHTML = '<div class="empty-state">No findings match the current filters.</div>'; return; }}
  list.innerHTML = rows.map((f, i) => {{
    const fwTags = [
      ...f.owasp.map(x => `<span class="pill pill-neutral mono">${{esc(x)}}</span>`),
      ...f.atlas.map(x => `<span class="pill pill-neutral mono">${{esc(x)}}</span>`),
      ...f.nist.map(x => `<span class="pill pill-neutral mono">NIST ${{esc(x)}}</span>`),
      ...f.euAiAct.map(x => `<span class="pill pill-neutral mono">EU ${{esc(x)}}</span>`),
      ...f.iso42001.map(x => `<span class="pill pill-neutral mono">ISO ${{esc(x)}}</span>`)
    ].join("");
    const shortTag = f.owasp[0] || f.atlas[0] || "";
    const vexCls = f.vexState === "exploitable" ? "pill-crit" : (f.vexState === "not_affected" ? "pill-ok" : "pill-neutral");
    const confCls = f.confidence === "high" ? "pill-high" : (f.confidence === "low" ? "pill-neutral" : "pill-med");
    const lang = (f.location || "").endsWith(".py") ? "py" : ((f.location || "").match(/\\.(ts|tsx|js|mjs)/) ? "js" : ((f.location || "").endsWith(".tf") ? "tf" : ((f.location || "").endsWith(".json") ? "json" : "yaml")));
    const srcFrame = f.codeSnippet && f.codeSnippet.lines && f.codeSnippet.lines.length
      ? `<div class="src-frame mono">${{f.codeSnippet.lines.map(([ln, txt]) => `<div class="src-line ${{ln === f.codeSnippet.highlight_line ? 'hl' : ''}}"><span class="src-ln">${{ln}}</span><span>${{highlightCode(txt, lang)}}</span></div>`).join("")}}</div>` : "";
    const taintBlock = (f.taintTrace && f.taintTrace.length)
      ? `<div style="margin-top:10px"><div class="card-label" style="margin-bottom:4px">Taint Flow Trace</div>${{f.taintTrace.map((st, ti) => `<div class="phase-item mono">${{ti + 1}}. ${{esc(st)}}</div>`).join("")}}</div>` : "";
    const sbsDiff = f.patch ? `<div class="diff-sbs mono"><div class="diff-col"><div class="card-label" style="margin-bottom:4px">Before (Issue)</div><div class="diff-rem">- ${{esc(f.evidence.slice(0, 120))}}</div></div><div class="diff-col"><div class="card-label" style="margin-bottom:4px">After (Patch)</div><div class="diff-add">${{esc(f.patch.slice(0, 220))}}</div></div></div>` : "";
    const wbBtns = (WORKBENCH_MODE && f.autoFixable)
      ? `<div style="margin-top:8px;display:flex;gap:8px"><button type="button" class="link-btn" onclick="previewFix('${{esc(f.ruleId)}}')">Preview Diff</button></div>` : "";
    return `
      <div class="finding-row" data-rule-id="${{esc(f.ruleId)}}">
        <button class="finding-summary" type="button" onclick="this.closest('.finding-row').classList.toggle('open')">
          <span class="sev-dot" style="background:${{SEV_COLOR[f.severity] || 'var(--accent)'}}"></span>
          <span class="mono" style="font-weight:600">${{esc(f.ruleId)}}</span>
          <div class="finding-main">
            <div class="finding-title">${{esc(f.title)}}</div>
            <div class="finding-sub"><span class="mono">${{esc(f.resource)}}</span><span>&middot;</span><span class="mono">${{esc(f.location)}}</span></div>
          </div>
          <div class="finding-badges">
            <span class="pill ${{confCls}} mono">${{esc((f.confidence || "high").toUpperCase())}}</span>
            <span class="pill ${{vexCls}}">${{esc(f.vexLabel)}}</span>
            ${{f.autoFixable ? '<span class="pill pill-ok">Auto-Fixable</span>' : ''}}
            <span class="pill pill-neutral">${{esc(f.provider.toUpperCase())}}</span>
            ${{shortTag ? `<span class="pill pill-neutral mono">${{esc(shortTag)}}</span>` : ''}}
            <span class="pill ${{pillClassForSev(f.severity)}}">${{esc(f.severity)}}</span>
          </div>
          <svg class="chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><polyline points="9 6 15 12 9 18"/></svg>
        </button>
        <div class="finding-body">
          <div class="finding-grid">
            <div><div class="card-label" style="margin-bottom:6px">Analysis</div><p class="finding-desc">${{esc(f.description)}}</p><div class="finding-evidence mono">${{esc(f.evidence)}}</div>${{srcFrame}}${{taintBlock}}<div class="finding-tags">${{fwTags}}</div></div>
            <div>
              <div class="card-label">Remediation</div>
              <ul class="steps-list">${{f.steps.map(s => `<li>${{esc(s)}}</li>`).join("")}}</ul>
              ${{f.patch ? `<div class="code-box"><div class="code-head"><span class="mono">patch (${{lang}})</span><button type="button" class="copy-btn" onclick="copyPatch('patch-${{i}}', this)">Copy</button></div><pre id="patch-${{i}}">${{highlightCode(f.patch, lang)}}</pre></div>${{sbsDiff}}` : ""}}
              ${{wbBtns}}
            </div>
          </div>
        </div>
      </div>`;
  }}).join("");
}}
function copyPatch(id, btn) {{
  const pre = document.getElementById(id); if (!pre) return;
  const done = () => {{ btn.textContent = "Copied"; setTimeout(() => {{ btn.textContent = "Copy"; }}, 1400); }};
  if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(pre.textContent).then(done).catch(() => done());
  else done();
}}
async function previewFix(ruleId) {{
  pendingFixRule = ruleId;
  const res = await fetch("/api/fix/preview", {{
    method: "POST", headers: {{ "Content-Type": "application/json", "X-Infera-Token": CSRF_TOKEN }},
    body: JSON.stringify({{ rule_id: ruleId }})
  }});
  const data = await res.json();
  document.getElementById("fix-modal-title").textContent = `Auto-Fix Preview: ${{ruleId}}`;
  document.getElementById("fix-modal-pre").textContent = data.unified_diff || "No safe automatic diff generated.";
  document.getElementById("fix-modal").classList.add("open");
}}
function closeFixModal() {{ document.getElementById("fix-modal").classList.remove("open"); pendingFixRule = null; }}
async function applyPendingFix() {{
  if (!pendingFixRule) return;
  await fetch("/api/fix/apply", {{
    method: "POST", headers: {{ "Content-Type": "application/json", "X-Infera-Token": CSRF_TOKEN }},
    body: JSON.stringify({{ rule_id: pendingFixRule }})
  }});
  closeFixModal(); window.location.reload();
}}
function initFindingsControls() {{
  document.querySelectorAll("#f-sev-pills .filter-pill").forEach(pill => pill.addEventListener("click", () => {{
    activeSevFilter = pill.dataset.sev;
    document.querySelectorAll("#f-sev-pills .filter-pill").forEach(p => p.classList.remove("active"));
    pill.classList.add("active"); renderFindings();
  }}));
  ["f-prov", "f-fw", "f-status"].forEach(id => document.getElementById(id).addEventListener("change", renderFindings));
  document.getElementById("f-q").addEventListener("input", renderFindings);
  document.querySelectorAll("[data-jump-sev]").forEach(btn => btn.addEventListener("click", () => jumpToFindings({{ sev: btn.dataset.jumpSev, status: "active" }})));
  document.getElementById("fix-modal-apply-btn").addEventListener("click", applyPendingFix);
  document.addEventListener("keydown", ev => {{
    const qEl = document.getElementById("f-q");
    if (ev.key === "/" && document.activeElement !== qEl && activeTab === "findings") {{ ev.preventDefault(); qEl.focus(); }}
    else if (ev.key === "Escape" && activeTab === "graph" && selectedNodeId) closeInspector();
  }});
}}

/* Compliance Matrix */
function renderCompliance() {{
  const pillWrap = document.getElementById("comp-fw-pills");
  pillWrap.innerHTML = [
    `<button class="filter-pill ${{activeCompFw === 'all' ? 'active' : ''}}" data-fw="all">All</button>`,
    ...COMPLIANCE.map(fw => `<button class="filter-pill ${{activeCompFw === fw.framework_key ? 'active' : ''}}" data-fw="${{esc(fw.framework_key)}}">${{esc(fw.short_name)}}</button>`)
  ].join("");
  pillWrap.querySelectorAll(".filter-pill").forEach(p => p.addEventListener("click", () => {{ activeCompFw = p.dataset.fw; renderCompliance(); }}));
  const selected = activeCompFw === "all" ? COMPLIANCE : COMPLIANCE.filter(fw => fw.framework_key === activeCompFw);
  let total = 0, passed = 0, failed = 0; const rows = [];
  selected.forEach(fw => {{ total += fw.total_controls; passed += fw.passed_controls; failed += fw.failed_controls; fw.controls.forEach(c => rows.push({{ fwName: fw.short_name, ctrl: c }})); }});
  const rate = total > 0 ? ((passed / total) * 100).toFixed(1) : "100.0";
  document.getElementById("comp-summary-strip").innerHTML = `
    <div class="comp-stat"><div class="comp-stat-label">Controls</div><div class="comp-stat-val tabular">${{total}}</div></div>
    <div class="comp-stat"><div class="comp-stat-label">Passed</div><div class="comp-stat-val tabular" style="color:var(--ok)">${{passed}}</div></div>
    <div class="comp-stat"><div class="comp-stat-label">Failed</div><div class="comp-stat-val tabular" style="color:var(--crit)">${{failed}}</div></div>
    <div class="comp-stat"><div class="comp-stat-label">Pass Rate</div><div class="comp-stat-val tabular">${{rate}}%</div></div>`;
  document.getElementById("comp-tbody").innerHTML = rows.map(item => {{
    const c = item.ctrl;
    const ruleBadges = c.failing_rules.length ? c.failing_rules.map(rid => `<button type="button" class="rule-jump-btn" onclick="jumpToFindings({{ query: '${{esc(rid)}}', sev: '', status: 'active' }})">${{esc(rid)}}</button>`).join("") : '&mdash;';
    const locs = c.failing_locations.length ? esc(c.failing_locations.slice(0, 3).join(", ")) + (c.failing_locations.length > 3 ? ` +${{c.failing_locations.length - 3}}` : "") : "&mdash;";
    return `<tr><td style="font-weight:560;color:var(--text-secondary)">${{esc(item.fwName)}}</td><td class="mono" style="font-weight:600">${{esc(c.control_id)}}</td><td><span class="pill ${{c.status === 'PASS' ? 'pill-pass' : 'pill-crit'}}">${{esc(c.status)}}</span></td><td>${{ruleBadges}}</td><td class="mono" style="color:var(--text-tertiary)">${{locs}}</td></tr>`;
  }}).join("") || '<tr><td colspan="5" class="empty-state">No compliance controls available.</td></tr>';
}}

/* AI-BOM Tab */
function bomProp(comp, name) {{
  const hit = (comp.properties || []).find(p => p.name === name);
  return hit ? hit.value : "";
}}
function renderBom() {{
  const q = document.getElementById("bom-q").value.trim().toLowerCase();
  const t = document.getElementById("bom-type").value;
  const comps = (AI_BOM.components || []).filter(c => {{
    if (t && c.type !== t) return false;
    if (q && !(String(c.name) + " " + String(c.type) + " " + bomProp(c, "infera:source_file")).toLowerCase().includes(q)) return false;
    return true;
  }});
  document.getElementById("bom-count").textContent = `${{comps.length}} components`;
  document.getElementById("bom-tbody").innerHTML = comps.map(c => {{
    const rc = bomProp(c, "infera:risk_count") || "0";
    const sev = bomProp(c, "infera:highest_severity") || "none";
    const pill = rc !== "0" && sev !== "none" ? `<span class="pill ${{pillClassForSev(sev)}} tabular">${{esc(rc)}} (${{esc(sev)}})</span>` : '<span class="pill pill-neutral tabular">0</span>';
    return `<tr><td><span class="pill pill-neutral mono">${{esc(c.type)}}</span></td><td class="mono" style="font-weight:600">${{esc(c.name)}}</td><td class="mono" style="color:var(--text-secondary)">${{esc(c.version || "-")}}</td><td>${{pill}}</td><td class="mono" style="color:var(--text-tertiary)">${{esc(bomProp(c, "infera:source_file") || "-")}}</td></tr>`;
  }}).join("") || '<tr><td colspan="5" class="empty-state">No AI-BOM components match.</td></tr>';
}}
function initBomControls() {{
  document.getElementById("bom-q").addEventListener("input", renderBom);
  document.getElementById("bom-type").addEventListener("change", renderBom);
  document.getElementById("bom-export-btn").addEventListener("click", () => {{
    const blob = new Blob([JSON.stringify(AI_BOM, null, 2)], {{ type: "application/json" }});
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = "ai-bom.cdx.json";
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }});
}}

function highlightCode(src, lang) {{
  let s = esc(src || "");
  if (lang === "py" || lang === "tf" || lang === "yaml") {{
    s = s.replace(/(#[^\\n]*)/g, '<span class="syn-com">$1</span>');
  }} else if (lang === "js") {{
    s = s.replace(/(\\/\\/[^\\n]*)/g, '<span class="syn-com">$1</span>');
  }}
  s = s.replace(/(&quot;[^&]*&quot;|&#39;[^&]*&#39;)/g, '<span class="syn-str">$1</span>');
  s = s.replace(/\\b(def|return|import|from|if|else|for|in|const|let|var|export|async|await|resource|module|variable|true|false|null|None|True|False)\\b/g, '<span class="syn-kw">$1</span>');
  s = s.replace(/\\b(\\d+)\\b/g, '<span class="syn-num">$1</span>');
  return s;
}}

function renderRiskCurve() {{
  const svg = document.getElementById("opt-curve-svg");
  if (!svg || !RISK_CURVE || !RISK_CURVE.length) return;
  const W = 880, H = 185, pl = 52, pr = 28, pt = 22, pb = 38;
  const cw = W - pl - pr, ch = H - pt - pb;
  const maxCh = Math.max(1, RISK_CURVE[0].chains_remaining || 1);
  const n = Math.max(1, RISK_CURVE.length - 1);
  const pts = RISK_CURVE.map((p, i) => {{
    const x = pl + (i / n) * cw;
    const y = pt + (1 - p.chains_remaining / maxCh) * ch;
    return {{ x, y, p }};
  }});
  const lineD = pts.map((q, i) => `${{i === 0 ? "M" : "L"}} ${{q.x.toFixed(1)}} ${{q.y.toFixed(1)}}`).join(" ");
  const areaD = `${{lineD}} L ${{pts[pts.length - 1].x.toFixed(1)}} ${{(pt + ch).toFixed(1)}} L ${{pts[0].x.toFixed(1)}} ${{(pt + ch).toFixed(1)}} Z`;
  const grid = [0, 0.5, 1].map(f => {{
    const yy = pt + f * ch;
    const val = Math.round((1 - f) * maxCh);
    return `<line x1="${{pl}}" y1="${{yy.toFixed(1)}}" x2="${{W - pr}}" y2="${{yy.toFixed(1)}}" stroke="var(--hairline)" stroke-dasharray="3 4"/><text x="${{pl - 8}}" y="${{(yy + 4).toFixed(1)}}" text-anchor="end" fill="var(--text-tertiary)" font-size="10.5" class="mono">${{val}}</text>`;
  }}).join("");
  const dots = pts.map((q, i) => {{
    const col = i === 0 ? "var(--crit)" : "var(--ok)";
    const lbl = i === 0 ? "Current" : `Fix #${{q.p.step}}`;
    return `<circle cx="${{q.x.toFixed(1)}}" cy="${{q.y.toFixed(1)}}" r="5" fill="${{col}}" stroke="var(--surface)" stroke-width="2"/><text x="${{q.x.toFixed(1)}}" y="${{(q.y - 10).toFixed(1)}}" text-anchor="middle" fill="var(--text)" font-size="10.5" class="mono">${{q.p.chains_remaining}} ch</text><text x="${{q.x.toFixed(1)}}" y="${{H - 12}}" text-anchor="middle" fill="var(--text-secondary)" font-size="10.5" class="mono">${{esc(lbl)}}</text>`;
  }}).join("");
  svg.innerHTML = `<defs><linearGradient id="rc-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stop-color="var(--ok)" stop-opacity="0.22"/><stop offset="100%" stop-color="var(--ok)" stop-opacity="0"/></linearGradient></defs>${{grid}}<path d="${{areaD}}" fill="url(#rc-fill)"/><path d="${{lineD}}" fill="none" stroke="var(--ok)" stroke-width="2.5" stroke-linejoin="round"/>${{dots}}`;
}}

function renderComplianceHeatmap() {{
  const el = document.getElementById("comp-heatmap-strip");
  if (!el) return;
  el.innerHTML = COMPLIANCE.map(fw => {{
    const passPct = fw.total_controls ? Math.round((fw.passed_controls / fw.total_controls) * 100) : 100;
    const failPct = 100 - passPct;
    return `<button type="button" class="heatmap-cell" onclick="activeCompFw='${{esc(fw.framework_key)}}'; switchTab('compliance'); renderCompliance();"><div style="display:flex;justify-content:space-between;font-size:11.5px;font-weight:600"><span>${{esc(fw.short_name)}}</span><span class="mono" style="color:${{failPct > 0 ? 'var(--crit)' : 'var(--ok)'}}">${{passPct}}%</span></div><div class="heatmap-bar"><div style="width:${{passPct}}%;background:var(--ok)"></div><div style="width:${{failPct}}%;background:var(--crit)"></div></div></button>`;
  }}).join("");
}}

function renderMinimap() {{
  const svg = document.getElementById("graph-minimap-svg");
  if (!svg || !currentRenderNodes.length) return;
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  currentRenderNodes.forEach(n => {{ minX = Math.min(minX, n.x); minY = Math.min(minY, n.y); maxX = Math.max(maxX, n.x + n.w); maxY = Math.max(maxY, n.y + n.h); }});
  const bw = Math.max(100, maxX - minX + 40), bh = Math.max(100, maxY - minY + 40);
  const sc = Math.min(156 / bw, 94 / bh);
  const ox = (168 - bw * sc) / 2 - (minX - 20) * sc;
  const oy = (106 - bh * sc) / 2 - (minY - 20) * sc;
  const dots = currentRenderNodes.map(n => {{
    const col = simulatedNodes.has(n.address) ? "var(--ok)" : (n.role === "entry_point" ? "var(--crit)" : (n.role === "crown_jewel" ? "var(--jewel)" : "var(--high)"));
    return `<rect x="${{(n.x * sc + ox).toFixed(1)}}" y="${{(n.y * sc + oy).toFixed(1)}}" width="${{Math.max(4, n.w * sc).toFixed(1)}}" height="${{Math.max(2.5, n.h * sc).toFixed(1)}}" rx="1" fill="${{col}}" opacity="0.8"/>`;
  }}).join("");
  const vp = document.getElementById("graph-viewport");
  const vw = vp ? vp.clientWidth : 900, vh = vp ? vp.clientHeight : 540;
  const vx = (-gTx / gScale) * sc + ox, vy = (-gTy / gScale) * sc + oy;
  const vrw = (vw / gScale) * sc, vrh = (vh / gScale) * sc;
  svg.innerHTML = `${{dots}}<rect x="${{vx.toFixed(1)}}" y="${{vy.toFixed(1)}}" width="${{Math.max(8, vrw).toFixed(1)}}" height="${{Math.max(6, vrh).toFixed(1)}}" fill="rgba(10,132,255,0.12)" stroke="var(--accent)" stroke-width="1"/>`;
}}

function simulateOptimalTop(k) {{
  simulatedNodes.clear();
  OPTIMAL_PLAN.slice(0, k).forEach(s => simulatedNodes.add(s.node_address));
  renderChokepoints();
  renderGraph();
  if (typeof recomputeSimulatedScore === "function") recomputeSimulatedScore();
  const pt = RISK_CURVE[Math.min(k, RISK_CURVE.length - 1)] || RISK_CURVE[0];
  const banner = document.getElementById("sim-delta-banner");
  const txt = document.getElementById("sim-delta-text");
  if (banner && txt && pt) {{
    txt.textContent = `Optimal Top-${{k}} Active: Blast Radius ${{BASE_SCORE}} -> ${{pt.score}} | ${{pt.chains_broken}} chains broken | ${{pt.crown_jewels_protected}} jewels protected`;
    banner.classList.add("open");
  }}
  const topBanner = document.getElementById("sim-banner");
  const topText = document.getElementById("sim-banner-text");
  if (topBanner && topText && pt) {{
    topText.textContent = `Optimal Top-${{k}} Simulation: Blast Radius ${{BASE_SCORE}} -> ${{pt.score}} (${{pt.grade}}) | ${{pt.chains_broken}} chains broken | ${{pt.crown_jewels_protected}} jewels protected`;
    topBanner.classList.add("open");
  }}
}}

function buildCmdkItems() {{
  const items = [
    {{ cat: "Action", label: "Apply Optimal Top-3 Simulation", sub: "Exact hitting-set", run: () => simulateOptimalTop(3) }},
    {{ cat: "Action", label: "Reset Simulation", sub: "Clear simulated fixes", run: () => {{ resetSimulation(); document.getElementById("sim-delta-banner")?.classList.remove("open"); }} }},
    {{ cat: "Action", label: "Switch Light / Dark Theme", sub: "Toggle appearance", run: () => document.getElementById("theme-toggle")?.click() }},
    {{ cat: "Action", label: "Copy Mermaid Diagram", sub: "flowchart LR", run: () => document.getElementById("g-copy-mermaid")?.click() }},
    {{ cat: "Action", label: "Copy PR Comment", sub: "Markdown summary", run: () => document.getElementById("copy-pr-btn")?.click() }},
    {{ cat: "Action", label: "Export CycloneDX AI-BOM", sub: "ai-bom.cdx.json", run: () => document.getElementById("bom-export-btn")?.click() }},
    {{ cat: "Action", label: "Print / Export PDF", sub: "Clean white sheet", run: () => window.print() }},
  ];
  CHAINS.slice(0, 30).forEach(ch => items.push({{ cat: "Chain", label: `${{ch.ruleId}} — ${{ch.title}}`, sub: ch.severity, run: () => {{ switchTab("graph"); activeChainId = ch.id; document.getElementById("g-chain-select").value = ch.id; renderGraph(); openChainNarrative(ch); requestAnimationFrame(() => focusChainById(ch.id, true)); }} }}));
  GRAPH_NODES.slice(0, 80).forEach(n => items.push({{ cat: "Node", label: n.address, sub: n.type, run: () => {{ switchTab("graph"); graphViewMode = "all"; renderGraph(); requestAnimationFrame(() => focusNodeById(n.id, true)); }} }}));
  FINDINGS.slice(0, 80).forEach(f => items.push({{ cat: "Finding", label: `${{f.ruleId}} — ${{f.title}}`, sub: f.location, run: () => jumpToFindings({{ query: f.ruleId, sev: "", status: "active" }}) }}));
  return items;
}}

function initCmdkAndV55() {{
  const modal = document.getElementById("cmdk-modal");
  const input = document.getElementById("cmdk-input");
  const list = document.getElementById("cmdk-list");
  const trig = document.getElementById("cmdk-trigger");
  let allItems = [];
  let shownItems = [];
  let selIdx = 0;
  function renderList(q) {{
    const ql = (q || "").trim().toLowerCase();
    shownItems = (ql ? allItems.filter(it => (it.label + " " + it.sub + " " + it.cat).toLowerCase().includes(ql)) : allItems).slice(0, 24);
    selIdx = 0;
    list.innerHTML = shownItems.map((it, i) => `<button type="button" class="cmdk-item ${{i === 0 ? 'active' : ''}}" data-ci="${{i}}"><span><span class="cmdk-cat">${{esc(it.cat)}}</span> &nbsp; ${{esc(it.label)}}</span><span class="mono" style="color:var(--text-tertiary);font-size:11px">${{esc(it.sub)}}</span></button>`).join("") || '<div class="empty-state">No matches</div>';
    list.querySelectorAll(".cmdk-item").forEach(btn => btn.addEventListener("click", () => {{
      const it = shownItems[Number(btn.dataset.ci)];
      close(); if (it) it.run();
    }}));
  }}
  function open() {{ allItems = buildCmdkItems(); modal.classList.add("open"); input.value = ""; renderList(""); setTimeout(() => input.focus(), 10); }}
  function close() {{ modal.classList.remove("open"); }}
  if (trig) trig.addEventListener("click", open);
  if (modal) modal.addEventListener("click", ev => {{ if (ev.target === modal) close(); }});
  if (input) {{
    input.addEventListener("input", () => renderList(input.value));
    input.addEventListener("keydown", ev => {{
      if (ev.key === "ArrowDown") {{ ev.preventDefault(); selIdx = Math.min(shownItems.length - 1, selIdx + 1); list.querySelectorAll(".cmdk-item").forEach((b, i) => b.classList.toggle("active", i === selIdx)); }}
      else if (ev.key === "ArrowUp") {{ ev.preventDefault(); selIdx = Math.max(0, selIdx - 1); list.querySelectorAll(".cmdk-item").forEach((b, i) => b.classList.toggle("active", i === selIdx)); }}
      else if (ev.key === "Enter" && shownItems[selIdx]) {{ ev.preventDefault(); const it = shownItems[selIdx]; close(); it.run(); }}
      else if (ev.key === "Escape") close();
    }});
  }}
  document.addEventListener("keydown", ev => {{
    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") {{ ev.preventDefault(); modal.classList.contains("open") ? close() : open(); }}
  }});

  const optBtn = document.getElementById("btn-sim-opt3");
  if (optBtn) optBtn.addEventListener("click", () => simulateOptimalTop(3));

  const gs = document.getElementById("graph-search");
  if (gs) gs.addEventListener("keydown", ev => {{
    if (ev.key !== "Enter") return;
    const ql = gs.value.trim().toLowerCase();
    const hit = currentRenderNodes.find(n => (n.address + " " + n.label + " " + n.type).toLowerCase().includes(ql)) || GRAPH_NODES.find(n => (n.address + " " + n.label + " " + n.type).toLowerCase().includes(ql));
    if (hit) {{
      if (!currentRenderNodes.find(n => n.id === hit.id)) {{ graphViewMode = "all"; renderGraph(); }}
      selectedNodeId = hit.id;
      requestAnimationFrame(() => focusNodeById(hit.id, true));
    }}
  }});

  const mm = document.getElementById("graph-minimap");
  if (mm) mm.addEventListener("click", ev => {{
    if (!currentRenderNodes.length) return;
    const r = mm.getBoundingClientRect();
    let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
    currentRenderNodes.forEach(n => {{ minX = Math.min(minX, n.x); minY = Math.min(minY, n.y); maxX = Math.max(maxX, n.x + n.w); maxY = Math.max(maxY, n.y + n.h); }});
    const bw = Math.max(100, maxX - minX + 40), bh = Math.max(100, maxY - minY + 40);
    const sc = Math.min(156 / bw, 94 / bh);
    const ox = (168 - bw * sc) / 2 - (minX - 20) * sc;
    const oy = (106 - bh * sc) / 2 - (minY - 20) * sc;
    const wx = (ev.clientX - r.left - ox) / sc;
    const wy = (ev.clientY - r.top - oy) / sc;
    const vp = document.getElementById("graph-viewport");
    animateCameraTo(gScale, (vp ? vp.clientWidth : 900) / 2 - wx * gScale, (vp ? vp.clientHeight : 540) / 2 - wy * gScale, 260);
  }});
}}

initTheme();
initTabs();
renderChokepoints();
renderRiskCurve();
renderComplianceHeatmap();
renderComplianceSnapshot();
initGraphControls();
renderGraph();
initFindingsControls();
renderFindings();
renderCompliance();
initBomControls();
renderBom();
initCmdkAndV55();
</script>
</body>
</html>
"""
