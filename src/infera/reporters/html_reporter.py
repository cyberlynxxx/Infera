"""Self-contained offline HTML attack-graph and security findings dashboard."""

from __future__ import annotations

import html
import json
import math
from typing import Any

from infera import __version__
from infera.engine.runner import ScanResult
from infera.models.finding import Severity


def _build_graph_payload(result: ScanResult) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Build node and edge JSON structures focusing on attack-chain & linked nodes."""
    graph = result.graph
    chain_node_addrs: set[str] = set()
    for ch in result.attack_chain_findings:
        chain_node_addrs.update(ch.chain_nodes)

    severity_by_addr: dict[str, Severity] = {}
    for f in result.active_findings:
        prev = severity_by_addr.get(f.resource_address)
        if prev is None or f.severity.rank > prev.rank:
            severity_by_addr[f.resource_address] = f.severity

    # Select chain nodes + any node participating in graph edges (cap for crisp SVG).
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
        selected_nodes = list(graph.nodes.values())[:20]

    selected_ids = {n.id for n in selected_nodes}
    nodes_out: list[dict[str, Any]] = []
    count = max(1, len(selected_nodes))

    # Deterministic layered/radial layout so the SVG renders cleanly without any CDN lib.
    cols = max(2, math.ceil(math.sqrt(count)))
    x_gap = 240
    y_gap = 120
    for idx, node in enumerate(selected_nodes):
        col = idx % cols
        row = idx // cols
        sev = severity_by_addr.get(node.address)
        nodes_out.append(
            {
                "id": node.id,
                "address": node.address,
                "label": node.name,
                "type": node.resource_type,
                "provider": node.provider.value,
                "file": f"{node.location.file_path}:{node.location.start_line}",
                "severity": sev.value if sev else "ok",
                "inChain": node.address in chain_node_addrs,
                "x": 140 + col * x_gap,
                "y": 90 + row * y_gap,
            }
        )

    edges_out: list[dict[str, Any]] = []
    for e in graph.edges:
        if e.source_id in selected_ids and e.target_id in selected_ids:
            src_node = graph.nodes[e.source_id]
            tgt_node = graph.nodes[e.target_id]
            edges_out.append(
                {
                    "source": e.source_id,
                    "target": e.target_id,
                    "label": e.label,
                    "edgeType": e.edge_type.value,
                    "inChain": (
                        src_node.address in chain_node_addrs
                        and tgt_node.address in chain_node_addrs
                    ),
                }
            )
    return (nodes_out, edges_out)


def render_html_report(result: ScanResult) -> str:
    """Render a 100% offline, single-file interactive HTML attack-graph report."""
    active = result.active_findings
    counts = {sev: sum(1 for f in active if f.severity is sev) for sev in Severity}
    chains = result.attack_chain_findings
    owasp_tags = sorted({t for f in active for t in f.compliance.owasp_llm})
    atlas_tags = sorted({t for f in active for t in f.compliance.mitre_atlas})
    providers = sorted({f.provider.value for f in active})

    graph_nodes, graph_edges = _build_graph_payload(result)
    findings_data = [
        {
            "ruleId": f.rule_id,
            "title": f.title,
            "severity": f.severity.value,
            "provider": f.provider.value,
            "resource": f.resource_address,
            "location": f"{f.location.file_path}:{f.location.start_line}",
            "evidence": f.evidence,
            "description": f.description,
            "owasp": f.compliance.owasp_llm,
            "atlas": f.compliance.mitre_atlas,
            "steps": f.remediation.steps,
            "patch": f.remediation.patch_snippet,
            "isChain": f.rule_id.startswith("INF-CHN-"),
            "chainEdges": f.chain_edges,
        }
        for f in active
    ]

    safe_json_nodes = json.dumps(graph_nodes).replace("</", "<\\/")
    safe_json_edges = json.dumps(graph_edges).replace("</", "<\\/")
    safe_json_findings = json.dumps(findings_data).replace("</", "<\\/")
    target_escaped = html.escape(result.target_path)
    provider_options = "".join(
        f'<option value="{html.escape(p)}">{html.escape(p.upper())}</option>'
        for p in providers
    )
    owasp_badges = "".join(
        f'<span class="tag">{html.escape(t)}</span>' for t in owasp_tags
    ) or '<span class="muted">None</span>'
    atlas_badges = "".join(
        f'<span class="tag tag-atlas">{html.escape(t)}</span>' for t in atlas_tags
    ) or '<span class="muted">None</span>'

    cols = max(2, math.ceil(math.sqrt(max(1, len(graph_nodes)))))
    rows = max(1, math.ceil(len(graph_nodes) / cols))
    svg_w = max(900, 140 + cols * 240)
    svg_h = max(360, 110 + rows * 120)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Infera Security Report — {target_escaped}</title>
<style>
  :root {{
    --bg: #0b0f17;
    --panel: #121826;
    --panel-alt: #182133;
    --border: #25324a;
    --text: #e6edf7;
    --muted: #93a4bd;
    --critical: #ef4444;
    --high: #f97316;
    --medium: #eab308;
    --low: #38bdf8;
    --ok: #22c55e;
    --accent: #6366f1;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }}
  header {{
    background: linear-gradient(135deg, #111827, #1e1b4b);
    border-bottom: 1px solid var(--border);
    padding: 24px 32px;
  }}
  header h1 {{ margin: 0 0 6px; font-size: 24px; letter-spacing: 0.2px; }}
  header p {{ margin: 0; color: var(--muted); font-size: 13px; }}
  main {{ max-width: 1360px; margin: 0 auto; padding: 24px 28px 48px; }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    gap: 14px;
    margin-bottom: 22px;
  }}
  .kpi {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px;
  }}
  .kpi .label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.8px; color: var(--muted); }}
  .kpi .value {{ font-size: 28px; font-weight: 700; margin-top: 4px; }}
  .sev-critical {{ color: var(--critical); }}
  .sev-high {{ color: var(--high); }}
  .sev-medium {{ color: var(--medium); }}
  .sev-low {{ color: var(--low); }}
  .sev-chain {{ color: #fb7185; }}
  .card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 18px 20px;
    margin-bottom: 22px;
  }}
  .card h2 {{ margin: 0 0 12px; font-size: 16px; }}
  .coverage-row {{ display: flex; flex-wrap: wrap; gap: 18px; align-items: flex-start; }}
  .tag {{
    display: inline-block;
    background: rgba(99, 102, 241, 0.18);
    color: #c7d2fe;
    border: 1px solid rgba(99, 102, 241, 0.4);
    border-radius: 6px;
    padding: 2px 8px;
    font-size: 12px;
    margin: 2px 4px 2px 0;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  }}
  .tag-atlas {{ background: rgba(236, 72, 153, 0.14); color: #fbcfe8; border-color: rgba(236, 72, 153, 0.4); }}
  .muted {{ color: var(--muted); font-size: 13px; }}
  .graph-layout {{
    display: grid;
    grid-template-columns: 1fr 310px;
    gap: 16px;
  }}
  @media (max-width: 960px) {{ .graph-layout {{ grid-template-columns: 1fr; }} }}
  .svg-wrap {{
    background: #080c14;
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: auto;
    max-height: 520px;
  }}
  .inspector {{
    background: var(--panel-alt);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px;
    font-size: 13px;
  }}
  .inspector h3 {{ margin: 0 0 8px; font-size: 14px; }}
  .filters {{
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-bottom: 14px;
  }}
  select, input[type="text"] {{
    background: var(--panel-alt);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 7px 10px;
    font-size: 13px;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.6px; }}
  .pill {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
  }}
  .pill-critical {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
  .pill-high {{ background: rgba(249,115,22,0.2); color: #fdba74; }}
  .pill-medium {{ background: rgba(234,179,8,0.2); color: #fde047; }}
  .pill-low {{ background: rgba(56,189,248,0.2); color: #7dd3fc; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
  details summary {{ cursor: pointer; color: #a5b4fc; font-weight: 600; }}
  pre {{
    background: #080c14;
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 10px;
    overflow-x: auto;
    font-size: 12px;
    margin: 8px 0;
  }}
  button.copy-btn {{
    background: var(--accent);
    color: #fff;
    border: none;
    border-radius: 5px;
    padding: 4px 10px;
    font-size: 11px;
    cursor: pointer;
  }}
  button.copy-btn:hover {{ opacity: 0.9; }}
  .node-group {{ cursor: pointer; }}
  .node-rect:hover {{ stroke: #ffffff; stroke-width: 2.2; }}
</style>
</head>
<body>
<header>
  <h1>Infera Offline Cloud &amp; AI Security Report</h1>
  <p>Target: <span class="mono">{target_escaped}</span> &middot; Infera v{html.escape(__version__)} &middot; Files: {result.scanned_files} &middot; Resources: {result.resource_count} &middot; Edges: {result.edge_count} &middot; Rules: {result.rule_count}</p>
</header>
<main>
  <section class="kpi-grid">
    <div class="kpi"><div class="label">Critical</div><div class="value sev-critical">{counts[Severity.CRITICAL]}</div></div>
    <div class="kpi"><div class="label">High</div><div class="value sev-high">{counts[Severity.HIGH]}</div></div>
    <div class="kpi"><div class="label">Medium</div><div class="value sev-medium">{counts[Severity.MEDIUM]}</div></div>
    <div class="kpi"><div class="label">Low</div><div class="value sev-low">{counts[Severity.LOW]}</div></div>
    <div class="kpi"><div class="label">Attack Chains</div><div class="value sev-chain">{len(chains)}</div></div>
    <div class="kpi"><div class="label">Total Active</div><div class="value">{len(active)}</div></div>
  </section>

  <section class="card">
    <h2>Framework Coverage</h2>
    <div class="coverage-row">
      <div><div class="muted">OWASP LLM Top 10</div><div>{owasp_badges}</div></div>
      <div><div class="muted">MITRE ATLAS</div><div>{atlas_badges}</div></div>
    </div>
  </section>

  <section class="card">
    <h2>Interactive Attack-Path Graph</h2>
    <p class="muted" style="margin-top:0">Click or hover any node to inspect its resource type, file location, and linked edges. Nodes outlined in red belong to detected multi-hop attack chains.</p>
    <div class="graph-layout">
      <div class="svg-wrap">
        <svg id="attack-graph" width="{svg_w}" height="{svg_h}" viewBox="0 0 {svg_w} {svg_h}" xmlns="http://www.w3.org/2000/svg">
          <defs>
            <marker id="arrow" markerWidth="10" markerHeight="10" refX="8" refY="3" orient="auto">
              <path d="M0,0 L0,6 L9,3 z" fill="#64748b" />
            </marker>
            <marker id="arrow-chain" markerWidth="10" markerHeight="10" refX="8" refY="3" orient="auto">
              <path d="M0,0 L0,6 L9,3 z" fill="#ef4444" />
            </marker>
          </defs>
        </svg>
      </div>
      <div class="inspector" id="node-inspector">
        <h3>Node Inspector</h3>
        <p class="muted">Select a node in the graph to view its details and connected attack paths.</p>
      </div>
    </div>
  </section>

  <section class="card">
    <h2>Security Findings</h2>
    <div class="filters">
      <select id="filter-severity">
        <option value="">All Severities</option>
        <option value="critical">CRITICAL</option>
        <option value="high">HIGH</option>
        <option value="medium">MEDIUM</option>
        <option value="low">LOW</option>
      </select>
      <select id="filter-provider">
        <option value="">All Providers</option>
        {provider_options}
      </select>
      <input type="text" id="filter-search" placeholder="Search rule ID, resource, or evidence..." style="min-width:260px" />
    </div>
    <table>
      <thead>
        <tr>
          <th>Severity</th>
          <th>Rule</th>
          <th>Provider</th>
          <th>Resource &amp; Location</th>
          <th>Details &amp; Remediation</th>
        </tr>
      </thead>
      <tbody id="findings-body"></tbody>
    </table>
  </section>
</main>
<script>
const GRAPH_NODES = {safe_json_nodes};
const GRAPH_EDGES = {safe_json_edges};
const FINDINGS = {safe_json_findings};

const SEV_COLOR = {{
  critical: "#ef4444",
  high: "#f97316",
  medium: "#eab308",
  low: "#38bdf8",
  ok: "#22c55e"
}};

function esc(s) {{
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}}

function renderGraph() {{
  const svg = document.getElementById("attack-graph");
  const nodeMap = Object.create(null);
  GRAPH_NODES.forEach(n => {{ nodeMap[n.id] = n; }});
  const ns = "http://www.w3.org/2000/svg";

  GRAPH_EDGES.forEach(edge => {{
    const s = nodeMap[edge.source];
    const t = nodeMap[edge.target];
    if (!s || !t) return;
    const line = document.createElementNS(ns, "line");
    line.setAttribute("x1", s.x);
    line.setAttribute("y1", s.y);
    line.setAttribute("x2", t.x);
    line.setAttribute("y2", t.y);
    line.setAttribute("stroke", edge.inChain ? "#ef4444" : "#475569");
    line.setAttribute("stroke-width", edge.inChain ? "2.4" : "1.4");
    line.setAttribute("marker-end", edge.inChain ? "url(#arrow-chain)" : "url(#arrow)");
    svg.appendChild(line);

    const mx = (s.x + t.x) / 2;
    const my = (s.y + t.y) / 2 - 4;
    const lbl = document.createElementNS(ns, "text");
    lbl.setAttribute("x", mx);
    lbl.setAttribute("y", my);
    lbl.setAttribute("fill", edge.inChain ? "#fca5a5" : "#94a3b8");
    lbl.setAttribute("font-size", "10");
    lbl.setAttribute("text-anchor", "middle");
    lbl.textContent = edge.label;
    svg.appendChild(lbl);
  }});

  GRAPH_NODES.forEach(n => {{
    const g = document.createElementNS(ns, "g");
    g.setAttribute("class", "node-group");
    const rect = document.createElementNS(ns, "rect");
    rect.setAttribute("class", "node-rect");
    rect.setAttribute("x", n.x - 95);
    rect.setAttribute("y", n.y - 26);
    rect.setAttribute("width", 190);
    rect.setAttribute("height", 52);
    rect.setAttribute("rx", 8);
    rect.setAttribute("fill", n.inChain ? "#2a121b" : "#151d2e");
    rect.setAttribute("stroke", SEV_COLOR[n.severity] || "#475569");
    rect.setAttribute("stroke-width", n.inChain ? "2.2" : "1.3");
    g.appendChild(rect);

    const title = document.createElementNS(ns, "text");
    title.setAttribute("x", n.x);
    title.setAttribute("y", n.y - 4);
    title.setAttribute("fill", "#f1f5f9");
    title.setAttribute("font-size", "11");
    title.setAttribute("font-weight", "bold");
    title.setAttribute("text-anchor", "middle");
    title.textContent = n.label.length > 24 ? n.label.slice(0, 22) + "…" : n.label;
    g.appendChild(title);

    const sub = document.createElementNS(ns, "text");
    sub.setAttribute("x", n.x);
    sub.setAttribute("y", n.y + 13);
    sub.setAttribute("fill", "#94a3b8");
    sub.setAttribute("font-size", "9.5");
    sub.setAttribute("text-anchor", "middle");
    sub.textContent = n.type.length > 28 ? n.type.slice(0, 26) + "…" : n.type;
    g.appendChild(sub);

    const show = () => showInspector(n, nodeMap);
    g.addEventListener("click", show);
    g.addEventListener("mouseenter", show);
    svg.appendChild(g);
  }});
}}

function showInspector(node, nodeMap) {{
  const box = document.getElementById("node-inspector");
  const outEdges = GRAPH_EDGES.filter(e => e.source === node.id);
  const inEdges = GRAPH_EDGES.filter(e => e.target === node.id);
  const relFindings = FINDINGS.filter(f => f.resource === node.address);
  box.innerHTML = `
    <h3>${{esc(node.label)}}</h3>
    <div class="mono muted">${{esc(node.address)}}</div>
    <p><strong>Type:</strong> <span class="mono">${{esc(node.type)}}</span><br/>
       <strong>Provider:</strong> ${{esc(node.provider.toUpperCase())}}<br/>
       <strong>Location:</strong> <span class="mono">${{esc(node.file)}}</span><br/>
       <strong>Attack Chain Member:</strong> ${{node.inChain ? "YES" : "No"}}</p>
    <p><strong>Findings (${{relFindings.length}}):</strong> ${{relFindings.map(f => esc(f.ruleId)).join(", ") || "None"}}</p>
    <p><strong>Outgoing (${{outEdges.length}}):</strong><br/>${{outEdges.map(e => "&rarr; " + esc(e.label) + " " + esc((nodeMap[e.target] || {{}}).label || e.target)).join("<br/>") || "None"}}</p>
    <p><strong>Incoming (${{inEdges.length}}):</strong><br/>${{inEdges.map(e => "&larr; " + esc(e.label) + " " + esc((nodeMap[e.source] || {{}}).label || e.source)).join("<br/>") || "None"}}</p>
  `;
}}

function renderFindings() {{
  const sev = document.getElementById("filter-severity").value;
  const prov = document.getElementById("filter-provider").value;
  const q = document.getElementById("filter-search").value.trim().toLowerCase();
  const tbody = document.getElementById("findings-body");

  const filtered = FINDINGS.filter(f => {{
    if (sev && f.severity !== sev) return false;
    if (prov && f.provider !== prov) return false;
    if (q) {{
      const hay = (f.ruleId + " " + f.title + " " + f.resource + " " + f.evidence + " " + f.location).toLowerCase();
      if (!hay.includes(q)) return false;
    }}
    return true;
  }});

  tbody.innerHTML = filtered.map((f, idx) => `
    <tr>
      <td><span class="pill pill-${{esc(f.severity)}}">${{esc(f.severity)}}</span></td>
      <td class="mono"><strong>${{esc(f.ruleId)}}</strong><br/><span class="muted">${{esc([...f.owasp, ...f.atlas].join(", "))}}</span></td>
      <td>${{esc(f.provider.toUpperCase())}}</td>
      <td class="mono">${{esc(f.resource)}}<br/><span class="muted">${{esc(f.location)}}</span></td>
      <td>
        <strong>${{esc(f.title)}}</strong>
        <div class="muted" style="margin:4px 0">${{esc(f.evidence)}}</div>
        <details>
          <summary>Remediation &amp; Patch</summary>
          <ul>${{f.steps.map(s => `<li>${{esc(s)}}</li>`).join("")}}</ul>
          ${{f.patch ? `<pre id="patch-${{idx}}">${{esc(f.patch)}}</pre><button class="copy-btn" onclick="copyPatch('patch-${{idx}}', this)">Copy Patch</button>` : ""}}
        </details>
      </td>
    </tr>
  `).join("") || '<tr><td colspan="5" class="muted">No matching findings.</td></tr>';
}}

function copyPatch(id, btn) {{
  const el = document.getElementById(id);
  if (!el) return;
  if (navigator.clipboard && navigator.clipboard.writeText) {{
    navigator.clipboard.writeText(el.textContent);
    const old = btn.textContent;
    btn.textContent = "Copied!";
    setTimeout(() => {{ btn.textContent = old; }}, 1200);
  }}
}}

document.getElementById("filter-severity").addEventListener("change", renderFindings);
document.getElementById("filter-provider").addEventListener("change", renderFindings);
document.getElementById("filter-search").addEventListener("input", renderFindings);
renderGraph();
renderFindings();
</script>
</body>
</html>
"""
