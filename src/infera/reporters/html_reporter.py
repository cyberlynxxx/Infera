"""Self-contained offline 4-tab HTML Dashboard v2.0 (Executive, Graph, Explorer, Compliance)."""

from __future__ import annotations

import html
import json
import math
from typing import Any

from infera import __version__
from infera.compliance.frameworks import evaluate_compliance
from infera.engine.runner import ScanResult
from infera.models.finding import Severity
from infera.rules import build_default_registry


def _build_graph_payload(result: ScanResult) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    graph = result.graph
    br = result.blast_radius
    chain_node_addrs: set[str] = {
        addr for ch in result.attack_chain_findings for addr in ch.chain_nodes
    }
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

    selected_ids = {n.id for n in selected_nodes}
    cols = max(2, math.ceil(math.sqrt(max(1, len(selected_nodes)))))
    x_gap = 240
    y_gap = 120

    nodes_out: list[dict[str, Any]] = []
    for idx, node in enumerate(selected_nodes):
        col = idx % cols
        row = idx // cols
        sev = severity_by_addr.get(node.address)
        role = br.node_roles.get(node.id)
        nodes_out.append(
            {
                "id": node.id,
                "address": node.address,
                "label": node.name,
                "type": node.resource_type,
                "provider": node.provider.value,
                "file": f"{node.location.file_path}:{node.location.start_line}",
                "severity": sev.value if sev else "ok",
                "role": role.value if role else "standard",
                "inChain": node.address in chain_node_addrs,
                "isChokepoint": node.address in chokepoint_addrs,
                "downstream": br.downstream_impact.get(node.id, 0),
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
                    "inChain": (
                        src_node.address in chain_node_addrs
                        and tgt_node.address in chain_node_addrs
                    ),
                }
            )
    return (nodes_out, edges_out)


def render_html_report(result: ScanResult) -> str:
    """Render a 100% offline, single-file 4-tab HTML Dashboard v2.0 (zero CDN links)."""
    active = result.active_findings
    counts = {sev: sum(1 for f in active if f.severity is sev) for sev in Severity}
    br = result.blast_radius
    graph_nodes, graph_edges = _build_graph_payload(result)
    comp_report = evaluate_compliance(result, build_default_registry(), framework="all")

    all_findings_data = [
        {
            "ruleId": f.rule_id,
            "title": f.title,
            "severity": f.severity.value,
            "provider": f.provider.value,
            "resource": f.resource_address,
            "location": f"{f.location.file_path}:{f.location.start_line}",
            "evidence": f.evidence,
            "owasp": f.compliance.owasp_llm,
            "atlas": f.compliance.mitre_atlas,
            "steps": f.remediation.steps,
            "patch": f.remediation.patch_snippet,
            "status": (
                "suppressed" if f.suppressed else ("baselined" if f.baselined else "active")
            ),
        }
        for f in result.findings
    ]
    chokepoints_data = [cp.model_dump(mode="json") for cp in br.chokepoints]
    compliance_data = [fw.model_dump(mode="json") for fw in comp_report.frameworks]

    safe_nodes = json.dumps(graph_nodes).replace("</", "<\\/")
    safe_edges = json.dumps(graph_edges).replace("</", "<\\/")
    safe_findings = json.dumps(all_findings_data).replace("</", "<\\/")
    safe_chokepoints = json.dumps(chokepoints_data).replace("</", "<\\/")
    safe_compliance = json.dumps(compliance_data).replace("</", "<\\/")

    target_esc = html.escape(result.target_path)
    providers = sorted({f.provider.value for f in result.findings})
    provider_opts = "".join(
        f'<option value="{html.escape(p)}">{html.escape(p.upper())}</option>'
        for p in providers
    )
    cols = max(2, math.ceil(math.sqrt(max(1, len(graph_nodes)))))
    rows = max(1, math.ceil(len(graph_nodes) / cols))
    svg_w = max(920, 140 + cols * 240)
    svg_h = max(380, 110 + rows * 120)
    gauge_dash = round((br.score / 100.0) * 283, 1)
    gauge_color = (
        "#ef4444" if br.score >= 80 else ("#f97316" if br.score >= 60 else ("#eab308" if br.score >= 40 else "#22c55e"))
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Infera v{html.escape(__version__)} Security Dashboard — {target_esc}</title>
<style>
  :root {{
    --bg: #080d16; --panel: #111827; --panel-alt: #182235; --border: #26354f;
    --text: #e8eef7; --muted: #93a4bd; --critical: #ef4444; --high: #f97316;
    --medium: #eab308; --low: #38bdf8; --ok: #22c55e; --accent: #6366f1; --jewel: #a855f7;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; }}
  header {{ background: linear-gradient(135deg, #0f172a, #1e1b4b); border-bottom: 1px solid var(--border); padding: 20px 30px; display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 12px; }}
  header h1 {{ margin: 0; font-size: 22px; }}
  header .meta {{ color: var(--muted); font-size: 12.5px; margin-top: 3px; }}
  nav.tabs {{ display: flex; gap: 6px; padding: 12px 30px 0; background: #0c1322; border-bottom: 1px solid var(--border); flex-wrap: wrap; }}
  nav.tabs button {{ background: transparent; color: var(--muted); border: 1px solid transparent; border-bottom: none; padding: 9px 16px; border-radius: 8px 8px 0 0; cursor: pointer; font-size: 13px; font-weight: 600; }}
  nav.tabs button.active {{ background: var(--bg); color: var(--text); border-color: var(--border); }}
  main {{ max-width: 1400px; margin: 0 auto; padding: 22px 28px 48px; }}
  .tab-panel {{ display: none; }}
  .tab-panel.active {{ display: block; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(165px, 1fr)); gap: 14px; margin-bottom: 20px; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 18px 20px; margin-bottom: 20px; }}
  .card h2 {{ margin: 0 0 12px; font-size: 16px; }}
  .kpi .label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.7px; color: var(--muted); }}
  .kpi .value {{ font-size: 28px; font-weight: 700; margin-top: 4px; }}
  .exec-top {{ display: grid; grid-template-columns: 260px 1fr; gap: 20px; align-items: center; margin-bottom: 20px; }}
  @media (max-width: 900px) {{ .exec-top {{ grid-template-columns: 1fr; }} }}
  .gauge-box {{ text-align: center; }}
  .cp-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; }}
  .cp-card {{ background: var(--panel-alt); border: 1px solid var(--border); border-left: 4px solid #f59e0b; border-radius: 8px; padding: 12px 14px; font-size: 13px; }}
  .graph-layout {{ display: grid; grid-template-columns: 1fr 310px; gap: 16px; }}
  @media (max-width: 960px) {{ .graph-layout {{ grid-template-columns: 1fr; }} }}
  .svg-wrap {{ background: #060a11; border: 1px solid var(--border); border-radius: 8px; overflow: auto; max-height: 540px; }}
  .inspector {{ background: var(--panel-alt); border: 1px solid var(--border); border-radius: 8px; padding: 14px; font-size: 13px; }}
  .legend {{ display: flex; gap: 14px; flex-wrap: wrap; font-size: 12px; color: var(--muted); margin-bottom: 10px; }}
  .dot {{ display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 5px; vertical-align: middle; }}
  .filters {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }}
  select, input[type="text"] {{ background: var(--panel-alt); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 10px; font-size: 13px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.6px; }}
  .pill {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; text-transform: uppercase; }}
  .pill-critical {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
  .pill-high {{ background: rgba(249,115,22,0.2); color: #fdba74; }}
  .pill-medium {{ background: rgba(234,179,8,0.2); color: #fde047; }}
  .pill-low {{ background: rgba(56,189,248,0.2); color: #7dd3fc; }}
  .pill-pass {{ background: rgba(34,197,94,0.2); color: #86efac; }}
  .pill-fail {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }}
  .muted {{ color: var(--muted); }}
  pre {{ background: #060a11; border: 1px solid var(--border); border-radius: 6px; padding: 10px; overflow-x: auto; font-size: 12px; margin: 8px 0; }}
  button.copy-btn {{ background: var(--accent); color: #fff; border: none; border-radius: 5px; padding: 4px 10px; font-size: 11px; cursor: pointer; }}
  .bar-bg {{ background: #1e293b; border-radius: 999px; height: 8px; overflow: hidden; margin-top: 6px; }}
  .bar-fill {{ height: 100%; border-radius: 999px; }}
  .node-group {{ cursor: pointer; }}
  .chokepoint-ring {{ stroke-dasharray: 6 3; }}
</style>
</head>
<body>
<header>
  <div>
    <h1>Infera Offline Cloud &amp; AI Security Platform</h1>
    <div class="meta">Target: <span class="mono">{target_esc}</span> &middot; v{html.escape(__version__)} &middot; Files: {result.scanned_files} &middot; Resources: {result.resource_count} &middot; Edges: {result.edge_count} &middot; Rules: {result.rule_count} &middot; {result.elapsed_ms} ms</div>
  </div>
  <div class="mono" style="font-size:12px;color:#a5b4fc;">100% Offline &middot; Zero CDN</div>
</header>

<nav class="tabs">
  <button class="active" onclick="switchTab('exec', this)">Executive Overview</button>
  <button onclick="switchTab('graph', this)">Interactive Attack Graph</button>
  <button onclick="switchTab('findings', this)">Findings &amp; Auto-Fix</button>
  <button onclick="switchTab('compliance', this)">Compliance Matrix</button>
</nav>

<main>
  <section id="tab-exec" class="tab-panel active">
    <div class="exec-top">
      <div class="card gauge-box">
        <div class="muted" style="font-size:11px;text-transform:uppercase;letter-spacing:0.7px;">Blast Radius Score</div>
        <svg width="160" height="110" viewBox="0 0 120 90">
          <path d="M 15 75 A 45 45 0 1 1 105 75" fill="none" stroke="#1e293b" stroke-width="12" stroke-linecap="round" />
          <path d="M 15 75 A 45 45 0 1 1 105 75" fill="none" stroke="{gauge_color}" stroke-width="12" stroke-linecap="round" stroke-dasharray="{gauge_dash} 283" />
          <text x="60" y="64" text-anchor="middle" fill="#f1f5f9" font-size="22" font-weight="bold">{br.score}</text>
          <text x="60" y="80" text-anchor="middle" fill="#94a3b8" font-size="10">GRADE {html.escape(br.grade)}</text>
        </svg>
        <div class="muted" style="font-size:12px;">Entry: {br.entry_point_count} &middot; Pivots: {br.pivot_count} &middot; Jewels: {br.crown_jewel_count}</div>
      </div>
      <div class="kpi-grid" style="margin:0;">
        <div class="card kpi" style="margin:0;"><div class="label">Critical</div><div class="value" style="color:var(--critical)">{counts[Severity.CRITICAL]}</div></div>
        <div class="card kpi" style="margin:0;"><div class="label">High</div><div class="value" style="color:var(--high)">{counts[Severity.HIGH]}</div></div>
        <div class="card kpi" style="margin:0;"><div class="label">Medium</div><div class="value" style="color:var(--medium)">{counts[Severity.MEDIUM]}</div></div>
        <div class="card kpi" style="margin:0;"><div class="label">Low</div><div class="value" style="color:var(--low)">{counts[Severity.LOW]}</div></div>
        <div class="card kpi" style="margin:0;"><div class="label">Attack Chains</div><div class="value" style="color:#fb7185">{br.total_chains}</div></div>
        <div class="card kpi" style="margin:0;"><div class="label">Active / Baselined</div><div class="value">{len(active)} <span class="muted" style="font-size:16px">/ {len(result.baselined_findings)}</span></div></div>
      </div>
    </div>

    <div class="card">
      <h2>Top Chokepoints — Remediation ROI</h2>
      <div class="cp-grid" id="chokepoint-cards"></div>
    </div>
  </section>

  <section id="tab-graph" class="tab-panel">
    <div class="card">
      <h2>Interactive Multi-Domain Attack Graph</h2>
      <div class="legend">
        <span><i class="dot" style="background:#ef4444"></i>Entry Point</span>
        <span><i class="dot" style="background:#f59e0b"></i>Pivot / Chokepoint (dashed)</span>
        <span><i class="dot" style="background:#a855f7"></i>Crown Jewel</span>
        <span><i class="dot" style="background:#64748b"></i>Standard Node</span>
      </div>
      <div class="graph-layout">
        <div class="svg-wrap">
          <svg id="attack-graph" width="{svg_w}" height="{svg_h}" viewBox="0 0 {svg_w} {svg_h}" xmlns="http://www.w3.org/2000/svg">
            <defs>
              <marker id="arrow" markerWidth="10" markerHeight="10" refX="8" refY="3" orient="auto"><path d="M0,0 L0,6 L9,3 z" fill="#64748b"/></marker>
              <marker id="arrow-chain" markerWidth="10" markerHeight="10" refX="8" refY="3" orient="auto"><path d="M0,0 L0,6 L9,3 z" fill="#ef4444"/></marker>
            </defs>
          </svg>
        </div>
        <div class="inspector" id="node-inspector">
          <h3 style="margin-top:0">Node Inspector</h3>
          <p class="muted">Click or hover a node to inspect its role, downstream crown-jewel impact, and connected attack chains.</p>
        </div>
      </div>
    </div>
  </section>

  <section id="tab-findings" class="tab-panel">
    <div class="card">
      <h2>Findings &amp; Auto-Fix Explorer</h2>
      <div class="filters">
        <select id="f-sev"><option value="">All Severities</option><option value="critical">CRITICAL</option><option value="high">HIGH</option><option value="medium">MEDIUM</option><option value="low">LOW</option></select>
        <select id="f-prov"><option value="">All Providers</option>{provider_opts}</select>
        <select id="f-status"><option value="active">Active</option><option value="">All Statuses</option><option value="baselined">Baselined</option><option value="suppressed">Suppressed</option></select>
        <input type="text" id="f-q" placeholder="Search rule, resource, OWASP, ATLAS..." style="min-width:260px" />
      </div>
      <table>
        <thead><tr><th>Severity</th><th>Rule</th><th>Provider</th><th>Resource &amp; Location</th><th>Details &amp; Patch</th></tr></thead>
        <tbody id="findings-body"></tbody>
      </table>
    </div>
  </section>

  <section id="tab-compliance" class="tab-panel">
    <div class="card">
      <h2>5-Framework AI Compliance Matrix</h2>
      <div id="compliance-container"></div>
    </div>
  </section>
</main>

<script>
const GRAPH_NODES = {safe_nodes};
const GRAPH_EDGES = {safe_edges};
const FINDINGS = {safe_findings};
const CHOKEPOINTS = {safe_chokepoints};
const COMPLIANCE = {safe_compliance};

const ROLE_COLOR = {{ entry_point: "#ef4444", pivot: "#f59e0b", crown_jewel: "#a855f7", standard: "#64748b" }};
function esc(s) {{ return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;"); }}

function switchTab(name, btn) {{
  document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));
  document.querySelectorAll("nav.tabs button").forEach(b => b.classList.remove("active"));
  document.getElementById("tab-" + name).classList.add("active");
  btn.classList.add("active");
}}

function renderChokepoints() {{
  const el = document.getElementById("chokepoint-cards");
  if (!CHOKEPOINTS.length) {{
    el.innerHTML = '<div class="muted">No multi-hop attack chain chokepoints detected.</div>';
    return;
  }}
  el.innerHTML = CHOKEPOINTS.map((cp, i) => `
    <div class="cp-card">
      <div style="font-weight:700;margin-bottom:4px;">#${{i + 1}} <span class="mono">${{esc(cp.node_address)}}</span></div>
      <div class="muted" style="font-size:12px;">Role: ${{esc(cp.node_role)}} &middot; Downstream jewels: ${{cp.downstream_crown_jewels}}</div>
      <div style="margin-top:6px;">${{esc(cp.summary)}}</div>
    </div>
  `).join("");
}}

function renderGraph() {{
  const svg = document.getElementById("attack-graph");
  const ns = "http://www.w3.org/2000/svg";
  const nodeMap = Object.create(null);
  GRAPH_NODES.forEach(n => nodeMap[n.id] = n);

  GRAPH_EDGES.forEach(edge => {{
    const s = nodeMap[edge.source], t = nodeMap[edge.target];
    if (!s || !t) return;
    const line = document.createElementNS(ns, "line");
    line.setAttribute("x1", s.x); line.setAttribute("y1", s.y);
    line.setAttribute("x2", t.x); line.setAttribute("y2", t.y);
    line.setAttribute("stroke", edge.inChain ? "#ef4444" : "#475569");
    line.setAttribute("stroke-width", edge.inChain ? "2.4" : "1.3");
    line.setAttribute("marker-end", edge.inChain ? "url(#arrow-chain)" : "url(#arrow)");
    svg.appendChild(line);
    const lbl = document.createElementNS(ns, "text");
    lbl.setAttribute("x", (s.x + t.x) / 2); lbl.setAttribute("y", (s.y + t.y) / 2 - 4);
    lbl.setAttribute("fill", edge.inChain ? "#fca5a5" : "#94a3b8");
    lbl.setAttribute("font-size", "9.5"); lbl.setAttribute("text-anchor", "middle");
    lbl.textContent = edge.label;
    svg.appendChild(lbl);
  }});

  GRAPH_NODES.forEach(n => {{
    const g = document.createElementNS(ns, "g");
    g.setAttribute("class", "node-group");
    const rect = document.createElementNS(ns, "rect");
    rect.setAttribute("x", n.x - 95); rect.setAttribute("y", n.y - 26);
    rect.setAttribute("width", 190); rect.setAttribute("height", 52); rect.setAttribute("rx", 8);
    rect.setAttribute("fill", n.inChain ? "#2a121b" : "#151d2e");
    rect.setAttribute("stroke", n.isChokepoint ? "#f59e0b" : (ROLE_COLOR[n.role] || "#64748b"));
    rect.setAttribute("stroke-width", n.isChokepoint ? "2.8" : (n.inChain ? "2.1" : "1.3"));
    if (n.isChokepoint) rect.setAttribute("class", "chokepoint-ring");
    g.appendChild(rect);
    const t1 = document.createElementNS(ns, "text");
    t1.setAttribute("x", n.x); t1.setAttribute("y", n.y - 4);
    t1.setAttribute("fill", "#f1f5f9"); t1.setAttribute("font-size", "11"); t1.setAttribute("font-weight", "bold"); t1.setAttribute("text-anchor", "middle");
    t1.textContent = n.label.length > 24 ? n.label.slice(0, 22) + "…" : n.label;
    g.appendChild(t1);
    const t2 = document.createElementNS(ns, "text");
    t2.setAttribute("x", n.x); t2.setAttribute("y", n.y + 13);
    t2.setAttribute("fill", "#94a3b8"); t2.setAttribute("font-size", "9.5"); t2.setAttribute("text-anchor", "middle");
    t2.textContent = n.role.replace("_", " ").toUpperCase() + (n.isChokepoint ? " * CHOKEPOINT" : "");
    g.appendChild(t2);
    const show = () => {{
      const rel = FINDINGS.filter(f => f.resource === n.address && f.status === "active");
      document.getElementById("node-inspector").innerHTML = `
        <h3 style="margin-top:0">${{esc(n.label)}}</h3>
        <div class="mono muted">${{esc(n.address)}}</div>
        <p><strong>Role:</strong> ${{esc(n.role)}}<br/>
           <strong>Chokepoint:</strong> ${{n.isChokepoint ? "YES" : "No"}}<br/>
           <strong>Downstream Crown Jewels:</strong> ${{n.downstream}}<br/>
           <strong>Location:</strong> <span class="mono">${{esc(n.file)}}</span></p>
        <p><strong>Active Findings (${{rel.length}}):</strong> ${{rel.map(f => esc(f.ruleId)).join(", ") || "None"}}</p>`;
    }};
    g.addEventListener("click", show); g.addEventListener("mouseenter", show);
    svg.appendChild(g);
  }});
}}

function renderFindings() {{
  const sev = document.getElementById("f-sev").value;
  const prov = document.getElementById("f-prov").value;
  const st = document.getElementById("f-status").value;
  const q = document.getElementById("f-q").value.trim().toLowerCase();
  const tbody = document.getElementById("findings-body");
  const rows = FINDINGS.filter(f => {{
    if (sev && f.severity !== sev) return false;
    if (prov && f.provider !== prov) return false;
    if (st && f.status !== st) return false;
    if (q && !(f.ruleId + " " + f.title + " " + f.resource + " " + f.evidence + " " + f.owasp.join(" ") + " " + f.atlas.join(" ")).toLowerCase().includes(q)) return false;
    return true;
  }});
  tbody.innerHTML = rows.map((f, i) => `
    <tr>
      <td><span class="pill pill-${{esc(f.severity)}}">${{esc(f.severity)}}</span></td>
      <td class="mono"><strong>${{esc(f.ruleId)}}</strong><br/><span class="muted">${{esc([...f.owasp, ...f.atlas].join(", "))}}</span></td>
      <td>${{esc(f.provider.toUpperCase())}}<br/><span class="muted" style="font-size:11px">${{esc(f.status)}}</span></td>
      <td class="mono">${{esc(f.resource)}}<br/><span class="muted">${{esc(f.location)}}</span></td>
      <td><strong>${{esc(f.title)}}</strong><div class="muted" style="margin:3px 0">${{esc(f.evidence)}}</div>
        <details><summary>Remediation &amp; Patch</summary>
          <ul>${{f.steps.map(s => `<li>${{esc(s)}}</li>`).join("")}}</ul>
          ${{f.patch ? `<pre id="p-${{i}}">${{esc(f.patch)}}</pre><button class="copy-btn" onclick="copyText('p-${{i}}', this)">Copy Patch</button>` : ""}}
        </details>
      </td>
    </tr>`).join("") || '<tr><td colspan="5" class="muted">No matching findings.</td></tr>';
}}

function renderCompliance() {{
  const el = document.getElementById("compliance-container");
  el.innerHTML = COMPLIANCE.map(fw => {{
    const pctColor = fw.pass_percentage >= 80 ? "#22c55e" : (fw.pass_percentage >= 50 ? "#eab308" : "#ef4444");
    const ctrlRows = fw.controls.map(c => `
      <tr>
        <td class="mono">${{esc(c.control_id)}}</td>
        <td><span class="pill pill-${{c.status === 'PASS' ? 'pass' : 'fail'}}">${{esc(c.status)}}</span></td>
        <td class="mono">${{esc(c.failing_rules.join(", ") || "—")}}</td>
        <td class="mono muted">${{esc(c.failing_locations.slice(0, 4).join(", ") || "—")}}</td>
      </tr>`).join("");
    return `<div style="margin-bottom:24px;">
      <div style="display:flex;justify-content:space-between;align-items:center;">
        <h3 style="margin:0">${{esc(fw.framework_name)}}</h3>
        <span class="mono" style="color:${{pctColor}};font-weight:700">${{fw.passed_controls}}/${{fw.total_controls}} (${{fw.pass_percentage.toFixed(1)}}%)</span>
      </div>
      <div class="bar-bg"><div class="bar-fill" style="width:${{fw.pass_percentage}}%;background:${{pctColor}}"></div></div>
      <table style="margin-top:8px"><thead><tr><th>Control</th><th>Status</th><th>Failing Rules</th><th>Sample Locations</th></tr></thead><tbody>${{ctrlRows}}</tbody></table>
    </div>`;
  }}).join("");
}}

function copyText(id, btn) {{
  const el = document.getElementById(id);
  if (!el || !navigator.clipboard) return;
  navigator.clipboard.writeText(el.textContent);
  btn.textContent = "Copied!";
  setTimeout(() => btn.textContent = "Copy Patch", 1200);
}}

["f-sev","f-prov","f-status"].forEach(id => document.getElementById(id).addEventListener("change", renderFindings));
document.getElementById("f-q").addEventListener("input", renderFindings);
renderChokepoints(); renderGraph(); renderFindings(); renderCompliance();
</script>
</body>
</html>
"""
