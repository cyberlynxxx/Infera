<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/hero-light.svg">
    <img alt="infera: offline graph-based security engine for Cloud and AI infrastructure" src="docs/hero-light.svg" width="100%">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/cyberlynxxx/infera/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/cyberlynxxx/infera/ci.yml?branch=main&style=flat-square&label=CI"></a>
  <a href="https://www.python.org/"><img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-3776AB?style=flat-square"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-22863A?style=flat-square"></a>
  <img alt="SARIF 2.1.0" src="https://img.shields.io/badge/SARIF-2.1.0-0969DA?style=flat-square">
  <img alt="Offline, zero credentials" src="https://img.shields.io/badge/offline-zero%20credentials-18181B?style=flat-square">
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#why-infera">Why Infera</a> &middot;
  <a href="#optimizer">Optimizer</a> &middot;
  <a href="#architecture">Architecture</a> &middot;
  <a href="#python-sdk">SDK</a> &middot;
  <a href="#rule-catalog">Rules</a> &middot;
  <a href="#ci-integration">CI</a>
</p>

## Why Infera

Single-file IaC scanners report each misconfiguration on its own. A public SageMaker notebook, a wildcard IAM role and an unencrypted RAG bucket become three unrelated tickets. Together they are one path to your training data.

Infera parses Terraform, Pulumi, CloudFormation, Helm, Kustomize overlays, Kubernetes, Compose, Dockerfiles, Python, TypeScript/JavaScript, system prompts, agent configs, model artifacts, GitHub Actions, GitLab CI and Bitbucket Pipelines into one dependency graph. It traces intra/interprocedural and cross-file taint flows, scans high-entropy credentials, evaluates NetworkPolicy and firewall reachability, and finds multi-hop paths across notebooks, OIDC workflows, IAM roles, vector stores and agent runtimes. An exact minimum hitting-set solver then ranks the minimal set of fixes that removes the most paths.

It runs fully offline. No cloud credentials, no network calls, no `terraform` or `helm` binary. The same input gives the same output.

<p align="center">
  <img alt="infera scan examples/ terminal output" src="docs/demo.svg" width="100%">
</p>

On the bundled `examples/` directory (60 files, 126 resources, 95 edges) a scan reports 253 active findings, 51 attack-chain instances covering all 30 chain types, and a Blast Radius score of 100/100. With `--cache` enabled, `infera bench examples/ --runs 3` reports a 2.49x warm-cache speedup under `tracemalloc` (7,017 ms cold to 2,818 ms p50 warm, 11.98 MiB peak memory).

| Capability | Single-file regex IaC scanners | Infera v5.5.1 |
| :--- | :--- | :--- |
| Parsing | Regex / single-file YAML & HCL | Structured HCL2, CFN, Helm, Kustomize, K8s, AST, TS/JS |
| Multi-hop paths | None | 30 cross-domain attack chains (`INF-CHN-001`..`030`) |
| Prioritization | Raw alert count | Brandes centrality, dominators, exact minimum hitting-set |
| Taint analysis | None | Intra/interprocedural Python + cross-file Python/TS taint |
| Offline & credentials | Often requires cloud/API access | 100% offline, zero cloud credentials, zero CDN assets |
| Remediation & CI | Text advice | Rollback auto-fix, `--git-patch`, `infera gate` attestation, CycloneDX 1.6 AI-BOM + VEX |

## Quickstart

Install from GitHub. A PyPI release (`infera-sec`) is planned once the rule set has been hardened against more real repositories.

```bash
pip install git+https://github.com/cyberlynxxx/infera.git
```

Requires Python 3.11 or newer.

```bash
infera scan . --cache --workers 4                       # incremental SHA-256 cache + parallel parse
infera scan . --format html --output report.html       # Cmd+K offline dashboard with minimap & syntax viewer
infera bench . --runs 5                                # cold vs warm-cache latency & peak memory
infera simulate . --optimal 3                          # exact optimal 3-fix bundle & Risk Reduction Curve
infera test-rules examples/custom_rules                # run TP/TN tests on custom YAML rules
infera query . "entry -> * -> crown_jewel" --format mermaid
infera gate . --max-blast-radius 50 --attestation gate-att.json
infera compliance . --framework all                    # OWASP LLM, ATLAS, NIST AI RMF, EU AI Act, ISO 42001
infera fix . --dry-run                                 # unified diffs (--git-patch for git apply)
infera baseline create . --output .infera-baseline.json
infera bom . --with-vex --output ai-bom-vex.json       # CycloneDX 1.6 AI-BOM + VEX
infera scan . --format pr-comment                      # PR review summary
infera scan . --scan-git-history 20                    # optional read-only git secret scan
infera watch .                                         # live incremental rescan on file changes
infera diff-scans old.json new.json                    # Blast Radius and finding deltas
infera trend . --commits 5                             # risk trend across git history
infera doctor                                          # verify offline runtime, rules, parsers and LSP/UI
infera ui .                                            # local workbench on 127.0.0.1:8420
```

`infera rules` lists every rule. `infera rules --list-packs` lists the policy packs.

## Optimizer

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/chokepoint-curve-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/chokepoint-curve-light.svg">
    <img alt="infera exact minimum hitting-set risk reduction curve" src="docs/chokepoint-curve-light.svg" width="100%">
  </picture>
</p>

When chains overlap, fixing nodes strictly by raw alert count wastes effort. `infera` runs Brandes directed betweenness centrality, fixed-point dominator sets from a virtual super-entry, and a greedy warm-started branch-and-bound minimum hitting-set solver (`k = 1..5`). On `examples/`, the optimal 3-fix bundle (`aws_iam_role.c2c_esc_role`, `kustomize_overlay.prod`, `Deployment/ai-prod/public-rag-gateway`) cuts attack chains from 51 to 38 (13 broken), resolves 21 findings, and protects 2 crown jewels.

## Dashboard

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/graph-preview-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/graph-preview-light.svg">
    <img alt="infera HTML dashboard: Blast Radius gauge, top chokepoints and attack graph" src="docs/graph-preview-light.svg" width="100%">
  </picture>
</p>

- `--format html` writes one self-contained file. No scripts, stylesheets or fonts are loaded from the network, so it opens on an air-gapped machine.
- Press `Cmd+K` / `Ctrl+K` to fuzzy-search nodes, rules, attack chains, and instant actions (`Simulate Optimal Top-3`, `Copy Mermaid`, `Export CycloneDX AI-BOM`, theme toggle).
- The Attack Graph supports `0.25x` to `12.0x` cursor-centered zoom, Swimlane / Focused Chain / Hierarchical Tree layouts, inline search, and a live bottom-right minimap. Findings render zero-CDN syntax-highlighted source frames, confidence badges, cross-file taint traces, and side-by-side diffs.

## Architecture

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/architecture-light.svg">
    <img alt="infera pipeline: inputs, parsers, graph and risk engine, outputs" src="docs/architecture-light.svg" width="100%">
  </picture>
</p>

Every parser emits normalized `ResourceNode` objects with the exact file and line. Rules run on those nodes. Attack-chain rules run on the graph built from them.

| Ecosystem | What is parsed |
| :--- | :--- |
| Terraform | `.tf`, `tfplan.json`, `variables.tf`, locals, `*.tfvars`, `--var-file`, local `module` blocks with cycle detection, `backend` blocks, `*.tfstate` |
| Pulumi | `Pulumi.yaml` Python and TypeScript AI, IAM, S3, Vertex and Azure resources |
| CloudFormation / SAM | YAML and JSON, `Parameters` defaults, `!Ref`, `!GetAtt`, `!Sub`, `!Join`, `!FindInMap` |
| Helm | `Chart.yaml`, `values.yaml` (plus `--values`), `templates/*.yaml`, rendered offline |
| Kustomize | `kustomization.yaml`, recursive bases, strategic merge & JSON6902 patches, `images`, `secretGenerator` |
| Kubernetes | Multi-document YAML: workloads, Services, Ingress, NetworkPolicy, Roles, ClusterRoles and bindings |
| Docker Compose | Services, ports, environment, `depends_on`, links, MLflow/MinIO/ClearML/W&B experiment stores |
| Dockerfile | Multi-stage `FROM`, `USER`, `ENV`, `ARG`, `RUN`, `COPY`, `EXPOSE`, `CMD`, `HEALTHCHECK` |
| Python | Stdlib `ast`: AI SDK imports, model loaders, agent tools, intra/interprocedural + cross-file taint tracking (SSRF, SQLi, command/path), PII ingestion pipelines, hardcoded keys |
| TypeScript / JS | `.ts`, `.tsx`, `.js`, `.mjs`: OpenAI/Anthropic/Vercel AI/MCP SDKs, browser key leaks, `child_process` exec, `eval`, unauth SSE/HTTP MCP, DOM/SQL sinks, cross-file exports |
| Prompts & agents | `prompts/*.md`, `*.prompt.yaml`, `crew.yaml`, `langgraph.json`, `autogen*.json`: unframed variables, unbounded loops, auto-approved destructive tools, leaks |
| Secrets | Shannon-entropy + provider-prefix scanner (`sk-`, `sk-proj-`, `sk-ant-`, `pcsk_`, `hf_`, `AIza`, `AKIA`, `ghp_`, `glpat-`, `xoxb-`, PEM) + optional `--scan-git-history N` |
| Model artifacts | `tokenizer_config.json`, `.jinja` chat templates (SSTI), `requirements*.txt`, `pyproject.toml`, `package.json`, legacy `.pt`/`.pth`/`.pkl`/`.ckpt` weights |
| CI/CD | GitHub Actions (triggers, permissions, SHA pinning, OIDC), `.gitlab-ci.yml`, `bitbucket-pipelines.yml` |
| Agentic / MCP | `mcp.json`, `claude_desktop_config.json`, `litellm_config.yaml`, `dify*.yaml`, `open-webui*.yaml`, `agents.yaml` |
| IAM policy JSON | AWS, GCP and Azure policy documents |

## Capabilities

### Attack chains and chokepoints

Findings are nodes in a graph. Infera links a resource to the IAM role, service account, image or workflow it uses, then walks from entry points to crown jewels. Each chain gets a rule ID. Each node gets a role (entry point, pivot, crown jewel) and a downstream-impact count.

The Chokepoint table counts, per node, how many distinct chains pass through it. Fixing the top row removes 7 of 51 chains on `examples/`.

```text
+--------------------------------------------------------------------------------------------------------+
| Infera Offline Cloud & AI Security Platform                                                            |
| Files: 60 | Resources: 126 | Edges: 95 | Rules: 130 | Elapsed: 1781 ms                                 |
| Blast Radius Score: 100/100 (Grade F) | Entry Points: 28 | Pivots: 47 | Crown Jewels: 31               |
| Active: 253 (CRITICAL: 123, HIGH: 94, MEDIUM: 36, LOW: 0)                                              |
| Suppressed: 0 | Baselined: 0 | Attack chains: 51                                                       |
+--------------------------------------------------------------------------------------------------------+
                                  Top Chokepoints (Remediation ROI)
+---------------------------------------------------------------------------------------------------+
| Rank  | Chokepoint Node                         | Role         | Chains Broken  | Path Reduction  |
|-------+-----------------------------------------+--------------+----------------+-----------------|
| #1    | aws_iam_role.c2c_esc_role               | pivot        | 7/51           | 14%             |
| #2    | Deployment/ai-kustomize/prod-vllm-serve | pivot        | 3/51           | 6%              |
| #3    | Deployment/ai-prod/public-rag-gateway   | pivot        | 3/51           | 6%              |
| #4    | Deployment/helm-rag/helm-rag-stack-vllm | pivot        | 3/51           | 6%              |
| #5    | Deployment/mlops/ray-serve-llm          | pivot        | 3/51           | 6%              |
+---------------------------------------------------------------------------------------------------+
                Optimal Remediation Plan (Exact Hitting-Set)
+---------------------------------------------------------------------------+
| Step   | Fix Node            | Score       | Chains Left  | Jewels Saved  |
|--------+---------------------+-------------+--------------+---------------|
| #1     | c2c_esc_role        | 100/100 (F) | 44           | 0             |
| #2     | prod                | 100/100 (F) | 41           | 0             |
| #3     | public-rag-gateway  | 100/100 (F) | 38           | 2             |
| #4     | helm-rag-stack-vllm | 100/100 (F) | 35           | 3             |
| #5     | rag-workbench       | 100/100 (F) | 32           | 5             |
+---------------------------------------------------------------------------+
```

`--narrative` adds a phased MITRE ATLAS kill-chain narrative for every chain, with read-only checks a blue team can run to confirm the path exists in production.

### What-if simulation

`infera simulate` clones the graph in memory, removes the nodes or rules you name, and recomputes the score. Nothing on disk changes.

```bash
infera simulate examples/ --top 2                      # top 2 chokepoints
infera simulate examples/ --fix aws_iam_role.c2c_esc_role --fix INF-K8S-001
infera simulate examples/ --top 2 --format json
```

On `examples/`, fixing the optimal top three nodes takes the chain count from 51 to 38, active findings from 253 to 232, and protects 2 crown jewels. The score stays at 100 because the bundled examples are deliberately saturated.

### Compliance mapping and safe auto-fix

Every rule maps to OWASP Top 10 for LLM Applications (2025), MITRE ATLAS, NIST AI RMF 1.0, the EU AI Act and ISO/IEC 42001. `infera compliance` reports PASS or FAIL per control and links each failure to rule IDs and file locations.

```bash
infera compliance . --framework nist --format markdown --output nist.md
```

`infera fix` is a dry run unless you pass `--apply`. It edits one attribute at a time, re-parses the file with the matching parser, and restores the original if parsing fails. It then rescans and prints before and after counts.

```bash
infera fix . --rule INF-AWS-001            # preview
infera fix . --rule INF-AWS-001 --git-patch > fix.patch
infera fix . --rule INF-AWS-001 --apply    # write, verify, roll back on failure
```

Fixable rules: `INF-AWS-001`, `INF-AWS-002`, `INF-AZR-001`, `INF-AZR-002`, `INF-AZR-005`, `INF-GCP-001`, `INF-GCP-004`, `INF-K8S-001`, `INF-K8S-002`, `INF-MLO-002`, `INF-STF-002`, `INF-VDB-001`.

### Code to cloud

The Python AST parser and the Dockerfile parser feed the same graph as your IaC. An agent file with a raw shell tool, packaged in a root Dockerfile, deployed to a pod whose service account can read secrets is one chain (`INF-CHN-011`).

### Multi-repo scanning

Pass several paths. Each path becomes a repo root, or put a `.infera-repo` marker file in a directory to make it one inside a monorepo. When one repo references a service, bucket or role that another repo defines, the link becomes a graph edge.

```bash
infera scan examples/multirepo_demo/repo_app examples/multirepo_demo/repo_infra
```

`infera scan`, `compliance`, `bom`, `simulate` and `ui` all accept multiple paths.

### AI-BOM and CycloneDX VEX

`infera bom` writes a CycloneDX 1.6 bill of materials: models (Bedrock, Vertex, Azure, Hugging Face, vLLM, Ollama, Python and TS/JS model IDs), AI libraries from `pyproject.toml`, `requirements*.txt`, `package.json` and imports, MCP servers, gateways, vector databases and AI data stores. Each component carries its finding count and highest severity. On `examples/` it lists 73 components. Formats: `cyclonedx` (default), `terminal`, `markdown`.

Pass `--with-vex` on `infera bom` or use `infera scan . --format vex` to emit CycloneDX 1.6 VEX `vulnerabilities` with reachability states (`exploitable` on attack chains or entry points, `in_triage` when isolated, `not_affected` when suppressed, baselined, or mitigated by default-deny ingress `NetworkPolicy`).

### Python taint analysis, network reachability and model supply chain

- **Taint tracking:** follows web inputs, MCP/agent tool arguments and LLM outputs through assignments, f-strings and single-file helper calls into SSRF, SQLi and command/path sinks. Recognizes `shlex.quote`, `ast.literal_eval`, allowlist checks and parameterized SQL. Findings include full `taint_trace` steps in JSON, terminal and HTML drawers.
- **Network reachability:** checks Kubernetes namespaces for default-deny ingress/egress `NetworkPolicy` (creating lateral movement edges when absent), flags `0.0.0.0/0` AI/Vector/DB ports on cloud firewalls, IMDSv1 compute instances (`http_tokens != "required"`), and publicly accessible RAG databases.
- **Model supply chain:** inspects `tokenizer_config.json` and `.jinja` chat templates for Jinja2 SSTI constructs, flags floating AI/MCP dependency versions, and flags legacy pickle weights (`.pt`, `.pth`, `.pkl`, `.bin`, `.ckpt`) used without `.safetensors`.

### Policy packs

`--pack` restricts a scan to a named subset. Repeat it or pass a comma-separated list.

| Pack | Rules | Focus |
| :--- | ---: | :--- |
| `eu-ai-act-high-risk` | 62 | EU AI Act Art. 10/12/15 controls: data governance, logging, encryption, guardrails, and supply-chain integrity. |
| `zero-trust-agentic` | 66 | Agentic AI, MCP servers, AI gateways, Python agent AST tools, IAM/RBAC escalation, and CI/CD OIDC chains. |
| `finops-gpu` | 12 | GPU autoscaling bounds, rate/budget limits, idle auto-shutdown, job timeouts, and Denial-of-Wallet chains. |

```bash
infera scan . --pack zero-trust-agentic
```

### Graph query CLI and diagram export

Query the offline infrastructure graph directly with `infera query`, or export Mermaid `flowchart LR` and Graphviz DOT diagrams from both `scan` and `query`. The Attack Graph toolbar in `--format html` and `infera ui` also includes a one-click Copy Mermaid button.

```bash
infera query . "entry -> * -> crown_jewel" --format mermaid
infera query . 'role == "chokepoint"' --format terminal
infera scan . --format dot --output graph.dot
```

### Policy gate and offline attestation

`infera gate` evaluates deterministic CI pass/fail criteria and optionally emits an offline in-toto/SLSA-style JSON attestation containing the `infera` version, UTC timestamp, scanned file SHA-256 digests, policy criteria, and gate verdict.

```bash
infera gate . --max-blast-radius 50 --fail-on-chains --attestation gate-att.json
```

### Watch mode and runtime diagnostics

`infera watch .` rescans modified files incrementally as you edit. `infera doctor` verifies the Python runtime, rule counts, primary and supplemental parsers, LSP server, loopback UI server, and git binary.

### Editor integration and local workbench

`infera lsp` is a stdio language server. It publishes diagnostics on open, change and save, and returns quick fixes for rules that `infera fix` can repair. Setup for VS Code, Neovim and other clients is in [docs/ide-integration.md](docs/ide-integration.md).

`infera ui <paths>` starts the dashboard as a local app. It binds to `127.0.0.1` and refuses other hosts unless you pass `--allow-remote`. Every `POST` needs a per-session token in `X-Infera-Token`. From the page you can simulate fixes, preview diffs, apply safe fixes and rescan.

## Python SDK

`infera` ships a PEP 561 typed API (`src/infera/py.typed`). See [docs/sdk.md](docs/sdk.md) for full signatures.

```python
import infera

res = infera.scan("examples/vulnerable_aws_rag", use_cache=True, workers=4)
sim = infera.simulate(res, optimal_k=3)
bom = infera.generate_bom(res)
gate = infera.evaluate_gate(res, max_blast_radius=50)
paths = infera.query_graph(res, "entry -> * -> crown_jewel")
```

## CI Integration

### Baselines and pull requests

Adopt Infera on a repository with existing findings without blocking every merge.

```bash
infera baseline create . --output .infera-baseline.json    # record current findings
infera scan . --baseline .infera-baseline.json             # fail only on new findings
infera scan . --git-diff origin/main --format pr-comment   # PR review comment for changed files
infera diff-scans old.json new.json --format pr-comment    # compare two saved JSON scans
infera trend . --commits 5                                 # Blast Radius trend via git archive
```

Fingerprints hash the rule ID, relative path, resource address and resource type, so moving a block up or down a file does not invalidate the baseline. `--git-diff` still parses the whole tree, so cross-file chains are not missed. It runs `git diff --name-only <ref>`, so the ref must exist in the checkout (use `fetch-depth: 0` on GitHub Actions). A bad ref or a non-git directory exits with code 2.

### Governance

`infera init` writes a starter `.infera.yml`. Suppressions need a reason. An expired suppression re-activates the finding and prints a warning.

```yaml
fail_on: high
exclude_paths:
  - "**/tests/**"
disabled_rules: []
custom_rules_dirs:
  - policies/infera
suppressions:
  - rule_id: INF-AWS-002
    resource: aws_sagemaker_notebook_instance.sandbox
    reason: "Ephemeral isolated training sandbox"
    expires: "2027-06-01"
```

Inline, on the resource line or the line before it. A directive without a `reason` is rejected.

```hcl
# infera:ignore INF-AWS-002 reason="Ephemeral isolated sandbox"
resource "aws_sagemaker_notebook_instance" "sandbox" { ... }
```

### Custom YAML policies

Write organisation rules without touching Python. Load them with `--rules-dir` or `custom_rules_dirs`. Conditions support `exists`, `not_exists`, `equals`, `not_equals`, `contains`, `not_contains`, `regex`, `in` and `not_in`. A `graph_match` block expresses multi-hop policies; see `examples/custom_rules/`.

```yaml
id: ORG-AI-010
title: AI endpoints must run in approved regions
severity: high
provider: azure
owasp_llm: [LLM06]
mitre_atlas: [AML.T0040]
description: Azure OpenAI accounts must be deployed in an approved region.
remediation:
  - Move the account to an approved region.
match:
  resource_types:
    - azurerm_cognitive_account
  all_of:
    - field: properties.location
      operator: not_in
      value: [eastus, westeurope]
```

A schema error in a rule file exits with code 2 and names the file.

### Code scanning

The first scan writes SARIF and never fails. The second scan is the gate and uses the default threshold (`high`).

```yaml
name: infera
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install git+https://github.com/cyberlynxxx/infera.git
      - run: infera scan . --format sarif --output infera.sarif --fail-on none
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: infera.sarif
      - run: infera scan .
```

Exit codes: `0` no unsuppressed finding at or above `--fail-on`; `1` at least one; `2` bad arguments, malformed config, or unreadable path.

## Rule Catalog

| Domain | Rule IDs | Count | Covers |
| :--- | :--- | ---: | :--- |
| AWS AI | `INF-AWS-001` to `INF-AWS-013` | 13 | SageMaker, Bedrock, wildcard AI IAM, AI S3 buckets |
| GCP Vertex AI | `INF-GCP-001` to `INF-GCP-007` | 7 | Workbench, endpoints, indexes, featurestores, AI buckets |
| Azure AI | `INF-AZR-001` to `INF-AZR-008` | 8 | OpenAI and AI Services, ML workspaces, AI Search |
| Kubernetes and LLM runtimes | `INF-K8S-001` to `INF-K8S-003` | 3 | Exposed inference, privileged pods, hardcoded keys |
| Vector databases | `INF-VDB-001` to `INF-VDB-003` | 3 | Public or unauthenticated stores, missing TLS |
| MLOps and GPU | `INF-MLO-001` to `INF-MLO-004` | 4 | Unpinned models, unsafe deserialization, exposed control planes |
| CI/CD and OIDC | `INF-CICD-001` to `INF-CICD-004` | 4 | pull_request_target, broad OIDC trust, unpinned Actions |
| Agentic AI and MCP | `INF-AGT-001` to `INF-AGT-005` | 5 | MCP exposure, shell tools, gateway auth, code execution |
| State, backends, CFN | `INF-STF-001` to `INF-STF-003` | 3 | Secrets in .tfstate, unencrypted backends, NoEcho |
| Dockerfile | `INF-DCK-001` to `INF-DCK-005` | 5 | Root user, unpinned bases, pipe-to-shell, baked secrets |
| Python AI code (AST) | `INF-APP-001` to `INF-APP-006` | 6 | torch.load, trust_remote_code, agent shell tools, eval on LLM output |
| IAM and RBAC escalation | `INF-IAM-001` to `INF-IAM-005` | 5 | PassRole, self-escalation, AssumeRole chains, GCP and K8s |
| GPU FinOps | `INF-FIN-001` to `INF-FIN-004` | 4 | Unbounded autoscaling, missing rate limits, idle shutdown |
| TypeScript / JS AI and MCP | `INF-TS-001` to `INF-TS-005` | 5 | Browser key leaks, MCP shell exec, eval, unauth SSE, DOM/SQL sinks |
| Network reachability and IMDS | `INF-NET-001` to `INF-NET-005` | 5 | Open AI/DB firewalls, NetworkPolicy gaps, egress, IMDSv1, public RAG DB |
| Taint and model supply chain | `INF-SUP-001` to `INF-SUP-005` | 5 | SSRF/SQLi/cmd taint traces, Jinja2 SSTI, unpinned deps, pickle weights |
| Prompt and agent guardrails | `INF-PRM-001` to `INF-PRM-004` | 4 | Unframed system prompts, unbounded loops, auto-approved destructive tools, prompt leaks |
| Secrets, Pulumi, multi-CI | `INF-SEC-001` to `INF-SEC-003` | 3 | High-entropy/prefix secrets, GitLab/Bitbucket CI, Pulumi AI/IAM resources |
| Data governance and MLOps | `INF-DAT-001` to `INF-DAT-003` | 3 | Unredacted PII in RAG/training, exposed MLflow/MinIO, missing LLM guardrails |
| Kustomize overlays | `INF-KST-001` to `INF-KST-003` | 3 | Overlay security regressions, plaintext secretGenerator, :latest AI image overrides |
| Cross-file taint & secrets | `INF-XFL-001` to `INF-XFL-002` | 2 | Multi-file SSRF/RCE/SQLi taint flows, shared hardcoded AI/vector configs |
| Attack chains | `INF-CHN-001` to `INF-CHN-030` | 30 | Multi-hop paths across the graph |
| **Total** | | **130** | |

<details>
<summary>View all 130 built-in rules and 30 attack chains</summary>

#### AWS AI

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-AWS-001` | CRITICAL | LLM06, AML.T0040 | SageMaker Notebook Direct Internet Access Enabled |
| `INF-AWS-002` | HIGH | LLM06, AML.T0012 | SageMaker Notebook Root Access Enabled |
| `INF-AWS-003` | HIGH | LLM02, AML.T0025 | SageMaker Notebook or Domain Missing KMS Encryption or VPC Isolation |
| `INF-AWS-004` | HIGH | LLM02, AML.T0025 | SageMaker Endpoint Configuration Missing KMS Encryption |
| `INF-AWS-005` | MEDIUM | LLM02, AML.T0024 | Bedrock Model Invocation Logging Persists Raw Content Without KMS |
| `INF-AWS-006` | HIGH | LLM01, AML.T0051 | Bedrock Agent Missing Guardrail Configuration |
| `INF-AWS-007` | HIGH | LLM08, AML.T0020 | Bedrock Knowledge Base Vector Storage Lacks KMS Encryption or Uses Plaintext Secret |
| `INF-AWS-008` | CRITICAL | LLM06, AML.T0044 | Over-Privileged Wildcard IAM Policy Attached to AI Role |
| `INF-AWS-009` | HIGH | LLM02, AML.T0025 | AI/Training/RAG S3 Bucket Missing Public Access Block or KMS Encryption |
| `INF-AWS-010` | MEDIUM | LLM02, AML.T0051 | Bedrock Guardrail Missing PII Redaction or Content Filters |
| `INF-AWS-011` | HIGH | LLM03, AML.T0010 | SageMaker Lifecycle Script Executes Unverified Remote Code or chmod 777 |
| `INF-AWS-012` | HIGH | LLM02, AML.T0025 | Bedrock Custom Model / Fine-Tuning Job Missing VPC or KMS Encryption |
| `INF-AWS-013` | MEDIUM | LLM02, AML.T0025 | SageMaker Feature Group Missing KMS Encryption or Model Lacks Network Isolation |

#### GCP Vertex AI

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-GCP-001` | CRITICAL | LLM06, AML.T0040 | Vertex AI Workbench / Notebook Exposes Public IP |
| `INF-GCP-002` | HIGH | LLM06, AML.T0012 | Vertex AI Workbench Uses Default Compute Engine Service Account |
| `INF-GCP-003` | HIGH | LLM02, AML.T0025 | Vertex AI Endpoint or Index Missing CMEK or Private Network Peering |
| `INF-GCP-004` | CRITICAL | LLM04, AML.T0020 | AI/Model GCS Bucket Publicly Accessible or Missing Uniform Access |
| `INF-GCP-005` | MEDIUM | LLM03, AML.T0010 | Vertex AI Workbench Missing Full Shielded VM Configuration |
| `INF-GCP-006` | HIGH | LLM02, AML.T0025 | Vertex AI Tensorboard or Metadata Store Missing CMEK Encryption |
| `INF-GCP-007` | HIGH | LLM02, AML.T0025 | Vertex AI Featurestore or Dataset Missing CMEK Encryption |

#### Azure AI

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-AZR-001` | CRITICAL | LLM06, AML.T0040 | Azure OpenAI / AI Services Public Network Access Unrestricted |
| `INF-AZR-002` | HIGH | LLM06, AML.T0012 | Azure AI Service Allows Local Static API Key Authentication |
| `INF-AZR-003` | HIGH | LLM02, AML.T0025 | Azure OpenAI or ML Workspace Missing Customer-Managed Key Encryption |
| `INF-AZR-004` | HIGH | LLM03, AML.T0040 | Azure ML Workspace Exposed Publicly or Missing HBI / Isolated Image Build |
| `INF-AZR-005` | MEDIUM | LLM02, AML.T0025 | Azure OpenAI / AI Services Outbound Network Access Unrestricted |
| `INF-AZR-006` | CRITICAL | LLM08, AML.T0020 | Azure AI Search (RAG) Public Network Access or Static Admin Keys Enabled |
| `INF-AZR-007` | HIGH | LLM06, AML.T0040 | Azure ML Compute Instance Exposes Public SSH or Public Node IP |
| `INF-AZR-008` | MEDIUM | LLM01, AML.T0051 | Azure OpenAI Deployment Missing Responsible AI (RAI) Content Filter Policy |

#### Kubernetes and LLM runtimes

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-K8S-001` | CRITICAL | LLM06, AML.T0040 | Self-Hosted LLM Inference Runtime Publicly Exposed |
| `INF-K8S-002` | HIGH | LLM06, AML.T0012 | Privileged or Unsafe Kubernetes AI Workload Configuration |
| `INF-K8S-003` | CRITICAL | LLM02, AML.T0025 | Hardcoded AI Provider API Key or Token Detected |

#### Vector databases

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-VDB-001` | CRITICAL | LLM08, AML.T0020 | Vector Database Publicly Exposed Without Authentication |
| `INF-VDB-002` | HIGH | LLM08, AML.T0025 | OpenSearch Serverless Security Policy Allows Public Access or Lacks KMS Key |
| `INF-VDB-003` | MEDIUM | LLM02, AML.T0025 | Vector Database Running Without TLS Encryption in Transit |

#### MLOps and GPU

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-MLO-001` | HIGH | LLM03, AML.T0010 | Unpinned AI/LLM Model Revision or Mutable Container Image Tag |
| `INF-MLO-002` | CRITICAL | LLM03, AML.T0010 | Unsafe Model Deserialization Enabled (trust_remote_code / Pickle) |
| `INF-MLO-003` | CRITICAL | LLM06, AML.T0040 | Unauthenticated MLOps Control Plane Publicly Exposed |
| `INF-MLO-004` | MEDIUM | LLM10, AML.T0029 | GPU or LLM Inference Workload Missing Resource Limits |

#### CI/CD and OIDC

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-CICD-001` | CRITICAL | LLM06, AML.T0040 | Unsafe pull_request_target Trigger With Cloud OIDC or Untrusted Checkout |
| `INF-CICD-002` | CRITICAL | LLM06, AML.T0044 | Overly Broad GitHub OIDC Trust Policy on AI/ML IAM Role |
| `INF-CICD-003` | HIGH | LLM03, AML.T0010 | GitHub Action Not Pinned to Immutable 40-Character Commit SHA |
| `INF-CICD-004` | HIGH | LLM02, AML.T0025 | GitHub Workflow Grants write-all Permissions or Leaks AI Secrets |

#### Agentic AI and MCP

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-AGT-001` | CRITICAL | LLM06, AML.T0040 | Remote MCP Server Exposed Without TLS or Authentication |
| `INF-AGT-002` | CRITICAL | LLM06, AML.T0012 | MCP Server Exposes Unrestricted Shell or Root Filesystem Tools |
| `INF-AGT-003` | HIGH | LLM02, AML.T0025 | Hardcoded Cloud or AI Provider Credentials Inside MCP Config |
| `INF-AGT-004` | CRITICAL | LLM06, AML.T0040 | AI Gateway or Agent UI Exposed Without Master Key or Authentication |
| `INF-AGT-005` | HIGH | LLM06, AML.T0048 | Unrestricted Agentic Code Execution or Outbound Fetch Tool Enabled |

#### State, backends, CFN

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-STF-001` | CRITICAL | LLM02, AML.T0025 | Plaintext AI or Cloud Credentials Stored in Terraform State |
| `INF-STF-002` | HIGH | LLM02, AML.T0025 | Remote Terraform State Backend Missing Encryption or Locking |
| `INF-STF-003` | HIGH | LLM02, AML.T0025 | CloudFormation Secret Parameter Missing NoEcho: true |

#### Dockerfile

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-DCK-001` | HIGH | LLM06, AML.T0012 | AI Container Dockerfile Runs as Root |
| `INF-DCK-002` | HIGH | LLM03, AML.T0010 | Unpinned `:latest` or Tagless AI/ML Base Image |
| `INF-DCK-003` | CRITICAL | LLM03, AML.T0010 | Dockerfile Executes Unverified Remote Script or Plaintext Download |
| `INF-DCK-004` | CRITICAL | LLM02, AML.T0025 | Hardcoded Secret or Sensitive File Baked into Docker Image |
| `INF-DCK-005` | MEDIUM | LLM06, AML.T0040 | AI Container Exposes Service on 0.0.0.0 Without Auth or Healthcheck |

#### Python AI code (AST)

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-APP-001` | CRITICAL | LLM03, AML.T0010 | Unsafe Model or Artifact Deserialization in Python Code |
| `INF-APP-002` | CRITICAL | LLM03, AML.T0010 | Remote Code Execution Enabled via `trust_remote_code=True` |
| `INF-APP-003` | CRITICAL | LLM06, AML.T0012 | Unrestricted OS or Code Execution Tool Exposed to AI Agent |
| `INF-APP-004` | HIGH | LLM05, AML.T0051 | Direct Execution of LLM Output (`eval`/`exec`/`subprocess`/SQL) |
| `INF-APP-005` | CRITICAL | LLM02, AML.T0025 | Hardcoded AI or Cloud API Key in Python Source Code |
| `INF-APP-006` | HIGH | LLM02, AML.T0025 | TLS Verification Disabled or Plaintext HTTP in Python AI Client |

#### IAM and RBAC escalation

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-IAM-001` | CRITICAL | LLM06, AML.T0044 | AWS `iam:PassRole` Escalation Path on AI/ML Role |
| `INF-IAM-002` | CRITICAL | LLM06, AML.T0044 | AWS IAM Self-Escalation Permissions Granted to Role |
| `INF-IAM-003` | HIGH | LLM06, AML.T0044 | Overly Broad `sts:AssumeRole` or Unconstrained Cross-Account Trust |
| `INF-IAM-004` | CRITICAL | LLM06, AML.T0044 | GCP AI Service Account Granted Primitive or Escalation Role |
| `INF-IAM-005` | CRITICAL | LLM06, AML.T0012 | Kubernetes RBAC Grants Escalation Privileges to AI ServiceAccount |

#### GPU FinOps

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-FIN-001` | HIGH | LLM10, AML.T0029 | GPU Autoscaler or Node Group Missing Safe Upper Bound |
| `INF-FIN-002` | HIGH | LLM10, AML.T0029 | LLM Gateway or Endpoint Missing Rate Limits or Budget Controls |
| `INF-FIN-003` | MEDIUM | LLM10, AML.T0029 | Interactive ML Compute Instance Missing Idle Auto-Shutdown |
| `INF-FIN-004` | MEDIUM | LLM10, AML.T0029 | GPU Training or Fine-Tuning Job Missing Maximum Runtime Cap |

#### TypeScript / JS AI and MCP

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-TS-001` | CRITICAL | LLM02, AML.T0025 | Client-Side AI API Key Exposure in TypeScript / JavaScript |
| `INF-TS-002` | CRITICAL | LLM06, AML.T0012 | MCP TypeScript/JS Tool Invokes Unsafe `child_process` Execution |
| `INF-TS-003` | HIGH | LLM05, AML.T0051 | Direct `eval` or `new Function` Executing LLM Output in TS/JS |
| `INF-TS-004` | CRITICAL | LLM06, AML.T0040 | Unauthenticated Remote HTTP/SSE MCP Server in TypeScript/JS |
| `INF-TS-005` | HIGH | LLM05, AML.T0051 | Unsanitized LLM Output in DOM Sink or SQL Template Literal |

#### Network reachability and IMDS

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-NET-001` | CRITICAL | LLM06, AML.T0040 | Cloud Firewall/SG Exposes AI or Vector DB Ports to 0.0.0.0/0 |
| `INF-NET-002` | HIGH | LLM06, AML.T0040 | Kubernetes AI Namespace Missing Default-Deny Ingress NetworkPolicy |
| `INF-NET-003` | HIGH | LLM02, AML.T0025 | AI Workload Permits Unrestricted Outbound Egress |
| `INF-NET-004` | CRITICAL | LLM06, AML.T0025 | Cloud Compute Instance Allows IMDSv1 (SSRF Credential Theft Risk) |
| `INF-NET-005` | HIGH | LLM08, AML.T0020 | Managed RAG or Vector Database Is Publicly Accessible |

#### Taint and model supply chain

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-SUP-001` | CRITICAL | LLM06, AML.T0040 | Tainted Prompt/User/MCP Input Flows to SSRF Sink |
| `INF-SUP-002` | CRITICAL | LLM05, AML.T0051 | Tainted Prompt/User/MCP Input Flows to SQLi or Command/Path Sink |
| `INF-SUP-003` | CRITICAL | LLM03, AML.T0010 | Unsafe Jinja2 SSTI Payload in Model Tokenizer / Chat Template |
| `INF-SUP-004` | MEDIUM | LLM03, AML.T0010 | Unpinned or Floating AI/MCP Package Dependencies |
| `INF-SUP-005` | HIGH | LLM03, AML.T0010 | Legacy Pickle-Based Model Weights Referenced Without Safetensors |

#### Prompt and agent guardrails

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-PRM-001` | HIGH | LLM01, AML.T0051 | Untrusted Input Interpolated Directly Into System Prompt |
| `INF-PRM-002` | HIGH | LLM10, AML.T0029 | Multi-Agent or Autonomous Loop Missing Iteration Cap |
| `INF-PRM-003` | CRITICAL | LLM06, AML.T0012 | Auto-Approved Execution Enabled on Destructive Agent Tools |
| `INF-PRM-004` | HIGH | LLM07, AML.T0025 | System Prompt Leaks Internal Secret, Endpoint, or Override Phrase |

#### Secrets, Pulumi, multi-CI

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-SEC-001` | CRITICAL | LLM02, AML.T0025 | High-Entropy or Provider-Prefixed AI/Cloud Credential Leaked |
| `INF-SEC-002` | CRITICAL | LLM03, AML.T0010 | GitLab CI or Bitbucket Pipeline Exposes Secrets or Broad OIDC |
| `INF-SEC-003` | HIGH | LLM06, AML.T0040 | Pulumi AI/Cloud Resource Configured Insecurely |

#### Data governance and MLOps

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-DAT-001` | HIGH | LLM02, AML.T0024 | Unredacted PII Fields Flow Into LLM Training or RAG Ingestion |
| `INF-DAT-002` | CRITICAL | LLM03, AML.T0010 | ML Experiment Tracking or Artifact Store Exposed Without Auth/TLS |
| `INF-DAT-003` | MEDIUM | LLM05, AML.T0051 | Public LLM Gateway or Endpoint Missing Output Guardrail/Moderation |

#### Kustomize overlays

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-KST-001` | HIGH | LLM06, AML.T0040 | Kustomize Overlay Patch Weakens Base Workload Security |
| `INF-KST-002` | CRITICAL | LLM02, AML.T0025 | Kustomize secretGenerator Embeds Plaintext AI/Cloud Credentials |
| `INF-KST-003` | MEDIUM | LLM03, AML.T0010 | Kustomize Images Overrides AI/ML Workload With Mutable :latest Tag |

#### Cross-file taint & secrets

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-XFL-001` | CRITICAL | LLM06, AML.T0040 | Cross-File Tainted Input Reaches Imported SSRF/RCE/SQLi Sink |
| `INF-XFL-002` | HIGH | LLM02, AML.T0025 | Cross-File Shared Config Exports Hardcoded AI/Vector Credentials |

#### Attack chains

| Rule | Severity | OWASP LLM / ATLAS | Title |
| :--- | :--- | :--- | :--- |
| `INF-CHN-001` | CRITICAL | LLM06, AML.T0040 | Public Notebook -> Over-Privileged Role -> Sensitive RAG/Training Bucket |
| `INF-CHN-002` | CRITICAL | LLM01, AML.T0051 | Unprotected Bedrock Agent -> Broad Tool Execution Role |
| `INF-CHN-003` | CRITICAL | LLM08, AML.T0020 | Public Unauthenticated Vector DB -> RAG Poisoning |
| `INF-CHN-004` | CRITICAL | LLM02, AML.T0025 | Public LLM Inference Service + Hardcoded API Keys |
| `INF-CHN-005` | CRITICAL | LLM06, AML.T0044 | Untrusted GitHub Actions PR Workflow -> Broad OIDC Role -> Cloud AI Access |
| `INF-CHN-006` | CRITICAL | LLM03, AML.T0012 | Public MLOps/LLM -> Unsafe Deserialization -> Privileged Container |
| `INF-CHN-007` | CRITICAL | LLM06, AML.T0048 | Public AI Gateway/UI -> Risky MCP Server -> Local/Cloud Pivot |
| `INF-CHN-008` | CRITICAL | LLM02, AML.T0025 | Plaintext .tfstate Secrets + Unencrypted Backend -> Cloud AI Takeover |
| `INF-CHN-009` | CRITICAL | LLM06, AML.T0040 | CloudFormation Public AI Stack -> Over-Privileged IAM Role -> S3 Bucket |
| `INF-CHN-010` | CRITICAL | LLM08, AML.T0020 | Helm Public LLM Runtime -> Unauthenticated Vector DB |
| `INF-CHN-011` | CRITICAL | LLM06, AML.T0012 | Code-to-Cloud Prompt-to-Shell-to-Cloud |
| `INF-CHN-012` | CRITICAL | LLM06, AML.T0044 | Hidden IAM / RBAC Escalation -> AI Crown Jewels |
| `INF-CHN-013` | CRITICAL | LLM03, AML.T0010 | Poisoned AI Model Supply Chain |
| `INF-CHN-014` | CRITICAL | LLM02, AML.T0025 | Cross-Repo Shadow AI & Credential Pivot |
| `INF-CHN-015` | CRITICAL | LLM10, AML.T0029 | Public Unthrottled LLM -> Unbounded GPU Exhaustion |
| `INF-CHN-016` | CRITICAL | LLM06, AML.T0040 | Tainted Prompt/Agent SSRF -> IMDSv1 Compute -> IAM Theft |
| `INF-CHN-017` | CRITICAL | LLM06, AML.T0012 | TS/JS Exposed Key or Unauth MCP Server -> Backend AI Pivot |
| `INF-CHN-018` | CRITICAL | LLM06, AML.T0040 | Public Pod in Open Namespace -> Lateral Movement -> Internal AI/Vector DB |
| `INF-CHN-019` | CRITICAL | LLM03, AML.T0010 | Poisoned Chat Template / Pickle Weight -> RCE -> Unrestricted Egress |
| `INF-CHN-020` | CRITICAL | LLM08, AML.T0020 | Open Cloud Firewall/SG + Public RAG DB -> AI Data Exfiltration |
| `INF-CHN-021` | CRITICAL | LLM01, AML.T0051 | Indirect Prompt Injection -> Auto-Approved Destructive Agent Tool |
| `INF-CHN-022` | CRITICAL | LLM02, AML.T0025 | Leaked CI/Repo AI Credential -> Cloud AI or Registry Takeover |
| `INF-CHN-023` | CRITICAL | LLM03, AML.T0010 | Unauthenticated MLflow/MinIO -> Model Poisoning -> Reachable LLM |
| `INF-CHN-024` | CRITICAL | LLM06, AML.T0044 | Pulumi Over-Privileged AI Stack -> Exposed Service -> Data Exfiltration |
| `INF-CHN-025` | CRITICAL | LLM02, AML.T0024 | Unredacted PII RAG Ingestion -> Unmoderated Public LLM -> Data Leak |
| `INF-CHN-026` | CRITICAL | LLM06, AML.T0040 | Cross-File Tainted API/MCP Handler -> Helper Sink -> Cloud Pivot |
| `INF-CHN-027` | CRITICAL | LLM06, AML.T0044 | Kustomize Overlay Regression -> Privileged AI Pod -> Cluster Risk |
| `INF-CHN-028` | CRITICAL | LLM02, AML.T0025 | Kustomize Plaintext secretGenerator -> Exposed Workload -> AI Takeover |
| `INF-CHN-029` | CRITICAL | LLM02, AML.T0025 | Cross-File Shared Secret Config -> Exposed Agent/MCP Surface |
| `INF-CHN-030` | CRITICAL | LLM03, AML.T0010 | Unpinned Kustomize AI Image -> Unbounded/Exposed Endpoint |

</details>

---

<p align="center">
  <a href="docs/architecture.md">Architecture</a> &middot;
  <a href="docs/sdk.md">Python SDK</a> &middot;
  <a href="docs/custom-rules.md">Custom rules</a> &middot;
  <a href="docs/ide-integration.md">IDE integration</a> &middot;
  <a href="CONTRIBUTING.md">Contributing</a> &middot;
  <a href="SECURITY.md">Security</a> &middot;
  <a href="LICENSE">MIT License</a>
</p>
