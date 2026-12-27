# Infera

[![CI](https://github.com/cyberlynxxx/infera/actions/workflows/ci.yml/badge.svg)](https://github.com/cyberlynxxx/infera/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-0969DA)](https://sarifweb.azurewebsites.net/)
[![CycloneDX 1.6](https://img.shields.io/badge/CycloneDX-1.6-007ACC)](https://cyclonedx.org/)
[![Version](https://img.shields.io/badge/version-3.0.0-222222)](https://github.com/cyberlynxxx/infera/releases)

Offline static security scanner for Cloud, IaC, Code, MLOps, and Agentic AI infrastructure. Infera parses Terraform, CloudFormation, Helm, Kubernetes, Docker Compose, Dockerfiles, Python AI applications (AST), GitHub Actions, and MCP configs into a single dependency graph, detects 15 multi-hop attack chains, analyzes IAM and RBAC privilege escalation offline, emits CycloneDX 1.6 AI-BOMs, simulates fixes in memory, and runs both a stdio LSP server and a local interactive workbench.

Zero network calls, zero cloud credentials, no `terraform` or `helm` binaries, and no extra dependencies beyond `python-hcl2`, `PyYAML`, `typer`, `rich`, and `pydantic>=2.0`.

![Infera CLI Output](docs/demo.svg)

## Installation

Install directly from GitHub (PyPI publishing for `infera-sec` is planned once real-world testing stabilizes):

```bash
pip install git+https://github.com/cyberlynxxx/infera.git
```

Requires Python 3.11 or newer.

## Quickstart

```bash
# Scan with Blast Radius score, chokepoints, attack chains, and MITRE ATLAS narratives
infera scan examples/ --narrative

# Scan multiple repositories together and detect cross-repo attack paths
infera scan examples/multirepo_demo/repo_app examples/multirepo_demo/repo_infra

# Filter by built-in policy pack
infera rules --list-packs
infera scan examples/ --pack zero-trust-agentic

# Generate a CycloneDX 1.6 AI Bill of Materials
infera bom examples/ --format cyclonedx --output ai-bom.json

# Run an in-memory What-If Blast Radius simulation without touching disk
infera simulate examples/ --top 2

# Launch the localhost interactive workbench (127.0.0.1, CSRF-protected)
infera ui examples/

# Generate a standalone zero-CDN offline HTML report
infera scan examples/ --format html --output report.html

# Start the stdio Language Server with Quick Fixes
infera lsp
```

## Capabilities added in v3.0.0

- **Code-to-Cloud AST and Dockerfile analysis:** Stdlib `ast` inspection for Python AI/ML code (`openai`, `anthropic`, `google.genai`, `langchain`, `crewai`, `autogen`, `transformers`, `torch`, `vllm`, `litellm`, `mcp`, vector DB clients) and multi-stage Dockerfile parsing, linked directly into Kubernetes, Helm, and Compose deployments.
- **CycloneDX 1.6 AI-BOM (`infera bom`):** Inventories ML models, AI SDKs/libraries (`pyproject.toml`, `requirements*.txt`, AST imports), MCP servers, gateways, Dockerfiles, datasets, and vector databases with component risk counts and graph dependencies.
- **Offline IAM and RBAC escalation engine:** Evaluates AWS IAM policies (`Deny` precedence over `Allow`, `NotAction`, `PermissionsBoundary`), `iam:PassRole` + compute/AI escalation, self-escalation actions, multi-hop `sts:AssumeRole` chains, GCP escalation roles, and Kubernetes RBAC (`impersonate`, `bind`, `escalate`, `pods/exec`, `secrets` + `pods` create).
- **What-If simulator (`infera simulate`):** Clones the graph in memory, removes selected nodes/rules or top N chokepoints, and reports exact Before vs After Blast Radius score, chains broken, and crown jewels protected.
- **Red Team kill-chain narratives (`--narrative`):** Produces phased MITRE ATLAS narratives with read-only Blue Team verification checks for every active attack chain.
- **Multi-repo correlation and graph-aware YAML rules:** Pass multiple paths to `scan`, `compliance`, `bom`, `simulate`, or `ui`, mark sub-repo roots with `.infera-repo`, and author custom multi-hop YAML policies using `graph_match`.
- **Policy packs (`--pack`):** Built-in packs `eu-ai-act-high-risk`, `zero-trust-agentic`, and `finops-gpu`.
- **LSP server (`infera lsp`) and Local Workbench (`infera ui`):** Live diagnostics and Quick Fixes over stdio JSON-RPC (see [docs/ide-integration.md](docs/ide-integration.md)), plus a CSRF-protected `127.0.0.1` web workbench with live `/api/simulate`, `/api/fix/preview`, `/api/fix/apply`, `/api/rescan`, and 5-tab Apple HIG UI (Overview, Attack Graph, Findings, Compliance, AI-BOM).

## Rule catalog (85 built-in rules)

| Domain | Rule IDs | Count | Checks |
| :--- | :--- | :---: | :--- |
| AWS AI | `INF-AWS-001` .. `INF-AWS-013` | 13 | SageMaker notebooks/domains/endpoints/lifecycle scripts/models/feature groups; Bedrock logging/agents/KBs/guardrails/customization; wildcard AI IAM; AI S3 public-access block and KMS. |
| GCP Vertex AI | `INF-GCP-001` .. `INF-GCP-007` | 7 | Workbench/notebook public IP and SA; endpoint, index, tensorboard, metadata store, featurestore, and dataset CMEK/peering; AI GCS IAM/UBLA; shielded VM config. |
| Azure AI | `INF-AZR-001` .. `INF-AZR-008` | 8 | OpenAI/AIServices network/local-auth/CMK/egress/RAI policies; ML workspaces and compute instances; Azure AI Search exposure. |
| Kubernetes & LLM runtimes | `INF-K8S-001` .. `INF-K8S-003` | 3 | Exposed inference runtimes; privileged/root/`hostNetwork`/`hostPath` workloads; hardcoded AI API keys. |
| Vector databases | `INF-VDB-001` .. `INF-VDB-003` | 3 | Public unauthenticated vector DBs; OpenSearch Serverless policies; missing TLS in transit. |
| MLOps & GPU | `INF-MLO-001` .. `INF-MLO-004` | 4 | Unpinned HF revisions and `:latest` images; `trust_remote_code`/pickle; exposed Ray/MLflow/Jupyter/Gradio/ComfyUI; missing memory/GPU limits. |
| CI/CD & OIDC | `INF-CICD-001` .. `INF-CICD-004` | 4 | `pull_request_target` + OIDC; broad GitHub OIDC trust `sub`; unpinned Actions; `write-all` and secret leaks. |
| Agentic AI & MCP | `INF-AGT-001` .. `INF-AGT-005` | 5 | Unauth/non-TLS remote MCP servers; shell/root filesystem tools; hardcoded MCP secrets; unauth AI gateways; unrestricted code-exec/fetch tools. |
| State, backends & CFN | `INF-STF-001` .. `INF-STF-003` | 3 | Plaintext `.tfstate` secrets; unencrypted remote TF backends; CFN secret params missing `NoEcho: true`. |
| Dockerfile AI | `INF-DCK-001` .. `INF-DCK-005` | 5 | Root `USER`, unpinned ML/CUDA base images, pipe-to-shell/plaintext downloads, baked secrets/`.env`, `0.0.0.0` AI ports without auth or `HEALTHCHECK`. |
| Python AI AST | `INF-APP-001` .. `INF-APP-006` | 6 | Unsafe deserialization (`torch.load`, `pickle`, `joblib`, `yaml.load`), `trust_remote_code=True`, raw agent shell/REPL tools, direct `eval`/`exec`/SQL on LLM output, hardcoded keys, TLS bypass/HTTP. |
| IAM & RBAC escalation | `INF-IAM-001` .. `INF-IAM-005` | 5 | AWS `iam:PassRole` + compute/AI create, AWS self-escalation, broad `sts:AssumeRole`/cross-account trust, GCP escalation roles, K8s RBAC escalation verbs/`pods/exec`/`secrets`+`pods`. |
| GPU FinOps | `INF-FIN-001` .. `INF-FIN-004` | 4 | Unbounded GPU autoscalers/node groups, unthrottled LLM gateways/endpoints, missing idle auto-shutdown, training jobs missing runtime caps. |
| Attack chains | `INF-CHN-001` .. `INF-CHN-015` | 15 | Multi-hop cross-domain graph detections listed below. |

### Attack chains

| Rule ID | Path |
| :--- | :--- |
| `INF-CHN-001` | Public notebook -> over-privileged IAM role/SA -> training or RAG bucket |
| `INF-CHN-002` | Bedrock agent without guardrails -> broad tool execution role |
| `INF-CHN-003` | Public unauthenticated vector DB without TLS <-> LLM/RAG service |
| `INF-CHN-004` | Public inference/proxy service + hardcoded AI provider API keys |
| `INF-CHN-005` | `pull_request_target` workflow -> broad Terraform OIDC role -> cloud AI |
| `INF-CHN-006` | Public MLOps/LLM service -> unsafe deserialization -> privileged container |
| `INF-CHN-007` | Public AI gateway/UI -> unauthenticated or over-privileged MCP server |
| `INF-CHN-008` | Plaintext `.tfstate` secrets + unencrypted backend -> cloud AI resources |
| `INF-CHN-009` | CloudFormation public AI stack -> over-privileged IAM role -> S3 RAG bucket |
| `INF-CHN-010` | Helm public LLM runtime -> unauthenticated vector DB |
| `INF-CHN-011` | Python AI agent tool/exec -> root Dockerfile -> deployed workload |
| `INF-CHN-012` | Exposed workload -> IAM role or K8s SA escalation edge -> AI crown jewels |
| `INF-CHN-013` | Unpinned ML image/model + unsafe deserialization / `trust_remote_code` |
| `INF-CHN-014` | Cross-repo app/MCP secret or HTTP endpoint -> cloud AI / vector DB repo |
| `INF-CHN-015` | Public unthrottled LLM gateway/endpoint -> unbounded GPU workload/HPA |

## CLI reference

| Command | Options and behavior |
| :--- | :--- |
| `infera scan <paths...>` | `--format [terminal\|sarif\|json\|markdown\|html\|diff]`, `--output`, `--severity`, `--fail-on`, `--config`, `--exclude`, `--rules-dir`, `--pack`, `--var-file`, `--values`, `--baseline`, `--git-diff`, `--chokepoints/--no-chokepoints`, `--narrative`, `--workers`, `--include-chains/--no-chains`. |
| `infera bom <paths...>` | `--format [cyclonedx\|terminal\|markdown]`, `--output`. |
| `infera simulate <paths...>` | `--fix <node_or_rule>` (repeatable), `--top <N>`, `--format [terminal\|json]`. |
| `infera compliance <paths...>` | `--framework [all\|owasp\|atlas\|nist\|eu-ai-act\|iso42001]`, `--format [terminal\|json\|markdown\|html]`, `--output`. |
| `infera fix <path>` | `--dry-run` (default) or `--apply`, `--rule`, `--severity`. |
| `infera baseline create <path>` | Write `.infera-baseline.json` with deterministic SHA-256 fingerprints. |
| `infera lsp` | Run pure-Python stdio LSP server (`initialize`, diagnostics, Quick Fixes). |
| `infera ui <paths...>` | `--host` (default `127.0.0.1`), `--port` (default `8420`), `--no-browser`, `--allow-remote`. |
| `infera rules` | `--provider`, `--severity`, `--rules-dir`, `--pack`, `--list-packs`. |
| `infera init` | Write a starter `.infera.yml`. |
| `infera version` | Print version and loaded rule count. |

Exit codes: `0` clean (or all findings baselined/suppressed below `--fail-on`), `1` unsuppressed findings met or exceeded `--fail-on`, `2` invalid arguments, config, or unreadable target path.

## Documentation and license

- IDE integration: [docs/ide-integration.md](docs/ide-integration.md)
- Security policy: [SECURITY.md](SECURITY.md)
- Contributing guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- License: [MIT](LICENSE), Copyright (c) 2026 Youness Moufleh.
