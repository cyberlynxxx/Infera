# Infera (`infera-sec`)

[![CI](https://github.com/cyberlynxxx/infera/actions/workflows/ci.yml/badge.svg)](https://github.com/cyberlynxxx/infera/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-0969DA)](https://sarifweb.azurewebsites.net/)
[![Version](https://img.shields.io/badge/version-2.0.0-6F42C1)](https://github.com/cyberlynxxx/infera/releases)

**Infera v2.0.0** is an enterprise, **100% offline**, deterministic static security platform for **Cloud, IaC, MLOps & Agentic AI infrastructure** — featuring **60 built-in rules**, **10 cross-domain attack chains**, **Blast Radius & Chokepoint remediation ROI**, **5-framework compliance auditing**, **Enterprise Baselines & Git-Diff PR scanning**, **Safe Auto-Fix with rollback**, and an **offline 4-tab HTML Attack-Graph Dashboard**.

![Infera Terminal Output](docs/demo.svg)

## Quickstart

```bash
# Install directly from GitHub (PyPI package `infera-sec` planned for v1.0)
pip install git+https://github.com/cyberlynxxx/infera.git

# Full scan with Blast Radius score, Chokepoints & Attack Chains
infera scan examples/ --rules-dir examples/custom_rules

# Interactive 100% offline 4-tab HTML Attack-Graph Dashboard
infera scan examples/ --format html --output infera-v2-report.html

# Compliance audit across OWASP LLM, MITRE ATLAS, NIST AI RMF, EU AI Act & ISO 42001
infera compliance examples/ --framework all --format terminal

# Preview or apply surgical auto-remediations (with re-parse rollback safety)
infera fix examples/vulnerable_aws_rag/ --dry-run
infera fix path/to/infra/ --apply

# Baseline legacy findings and fail CI only on new regressions
infera baseline create . --output .infera-baseline.json
infera scan . --baseline .infera-baseline.json --git-diff origin/main

# List all 60 built-in rules
infera rules
```

## Architecture

```mermaid
flowchart LR
    A["Terraform + .tfvars + Modules + .tfstate | Helm | CloudFormation | K8s | Compose | GitHub Actions | MCP/Agentic"] --> B["Offline Structured Parsers"]
    B --> C["Cross-Domain Infrastructure Graph"]
    C --> D["50 Resource Rules + 10 Attack Chains + Custom YAML Rules"]
    D --> E["Blast Radius & Chokepoints | Baselines & Git-Diff | 5-Framework Compliance | Safe Auto-Fix"]
    E --> F["Terminal / SARIF 2.1.0 / JSON / Markdown / Offline HTML v2.0 / Unified Diff"]
```

## Supported Formats (Zero External Binaries Required)

- **Terraform:** `.tf`, `tfplan.json`, cross-file `variables.tf`/`locals.tf`/`*.tfvars`/`--var-file`, recursive local `module` traversal with cycle detection, `terraform { backend }` checks, and `*.tfstate` secret scanning.
- **Helm Charts:** Offline Go-template rendering (`Chart.yaml`, `values.yaml`, `--values`, `templates/*.yaml`) supporting `.Values`, `default`, `quote`, `if/else/end`, `toYaml | nindent`.
- **AWS CloudFormation & SAM:** YAML/JSON with intrinsic tags (`!Ref`, `!GetAtt`, `!Sub`, `!Join`, `!FindInMap`), normalized into canonical AWS AI/IAM/S3 nodes.
- **Kubernetes & Docker Compose:** Multi-doc manifests, GPU/LLM workloads, Vector DBs, and MLOps control planes.
- **GitHub Actions CI/CD:** Workflow triggers (`pull_request_target`), OIDC role correlation to Terraform IAM, action SHA pinning, and secret hygiene.
- **Agentic AI & MCP:** `mcp.json`, `claude_desktop_config.json`, `litellm_config.yaml`, `dify*.yaml`, `open-webui*.yaml`, `agents.yaml`.

## Rule Catalog (60 Built-in Rules)

| Domain | Rule IDs | Count | Key Coverage |
| :--- | :--- | :---: | :--- |
| **AWS AI** | `INF-AWS-001` .. `INF-AWS-013` | 13 | SageMaker notebooks/domains/endpoints/lifecycle scripts/models/feature groups, Bedrock logging/agents/KBs/guardrails/fine-tuning, wildcard IAM, AI S3 public-access block & KMS |
| **GCP Vertex AI** | `INF-GCP-001` .. `INF-GCP-007` | 7 | Workbench/notebook public IP & SA, endpoints/indexes/tensorboards/metadata stores/featurestores/datasets CMEK & VPC, AI GCS buckets, Shielded VM |
| **Azure AI** | `INF-AZR-001` .. `INF-AZR-008` | 8 | OpenAI/AIServices network/auth/CMK/egress/RAI policies, ML workspaces & compute instances, Azure AI Search RAG exposure |
| **K8s & LLM Runtimes** | `INF-K8S-001` .. `INF-K8S-003` | 3 | Exposed inference runtimes, privileged/root/`hostNetwork`/`hostPath` pods, hardcoded AI provider secrets |
| **Vector Databases** | `INF-VDB-001` .. `INF-VDB-003` | 3 | Public unauthenticated vector DBs, OpenSearch Serverless policies, missing TLS in transit |
| **MLOps & GPU** | `INF-MLO-001` .. `INF-MLO-004` | 4 | Unpinned HF revisions & `:latest` ML images, `trust_remote_code`/pickle deserialization, exposed Ray/MLflow/Jupyter/Gradio/ComfyUI, missing GPU/memory limits |
| **CI/CD & OIDC** | `INF-CICD-001` .. `INF-CICD-004` | 4 | `pull_request_target` + OIDC, broad GitHub OIDC IAM trust `sub`, unpinned Actions, `write-all` / secret leaks |
| **Agentic AI & MCP** | `INF-AGT-001` .. `INF-AGT-005` | 5 | Unauth/non-TLS remote MCP servers, unrestricted shell/root tools, hardcoded MCP secrets, unauth LiteLLM/OpenWebUI/Dify gateways, unrestricted code-exec/fetch tools |
| **State, Backends & CFN** | `INF-STF-001` .. `INF-STF-003` | 3 | Plaintext secrets in `.tfstate`, unencrypted remote TF backends, CloudFormation secret params missing `NoEcho: true` |
| **Attack Chains** | `INF-CHN-001` .. `INF-CHN-010` | 10 | Multi-hop cross-domain graph detections (see below) |

## Cross-Domain Attack Chains (10 Chains)

1. `INF-CHN-001` — Public Notebook → Over-Privileged Role / SA → Training or RAG Bucket
2. `INF-CHN-002` — Unprotected Bedrock Agent → Broad Tool Execution Role
3. `INF-CHN-003` — Public Unauthenticated Vector DB (no TLS) ↔ LLM/RAG Service
4. `INF-CHN-004` — Public LLM Inference/Proxy Service + Hardcoded AI Provider API Keys
5. `INF-CHN-005` — Untrusted `pull_request_target` GitHub Workflow → Broad Terraform OIDC Role → Cloud AI
6. `INF-CHN-006` — Public MLOps/LLM Service → Unsafe Deserialization → Privileged Container
7. `INF-CHN-007` — Public AI Gateway/UI → Unauth/Over-Privileged MCP Server → Local/Cloud Pivot
8. `INF-CHN-008` — Plaintext `.tfstate` Secrets + Unencrypted Backend → Cloud AI Takeover
9. `INF-CHN-009` — CloudFormation Public AI Stack → Over-Privileged IAM Role → S3 RAG Bucket
10. `INF-CHN-010` — Helm Public LLM Runtime → Unauthenticated Vector DB

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `infera scan <path>` | Scan with `--format [terminal\|sarif\|json\|markdown\|html\|diff]`, `--output`, `--severity`, `--fail-on`, `--config`, `--exclude`, `--rules-dir`, `--var-file`, `--values`, `--baseline`, `--git-diff`, `--chokepoints/--no-chokepoints`, `--workers`, `--include-chains/--no-chains`. |
| `infera baseline create <path>` | Write `.infera-baseline.json` with line-shift-resilient SHA-256 fingerprints. |
| `infera compliance <path>` | Evaluate `all\|owasp\|atlas\|nist\|eu-ai-act\|iso42001` in `terminal\|json\|markdown\|html`. |
| `infera fix <path>` | `--dry-run` (default) or `--apply` surgical fixes with automatic re-parse rollback verification. |
| `infera rules` | List all 60 built-in rules (plus optional `--rules-dir`, filterable by `--provider` and `--severity`). |
| `infera init` | Create a starter `.infera.yml` governance file. |
| `infera version` | Print version (`2.0.0`) and loaded rule count (`60`). |

## License & Security

- **Vulnerability Disclosure:** [SECURITY.md](SECURITY.md)
- **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md)
- **License:** [MIT](LICENSE) — Copyright (c) 2026 Youness Moufleh.
