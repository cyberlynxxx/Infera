# Infera (`infera-sec`)

[![CI](https://github.com/cyberlynxxx/infera/actions/workflows/ci.yml/badge.svg)](https://github.com/cyberlynxxx/infera/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-0969DA)](https://sarifweb.azurewebsites.net/)
[![OWASP LLM & MITRE ATLAS](https://img.shields.io/badge/frameworks-OWASP%20LLM%20%7C%20MITRE%20ATLAS-6F42C1)](#rule-catalog-40-rules)

**Infera** is a 100% offline, deterministic static security scanner engineered specifically for **Cloud AI, MLOps & LLM infrastructure** (AWS Bedrock, AWS SageMaker, GCP Vertex AI, Azure OpenAI/AI Services, Vector Databases, Kubernetes GPU workloads, Docker Compose, and GitHub Actions CI/CD OIDC pipelines).
It parses real IaC and workflow configs with cross-file Terraform variable resolution into a **Cross-Resource Dependency Graph** to detect multi-hop attack chains, enforce custom YAML organization policies, render interactive offline HTML attack graphs, emit **SARIF 2.1.0**, and generate `git apply`-ready unified diffs.

![Infera Terminal Output](docs/demo.svg)

## Quickstart

```bash
# Install directly from GitHub (PyPI package `infera-sec` planned for v1.0)
pip install git+https://github.com/cyberlynxxx/infera.git

# Scan a repository with built-in 40 rules + custom org policies
infera scan . --rules-dir examples/custom_rules

# Generate an interactive offline HTML attack-graph report
infera scan examples/ --format html --output infera-report.html

# Preview git-apply-compatible remediation diffs
infera scan examples/ --format diff

# Resolve Terraform variables using an explicit .tfvars file
infera scan infra/ --var-file infra/prod.tfvars

# List all 40 built-in rules
infera rules
```

## Key Enterprise Capabilities (v0.2.0)

- **Cross-File Terraform Expression & Variable Resolver:** Loads `variable` defaults, `locals` chains, `terraform.tfvars`, `*.auto.tfvars`, and `--var-file` overrides obeying Terraform precedence; evaluates interpolations and conditional ternaries while preserving resource references for graph linking and avoiding false positives on unresolved external inputs.
- **Custom Policy-as-Code YAML Rules (`--rules-dir`):** Author org-specific compliance rules in pure YAML (`all_of`, `any_of`, `none_of`, dot-path traversal, `exists`/`equals`/`contains`/`regex`/`in` operators) with strict Pydantic validation. Configure globally via `custom_rules_dirs` in `.infera.yml`.
- **Cross-Domain CI/CD-to-Cloud AI Attack Graph:** Parses `.github/workflows/*.yml` and correlates GitHub Actions OIDC `role-to-assume` ARNs and GCP Workload Identity accounts directly with Terraform IAM roles and AI resources.
- **Offline Interactive HTML Attack-Graph Report (`--format html`):** Single-file, zero-CDN dark security dashboard featuring KPI cards, OWASP LLM / MITRE ATLAS coverage, interactive clickable SVG attack-path graph with node inspector, filterable findings table, and copy-to-clipboard remediation patches.
- **Unified Diff Remediation Output (`--format diff`):** Generates deterministic `git apply`-compatible patches for safe single-attribute Terraform/YAML fixes and lists complex multi-block changes as manual guidance.

## GitHub Actions Integration

```yaml
name: AI Infrastructure Security

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  infera:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - name: Install and scan with Infera
        run: |
          pip install git+https://github.com/cyberlynxxx/infera.git
          infera scan . --format sarif --output infera.sarif --fail-on high

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: infera.sarif
```

## Architecture

```mermaid
flowchart LR
    A["Terraform + .tfvars / tfplan.json / K8s / Compose / IAM JSON / GitHub Actions"] --> B["Structured Parsers + TF Resolver"]
    B --> C["Normalized ResourceNodes"]
    C --> D["Cross-Resource Graph Builder"]
    D --> E["34 Resource Rules + 6 Attack Chain Rules + Custom YAML Rules"]
    E --> F["Governance & Expiring Suppressions"]
    F --> G["Terminal / SARIF 2.1.0 / JSON / Markdown / HTML / Diff"]
```

## Rule Catalog (40 Rules)

Every built-in rule maps to **OWASP Top 10 for LLM Applications** and **MITRE ATLAS**, provides actionable remediation steps and patch snippets, and is verified against both True Positive and True Negative fixtures.

| Domain | Rule IDs | Count | Key Coverage |
| :--- | :--- | :---: | :--- |
| **AWS AI** | `INF-AWS-001` .. `INF-AWS-010` | 10 | SageMaker notebook/domain/endpoint security, Bedrock invocation logging, agent guardrails, guardrail PII/content filters, Knowledge Base encryption, wildcard AI IAM policies, AI S3 public-access block & KMS |
| **GCP Vertex AI** | `INF-GCP-001` .. `INF-GCP-005` | 5 | Workbench/notebook public IP & default Compute Engine SA, Vertex AI endpoint/index CMEK & private peering, public/non-uniform AI GCS buckets, Shielded VM settings |
| **Azure AI** | `INF-AZR-001` .. `INF-AZR-005` | 5 | OpenAI/AIServices public network access, static local API key auth, CMK encryption, Azure ML workspace HBI & isolated image builds, outbound egress restrictions |
| **K8s & LLM Runtimes** | `INF-K8S-001` .. `INF-K8S-003` | 3 | Publicly exposed Ollama/vLLM/TGI/LiteLLM/Ray/Triton runtimes, privileged/root/`hostNetwork`/sensitive `hostPath` pods, hardcoded AI provider API keys |
| **Vector Databases** | `INF-VDB-001` .. `INF-VDB-003` | 3 | Public unauthenticated Qdrant/Milvus/Weaviate/Chroma/pgvector, OpenSearch Serverless public/AWS-owned key policies, missing TLS in transit |
| **MLOps & GPU** | `INF-MLO-001` .. `INF-MLO-004` | 4 | Unpinned HF model revisions & `:latest` ML tags, unsafe deserialization (`trust_remote_code`/`ALLOW_PICKLE`), exposed Ray/MLflow/Jupyter/Gradio/ComfyUI control planes, missing GPU/memory limits |
| **CI/CD & OIDC** | `INF-CICD-001` .. `INF-CICD-004` | 4 | `pull_request_target` + Cloud OIDC / untrusted checkout, overly broad GitHub OIDC IAM trust `sub` conditions, unpinned GitHub Actions, `write-all` / secret leaks |
| **Attack Chains** | `INF-CHN-001` .. `INF-CHN-006` | 6 | Cross-resource multi-hop graph detections (see below) |

## Cross-Resource Attack Chains (6 Chains)

| Rule ID | Severity | Attack Path | Impact |
| :--- | :---: | :--- | :--- |
| `INF-CHN-001` | CRITICAL | Public Notebook → Over-Privileged IAM Role / SA → Training or RAG Bucket | Single compromised notebook enables bulk model/RAG data theft or poisoning. |
| `INF-CHN-002` | CRITICAL | Unprotected Bedrock Agent (no guardrails) → Broad Tool Execution Role | Prompt injection escalates directly into unauthorized Lambda or S3 mutations. |
| `INF-CHN-003` | CRITICAL | Public Unauthenticated Vector DB (no TLS) ↔ LLM/RAG Service (or Bedrock KB + public OpenSearch Serverless) | External attackers can poison RAG context and intercept embeddings in transit. |
| `INF-CHN-004` | CRITICAL | Public LLM Inference/Proxy Service + Hardcoded AI Provider API Keys | Immediate credential abuse and financial DoS (model/API jacking). |
| `INF-CHN-005` | CRITICAL | Untrusted `pull_request_target` GitHub Workflow → Broad Terraform OIDC Role → Cloud AI/S3/Bedrock | Fork PRs hijack cloud AI credentials and mutate models or RAG data. |
| `INF-CHN-006` | CRITICAL | Public MLOps/LLM Service → Unsafe Deserialization (`trust_remote_code`) → Privileged Container | Unauthenticated model-loading RCE escalates directly to host breakout. |

## Governance & `.infera.yml`

```yaml
fail_on: high
strict_suppressions: true

exclude_paths:
  - "**/.terraform/**"
  - "**/node_modules/**"

disabled_rules: []

custom_rules_dirs:
  - examples/custom_rules

suppressions:
  - rule_id: INF-AZR-002
    resource: azurerm_cognitive_account.openai
    reason: "Entra ID migration tracked in SEC-104"
    expires: 2027-06-30
```

## CLI Reference & Exit Codes

| Command | Purpose |
| :--- | :--- |
| `infera scan <path>` | Scan a directory or file (`--format [terminal\|sarif\|json\|markdown\|html\|diff]`, `--output`, `--severity`, `--fail-on`, `--config`, `--exclude`, `--rules-dir`, `--var-file`, `--include-chains/--no-chains`). |
| `infera rules` | Display all 40 built-in rules (plus optional `--rules-dir`, filterable by `--provider` and `--severity`). |
| `infera init` | Create a starter `.infera.yml` file. |
| `infera version` | Print version and loaded rule count. |

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Scan completed with zero unsuppressed findings meeting or exceeding `--fail-on`. |
| `1` | One or more unsuppressed findings met or exceeded `--fail-on`. |
| `2` | Invalid arguments, malformed `.infera.yml`, invalid custom YAML rule, or missing target path. |

## Security & Contributing

- **Vulnerability Disclosure:** See [SECURITY.md](SECURITY.md).
- **Contributing & Adding Rules:** See [CONTRIBUTING.md](CONTRIBUTING.md).
- **License:** [MIT](LICENSE) — Copyright (c) 2026 Youness Moufleh.
