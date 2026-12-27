# Infera (`infera-sec`)

[![CI](https://github.com/cyberlynxxx/infera/actions/workflows/ci.yml/badge.svg)](https://github.com/cyberlynxxx/infera/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-0969DA)](https://sarifweb.azurewebsites.net/)
[![OWASP LLM & MITRE ATLAS](https://img.shields.io/badge/frameworks-OWASP%20LLM%20%7C%20MITRE%20ATLAS-6F42C1)](#rule-catalog-28-rules)

**Infera** is a 100% offline, deterministic static security scanner engineered specifically for **Cloud AI & LLM infrastructure** (AWS Bedrock, AWS SageMaker, GCP Vertex AI, Azure OpenAI/AI Services, Vector Databases, Kubernetes GPU workloads, and Docker Compose stacks).
Instead of naive regex hacks, it parses real IaC and runtime configurations into a **Cross-Resource Dependency Graph** to catch multi-hop AI attack chains, emit **SARIF 2.1.0** reports, and provide copy-paste remediation patches—with zero network calls and zero cloud credentials.

![Infera Terminal Output](docs/demo.svg)

## Quickstart

```bash
pip install infera-sec

# Scan a repository or directory
infera scan .

# List all 28 security rules
infera rules

# Generate a starter .infera.yml governance config
infera init
```

## GitHub Actions Integration

Add Infera to your CI workflow to surface AI infrastructure findings and multi-hop attack chains directly in the GitHub **Security** tab:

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

      - name: Run Infera Scan
        uses: cyberlynxxx/infera@v0.1.0
        with:
          path: infrastructure/
          fail-on: high
          sarif-file: infera.sarif
          upload-sarif: "true"
```

Or run the CLI directly with `github/codeql-action/upload-sarif@v3`:

```yaml
      - name: Install and scan with Infera
        run: |
          pip install infera-sec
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
    A["IaC & Runtime Files (.tf, tfplan.json, K8s YAML, Compose, IAM JSON)"] --> B["Structured Parsers + HCL2 Normalizer"]
    B --> C["Normalized ResourceNodes"]
    C --> D["Cross-Resource Graph Builder"]
    D --> E["24 Resource Rules + 4 Attack Chain Rules"]
    E --> F["Governance & Expiring Suppressions"]
    F --> G["Terminal / SARIF 2.1.0 / JSON / Markdown"]
```

## Rule Catalog (28 Rules)

Every rule maps to **OWASP Top 10 for LLM Applications** and **MITRE ATLAS**, ships with actionable remediation guidance and patch snippets, and is verified against both True Positive and True Negative fixtures.

| Domain | Rule IDs | Count | Key Coverage |
| :--- | :--- | :---: | :--- |
| **AWS AI** | `INF-AWS-001` .. `INF-AWS-008` | 8 | SageMaker notebook internet/root access, VPC & KMS isolation, endpoint data capture encryption, Bedrock invocation logging, missing agent guardrails, Knowledge Base encryption, wildcard AI IAM policies |
| **GCP Vertex AI** | `INF-GCP-001` .. `INF-GCP-005` | 5 | Workbench/notebook public IP & default Compute Engine SA, Vertex AI endpoint/index CMEK & private peering, public/non-uniform AI GCS buckets, Shielded VM settings |
| **Azure AI** | `INF-AZR-001` .. `INF-AZR-005` | 5 | OpenAI/AIServices public network access, static local API key auth, CMK encryption, Azure ML workspace HBI & isolated image builds, outbound egress restrictions |
| **K8s & LLM Runtimes** | `INF-K8S-001` .. `INF-K8S-003` | 3 | Publicly exposed Ollama/vLLM/TGI/LiteLLM/Ray/Triton runtimes, privileged/root/`hostNetwork`/sensitive `hostPath` pods, hardcoded AI provider API keys & tokens |
| **Vector Databases** | `INF-VDB-001` .. `INF-VDB-003` | 3 | Public unauthenticated Qdrant/Milvus/Weaviate/Chroma/pgvector, OpenSearch Serverless public/AWS-owned key policies, missing TLS in transit |
| **Attack Chains** | `INF-CHN-001` .. `INF-CHN-004` | 4 | Cross-resource multi-hop graph detections (see below) |

## Cross-Resource Attack Chains

| Rule ID | Severity | Attack Path | Impact |
| :--- | :---: | :--- | :--- |
| `INF-CHN-001` | CRITICAL | Public Notebook → Over-Privileged IAM Role / SA → Training or RAG Bucket | Single compromised notebook enables bulk model/RAG data theft or poisoning. |
| `INF-CHN-002` | CRITICAL | Unprotected Bedrock Agent (no guardrails) → Broad Tool Execution Role | Prompt injection escalates directly into unauthorized Lambda or S3 mutations. |
| `INF-CHN-003` | CRITICAL | Public Unauthenticated Vector DB (no TLS) ↔ LLM/RAG Service (or Bedrock KB + public OpenSearch Serverless) | External attackers can poison RAG context and intercept embeddings in transit. |
| `INF-CHN-004` | CRITICAL | Public LLM Inference/Proxy Service + Hardcoded AI Provider API Keys | Immediate credential abuse and financial DoS (model/API jacking). |

## Governance & `.infera.yml`

Suppressions support explicit expiration dates and automatically re-activate (with warnings) once expired. Inline `# infera:ignore` directives require a `reason="..."` in strict mode.

```yaml
fail_on: high
strict_suppressions: true

exclude_paths:
  - "**/.terraform/**"
  - "**/node_modules/**"

disabled_rules: []

suppressions:
  - rule_id: INF-AZR-002
    resource: azurerm_cognitive_account.openai
    reason: "Entra ID migration tracked in SEC-104"
    expires: 2027-06-30
```

Inline ignore example:

```hcl
# infera:ignore INF-AWS-002 reason="Ephemeral isolated research sandbox"
resource "aws_sagemaker_notebook_instance" "sandbox" { ... }
```

## CLI Reference & Exit Codes

| Command | Purpose |
| :--- | :--- |
| `infera scan <path>` | Scan a directory or file (`--format [terminal\|sarif\|json\|markdown]`, `--output`, `--severity`, `--fail-on`, `--config`, `--exclude`, `--include-chains/--no-chains`). |
| `infera rules` | Display all 28 rules (filterable by `--provider` and `--severity`). |
| `infera init` | Create a starter `.infera.yml` file. |
| `infera version` | Print version and loaded rule count. |

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Scan completed with zero unsuppressed findings meeting or exceeding `--fail-on`. |
| `1` | One or more unsuppressed findings met or exceeded `--fail-on`. |
| `2` | Invalid arguments, malformed `.infera.yml`, or missing target path. |

## Security & Contributing

- **Vulnerability Disclosure:** See [SECURITY.md](SECURITY.md).
- **Contributing & Adding Rules:** See [CONTRIBUTING.md](CONTRIBUTING.md).
- **License:** [MIT](LICENSE) — Copyright (c) 2026 Youness Moufleh.
