# Infera

[![CI](https://github.com/cyberlynxxx/infera/actions/workflows/ci.yml/badge.svg)](https://github.com/cyberlynxxx/infera/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-0969DA)](https://sarifweb.azurewebsites.net/)
[![Version](https://img.shields.io/badge/version-2.0.0-222222)](https://github.com/cyberlynxxx/infera/releases)

Offline static security scanner for Cloud, IaC, MLOps, and Agentic AI infrastructure. Infera parses Terraform, CloudFormation, Helm, Kubernetes, Docker Compose, GitHub Actions, and MCP configs into a dependency graph, detects multi-hop attack paths instead of isolated lint issues, and ranks fixes by chokepoint impact.

Zero network calls, zero cloud credentials, no `terraform` or `helm` binaries required.

![Infera CLI Output](docs/demo.svg)

## Why graph-based scanning matters

Most IaC scanners emit flat findings. Knowing an S3 bucket lacks a public access block, an IAM role has `s3:*`, and a SageMaker notebook has `DirectInternetAccess` enabled produces three separate tickets with no hint of how they connect.

Infera builds a cross-resource graph across files and formats, links entry points through IAM roles, service accounts, OIDC trusts, and MCP servers to data stores and credentials, then identifies the chokepoint nodes where a single fix breaks the largest share of attack chains.

## Installation

Install directly from GitHub (PyPI publishing for `infera-sec` is planned once real-world testing stabilizes):

```bash
pip install git+https://github.com/cyberlynxxx/infera.git
```

Requires Python 3.11 or newer. Runtime dependencies: `python-hcl2`, `PyYAML`, `typer`, `rich`, and `pydantic>=2.0`.

## Quickstart

```bash
# Scan a directory with Blast Radius score, chokepoints, and attack chains
infera scan examples/ --rules-dir examples/custom_rules

# Generate a single-file offline HTML report
infera scan examples/ --format html --output report.html

# Audit controls across all five frameworks
infera compliance examples/ --framework all --format terminal

# Preview or apply surgical fixes (re-parses edited files and rolls back on error)
infera fix examples/vulnerable_aws_rag/ --dry-run
infera fix path/to/infra/ --apply

# List all 60 built-in rules
infera rules
```

## Supported targets

| Target | What Infera parses |
| :--- | :--- |
| Terraform | `.tf`, `tfplan.json`, cross-file `variables.tf`, `locals.tf`, `*.tfvars`, `*.auto.tfvars`, `--var-file`, recursive local `module` blocks with cycle detection, `backend` blocks, and `*.tfstate` / `*.tfstate.backup` files. |
| CloudFormation / SAM | YAML and JSON templates with `Parameters` defaults and intrinsic functions (`!Ref`, `!GetAtt`, `!Sub`, `!Join`, `!FindInMap`), mapped to canonical AWS AI, IAM, and S3 resource nodes. |
| Helm charts | Offline rendering of `Chart.yaml`, `values.yaml` (plus `--values <file>`), and `templates/*.yaml` handling `.Values`, `default`, `quote`, `if/else/end`, and `toYaml \| nindent`. |
| Kubernetes | Multi-document YAML for Deployments, Pods, StatefulSets, Services, Ingresses, and RBAC. |
| Docker Compose | LLM inference runtimes, vector databases, MLOps services, exposed ports, environment secrets, and mounts. |
| GitHub Actions | `.github/workflows/*.yml` triggers (`pull_request_target`), permissions, action SHA pinning, secret interpolation, and OIDC role references linked to Terraform IAM roles. |
| Agentic AI / MCP | `mcp.json`, `*mcp*.json`, `claude_desktop_config.json`, `litellm_config.yaml`, `dify*.yaml`, `open-webui*.yaml`, and `agents.yaml`. |

## Blast radius and chokepoint prioritization

Every scan classifies nodes as `entry_point`, `pivot`, `crown_jewel`, or `standard`, calculates a deterministic Blast Radius score (0-100, grade `A`-`F`), and ranks chokepoint nodes by the percentage of detected attack chains broken if that single resource is fixed:

```text
Blast Radius: 100/100 (Grade F) | Entry Points: 11 | Pivots: 12 | Crown Jewels: 10

Top Chokepoints (Remediation ROI):
  #1 aws_iam_role.sagemaker_rag_role — fixes 3 of 15 chains (20% reduction)
  #2 github_actions_workflow.deploy_ai — fixes 2 of 15 chains (13% reduction)
```

Use `--no-chokepoints` to omit the chokepoint section in terminal output.

## Offline HTML report

`infera scan . --format html --output report.html` writes a single self-contained HTML file with no external scripts, stylesheets, or font imports:

- Dark and Light themes (saved in `localStorage`) plus a clean `@media print` stylesheet for PDF export.
- **Overview:** Blast Radius arc gauge, proportional severity breakdown, clickable severity filters, top chokepoint table, and five-framework compliance snapshot.
- **Attack Graph:** 3-lane SVG swimlane layout (`Entry Points` -> `Pivots & Chokepoints` -> `Crown Jewels`) with cubic Bezier edges, mouse-wheel zoom, click-drag pan, chain selector, chokepoint highlight toggle, and a right-hand node inspector drawer.
- **Findings Explorer:** Search (`/` shortcut), severity/provider/framework/status filters, auto-fixable tags, accordion details, mapped controls, and copyable patch blocks.
- **Compliance Matrix:** Framework selector pills, pass/fail summary, and clickable failing rule badges that jump directly to the corresponding findings.

## Rule catalog (60 built-in rules)

| Domain | Rule IDs | Count | Checks |
| :--- | :--- | :---: | :--- |
| AWS AI | `INF-AWS-001` .. `INF-AWS-013` | 13 | SageMaker notebooks, domains, endpoint configs, lifecycle scripts, models, and feature groups; Bedrock invocation logging, agents, knowledge bases, guardrails, and customization jobs; wildcard AI IAM policies; AI S3 public-access block and KMS. |
| GCP Vertex AI | `INF-GCP-001` .. `INF-GCP-007` | 7 | Workbench/notebook public IP and service accounts; endpoint, index, tensorboard, metadata store, featurestore, and dataset CMEK/peering; AI GCS bucket IAM and UBLA; shielded instance flags. |
| Azure AI | `INF-AZR-001` .. `INF-AZR-008` | 8 | OpenAI/AIServices public network access, local auth, CMK, outbound restriction, and RAI policies; ML workspaces and compute instances; Azure AI Search exposure. |
| Kubernetes & LLM runtimes | `INF-K8S-001` .. `INF-K8S-003` | 3 | Exposed inference runtimes (`vLLM`, `Ollama`, `TGI`, `LiteLLM`, `Ray`, `Triton`); privileged/root/`hostNetwork`/`hostPath` workloads; hardcoded AI API keys. |
| Vector databases | `INF-VDB-001` .. `INF-VDB-003` | 3 | Public unauthenticated vector DBs (`Qdrant`, `Milvus`, `Weaviate`, `Chroma`, `pgvector`); OpenSearch Serverless policies; missing TLS in transit. |
| MLOps & GPU | `INF-MLO-001` .. `INF-MLO-004` | 4 | Unpinned HuggingFace revisions and `:latest` inference images; `trust_remote_code`/pickle deserialization; exposed Ray, MLflow, Jupyter, Gradio, and ComfyUI control planes; missing memory/GPU limits. |
| CI/CD & OIDC | `INF-CICD-001` .. `INF-CICD-004` | 4 | `pull_request_target` with OIDC or untrusted checkout; broad GitHub OIDC trust `sub` conditions; unpinned third-party Actions; `write-all` permissions and secret leaks. |
| Agentic AI & MCP | `INF-AGT-001` .. `INF-AGT-005` | 5 | Unauthenticated or plaintext remote MCP servers; unrestricted shell/filesystem tools; hardcoded secrets in MCP `env`; unauthenticated LiteLLM/OpenWebUI/Dify gateways; unrestricted code-execution or fetch tools. |
| State, backends & CFN | `INF-STF-001` .. `INF-STF-003` | 3 | Plaintext AI/cloud secrets in `.tfstate`; unencrypted remote Terraform backends; CloudFormation secret parameters missing `NoEcho: true`. |
| Attack chains | `INF-CHN-001` .. `INF-CHN-010` | 10 | Multi-hop graph detections listed below. |

### Attack chains

| Rule ID | Path |
| :--- | :--- |
| `INF-CHN-001` | Public notebook -> over-privileged IAM role/SA -> training or RAG bucket |
| `INF-CHN-002` | Bedrock agent without guardrails -> broad tool execution role |
| `INF-CHN-003` | Public unauthenticated vector DB without TLS <-> LLM/RAG service |
| `INF-CHN-004` | Public inference/proxy service + hardcoded AI provider API keys |
| `INF-CHN-005` | `pull_request_target` workflow -> broad Terraform OIDC role -> cloud AI permissions |
| `INF-CHN-006` | Public MLOps/LLM service -> unsafe deserialization -> privileged container |
| `INF-CHN-007` | Public AI gateway/UI -> unauthenticated or over-privileged MCP server |
| `INF-CHN-008` | Plaintext `.tfstate` secrets + unencrypted backend -> cloud AI resources |
| `INF-CHN-009` | CloudFormation public AI stack -> over-privileged IAM role -> S3 RAG bucket |
| `INF-CHN-010` | Helm public LLM runtime -> unauthenticated vector DB |

## Enterprise CI workflows

### Baselines and PR diff scanning

Adopt Infera on existing repositories without blocking merges on legacy debt:

```bash
# 1. Record current findings with line-shift-resilient SHA-256 fingerprints
infera baseline create . --output .infera-baseline.json

# 2. Fail CI only on new unsuppressed findings or attack chains
infera scan . --baseline .infera-baseline.json

# 3. Scope PR feedback to files changed since origin/main (keeps full graph context)
infera scan . --git-diff origin/main --format markdown
```

### Custom YAML policy rules

Author organization-specific checks in YAML and load them with `--rules-dir` or `custom_rules_dirs` in `.infera.yml`:

```bash
infera scan examples/ --rules-dir examples/custom_rules
infera rules --rules-dir examples/custom_rules
```

See `examples/custom_rules/` for working examples (`ORG-AI-001` approved regions, `ORG-AI-002` required cost-center/owner tags).

### Compliance audits

Map scan findings to OWASP LLM Top 10 (2025), MITRE ATLAS, NIST AI RMF 1.0, EU AI Act, and ISO/IEC 42001:

```bash
infera compliance . --framework all --format terminal
infera compliance . --framework nist --format json --output nist-audit.json
```

### Safe auto-fix

`infera fix` defaults to `--dry-run`. Under `--apply`, it patches supported attributes in place, re-parses each modified file with the matching parser, and rolls back the file automatically if re-parsing fails:

```bash
infera fix path/to/infra/ --dry-run
infera fix path/to/infra/ --apply --rule INF-AWS-001
```

### Governance (`.infera.yml` and inline ignores)

Run `infera init` to generate a starter `.infera.yml`:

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

Expired suppressions automatically re-activate the finding and print a warning. Inline suppressions require a `reason`:

```hcl
resource "aws_sagemaker_notebook_instance" "sandbox" { # infera:ignore INF-AWS-002 reason="Isolated sandbox"
  name = "sandbox"
}
```

### GitHub Actions SARIF upload

```yaml
name: Infera Security Scan
on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  infera:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"
      - run: pip install git+https://github.com/cyberlynxxx/infera.git
      - name: Run Infera scan
        run: |
          set +e
          infera scan . --format sarif --output infera.sarif
          RC=$?
          set -e
          if [ "$RC" -eq 2 ]; then exit 2; fi
      - uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: infera.sarif
```

## CLI reference

| Command | Options and behavior |
| :--- | :--- |
| `infera scan <path>` | `--format [terminal\|sarif\|json\|markdown\|html\|diff]`, `--output`, `--severity`, `--fail-on`, `--config`, `--exclude`, `--rules-dir`, `--var-file`, `--values`, `--baseline`, `--git-diff`, `--chokepoints/--no-chokepoints`, `--workers`, `--include-chains/--no-chains`. |
| `infera baseline create <path>` | Write `.infera-baseline.json` with deterministic SHA-256 fingerprints. |
| `infera compliance <path>` | `--framework [all\|owasp\|atlas\|nist\|eu-ai-act\|iso42001]`, `--format [terminal\|json\|markdown\|html]`, `--output`. |
| `infera fix <path>` | `--dry-run` (default) or `--apply`, `--rule`, `--severity`. |
| `infera rules` | List built-in rules plus optional `--rules-dir`, filterable by `--provider` and `--severity`. |
| `infera init` | Write a starter `.infera.yml`. |
| `infera version` | Print version and loaded rule count. |

Exit codes: `0` clean (or all findings baselined/suppressed below `--fail-on`), `1` unsuppressed findings met or exceeded `--fail-on`, `2` invalid arguments, config, or unreadable target path.

## License and security

- Security policy and disclosure: [SECURITY.md](SECURITY.md)
- Contributing guide: [CONTRIBUTING.md](CONTRIBUTING.md)
- License: [MIT](LICENSE), Copyright (c) 2026 Youness Moufleh.
