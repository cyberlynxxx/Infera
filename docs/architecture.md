# Architecture

`infera` is an offline, deterministic static security engine for Cloud, IaC, Code, and AI infrastructure. It parses heterogeneous configuration and source files into a single directed graph, evaluates resource and multi-hop chain rules, computes exact remediation optima, and emits standard CI and audit artifacts without outbound network calls or cloud credentials.

## Pipeline Overview

```
discovery (os.walk + pruning)
  -> parallel file parsing (ThreadPoolExecutor + optional SHA-256 cache)
  -> workspace cross-file taint & shared-secret linker
  -> deterministic node sort
  -> GraphBuilder (IaC refs, IAM/RBAC escalation, NetworkPolicy reachability, Kustomize, code-to-cloud)
  -> RuleRegistry (100 resource rules + 30 attack-chain rules)
  -> suppressions + baseline + SHA-256 fingerprints
  -> Blast Radius, Brandes betweenness, dominators & exact minimum hitting-set optimizer
  -> Rustc-style code-snippet & confidence enrichment
  -> Reporters (terminal, SARIF 2.1.0, JSON, offline HTML, Mermaid/DOT, PR comment, CycloneDX 1.6 AI-BOM + VEX)
```

## Parsers (`src/infera/parsers/`)

- **Primary parsers (15):** `TerraformParser` (with `TerraformResolver` for `var`/`local`/`.tfvars`/ternary/local modules), `TFStateParser`, `HelmParser` (offline Go-template renderer), `CloudFormationParser` (`Parameters`, `!Ref`, `!GetAtt`, `!Sub`, `!Join`, `!FindInMap`), `KustomizeParser` (strategic merge + JSON6902 + `images` + `secretGenerator`), `KubernetesParser` (workloads, Services, Ingress, `NetworkPolicy`, RBAC), `DockerComposeParser`, `DockerfileParser`, `GitHubActionsParser`, `GitLabBitbucketCIParser`, `AgenticConfigParser` (`mcp.json`, `litellm_config.yaml`, `dify*.yaml`, `open-webui*.yaml`), `IAMPolicyParser`, `PythonASTParser` (stdlib `ast` + intra/interprocedural taint), `TSJSParser`, `ModelSupplyChainParser` (chat template SSTI, floating deps, legacy pickle weights).
- **Supplemental parsers (3):** `PromptAuditParser` (system prompts, agent loop/auto-approve guardrails, unredacted PII ingestion), `SecretsEntropyParser` (Shannon entropy + provider prefixes + optional `--scan-git-history`), `PulumiParser` (Python/TS resources).
- **Workspace pass:** `cross_file.py` indexes exported Python/TS sink functions and hardcoded shared config constants across modules to emit `cross_file_taint` and `cross_file_secret_config` nodes with multi-file `taint_trace` chains.

Every parser emits normalized `ResourceNode` records carrying exact POSIX file paths and line numbers.

## Cross-Resource Graph (`src/infera/graph/`)

- `builder.py` connects resources across Terraform references, IAM attachments, Kubernetes selectors/RBAC, Docker Compose links, GitHub Actions OIDC roles, Python/TS/Dockerfile-to-workload deployments, Kustomize overlays, cross-file taint pivots, and multi-repo references (`.infera-repo`).
- `iam_eval.py` evaluates AWS IAM `Deny` precedence, permissions boundaries, `iam:PassRole` + compute escalation, self-escalation, `sts:AssumeRole` chains, GCP token-creator impersonation, and K8s RBAC privilege escalation.
- `network_reachability.py` evaluates Kubernetes default-deny `NetworkPolicy` coverage (adding `lateral_movement` edges when absent), open cloud firewalls on AI/vector/DB ports, unrestricted egress, and IMDSv1 compute defaults.

## Exact Multi-Chokepoint Optimizer (`src/infera/graph/optimizer.py`)

Rather than ranking nodes strictly by raw alert count, `infera` computes:

1. **Directed Betweenness Centrality:** normalized Brandes shortest-path centrality across the infrastructure graph.
2. **Dominator Coverage:** fixed-point dominator sets rooted at a virtual super-entry connected to all `entry_point` nodes.
3. **Exact Minimum Hitting-Set (`k = 1..5`):** greedy warm-started branch-and-bound solver over chain bitmasks with admissible suffix-union and marginal-gain upper bounds. Produces an ordered `optimal_plan` and a cumulative `risk_curve` that matches `infera simulate --optimal <k>` exactly.

## Incremental Parallel Cache (`src/infera/engine/cache.py`)

When `--cache` is passed, per-file parse outcomes are stored under `.infera-cache/v5.json`, keyed by POSIX relative path, file SHA-256 digest, and `infera.__version__`. Updates write atomically via a temporary file and `os.replace`. Parsing runs safely across `--workers N` while final node and finding sorting guarantees byte-identical outputs across cold, warm, and parallel runs.

## Offline Security Model

- Zero runtime outbound network calls and zero cloud SDK credentials.
- YAML loaded via `yaml.SafeLoader`; Python parsed via stdlib `ast` without importing or executing target code.
- Offline HTML dashboard (`--format html`) embeds zero external `<script>`, `<link>`, or `@import` URLs.
- Local workbench (`infera ui`) binds to `127.0.0.1` by default and enforces a per-session random `X-Infera-Token` CSRF header on every `POST` route.
