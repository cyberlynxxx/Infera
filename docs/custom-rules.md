# Custom Rules (Policy Engine v2)

Write organization-specific security rules in YAML without modifying Python code. Load them with `--rules-dir <path>` on `infera scan` / `infera rules`, or list directories under `custom_rules_dirs` in `.infera.yml`.

## Nested Boolean Combinators

Rules support legacy flat keys (`all_of`, `any_of`, `none_of`) as well as composable nested boolean combinators (`all`, `any`, `not`) and `compliance_tags`.

```yaml
id: ORG-AI-010
title: Public Azure AI endpoint outside approved region
severity: high
provider: azure
compliance_tags:
  owasp_llm: [LLM06]
  mitre_atlas: [AML.T0040]
description: Public or local-auth Azure AI accounts must stay in eastus.
remediation:
  - Move the resource to eastus or disable public network access.
match:
  resource_types:
    - azurerm_cognitive_account
  all:
    - any:
        - field: properties.public_network_access_enabled
          operator: equals
          value: true
        - field: properties.local_auth_enabled
          operator: equals
          value: true
    - not:
        - field: properties.location
          operator: equals
          value: eastus
```

Supported leaf operators: `exists`, `not_exists`, `equals`, `not_equals`, `contains`, `not_contains`, `regex`, `in`, `not_in`.

## Graph-Aware Policies

Use `graph_match` to express multi-hop policies across the dependency graph (see `examples/custom_rules/org_ai_003_public_to_storage_graph.yml`).

```yaml
graph_match:
  source_types: [aws_sagemaker_notebook_instance, google_workbench_instance]
  require_exposure: true
  edge_types: [assumes_role, attaches_policy, accesses_storage]
  target_types: [aws_s3_bucket, google_storage_bucket]
  max_hops: 3
```

## Testing Custom Rules (`infera test-rules`)

Place True Positive and True Negative fixtures under `<rules_dir>/fixtures/<RULE_ID>/`:

- True Positive filenames contain `vuln` or end with `_tp` (or `tp`).
- True Negative filenames contain `secure`, `safe`, or end with `_tn` (or `tn`).

Run the test runner in CI:

```bash
infera test-rules examples/custom_rules
infera test-rules examples/custom_rules --format json
```

Exit codes: `0` when all fixture assertions pass, `1` when any assertion fails, `2` on invalid schema or missing path.
