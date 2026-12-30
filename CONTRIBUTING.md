# Contributing to Infera

Pull requests for new rules, parser fixes, compliance mappings, and documentation updates are welcome.

## Development Setup

```bash
git clone https://github.com/cyberlynxxx/infera.git
cd infera
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Adding a Built-In Rule

1. **Choose the rule module** under `src/infera/rules/`:
   - `aws_ai.py` (`INF-AWS-*`)
   - `gcp_ai.py` (`INF-GCP-*`)
   - `azure_ai.py` (`INF-AZR-*`)
   - `k8s_llm.py` (`INF-K8S-*`)
   - `vector_db.py` (`INF-VDB-*`)
   - `mlops.py` (`INF-MLO-*`)
   - `cicd_ai.py` (`INF-CICD-*`)
   - `agentic_ai.py` (`INF-AGT-*`)
   - `iac_state_cfn.py` (`INF-STF-*`)
   - `dockerfile_ai.py` (`INF-DCK-*`)
   - `python_ai.py` (`INF-APP-*`)
   - `iam_escalation.py` (`INF-IAM-*`)
   - `finops_gpu.py` (`INF-FIN-*`)
   - `ts_js_ai.py` (`INF-TS-*`)
   - `network_ai.py` (`INF-NET-*`)
   - `supply_chain_taint.py` (`INF-SUP-*`)
   - `prompt_agent_audit.py` (`INF-PRM-*`)
   - `secrets_ci_multi.py` (`INF-SEC-*`)
   - `data_governance_ai.py` (`INF-DAT-*`)
   - `kustomize_crossfile.py` (`INF-KST-*`, `INF-XFL-*`)
   - `attack_chains.py` (`INF-CHN-*`)
2. **Define metadata and logic:**
   - Unique `rule_id`, `title`, `severity`, `provider`, `target_types`, `compliance` (`owasp_llm` and `mitre_atlas`), `description`, and `remediation` (`steps` and `patch_snippet`).
   - Operate on normalized `ResourceNode` attributes and `InfrastructureGraph` edges rather than regex-parsing HCL or YAML structure.
   - Register the rule in the module's `register_*_rules(registry)` function.
3. **Add compliance mappings** in `src/infera/compliance/frameworks.py` (`_EXTRA_FRAMEWORK_MAP`) covering `nist`, `eu_ai_act`, and `iso42001`.
4. **Add True Positive and True Negative fixtures** proving the rule fires on vulnerable configs and stays silent on compliant configs.
5. **Update rule-count assertions** in `tests/test_sarif_output.py`, `tests/test_cli_e2e.py`, and `.github/workflows/ci.yml`.

## Pre-PR Checklist

All commands must pass with zero errors:

```bash
ruff check src tests
mypy --strict src
pytest -v
infera rules
```

## Commit Style

Use concise conventional commits, e.g. `feat(rules): add INF-AWS-014 for ...`, `fix(ci): ...`, `docs: ...`.
