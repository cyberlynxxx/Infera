# Contributing to Infera

Contributions—including new detection rules, parser improvements, documentation updates, and bug fixes—are welcome.

## Development Setup

```bash
git clone https://github.com/cyberlynxxx/infera.git
cd infera
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

## Adding a New Security Rule

Every rule in `infera` must adhere to deterministic, zero-false-positive engineering standards:

1. **Define metadata** in the appropriate module under `src/infera/rules/` (`aws_ai.py`, `gcp_ai.py`, `azure_ai.py`, `k8s_llm.py`, `vector_db.py`, or `attack_chains.py`):
   - Unique `rule_id` following `INF-<DOMAIN>-<NNN>`
   - `title`, `severity`, `provider`, `target_types`
   - `compliance` mapped to **OWASP Top 10 for LLM Applications** (`LLMxx`) and **MITRE ATLAS** (`AML.Txxxx`)
   - Concise `description` and actionable `remediation` with `steps` and a copy-paste `patch_snippet`
2. **Implement the evaluator** operating strictly on normalized `ResourceNode` attributes and `InfrastructureGraph` edges (avoid regex parsing of HCL/YAML structure).
3. **Register the rule** in the module's `register_*_rules(registry)` function so it appears in `infera rules` and SARIF 2.1.0 output.
4. **Add both test fixtures:**
   - A **True Positive** (vulnerable) fixture asserting the rule fires with accurate location and evidence.
   - A **True Negative** (compliant) fixture asserting zero false positives.
5. **Update tests** (including total rule count assertions in `tests/test_sarif_output.py` and `tests/test_cli_e2e.py`).

## Pre-PR Verification Checklist

All checks must pass with zero errors before submitting a pull request:

```bash
ruff check src tests
mypy --strict src
pytest -v
infera rules
```

## Commit Style

Use concise conventional commits (for example: `feat(rules): add INF-AWS-009 for ...`, `fix(parser): handle ...`, `docs: update ...`).
