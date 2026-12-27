"""GitHub Actions CI/CD and Cloud OIDC AI supply-chain rules (INF-CICD-001 .. INF-CICD-004)."""

from __future__ import annotations

import re
from typing import Any

from infera.graph.analyzer import find_hardcoded_secrets
from infera.models.finding import (
    ComplianceMapping,
    Finding,
    RemediationPatch,
    RuleMetadata,
    Severity,
)
from infera.models.graph import InfrastructureGraph
from infera.models.resource import CloudProvider, ResourceNode
from infera.parsers.hcl_normalizer import as_list
from infera.parsers.iam_policy import extract_assume_role_statements
from infera.rules.registry import RuleRegistry

_SHA_PIN_RE = re.compile(r"^[0-9a-fA-F]{40}$")
_SECRET_ECHO_RE = re.compile(r"\becho\b[^;\n]*\$\{\{\s*secrets\.")
_OIDC_ACTIONS = (
    "aws-actions/configure-aws-credentials",
    "google-github-actions/auth",
    "azure/login",
)
_PR_HEAD_CHECKOUT_RE = re.compile(r"github\.event\.pull_request\.head\.(sha|ref)", re.IGNORECASE)
_AI_SECRET_KEY_TOKENS = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "HF_TOKEN",
    "GEMINI_API_KEY",
    "PINECONE_API_KEY",
    "COHERE_API_KEY",
    "AZURE_OPENAI_API_KEY",
)


def _make_finding(
    meta: RuleMetadata,
    node: ResourceNode,
    evidence: str,
) -> Finding:
    return Finding(
        rule_id=meta.rule_id,
        title=meta.title,
        severity=meta.severity,
        provider=meta.provider,
        resource_id=node.id,
        resource_address=node.address,
        resource_type=node.resource_type,
        location=node.location,
        compliance=meta.compliance,
        description=meta.description,
        evidence=evidence,
        remediation=meta.remediation,
    )


INF_CICD_001 = RuleMetadata(
    rule_id="INF-CICD-001",
    title="Unsafe pull_request_target Trigger With Cloud OIDC or Untrusted Checkout",
    severity=Severity.CRITICAL,
    provider=CloudProvider.CICD,
    target_types=["github_actions_workflow"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "A GitHub Actions workflow uses `pull_request_target` combined with `id-token: write`, "
        "a Cloud OIDC authentication action, or an untrusted PR head checkout "
        "(`github.event.pull_request.head.*`), enabling fork pull requests to hijack cloud AI credentials."
    ),
    remediation=RemediationPatch(
        steps=[
            "Replace `pull_request_target` with `pull_request` for untrusted code evaluation.",
            "Remove `id-token: write` and cloud OIDC auth steps from PR-triggered jobs; gate deployments on protected `push` / `environment` workflows.",
        ],
        patch_snippet=(
            "on:\n"
            "  pull_request:\n"
            "    branches: [main]\n"
            "permissions:\n"
            "  contents: read"
        ),
    ),
)

INF_CICD_002 = RuleMetadata(
    rule_id="INF-CICD-002",
    title="Overly Broad GitHub OIDC Trust Policy on AI/ML IAM Role",
    severity=Severity.CRITICAL,
    provider=CloudProvider.AWS,
    target_types=["aws_iam_role"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0044"]),
    description=(
        "A Terraform IAM role trusting GitHub OIDC (`token.actions.githubusercontent.com`) "
        "uses an overly broad `sub` claim condition (`*`, `repo:org/*`, or missing branch/environment "
        "restriction), allowing arbitrary repositories or forks to assume the AI/ML role."
    ),
    remediation=RemediationPatch(
        steps=[
            "Restrict `token.actions.githubusercontent.com:sub` using `StringEquals` to an exact repository and branch or protected environment.",
            "Ensure `token.actions.githubusercontent.com:aud` equals `sts.amazonaws.com`.",
        ],
        patch_snippet=(
            'Condition = {\n'
            '  StringEquals = {\n'
            '    "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"\n'
            '    "token.actions.githubusercontent.com:sub" = "repo:my-org/my-repo:ref:refs/heads/main"\n'
            "  }\n"
            "}"
        ),
    ),
)

INF_CICD_003 = RuleMetadata(
    rule_id="INF-CICD-003",
    title="GitHub Action Not Pinned to Immutable 40-Character Commit SHA",
    severity=Severity.HIGH,
    provider=CloudProvider.CICD,
    target_types=["github_actions_workflow"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "A third-party GitHub Action in a workflow handling AI/cloud infrastructure is pinned "
        "to a mutable branch or tag (`@main`, `@v1`, `@v4`) instead of a full 40-character "
        "commit SHA, creating supply-chain hijacking exposure."
    ),
    remediation=RemediationPatch(
        steps=[
            "Pin every third-party `uses:` reference to a full 40-character commit SHA with an inline version comment.",
        ],
        patch_snippet=(
            "uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2"
        ),
    ),
)

INF_CICD_004 = RuleMetadata(
    rule_id="INF-CICD-004",
    title="GitHub Workflow Grants write-all Permissions or Leaks AI Secrets",
    severity=Severity.HIGH,
    provider=CloudProvider.CICD,
    target_types=["github_actions_workflow"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "A workflow grants overly broad `permissions: write-all`, prints secrets via shell "
        "interpolation (`echo ${{ secrets.* }}`), or embeds hardcoded AI provider API keys "
        "in plaintext workflow `env`."
    ),
    remediation=RemediationPatch(
        steps=[
            "Replace `permissions: write-all` with least-privilege scopes (`contents: read`).",
            "Never interpolate `${{ secrets.* }}` inside `echo` or shell commands; pass via step `env:`.",
            "Remove all plaintext AI API keys from workflow files and rotate exposed keys.",
        ],
        patch_snippet=(
            "permissions:\n"
            "  contents: read\n"
            "env:\n"
            "  OPENAI_API_KEY: ${{ secrets.OPENAI_API_KEY }}"
        ),
    ),
)


def _has_id_token_write(perms: Any) -> bool:
    if isinstance(perms, str) and perms.strip().lower() == "write-all":
        return True
    if isinstance(perms, dict):
        return str(perms.get("id-token", "")).strip().lower() == "write"
    return False


def is_untrusted_pr_target_oidc_workflow(node: ResourceNode) -> tuple[bool, str]:
    """Shared predicate identifying pull_request_target + OIDC / untrusted checkout."""
    triggers = [str(t).lower() for t in as_list(node.attributes.get("triggers"))]
    if "pull_request_target" not in triggers:
        return (False, "")

    reasons: list[str] = []
    if _has_id_token_write(node.attributes.get("permissions")):
        reasons.append("id-token: write at workflow level")

    for job in as_list(node.attributes.get("jobs")):
        if not isinstance(job, dict):
            continue
        if _has_id_token_write(job.get("permissions")):
            reasons.append(f"job '{job.get('id')}' sets id-token: write")
        for step in as_list(job.get("steps")):
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses", "")).lower()
            if any(act in uses for act in _OIDC_ACTIONS):
                reasons.append(f"OIDC auth action '{step.get('uses')}'")
            with_str = str(step.get("with", ""))
            if _PR_HEAD_CHECKOUT_RE.search(with_str):
                reasons.append("checks out untrusted github.event.pull_request.head")

    return (bool(reasons), "; ".join(dict.fromkeys(reasons)))


def has_broad_github_oidc_trust(role_node: ResourceNode, graph: InfrastructureGraph) -> tuple[bool, str]:
    """Shared predicate detecting overly broad GitHub OIDC trust conditions on aws_iam_role."""
    stmts = extract_assume_role_statements(role_node, graph)
    for stmt in stmts:
        if stmt.get("Effect", "Allow").lower() != "allow":
            continue
        principal = stmt.get("Principal")
        fed_vals: list[str] = []
        if isinstance(principal, dict):
            fed_vals = [str(x).lower() for x in as_list(principal.get("Federated"))]
        if not any("token.actions.githubusercontent.com" in f for f in fed_vals):
            continue

        condition = stmt.get("Condition")
        if not isinstance(condition, dict) or not condition:
            return (True, "GitHub OIDC trust policy has no Condition block restricting `sub`")

        sub_values: list[str] = []
        for _op, cond_map in condition.items():
            if not isinstance(cond_map, dict):
                continue
            for ck, cv in cond_map.items():
                if "token.actions.githubusercontent.com:sub" in str(ck).lower():
                    sub_values.extend(str(x) for x in as_list(cv))

        if not sub_values:
            return (True, "GitHub OIDC trust policy omits token.actions.githubusercontent.com:sub constraint")

        for sub in sub_values:
            cleaned = sub.strip()
            if cleaned == "*" or cleaned.endswith("/*") or cleaned.endswith(":*"):
                return (True, f"overly broad GitHub OIDC sub condition: '{cleaned}'")
            # Require branch/ref/environment restriction after repo:<org>/<repo>:
            if cleaned.startswith("repo:") and cleaned.count(":") < 2:
                return (True, f"GitHub OIDC sub condition lacks branch/env constraint: '{cleaned}'")
            if cleaned.startswith("repo:") and "*" in cleaned:
                return (True, f"wildcard in GitHub OIDC sub condition: '{cleaned}'")

    return (False, "")


def _eval_cicd_001(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    hit, ev = is_untrusted_pr_target_oidc_workflow(node)
    return [_make_finding(INF_CICD_001, node, ev)] if hit else []


def _eval_cicd_002(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    hit, ev = has_broad_github_oidc_trust(node, graph)
    return [_make_finding(INF_CICD_002, node, ev)] if hit else []


def _eval_cicd_003(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    unpinned: list[str] = []
    for entry in as_list(node.attributes.get("actions")):
        if not isinstance(entry, dict):
            continue
        uses = str(entry.get("uses", "")).strip()
        if not uses or uses.startswith("./") or uses.startswith("docker://"):
            continue
        if "@" not in uses:
            unpinned.append(uses)
            continue
        ref = uses.rsplit("@", 1)[1].strip()
        if not _SHA_PIN_RE.match(ref):
            unpinned.append(uses)
    if unpinned:
        return [
            _make_finding(
                INF_CICD_003,
                node,
                f"unpinned actions: {', '.join(dict.fromkeys(unpinned))}",
            )
        ]
    return []


def _eval_cicd_004(node: ResourceNode, graph: InfrastructureGraph) -> list[Finding]:
    issues: list[str] = []
    perms = node.attributes.get("permissions")
    if isinstance(perms, str) and perms.strip().lower() == "write-all":
        issues.append("workflow sets permissions: write-all")

    wf_env = node.attributes.get("env", {})
    if isinstance(wf_env, dict):
        for k, v in wf_env.items():
            if (
                any(tok in str(k).upper() for tok in _AI_SECRET_KEY_TOKENS)
                and "${{" not in str(v)
                and len(str(v).strip()) >= 8
            ):
                issues.append(f"plaintext secret in workflow env {k}")

    for job in as_list(node.attributes.get("jobs")):
        if not isinstance(job, dict):
            continue
        jperms = job.get("permissions")
        if isinstance(jperms, str) and jperms.strip().lower() == "write-all":
            issues.append(f"job '{job.get('id')}' sets permissions: write-all")
        jenv = job.get("env", {})
        if isinstance(jenv, dict):
            for k, v in jenv.items():
                if (
                    any(tok in str(k).upper() for tok in _AI_SECRET_KEY_TOKENS)
                    and "${{" not in str(v)
                    and len(str(v).strip()) >= 8
                ):
                    issues.append(f"plaintext secret in job '{job.get('id')}' env {k}")
        for step in as_list(job.get("steps")):
            if not isinstance(step, dict):
                continue
            run_script = str(step.get("run", ""))
            if _SECRET_ECHO_RE.search(run_script):
                issues.append(f"secret interpolated in shell echo in job '{job.get('id')}'")
            senv = step.get("env", {})
            if isinstance(senv, dict):
                for k, v in senv.items():
                    if (
                        any(tok in str(k).upper() for tok in _AI_SECRET_KEY_TOKENS)
                        and "${{" not in str(v)
                        and len(str(v).strip()) >= 8
                    ):
                        issues.append(f"plaintext secret in step env {k}")

    # Also detect high-confidence token prefixes via shared helper.
    for hit in find_hardcoded_secrets(node):
        if hit not in issues:
            issues.append(hit)

    if issues:
        return [_make_finding(INF_CICD_004, node, "; ".join(dict.fromkeys(issues)))]
    return []


def register_cicd_ai_rules(registry: RuleRegistry) -> None:
    """Register all CI/CD & OIDC AI supply-chain rules (INF-CICD-001 .. INF-CICD-004)."""
    registry.register_rule(INF_CICD_001, _eval_cicd_001)
    registry.register_rule(INF_CICD_002, _eval_cicd_002)
    registry.register_rule(INF_CICD_003, _eval_cicd_003)
    registry.register_rule(INF_CICD_004, _eval_cicd_004)
