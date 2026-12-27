"""Offline AWS IAM, GCP IAM, and Kubernetes RBAC effective permission & escalation engine."""

from __future__ import annotations

import fnmatch
import re
from typing import Any

from pydantic import BaseModel, Field

from infera.models.graph import EdgeType, InfrastructureGraph, ResourceEdge
from infera.models.resource import ResourceNode
from infera.parsers.hcl_normalizer import as_list, as_str, extract_terraform_references
from infera.parsers.iam_policy import extract_assume_role_statements, extract_iam_statements

_SELF_ESCALATION_ACTIONS = (
    "iam:putrolepolicy",
    "iam:attachrolepolicy",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:updateassumerolepolicy",
    "iam:createaccesskey",
)

_PASSROLE_COMPUTE_ACTIONS = (
    "sagemaker:createnotebookinstance",
    "sagemaker:createtrainingjob",
    "bedrock:createagent",
    "ec2:runinstances",
)

_GCP_ESCALATION_ROLES = frozenset(
    {
        "roles/owner",
        "roles/editor",
        "roles/iam.serviceaccounttokencreator",
        "roles/iam.serviceaccountkeyadmin",
        "roles/iam.serviceaccountuser",
    }
)

_K8S_ESCALATION_VERBS = frozenset({"impersonate", "bind", "escalate", "*"})

_AWS_ACCOUNT_RE = re.compile(r"arn:aws[a-z-]*:iam::(\d{12}):")


def action_matches(pattern: str, action: str) -> bool:
    """Case-insensitive AWS IAM wildcard action matching (`*`, `*:*`, `s3:Get*`, `iam:*`)."""
    p = pattern.strip().lower()
    a = action.strip().lower()
    if p in {"*", "*:*"}:
        return True
    return fnmatch.fnmatchcase(a, p)


def _resource_matches(pattern: str, resource: str) -> bool:
    p = pattern.strip()
    r = resource.strip()
    if p == "*" or r == "*":
        return True
    return fnmatch.fnmatchcase(r.lower(), p.lower())


def _statement_matches_action(stmt: dict[str, Any], action: str) -> bool:
    actions = [str(x) for x in as_list(stmt.get("Action"))]
    not_actions = [str(x) for x in as_list(stmt.get("NotAction"))]
    if actions:
        return any(action_matches(pat, action) for pat in actions)
    if not_actions:
        return not any(action_matches(pat, action) for pat in not_actions)
    return False


def _statement_matches_resource(stmt: dict[str, Any], resource: str) -> bool:
    resources = [str(x) for x in as_list(stmt.get("Resource"))]
    if not resources:
        return resource == "*"
    return any(_resource_matches(r, resource) for r in resources)


def _has_passrole_constraint(stmt: dict[str, Any]) -> bool:
    """Return True if a PassRole statement constrains iam:PassedToService AND specific Resource ARN."""
    resources = [str(x).strip() for x in as_list(stmt.get("Resource"))]
    if not resources or any(r == "*" or r.endswith(":*") for r in resources):
        return False
    cond = stmt.get("Condition")
    if not cond:
        return False
    cond_str = str(cond).lower()
    return "iam:passedtoservice" in cond_str


def _resolve_permissions_boundary(
    role_node: ResourceNode,
    graph: InfrastructureGraph,
) -> list[dict[str, Any]]:
    raw_b = role_node.attributes.get("permissions_boundary")
    if not raw_b:
        return []
    scope = str(role_node.metadata.get("scope", "."))
    stmts: list[dict[str, Any]] = []
    if isinstance(raw_b, str):
        for ref in extract_terraform_references(raw_b):
            pol = graph.get_by_address(ref, scope=scope)
            if pol is not None:
                stmts.extend(extract_iam_statements(pol, graph))
        if not stmts:
            for pol in graph.get_by_type("aws_iam_policy"):
                pol_arn = as_str(pol.attributes.get("arn")) or ""
                pol_name = as_str(pol.attributes.get("name")) or pol.name
                if (pol_arn and pol_arn == raw_b) or (pol_name and raw_b.endswith(f"/{pol_name}")):
                    stmts.extend(extract_iam_statements(pol, graph))
    return stmts


def _eval_stmts_allow(
    stmts: list[dict[str, Any]],
    action: str,
    resource: str = "*",
) -> bool:
    allowed = False
    for stmt in stmts:
        effect = str(stmt.get("Effect", "Allow")).lower()
        if not _statement_matches_action(stmt, action):
            continue
        if not _statement_matches_resource(stmt, resource):
            continue
        if effect == "deny":
            return False
        if effect == "allow":
            allowed = True
    return allowed


class EffectiveRolePermissions(BaseModel):
    """Evaluated effective permissions for an AWS IAM role respecting Deny & boundaries."""

    role_id: str
    role_address: str
    allowed_statements: list[dict[str, Any]] = Field(default_factory=list)
    denied_statements: list[dict[str, Any]] = Field(default_factory=list)
    boundary_statements: list[dict[str, Any]] = Field(default_factory=list)

    def effective_allows(self, action: str, resource: str = "*") -> bool:
        """Return True iff action is Allowed, not explicitly Denied, and permitted by boundary."""
        all_stmts = [*self.allowed_statements, *self.denied_statements]
        if not _eval_stmts_allow(all_stmts, action, resource):
            return False
        return (
            not self.boundary_statements
            or _eval_stmts_allow(self.boundary_statements, action, resource)
        )

    def allows_unconstrained_passrole(self) -> bool:
        if not self.effective_allows("iam:PassRole", "*"):
            return False
        for stmt in self.allowed_statements:
            if _statement_matches_action(stmt, "iam:PassRole") and not _has_passrole_constraint(stmt):
                return True
        return False


class EscalationFinding(BaseModel):
    """Structured privilege escalation primitive discovered in the graph."""

    kind: str
    source_id: str
    target_id: str
    evidence: str
    primitives: list[str] = Field(default_factory=list)


def evaluate_aws_role_permissions(
    role_node: ResourceNode,
    graph: InfrastructureGraph,
) -> EffectiveRolePermissions:
    """Aggregate inline and attached IAM statements for an AWS IAM role."""
    allowed: list[dict[str, Any]] = []
    denied: list[dict[str, Any]] = []

    for edge in graph.outgoing(role_node.id, {EdgeType.ATTACHES_POLICY}):
        pol = graph.nodes.get(edge.target_id)
        if pol is None:
            continue
        for stmt in extract_iam_statements(pol, graph):
            if str(stmt.get("Effect", "Allow")).lower() == "deny":
                denied.append(stmt)
            else:
                allowed.append(stmt)

    # Also support policies directly referencing this role in case edges weren't built.
    if not allowed and not denied:
        for pol in graph.get_by_type("aws_iam_role_policy"):
            if role_node.address in pol.references:
                for stmt in extract_iam_statements(pol, graph):
                    if str(stmt.get("Effect", "Allow")).lower() == "deny":
                        denied.append(stmt)
                    else:
                        allowed.append(stmt)

    boundary = _resolve_permissions_boundary(role_node, graph)
    return EffectiveRolePermissions(
        role_id=role_node.id,
        role_address=role_node.address,
        allowed_statements=allowed,
        denied_statements=denied,
        boundary_statements=boundary,
    )


def detect_aws_passrole_escalation(
    perms: EffectiveRolePermissions,
) -> list[str]:
    """Return PassRole + compute/AI escalation primitives allowed by effective permissions."""
    if not perms.allows_unconstrained_passrole():
        return []
    hits: list[str] = []
    for act in _PASSROLE_COMPUTE_ACTIONS:
        if perms.effective_allows(act, "*"):
            hits.append(f"iam:PassRole + {act}")
    if perms.effective_allows("lambda:CreateFunction", "*") and perms.effective_allows(
        "lambda:InvokeFunction", "*"
    ):
        hits.append("iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction")
    return hits


def detect_aws_self_escalation(
    perms: EffectiveRolePermissions,
) -> list[str]:
    """Return self-escalation IAM actions allowed by effective permissions."""
    return [act for act in _SELF_ESCALATION_ACTIONS if perms.effective_allows(act, "*")]


def detect_aws_broad_assume_role(
    role_node: ResourceNode,
    perms: EffectiveRolePermissions,
    graph: InfrastructureGraph,
) -> list[str]:
    """Detect broad `sts:AssumeRole` permissions or unconstrained cross-account role trust."""
    reasons: list[str] = []
    for stmt in perms.allowed_statements:
        if _statement_matches_action(stmt, "sts:AssumeRole"):
            resources = [str(r).strip() for r in as_list(stmt.get("Resource"))]
            if "*" in resources and perms.effective_allows("sts:AssumeRole", "*"):
                reasons.append("policy grants sts:AssumeRole on Resource '*'")
                break

    for stmt in extract_assume_role_statements(role_node, graph):
        if str(stmt.get("Effect", "Allow")).lower() != "allow":
            continue
        principal = stmt.get("Principal")
        aws_principals: list[str] = []
        if isinstance(principal, dict):
            aws_principals.extend(str(p) for p in as_list(principal.get("AWS")))
        elif isinstance(principal, list):
            for p_block in principal:
                if isinstance(p_block, dict) and str(p_block.get("type", "")).upper() == "AWS":
                    aws_principals.extend(str(p) for p in as_list(p_block.get("identifiers")))

        cond_str = str(stmt.get("Condition") or "").lower()
        has_guard = "sts:externalid" in cond_str or "aws:principalorgid" in cond_str
        for p in aws_principals:
            if p.strip() == "*":
                reasons.append("trust policy allows Principal AWS '*' without restriction")
            elif (
                _AWS_ACCOUNT_RE.search(p) or re.fullmatch(r"\d{12}", p.strip())
            ) and not has_guard:
                reasons.append(
                    f"cross-account trust policy allows {p} without sts:ExternalId or aws:PrincipalOrgID"
                )
    return reasons


def detect_gcp_iam_escalation(node: ResourceNode) -> list[str]:
    """Detect primitive or escalation IAM roles assigned in GCP IAM binding/member nodes."""
    if node.resource_type not in {
        "google_project_iam_member",
        "google_project_iam_binding",
        "google_service_account_iam_member",
        "google_service_account_iam_binding",
        "google_folder_iam_member",
        "google_folder_iam_binding",
        "google_organization_iam_member",
        "google_organization_iam_binding",
        "google_project_iam_custom_role",
    }:
        return []

    hits: list[str] = []
    role = (as_str(node.attributes.get("role")) or "").strip().lower()
    if role in _GCP_ESCALATION_ROLES:
        hits.append(f"grants escalation role {role}")

    if node.resource_type == "google_project_iam_custom_role":
        perms = [str(p).lower() for p in as_list(node.attributes.get("permissions"))]
        if "iam.serviceaccounts.actas" in perms:
            hits.append("custom role grants iam.serviceAccounts.actAs")
    return hits


def detect_k8s_rbac_escalation(role_node: ResourceNode) -> list[str]:
    """Detect Kubernetes RBAC Role/ClusterRole escalation verbs or resource combinations."""
    if role_node.resource_type not in {"k8s_role", "k8s_clusterrole"}:
        return []
    rules = as_list(role_node.attributes.get("rules"))
    hits: list[str] = []
    can_read_secrets = False
    can_create_pods = False

    for rule in rules:
        if not isinstance(rule, dict):
            continue
        verbs = {str(v).lower() for v in as_list(rule.get("verbs"))}
        resources = {str(r).lower() for r in as_list(rule.get("resources"))}

        bad_verbs = sorted(verbs & _K8S_ESCALATION_VERBS)
        if bad_verbs and resources:
            hits.append(f"grants verbs {bad_verbs} on {sorted(resources)}")
        if "*" in resources:
            hits.append(f"grants wildcard resource '*' with verbs {sorted(verbs)}")
        if "pods/exec" in resources and (verbs & {"create", "get", "*"}):
            hits.append("grants pods/exec permission")
        if ("secrets" in resources or "*" in resources) and (verbs & {"get", "list", "watch", "*"}):
            can_read_secrets = True
        if ("pods" in resources or "*" in resources) and (verbs & {"create", "*"}):
            can_create_pods = True

    if can_read_secrets and can_create_pods:
        hits.append("combines secrets read with pods create")
    return sorted(set(hits))


def annotate_escalation_edges(graph: InfrastructureGraph) -> list[EscalationFinding]:
    """Analyze AWS/GCP/K8s authorization and add `EdgeType.ESCALATES_TO` edges to graph."""
    findings: list[EscalationFinding] = []

    # AWS IAM escalation & sts:AssumeRole role chaining
    aws_roles = graph.get_by_type("aws_iam_role")
    role_perms: dict[str, EffectiveRolePermissions] = {
        r.id: evaluate_aws_role_permissions(r, graph) for r in aws_roles
    }

    for role in aws_roles:
        perms = role_perms[role.id]
        pr_hits = detect_aws_passrole_escalation(perms)
        se_hits = detect_aws_self_escalation(perms)
        ar_hits = detect_aws_broad_assume_role(role, perms, graph)

        if pr_hits or se_hits:
            # Link role to its attached policy or crown-jewel policies/buckets as escalation.
            for edge in graph.outgoing(role.id, {EdgeType.ATTACHES_POLICY}):
                graph.add_edge(
                    ResourceEdge(
                        source_id=role.id,
                        target_id=edge.target_id,
                        edge_type=EdgeType.ESCALATES_TO,
                        label="iam escalation",
                        metadata={"primitives": [*pr_hits, *se_hits]},
                    )
                )
            findings.append(
                EscalationFinding(
                    kind="aws_iam_escalation",
                    source_id=role.id,
                    target_id=role.id,
                    evidence="; ".join([*pr_hits, *se_hits]),
                    primitives=[*pr_hits, *se_hits],
                )
            )

        # Resolve multi-hop sts:AssumeRole role chaining edges
        for stmt in perms.allowed_statements:
            if not _statement_matches_action(stmt, "sts:AssumeRole"):
                continue
            for res in as_list(stmt.get("Resource")):
                res_str = str(res).strip()
                if not perms.effective_allows("sts:AssumeRole", res_str):
                    continue
                for target_role in aws_roles:
                    if target_role.id == role.id:
                        continue
                    t_name = as_str(target_role.attributes.get("name")) or target_role.name
                    t_arn = as_str(target_role.attributes.get("arn")) or ""
                    if (
                        res_str == "*"
                        or (t_arn and t_arn == res_str)
                        or (t_name and res_str.endswith(f"role/{t_name}"))
                        or target_role.address in extract_terraform_references(res_str)
                    ):
                        graph.add_edge(
                            ResourceEdge(
                                source_id=role.id,
                                target_id=target_role.id,
                                edge_type=EdgeType.ESCALATES_TO,
                                label="sts:AssumeRole",
                            )
                        )
        if ar_hits:
            findings.append(
                EscalationFinding(
                    kind="aws_sts_chaining",
                    source_id=role.id,
                    target_id=role.id,
                    evidence="; ".join(ar_hits),
                    primitives=ar_hits,
                )
            )

    # GCP IAM escalation
    gcp_sas = graph.get_by_type("google_service_account")
    for node in list(graph.nodes.values()):
        gcp_hits = detect_gcp_iam_escalation(node)
        if not gcp_hits:
            continue
        scope = str(node.metadata.get("scope", "."))
        members = [str(m) for m in as_list(node.attributes.get("member"))] + [
            str(m) for m in as_list(node.attributes.get("members"))
        ]
        linked_sa: ResourceNode | None = None
        for ref in node.references:
            if ref.startswith("google_service_account."):
                linked_sa = graph.get_by_address(ref, scope=scope)
                if linked_sa is not None:
                    break
        if linked_sa is None:
            for member in members:
                for sa in gcp_sas:
                    sa_id = as_str(sa.attributes.get("account_id")) or sa.name
                    sa_email = as_str(sa.attributes.get("email")) or ""
                    if (sa_email and sa_email in member) or (sa_id and f"{sa_id}@" in member):
                        linked_sa = sa
                        break
        if linked_sa is not None:
            graph.add_edge(
                ResourceEdge(
                    source_id=linked_sa.id,
                    target_id=node.id,
                    edge_type=EdgeType.ESCALATES_TO,
                    label="gcp iam escalation",
                    metadata={"primitives": gcp_hits},
                )
            )
            findings.append(
                EscalationFinding(
                    kind="gcp_iam_escalation",
                    source_id=linked_sa.id,
                    target_id=node.id,
                    evidence="; ".join(gcp_hits),
                    primitives=gcp_hits,
                )
            )

    # Kubernetes RBAC escalation
    for role_node in graph.get_by_type("k8s_role", "k8s_clusterrole"):
        rbac_hits = detect_k8s_rbac_escalation(role_node)
        if not rbac_hits:
            continue
        for edge in graph.incoming(role_node.id, {EdgeType.REFERENCES}):
            binding = graph.nodes.get(edge.source_id)
            if binding is None or binding.resource_type not in {"k8s_rolebinding", "k8s_clusterrolebinding"}:
                continue
            for sa_edge in graph.incoming(binding.id, {EdgeType.USES_SERVICE_ACCOUNT}):
                sa_node = graph.nodes.get(sa_edge.source_id)
                if sa_node is not None:
                    graph.add_edge(
                        ResourceEdge(
                            source_id=sa_node.id,
                            target_id=role_node.id,
                            edge_type=EdgeType.ESCALATES_TO,
                            label="rbac escalation",
                            metadata={"primitives": rbac_hits},
                        )
                    )
                    findings.append(
                        EscalationFinding(
                            kind="k8s_rbac_escalation",
                            source_id=sa_node.id,
                            target_id=role_node.id,
                            evidence="; ".join(rbac_hits),
                            primitives=rbac_hits,
                        )
                    )

    return findings
