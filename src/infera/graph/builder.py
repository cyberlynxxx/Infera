"""Cross-resource dependency graph builder."""

from __future__ import annotations

import re
from urllib.parse import urlparse

from infera.models.graph import EdgeType, InfrastructureGraph, ResourceEdge
from infera.models.resource import ResourceNode
from infera.parsers.hcl_normalizer import as_list, as_str, extract_terraform_references
from infera.parsers.iam_policy import extract_iam_statements

_AI_WORKLOAD_TYPES = frozenset(
    {
        "aws_sagemaker_notebook_instance",
        "aws_sagemaker_domain",
        "aws_sagemaker_endpoint_configuration",
        "aws_sagemaker_model",
        "aws_bedrockagent_agent",
        "aws_bedrockagent_knowledge_base",
    }
)

_STORAGE_TYPES = frozenset(
    {
        "aws_s3_bucket",
        "google_storage_bucket",
        "aws_opensearchserverless_collection",
        "aws_opensearchserverless_security_policy",
    }
)

_ENV_CONN_KEY_TOKENS = (
    "QDRANT",
    "WEAVIATE",
    "MILVUS",
    "CHROMA",
    "VECTOR",
    "PGVECTOR",
    "OPENSEARCH",
    "OLLAMA",
    "VLLM",
    "LITELLM",
    "TGI",
    "LLM_URL",
    "LLM_HOST",
    "MODEL_URL",
    "EMBEDDING_URL",
    "DATABASE_URL",
)

_BUCKET_ARN_PATTERN = re.compile(r"arn:aws[a-z-]*:s3:::([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])")


def _extract_host_from_env_value(value: str) -> str | None:
    text = value.strip()
    if not text:
        return None
    if "://" in text:
        parsed = urlparse(text)
        return parsed.hostname
    if ":" in text and "/" not in text:
        host = text.split(":", 1)[0].strip()
        return host or None
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,62}", text):
        return text
    return None


def _labels_match(selector: dict[str, str], labels: dict[str, str]) -> bool:
    if not selector:
        return False
    return all(labels.get(k) == v for k, v in selector.items())


class GraphBuilder:
    """Constructs a directed InfrastructureGraph from parsed ResourceNodes."""

    def build(self, nodes: list[ResourceNode]) -> InfrastructureGraph:
        graph = InfrastructureGraph()
        for node in nodes:
            graph.add_node(node)

        self._link_terraform_references(graph)
        self._link_iam_role_attachments(graph)
        self._link_iam_policy_storage(graph)
        self._link_gcp_iam_and_buckets(graph)
        self._link_bedrock_knowledge_bases(graph)
        self._link_github_actions_oidc(graph)
        self._link_agentic_mcp(graph)
        self._link_tfstate_and_backends(graph)
        self._link_kubernetes_resources(graph)
        self._link_docker_compose_services(graph)
        return graph

    def _link_terraform_references(self, graph: InfrastructureGraph) -> None:
        for node in list(graph.nodes.values()):
            scope = str(node.metadata.get("scope", "."))
            for ref in node.references:
                if node.provider.value in {"kubernetes", "docker"}:
                    continue
                target = graph.get_by_address(ref, scope=scope)
                if target is None or target.id == node.id:
                    continue

                if node.resource_type in _AI_WORKLOAD_TYPES and target.resource_type == "aws_iam_role":
                    graph.add_edge(
                        ResourceEdge(
                            source_id=node.id,
                            target_id=target.id,
                            edge_type=EdgeType.ASSUMES_ROLE,
                            label="assumes role",
                        )
                    )
                elif (
                    node.resource_type in {"google_workbench_instance", "google_notebooks_instance"}
                    and target.resource_type == "google_service_account"
                ):
                    graph.add_edge(
                        ResourceEdge(
                            source_id=node.id,
                            target_id=target.id,
                            edge_type=EdgeType.USES_SERVICE_ACCOUNT,
                            label="uses service account",
                        )
                    )
                elif target.resource_type in _STORAGE_TYPES:
                    graph.add_edge(
                        ResourceEdge(
                            source_id=node.id,
                            target_id=target.id,
                            edge_type=EdgeType.ACCESSES_STORAGE,
                            label="references storage",
                        )
                    )
                else:
                    graph.add_edge(
                        ResourceEdge(
                            source_id=node.id,
                            target_id=target.id,
                            edge_type=EdgeType.REFERENCES,
                            label="references",
                        )
                    )

    def _link_iam_role_attachments(self, graph: InfrastructureGraph) -> None:
        # Inline role policies: aws_iam_role_policy.role -> aws_iam_role
        for policy in graph.get_by_type("aws_iam_role_policy"):
            scope = str(policy.metadata.get("scope", "."))
            role_node = self._resolve_role_node(policy, graph, scope)
            if role_node is not None:
                graph.add_edge(
                    ResourceEdge(
                        source_id=role_node.id,
                        target_id=policy.id,
                        edge_type=EdgeType.ATTACHES_POLICY,
                        label="inline policy",
                    )
                )

        # Managed policy attachments: aws_iam_role_policy_attachment
        for attachment in graph.get_by_type("aws_iam_role_policy_attachment"):
            scope = str(attachment.metadata.get("scope", "."))
            role_node = self._resolve_role_node(attachment, graph, scope)
            policy_node: ResourceNode | None = None
            for ref in attachment.references:
                if ref.startswith("aws_iam_policy."):
                    policy_node = graph.get_by_address(ref, scope=scope)
                    if policy_node is not None:
                        break
            if role_node is not None and policy_node is not None:
                graph.add_edge(
                    ResourceEdge(
                        source_id=role_node.id,
                        target_id=policy_node.id,
                        edge_type=EdgeType.ATTACHES_POLICY,
                        label="attached policy",
                    )
                )

    def _resolve_role_node(
        self,
        node: ResourceNode,
        graph: InfrastructureGraph,
        scope: str,
    ) -> ResourceNode | None:
        for ref in node.references:
            if ref.startswith("aws_iam_role."):
                target = graph.get_by_address(ref, scope=scope)
                if target is not None:
                    return target
        role_val = as_str(node.attributes.get("role"))
        if role_val:
            for candidate in graph.get_by_type("aws_iam_role"):
                cand_scope = str(candidate.metadata.get("scope", "."))
                cand_name = as_str(candidate.attributes.get("name")) or candidate.name
                if cand_name == role_val and (cand_scope == scope or scope == "."):
                    return candidate
            for candidate in graph.get_by_type("aws_iam_role"):
                cand_name = as_str(candidate.attributes.get("name")) or candidate.name
                if cand_name == role_val:
                    return candidate
        return None

    def _link_iam_policy_storage(self, graph: InfrastructureGraph) -> None:
        buckets = graph.get_by_type("aws_s3_bucket")
        if not buckets:
            return
        buckets_by_name: dict[str, list[ResourceNode]] = {}
        for bucket in buckets:
            bname = as_str(bucket.attributes.get("bucket")) or bucket.name
            buckets_by_name.setdefault(bname, []).append(bucket)

        policy_nodes = graph.get_by_type(
            "aws_iam_role_policy",
            "aws_iam_policy",
            "iam_policy_document",
            "data.aws_iam_policy_document",
        )
        for pnode in policy_nodes:
            scope = str(pnode.metadata.get("scope", "."))
            stmts = extract_iam_statements(pnode, graph)
            for stmt in stmts:
                if stmt.get("Effect", "Allow").lower() != "allow":
                    continue
                actions = [str(a).lower() for a in stmt.get("Action", [])]
                if not any(
                    a in {"*", "*:*", "s3:*"} or a.startswith("s3:")
                    for a in actions
                ):
                    continue
                resources = [str(r) for r in stmt.get("Resource", [])]
                for res in resources:
                    if res == "*" or res.startswith("arn:aws:s3:::*") or res.startswith("arn:aws-us-gov:s3:::*"):
                        for bucket in buckets:
                            if str(bucket.metadata.get("scope", ".")) == scope:
                                graph.add_edge(
                                    ResourceEdge(
                                        source_id=pnode.id,
                                        target_id=bucket.id,
                                        edge_type=EdgeType.ACCESSES_STORAGE,
                                        label="wildcard s3 access",
                                    )
                                )
                        continue
                    for match in _BUCKET_ARN_PATTERN.finditer(res):
                        bname = match.group(1)
                        for bucket in buckets_by_name.get(bname, []):
                            graph.add_edge(
                                ResourceEdge(
                                    source_id=pnode.id,
                                    target_id=bucket.id,
                                    edge_type=EdgeType.ACCESSES_STORAGE,
                                    label=f"s3:{bname}",
                                )
                            )
                    # Check Terraform interpolation inside resource string.
                    for ref in extract_terraform_references(res):
                        if ref.startswith("aws_s3_bucket."):
                            target = graph.get_by_address(ref, scope=scope)
                            if target is not None:
                                graph.add_edge(
                                    ResourceEdge(
                                        source_id=pnode.id,
                                        target_id=target.id,
                                        edge_type=EdgeType.ACCESSES_STORAGE,
                                        label="s3 ref access",
                                    )
                                )

    def _link_gcp_iam_and_buckets(self, graph: InfrastructureGraph) -> None:
        buckets = graph.get_by_type("google_storage_bucket")
        if not buckets:
            return
        iam_types = (
            "google_storage_bucket_iam_member",
            "google_storage_bucket_iam_binding",
            "google_storage_bucket_iam_policy",
        )
        sas = graph.get_by_type("google_service_account")

        for iam in graph.get_by_type(*iam_types):
            scope = str(iam.metadata.get("scope", "."))
            bucket_node: ResourceNode | None = None
            for ref in iam.references:
                if ref.startswith("google_storage_bucket."):
                    bucket_node = graph.get_by_address(ref, scope=scope)
                    if bucket_node is not None:
                        break
            if bucket_node is None:
                bucket_attr = as_str(iam.attributes.get("bucket"))
                if bucket_attr:
                    for b in buckets:
                        bname = as_str(b.attributes.get("name")) or b.name
                        if bname == bucket_attr:
                            bucket_node = b
                            break
            if bucket_node is None:
                continue

            graph.add_edge(
                ResourceEdge(
                    source_id=iam.id,
                    target_id=bucket_node.id,
                    edge_type=EdgeType.ACCESSES_STORAGE,
                    label="bucket iam",
                )
            )

            # Link any referenced GCP service account to the bucket.
            members = [str(m) for m in as_list(iam.attributes.get("member"))] + [
                str(m) for m in as_list(iam.attributes.get("members"))
            ]
            for ref in iam.references:
                if ref.startswith("google_service_account."):
                    sa = graph.get_by_address(ref, scope=scope)
                    if sa is not None:
                        graph.add_edge(
                            ResourceEdge(
                                source_id=sa.id,
                                target_id=bucket_node.id,
                                edge_type=EdgeType.ACCESSES_STORAGE,
                                label="sa bucket access",
                            )
                        )
            for member in members:
                for sa in sas:
                    sa_email = as_str(sa.attributes.get("email")) or ""
                    account_id = as_str(sa.attributes.get("account_id")) or sa.name
                    if (sa_email and sa_email in member) or (
                        account_id and f"{account_id}@" in member
                    ):
                        graph.add_edge(
                            ResourceEdge(
                                source_id=sa.id,
                                target_id=bucket_node.id,
                                edge_type=EdgeType.ACCESSES_STORAGE,
                                label="sa bucket access",
                            )
                        )

    def _link_bedrock_knowledge_bases(self, graph: InfrastructureGraph) -> None:
        policies = graph.get_by_type("aws_opensearchserverless_security_policy")
        collections = graph.get_by_type("aws_opensearchserverless_collection")
        for kb in graph.get_by_type("aws_bedrockagent_knowledge_base"):
            scope = str(kb.metadata.get("scope", "."))
            for col in collections:
                if str(col.metadata.get("scope", ".")) != scope:
                    continue
                col_arn = as_str(col.attributes.get("arn")) or ""
                if col.address in kb.references or (col_arn and col_arn in str(kb.attributes)):
                    graph.add_edge(
                        ResourceEdge(
                            source_id=kb.id,
                            target_id=col.id,
                            edge_type=EdgeType.CONNECTS_TO,
                            label="vector store",
                        )
                    )
                    for pol in policies:
                        if str(pol.metadata.get("scope", ".")) != scope:
                            continue
                        col_name = as_str(col.attributes.get("name")) or col.name
                        pol_body = str(pol.attributes.get("policy", ""))
                        if col_name and col_name in pol_body:
                            graph.add_edge(
                                ResourceEdge(
                                    source_id=col.id,
                                    target_id=pol.id,
                                    edge_type=EdgeType.REFERENCES,
                                    label="security policy",
                                )
                            )

    def _link_kubernetes_resources(self, graph: InfrastructureGraph) -> None:
        k8s_services = graph.get_by_type("k8s_service")
        k8s_ingresses = graph.get_by_type("k8s_ingress")
        k8s_workloads = graph.get_by_type(
            "k8s_deployment",
            "k8s_pod",
            "k8s_statefulset",
            "k8s_daemonset",
        )
        k8s_sas = graph.get_by_type("k8s_serviceaccount")

        # Ingress -> Service
        for ing in k8s_ingresses:
            ns = str(ing.metadata.get("namespace", "default"))
            for ref in ing.references:
                if ref.startswith("Service/"):
                    for svc in k8s_services:
                        if svc.address == ref or (
                            str(svc.metadata.get("namespace", "default")) == ns
                            and svc.name == ref.rsplit("/", 1)[-1]
                        ):
                            graph.add_edge(
                                ResourceEdge(
                                    source_id=ing.id,
                                    target_id=svc.id,
                                    edge_type=EdgeType.EXPOSES_WORKLOAD,
                                    label="routes traffic",
                                )
                            )

        # Service -> Workload (by selector/labels in same namespace)
        for svc in k8s_services:
            ns = str(svc.metadata.get("namespace", "default"))
            selector = svc.metadata.get("selector", {})
            if not isinstance(selector, dict) or not selector:
                continue
            for wl in k8s_workloads:
                if str(wl.metadata.get("namespace", "default")) != ns:
                    continue
                labels = wl.metadata.get("labels", {})
                if isinstance(labels, dict) and _labels_match(selector, labels):
                    graph.add_edge(
                        ResourceEdge(
                            source_id=svc.id,
                            target_id=wl.id,
                            edge_type=EdgeType.EXPOSES_WORKLOAD,
                            label="selects pods",
                        )
                    )

        # Workload -> ServiceAccount & env-based Workload -> Service connections
        for wl in k8s_workloads:
            ns = str(wl.metadata.get("namespace", "default"))
            sa_name = str(wl.metadata.get("service_account_name", ""))
            if sa_name:
                for sa in k8s_sas:
                    if str(sa.metadata.get("namespace", "default")) == ns and sa.name == sa_name:
                        graph.add_edge(
                            ResourceEdge(
                                source_id=wl.id,
                                target_id=sa.id,
                                edge_type=EdgeType.USES_SERVICE_ACCOUNT,
                                label="uses serviceAccount",
                            )
                        )
            for container in wl.metadata.get("containers", []):
                env = container.get("env", {}) if isinstance(container, dict) else {}
                for key, entry in env.items():
                    if not isinstance(entry, dict) or entry.get("from_ref"):
                        continue
                    key_upper = str(key).upper()
                    if not any(tok in key_upper for tok in _ENV_CONN_KEY_TOKENS):
                        continue
                    host = _extract_host_from_env_value(str(entry.get("value") or ""))
                    if not host:
                        continue
                    host_short = host.split(".", 1)[0]
                    for svc in k8s_services:
                        if svc.name in {host, host_short}:
                            graph.add_edge(
                                ResourceEdge(
                                    source_id=wl.id,
                                    target_id=svc.id,
                                    edge_type=EdgeType.CONNECTS_TO,
                                    label=f"env:{key}",
                                )
                            )
                    for target_wl in k8s_workloads:
                        if target_wl.id != wl.id and target_wl.name in {host, host_short}:
                            graph.add_edge(
                                ResourceEdge(
                                    source_id=wl.id,
                                    target_id=target_wl.id,
                                    edge_type=EdgeType.CONNECTS_TO,
                                    label=f"env:{key}",
                                )
                            )

    def _link_docker_compose_services(self, graph: InfrastructureGraph) -> None:
        services = graph.get_by_type("docker_compose_service")
        by_scope_and_name: dict[tuple[str, str], ResourceNode] = {
            (str(s.metadata.get("scope", ".")), s.name): s for s in services
        }
        for svc in services:
            scope = str(svc.metadata.get("scope", "."))
            for ref in svc.references:
                if ref.startswith("service/"):
                    target_name = ref.split("/", 1)[1]
                    target = by_scope_and_name.get((scope, target_name))
                    if target is not None and target.id != svc.id:
                        graph.add_edge(
                            ResourceEdge(
                                source_id=svc.id,
                                target_id=target.id,
                                edge_type=EdgeType.CONNECTS_TO,
                                label="depends_on/link",
                            )
                        )
            env = svc.attributes.get("environment", {})
            if isinstance(env, dict):
                for key, val in env.items():
                    key_upper = str(key).upper()
                    if not any(tok in key_upper for tok in _ENV_CONN_KEY_TOKENS):
                        continue
                    host = _extract_host_from_env_value(str(val))
                    if not host:
                        continue
                    target = by_scope_and_name.get((scope, host))
                    if target is not None and target.id != svc.id:
                        graph.add_edge(
                            ResourceEdge(
                                source_id=svc.id,
                                target_id=target.id,
                                edge_type=EdgeType.CONNECTS_TO,
                                label=f"env:{key}",
                            )
                        )

    def _link_github_actions_oidc(self, graph: InfrastructureGraph) -> None:
        workflows = graph.get_by_type("github_actions_workflow")
        if not workflows:
            return
        aws_roles = graph.get_by_type("aws_iam_role")
        gcp_sas = graph.get_by_type("google_service_account")

        for wf in workflows:
            for ref in wf.references:
                if ref.startswith("aws_iam_role:"):
                    role_name = ref.split(":", 1)[1].strip()
                    for role in aws_roles:
                        cand_name = as_str(role.attributes.get("name")) or role.name
                        if cand_name == role_name or role.name == role_name:
                            graph.add_edge(
                                ResourceEdge(
                                    source_id=wf.id,
                                    target_id=role.id,
                                    edge_type=EdgeType.ASSUMES_ROLE,
                                    label="oidc assumes role",
                                )
                            )
                elif ref.startswith("google_service_account:"):
                    sa_email = ref.split(":", 1)[1].strip().lower()
                    for sa in gcp_sas:
                        cand_email = (as_str(sa.attributes.get("email")) or "").lower()
                        cand_id = (as_str(sa.attributes.get("account_id")) or sa.name).lower()
                        if (cand_email and cand_email == sa_email) or (
                            cand_id and sa_email.startswith(f"{cand_id}@")
                        ):
                            graph.add_edge(
                                ResourceEdge(
                                    source_id=wf.id,
                                    target_id=sa.id,
                                    edge_type=EdgeType.USES_SERVICE_ACCOUNT,
                                    label="oidc workload identity",
                                )
                            )

    def _link_agentic_mcp(self, graph: InfrastructureGraph) -> None:
        mcp_nodes = graph.get_by_type("agentic_mcp_server")
        if not mcp_nodes:
            return
        gateways = [
            n
            for n in graph.nodes.values()
            if n.resource_type in {"agentic_gateway", "docker_compose_service", "k8s_deployment", "k8s_pod"}
            and any(
                tok in f"{n.name} {n.attributes.get('image', '')}".lower()
                for tok in ("litellm", "open-webui", "openwebui", "dify", "langserve", "agent", "gateway")
            )
        ]
        for gw in gateways:
            gw_scope = str(gw.metadata.get("scope", "."))
            for mcp in mcp_nodes:
                mcp_scope = str(mcp.metadata.get("scope", "."))
                if gw_scope == mcp_scope or mcp.name.lower() in str(gw.attributes).lower():
                    graph.add_edge(
                        ResourceEdge(
                            source_id=gw.id,
                            target_id=mcp.id,
                            edge_type=EdgeType.CONNECTS_TO,
                            label="invokes mcp tool",
                        )
                    )

    def _link_tfstate_and_backends(self, graph: InfrastructureGraph) -> None:
        states = graph.get_by_type("terraform_state")
        backends = graph.get_by_type("terraform_backend")
        for st in states:
            st_scope = str(st.metadata.get("scope", "."))
            for bk in backends:
                if str(bk.metadata.get("scope", ".")) == st_scope:
                    graph.add_edge(
                        ResourceEdge(
                            source_id=st.id,
                            target_id=bk.id,
                            edge_type=EdgeType.REFERENCES,
                            label="stored in backend",
                        )
                    )
            for node in graph.nodes.values():
                if (
                    node.id != st.id
                    and str(node.metadata.get("scope", ".")) == st_scope
                    and node.resource_type.startswith(("aws_", "google_", "azurerm_"))
                ):
                    graph.add_edge(
                        ResourceEdge(
                            source_id=st.id,
                            target_id=node.id,
                            edge_type=EdgeType.REFERENCES,
                            label="tracks resource",
                        )
                    )
