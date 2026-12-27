"""AI Container & Dockerfile security rules (INF-DCK-001 .. INF-DCK-005)."""

from __future__ import annotations

import re

from infera.models.finding import (
    ComplianceMapping,
    Finding,
    RemediationPatch,
    RuleMetadata,
    Severity,
)
from infera.models.graph import InfrastructureGraph
from infera.models.resource import CloudProvider, ResourceNode
from infera.rules.registry import RuleRegistry

_AI_IMAGE_TOKENS = (
    "pytorch",
    "tensorflow",
    "nvidia/cuda",
    "vllm",
    "ollama",
    "huggingface",
    "text-generation-inference",
    "rayproject",
    "triton",
    "litellm",
    "qdrant",
    "milvus",
    "weaviate",
    "chroma",
    "jupyter",
    "mlflow",
    "open-webui",
    "python",
)

_PIPE_TO_SHELL_RE = re.compile(
    r"(?:curl|wget)[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z|a)?sh\b",
    re.IGNORECASE,
)
_HTTP_DOWNLOAD_RE = re.compile(
    r"(?:curl|wget)[^\n]*\bhttp://(?!(?:localhost|127\.0\.0\.1))[^\s]+",
    re.IGNORECASE,
)
_SECRET_PREFIX_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|hf_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,})\b"
)
_SENSITIVE_KEY_TOKENS = ("API_KEY", "TOKEN", "SECRET", "PASSWORD", "PRIVATE_KEY")
_SENSITIVE_COPY_FILES = (".env", "id_rsa", "id_ed25519", "credentials.json", ".aws/credentials", ".pem")
_AI_PORTS = frozenset({11434, 8000, 8265, 6333, 6334, 8888, 7860, 5000, 8188})
_AUTH_ENV_KEYS = ("API_KEY", "AUTH_TOKEN", "MASTER_KEY", "PASSWORD", "BEARER", "TOKEN")


def _make_finding(
    meta: RuleMetadata,
    node: ResourceNode,
    evidence: str,
    line: int | None = None,
) -> Finding:
    loc = (
        node.location.model_copy(update={"start_line": line, "end_line": max(line, node.location.start_line)})
        if line is not None and line >= 1
        else node.location
    )
    return Finding(
        rule_id=meta.rule_id,
        title=meta.title,
        severity=meta.severity,
        provider=CloudProvider.DOCKER,
        resource_id=node.id,
        resource_address=node.address,
        resource_type=node.resource_type,
        location=loc,
        compliance=meta.compliance,
        description=meta.description,
        evidence=evidence,
        remediation=meta.remediation,
    )


INF_DCK_001 = RuleMetadata(
    rule_id="INF-DCK-001",
    title="AI Container Dockerfile Runs as Root",
    severity=Severity.HIGH,
    provider=CloudProvider.DOCKER,
    target_types=["dockerfile_image"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0012"]),
    description=(
        "The Dockerfile omits a non-root `USER` instruction in its final stage or explicitly "
        "runs as `root` / UID `0`, increasing blast radius after container compromise or RCE."
    ),
    remediation=RemediationPatch(
        steps=[
            "Create a dedicated unprivileged user and group in the final stage.",
            "Switch to that non-root user with `USER appuser` before `ENTRYPOINT` / `CMD`.",
        ],
        patch_snippet=(
            "RUN useradd --create-home --uid 10001 appuser\n"
            "USER 10001"
        ),
    ),
)

INF_DCK_002 = RuleMetadata(
    rule_id="INF-DCK-002",
    title="Unpinned `:latest` or Tagless AI/ML Base Image",
    severity=Severity.HIGH,
    provider=CloudProvider.DOCKER,
    target_types=["dockerfile_image"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "An ML, LLM, or CUDA base image uses `:latest` or omits an explicit immutable tag/digest, "
        "exposing builds to silent supply-chain drift and compromised upstream layers."
    ),
    remediation=RemediationPatch(
        steps=[
            "Pin the base image to an explicit semantic version tag and SHA-256 digest.",
        ],
        patch_snippet="FROM pytorch/pytorch:2.5.1-cuda12.4-cudnn9-runtime@sha256:<digest>",
    ),
)

INF_DCK_003 = RuleMetadata(
    rule_id="INF-DCK-003",
    title="Dockerfile Executes Unverified Remote Script or Plaintext Download",
    severity=Severity.CRITICAL,
    provider=CloudProvider.DOCKER,
    target_types=["dockerfile_image"],
    compliance=ComplianceMapping(owasp_llm=["LLM03"], mitre_atlas=["AML.T0010"]),
    description=(
        "A `RUN` instruction pipes a remote script directly to a shell (`curl ... | bash`) or "
        "downloads artifacts/weights over plaintext `http://` without checksum verification."
    ),
    remediation=RemediationPatch(
        steps=[
            "Download artifacts over HTTPS, verify SHA-256 checksums, and avoid piping directly to `sh`/`bash`.",
        ],
        patch_snippet=(
            "RUN curl -fsSL https://example.com/tool.tar.gz -o /tmp/tool.tar.gz \\\n"
            "  && echo '<sha256>  /tmp/tool.tar.gz' | sha256sum -c -"
        ),
    ),
)

INF_DCK_004 = RuleMetadata(
    rule_id="INF-DCK-004",
    title="Hardcoded Secret or Sensitive File Baked into Docker Image",
    severity=Severity.CRITICAL,
    provider=CloudProvider.DOCKER,
    target_types=["dockerfile_image"],
    compliance=ComplianceMapping(owasp_llm=["LLM02"], mitre_atlas=["AML.T0025"]),
    description=(
        "The Dockerfile embeds plaintext AI/Cloud credentials inside `ENV`/`ARG` instructions "
        "or copies sensitive files (`.env`, private keys, `credentials.json`) into image layers."
    ),
    remediation=RemediationPatch(
        steps=[
            "Remove secrets from `ENV`/`ARG` and delete sensitive files from build context (`.dockerignore`).",
            "Inject secrets at runtime via orchestrator secrets or BuildKit `--mount=type=secret`.",
        ],
        patch_snippet="RUN --mount=type=secret,id=hf_token ./download_model.sh",
    ),
)

INF_DCK_005 = RuleMetadata(
    rule_id="INF-DCK-005",
    title="AI Container Exposes Service on 0.0.0.0 Without Auth or Healthcheck",
    severity=Severity.MEDIUM,
    provider=CloudProvider.DOCKER,
    target_types=["dockerfile_image"],
    compliance=ComplianceMapping(owasp_llm=["LLM06"], mitre_atlas=["AML.T0040"]),
    description=(
        "The Dockerfile exposes an AI, MLOps, or Vector DB port while binding `0.0.0.0` in "
        "`CMD`/`ENTRYPOINT` without authentication environment configuration or a `HEALTHCHECK`."
    ),
    remediation=RemediationPatch(
        steps=[
            "Enforce authentication at the runtime or reverse proxy layer.",
            "Add a `HEALTHCHECK` instruction and prefer loopback binding when fronted by a sidecar.",
        ],
        patch_snippet='HEALTHCHECK --interval=30s CMD curl -fsS http://127.0.0.1:8000/health || exit 1',
    ),
)


def _eval_dck_001(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    eff = str(node.attributes.get("effective_user", "root")).strip().lower()
    if eff in {"", "root", "0"}:
        return [_make_finding(INF_DCK_001, node, f"effective final-stage USER is '{eff or 'root'}'")]
    return []


def _eval_dck_002(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    hits: list[Finding] = []
    for entry in node.attributes.get("from_images", []):
        if not isinstance(entry, dict):
            continue
        img = str(entry.get("image", "")).strip()
        low = img.lower()
        if not img or low == "scratch":
            continue
        if not any(tok in low for tok in _AI_IMAGE_TOKENS):
            continue
        if "@sha256:" in low:
            continue
        # Extract tag portion after the last '/'
        tail = low.rsplit("/", 1)[-1]
        if ":" not in tail or tail.endswith(":latest"):
            hits.append(
                _make_finding(
                    INF_DCK_002,
                    node,
                    f"unpinned base image '{img}'",
                    line=int(entry.get("line", 1)),
                )
            )
    return hits


def _eval_dck_003(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    hits: list[Finding] = []
    for entry in node.attributes.get("run", []):
        if not isinstance(entry, dict):
            continue
        cmd = str(entry.get("command", ""))
        line = int(entry.get("line", 1))
        if _PIPE_TO_SHELL_RE.search(cmd):
            hits.append(
                _make_finding(
                    INF_DCK_003,
                    node,
                    "RUN pipes remote download directly into shell",
                    line=line,
                )
            )
        elif _HTTP_DOWNLOAD_RE.search(cmd) and "sha256sum" not in cmd.lower():
            hits.append(
                _make_finding(
                    INF_DCK_003,
                    node,
                    "RUN downloads artifact over plaintext http:// without checksum verification",
                    line=line,
                )
            )
    return hits


def _eval_dck_004(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    hits: list[Finding] = []
    env_lines: dict[str, int] = node.attributes.get("env_lines", {})
    for section in ("env", "arg"):
        mapping = node.attributes.get(section, {})
        if not isinstance(mapping, dict):
            continue
        for k, v in mapping.items():
            val = str(v).strip()
            if not val or val.startswith("$"):
                continue
            val_low = val.lower()
            if any(p in val_low for p in ("changeme", "placeholder", "example", "<", ">")):
                continue
            upper_k = str(k).upper()
            if _SECRET_PREFIX_RE.search(val) or (
                any(tok in upper_k for tok in _SENSITIVE_KEY_TOKENS) and len(val) >= 8
            ):
                hits.append(
                    _make_finding(
                        INF_DCK_004,
                        node,
                        f"hardcoded credential in {section.upper()} {k}",
                        line=int(env_lines.get(str(k), 1)),
                    )
                )

    for cp in node.attributes.get("copy", []):
        if not isinstance(cp, dict):
            continue
        for src in cp.get("sources", []):
            s_low = str(src).strip().lower()
            if any(s_low == f or s_low.endswith(f"/{f}") or s_low.endswith(f) for f in _SENSITIVE_COPY_FILES):
                hits.append(
                    _make_finding(
                        INF_DCK_004,
                        node,
                        f"{cp.get('instruction', 'COPY')} copies sensitive file '{src}' into image",
                        line=int(cp.get("line", 1)),
                    )
                )
    return hits


def _eval_dck_005(node: ResourceNode, _graph: InfrastructureGraph) -> list[Finding]:
    ports = [int(p) for p in node.attributes.get("expose", []) if isinstance(p, int)]
    exposed_ai = [p for p in ports if p in _AI_PORTS]
    if not exposed_ai:
        return []
    cmd_text = " ".join(
        [*node.attributes.get("entrypoint", []), *node.attributes.get("cmd", [])]
    )
    if "0.0.0.0" not in cmd_text:
        return []
    env_keys = {str(k).upper() for k in node.attributes.get("env", {})}
    has_auth = any(any(tok in k for tok in _AUTH_ENV_KEYS) for k in env_keys)
    has_hc = bool(node.attributes.get("has_healthcheck", False))
    if has_auth and has_hc:
        return []
    missing = []
    if not has_auth:
        missing.append("auth env")
    if not has_hc:
        missing.append("HEALTHCHECK")
    return [
        _make_finding(
            INF_DCK_005,
            node,
            f"exposes AI port(s) {exposed_ai} on 0.0.0.0 missing {' and '.join(missing)}",
        )
    ]


def register_dockerfile_ai_rules(registry: RuleRegistry) -> None:
    registry.register_rule(INF_DCK_001, _eval_dck_001)
    registry.register_rule(INF_DCK_002, _eval_dck_002)
    registry.register_rule(INF_DCK_003, _eval_dck_003)
    registry.register_rule(INF_DCK_004, _eval_dck_004)
    registry.register_rule(INF_DCK_005, _eval_dck_005)
