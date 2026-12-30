"""Security finding, severity, compliance, and rule metadata models."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field

from infera.models.resource import CloudProvider, FileLocation


class Severity(StrEnum):
    """Finding severity ordered from lowest to highest risk."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @property
    def sarif_level(self) -> str:
        if self in {Severity.CRITICAL, Severity.HIGH}:
            return "error"
        if self is Severity.MEDIUM:
            return "warning"
        return "note"

    @property
    def security_severity(self) -> str:
        return _SECURITY_SEVERITY_SCORE[self]


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

_SECURITY_SEVERITY_SCORE: dict[Severity, str] = {
    Severity.LOW: "3.0",
    Severity.MEDIUM: "5.5",
    Severity.HIGH: "8.0",
    Severity.CRITICAL: "9.5",
}


class Confidence(StrEnum):
    """Calibrated confidence level for a static finding."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class CodeSnippet(BaseModel):
    """Source context excerpt for Rustc-style terminal and UI code frames."""

    file_path: str
    start_line: int = Field(ge=1)
    highlight_line: int = Field(ge=1)
    highlight_col_start: int = Field(default=1, ge=1)
    highlight_col_end: int = Field(default=1, ge=1)
    lines: list[tuple[int, str]] = Field(default_factory=list)


class ComplianceMapping(BaseModel):
    """Framework mappings for a security rule or finding."""

    owasp_llm: list[str] = Field(default_factory=list)
    mitre_atlas: list[str] = Field(default_factory=list)


class RemediationPatch(BaseModel):
    """Actionable remediation guidance and copy-paste patch snippet."""

    steps: list[str] = Field(default_factory=list)
    patch_snippet: str = ""


class RuleMetadata(BaseModel):
    """Static catalog metadata for a registered security rule."""

    rule_id: str
    title: str
    severity: Severity
    provider: CloudProvider
    target_types: list[str] = Field(default_factory=list)
    compliance: ComplianceMapping
    description: str
    remediation: RemediationPatch
    is_chain_rule: bool = False


class Finding(BaseModel):
    """Concrete security finding produced by a rule evaluation."""

    rule_id: str
    title: str
    severity: Severity
    provider: CloudProvider
    resource_id: str
    resource_address: str
    resource_type: str
    location: FileLocation
    compliance: ComplianceMapping
    description: str
    evidence: str
    remediation: RemediationPatch
    suppressed: bool = False
    suppression_reason: str | None = None
    baselined: bool = False
    fingerprint: str = ""
    chain_nodes: list[str] = Field(default_factory=list)
    chain_edges: list[str] = Field(default_factory=list)
    taint_trace: list[str] = Field(default_factory=list)
    confidence: Confidence = Confidence.HIGH
    code_snippet: CodeSnippet | None = None
