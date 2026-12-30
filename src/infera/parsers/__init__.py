"""Infrastructure configuration parsers."""

from __future__ import annotations

from pathlib import Path

from infera.parsers.agentic import AgenticConfigParser
from infera.parsers.base import BaseParser
from infera.parsers.ci_multi import GitLabBitbucketCIParser
from infera.parsers.cloudformation import CloudFormationParser
from infera.parsers.docker_compose import DockerComposeParser
from infera.parsers.dockerfile import DockerfileParser
from infera.parsers.github_actions import GitHubActionsParser
from infera.parsers.helm import HelmParser
from infera.parsers.iam_policy import IAMPolicyParser
from infera.parsers.kubernetes import KubernetesParser
from infera.parsers.kustomize import KustomizeParser
from infera.parsers.model_supply_chain import ModelSupplyChainParser
from infera.parsers.prompt_audit import PromptAuditParser
from infera.parsers.pulumi import PulumiParser
from infera.parsers.python_ast import PythonASTParser
from infera.parsers.secrets_entropy import SecretsEntropyParser
from infera.parsers.terraform import TerraformParser
from infera.parsers.tfstate import TFStateParser
from infera.parsers.ts_js_ast import TSJSParser


def default_parsers(
    var_files: list[Path] | None = None,
    helm_values: list[Path] | None = None,
) -> list[BaseParser]:
    """Return the default ordered list of offline infrastructure parsers."""
    return [
        TerraformParser(var_files=var_files),
        TFStateParser(),
        HelmParser(helm_values=helm_values),
        CloudFormationParser(),
        KustomizeParser(),
        KubernetesParser(),
        DockerComposeParser(),
        DockerfileParser(),
        GitHubActionsParser(),
        GitLabBitbucketCIParser(),
        AgenticConfigParser(),
        IAMPolicyParser(),
        PythonASTParser(),
        TSJSParser(),
        ModelSupplyChainParser(),
    ]


def supplemental_parsers() -> list[BaseParser]:
    """Return supplemental parsers that enrich files without exclusive ownership."""
    return [
        PromptAuditParser(),
        SecretsEntropyParser(),
        PulumiParser(),
    ]


__all__ = [
    "AgenticConfigParser",
    "BaseParser",
    "CloudFormationParser",
    "DockerComposeParser",
    "DockerfileParser",
    "GitHubActionsParser",
    "GitLabBitbucketCIParser",
    "HelmParser",
    "IAMPolicyParser",
    "KubernetesParser",
    "KustomizeParser",
    "ModelSupplyChainParser",
    "PromptAuditParser",
    "PulumiParser",
    "PythonASTParser",
    "SecretsEntropyParser",
    "TFStateParser",
    "TSJSParser",
    "TerraformParser",
    "default_parsers",
    "supplemental_parsers",
]
