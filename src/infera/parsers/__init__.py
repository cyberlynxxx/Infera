"""Infrastructure configuration parsers."""

from __future__ import annotations

from pathlib import Path

from infera.parsers.agentic import AgenticConfigParser
from infera.parsers.base import BaseParser
from infera.parsers.cloudformation import CloudFormationParser
from infera.parsers.docker_compose import DockerComposeParser
from infera.parsers.dockerfile import DockerfileParser
from infera.parsers.github_actions import GitHubActionsParser
from infera.parsers.helm import HelmParser
from infera.parsers.iam_policy import IAMPolicyParser
from infera.parsers.kubernetes import KubernetesParser
from infera.parsers.model_supply_chain import ModelSupplyChainParser
from infera.parsers.python_ast import PythonASTParser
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
        KubernetesParser(),
        DockerComposeParser(),
        DockerfileParser(),
        GitHubActionsParser(),
        AgenticConfigParser(),
        IAMPolicyParser(),
        PythonASTParser(),
        TSJSParser(),
        ModelSupplyChainParser(),
    ]


__all__ = [
    "AgenticConfigParser",
    "BaseParser",
    "CloudFormationParser",
    "DockerComposeParser",
    "DockerfileParser",
    "GitHubActionsParser",
    "HelmParser",
    "IAMPolicyParser",
    "KubernetesParser",
    "ModelSupplyChainParser",
    "PythonASTParser",
    "TFStateParser",
    "TSJSParser",
    "TerraformParser",
    "default_parsers",
]
