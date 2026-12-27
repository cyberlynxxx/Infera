"""Infrastructure configuration parsers."""

from __future__ import annotations

from pathlib import Path

from infera.parsers.base import BaseParser
from infera.parsers.docker_compose import DockerComposeParser
from infera.parsers.github_actions import GitHubActionsParser
from infera.parsers.iam_policy import IAMPolicyParser
from infera.parsers.kubernetes import KubernetesParser
from infera.parsers.terraform import TerraformParser


def default_parsers(var_files: list[Path] | None = None) -> list[BaseParser]:
    """Return the default ordered list of offline infrastructure parsers."""
    return [
        TerraformParser(var_files=var_files),
        KubernetesParser(),
        DockerComposeParser(),
        GitHubActionsParser(),
        IAMPolicyParser(),
    ]


__all__ = [
    "BaseParser",
    "DockerComposeParser",
    "GitHubActionsParser",
    "IAMPolicyParser",
    "KubernetesParser",
    "TerraformParser",
    "default_parsers",
]
