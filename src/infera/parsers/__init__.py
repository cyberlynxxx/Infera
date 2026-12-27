"""Infrastructure configuration parsers."""

from infera.parsers.base import BaseParser
from infera.parsers.docker_compose import DockerComposeParser
from infera.parsers.iam_policy import IAMPolicyParser
from infera.parsers.kubernetes import KubernetesParser
from infera.parsers.terraform import TerraformParser


def default_parsers() -> list[BaseParser]:
    """Return the default ordered list of offline infrastructure parsers."""
    return [
        TerraformParser(),
        KubernetesParser(),
        DockerComposeParser(),
        IAMPolicyParser(),
    ]


__all__ = [
    "BaseParser",
    "DockerComposeParser",
    "IAMPolicyParser",
    "KubernetesParser",
    "TerraformParser",
    "default_parsers",
]
