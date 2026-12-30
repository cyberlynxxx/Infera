"""Normalized infrastructure resource models."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class CloudProvider(StrEnum):
    """Supported cloud and runtime providers."""

    AWS = "aws"
    GCP = "gcp"
    AZURE = "azure"
    KUBERNETES = "kubernetes"
    DOCKER = "docker"
    CICD = "cicd"
    AGENTIC = "agentic"
    PYTHON = "python"
    TYPESCRIPT = "typescript"
    MULTI = "multi"


class ResourceSource(StrEnum):
    """Source format from which a resource node was parsed."""

    TERRAFORM = "terraform"
    TERRAFORM_PLAN = "terraform_plan"
    KUBERNETES = "kubernetes"
    DOCKER_COMPOSE = "docker_compose"
    IAM_POLICY = "iam_policy"
    GITHUB_ACTIONS = "github_actions"
    HELM = "helm"
    CLOUDFORMATION = "cloudformation"
    TFSTATE = "tfstate"
    AGENTIC = "agentic"
    PYTHON_AST = "python_ast"
    DOCKERFILE = "dockerfile"
    TS_JS = "ts_js"
    MODEL_ARTIFACT = "model_artifact"
    PROMPT_AUDIT = "prompt_audit"
    SECRETS_ENTROPY = "secrets_entropy"
    PULUMI = "pulumi"
    GITLAB_CI = "gitlab_ci"
    BITBUCKET_CI = "bitbucket_ci"
    DATA_PIPELINE = "data_pipeline"
    KUSTOMIZE = "kustomize"
    CROSS_FILE = "cross_file"


class FileLocation(BaseModel):
    """Exact source file location for a parsed resource or finding."""

    file_path: str
    start_line: int = Field(default=1, ge=1)
    end_line: int = Field(default=1, ge=1)


class ResourceNode(BaseModel):
    """Normalized representation of a single IaC, container, or IAM resource."""

    id: str
    address: str
    resource_type: str
    name: str
    provider: CloudProvider
    source: ResourceSource
    attributes: dict[str, Any] = Field(default_factory=dict)
    references: list[str] = Field(default_factory=list)
    location: FileLocation
    repo_root: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)
