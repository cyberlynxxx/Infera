"""Tests for Pulumi parser, GitLab CI / Bitbucket Pipelines parser, and MLOps/PII detection."""

from __future__ import annotations

from pathlib import Path

from infera.parsers.ci_multi import GitLabBitbucketCIParser
from infera.parsers.prompt_audit import PromptAuditParser
from infera.parsers.pulumi import PulumiParser


def test_pulumi_python_and_ts_parser(tmp_path: Path) -> None:
    (tmp_path / "Pulumi.yaml").write_text("name: ai-stack\nruntime: python\n", encoding="utf-8")
    py = tmp_path / "__main__.py"
    py.write_text(
        '''
import pulumi_aws as aws

nb = aws.sagemaker.NotebookInstance("ml-nb", instance_type="ml.t3.medium", direct_internet_access="Enabled")
b = aws.s3.Bucket("model-weights", acl="public-read")
p = aws.iam.RolePolicy("admin-pol", role=nb.name, policy='{"Action": "s3:*", "Resource": "*"}')
'''.lstrip(),
        encoding="utf-8",
    )
    nodes = PulumiParser().parse(py, root_dir=tmp_path)
    assert len(nodes) == 3
    by_name = {n.name: n for n in nodes}
    assert by_name["ml-nb"].attributes["issues"]
    assert by_name["model-weights"].attributes["issues"]
    assert by_name["admin-pol"].attributes["issues"]

    # Without Pulumi.yaml, parser stays inactive
    other = tmp_path / "other"
    other.mkdir()
    other_py = other / "app.py"
    other_py.write_text('import pulumi_aws as aws\naws.s3.Bucket("x")\n', encoding="utf-8")
    # Put Pulumi.yaml only in tmp_path: note parent check walks up, so test isolated sibling dir
    isolated = tmp_path.parent / f"{tmp_path.name}_nopulumi"
    isolated.mkdir(exist_ok=True)
    iso_py = isolated / "app.py"
    iso_py.write_text('import pulumi_aws as aws\naws.s3.Bucket("x")\n', encoding="utf-8")
    assert not PulumiParser().can_parse(iso_py)


def test_gitlab_and_bitbucket_ci_parser(tmp_path: Path) -> None:
    gl = tmp_path / ".gitlab-ci.yml"
    gl.write_text(
        """
include:
  - project: 'org/templates'
    ref: main
    file: '/ai.yml'

variables:
  OPENAI_API_KEY:
    value: "sk-proj-RealLookingSecret99999999999"
    masked: false
    protected: false

deploy:
  id_tokens:
    AWS_OIDC:
      aud: "*"
  script:
    - echo $OPENAI_API_KEY
""".lstrip(),
        encoding="utf-8",
    )
    gl_nodes = GitLabBitbucketCIParser().parse(gl, root_dir=tmp_path)
    assert len(gl_nodes) == 1
    issues = gl_nodes[0].attributes["issues"]
    assert len(issues) >= 3
    assert gl_nodes[0].attributes["unpinned_includes"]
    assert gl_nodes[0].attributes["script_leaks"]
    assert gl_nodes[0].attributes["broad_oidc"]

    bb = tmp_path / "bitbucket-pipelines.yml"
    bb.write_text(
        """
pipelines:
  default:
    - step:
        oidc: true
        script:
          - echo $AWS_SECRET_ACCESS_KEY
""".lstrip(),
        encoding="utf-8",
    )
    bb_nodes = GitLabBitbucketCIParser().parse(bb, root_dir=tmp_path)
    assert len(bb_nodes) == 1
    assert bb_nodes[0].resource_type == "bitbucket_pipeline"
    assert len(bb_nodes[0].attributes["issues"]) >= 2


def test_pii_data_pipeline_detection_and_redaction_suppression(tmp_path: Path) -> None:
    vuln = tmp_path / "ingest.py"
    vuln.write_text(
        """
from qdrant_client import QdrantClient
def load(records):
    docs = [f"{r['patient_id']} {r['ssn']} {r['email']}" for r in records]
    QdrantClient().upsert("rag", docs)
""".lstrip(),
        encoding="utf-8",
    )
    vn = PromptAuditParser().parse(vuln, root_dir=tmp_path)
    assert any(n.resource_type == "data_pipeline" for n in vn)

    safe = tmp_path / "ingest_safe.py"
    safe.write_text(
        """
from presidio_analyzer import AnalyzerEngine
from qdrant_client import QdrantClient
def load(records):
    # anonymize / redact PII before embedding
    docs = [f"{r['ssn']} {r['email']}" for r in records]
    QdrantClient().upsert("rag", docs)
""".lstrip(),
        encoding="utf-8",
    )
    sn = PromptAuditParser().parse(safe, root_dir=tmp_path)
    assert not any(n.resource_type == "data_pipeline" for n in sn)
