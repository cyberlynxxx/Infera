"""Tests for network reachability engine, downstream impact fix, and model supply chain parser."""

from __future__ import annotations

from pathlib import Path

from infera.graph.builder import GraphBuilder
from infera.graph.network_reachability import (
    find_open_ai_ingress_ports,
    is_imdsv1_allowed,
    is_public_rag_database,
    namespace_has_default_deny_ingress,
)
from infera.models.graph import EdgeType
from infera.parsers import KubernetesParser, ModelSupplyChainParser, TerraformParser


def test_k8s_networkpolicy_lateral_movement(tmp_path: Path) -> None:
    k8s = tmp_path / "cluster.yaml"
    k8s.write_text(
        """
apiVersion: v1
kind: Service
metadata:
  name: web-svc
  namespace: ai-open
spec:
  type: LoadBalancer
  selector:
    app: web
  ports:
    - port: 80
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-app
  namespace: ai-open
spec:
  template:
    metadata:
      labels:
        app: web
    spec:
      containers:
        - name: web
          image: nginx:1.27
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: qdrant-internal
  namespace: ai-open
spec:
  template:
    metadata:
      labels:
        app: qdrant
    spec:
      containers:
        - name: qdrant
          image: qdrant/qdrant:v1.12.0
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-ingress
  namespace: ai-locked
spec:
  podSelector: {}
  policyTypes:
    - Ingress
""".lstrip(),
        encoding="utf-8",
    )
    nodes = KubernetesParser().parse(k8s, root_dir=tmp_path)
    graph = GraphBuilder().build(nodes)

    assert not namespace_has_default_deny_ingress("ai-open", graph)
    assert namespace_has_default_deny_ingress("ai-locked", graph)
    assert any(e.edge_type is EdgeType.LATERAL_MOVEMENT for e in graph.edges)


def test_cloud_sg_imdsv1_and_public_db(tmp_path: Path) -> None:
    tf = tmp_path / "net.tf"
    tf.write_text(
        '''
resource "aws_security_group" "open_ai" {
  name = "open-ai-sg"
  ingress {
    from_port   = 6333
    to_port     = 6333
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "ml_host" {
  ami           = "ami-123456"
  instance_type = "g5.xlarge"
}

resource "aws_db_instance" "rag_pg" {
  identifier          = "rag-pg"
  publicly_accessible = true
}
'''.lstrip(),
        encoding="utf-8",
    )
    nodes = TerraformParser().parse(tf, root_dir=tmp_path)
    sg = next(n for n in nodes if n.resource_type == "aws_security_group")
    ec2 = next(n for n in nodes if n.resource_type == "aws_instance")
    db = next(n for n in nodes if n.resource_type == "aws_db_instance")

    assert 6333 in find_open_ai_ingress_ports(sg)
    assert is_imdsv1_allowed(ec2) is True
    assert is_public_rag_database(db)[0] is True


def test_model_supply_chain_parser_ssti_and_unpinned_deps(tmp_path: Path) -> None:
    tok = tmp_path / "tokenizer_config.json"
    tok.write_text(
        '{"chat_template": "{{ \'\'.__class__.__mro__[1].__subclasses__() }}"}',
        encoding="utf-8",
    )
    pkg = tmp_path / "package.json"
    pkg.write_text(
        '{"dependencies": {"openai": "^4.0.0", "@modelcontextprotocol/sdk": "latest", "react": "18.3.1"}}',
        encoding="utf-8",
    )
    parser = ModelSupplyChainParser()
    tok_nodes = parser.parse(tok, root_dir=tmp_path)
    assert tok_nodes[0].attributes["ssti_hits"]

    pkg_nodes = parser.parse(pkg, root_dir=tmp_path)
    deps = {d["name"]: d for d in pkg_nodes[0].attributes["dependencies"]}
    assert deps["openai"]["unpinned"] is True
    assert deps["@modelcontextprotocol/sdk"]["unpinned"] is True
    assert "react" not in deps
