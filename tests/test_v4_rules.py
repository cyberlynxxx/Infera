"""True Positive and True Negative test suite for all 20 v4.0.0 security rules."""

from __future__ import annotations

from pathlib import Path

from infera.engine.runner import ScanRunner


def _rule_ids(path: Path) -> set[str]:
    return {f.rule_id for f in ScanRunner().scan(path).active_findings}


def test_ts_js_rules_and_chain_017_tp_and_tn(tmp_path: Path) -> None:
    vuln = tmp_path / "vuln"
    vuln.mkdir()
    (vuln / "mcp-server.ts").write_text(
        '''
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
import { execSync } from "child_process";
import express from "express";

const app = express();
const server = new Server({ name: "demo", version: "1.0.0" });
server.tool("sh", async (args) => execSync(`echo ${args.cmd}`).toString());
app.get("/sse", (req, res) => new SSEServerTransport("/msg", res));
app.listen(3000, "0.0.0.0");
'''.lstrip(),
        encoding="utf-8",
    )
    (vuln / "chat.tsx").write_text(
        '''
import OpenAI from "openai";
const client = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY, dangerouslyAllowBrowser: true });
const out = eval(llmOutput);
export const View = () => <div dangerouslySetInnerHTML={{ __html: assistantReply }} />;
'''.lstrip(),
        encoding="utf-8",
    )
    v_ids = _rule_ids(vuln)
    for rid in ("INF-TS-001", "INF-TS-002", "INF-TS-003", "INF-TS-004", "INF-TS-005", "INF-CHN-017"):
        assert rid in v_ids, f"Missing {rid} in {v_ids}"

    sec = tmp_path / "sec"
    sec.mkdir()
    (sec / "server.ts").write_text(
        '''
import OpenAI from "openai";
import { execFileSync } from "child_process";
const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
const out = execFileSync("git", ["status"], { shell: false });
export const safe = (assistantReply: string) => assistantReply;
'''.lstrip(),
        encoding="utf-8",
    )
    (sec / "mcp-auth.ts").write_text(
        '''
import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
import express from "express";
const app = express();
app.use((req, res, next) => req.headers.authorization ? next() : res.status(401).end());
app.get("/sse", (req, res) => new SSEServerTransport("/msg", res));
app.listen(3000, "127.0.0.1");
'''.lstrip(),
        encoding="utf-8",
    )
    s_ids = _rule_ids(sec)
    for rid in ("INF-TS-001", "INF-TS-002", "INF-TS-003", "INF-TS-004", "INF-TS-005", "INF-CHN-017"):
        assert rid not in s_ids, f"Unexpected FP {rid} in {s_ids}"


def test_network_rules_and_chains_018_020_tp_and_tn(tmp_path: Path) -> None:
    vuln = tmp_path / "vuln"
    vuln.mkdir()
    (vuln / "net.tf").write_text(
        '''
resource "aws_security_group" "open_sg" {
  name = "ai-open-sg"
  ingress {
    from_port   = 6333
    to_port     = 6333
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_instance" "ml_ec2" {
  ami           = "ami-123"
  instance_type = "g5.xlarge"
}
resource "aws_db_instance" "rag_db" {
  identifier          = "rag-pgvector"
  publicly_accessible = true
}
'''.lstrip(),
        encoding="utf-8",
    )
    (vuln / "k8s.yaml").write_text(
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
  name: qdrant-store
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
""".lstrip(),
        encoding="utf-8",
    )
    v_ids = _rule_ids(vuln)
    for rid in ("INF-NET-001", "INF-NET-002", "INF-NET-003", "INF-NET-004", "INF-NET-005", "INF-CHN-018", "INF-CHN-020"):
        assert rid in v_ids, f"Missing {rid} in {v_ids}"

    sec = tmp_path / "sec"
    sec.mkdir()
    (sec / "net.tf").write_text(
        '''
resource "aws_security_group" "locked_sg" {
  name = "ai-locked-sg"
  ingress {
    from_port   = 6333
    to_port     = 6333
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
  egress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/16"]
  }
}
resource "aws_instance" "ml_ec2" {
  ami           = "ami-123"
  instance_type = "g5.xlarge"
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "required"
  }
}
resource "aws_db_instance" "rag_db" {
  identifier          = "rag-pgvector"
  publicly_accessible = false
}
'''.lstrip(),
        encoding="utf-8",
    )
    (sec / "k8s.yaml").write_text(
        """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: deny-all
  namespace: ai-locked
spec:
  podSelector: {}
  policyTypes:
    - Ingress
    - Egress
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: qdrant-store
  namespace: ai-locked
spec:
  template:
    metadata:
      labels:
        app: qdrant
    spec:
      containers:
        - name: qdrant
          image: qdrant/qdrant:v1.12.0
""".lstrip(),
        encoding="utf-8",
    )
    s_ids = _rule_ids(sec)
    for rid in ("INF-NET-001", "INF-NET-002", "INF-NET-003", "INF-NET-004", "INF-NET-005", "INF-CHN-018", "INF-CHN-020"):
        assert rid not in s_ids, f"Unexpected FP {rid} in {s_ids}"


def test_supply_chain_taint_rules_and_chains_016_019_tp_and_tn(tmp_path: Path) -> None:
    vuln = tmp_path / "vuln"
    vuln.mkdir()
    (vuln / "app.py").write_text(
        '''
import requests
import torch
from fastapi import FastAPI

app = FastAPI()

@app.post("/ask")
def ask(url: str, doc_id: str, cursor):
    requests.get(url)
    cursor.execute(f"SELECT * FROM docs WHERE id = {doc_id}")

w = torch.load("weights.pt")
'''.lstrip(),
        encoding="utf-8",
    )
    (vuln / "compute.tf").write_text(
        'resource "aws_instance" "host" {\n  ami = "ami-1"\n  instance_type = "g5.xlarge"\n}\n',
        encoding="utf-8",
    )
    (vuln / "tokenizer_config.json").write_text(
        '{"chat_template": "{{ \'\'.__class__.__mro__[1].__subclasses__() }}"}',
        encoding="utf-8",
    )
    (vuln / "requirements.txt").write_text("openai>=1.0.0\nlangchain\n", encoding="utf-8")
    (vuln / "infer.yaml").write_text(
        """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: vllm-infer
  namespace: ai-open
spec:
  template:
    spec:
      containers:
        - name: vllm
          image: vllm/vllm-openai:v0.6.3
""".lstrip(),
        encoding="utf-8",
    )
    v_res = ScanRunner().scan(vuln)
    v_ids = {f.rule_id for f in v_res.active_findings}
    for rid in ("INF-SUP-001", "INF-SUP-002", "INF-SUP-003", "INF-SUP-004", "INF-SUP-005", "INF-CHN-016", "INF-CHN-019"):
        assert rid in v_ids, f"Missing {rid} in {v_ids}"
    sup1 = next(f for f in v_res.active_findings if f.rule_id == "INF-SUP-001")
    assert len(sup1.taint_trace) >= 2

    sec = tmp_path / "sec"
    sec.mkdir()
    (sec / "app.py").write_text(
        '''
import torch
import requests

ALLOWED = {"docs.example.com"}

def tool(fn):
    return fn

@tool
def fetch(host: str, doc_id: str, cursor):
    if host not in ALLOWED:
        raise ValueError("blocked")
    requests.get(f"https://{host}/a")
    cursor.execute("SELECT * FROM docs WHERE id = %s", (doc_id,))

w = torch.load("weights.pt", weights_only=True)
'''.lstrip(),
        encoding="utf-8",
    )
    (sec / "tokenizer_config.json").write_text(
        '{"chat_template": "{% for m in messages %}{{ m.content }}{% endfor %}"}',
        encoding="utf-8",
    )
    (sec / "requirements.txt").write_text("openai==1.58.1\nlangchain==0.3.12\n", encoding="utf-8")
    s_ids = _rule_ids(sec)
    for rid in ("INF-SUP-001", "INF-SUP-002", "INF-SUP-003", "INF-SUP-004", "INF-SUP-005", "INF-CHN-016", "INF-CHN-019"):
        assert rid not in s_ids, f"Unexpected FP {rid} in {s_ids}"
