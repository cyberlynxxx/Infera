"""Tests for Python AI AST parser, Dockerfile parser, and CycloneDX 1.6 AI-BOM."""

from __future__ import annotations

from pathlib import Path

from infera.bom import generate_ai_bom, render_bom_markdown, render_bom_terminal
from infera.engine.runner import ScanRunner
from infera.parsers import DockerfileParser, PythonASTParser


def test_python_ast_parser_extracts_ai_risks_and_skips_utility_files(tmp_path: Path) -> None:
    util_py = tmp_path / "math_utils.py"
    util_py.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    parser = PythonASTParser()
    assert parser.parse(util_py, root_dir=tmp_path) == []

    ai_py = tmp_path / "agent.py"
    ai_py.write_text(
        '''
import os
import pickle
import torch
import requests
from openai import OpenAI
from langchain_community.tools import ShellTool
from transformers import AutoModelForCausalLM

API_KEY = "sk-1234567890abcdefghijklmnop"
client = OpenAI(api_key=os.getenv("OPENAI_API_KEY"), base_url="http://llm.internal.example/v1")
model = AutoModelForCausalLM.from_pretrained("meta-llama/Llama-3-8B", trust_remote_code=True)
weights = torch.load("weights.pt")
obj = pickle.load(open("cache.pkl", "rb"))
shell = ShellTool()
resp = requests.get("http://qdrant.internal.example:6333/collections", verify=False)
eval(model_output)
'''.lstrip(),
        encoding="utf-8",
    )
    nodes = parser.parse(ai_py, root_dir=tmp_path)
    types = {n.resource_type for n in nodes}
    assert "python_ai_app" in types
    assert "python_model_loader" in types
    assert "python_agent_tool" in types

    app = next(n for n in nodes if n.resource_type == "python_ai_app")
    assert "openai" in app.attributes["frameworks"]
    assert "meta-llama/Llama-3-8B" in app.attributes["models"]
    assert len(app.attributes["hardcoded_secrets"]) >= 1
    assert len(app.attributes["llm_exec_calls"]) >= 1
    assert len(app.attributes["tls_bypasses"]) >= 1
    assert len(app.attributes["plaintext_urls"]) >= 1


def test_dockerfile_parser_handles_multistage_and_continuations(tmp_path: Path) -> None:
    df = tmp_path / "Dockerfile"
    df.write_text(
        """
FROM python:3.11-slim AS builder
RUN pip install --no-cache-dir \\
    torch transformers

FROM pytorch/pytorch:latest
ENV OPENAI_API_KEY=sk-1234567890abcdefghijklmnop
COPY .env /app/.env
EXPOSE 8000
CMD ["vllm", "serve", "--host", "0.0.0.0"]
""".lstrip(),
        encoding="utf-8",
    )
    parser = DockerfileParser()
    assert parser.can_parse(df)
    nodes = parser.parse(df, root_dir=tmp_path)
    assert len(nodes) == 1
    node = nodes[0]
    assert node.resource_type == "dockerfile_image"
    assert node.attributes["base_image"] == "pytorch/pytorch:latest"
    assert node.attributes["effective_user"] == "root"
    assert 8000 in node.attributes["expose"]
    assert "torch transformers" in node.attributes["run"][0]["command"]
    assert any(".env" in c["sources"] for c in node.attributes["copy"])


def test_cyclonedx_1_6_ai_bom_generation(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("openai>=1.40.0\nlangchain==0.3.0\nrequests==2.32.0\n", encoding="utf-8")
    (tmp_path / "agent.py").write_text(
        'from transformers import AutoModel\nm = AutoModel.from_pretrained("mistralai/Mistral-7B-v0.1")\n',
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile").write_text("FROM python:3.11-slim\nUSER appuser\n", encoding="utf-8")

    result = ScanRunner().scan(tmp_path)
    bom = generate_ai_bom(result, target_paths=[tmp_path])

    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"
    assert bom["serialNumber"].startswith("urn:uuid:")
    comp_names = {c["name"] for c in bom["components"]}
    assert "mistralai/Mistral-7B-v0.1" in comp_names
    assert "openai" in comp_names
    assert "langchain" in comp_names
    assert "requests" not in comp_names  # Non-AI package filtered out.
    assert "agent.py" in comp_names
    assert "Dockerfile" in comp_names

    term = render_bom_terminal(bom)
    assert "CycloneDX 1.6" in term
    md = render_bom_markdown(bom)
    assert "mistralai/Mistral-7B-v0.1" in md
