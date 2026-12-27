"""Regression tests for bugs and false positives caught in the 25-repo audit."""

from __future__ import annotations

from pathlib import Path

from infera.engine.runner import ScanRunner
from infera.parsers import AgenticConfigParser, PythonASTParser, TSJSParser
from infera.parsers.terraform import TerraformParser


def test_ts_regexp_exec_is_not_flagged_as_shell_exec(tmp_path: Path) -> None:
    f = tmp_path / "matcher.ts"
    f.write_text(
        '''
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
const re = /tool:([a-z]+)/;
export function parse(input: string) {
  const server = new Server({ name: "safe", version: "1.0.0" });
  const m = re.exec(input);
  return { server, m };
}
'''.lstrip(),
        encoding="utf-8",
    )
    nodes = TSJSParser().parse(f, root_dir=tmp_path)
    assert len(nodes) == 1
    assert nodes[0].attributes["mcp_shell_execs"] == []


def test_python_rfc2606_example_url_and_shell_tool_dedup(tmp_path: Path) -> None:
    f = tmp_path / "app.py"
    f.write_text(
        '''
import requests
from langchain_community.tools import ShellTool

requests.get("http://mcp.example.com/sse")
t = ShellTool()
'''.lstrip(),
        encoding="utf-8",
    )
    nodes = PythonASTParser().parse(f, root_dir=tmp_path)
    app = next(n for n in nodes if n.resource_type == "python_ai_app")
    assert app.attributes["plaintext_urls"] == []
    tools = [n for n in nodes if n.resource_type == "python_agent_tool"]
    assert len(tools) == 1


def test_crewai_agents_yaml_not_treated_as_gateway(tmp_path: Path) -> None:
    f = tmp_path / "agents.yaml"
    f.write_text(
        """
researcher:
  role: Senior Researcher
  goal: Gather technical facts
  backstory: Experienced analyst
""".lstrip(),
        encoding="utf-8",
    )
    assert not AgenticConfigParser().can_parse(f)


def test_fake_for_tests_env_in_workflow_not_flagged(tmp_path: Path) -> None:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yml").write_text(
        """
name: ci
on: [push]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - name: test
        env:
          OPENAI_API_KEY: fake-for-tests
        run: pytest
""".lstrip(),
        encoding="utf-8",
    )
    res = ScanRunner().scan(tmp_path)
    ids = {f.rule_id for f in res.active_findings}
    assert "INF-CICD-004" not in ids
    assert "INF-K8S-003" not in ids


def test_terraform_hcl_cache_avoids_reparsing(tmp_path: Path) -> None:
    tf = tmp_path / "main.tf"
    tf.write_text(
        'variable "env" { default = "dev" }\nresource "aws_s3_bucket" "b" { bucket = "${var.env}-ai" }\n',
        encoding="utf-8",
    )
    parser = TerraformParser()
    nodes1 = parser.parse(tf, root_dir=tmp_path)
    assert len(nodes1) == 1
    assert tf.resolve() in parser.resolver._hcl_cache
    nodes2 = parser.parse(tf, root_dir=tmp_path)
    assert len(nodes2) == 1
