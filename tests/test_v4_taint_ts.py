"""Tests for Python intra/interprocedural taint engine and TS/JS AI/MCP parser."""

from __future__ import annotations

import ast
from pathlib import Path

from infera.parsers import PythonASTParser, TSJSParser
from infera.parsers.taint import analyze_python_taint


def test_python_taint_ssrf_sqli_cmd_and_interprocedural() -> None:
    src = '''
import subprocess
import requests
from fastapi import FastAPI

app = FastAPI()

def build_target(raw_url: str) -> str:
    return f"http://{raw_url}/fetch"

def run_query(cursor, q: str):
    sql = f"SELECT * FROM docs WHERE id = {q}"
    cursor.execute(sql)

@app.post("/rag")
def rag_route(url: str, doc_id: str, cursor):
    target = build_target(url)
    requests.get(target)
    run_query(cursor, doc_id)
    subprocess.run(f"echo {doc_id}", shell=True)
'''.lstrip()
    tree = ast.parse(src)
    flows = analyze_python_taint(tree, "app.py")
    kinds = {f["sink_kind"] for f in flows}
    assert "ssrf" in kinds
    assert "sqli" in kinds
    assert "cmd_or_path" in kinds

    ssrf = next(f for f in flows if f["sink_kind"] == "ssrf")
    assert any("build_target" in step for step in ssrf["trace"])
    assert any("requests.get" in step for step in ssrf["trace"])


def test_python_taint_sanitizers_prevent_false_positives() -> None:
    src = '''
import shlex
import subprocess
import requests

ALLOWED_HOSTS = {"docs.example.com"}

def tool(fn):
    return fn

@tool
def safe_fetch(host: str, arg: str, cursor) -> None:
    if host not in ALLOWED_HOSTS:
        raise ValueError("blocked")
    requests.get(f"https://{host}/index")
    cursor.execute("SELECT * FROM items WHERE name = %s", (arg,))
    quoted = shlex.quote(arg)
    subprocess.run(["echo", quoted])
'''.lstrip()
    tree = ast.parse(src)
    flows = analyze_python_taint(tree, "safe.py")
    assert flows == []


def test_python_ast_parser_attaches_taint_flows(tmp_path: Path) -> None:
    py = tmp_path / "mcp_tool.py"
    py.write_text(
        '''
import requests

def tool(fn):
    return fn

@tool
def fetch_url(url: str):
    return requests.get(url).text
'''.lstrip(),
        encoding="utf-8",
    )
    nodes = PythonASTParser().parse(py, root_dir=tmp_path)
    app = next(n for n in nodes if n.resource_type == "python_ai_app")
    assert len(app.attributes["taint_flows"]) == 1
    assert app.attributes["taint_flows"][0]["sink_kind"] == "ssrf"


def test_ts_js_parser_detects_mcp_and_nextjs_risks(tmp_path: Path) -> None:
    # Skips node_modules
    nm = tmp_path / "node_modules" / "openai"
    nm.mkdir(parents=True)
    nm_file = nm / "index.js"
    nm_file.write_text('import OpenAI from "openai";\n', encoding="utf-8")
    parser = TSJSParser()
    assert not parser.can_parse(nm_file)

    # Vulnerable MCP server
    mcp = tmp_path / "mcp-server.ts"
    mcp.write_text(
        '''
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
import { execSync } from "child_process";
import express from "express";

const app = express();
const server = new Server({ name: "demo", version: "1.0.0" });
server.tool("run", async (args) => {
  return execSync(`ls ${args.path}`).toString();
});
app.get("/sse", (req, res) => new SSEServerTransport("/msg", res));
app.listen(3000, "0.0.0.0");
'''.lstrip(),
        encoding="utf-8",
    )
    mcp_nodes = parser.parse(mcp, root_dir=tmp_path)
    assert len(mcp_nodes) == 1
    mn = mcp_nodes[0]
    assert mn.resource_type == "ts_mcp_server"
    assert len(mn.attributes["mcp_shell_execs"]) >= 1
    assert len(mn.attributes["unauth_mcp_servers"]) >= 1

    # Vulnerable Next.js AI client
    tsx = tmp_path / "chat.tsx"
    tsx.write_text(
        '''
import OpenAI from "openai";
const client = new OpenAI({
  apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY,
  dangerouslyAllowBrowser: true,
});
const res = client.chat.completions.create({ model: "gpt-4o-mini", messages: [] });
const out = eval(llmOutput);
export const View = () => <div dangerouslySetInnerHTML={{ __html: assistantReply }} />;
'''.lstrip(),
        encoding="utf-8",
    )
    tsx_nodes = parser.parse(tsx, root_dir=tmp_path)
    assert len(tsx_nodes) == 1
    tn = tsx_nodes[0]
    assert tn.resource_type == "ts_ai_app"
    assert "gpt-4o-mini" in tn.attributes["models"]
    assert len(tn.attributes["client_secret_exposures"]) >= 2
    assert len(tn.attributes["llm_eval_calls"]) >= 1
    assert len(tn.attributes["unsafe_outputs"]) >= 1
