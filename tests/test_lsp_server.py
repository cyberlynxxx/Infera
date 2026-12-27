"""Unit tests for the pure-Python LSP JSON-RPC stdio server (`infera lsp`)."""

from __future__ import annotations

import io
import json
from pathlib import Path
from typing import Any

from infera.lsp.server import InferaLSPServer, uri_to_path


def _frame(payload: dict[str, Any]) -> bytes:
    body = json.dumps(payload).encode("utf-8")
    return f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body


def _read_all_frames(data: bytes) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    pos = 0
    while pos < len(data):
        hdr_end = data.find(b"\r\n\r\n", pos)
        if hdr_end == -1:
            break
        header = data[pos:hdr_end].decode("ascii")
        length = 0
        for line in header.splitlines():
            if line.lower().startswith("content-length:"):
                length = int(line.split(":", 1)[1].strip())
        start = hdr_end + 4
        end = start + length
        messages.append(json.loads(data[start:end].decode("utf-8")))
        pos = end
    return messages


def test_uri_to_path_handles_windows_and_posix() -> None:
    assert str(uri_to_path("file:///tmp/main.tf")).replace("\\", "/").endswith("tmp/main.tf")
    win = str(uri_to_path("file:///C:/infera/main.tf")).replace("\\", "/")
    assert win == "C:/infera/main.tf"


def test_lsp_initialize_diagnostics_code_action_and_shutdown(tmp_path: Path) -> None:
    tf_text = (
        'resource "aws_sagemaker_notebook_instance" "bad" {\n'
        '  name                   = "bad-nb"\n'
        '  role_arn               = "arn:aws:iam::123456789012:role/r"\n'
        '  instance_type          = "ml.t3.medium"\n'
        '  direct_internet_access = "Enabled"\n'
        '  root_access            = "Enabled"\n'
        '}\n'
    )
    file_path = tmp_path / "notebook.tf"
    uri = file_path.as_uri()

    stream_in = io.BytesIO(
        b"".join(
            [
                _frame({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
                _frame({"jsonrpc": "2.0", "method": "initialized", "params": {}}),
                _frame(
                    {
                        "jsonrpc": "2.0",
                        "method": "textDocument/didOpen",
                        "params": {
                            "textDocument": {
                                "uri": uri,
                                "languageId": "hcl",
                                "version": 1,
                                "text": tf_text,
                            }
                        },
                    }
                ),
                _frame(
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "textDocument/codeAction",
                        "params": {
                            "textDocument": {"uri": uri},
                            "range": {
                                "start": {"line": 0, "character": 0},
                                "end": {"line": 6, "character": 0},
                            },
                            "context": {"diagnostics": []},
                        },
                    }
                ),
                _frame({"jsonrpc": "2.0", "id": 3, "method": "shutdown"}),
                _frame({"jsonrpc": "2.0", "method": "exit"}),
            ]
        )
    )
    stream_out = io.BytesIO()
    exit_code = InferaLSPServer(in_stream=stream_in, out_stream=stream_out).run()
    assert exit_code == 0

    msgs = _read_all_frames(stream_out.getvalue())
    init_resp = next(m for m in msgs if m.get("id") == 1)
    assert init_resp["result"]["capabilities"]["codeActionProvider"] is True

    diag_msg = next(m for m in msgs if m.get("method") == "textDocument/publishDiagnostics")
    diags = diag_msg["params"]["diagnostics"]
    assert any(d["code"] == "INF-AWS-001" for d in diags)
    assert any(d["code"] == "INF-AWS-002" for d in diags)

    ca_resp = next(m for m in msgs if m.get("id") == 2)
    actions = ca_resp["result"]
    assert len(actions) >= 1
    assert actions[0]["kind"] == "quickfix"
    new_text = actions[0]["edit"]["changes"][uri][0]["newText"]
    assert '"Disabled"' in new_text
