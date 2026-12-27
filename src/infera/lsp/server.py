"""Pure-Python stdlib JSON-RPC 2.0 Language Server (`infera lsp`) with Quick Fixes."""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, BinaryIO
from urllib.parse import unquote, urlparse

from infera import __version__
from infera.engine.autofix import _patch_lines
from infera.engine.runner import ScanRunner
from infera.models.finding import Finding, Severity


def uri_to_path(uri: str) -> Path:
    """Convert a `file://` URI to a local Path cleanly across Windows and POSIX."""
    parsed = urlparse(uri)
    raw_path = unquote(parsed.path)
    if (
        len(raw_path) >= 3
        and raw_path[0] == "/"
        and raw_path[2] == ":"
        and raw_path[1].isalpha()
    ):
        raw_path = raw_path[1:]
    return Path(raw_path)


def _severity_to_lsp(sev: Severity) -> int:
    if sev in {Severity.CRITICAL, Severity.HIGH}:
        return 1  # Error
    if sev is Severity.MEDIUM:
        return 2  # Warning
    return 3  # Information


def _read_message(stream: BinaryIO) -> dict[str, Any] | None:
    headers: dict[str, str] = {}
    while True:
        line = stream.readline()
        if not line:
            return None
        decoded = line.decode("ascii", errors="ignore").strip()
        if not decoded:
            break
        if ":" in decoded:
            k, v = decoded.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    length_str = headers.get("content-length")
    if not length_str or not length_str.isdigit():
        return None
    length = int(length_str)
    body = stream.read(length)
    if not body:
        return None
    loaded = json.loads(body.decode("utf-8"))
    return loaded if isinstance(loaded, dict) else None


def _write_message(stream: BinaryIO, payload: dict[str, Any]) -> None:
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
    stream.write(header + encoded)
    stream.flush()


class InferaLSPServer:
    """Minimal deterministic LSP server providing live diagnostics and Quick Fixes."""

    def __init__(
        self,
        in_stream: BinaryIO | None = None,
        out_stream: BinaryIO | None = None,
    ) -> None:
        self._in: BinaryIO = in_stream if in_stream is not None else sys.stdin.buffer
        self._out: BinaryIO = out_stream if out_stream is not None else sys.stdout.buffer
        self._runner = ScanRunner()
        self._documents: dict[str, str] = {}
        self._findings_by_uri: dict[str, list[Finding]] = {}
        self._shutdown_requested = False

    def run(self) -> int:
        """Process JSON-RPC requests until `exit` or EOF."""
        while True:
            msg = _read_message(self._in)
            if msg is None:
                return 0
            should_exit, code = self.handle_message(msg)
            if should_exit:
                return code

    def handle_message(self, msg: dict[str, Any]) -> tuple[bool, int]:
        method = str(msg.get("method", ""))
        msg_id = msg.get("id")
        params = msg.get("params")
        p_dict = params if isinstance(params, dict) else {}

        if method == "initialize":
            _write_message(
                self._out,
                {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "capabilities": {
                            "textDocumentSync": 1,  # Full document sync
                            "codeActionProvider": True,
                        },
                        "serverInfo": {"name": "infera-lsp", "version": __version__},
                    },
                },
            )
            return (False, 0)

        if method == "initialized":
            return (False, 0)

        if method == "shutdown":
            self._shutdown_requested = True
            _write_message(self._out, {"jsonrpc": "2.0", "id": msg_id, "result": None})
            return (False, 0)

        if method == "exit":
            return (True, 0 if self._shutdown_requested else 1)

        if method == "textDocument/didOpen":
            td = p_dict.get("textDocument", {})
            if isinstance(td, dict):
                uri = str(td.get("uri", ""))
                text = str(td.get("text", ""))
                self._documents[uri] = text
                self._publish_diagnostics(uri, text)
            return (False, 0)

        if method == "textDocument/didChange":
            td = p_dict.get("textDocument", {})
            changes = p_dict.get("contentChanges", [])
            if isinstance(td, dict) and isinstance(changes, list) and changes:
                uri = str(td.get("uri", ""))
                last = changes[-1]
                if isinstance(last, dict) and "text" in last:
                    text = str(last["text"])
                    self._documents[uri] = text
                    self._publish_diagnostics(uri, text)
            return (False, 0)

        if method == "textDocument/didSave":
            td = p_dict.get("textDocument", {})
            if isinstance(td, dict):
                uri = str(td.get("uri", ""))
                saved_text: str | None = (
                    str(p_dict["text"]) if "text" in p_dict else self._documents.get(uri)
                )
                if saved_text is None:
                    fpath = uri_to_path(uri)
                    if fpath.is_file():
                        saved_text = fpath.read_text(encoding="utf-8", errors="ignore")
                if saved_text is not None:
                    self._documents[uri] = saved_text
                    self._publish_diagnostics(uri, saved_text)
            return (False, 0)

        if method == "textDocument/codeAction":
            actions = self._compute_code_actions(p_dict)
            _write_message(
                self._out,
                {"jsonrpc": "2.0", "id": msg_id, "result": actions},
            )
            return (False, 0)

        if msg_id is not None:
            _write_message(
                self._out,
                {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                },
            )
        return (False, 0)

    def _scan_text_for_uri(self, uri: str, text: str) -> list[Finding]:
        fpath = uri_to_path(uri)
        suffix = fpath.suffix or ""
        name = fpath.name or f"buffer{suffix}"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_file = Path(tmp) / name
            tmp_file.write_text(text, encoding="utf-8")
            result = self._runner.scan(tmp_file)
            return list(result.active_findings)

    def _publish_diagnostics(self, uri: str, text: str) -> None:
        findings = self._scan_text_for_uri(uri, text)
        self._findings_by_uri[uri] = findings
        diags: list[dict[str, Any]] = []
        for f in findings:
            start_line = max(0, f.location.start_line - 1)
            end_line = max(start_line, f.location.end_line - 1)
            tags = [*f.compliance.owasp_llm, *f.compliance.mitre_atlas]
            tag_str = f" [{', '.join(tags)}]" if tags else ""
            diags.append(
                {
                    "range": {
                        "start": {"line": start_line, "character": 0},
                        "end": {"line": end_line, "character": 120},
                    },
                    "severity": _severity_to_lsp(f.severity),
                    "code": f.rule_id,
                    "source": "infera",
                    "message": f"{f.title}{tag_str} — {f.evidence}",
                }
            )
        _write_message(
            self._out,
            {
                "jsonrpc": "2.0",
                "method": "textDocument/publishDiagnostics",
                "params": {"uri": uri, "diagnostics": diags},
            },
        )

    def _compute_code_actions(self, params: dict[str, Any]) -> list[dict[str, Any]]:
        td = params.get("textDocument", {})
        rng = params.get("range", {})
        if not isinstance(td, dict):
            return []
        uri = str(td.get("uri", ""))
        text = self._documents.get(uri)
        if text is None:
            return []
        findings = self._findings_by_uri.get(uri, [])
        req_start = 0
        req_end = 10**9
        if isinstance(rng, dict):
            s_obj = rng.get("start", {})
            e_obj = rng.get("end", {})
            if isinstance(s_obj, dict):
                req_start = int(s_obj.get("line", 0))
            if isinstance(e_obj, dict):
                req_end = int(e_obj.get("line", 10**9))

        orig_lines = text.splitlines()
        actions: list[dict[str, Any]] = []
        for f in findings:
            f_start = max(0, f.location.start_line - 1)
            f_end = max(f_start, f.location.end_line - 1)
            if f_end < req_start or f_start > req_end:
                continue
            candidate_lines = list(orig_lines)
            changed = _patch_lines(candidate_lines, f)
            if not changed:
                continue
            new_text = "\n".join(candidate_lines) + ("\n" if text.endswith("\n") else "")
            actions.append(
                {
                    "title": f"Infera Quick Fix: {f.rule_id} ({f.resource_address})",
                    "kind": "quickfix",
                    "edit": {
                        "changes": {
                            uri: [
                                {
                                    "range": {
                                        "start": {"line": 0, "character": 0},
                                        "end": {"line": len(orig_lines), "character": 0},
                                    },
                                    "newText": new_text,
                                }
                            ]
                        }
                    },
                }
            )
        return actions
