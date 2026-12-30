"""Security-hardened stdlib ThreadingHTTPServer workbench (`infera ui`)."""

from __future__ import annotations

import ipaddress
import json
import secrets
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from infera.bom import generate_ai_bom, generate_cyclonedx_vex
from infera.compliance.frameworks import evaluate_compliance
from infera.engine.autofix import run_autofix
from infera.engine.runner import ScanResult, ScanRunner
from infera.graph.simulator import simulate_remediation
from infera.reporters.html_reporter import render_html_report
from infera.reporters.pr_comment import render_pr_comment
from infera.rules import build_default_registry


def _is_loopback_host(host: str) -> bool:
    h = host.strip().lower()
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _serialize_report_payload(result: ScanResult, target_paths: list[Path]) -> dict[str, Any]:
    bom = generate_ai_bom(result, target_paths=target_paths)
    comp = evaluate_compliance(result, build_default_registry(), framework="all")
    return {
        "target_path": result.target_path,
        "scanned_files": result.scanned_files,
        "resource_count": result.resource_count,
        "edge_count": result.edge_count,
        "rule_count": result.rule_count,
        "elapsed_ms": result.elapsed_ms,
        "blast_radius": result.blast_radius.model_dump(mode="json"),
        "findings": [f.model_dump(mode="json") for f in result.findings],
        "attack_chains": [f.model_dump(mode="json") for f in result.attack_chain_findings],
        "narratives": [n.model_dump(mode="json") for n in result.narratives],
        "compliance": [fw.model_dump(mode="json") for fw in comp.frameworks],
        "ai_bom": bom,
    }


class InferaWorkbenchServer(ThreadingHTTPServer):
    """ThreadingHTTPServer holding session scan state and per-session CSRF token."""

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_class: type[BaseHTTPRequestHandler],
        *,
        target_paths: list[Path],
        allow_remote: bool = False,
    ) -> None:
        host = server_address[0]
        if not allow_remote and not _is_loopback_host(host):
            raise ValueError(
                f"Refusing to bind non-loopback host '{host}' without allow_remote=True."
            )
        super().__init__(server_address, handler_class)
        self.target_paths: list[Path] = target_paths
        self.csrf_token: str = secrets.token_hex(32)
        self.lock = threading.Lock()
        self.runner = ScanRunner()
        self.last_result: ScanResult = self.runner.scan(target_paths)
        self.last_bom: dict[str, Any] = generate_ai_bom(self.last_result, target_paths=target_paths)

    def rescan(self) -> ScanResult:
        with self.lock:
            self.last_result = self.runner.scan(self.target_paths)
            self.last_bom = generate_ai_bom(self.last_result, target_paths=self.target_paths)
            return self.last_result


def _make_handler() -> type[BaseHTTPRequestHandler]:
    class WorkbenchHandler(BaseHTTPRequestHandler):
        server: InferaWorkbenchServer

        def log_message(self, format: str, *args: Any) -> None:
            return  # Keep terminal output clean and quiet.

        def _send_json(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self) -> dict[str, Any]:
            raw_len = self.headers.get("Content-Length", "0")
            length = int(raw_len) if raw_len.isdigit() else 0
            if length <= 0:
                return {}
            data = self.rfile.read(length)
            loaded = json.loads(data.decode("utf-8"))
            return loaded if isinstance(loaded, dict) else {}

        def _check_csrf(self) -> bool:
            token = self.headers.get("X-Infera-Token", "")
            return bool(token) and secrets.compare_digest(token, self.server.csrf_token)

        def do_GET(self) -> None:
            if self.path == "/" or self.path.startswith("/?"):
                with self.server.lock:
                    html_doc = render_html_report(
                        self.server.last_result,
                        workbench_mode=True,
                        csrf_token=self.server.csrf_token,
                        bom_data=self.server.last_bom,
                    )
                body = html_doc.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)
                return

            if self.path == "/api/report":
                with self.server.lock:
                    payload = _serialize_report_payload(
                        self.server.last_result,
                        self.server.target_paths,
                    )
                self._send_json(HTTPStatus.OK, payload)
                return

            if self.path == "/api/vex":
                with self.server.lock:
                    vex = generate_cyclonedx_vex(
                        self.server.last_result,
                        include_bom_components=True,
                        target_paths=self.server.target_paths,
                    )
                self._send_json(HTTPStatus.OK, vex)
                return

            if self.path == "/api/pr-comment":
                with self.server.lock:
                    md = render_pr_comment(self.server.last_result)
                self._send_json(HTTPStatus.OK, {"markdown": md})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:
            if not self._check_csrf():
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Invalid or missing X-Infera-Token"})
                return

            try:
                body = self._read_json_body()
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Malformed JSON body"})
                return

            if self.path == "/api/simulate":
                fix_nodes = [str(x) for x in body.get("fix_nodes", [])] if isinstance(body.get("fix_nodes"), list) else []
                fix_rules = [str(x) for x in body.get("fix_rules", [])] if isinstance(body.get("fix_rules"), list) else []
                top_n = int(body["top"]) if isinstance(body.get("top"), int) else 0
                optimal_k = int(body["optimal"]) if isinstance(body.get("optimal"), int) else 0
                with self.server.lock:
                    sim = simulate_remediation(
                        self.server.last_result,
                        fix_nodes=fix_nodes,
                        fix_rules=fix_rules,
                        top_chokepoints=top_n,
                        optimal_k=optimal_k,
                    )
                self._send_json(HTTPStatus.OK, sim.model_dump(mode="json"))
                return

            if self.path == "/api/fix/preview":
                rule_filter = str(body["rule_id"]) if body.get("rule_id") else None
                target = self.server.target_paths[0]
                fix_res = run_autofix(target, apply=False, rule_filter=rule_filter)
                self._send_json(HTTPStatus.OK, fix_res.model_dump(mode="json"))
                return

            if self.path == "/api/fix/apply":
                rule_filter = str(body["rule_id"]) if body.get("rule_id") else None
                results = [
                    run_autofix(t, apply=True, rule_filter=rule_filter)
                    for t in self.server.target_paths
                ]
                updated = self.server.rescan()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "fixes": [r.model_dump(mode="json") for r in results],
                        "report": _serialize_report_payload(updated, self.server.target_paths),
                    },
                )
                return

            if self.path == "/api/rescan":
                updated = self.server.rescan()
                self._send_json(
                    HTTPStatus.OK,
                    _serialize_report_payload(updated, self.server.target_paths),
                )
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    return WorkbenchHandler


def create_workbench_server(
    target_paths: list[Path],
    *,
    host: str = "127.0.0.1",
    port: int = 8420,
    allow_remote: bool = False,
) -> InferaWorkbenchServer:
    """Create a configured InferaWorkbenchServer without blocking."""
    return InferaWorkbenchServer(
        (host, port),
        _make_handler(),
        target_paths=target_paths,
        allow_remote=allow_remote,
    )


def run_workbench(
    target_paths: list[Path],
    *,
    host: str = "127.0.0.1",
    port: int = 8420,
    open_browser: bool = True,
    allow_remote: bool = False,
) -> None:
    """Start the local workbench HTTP server until interrupted."""
    server = create_workbench_server(
        target_paths,
        host=host,
        port=port,
        allow_remote=allow_remote,
    )
    raw_host, bound_port = server.server_address[0], server.server_address[1]
    bound_host = raw_host.decode("ascii") if isinstance(raw_host, bytes) else raw_host
    url = f"http://{bound_host}:{bound_port}/"
    print(f"Infera Workbench running at {url} (Ctrl+C to stop)")
    if open_browser:
        threading.Timer(0.35, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
