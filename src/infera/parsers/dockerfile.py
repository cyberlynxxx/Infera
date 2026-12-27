"""Dockerfile parser capturing base images, USER, ENV/ARG, RUN, COPY, EXPOSE, and CMD."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import BaseParser, make_scope, to_posix_relpath

_KV_PAIR_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|(\S+))")


def _join_instructions(source: str) -> list[tuple[int, int, str, str]]:
    """Return list of (start_line, end_line, INSTRUCTION, arguments)."""
    lines = source.splitlines()
    instructions: list[tuple[int, int, str, str]] = []
    idx = 0
    total = len(lines)

    while idx < total:
        raw = lines[idx]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue

        start_line = idx + 1
        buf = stripped
        while buf.endswith("\\") and idx + 1 < total:
            buf = buf[:-1].rstrip()
            idx += 1
            nxt = lines[idx].strip()
            if nxt.startswith("#"):
                continue
            buf = f"{buf} {nxt}".strip()
        end_line = idx + 1
        idx += 1

        parts = buf.split(None, 1)
        if not parts:
            continue
        inst = parts[0].upper()
        args = parts[1].strip() if len(parts) > 1 else ""
        instructions.append((start_line, end_line, inst, args))

    return instructions


def _parse_kv_pairs(args: str) -> dict[str, str]:
    out: dict[str, str] = {}
    matches = list(_KV_PAIR_RE.finditer(args))
    if matches:
        for m in matches:
            key = m.group(1)
            val = m.group(2) if m.group(2) is not None else (
                m.group(3) if m.group(3) is not None else (m.group(4) or "")
            )
            out[key] = val
        return out
    parts = args.split(None, 1)
    if len(parts) == 2:
        out[parts[0]] = parts[1].strip().strip('"').strip("'")
    elif len(parts) == 1 and parts[0]:
        out[parts[0]] = ""
    return out


def _parse_cmd_or_entry(args: str) -> str:
    stripped = args.strip()
    if stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
            if isinstance(loaded, list):
                return " ".join(str(x) for x in loaded)
        except json.JSONDecodeError:
            pass
    return stripped


class DockerfileParser(BaseParser):
    """Parses Dockerfile, Dockerfile.*, and *.dockerfile files."""

    def can_parse(self, path: Path) -> bool:
        name = path.name
        return (
            name == "Dockerfile"
            or name.startswith("Dockerfile.")
            or path.suffix.lower() == ".dockerfile"
        )

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        rel_path = to_posix_relpath(path, root_dir)
        scope = make_scope(rel_path)
        source = path.read_text(encoding="utf-8", errors="ignore")
        instructions = _join_instructions(source)
        if not instructions:
            return []

        from_images: list[dict[str, Any]] = []
        users: list[dict[str, Any]] = []
        env_map: dict[str, str] = {}
        arg_map: dict[str, str] = {}
        env_lines: dict[str, int] = {}
        exposed_ports: list[int] = []
        runs: list[dict[str, Any]] = []
        copies: list[dict[str, Any]] = []
        labels: dict[str, str] = {}
        entrypoints: list[str] = []
        cmds: list[str] = []
        has_healthcheck = False
        stage_user = ""

        for start_line, end_line, inst, args in instructions:
            if inst == "FROM":
                # Strip optional --platform=...
                tokens = [t for t in args.split() if not t.startswith("--")]
                image = tokens[0] if tokens else ""
                from_images.append({"image": image, "line": start_line})
                stage_user = ""  # Reset effective user on each new stage.
            elif inst == "USER":
                user_val = args.split(":", 1)[0].strip()
                stage_user = user_val
                users.append({"user": user_val, "line": start_line})
            elif inst == "ENV":
                for k, v in _parse_kv_pairs(args).items():
                    env_map[k] = v
                    env_lines[k] = start_line
            elif inst == "ARG":
                for k, v in _parse_kv_pairs(args).items():
                    arg_map[k] = v
                    env_lines[k] = start_line
            elif inst == "LABEL":
                labels.update(_parse_kv_pairs(args))
            elif inst == "EXPOSE":
                for tok in args.split():
                    port_str = tok.split("/", 1)[0]
                    if port_str.isdigit():
                        exposed_ports.append(int(port_str))
            elif inst == "RUN":
                runs.append({"command": args, "line": start_line, "end_line": end_line})
            elif inst in {"COPY", "ADD"}:
                tokens = [t for t in args.split() if not t.startswith("--")]
                src_paths = tokens[:-1] if len(tokens) >= 2 else tokens
                dst_path = tokens[-1] if len(tokens) >= 2 else ""
                copies.append(
                    {
                        "instruction": inst,
                        "sources": src_paths,
                        "destination": dst_path,
                        "line": start_line,
                    }
                )
            elif inst == "ENTRYPOINT":
                entrypoints.append(_parse_cmd_or_entry(args))
            elif inst == "CMD":
                cmds.append(_parse_cmd_or_entry(args))
            elif inst == "HEALTHCHECK":
                has_healthcheck = not args.upper().startswith("NONE")

        final_base_image = from_images[-1]["image"] if from_images else ""
        effective_user = stage_user or "root"
        dir_hint = path.parent.name if path.parent.name else path.stem
        address = f"dockerfile_image.{dir_hint}_{path.name.replace('.', '_').lower()}"
        total_lines = max(1, source.count("\n") + 1)

        attrs: dict[str, Any] = {
            "base_image": final_base_image,
            "from_images": from_images,
            "effective_user": effective_user,
            "users": users,
            "env": env_map,
            "arg": arg_map,
            "env_lines": env_lines,
            "expose": exposed_ports,
            "run": runs,
            "copy": copies,
            "labels": labels,
            "entrypoint": entrypoints,
            "cmd": cmds,
            "has_healthcheck": has_healthcheck,
            "image_hint": labels.get("org.opencontainers.image.title") or dir_hint,
        }

        return [
            ResourceNode(
                id=f"{scope}::{address}",
                address=address,
                resource_type="dockerfile_image",
                name=path.name,
                provider=CloudProvider.DOCKER,
                source=ResourceSource.DOCKERFILE,
                attributes=attrs,
                references=[],
                location=FileLocation(
                    file_path=rel_path,
                    start_line=1,
                    end_line=total_lines,
                ),
                metadata={"scope": scope},
            )
        ]
