"""Terraform state file (`*.tfstate`, `*.tfstate.backup`) parser."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from infera.models.resource import CloudProvider, FileLocation, ResourceNode, ResourceSource
from infera.parsers.base import BaseParser, make_scope, to_posix_relpath


def is_tfstate_path(path: Path) -> bool:
    name = path.name.lower()
    return name.endswith(".tfstate") or name.endswith(".tfstate.backup")


class TFStateParser(BaseParser):
    """Parses Terraform state JSON files to detect plaintext secrets and lineage risks."""

    def can_parse(self, path: Path) -> bool:
        if not is_tfstate_path(path) or not path.is_file():
            return False
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        except (OSError, json.JSONDecodeError):
            return False
        return isinstance(data, dict) and ("resources" in data or "outputs" in data or "version" in data)

    def parse(
        self,
        path: Path,
        root_dir: Path | None = None,
    ) -> list[ResourceNode]:
        rel_path = to_posix_relpath(path, root_dir)
        scope = make_scope(rel_path)
        text = path.read_text(encoding="utf-8", errors="ignore")
        data: Any = json.loads(text)
        if not isinstance(data, dict):
            return []

        address = f"terraform_state.{path.stem.replace('.', '_')}"
        line_count = max(1, text.count("\n") + 1)

        return [
            ResourceNode(
                id=f"{scope}::{address}",
                address=address,
                resource_type="terraform_state",
                name=path.name,
                provider=CloudProvider.MULTI,
                source=ResourceSource.TFSTATE,
                attributes={
                    "version": data.get("version"),
                    "terraform_version": data.get("terraform_version"),
                    "outputs": data.get("outputs", {}),
                    "resources": data.get("resources", []),
                },
                location=FileLocation(
                    file_path=rel_path,
                    start_line=1,
                    end_line=line_count,
                ),
                metadata={"scope": scope, "state_file": path.name},
            )
        ]
