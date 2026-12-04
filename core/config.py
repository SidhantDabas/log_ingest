"""TOML configuration loader for JSON machine-log ingestion."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any


def load_config(path: Path) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    path = path.resolve()
    with path.open("rb") as handle:
        data = tomllib.load(handle)
    base = path.parent
    app = dict(data.get("app", {}))
    for key in ("output_root", "state_dir"):
        app[key] = str((base / app[key]).resolve())
    machines: list[dict[str, Any]] = []
    seen_ids: set[int] = set()
    seen_keys: set[str] = set()
    for item in data.get("machine", []):
        machine = dict(item)
        machine["machine_id"] = int(machine["machine_id"])
        machine["input_dirs"] = [str((base / root).resolve()) for root in machine["input_dirs"]]
        if machine["machine_id"] in seen_ids or machine["parser_key"] in seen_keys:
            raise ValueError("Machine IDs and parser keys must be unique in configuration.")
        seen_ids.add(machine["machine_id"])
        seen_keys.add(machine["parser_key"])
        machines.append(machine)
    if not machines:
        raise ValueError("Configuration contains no machine entries.")
    return app, machines
