"""Validation and atomic output writer for per-log JSON files."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any

from log_ingest.core.validation import to_output, validate_record


def _same_source(path: Path, source: dict[str, Any]) -> bool:
    try:
        with path.open("r", encoding="utf-8") as handle:
            existing = json.load(handle)
        meta = existing.get("_meta", {})
        old_mtime = datetime.fromisoformat(str(meta.get("source_mtime", "")))
        current_mtime = datetime.fromisoformat(str(source["mtime"]))
        same_mtime = abs((old_mtime - current_mtime).total_seconds()) < 0.00001
        return (
            os.path.normcase(os.path.abspath(meta.get("source_file", "")))
            == os.path.normcase(os.path.abspath(source["path"]))
            and int(meta.get("source_size", -1)) == int(source["size"])
            and same_mtime
        )
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return False


def write_record(
    record: dict[str, Any], source: dict[str, Any], machine: dict[str, Any], app: dict[str, Any],
    parsed_at: str, prior_output: str | None = None,
) -> tuple[str, bool, list[str]]:
    validate_record(record, machine)
    started = datetime.strptime(record["timestamp"], "%d-%m-%Y %H:%M:%S")
    date_dir = started.strftime("%Y-%m-%d")
    stamp = started.strftime("%Y%m%d_%H%M%S")
    base_dir = Path(app["output_root"]) / machine["machine_name"] / date_dir
    base_dir.mkdir(parents=True, exist_ok=True)
    stem = f"{record['id']}_{stamp}"
    base_path = base_dir / f"{stem}.json"
    warnings: list[str] = []

    selected: Path | None = None
    if prior_output:
        prior = Path(prior_output)
        if prior.exists() and _same_source(prior, source):
            selected = prior
    if selected is None and base_path.exists():
        if _same_source(base_path, source):
            selected = base_path
        else:
            suffix = 2
            while True:
                candidate = base_dir / f"{stem}_{suffix}.json"
                if not candidate.exists() or _same_source(candidate, source):
                    selected = candidate
                    warnings.append(f"Record ID collision; output filename suffixed _{suffix}.")
                    break
                suffix += 1
    if selected is None:
        selected = base_path

    record = dict(record)
    record["warnings"] = list(record.get("warnings", [])) + warnings
    output = to_output(record, source, machine, parsed_at)
    payload = json.dumps(output, ensure_ascii=False, indent=2) + "\n"
    encoded = payload.encode("utf-8")
    if selected.exists():
        try:
            if selected.read_bytes() == encoded:
                return str(selected), False, warnings
        except OSError:
            pass

    handle_fd, temporary_name = tempfile.mkstemp(prefix=f".{selected.name}.", suffix=".tmp", dir=selected.parent)
    try:
        with os.fdopen(handle_fd, "wb") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, selected)
    except Exception:
        try:
            os.unlink(temporary_name)
        except OSError:
            pass
        raise
    return str(selected), True, warnings
