"""Validation before any per-log JSON is written."""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any

from log_ingest.core.common import MAC_RE


ROW_KEYS = {"cyclog_id", "parameter", "value", "show"}
CYCLELOG_KEYS = {
    "machine_name", "machine_id", "show", "timestamp", "operator_name", "result",
    "id", "record_id", "comments", "failure_reason", "source",
}


def validate_record(record: dict[str, Any], machine: dict[str, Any]) -> None:
    required = {"machine_name", "machine_id", "timestamp", "result", "id", "record_id", "failure_reason", "cycledata_rows", "raw_id", "warnings"}
    missing = required - set(record)
    if missing:
        raise ValueError(f"Parsed record is missing keys: {', '.join(sorted(missing))}")
    if int(record["machine_id"]) != int(machine["machine_id"]) or record["machine_name"] != machine["machine_name"]:
        raise ValueError("Parser returned a machine identity that does not match configuration.")
    if record["result"] not in {"PASS", "FAIL"}:
        raise ValueError("Result must be PASS or FAIL.")
    if not MAC_RE.fullmatch(record["id"]):
        raise ValueError("Normalized identifier must be exactly 12 uppercase hex characters.")
    if not record["record_id"].startswith(f"{machine['machine_id']}:{record['id']}:"):
        raise ValueError("record_id does not match the configured machine and unit identifier.")
    try:
        datetime.strptime(record["timestamp"], "%d-%m-%Y %H:%M:%S")
    except (TypeError, ValueError) as error:
        raise ValueError("Cyclelog timestamp is invalid.") from error
    if not record["cycledata_rows"]:
        raise ValueError("Completed log has no cycledata rows.")
    for index, row in enumerate(record["cycledata_rows"]):
        if set(row) != ROW_KEYS:
            raise ValueError(f"Cycledata row {index} has an unexpected shape.")
        if row["cyclog_id"] != record["record_id"] or not row["parameter"] or row["show"] is not True:
            raise ValueError(f"Cycledata row {index} has invalid required values.")
        if isinstance(row["value"], str) and row["value"].startswith("{"):
            value = json.loads(row["value"])
            if set(value) != {"measured", "min", "max", "result", "time"}:
                raise ValueError(f"Cycledata row {index} JSON value has an unexpected shape.")
            if value["result"] not in {"PASS", "FAIL"}:
                raise ValueError(f"Cycledata row {index} has no clear PASS/FAIL result.")
            datetime.strptime(value["time"], "%d-%m-%Y %H:%M:%S")
    if record["result"] == "PASS" and record["failure_reason"]:
        raise ValueError("PASS cyclelog must have an empty failure_reason.")


def to_output(record: dict[str, Any], source: dict[str, Any], machine: dict[str, Any], parsed_at: str) -> dict[str, Any]:
    cyclelog = {
        "machine_name": record["machine_name"],
        "machine_id": int(record["machine_id"]),
        "show": True,
        "timestamp": record["timestamp"],
        "operator_name": None,
        "result": record["result"],
        "id": record["id"],
        "record_id": record["record_id"],
        "comments": "",
        "failure_reason": record["failure_reason"],
        "source": None,
    }
    meta = {
        "source_file": source["path"],
        "source_size": source["size"],
        "source_mtime": source["mtime"],
        "parser_key": machine["parser_key"],
        "parser_version": machine["parser_version"],
        "parsed_at": parsed_at,
        "raw_id": record["raw_id"],
        "encoding": source["encoding"],
        "warnings": record["warnings"],
    }
    return {
        "job": {
            "files": [],
            "cyclelog_rows": [cyclelog],
            "cycledata_rows": record["cycledata_rows"],
            "child_produces": [],
        },
        "_meta": meta,
    }
