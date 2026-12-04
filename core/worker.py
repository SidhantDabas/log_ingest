"""Pickle-safe worker entry point; workers never write state or output files."""

from __future__ import annotations

import os
import time
from typing import Any

from log_ingest.core.common import ParseIssue, decode_and_clean, redact
from log_ingest.core.parsers.registry import PARSERS


def parse_one(path: str, machine: dict[str, Any], settle_check_seconds: float) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        before = os.stat(path)
        if before.st_size < int(machine.get("minimum_file_size", 1)):
            return {
                "status": "quarantined",
                "error_code": "empty_file" if before.st_size == 0 else "below_minimum_size",
                "error_reason": "File is empty or smaller than the configured minimum size.",
                "path": path,
                "size": before.st_size,
                "mtime_ns": before.st_mtime_ns,
                "duration": time.perf_counter() - started,
            }
        if machine["parser_key"] == "coupling":
            from log_ingest.core.parsers.coupling import inspect_filename
            try:
                inspect_filename(path, machine)
            except ParseIssue as error:
                return {
                    "status": "quarantined",
                    "error_code": error.code,
                    "error_reason": error.reason,
                    "path": path,
                    "size": before.st_size,
                    "mtime_ns": before.st_mtime_ns,
                    "duration": time.perf_counter() - started,
                }
        time.sleep(settle_check_seconds)
        middle = os.stat(path)
        if (before.st_size, before.st_mtime_ns) != (middle.st_size, middle.st_mtime_ns):
            return {
                "status": "failed",
                "error_code": "file_unsettled",
                "error_reason": "File size or modification time changed during settle check.",
                "path": path,
                "duration": time.perf_counter() - started,
            }
        raw = open(path, "rb").read()
        after = os.stat(path)
        if (middle.st_size, middle.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            return {
                "status": "failed",
                "error_code": "source_changed",
                "error_reason": "File changed while it was being read.",
                "path": path,
                "duration": time.perf_counter() - started,
            }
        text, encoding, warnings = decode_and_clean(raw, list(machine.get("encoding_hints", [])))
        parser = PARSERS[machine["parser_key"]]
        record = parser(text, path, machine)
        record["warnings"] = warnings + record.get("warnings", [])
        return {
            "status": "parsed",
            "record": record,
            "encoding": encoding,
            "size": after.st_size,
            "mtime_ns": after.st_mtime_ns,
            "mtime": __import__("datetime").datetime.fromtimestamp(after.st_mtime).astimezone().isoformat(),
            "path": path,
            "duration": time.perf_counter() - started,
        }
    except ParseIssue as error:
        status = "quarantined" if error.code in {
            "missing_start_time", "missing_identifier", "identifier_conflict", "missing_station",
            "unapproved_station", "incomplete_log", "format_unrecognized", "validation_error",
            "empty_file", "below_minimum_size",
        } else "failed"
        return {
            "status": status,
            "error_code": error.code,
            "error_reason": error.reason,
            "line_number": error.line_number,
            "path": path,
            "duration": time.perf_counter() - started,
        }
    except OSError as error:
        return {
            "status": "failed",
            "error_code": "transient_io",
            "error_reason": redact(f"File read failed ({type(error).__name__})."),
            "path": path,
            "duration": time.perf_counter() - started,
        }
    except Exception as error:  # isolate unexpected parser faults to this input
        return {
            "status": "failed",
            "error_code": "parser_exception",
            "error_reason": f"Parser failed ({type(error).__name__}); source content was not included.",
            "path": path,
            "duration": time.perf_counter() - started,
        }
