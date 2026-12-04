"""Shared helpers and structured errors for the per-log JSON pipeline."""

from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Any


ANSI_RE = re.compile(r"\x1b(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
CREDENTIAL_LINE_RE = re.compile(
    r"(?im)^(\s*(?:logpw|password|passwd|pwd|login\s+password)\s*[:=]\s*).*$"
)
CREDENTIAL_INLINE_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|logpw)\b(\s*[:=]\s*)[^\s,;]+"
)
MAC_RE = re.compile(r"^[0-9A-F]{12}$")


class ParseIssue(Exception):
    """Expected, safe-to-report parse failure."""

    def __init__(self, code: str, reason: str, *, line_number: int | None = None):
        super().__init__(reason)
        self.code = code
        self.reason = redact(reason)
        self.line_number = line_number


def redact(value: str) -> str:
    value = CREDENTIAL_LINE_RE.sub(r"\1[REDACTED]", value)
    return CREDENTIAL_INLINE_RE.sub(r"\1\2[REDACTED]", value)


def decode_and_clean(raw: bytes, encodings: list[str]) -> tuple[str, str, list[str]]:
    warnings: list[str] = []
    for encoding in encodings:
        try:
            text = raw.decode(encoding)
            return clean_text(text), encoding, warnings
        except (UnicodeDecodeError, LookupError):
            continue
    text = raw.decode("utf-8", errors="replace")
    warnings.append("Input required UTF-8 replacement decoding; some characters may be damaged.")
    return clean_text(text), "utf-8-replace", warnings


def clean_text(text: str) -> str:
    text = ANSI_RE.sub("", text)
    text = CONTROL_RE.sub("", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    return text


def normalize_mac(raw: str) -> str:
    normalized = re.sub(r"[^0-9A-Fa-f]", "", raw).upper()
    if not MAC_RE.fullmatch(normalized):
        raise ParseIssue("missing_identifier", "MAC address is missing or is not 12 hexadecimal characters.")
    return normalized


def format_timestamp(value: datetime) -> str:
    return value.strftime("%d-%m-%Y %H:%M:%S")


def parse_datetime(value: str, formats: tuple[str, ...]) -> datetime | None:
    for fmt in formats:
        try:
            return datetime.strptime(value.strip(), fmt)
        except ValueError:
            pass
    return None


def add_seconds(value: datetime, seconds: float) -> datetime:
    return value + timedelta(seconds=seconds)


def measurement_row(
    *,
    record_id: str,
    parameter: str,
    measured: str,
    result: str,
    time: str,
    minimum: str = "",
    maximum: str = "",
) -> dict[str, Any]:
    import json

    value = {
        "measured": str(measured),
        "min": str(minimum),
        "max": str(maximum),
        "result": result.upper(),
        "time": time,
    }
    return {
        "cyclog_id": record_id,
        "parameter": parameter,
        "value": json.dumps(value, ensure_ascii=False, separators=(",", ":")),
        "show": True,
    }


def identifier_row(*, record_id: str, parameter: str, value: str) -> dict[str, Any]:
    return {"cyclog_id": record_id, "parameter": parameter, "value": value, "show": True}


def parse_result_token(filename: str) -> str:
    match = re.search(r"(?:_|-)(PASS|FAIL)(?:_|\.|$)", filename, re.IGNORECASE)
    if not match:
        raise ParseIssue("format_unrecognized", "Filename has no explicit PASS or FAIL result token.")
    return match.group(1).upper()


def build_neutral_record(
    *,
    machine: dict[str, Any],
    record_id: str,
    raw_id: str,
    timestamp: str,
    result: str,
    cycledata_rows: list[dict[str, Any]],
    failure_reason: str,
    warnings: list[str],
) -> dict[str, Any]:
    return {
        "machine_name": machine["machine_name"],
        "machine_id": int(machine["machine_id"]),
        "timestamp": timestamp,
        "result": result,
        "id": normalize_mac(raw_id),
        "record_id": record_id,
        "failure_reason": redact(failure_reason),
        "cycledata_rows": cycledata_rows,
        "raw_id": raw_id,
        "warnings": [redact(item) for item in warnings],
    }
