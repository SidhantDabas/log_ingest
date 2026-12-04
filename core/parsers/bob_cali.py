"""BOB calibration parser for one-log-per-unit JSON output."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Any

from log_ingest.core.common import (
    ParseIssue,
    add_seconds,
    build_neutral_record,
    format_timestamp,
    measurement_row,
    normalize_mac,
    parse_datetime,
    parse_result_token,
)


STEP_RE = re.compile(r"^\s*\((\d+)\)<([^>]+)>", re.MULTILINE)
START_RE = re.compile(r"(?im)^\s*Start testing\s*[:ï¼š]\s*(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})")
STATION_RE = re.compile(r"(?im)^\s*Current test station\s*\([^)]*\)\s*[:ï¼š]\s*(\d+)")
SN_RE = re.compile(r"(?im)^\s*SN\s*[:ï¼š]\s*([A-Za-z0-9:-]+)")
FILENAME_ID_RE = re.compile(r"^\d{8}_\d{6}_\d+_([0-9A-Fa-f]{12})_", re.IGNORECASE)
DURATION_RE = re.compile(r"(?i)\bTime consumption\s*[:ï¼š]\s*(\d+(?:\.\d+)?)\s*s")
TOTAL_TIME_RE = re.compile(r"(?im)^\s*Total test time\s*[:ï¼š]\s*\d+(?:\.\d+)?\s*s?\s*$")
VALUE_RE = re.compile(
    r"(?i)(?P<name>\b(?:RxPo|RxAD|IAV|Po|Er|MODDA|BiasCurr|ModCurr|CurrTxPo|TargetEr|TargetPo)\b)\s*=\s*"
    r"(?P<value>[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?)\s*(?P<unit>dBm|dB|mA|mV|V|%)?"
)
RANGE_RE = re.compile(
    r"(?P<min>[-+]?(?:\d+(?:\.\d*)?|\.\d+))\s*[~ï½ž]\s*"
    r"(?P<max>[-+]?(?:\d+(?:\.\d*)?|\.\d+))"
)
RX_SENS_RE = re.compile(r"(?i)Receiving\s+sensitivity\s*(<=|â‰¤|<|=)\s*(-?\d+(?:\.\d+)?)\s*dBm")
DDM_RE = re.compile(r"(?i)\b(Temp\s+DDM|Vcc\s+DDM)\s*=\s*(-?\d+(?:\.\d+)?)")
RXDDM_RE = re.compile(r"(?i)Rx\s+Power\s*=\s*(\d{1,8})\b")
DIAGNOSTIC_RE = re.compile(r"^\s*(?:<\d+>\s*)?\[\s*\d+(?:\.\d+)?\]")
SHELL_NOISE_RE = re.compile(r"^\s*(?:root@\S+|dmesg\b|echo\b|cat\s+/proc/|#\s*)", re.IGNORECASE)


def parse(text: str, path: str, machine: dict[str, Any]) -> dict[str, Any]:
    filename = Path(path).name
    file_result = parse_result_token(filename)
    started_match = START_RE.search(text)
    started = parse_datetime(started_match.group(1), ("%Y/%m/%d %H:%M:%S",)) if started_match else None
    if started is None:
        raise ParseIssue("missing_start_time", "In-log BOB start timestamp is missing or invalid.")
    station_match = STATION_RE.search(text)
    if station_match is None:
        raise ParseIssue("missing_station", "BOB log has no current test station number.")
    station = int(station_match.group(1))
    if station != int(machine["station_number"]):
        raise ParseIssue("unapproved_station", f"Station {station} is outside the configured station scope.")

    serial_match = SN_RE.search(text)
    filename_id_match = FILENAME_ID_RE.match(filename)
    header_raw_id = serial_match.group(1) if serial_match else ""
    filename_raw_id = filename_id_match.group(1) if filename_id_match else ""
    if not header_raw_id and not filename_raw_id:
        raise ParseIssue("missing_identifier", "BOB log has neither an in-log SN nor a MAC in its filename.")
    raw_id = header_raw_id or filename_raw_id
    normalized_id = normalize_mac(raw_id)
    if header_raw_id and filename_raw_id and normalize_mac(header_raw_id) != normalize_mac(filename_raw_id):
        raise ParseIssue("identifier_conflict", "In-log SN and filename MAC do not match.")

    record_id = f"{machine['machine_id']}:{normalized_id}:{started:%Y%m%d%H%M%S}"
    matches = list(STEP_RE.finditer(text))
    if not matches:
        raise ParseIssue("format_unrecognized", "No numbered BOB test steps were found.")
    if not TOTAL_TIME_RE.search(text):
        raise ParseIssue("incomplete_log", "BOB log has no Total test time end marker.")

    rows: list[dict[str, Any]] = []
    warnings = ["Cycledata times are estimated step-end timestamps derived from cumulative Time consumption values."]
    cumulative_seconds = 0.0
    first_failure = ""
    for index, match in enumerate(matches):
        step_number = int(match.group(1))
        step_name = match.group(2).strip()
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        body = text[match.end():end]
        if "jitter" in step_name.casefold():
            duration_match = DURATION_RE.search(body)
            if duration_match:
                cumulative_seconds += float(duration_match.group(1))
            continue

        duration_match = DURATION_RE.search(body)
        step_seconds = float(duration_match.group(1)) if duration_match else 0.0
        step_time = format_timestamp(add_seconds(started, cumulative_seconds + step_seconds))
        if not duration_match:
            warnings.append(f"Step {step_number} has no Time consumption; its timestamp uses the current cumulative duration.")

        useful_lines = [
            line.strip()
            for line in body.splitlines()
            if line.strip() and not DIAGNOSTIC_RE.match(line) and not SHELL_NOISE_RE.match(line)
        ]
        useful_text = "\n".join(useful_lines)
        has_failure = bool(re.search(r"(?i)\b(?:failed|failure|out\s+of\s+range)\b", useful_text))
        has_pass = bool(re.search(r"(?i)(?:\bcompleted\b|\bpassed\b)", useful_text))
        step_result = "FAIL" if has_failure else ("PASS" if has_pass else file_result)
        if has_failure and not first_failure:
            first_failure = step_name

        if "sensitivity" in step_name.casefold():
            sensitivity = RX_SENS_RE.search(useful_text)
            if sensitivity:
                observed = f"{sensitivity.group(1)} {sensitivity.group(2)} dBm"
                rows.append(measurement_row(
                    record_id=record_id,
                    parameter=f"Step {step_number} {step_name} / Receiving sensitivity",
                    measured=observed,
                    minimum="",
                    maximum="",
                    result="PASS",
                    time=step_time,
                ))

        if "temp ddm" in step_name.casefold() or "vcc ddm" in step_name.casefold():
            ddm = DDM_RE.search(useful_text)
            ranges = list(RANGE_RE.finditer(useful_text))
            pass_line = re.search(r"(?i)\btest\s+passed\b", useful_text)
            if ddm and ranges:
                value = float(ddm.group(2))
                lower = float(ranges[-1].group("min"))
                upper = float(ranges[-1].group("max"))
                result = "PASS" if lower <= value <= upper else "FAIL"
                rows.append(measurement_row(
                    record_id=record_id,
                    parameter=f"Step {step_number} {step_name} / {ddm.group(1)}",
                    measured=ddm.group(2),
                    minimum=ranges[-1].group("min"),
                    maximum=ranges[-1].group("max"),
                    result=result if pass_line or result == "FAIL" else step_result,
                    time=step_time,
                ))

        if step_number == 2:
            attenuation = re.search(r"(?i)attenuation\s+set\s+to\s+Attn\s*=\s*(-?\d+(?:\.\d+)?)\s*dBm", useful_text)
            if attenuation:
                rows.append(measurement_row(
                    record_id=record_id,
                    parameter=f"Step {step_number} {step_name} / attenuation",
                    measured=f"{attenuation.group(1)} dBm",
                    result=step_result,
                    time=step_time,
                ))

        for line in useful_lines:
            if re.search(r"(?i)\b(?:Time consumption|Total test time)\b", line):
                continue
            if step_number != 6:
                for value_match in VALUE_RE.finditer(line):
                    label = value_match.group("name")
                    value = value_match.group("value")
                    unit = value_match.group("unit") or ""
                    target = label.casefold().startswith("target")
                    expected = f"Expected: {value}{(' ' + unit) if unit else ''}" if target else ""
                    rows.append(measurement_row(
                        record_id=record_id,
                        parameter=f"Step {step_number} {step_name} / {label}",
                        measured=f"{value}{(' ' + unit) if unit else ''}",
                        minimum=expected,
                        maximum=expected,
                        result=step_result,
                        time=step_time,
                    ))


        if "rxddm" in step_name.casefold():
            for raw_line in body.splitlines():
                rx_match = RXDDM_RE.search(raw_line)
                if rx_match:
                    rows.append(measurement_row(
                        record_id=record_id,
                        parameter=f"Step {step_number} {step_name} / Rx Power raw code",
                        measured=rx_match.group(1),
                        result=file_result,
                        time=step_time,
                    ))

        if has_failure and not re.search(r"(?i)\bfailed\b", useful_text):
            failure_line = next((line for line in useful_lines if re.search(r"(?i)(failed|failure|out\s+of\s+range)", line)), "")
            rows.append(measurement_row(
                record_id=record_id,
                parameter=f"Step {step_number} {step_name} / result",
                measured=failure_line or "failed",
                minimum="Expected: pass",
                maximum="Expected: pass",
                result="FAIL",
                time=step_time,
            ))
        elif has_pass and not rows_for_step(rows, step_number, step_name):
            rows.append(measurement_row(
                record_id=record_id,
                parameter=f"Step {step_number} {step_name} / result",
                measured="completed",
                minimum="Expected: completed",
                maximum="Expected: completed",
                result="PASS",
                time=step_time,
            ))
        cumulative_seconds += step_seconds

    if not rows:
        raise ParseIssue("validation_error", "Completed BOB log produced no meaningful measurement or check rows.")
    failure_reason = first_failure if file_result == "FAIL" else ""
    if file_result == "FAIL" and not failure_reason:
        failure_reason = "Filename indicates FAIL; no explicit failed test item was parsed."
    return build_neutral_record(
        machine=machine,
        record_id=record_id,
        raw_id=raw_id,
        timestamp=format_timestamp(started),
        result=file_result,
        cycledata_rows=rows,
        failure_reason=failure_reason,
        warnings=warnings,
    )


def rows_for_step(rows: list[dict[str, Any]], number: int, name: str) -> bool:
    prefix = f"Step {number} {name} /"
    return any(str(row.get("parameter", "")).startswith(prefix) for row in rows)
