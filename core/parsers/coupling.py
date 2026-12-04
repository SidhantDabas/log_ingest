"""Coupling & Check parser with unresolved Ping/Button outcomes omitted."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Any

from log_ingest.core.common import (
    ParseIssue,
    build_neutral_record,
    format_timestamp,
    identifier_row,
    measurement_row,
    normalize_mac,
    parse_datetime,
    parse_result_token,
)


STEP_RE = re.compile(
    r"(?im)^\s*\*(\d+)\.([^\r\n:]+):\s*Start testing time\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})"
)
FILENAME_RE = re.compile(r"^([0-9A-Fa-f:.-]{12,})_(\d+)_(\d{14})_", re.IGNORECASE)
LOT_RE = re.compile(r"(?im)^\s*LotSN\s*[:ï¼š]\s*([0-9A-Fa-f:.-]+)")
SERIAL_RE = re.compile(r"(?i)[\"']?SerialNumber[\"']?\s*:\s*[\"']([^\"']+)[\"']")
RXPOWER_RE = re.compile(r"(?i)[\"']?RxPower[\"']?\s*:\s*[\"']?(-?\d+(?:\.\d+)?)[\"']?")
MATCH_RE = re.compile(r"(?i)\bsuccessfully\s+matched\b")
MISMATCH_RE = re.compile(r"(?i)\b(?:not\s+matched|mismatch|not\s+match(?:ed)?)\b")
OPTICAL_RE = re.compile(
    r"(?i)optical\s+Data\s*:\s*(-?\d+(?:\.\d+)?)\s*(In range|Out range)\s*"
    r"\(\s*(-?\d+(?:\.\d+)?)\s*[~ï½ž]\s*(-?\d+(?:\.\d+)?)\s*\)"
)
NFT_RE = re.compile(
    r"(?i)NFT\s+Frequency\s*:\s*(\d+)\s+Antenna\s*:\s*(\d+)\s+Power value\s*:\s*"
    r"(-?\d+(?:\.\d+)?)\s*(In range|Out range)\s*"
    r"\(\s*(-?\d+(?:\.\d+)?)\s*[~ï½ž]\s*(-?\d+(?:\.\d+)?)\s*\)"
)
TEST_TIME_RE = re.compile(r"(?im)^\s*Test time\s*:\s*\d+(?:\.\d+)?\s*s?\s*$")


def parse(text: str, path: str, machine: dict[str, Any]) -> dict[str, Any]:
    filename = Path(path).name
    file_result = parse_result_token(filename)
    filename_raw_id, _station, _generation = inspect_filename(filename, machine)

    lot_match = LOT_RE.search(text)
    inlog_raw_id = lot_match.group(1) if lot_match else ""
    if not inlog_raw_id:
        raise ParseIssue("missing_identifier", "Coupling log has no LotSN identifier.")
    normalized_id = normalize_mac(inlog_raw_id)
    if normalize_mac(filename_raw_id) != normalized_id:
        raise ParseIssue("identifier_conflict", "In-log LotSN and filename MAC do not match.")

    all_steps = list(STEP_RE.finditer(text))
    if not all_steps:
        raise ParseIssue("format_unrecognized", "No numbered Coupling test steps were found.")
    step_bodies: dict[int, list[str]] = {}
    step_names: dict[int, str] = {}
    step_times: dict[int, datetime] = {}
    for index, match in enumerate(all_steps):
        number = int(match.group(1))
        name = match.group(2).strip()
        when = parse_datetime(match.group(3), ("%Y-%m-%d %H:%M:%S",))
        if when is None:
            continue
        step_names.setdefault(number, name)
        step_times.setdefault(number, when)
        body_end = all_steps[index + 1].start() if index + 1 < len(all_steps) else len(text)
        step_bodies.setdefault(number, []).append(text[match.end():body_end])

    if 1 not in step_times:
        raise ParseIssue("missing_start_time", "Coupling step 1 has no valid in-log start timestamp.")
    if not TEST_TIME_RE.search(text):
        raise ParseIssue("incomplete_log", "Coupling log has no Test time completion marker.")

    started = step_times[1]
    record_id = f"{machine['machine_id']}:{normalized_id}:{started:%Y%m%d%H%M%S}"
    rows: list[dict[str, Any]] = []
    warnings = [
        "Ping login and Button test results are unresolved and were not assigned PASS or FAIL.",
    ]
    first_failure = ""
    for number in sorted(step_bodies):
        name = step_names.get(number, f"Test {number}")
        body = "\n".join(step_bodies[number])
        row_time = format_timestamp(step_times[number])
        parameter_prefix = f"Step {number} {name}"

        if number == 2:
            matches = [line.strip() for line in body.splitlines() if MATCH_RE.search(line)]
            mismatches = [line.strip() for line in body.splitlines() if MISMATCH_RE.search(line)]
            for check_index, _line in enumerate(matches, start=1):
                rows.append(measurement_row(
                    record_id=record_id,
                    parameter=f"{parameter_prefix} / software comparison {check_index}",
                    measured="successfully matched",
                    minimum="Expected: successfully matched",
                    maximum="Expected: successfully matched",
                    result="PASS",
                    time=row_time,
                ))
            for check_index, line in enumerate(mismatches, start=len(matches) + 1):
                rows.append(measurement_row(
                    record_id=record_id,
                    parameter=f"{parameter_prefix} / software comparison {check_index}",
                    measured="mismatch",
                    minimum="Expected: successfully matched",
                    maximum="Expected: successfully matched",
                    result="FAIL",
                    time=row_time,
                ))
                if not first_failure:
                    first_failure = f"{parameter_prefix}: software comparison mismatch"
            if len(matches) + len(mismatches) != 3:
                warnings.append(
                    f"{parameter_prefix}: expected three comparison outcomes; found {len(matches) + len(mismatches)}."
                )

        elif number in (4, 5):
            matches = [line for line in body.splitlines() if MATCH_RE.search(line)]
            mismatches = [line for line in body.splitlines() if MISMATCH_RE.search(line)]
            for check_index, _line in enumerate(matches, start=1):
                label = "matched comparison" if number == 5 else "matched comparison"
                rows.append(measurement_row(
                    record_id=record_id,
                    parameter=f"{parameter_prefix} / {label} {check_index}",
                    measured="successfully matched",
                    minimum="Expected: successfully matched",
                    maximum="Expected: successfully matched",
                    result="PASS",
                    time=row_time,
                ))
            for check_index, _line in enumerate(mismatches, start=len(matches) + 1):
                rows.append(measurement_row(
                    record_id=record_id,
                    parameter=f"{parameter_prefix} / mismatched comparison {check_index}",
                    measured="mismatch",
                    minimum="Expected: successfully matched",
                    maximum="Expected: successfully matched",
                    result="FAIL",
                    time=row_time,
                ))
                if not first_failure:
                    first_failure = f"{parameter_prefix}: comparison mismatch"

        elif number == 6:
            rx_match = RXPOWER_RE.search(body)
            if rx_match:
                rows.append(measurement_row(
                    record_id=record_id,
                    parameter=f"{parameter_prefix} / RxPower",
                    measured=rx_match.group(1),
                    result="PASS",
                    time=row_time,
                ))

        elif number == 7:
            for index, match in enumerate(OPTICAL_RE.finditer(body), start=1):
                measured, marker, minimum, maximum = match.groups()
                result = "PASS" if marker.casefold() == "in range" else "FAIL"
                rows.append(measurement_row(
                    record_id=record_id,
                    parameter=f"{parameter_prefix} / optical measurement {index}",
                    measured=f"{measured} dBm",
                    minimum=f"{minimum} dBm",
                    maximum=f"{maximum} dBm",
                    result=result,
                    time=row_time,
                ))
                if result == "FAIL" and not first_failure:
                    first_failure = f"{parameter_prefix}: measured {measured} dBm outside {minimum}-{maximum} dBm"

        elif number == 8:
            for match in NFT_RE.finditer(body):
                frequency, antenna, measured, marker, minimum, maximum = match.groups()
                result = "PASS" if marker.casefold() == "in range" else "FAIL"
                rows.append(measurement_row(
                    record_id=record_id,
                    parameter=f"{parameter_prefix} / {frequency} MHz antenna {antenna} power",
                    measured=f"{measured} dBm",
                    minimum=minimum,
                    maximum=maximum,
                    result=result,
                    time=row_time,
                ))
                if result == "FAIL" and not first_failure:
                    first_failure = (
                        f"{parameter_prefix}: {frequency} MHz antenna {antenna} measured "
                        f"{measured} dBm outside {minimum}-{maximum} dBm"
                    )

    serial_match = SERIAL_RE.search(text)
    if serial_match:
        rows.append(identifier_row(
            record_id=record_id,
            parameter="Device SerialNumber",
            value=serial_match.group(1).strip(),
        ))
    else:
        warnings.append("No SerialNumber identifier was found.")

    if not rows:
        raise ParseIssue("validation_error", "Completed Coupling log produced no meaningful measurement or check rows.")
    if file_result == "FAIL" and not first_failure:
        failure_reason = "Filename indicates FAIL; no explicit failed test item was parsed."
    else:
        failure_reason = first_failure if file_result == "FAIL" else ""
    return build_neutral_record(
        machine=machine,
        record_id=record_id,
        raw_id=inlog_raw_id,
        timestamp=format_timestamp(started),
        result=file_result,
        cycledata_rows=rows,
        failure_reason=failure_reason,
        warnings=warnings,
    )


def inspect_filename(filename: str, machine: dict[str, Any]) -> tuple[str, int, str]:
    file_match = FILENAME_RE.match(Path(filename).name)
    if file_match is None:
        raise ParseIssue("format_unrecognized", "Coupling filename does not contain MAC, station, and generation time fields.")
    filename_raw_id = file_match.group(1)
    station = int(file_match.group(2))
    if station != int(machine["station_number"]):
        raise ParseIssue("unapproved_station", f"Filename station {station} is outside the configured station scope.")
    return filename_raw_id, station, file_match.group(3)
