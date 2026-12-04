"""Extraction and editable reason mapping for EFUSE manufacturing logs."""

from __future__ import annotations

import csv
import json
import os
import re
import sqlite3
import tempfile
from collections import Counter
from pathlib import Path
from typing import Iterable, Mapping, Sequence


FLAG_COLUMNS = (
    "source_filename",
    "source_filepath",
    "encoding",
    "barcode",
    "barcode_found",
    "start_time",
    "failed_step",
    "main_line",
    "main_line_status",
    "expected_pattern",
    "test_time",
    "uboot_build_date",
    "script_version",
    "production_version",
    "first_find_pattern",
    "boot_count",
    "console_empty",
    "ecnt_prompt_seen",
    "furthest_boot_stage",
    "parse_status",
    "validation_flags",
)
BOOT_COLUMNS = (
    "source_filename",
    "source_filepath",
    "boot_index",
    "boot_stage",
    "countdown_last",
    "stage_evidence",
)
PARSE_ERROR_COLUMNS = ("source_filename", "source_filepath", "error")
CLASSIFIED_COLUMNS = (*FLAG_COLUMNS, "reason_code", "hint", "matched_rule_priority")
BARCODE_SUMMARY_COLUMNS = ("barcode", "barcode_group", "attempt_count", "attempts_json")
MAIN_LINE_COUNT_COLUMNS = ("main_line", "main_line_status", "count")
RULE_COLUMNS = (
    "priority",
    "match_barcode_found",
    "match_console_empty",
    "match_ecnt_prompt_seen",
    "match_main_line_status",
    "match_main_line_contains",
    "match_expected_pattern_contains",
    "match_furthest_boot_stage",
    "match_boot_count_min",
    "reason_code",
    "hint",
)

SUPPORTED_EXTENSIONS = frozenset({".log", ".txt"})
ENCODING_ORDER = ("utf-8", "gb18030")
STAGE_ORDER = (
    "unknown",
    "dram_init",
    "pre_uboot",
    "uboot_init",
    "countdown",
    "autoboot_expired",
    "kernel_booted",
)

DEFAULT_RULES = (
    {
        "priority": "10",
        "match_main_line_status": "FOUND",
        "match_expected_pattern_contains": "ECNT>",
        "reason_code": "SERIAL_PORT_NOT_FOUND",
        "hint": "The trace explicitly failed to find the ECNT prompt.",
    },
    {
        "priority": "20",
        "match_console_empty": "true",
        "reason_code": "NO_SERIAL_OUTPUT",
        "hint": "No non-banner console output was captured before the trace delimiter.",
    },
    {
        "priority": "30",
        "match_boot_count_min": "2",
        "reason_code": "UNEXPECTED_REBOOT",
        "hint": "Multiple DelayCellTimex100 boot starts were recorded; review whether the restarts were unexpected.",
    },
    {
        "priority": "40",
        "match_furthest_boot_stage": "dram_init",
        "reason_code": "STOPPED_IN_DRAM_INIT",
        "hint": "The furthest observed boot evidence is in DRAM initialization.",
    },
    {
        "priority": "50",
        "match_furthest_boot_stage": "uboot_init",
        "reason_code": "STOPPED_IN_UBOOT_INIT",
        "hint": "U-Boot started, but no later observed boot stage was found.",
    },
    {
        "priority": "60",
        "match_furthest_boot_stage": "countdown",
        "match_main_line_contains": "timeout",
        "reason_code": "TIMEOUT_IN_COUNTDOWN",
        "hint": "A timeout trace line was observed while the boot countdown was active.",
    },
    {
        "priority": "70",
        "match_furthest_boot_stage": "autoboot_expired",
        "reason_code": "AUTOBOOT_NOT_INTERRUPTED",
        "hint": "The autoboot countdown reached zero or an explicit expiration marker was observed.",
    },
    {
        "priority": "80",
        "match_ecnt_prompt_seen": "true",
        "reason_code": "ALREADY_AT_PROMPT",
        "hint": "The ECNT prompt was present in the console section.",
    },
)

_DELIMITER_RE = re.compile(r"={10,}")
_LOT_SN_RE = re.compile(r"^\s*LotSN\s*[:：]\s*(.*?)\s*$", re.IGNORECASE)
_STEP_RE = re.compile(r"^\s*\*(?P<number>\d+)\.(?P<name>[^:\r\n]+):")
_START_TIME_RE = re.compile(
    r"Start testing time\s*[:：]?\s*(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})",
    re.IGNORECASE,
)
_TEST_TIME_RE = re.compile(r"Test time\s*[:：]\s*([^\r\n]+)", re.IGNORECASE)
_UBOOT_DATE_RE = re.compile(r"U-Boot[^\r\n(]*\(([^)\r\n]+)\)", re.IGNORECASE)
_SCRIPT_VERSION_RE = re.compile(
    r"(?:script|scripting)\s+version\s*[:：=]\s*([^\r\n]+)", re.IGNORECASE
)
_PRODUCTION_VERSION_RE = re.compile(
    r"Production version\s*[:：=]\s*([^\r\n]+)", re.IGNORECASE
)
_FAILURE_TERM_RE = re.compile(r"not\s+found|not\s+match|fail|timeout", re.IGNORECASE)
_SENSITIVE_LINE_RE = re.compile(
    r"\b(?:password|passwd|pwd|pass|credential|secret|token|logpw|"
    r"user(?:name)?|login|auth)\s*[:=]\s*\S+",
    re.IGNORECASE,
)
_DELAY_CELL_RE = re.compile(r"DelayCellTimex100", re.IGNORECASE)
_ECNT_PROMPT_RE = re.compile(r"(?<![\w])ECNT\s*[>#]", re.IGNORECASE)
_STAGE_MARKERS = {
    "dram_init": ("DelayCellTimex100",),
    "pre_uboot": ("DRAM FLOW DONE",),
    "uboot_init": ("U-Boot", "Now running in RAM"),
    "countdown": ("Hit any key to stop autoboot",),
    "kernel_booted": ("Starting kernel", "Linux version"),
}


def decode_log_bytes(
    raw: bytes, encoding_order: Sequence[str] = ENCODING_ORDER
) -> tuple[str, str]:
    """Decode strictly using the configured UTF-8 then GB18030 fallback order."""
    if tuple(encoding_order) != ENCODING_ORDER:
        raise ValueError(f"EFUSE logs must use this strict encoding order: {ENCODING_ORDER}")

    errors: list[str] = []
    for encoding in encoding_order:
        try:
            text = raw.decode(encoding, errors="strict")
            if encoding == "utf-8":
                text = text.removeprefix("\ufeff")
            return text, encoding
        except UnicodeDecodeError as error:
            errors.append(f"{encoding}: {error}")
    raise UnicodeError("Unable to decode file; " + "; ".join(errors))


def read_log_file(
    path: Path, encoding_order: Sequence[str] = ENCODING_ORDER
) -> tuple[str, str]:
    """Read one log without changing its source bytes."""
    return decode_log_bytes(path.read_bytes(), encoding_order)


def discover_log_files(input_dir: Path) -> list[Path]:
    """Return supported log files in deterministic recursive order."""
    if not input_dir.is_dir():
        raise FileNotFoundError(f"Input directory does not exist: {input_dir}")
    return sorted(
        path
        for path in input_dir.rglob("*")
        if path.is_file() and path.suffix.lower() in SUPPORTED_EXTENSIONS
    )


def _csv_bool(value: bool | None) -> str:
    if value is None:
        return ""
    return "true" if value else "false"


def _is_banner_metadata(line: str) -> bool:
    return bool(
        _LOT_SN_RE.match(line)
        or _STEP_RE.match(line)
        or re.match(r"^\s*\*{3,}\s*$", line)
        or re.match(r"^\s*Barcode\s*[:：]", line, re.IGNORECASE)
    )


def _boot_stage(segment: str) -> tuple[str, str, str]:
    evidence: list[str] = []
    has_dram_init = bool(_DELAY_CELL_RE.search(segment))
    for stage, markers in _STAGE_MARKERS.items():
        if any(marker.casefold() in segment.casefold() for marker in markers):
            evidence.append("|".join(markers))

    countdown_last = ""
    countdown_lines = re.findall(
        r"Hit any key to stop autoboot\s*:\s*([^\r\n]*)", segment, re.IGNORECASE
    )
    if countdown_lines:
        numbers = re.findall(r"\d+", countdown_lines[-1])
        if numbers:
            countdown_last = numbers[-1]

    if "Starting kernel" in segment or re.search(r"Linux version", segment, re.I):
        stage = "kernel_booted"
    elif re.search(r"(?:autoboot.{0,30}expired|expired.{0,30}autoboot)", segment, re.I):
        evidence.append("autoboot_expired")
        stage = "autoboot_expired"
    elif countdown_last == "0":
        stage = "autoboot_expired"
        evidence.append("countdown reached 0")
    elif countdown_lines:
        stage = "countdown"
        evidence.append(f"countdown last={countdown_last or 'unknown'}")
    elif re.search(r"U-Boot|Now running in RAM", segment, re.I):
        stage = "uboot_init"
    elif re.search(r"DRAM FLOW DONE", segment, re.I):
        stage = "pre_uboot"
    elif has_dram_init:
        stage = "dram_init"
    else:
        stage = "unknown"

    return stage, countdown_last, "|".join(evidence)


def _extract_boot_evidence(
    console_text: str,
    source_filename: str,
    source_filepath: str,
) -> list[dict[str, object]]:
    lines = console_text.splitlines()
    starts = [index for index, line in enumerate(lines) if _DELAY_CELL_RE.search(line)]

    if starts:
        boundaries = starts
    elif any(
        marker.casefold() in console_text.casefold()
        for marker in ("DRAM FLOW DONE", "U-Boot", "Hit any key to stop autoboot", "Starting kernel", "Linux version")
    ):
        boundaries = [0]
    else:
        return []

    records: list[dict[str, object]] = []
    for boot_index, start in enumerate(boundaries, start=1):
        end = boundaries[boot_index] if boot_index < len(boundaries) else len(lines)
        segment = "\n".join(lines[start:end])
        stage, countdown_last, evidence = _boot_stage(segment)
        records.append(
            {
                "source_filename": source_filename,
                "source_filepath": source_filepath,
                "boot_index": boot_index,
                "boot_stage": stage,
                "countdown_last": countdown_last,
                "stage_evidence": evidence,
            }
        )
    return records


def _failed_trace_line(trace_lines: Sequence[str]) -> tuple[str, str]:
    last_candidate = ""
    sensitive_omitted = False
    for line in trace_lines:
        stripped = line.strip()
        action_match = re.match(r"^(find|check|connect)\b", stripped, re.IGNORECASE)
        if not action_match:
            continue
        is_connect = action_match.group(1).casefold() == "connect"
        if not is_connect and not _FAILURE_TERM_RE.search(stripped):
            continue
        if _SENSITIVE_LINE_RE.search(stripped):
            sensitive_omitted = True
            last_candidate = ""
            continue
        last_candidate = line
    return (
        last_candidate,
        "SENSITIVE_TRACE_LINE_OMITTED" if sensitive_omitted else "",
    )


def parse_efuse_text(
    text: str,
    source_filename: str,
    source_filepath: str,
    encoding: str = "",
) -> tuple[dict[str, object], list[dict[str, object]]]:
    """Extract raw observations and separate per-boot evidence from one decoded log."""
    lines = text.splitlines()
    delimiter_index = next(
        (index for index, line in enumerate(lines) if _DELIMITER_RE.search(line)),
        None,
    )
    delimiter_found = delimiter_index is not None
    if delimiter_found:
        console_lines = lines[:delimiter_index]
        trace_lines = lines[delimiter_index + 1 :]
    else:
        console_lines = lines
        trace_lines = lines

    console_text = "\n".join(console_lines)
    validation_flags: list[str] = []
    if not delimiter_found:
        validation_flags.append("DELIMITER_MISSING")

    lot_values = [
        match.group(1).strip()
        for line in lines
        if (match := _LOT_SN_RE.match(line)) and match.group(1).strip()
    ]
    distinct_lot_values = list(dict.fromkeys(lot_values))
    barcode_found = bool(distinct_lot_values)
    barcode = distinct_lot_values[0] if len(distinct_lot_values) == 1 else ""
    if not barcode_found:
        validation_flags.append("MISSING_BARCODE")
    elif len(distinct_lot_values) > 1:
        validation_flags.append("AMBIGUOUS_BARCODE")

    start_match = next(
        (match for line in lines if (match := _START_TIME_RE.search(line))),
        None,
    )
    start_time = start_match.group(1).strip() if start_match else ""

    step_values = [
        f"{match.group('number')}.{match.group('name').strip()}"
        for line in trace_lines
        if (match := _STEP_RE.match(line))
    ]
    failed_step = step_values[-1] if step_values else ""

    main_line, sensitive_flag = _failed_trace_line(trace_lines)
    main_line_status = (
        "FOUND"
        if main_line
        else "SENSITIVE_LINE_OMITTED"
        if sensitive_flag
        else "NO_FAIL_LINE"
    )
    if main_line_status == "NO_FAIL_LINE":
        validation_flags.append("NO_FAIL_LINE")
    if sensitive_flag:
        validation_flags.append(sensitive_flag)

    expected_pattern = ""
    for line in reversed(trace_lines):
        expected_match = re.search(r"Not found\s*[:：]\s*(.*)$", line, re.IGNORECASE)
        if not expected_match:
            continue
        if _SENSITIVE_LINE_RE.search(line):
            validation_flags.append("SENSITIVE_TRACE_LINE_OMITTED")
            continue
        expected_pattern = expected_match.group(1).strip()
        break

    first_find_pattern = ""
    for line in trace_lines:
        match = re.match(r"^\s*find\s+(.+?)\s*[:：]", line, re.IGNORECASE)
        if match:
            first_find_pattern = match.group(1).strip()
            break

    test_time_match = next(
        (match for line in lines if (match := _TEST_TIME_RE.search(line))),
        None,
    )
    test_time = test_time_match.group(1).strip() if test_time_match else ""
    uboot_match = next(
        (match for line in console_lines if (match := _UBOOT_DATE_RE.search(line))),
        None,
    )
    uboot_build_date = uboot_match.group(1).strip() if uboot_match else ""
    script_match = next(
        (match for line in lines if (match := _SCRIPT_VERSION_RE.search(line))),
        None,
    )
    script_version = script_match.group(1).strip() if script_match else ""
    production_match = next(
        (match for line in lines if (match := _PRODUCTION_VERSION_RE.search(line))),
        None,
    )
    production_version = production_match.group(1).strip() if production_match else ""

    if not start_time:
        validation_flags.append("MISSING_START_TIME")
    if not test_time:
        validation_flags.append("MISSING_TEST_TIME")
    if not uboot_build_date:
        validation_flags.append("MISSING_UBOOT_BUILD_DATE")
    if not script_version:
        validation_flags.append("MISSING_SCRIPT_VERSION")
    if not first_find_pattern:
        validation_flags.append("MISSING_FIRST_FIND_PATTERN")

    console_empty: bool | None
    ecnt_prompt_seen: bool | None
    if delimiter_found:
        console_empty = not any(
            line.strip() and not _is_banner_metadata(line) for line in console_lines
        )
        ecnt_prompt_seen = bool(_ECNT_PROMPT_RE.search(console_text))
    else:
        console_empty = None
        ecnt_prompt_seen = None
        validation_flags.extend(
            ("CONSOLE_SECTION_UNCERTAIN", "BOOT_BOUNDARY_UNCERTAIN")
        )

    boot_count = len(_DELAY_CELL_RE.findall(console_text))
    if not boot_count:
        validation_flags.append("NO_DELAY_CELL_MARKER")
    boot_records = _extract_boot_evidence(
        console_text,
        source_filename,
        source_filepath,
    )
    if not boot_records:
        validation_flags.append("NO_BOOT_EVIDENCE")
    if not delimiter_found and boot_records:
        for boot_record in boot_records:
            boot_record["stage_evidence"] = (
                f"{boot_record['stage_evidence']}|delimiter missing; boundary uncertain"
            ).strip("|")

    stage_by_order = {stage: index for index, stage in enumerate(STAGE_ORDER)}
    furthest_boot_stage = max(
        (str(record["boot_stage"]) for record in boot_records),
        key=lambda stage: stage_by_order[stage],
        default="unknown",
    )

    record: dict[str, object] = {
        "source_filename": source_filename,
        "source_filepath": source_filepath,
        "encoding": encoding,
        "barcode": barcode,
        "barcode_found": barcode_found,
        "start_time": start_time,
        "failed_step": failed_step,
        "main_line": main_line,
        "main_line_status": main_line_status,
        "expected_pattern": expected_pattern,
        "test_time": test_time,
        "uboot_build_date": uboot_build_date,
        "script_version": script_version,
        "production_version": production_version,
        "first_find_pattern": first_find_pattern,
        "boot_count": boot_count,
        "console_empty": _csv_bool(console_empty),
        "ecnt_prompt_seen": _csv_bool(ecnt_prompt_seen),
        "furthest_boot_stage": furthest_boot_stage,
        "parse_status": "WARNINGS" if validation_flags else "OK",
        "validation_flags": "|".join(dict.fromkeys(validation_flags)),
    }
    return record, boot_records


def _empty_flag_record(
    source: Path,
    source_filepath: str,
    error_status: str,
    message: str,
) -> dict[str, object]:
    record = {column: "" for column in FLAG_COLUMNS}
    record.update(
        {
            "source_filename": source.name,
            "source_filepath": source_filepath,
            "barcode_found": False,
            "main_line_status": "NO_FAIL_LINE",
            "boot_count": 0,
            "parse_status": error_status,
            "validation_flags": error_status,
        }
    )
    if message:
        record["validation_flags"] = f"{error_status}|{message}"
    return record


def _ensure_csv(path: Path, columns: Sequence[str]) -> None:
    if path.exists() and path.stat().st_size:
        with path.open("r", newline="", encoding="utf-8-sig") as handle:
            existing_columns = next(csv.reader(handle), [])
        if tuple(existing_columns) != tuple(columns):
            raise ValueError(
                f"Existing CSV header does not match expected schema: {path}"
            )
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8-sig") as handle:
        csv.DictWriter(handle, fieldnames=columns).writeheader()


def _append_csv(path: Path, columns: Sequence[str], rows: Sequence[Mapping[str, object]]) -> None:
    if not rows:
        return
    _ensure_csv(path, columns)
    with path.open("a", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writerows(rows)


def _read_completed_paths(paths: Iterable[Path]) -> set[str]:
    completed: set[str] = set()
    for path in paths:
        if not path.exists() or not path.stat().st_size:
            continue
        with path.open("r", newline="", encoding="utf-8-sig") as handle:
            for row in csv.DictReader(handle):
                filepath = row.get("source_filepath", "")
                if filepath:
                    completed.add(filepath)
    return completed


def run_extraction(
    input_files: Iterable[Path],
    input_dir: Path,
    output_dir: Path,
    output_names: Mapping[str, str],
    *,
    batch_size: int = 100,
    encoding_order: Sequence[str] = ENCODING_ORDER,
    resume: bool = False,
    max_files: int | None = None,
) -> dict[str, int]:
    """Parse files incrementally into flags, per-boot evidence, and parse errors."""
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1")
    if max_files is not None and max_files < 1:
        raise ValueError("max_files must be None or at least 1")
    required_names = {"flags", "boots", "errors"}
    if not required_names.issubset(output_names):
        raise ValueError(f"output_names must include {sorted(required_names)}")
    if len({output_names[key] for key in required_names}) != len(required_names):
        raise ValueError("flags, boots, and errors must use distinct output filenames")

    paths = {
        key: output_dir / output_names[key]
        for key in ("flags", "boots", "errors")
    }
    file_list = list(input_files)
    resolved_output = output_dir.resolve()
    resolved_input = input_dir.resolve()
    try:
        resolved_output.relative_to(resolved_input)
    except ValueError:
        pass
    else:
        raise ValueError("Output directory must not be inside the input log directory.")
    for path in paths.values():
        resolved_path = path.resolve()
        try:
            resolved_path.relative_to(resolved_input)
        except ValueError:
            pass
        else:
            raise ValueError(f"Output file must not overwrite an input log: {resolved_path}")
        try:
            resolved_path.relative_to(resolved_output)
        except ValueError as error:
            raise ValueError(f"Output filename must stay inside output_dir: {path}") from error
        if resolved_path.suffix.lower() != ".csv":
            raise ValueError(f"EFUSE output filename must have a .csv extension: {path}")

    existing = [path for path in paths.values() if path.exists()]
    if existing and not resume:
        names = ", ".join(str(path) for path in existing)
        raise FileExistsError(
            "EFUSE extraction outputs already exist. Choose a new output directory "
            f"or set resume=True: {names}"
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    for key, columns in (
        ("flags", FLAG_COLUMNS),
        ("boots", BOOT_COLUMNS),
        ("errors", PARSE_ERROR_COLUMNS),
    ):
        _ensure_csv(paths[key], columns)

    completed = _read_completed_paths((paths["flags"], paths["errors"])) if resume else set()
    flags_batch: list[dict[str, object]] = []
    boots_batch: list[dict[str, object]] = []
    errors_batch: list[dict[str, object]] = []
    counts = {"files": 0, "flags": 0, "boots": 0, "errors": 0, "skipped": 0}
    selected_count = 0

    def flush() -> None:
        batch_files = len(flags_batch)
        if not batch_files:
            return
        _append_csv(paths["flags"], FLAG_COLUMNS, flags_batch)
        _append_csv(paths["boots"], BOOT_COLUMNS, boots_batch)
        _append_csv(paths["errors"], PARSE_ERROR_COLUMNS, errors_batch)
        flags_batch.clear()
        boots_batch.clear()
        errors_batch.clear()
        print(
            f"Processed {counts['files']:,} files in this run; "
            f"wrote {counts['flags']:,} flags, {counts['boots']:,} boot rows, "
            f"and {counts['errors']:,} parse errors "
            f"(last batch: {batch_files:,} files)."
        )

    for source in file_list:
        source_filepath = str(source.resolve())
        if source_filepath in completed:
            counts["skipped"] += 1
            continue
        if max_files is not None and selected_count >= max_files:
            break
        selected_count += 1
        counts["files"] += 1
        try:
            text, encoding = read_log_file(source, encoding_order)
            record, boot_records = parse_efuse_text(
                text,
                source.name,
                source_filepath,
                encoding,
            )
            flags_batch.append(record)
            boots_batch.extend(boot_records)
            counts["flags"] += 1
            counts["boots"] += len(boot_records)
        except UnicodeError as error:
            message = str(error)
            flags_batch.append(
                _empty_flag_record(source, source_filepath, "DECODE_ERROR", message)
            )
            errors_batch.append(
                {
                    "source_filename": source.name,
                    "source_filepath": source_filepath,
                    "error": message,
                }
            )
            counts["flags"] += 1
            counts["errors"] += 1
        except OSError as error:
            message = f"{type(error).__name__}: {error}"
            flags_batch.append(
                _empty_flag_record(source, source_filepath, "PARSE_ERROR", message)
            )
            errors_batch.append(
                {
                    "source_filename": source.name,
                    "source_filepath": source_filepath,
                    "error": message,
                }
            )
            counts["flags"] += 1
            counts["errors"] += 1
        except ValueError as error:
            message = f"{type(error).__name__}: {error}"
            flags_batch.append(
                _empty_flag_record(source, source_filepath, "PARSE_ERROR", message)
            )
            errors_batch.append(
                {
                    "source_filename": source.name,
                    "source_filepath": source_filepath,
                    "error": message,
                }
            )
            counts["flags"] += 1
            counts["errors"] += 1

        if len(flags_batch) >= batch_size:
            flush()
    flush()
    return counts


def ensure_default_rules(rules_path: Path) -> bool:
    """Create seeded editable rules only when the configured file is absent."""
    if rules_path.exists():
        return False
    rules_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with rules_path.open("x", newline="", encoding="utf-8-sig") as handle:
            writer = csv.DictWriter(handle, fieldnames=RULE_COLUMNS)
            writer.writeheader()
            for rule in DEFAULT_RULES:
                writer.writerow(rule)
    except FileExistsError:
        return False
    return True


def load_rules(rules_path: Path) -> list[dict[str, str]]:
    """Read and validate the safe, explicit CSV rule condition schema."""
    with rules_path.open("r", newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        headers = reader.fieldnames or []
        missing = {"priority", "reason_code", "hint"} - set(headers)
        unknown = set(headers) - set(RULE_COLUMNS)
        duplicate_headers = len(headers) != len(set(headers))
        if missing or unknown or duplicate_headers:
            raise ValueError(
                f"Invalid rules.csv columns; missing={sorted(missing)}, "
                f"unsupported={sorted(unknown)}, duplicate_headers={duplicate_headers}"
            )
        for row_number, raw in enumerate(reader, start=2):
            if None in raw:
                raise ValueError(f"Too many values in rules.csv row {row_number}")
            for column in (
                "match_barcode_found",
                "match_console_empty",
                "match_ecnt_prompt_seen",
            ):
                value = (raw.get(column) or "").strip().casefold()
                if value and value not in {"true", "false", "1", "0", "yes", "no"}:
                    raise ValueError(f"Invalid {column} in rules.csv row {row_number}")
            status = (raw.get("match_main_line_status") or "").strip().upper()
            if status and status not in {"FOUND", "NO_FAIL_LINE", "SENSITIVE_LINE_OMITTED"}:
                raise ValueError(f"Invalid match_main_line_status in rules.csv row {row_number}")
            stage = (raw.get("match_furthest_boot_stage") or "").strip().casefold()
            if stage and stage not in STAGE_ORDER:
                raise ValueError(f"Invalid match_furthest_boot_stage in rules.csv row {row_number}")
            minimum = (raw.get("match_boot_count_min") or "").strip()
            if minimum:
                try:
                    if int(minimum) < 0:
                        raise ValueError
                except ValueError as error:
                    raise ValueError(
                        f"Invalid match_boot_count_min in rules.csv row {row_number}"
                    ) from error

        handle.seek(0)
        reader = csv.DictReader(handle)
        rules: list[dict[str, str]] = []
        for row_number, raw in enumerate(reader, start=2):
            row = {key: (value or "").strip() for key, value in raw.items() if key}
            if not any(row.values()):
                continue
            try:
                int(row.get("priority", ""))
            except ValueError as error:
                raise ValueError(f"Invalid priority in rules.csv row {row_number}") from error
            if not row.get("reason_code"):
                raise ValueError(f"Missing reason_code in rules.csv row {row_number}")
            rules.append(row)
    return sorted(rules, key=lambda rule: int(rule["priority"]))


def _as_bool(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    normalized = str(value).strip().casefold()
    if normalized in {"true", "1", "yes"}:
        return True
    if normalized in {"false", "0", "no"}:
        return False
    return None


def _rule_matches(record: Mapping[str, object], rule: Mapping[str, str]) -> bool:
    boolean_conditions = (
        ("match_barcode_found", "barcode_found"),
        ("match_console_empty", "console_empty"),
        ("match_ecnt_prompt_seen", "ecnt_prompt_seen"),
    )
    for condition, field in boolean_conditions:
        expected = rule.get(condition, "").strip()
        if expected and _as_bool(record.get(field)) != _as_bool(expected):
            return False

    status = rule.get("match_main_line_status", "").strip()
    if status and str(record.get("main_line_status", "")).casefold() != status.casefold():
        return False
    main_contains = rule.get("match_main_line_contains", "").strip()
    if main_contains and main_contains.casefold() not in str(record.get("main_line", "")).casefold():
        return False
    expected_contains = rule.get("match_expected_pattern_contains", "").strip()
    if expected_contains and expected_contains.casefold() not in str(
        record.get("expected_pattern", "")
    ).casefold():
        return False
    stage = rule.get("match_furthest_boot_stage", "").strip()
    if stage and str(record.get("furthest_boot_stage", "")).casefold() != stage.casefold():
        return False
    minimum = rule.get("match_boot_count_min", "").strip()
    if minimum:
        try:
            if int(record.get("boot_count") or 0) < int(minimum):
                return False
        except ValueError as error:
            raise ValueError(f"Invalid match_boot_count_min in rule {rule}") from error
    return True


def apply_reason_rules(
    record: Mapping[str, object],
    rules: Sequence[Mapping[str, str]],
) -> dict[str, object]:
    """Apply first-match rules in ascending priority without executing CSV content."""
    classified = dict(record)
    if str(record.get("main_line_status", "")).upper() == "NO_FAIL_LINE":
        classified.update(
            reason_code="NO_FAIL_LINE",
            hint="No relevant find/check/connect failure line was extracted.",
            matched_rule_priority="",
        )
        return classified

    for rule in sorted(rules, key=lambda item: int(item["priority"])):
        if _rule_matches(record, rule):
            classified.update(
                reason_code=rule["reason_code"],
                hint=rule.get("hint", ""),
                matched_rule_priority=rule["priority"],
            )
            return classified

    classified.update(
        reason_code="UNMAPPED",
        hint="No configured rule matched; review the extracted flags and add an explicit rule if appropriate.",
        matched_rule_priority="",
    )
    return classified


def _atomic_csv(
    path: Path,
    columns: Sequence[str],
    row_source: Iterable[Mapping[str, object]],
) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w",
        newline="",
        encoding="utf-8-sig",
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
        delete=False,
    ) as handle:
        temp_path = Path(handle.name)
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        count = 0
        for row in row_source:
            writer.writerow(row)
            count += 1
    os.replace(temp_path, path)
    return count


def classify_flags(
    flags_path: Path,
    rules_path: Path,
    classified_path: Path,
    barcode_summary_path: Path,
    main_line_counts_path: Path,
    *,
    batch_size: int = 500,
) -> dict[str, int]:
    """Map existing flags and build summaries without reopening source logs."""
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1")
    all_output_paths = (
        flags_path,
        rules_path,
        classified_path,
        barcode_summary_path,
        main_line_counts_path,
    )
    if len({path.resolve() for path in all_output_paths}) != len(all_output_paths):
        raise ValueError("Flags, rules, classification, and summary paths must be distinct.")
    rules = load_rules(rules_path)
    with flags_path.open("r", newline="", encoding="utf-8-sig") as flags_handle:
        actual_flag_columns = tuple(csv.DictReader(flags_handle).fieldnames or ())
    if actual_flag_columns != FLAG_COLUMNS:
        raise ValueError(f"Unexpected EFUSE flags schema in {flags_path}")
    main_line_counts: Counter[tuple[str, str]] = Counter()
    classified_count = 0

    with tempfile.TemporaryDirectory(prefix="efuse-summary-") as temp_dir:
        database_path = Path(temp_dir) / "summary.sqlite"
        connection = sqlite3.connect(database_path)
        connection.execute(
            """
            CREATE TABLE attempts (
                group_key TEXT NOT NULL,
                barcode TEXT NOT NULL,
                group_label TEXT NOT NULL,
                start_time TEXT NOT NULL,
                source_filename TEXT NOT NULL,
                source_filepath TEXT NOT NULL,
                reason_code TEXT NOT NULL
            )
            """
        )
        connection.execute(
            "CREATE INDEX attempts_group_time ON attempts(group_key, start_time, source_filename)"
        )

        classified_path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            newline="",
            encoding="utf-8-sig",
            dir=classified_path.parent,
            prefix=f".{classified_path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            classified_temp_path = Path(handle.name)
            writer = csv.DictWriter(
                handle, fieldnames=CLASSIFIED_COLUMNS, extrasaction="ignore"
            )
            writer.writeheader()
            with flags_path.open("r", newline="", encoding="utf-8-sig") as flags_handle:
                for row_index, row in enumerate(csv.DictReader(flags_handle), start=1):
                    classified = apply_reason_rules(row, rules)
                    writer.writerow(classified)
                    classified_count += 1
                    main_line_counts[
                        (row.get("main_line", ""), row.get("main_line_status", ""))
                    ] += 1

                    barcode = row.get("barcode", "").strip()
                    source_filepath = row.get("source_filepath", "")
                    group_key = (
                        f"BARCODE:{barcode}"
                        if barcode
                        else f"MISSING:{source_filepath}"
                    )
                    group_label = (
                        "BARCODE" if barcode else f"MISSING_BARCODE:{source_filepath}"
                    )
                    connection.execute(
                        """
                        INSERT INTO attempts
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            group_key,
                            barcode,
                            group_label,
                            row.get("start_time", ""),
                            row.get("source_filename", ""),
                            source_filepath,
                            str(classified["reason_code"]),
                        ),
                    )
                    if row_index % batch_size == 0:
                        connection.commit()
                        handle.flush()
            connection.commit()

        os.replace(classified_temp_path, classified_path)

        def barcode_rows() -> Iterable[dict[str, object]]:
            groups = connection.execute(
                """
                SELECT group_key, barcode, group_label, COUNT(*)
                FROM attempts
                GROUP BY group_key, barcode, group_label
                ORDER BY group_label, barcode, group_key
                """
            )
            for group_key, barcode, group_label, attempt_count in groups:
                attempts = connection.execute(
                    """
                    SELECT start_time, source_filename, reason_code
                    FROM attempts
                    WHERE group_key = ?
                    ORDER BY CASE WHEN start_time = '' THEN 1 ELSE 0 END,
                             start_time, source_filename, source_filepath
                    """,
                    (group_key,),
                )
                attempt_records = [
                    {
                        "start_time": start_time,
                        "source_filename": filename,
                        "reason_code": reason,
                    }
                    for start_time, filename, reason in attempts
                ]
                yield {
                    "barcode": barcode,
                    "barcode_group": group_label,
                    "attempt_count": attempt_count,
                    "attempts_json": json.dumps(attempt_records, ensure_ascii=False),
                }

        barcode_count = _atomic_csv(
            barcode_summary_path,
            BARCODE_SUMMARY_COLUMNS,
            barcode_rows(),
        )
        main_rows = (
            {
                "main_line": main_line,
                "main_line_status": status,
                "count": count,
            }
            for (main_line, status), count in sorted(
                main_line_counts.items(),
                key=lambda item: (-item[1], item[0][0], item[0][1]),
            )
        )
        main_line_count = _atomic_csv(
            main_line_counts_path,
            MAIN_LINE_COUNT_COLUMNS,
            main_rows,
        )
        connection.close()

    return {
        "classified": classified_count,
        "barcode_groups": barcode_count,
        "main_line_values": main_line_count,
    }
