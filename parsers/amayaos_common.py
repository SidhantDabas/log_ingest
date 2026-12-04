"""Shared safe extraction and batch utilities for AmayaOS console logs."""

from __future__ import annotations

import csv
import json
import os
import re
import sqlite3
import tempfile
from collections import Counter
from pathlib import Path
from typing import Callable, Iterable, Mapping, Sequence


SUPPORTED_EXTENSIONS = frozenset({".log", ".txt"})
DEFAULT_ENCODING_ORDER = ("utf-8-sig", "gb18030")
FLAG_COLUMNS = (
    "source_filename",
    "source_filepath",
    "format_family",
    "encoding",
    "identifier",
    "identifier_status",
    "identifier_candidates_json",
    "attempt_number",
    "filename_timestamp",
    "start_time",
    "section_count",
    "last_step_number",
    "last_step_name",
    "failure_status",
    "failure_signature",
    "failure_line_number",
    "failure_step_number",
    "failure_step_name",
    "parse_status",
    "validation_flags",
    "error",
)
ERROR_COLUMNS = ("source_filename", "source_filepath", "error")
RULE_COLUMNS = (
    "priority",
    "match_identifier_status",
    "match_failure_status",
    "match_failure_signature",
    "match_step_name_contains",
    "match_parse_status",
    "reason_code",
    "hint",
)
CLASSIFIED_COLUMNS = (*FLAG_COLUMNS, "reason_code", "hint", "matched_rule_priority")
IDENTIFIER_SUMMARY_COLUMNS = (
    "identifier",
    "identifier_group",
    "attempt_count",
    "source_filename",
    "source_filepath",
    "attempt_number",
    "filename_timestamp",
    "reason_code",
)
REASON_SUMMARY_COLUMNS = ("reason_code", "count")

_LOT_RE = re.compile(r"^\s*LotSN\s*[:：]\s*(.*?)\s*$", re.IGNORECASE)
_BARCODE_RE = re.compile(r"^\s*Barcode\s*[:：]\s*([^\s\t]+)", re.IGNORECASE)
_STEP_RE = re.compile(
    r"^\s*\*(?P<number>\d+)\.(?P<name>[^:\r\n]+):\s*"
    r"Start testing time\s*[:：]?\s*(?P<time>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})",
    re.IGNORECASE,
)
_FILENAME_ATTEMPT_RE = re.compile(r"_(\d+)_(\d{14})_FAIL$", re.IGNORECASE)
_IDENTIFIER_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_ANSI_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
_SENSITIVE_RE = re.compile(
    r"(?i)(?:\b(?:password|passwd|pwd|credential|secret|token|auth|username|user\s*name)\b|"
    r"\bamayaos\s+login\s*:|telnet\s*[:：]\s*send|root@)"
)
_UNSAFE_CONTROL_RE = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]")


def decode_log_bytes(
    raw: bytes, encoding_order: Sequence[str] = DEFAULT_ENCODING_ORDER
) -> tuple[str, str]:
    """Decode strictly using the configured order; never replace bad bytes."""
    if not encoding_order or len(set(encoding_order)) != len(encoding_order):
        raise ValueError("encoding_order must contain distinct encoding names")
    failures: list[str] = []
    for encoding in encoding_order:
        try:
            text = raw.decode(encoding, errors="strict")
            return text.removeprefix("\ufeff"), encoding
        except UnicodeDecodeError as error:
            failures.append(f"{encoding}: {error}")
    raise UnicodeError("Unable to decode file; " + "; ".join(failures))


def read_log_file(
    path: Path, encoding_order: Sequence[str] = DEFAULT_ENCODING_ORDER
) -> tuple[str, str]:
    return decode_log_bytes(path.read_bytes(), encoding_order)


def discover_log_files(input_dir: Path) -> list[Path]:
    if not input_dir.is_dir():
        raise FileNotFoundError(f"Input directory does not exist: {input_dir}")
    return sorted(
        (
            path
            for path in input_dir.rglob("*")
            if path.is_file() and path.suffix.casefold() in SUPPORTED_EXTENSIONS
        ),
        key=lambda path: path.as_posix().casefold(),
    )


def _safe_step_name(value: str) -> str:
    stripped = value.strip()
    if _SENSITIVE_RE.search(stripped):
        return ""
    return stripped[:120]


def _step_records(lines: Sequence[str]) -> list[dict[str, str]]:
    records: list[dict[str, str]] = []
    for line in lines:
        match = _STEP_RE.match(line)
        if match:
            records.append(
                {
                    "number": match.group("number"),
                    "name": _safe_step_name(match.group("name")),
                    "time": match.group("time"),
                }
            )
    return records


def _identifier_values(lines: Sequence[str]) -> tuple[list[str], bool]:
    values: list[str] = []
    invalid_value_seen = False
    for line in lines:
        match = _LOT_RE.match(line) or _BARCODE_RE.match(line)
        if not match:
            continue
        value = match.group(1).strip()
        if not value:
            continue
        if not _IDENTIFIER_RE.fullmatch(value) or _SENSITIVE_RE.search(value):
            invalid_value_seen = True
            continue
        if value not in values:
            values.append(value)
    return values, invalid_value_seen


def _base_observations(
    text: str, source_filename: str, source_filepath: str, family: str, encoding: str
) -> tuple[dict[str, object], list[str], list[dict[str, str]]]:
    lines = text.splitlines()
    identifiers, invalid_identifier = _identifier_values(lines)
    steps = _step_records(lines)
    filename_match = _FILENAME_ATTEMPT_RE.search(Path(source_filename).stem)
    validation: list[str] = []

    if invalid_identifier:
        identifier_status = "INVALID"
        identifier = ""
        validation.append("INVALID_IDENTIFIER_VALUE")
    elif not identifiers:
        identifier_status = "MISSING"
        identifier = ""
        validation.append("MISSING_IDENTIFIER")
    elif len(identifiers) > 1:
        identifier_status = "AMBIGUOUS"
        identifier = ""
        validation.append("AMBIGUOUS_IDENTIFIER")
    else:
        identifier_status = "FOUND"
        identifier = identifiers[0]

    if not steps:
        validation.append("MISSING_TEST_SECTION")
    record: dict[str, object] = {
        "source_filename": source_filename,
        "source_filepath": source_filepath,
        "format_family": family,
        "encoding": encoding,
        "identifier": identifier,
        "identifier_status": identifier_status,
        "identifier_candidates_json": json.dumps(identifiers, ensure_ascii=False),
        "attempt_number": filename_match.group(1) if filename_match else "",
        "filename_timestamp": filename_match.group(2) if filename_match else "",
        "start_time": steps[0]["time"] if steps else "",
        "section_count": str(len(steps)),
        "last_step_number": steps[-1]["number"] if steps else "",
        "last_step_name": steps[-1]["name"] if steps else "",
        "failure_status": "NO_FAIL_LINE",
        "failure_signature": "",
        "failure_line_number": "",
        "failure_step_number": "",
        "failure_step_name": "",
        "parse_status": "PARTIAL" if validation else "OK",
        "validation_flags": "|".join(validation),
        "error": "",
    }
    return record, lines, steps


def _is_sensitive_line(line: str) -> bool:
    return bool(_SENSITIVE_RE.search(line))


def _find_last_failure(
    lines: Sequence[str],
    signatures: Sequence[tuple[str, re.Pattern[str]]],
) -> tuple[int, str, str, str, bool]:
    steps_by_line: list[tuple[int, Mapping[str, str]]] = []
    for index, line in enumerate(lines, start=1):
        match = _STEP_RE.match(line)
        if match:
            steps_by_line.append(
                (
                    index,
                    {
                        "number": match.group("number"),
                        "name": _safe_step_name(match.group("name")),
                    },
                )
            )

    last_step: Mapping[str, str] = {}
    step_index = 0
    last_match: tuple[int, str, str, str] | None = None
    sensitive_match_seen = False
    for index, line in enumerate(lines, start=1):
        while step_index < len(steps_by_line) and steps_by_line[step_index][0] <= index:
            last_step = steps_by_line[step_index][1]
            step_index += 1
        signature = next(
            (name for name, pattern in signatures if pattern.search(line)),
            "",
        )
        if not signature:
            continue
        if _is_sensitive_line(line):
            sensitive_match_seen = True
            continue
        last_match = (
            index,
            signature,
            str(last_step.get("number", "")),
            str(last_step.get("name", "")),
        )

    if last_match:
        return (*last_match, sensitive_match_seen)
    return (0, "", "", "", sensitive_match_seen)


def parse_amayaos_text(
    text: str,
    source_filename: str,
    source_filepath: str,
    family: str,
    encoding: str,
    signatures: Sequence[tuple[str, re.Pattern[str]]],
) -> dict[str, object]:
    """Extract common identifiers/sections and one safe family failure signature."""
    record, lines, _ = _base_observations(
        text, source_filename, source_filepath, family, encoding
    )
    line_number, signature, step_number, step_name, sensitive_seen = _find_last_failure(
        lines, signatures
    )
    if signature:
        record.update(
            failure_status="FOUND",
            failure_signature=signature,
            failure_line_number=str(line_number),
            failure_step_number=step_number,
            failure_step_name=step_name,
        )
    elif sensitive_seen:
        record["failure_status"] = "SENSITIVE_LINE_OMITTED"
        _add_validation_flag(record, "SENSITIVE_FAILURE_LINE_OMITTED")
    else:
        record["failure_status"] = "NO_FAIL_LINE"
        _add_validation_flag(record, "NO_FAIL_LINE")
    return record


def _add_validation_flag(record: dict[str, object], flag: str) -> None:
    flags = [value for value in str(record.get("validation_flags", "")).split("|") if value]
    if flag not in flags:
        flags.append(flag)
    record["validation_flags"] = "|".join(flags)
    if flags and record.get("parse_status") == "OK" and flag != "NO_FAIL_LINE":
        record["parse_status"] = "PARTIAL"


def sample_source_excerpt(text: str, record: Mapping[str, object]) -> str:
    """Return one selected source line for notebook display, never for CSV export."""
    try:
        line_number = int(str(record.get("failure_line_number", "")))
    except ValueError:
        line_number = 0
    if line_number < 1:
        return "[No safe failure excerpt was selected.]"
    lines = text.splitlines()
    if line_number > len(lines):
        return "[Selected source line is no longer available.]"
    line = lines[line_number - 1]
    if _is_sensitive_line(line):
        return "[Selected source line omitted by safety filter.]"
    line = _UNSAFE_CONTROL_RE.sub("", _ANSI_RE.sub("", line)).strip()
    return line[:300] or "[Selected source line is blank.]"


def empty_flag_record(
    source: Path, source_filepath: str, status: str, error: str
) -> dict[str, object]:
    record = {column: "" for column in FLAG_COLUMNS}
    record.update(
        source_filename=source.name,
        source_filepath=source_filepath,
        failure_status="NOT_PARSED",
        parse_status=status,
        error=error,
    )
    return record


def _inventory(files: Iterable[Path], input_dir: Path) -> list[dict[str, object]]:
    root = input_dir.resolve()
    entries: list[dict[str, object]] = []
    for path in files:
        resolved = path.resolve()
        try:
            relative = resolved.relative_to(root).as_posix()
        except ValueError as error:
            raise ValueError(f"Input file is outside input_dir: {path}") from error
        stat = resolved.stat()
        entries.append(
            {
                "relative_path": relative,
                "size": stat.st_size,
                "mtime_ns": stat.st_mtime_ns,
            }
        )
    return sorted(entries, key=lambda row: str(row["relative_path"]).casefold())


def _validate_output_paths(
    input_dir: Path, output_dir: Path, output_names: Mapping[str, str]
) -> dict[str, Path]:
    required = {"flags", "errors", "manifest"}
    if not required.issubset(output_names):
        raise ValueError(f"output_names must include {sorted(required)}")
    if len(set(output_names.values())) != len(output_names):
        raise ValueError("Each output must use a distinct filename")
    resolved_input = input_dir.resolve()
    resolved_output = output_dir.resolve()
    try:
        resolved_output.relative_to(resolved_input)
    except ValueError:
        pass
    else:
        raise ValueError("Output directory must not be inside the input log directory.")

    paths: dict[str, Path] = {}
    for key, name in output_names.items():
        if Path(name).name != name or Path(name).suffix.casefold() not in {".csv", ".json"}:
            raise ValueError(f"Output filename must be a simple CSV/JSON filename: {name}")
        path = output_dir / name
        resolved = path.resolve()
        try:
            resolved.relative_to(resolved_output)
        except ValueError as error:
            raise ValueError(f"Output filename must stay inside output_dir: {path}") from error
        try:
            resolved.relative_to(resolved_input)
        except ValueError:
            pass
        else:
            raise ValueError(f"Output file must not overwrite an input log: {resolved}")
        paths[key] = path
    if paths["manifest"].suffix.casefold() != ".json":
        raise ValueError("manifest output must use a .json filename")
    if any(paths[key].suffix.casefold() != ".csv" for key in ("flags", "errors")):
        raise ValueError("flags and errors outputs must use .csv filenames")
    return paths


def _write_header(path: Path, columns: Sequence[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", newline="", encoding="utf-8-sig") as handle:
        csv.DictWriter(handle, fieldnames=columns).writeheader()


def _append_rows(
    path: Path, columns: Sequence[str], rows: Sequence[Mapping[str, object]]
) -> None:
    with path.open("a", newline="", encoding="utf-8-sig") as handle:
        csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore").writerows(rows)


def _completed_paths(path: Path) -> set[str]:
    completed: set[str] = set()
    with path.open("r", newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if tuple(reader.fieldnames or ()) != FLAG_COLUMNS:
            raise ValueError(f"Unexpected flags schema in {path}")
        for row in reader:
            if row.get("source_filepath"):
                source_filepath = row["source_filepath"]
                if source_filepath in completed:
                    raise ValueError(
                        f"Duplicate source file in resume flags output: {source_filepath}"
                    )
                completed.add(source_filepath)
    return completed


def run_extraction(
    input_files: Iterable[Path],
    input_dir: Path,
    output_dir: Path,
    output_names: Mapping[str, str],
    parser: Callable[[str, str, str, str], Mapping[str, object]],
    *,
    family: str,
    batch_size: int = 100,
    encoding_order: Sequence[str] = DEFAULT_ENCODING_ORDER,
    resume: bool = False,
    max_files: int | None = None,
) -> dict[str, int]:
    """Process one file at a time, append bounded batches, and verify resume identity."""
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1")
    if max_files is not None and max_files < 1:
        raise ValueError("max_files must be None or at least 1")
    paths = _validate_output_paths(input_dir, output_dir, output_names)
    requested_files = sorted(
        {Path(path).resolve() for path in input_files},
        key=lambda path: path.as_posix().casefold(),
    )
    live_files = discover_log_files(input_dir)
    expected_inventory = _inventory(requested_files, input_dir)
    live_inventory = _inventory(live_files, input_dir)
    if expected_inventory != live_inventory:
        raise ValueError(
            "The input file set changed after the count-only review. Re-run that cell "
            "and choose a fresh output directory or resume only with a matching manifest."
        )

    output_dir.mkdir(parents=True, exist_ok=True)
    extraction_paths = (paths["flags"], paths["errors"], paths["manifest"])
    existing = [path for path in extraction_paths if path.exists()]
    if resume:
        if len(existing) != len(extraction_paths):
            raise FileNotFoundError(
                "Resume requires the flags, parse-errors, and manifest outputs from "
                "the original extraction."
            )
        with paths["manifest"].open("r", encoding="utf-8") as handle:
            manifest = json.load(handle)
        if (
            manifest.get("family") != family
            or manifest.get("input_dir") != str(input_dir.resolve())
            or manifest.get("input_inventory") != expected_inventory
        ):
            raise ValueError(
                "Resume refused: the family, input directory, or unchanged input set "
                "does not match the extraction manifest. Choose a fresh output directory."
            )
        completed = _completed_paths(paths["flags"])
        expected_paths = {str(path) for path in requested_files}
        unexpected_completed = completed - expected_paths
        if unexpected_completed:
            raise ValueError(
                "Resume refused: existing flags contain source files outside the "
                f"manifest input set: {sorted(unexpected_completed)}"
            )
    else:
        if existing:
            raise FileExistsError(
                "Extraction outputs already exist and will not be overwritten. "
                "Choose a fresh output directory or explicitly resume the same "
                f"unchanged input set: {', '.join(map(str, existing))}"
            )
        _write_header(paths["flags"], FLAG_COLUMNS)
        _write_header(paths["errors"], ERROR_COLUMNS)
        with paths["manifest"].open("x", encoding="utf-8") as handle:
            json.dump(
                {
                    "family": family,
                    "input_dir": str(input_dir.resolve()),
                    "input_inventory": expected_inventory,
                },
                handle,
                indent=2,
            )
        completed = set()

    flags_batch: list[dict[str, object]] = []
    errors_batch: list[dict[str, object]] = []
    counts = {"files": 0, "flags": 0, "errors": 0, "skipped": 0}
    selected_count = 0

    def flush() -> None:
        if not flags_batch:
            return
        _append_rows(paths["flags"], FLAG_COLUMNS, flags_batch)
        _append_rows(paths["errors"], ERROR_COLUMNS, errors_batch)
        batch_rows = len(flags_batch)
        flags_batch.clear()
        errors_batch.clear()
        print(
            f"{family}: processed {counts['files']:,} files in this run; "
            f"wrote {counts['flags']:,} flag rows and {counts['errors']:,} errors "
            f"(last batch: {batch_rows:,} files)."
        )

    for source in requested_files:
        source_filepath = str(source)
        if source_filepath in completed:
            counts["skipped"] += 1
            continue
        if max_files is not None and selected_count >= max_files:
            break
        selected_count += 1
        counts["files"] += 1
        try:
            text, encoding = read_log_file(source, encoding_order)
            parsed = dict(parser(text, source.name, source_filepath, encoding))
            if set(parsed) != set(FLAG_COLUMNS):
                raise ValueError(
                    f"Parser returned an invalid flag schema for {source.name}: "
                    f"missing={sorted(set(FLAG_COLUMNS) - set(parsed))}, "
                    f"extra={sorted(set(parsed) - set(FLAG_COLUMNS))}"
                )
            flags_batch.append(parsed)
            counts["flags"] += 1
        except (UnicodeError, OSError, ValueError) as error:
            message = f"{type(error).__name__}: {error}"
            flags_batch.append(
                empty_flag_record(
                    source,
                    source_filepath,
                    "DECODE_ERROR" if isinstance(error, UnicodeError) else "PARSE_ERROR",
                    message,
                )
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


def _write_csv_atomic(
    path: Path, columns: Sequence[str], rows: Iterable[Mapping[str, object]]
) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path: Path | None = None
    try:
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
            for row in rows:
                writer.writerow(row)
                count += 1
        os.replace(temp_path, path)
        return count
    finally:
        if temp_path and temp_path.exists():
            temp_path.unlink()


def ensure_default_rules(
    rules_path: Path, default_rules: Sequence[Mapping[str, str]]
) -> bool:
    if rules_path.exists():
        return False
    rules_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with rules_path.open("x", newline="", encoding="utf-8-sig") as handle:
            writer = csv.DictWriter(handle, fieldnames=RULE_COLUMNS)
            writer.writeheader()
            writer.writerows(default_rules)
    except FileExistsError:
        return False
    return True


def load_rules(rules_path: Path) -> list[dict[str, str]]:
    with rules_path.open("r", newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        headers = reader.fieldnames or []
        missing = {"priority", "reason_code", "hint"} - set(headers)
        unknown = set(headers) - set(RULE_COLUMNS)
        if missing or unknown or len(headers) != len(set(headers)):
            raise ValueError(
                f"Invalid rules columns: missing={sorted(missing)}, "
                f"unsupported={sorted(unknown)}, duplicate={len(headers) != len(set(headers))}"
            )
        rules: list[dict[str, str]] = []
        for row_number, raw in enumerate(reader, start=2):
            if None in raw:
                raise ValueError(f"Too many values in rules.csv row {row_number}")
            row = {key: (value or "").strip() for key, value in raw.items() if key}
            if not any(row.values()):
                continue
            try:
                int(row.get("priority", ""))
            except ValueError as error:
                raise ValueError(f"Invalid priority in rules.csv row {row_number}") from error
            if not row.get("reason_code"):
                raise ValueError(f"Missing reason_code in rules.csv row {row_number}")
            if not any(row.get(column, "") for column in RULE_COLUMNS[1:6]):
                raise ValueError(
                    f"Rule row {row_number} needs at least one supported condition."
                )
            if row.get("match_identifier_status") and row["match_identifier_status"] not in {
                "FOUND",
                "MISSING",
                "AMBIGUOUS",
                "INVALID",
            }:
                raise ValueError(
                    f"Invalid match_identifier_status in rules.csv row {row_number}"
                )
            if row.get("match_failure_status") and row["match_failure_status"] not in {
                "FOUND",
                "NO_FAIL_LINE",
                "SENSITIVE_LINE_OMITTED",
                "NOT_PARSED",
            }:
                raise ValueError(
                    f"Invalid match_failure_status in rules.csv row {row_number}"
                )
            if row.get("match_parse_status") and row["match_parse_status"] not in {
                "OK",
                "PARTIAL",
                "DECODE_ERROR",
                "PARSE_ERROR",
            }:
                raise ValueError(f"Invalid match_parse_status in rules.csv row {row_number}")
            if row.get("match_failure_signature") and not re.fullmatch(
                r"[A-Z][A-Z0-9_]{0,63}", row["match_failure_signature"]
            ):
                raise ValueError(
                    f"Invalid match_failure_signature in rules.csv row {row_number}"
                )
            rules.append(row)
    return sorted(rules, key=lambda rule: int(rule["priority"]))


def apply_reason_rules(
    record: Mapping[str, object], rules: Sequence[Mapping[str, str]]
) -> dict[str, object]:
    classified = dict(record)
    if record.get("failure_status") == "NO_FAIL_LINE":
        classified.update(
            reason_code="NO_FAIL_LINE",
            hint="No relevant failure line was extracted from this source log.",
            matched_rule_priority="",
        )
        return classified

    fields = (
        ("match_identifier_status", "identifier_status", "exact"),
        ("match_failure_status", "failure_status", "exact"),
        ("match_failure_signature", "failure_signature", "exact"),
        ("match_step_name_contains", "failure_step_name", "contains"),
        ("match_parse_status", "parse_status", "exact"),
    )
    for rule in sorted(rules, key=lambda item: int(item["priority"])):
        matched = True
        for condition, field, operation in fields:
            expected = rule.get(condition, "").strip()
            if not expected:
                continue
            actual = str(record.get(field, ""))
            if operation == "contains":
                matched = expected.casefold() in actual.casefold()
            else:
                matched = expected.casefold() == actual.casefold()
            if not matched:
                break
        if matched:
            classified.update(
                reason_code=rule["reason_code"],
                hint=rule.get("hint", ""),
                matched_rule_priority=rule["priority"],
            )
            return classified
    classified.update(
        reason_code="UNMAPPED",
        hint="No configured rule matched; review the extracted observations and edit rules.csv.",
        matched_rule_priority="",
    )
    return classified


def classify_saved_flags(
    flags_path: Path,
    rules_path: Path,
    classified_path: Path,
    identifier_summary_path: Path,
    reason_summary_path: Path,
    *,
    input_dir: Path,
    replace_existing: bool = False,
    batch_size: int = 500,
) -> dict[str, int]:
    """Reapply rules and summarize saved flags without opening source logs."""
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1")
    output_paths = (
        flags_path.resolve(),
        rules_path.resolve(),
        classified_path.resolve(),
        identifier_summary_path.resolve(),
        reason_summary_path.resolve(),
    )
    if len(set(output_paths)) != len(output_paths):
        raise ValueError("Flags, rules, and classification output paths must be distinct.")
    resolved_input = input_dir.resolve()
    for path in output_paths:
        try:
            path.relative_to(resolved_input)
        except ValueError:
            pass
        else:
            raise ValueError(f"Classification files must not be written into input logs: {path}")
    classification_targets = (
        classified_path,
        identifier_summary_path,
        reason_summary_path,
    )
    existing_targets = [path for path in classification_targets if path.exists()]
    if existing_targets and not replace_existing:
        raise FileExistsError(
            "Classification outputs already exist and will not be replaced implicitly. "
            "Set replace_existing=True only when intentionally reapplying rules: "
            + ", ".join(map(str, existing_targets))
        )
    rules = load_rules(rules_path)
    with flags_path.open("r", newline="", encoding="utf-8-sig") as handle:
        if tuple(csv.DictReader(handle).fieldnames or ()) != FLAG_COLUMNS:
            raise ValueError(f"Unexpected flags schema in {flags_path}")

    classified_count = 0
    reason_counts: Counter[str] = Counter()
    with tempfile.TemporaryDirectory(prefix="amayaos-summary-") as temp_dir:
        connection = sqlite3.connect(Path(temp_dir) / "attempts.sqlite")
        connection.execute(
            """
            CREATE TABLE attempts (
                group_key TEXT NOT NULL,
                identifier TEXT NOT NULL,
                group_label TEXT NOT NULL,
                source_filename TEXT NOT NULL,
                source_filepath TEXT NOT NULL,
                attempt_number TEXT NOT NULL,
                filename_timestamp TEXT NOT NULL,
                reason_code TEXT NOT NULL
            )
            """
        )
        connection.execute(
            "CREATE INDEX attempts_group ON attempts(group_key, filename_timestamp, source_filename)"
        )
        classified_path.parent.mkdir(parents=True, exist_ok=True)
        temp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                newline="",
                encoding="utf-8-sig",
                dir=classified_path.parent,
                prefix=f".{classified_path.name}.",
                suffix=".tmp",
                delete=False,
            ) as output:
                temp_path = Path(output.name)
                writer = csv.DictWriter(
                    output, fieldnames=CLASSIFIED_COLUMNS, extrasaction="ignore"
                )
                writer.writeheader()
                with flags_path.open("r", newline="", encoding="utf-8-sig") as source:
                    for row_index, row in enumerate(csv.DictReader(source), start=1):
                        classified = apply_reason_rules(row, rules)
                        writer.writerow(classified)
                        classified_count += 1
                        reason = str(classified["reason_code"])
                        reason_counts[reason] += 1
                        identifier = row.get("identifier", "").strip()
                        status = row.get("identifier_status", "")
                        source_path = row.get("source_filepath", "")
                        if status == "FOUND" and identifier:
                            group_key = f"IDENTIFIER:{identifier}"
                            group_label = "IDENTIFIER"
                        else:
                            label = (
                                "MISSING_IDENTIFIER"
                                if status == "MISSING"
                                else f"{status or 'UNKNOWN'}_IDENTIFIER"
                            )
                            group_key = f"{label}:{source_path}"
                            group_label = f"{label}:{source_path}"
                        connection.execute(
                            "INSERT INTO attempts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            (
                                group_key,
                                identifier,
                                group_label,
                                row.get("source_filename", ""),
                                source_path,
                                row.get("attempt_number", ""),
                                row.get("filename_timestamp", ""),
                                reason,
                            ),
                        )
                        if row_index % batch_size == 0:
                            connection.commit()
                            output.flush()
            os.replace(temp_path, classified_path)
            temp_path = None

            identifier_groups = connection.execute(
                """
                SELECT COUNT(*)
                FROM (SELECT group_key FROM attempts GROUP BY group_key)
                """
            ).fetchone()[0]

            def identifier_rows() -> Iterable[dict[str, object]]:
                attempts = connection.execute(
                    """
                    SELECT attempt.group_key, attempt.identifier, attempt.group_label,
                           counts.attempt_count, attempt.source_filename,
                           attempt.source_filepath, attempt.attempt_number,
                           attempt.filename_timestamp, attempt.reason_code
                    FROM attempts AS attempt
                    JOIN (
                        SELECT group_key, COUNT(*) AS attempt_count
                        FROM attempts
                        GROUP BY group_key
                    ) AS counts ON counts.group_key = attempt.group_key
                    ORDER BY attempt.group_key,
                             CASE WHEN attempt.filename_timestamp = '' THEN 1 ELSE 0 END,
                             attempt.filename_timestamp, attempt.source_filename,
                             attempt.source_filepath
                    """
                )
                for (
                    group_key,
                    identifier,
                    label,
                    attempt_count,
                    filename,
                    source_filepath,
                    attempt,
                    timestamp,
                    reason,
                ) in attempts:
                    yield {
                        "identifier": identifier,
                        "identifier_group": label,
                        "attempt_count": attempt_count,
                        "source_filename": filename,
                        "source_filepath": source_filepath,
                        "attempt_number": attempt,
                        "filename_timestamp": timestamp,
                        "reason_code": reason,
                    }

            _write_csv_atomic(
                identifier_summary_path, IDENTIFIER_SUMMARY_COLUMNS, identifier_rows()
            )
            _write_csv_atomic(
                reason_summary_path,
                REASON_SUMMARY_COLUMNS,
                (
                    {"reason_code": reason, "count": count}
                    for reason, count in sorted(reason_counts.items())
                ),
            )
        finally:
            if temp_path and temp_path.exists():
                temp_path.unlink()
            connection.close()

    return {
        "classified": classified_count,
        "identifier_groups": identifier_groups,
        "reason_groups": len(reason_counts),
    }


def verify_csv(path: Path, expected_columns: Sequence[str]) -> int:
    with path.open("r", newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        actual_columns = tuple(reader.fieldnames or ())
        if actual_columns != tuple(expected_columns):
            raise ValueError(
                f"Unexpected CSV headers in {path}: {actual_columns}; "
                f"expected {tuple(expected_columns)}"
            )
        return sum(1 for _ in reader)
