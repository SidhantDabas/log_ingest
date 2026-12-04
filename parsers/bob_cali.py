import re
from pathlib import Path

from log_ingest.schema import (
    MEASUREMENT_COLUMNS,
    RUN_COLUMNS,
    STEP_EVIDENCE_COLUMNS,
    STEP_COLUMNS,
    TEST_RESULT_COLUMNS,
)
from log_ingest.chinese_to_english import normalize_english_name, translate_to_english


STEP_PATTERN = re.compile(r"^\((\d+)\)<([^>]+)>", re.MULTILINE)
FILENAME_PATTERN = re.compile(
    r"(?P<timestamp>\d{8}_\d{6})_(?P<run_index>\d+)_(?P<serial>[^_]+)_(?P<status>Fail|Pass)",
    re.IGNORECASE,
)
NUMBER_PATTERN = r"[-+]?(?:\d+(?:\.\d*)?|\.\d+)(?:[Ee][-+]?\d+)?"
METRIC_PATTERN = re.compile(
    rf"(?P<name>[^:=：;]{{1,60}}?)\s*[=:：]\s*"
    rf"(?P<value>{NUMBER_PATTERN})\s*(?P<unit>dBm|dB|mA|mV|V|ms|s|%|℃|°C)?",
    re.IGNORECASE,
)
RANGE_PATTERN = re.compile(
    rf"(?P<minimum>{NUMBER_PATTERN})\s*(?:~|～|至|to)\s*"
    rf"(?P<maximum>{NUMBER_PATTERN})\s*(?P<unit>dBm|dB|mA|mV|V|ms|s|%|℃|°C)?",
    re.IGNORECASE,
)
VECTOR_PATTERN = re.compile(
    rf"^\s*(?P<name>[^:=：;]{{1,60}}?)\s*[:：=]\s*"
    rf"(?P<values>{NUMBER_PATTERN}(?:\s*;\s*{NUMBER_PATTERN}){{2,}})\s*;?\s*$"
)
UNIT_BEFORE_RANGE_PATTERN = re.compile(
    r"(?:\(|（)\s*(dBm|dB|mA|mV|V|ms|s|%)\s*(?:\)|）)\s*(?:\(|（)?\s*$",
    re.IGNORECASE,
)
UNIT_IN_LABEL_PATTERN = re.compile(
    r"(?:\(|（)\s*(dBm|dB|mA|mV|V|ms|s|%)\s*(?:\)|）)\s*[:：=]?\s*$",
    re.IGNORECASE,
)
FAILURE_PATTERN = re.compile(r"失败|不合格|fail", re.IGNORECASE)
PASS_PATTERN = re.compile(r"合格(?!范围)|pass", re.IGNORECASE)
DURATION_PATTERN = re.compile(r"耗时[:：]\s*(\d+(?:\.\d+)?)s")
CREDENTIAL_PATTERN = re.compile(
    r"(?im)^(\s*(?:LogPW|password|passwd)\s*[:=]\s*).*$"
)
TIMESTAMPED_DIAGNOSTIC_PATTERN = re.compile(
    r"^\s*(?:(?:\S+@[^ ]+)\s+)?(?:<\d+>\s*)?\[\s*\d+(?:\.\d+)?\]"
)
EMBEDDED_DIAGNOSTIC_PATTERN = re.compile(r"^\s*DSPCore\[Ver:", re.IGNORECASE)


def _is_diagnostic_line(line: str) -> bool:
    return bool(
        TIMESTAMPED_DIAGNOSTIC_PATTERN.match(line)
        or EMBEDDED_DIAGNOSTIC_PATTERN.match(line)
    )


def normalize_name(value: str) -> str:
    return normalize_english_name(value.strip())


def _value(text: str, pattern: str) -> str:
    match = re.search(pattern, text, re.IGNORECASE)
    return match.group(1).strip() if match else ""


def _result_from_text(text: str) -> str:
    if FAILURE_PATTERN.search(text):
        return "fail"
    if PASS_PATTERN.search(text):
        return "pass"
    return "unknown"


def _line_parts(body: str) -> list[tuple[int, str]]:
    return [(line_number, line.strip()) for line_number, line in enumerate(body.splitlines(), start=1) if line.strip()]


def _range_unit(line: str, range_match: re.Match[str]) -> str:
    unit = range_match.group("unit")
    if unit:
        return unit
    prefix = line[: range_match.start()]
    unit_match = UNIT_BEFORE_RANGE_PATTERN.search(prefix)
    return unit_match.group(1) if unit_match else ""


def _range_label(line: str, range_match: re.Match[str]) -> str:
    label = line[: range_match.start()].strip(" ：:（(；;")
    return label or line.strip()


def _units_match(metric: dict[str, object], limit_range: dict[str, object]) -> bool:
    metric_unit = str(metric["unit"]).lower()
    range_unit = str(limit_range["unit"]).lower()
    if metric_unit and metric_unit == range_unit:
        return True
    metric_is_deviation = "偏差" in str(metric["name_raw"]) or "deviation" in str(metric["name"])
    range_is_accuracy = "精度" in str(limit_range["label"]) or "accuracy" in normalize_name(str(limit_range["label"]))
    return metric_is_deviation and range_is_accuracy and {metric_unit, range_unit} <= {"db", "dbm"}


def _metric_unit(line: str, metric: re.Match[str]) -> str:
    unit = metric.group("unit")
    if unit:
        return unit
    label = line[: metric.start("value")]
    unit_match = UNIT_IN_LABEL_PATTERN.search(label)
    return unit_match.group(1) if unit_match else ""


def _redact_evidence(text: str) -> str:
    return CREDENTIAL_PATTERN.sub(r"\1[REDACTED]", text)


def parse_bob_cali(path: Path, text: str, encoding: str) -> dict[str, object]:
    filename_match = FILENAME_PATTERN.search(path.name)
    run_id = (
        f"{filename_match.group('timestamp')}_{filename_match.group('run_index')}_"
        f"{filename_match.group('serial')}"
        if filename_match
        else path.stem
    )
    started_at = ""
    date_match = re.search(r"开始测试[:：]\s*(\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})", text)
    if date_match:
        started_at = date_match.group(1).replace("/", "-").replace(" ", "T")
    elif filename_match:
        timestamp = filename_match.group("timestamp")
        started_at = (
            f"{timestamp[:4]}-{timestamp[4:6]}-{timestamp[6:8]}T"
            f"{timestamp[9:11]}:{timestamp[11:13]}:{timestamp[13:15]}"
        )

    run = {
        "run_id": run_id,
        "category": "bob_cali",
        "product_serial": _value(text, r"(?:SN|SerialNumber)\s*[:：]\s*([A-Za-z0-9-]+)")
        or (filename_match.group("serial") if filename_match else ""),
        "station_id": _value(text, r"当前测试台号[^:：]*[:：]\s*(\d+)"),
        "channel": _value(text, r"当前测试通道[^:：]*[:：]\s*(\d+)"),
        "part_number": _value(text, r"PN\s*[:：]\s*([^\n;]+)"),
        "module_type": _value(text, r"ModuleType\s*[:：]\s*([^\n;]+)"),
        "database_name": _value(text, r"DatabaseName\s*[:：]\s*([^\n;]+)"),
        "started_at": started_at,
        "overall_status": filename_match.group("status").lower() if filename_match else "unknown",
        "status_source": "filename" if filename_match else "unknown",
        "source_file": str(path),
        "source_encoding": encoding,
        "parse_status": "parsed",
    }

    steps: list[dict[str, object]] = []
    step_evidence: list[dict[str, object]] = []
    measurements: list[dict[str, object]] = []
    test_results: list[dict[str, object]] = []
    matches = list(STEP_PATTERN.finditer(text))
    for index, match in enumerate(matches):
        body_start = match.end()
        body_end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        body = text[body_start:body_end]
        lines = _line_parts(body)
        test_lines = [
            line
            for _, line in lines
            if not _is_diagnostic_line(line)
        ]
        failure_lines = [line for line in test_lines if FAILURE_PATTERN.search(line)]
        step_status = _result_from_text("\n".join(test_lines))
        duration_matches = DURATION_PATTERN.findall(body)
        step_index = int(match.group(1))
        test_name_raw = match.group(2).strip()
        normalized_test_name = normalize_name(test_name_raw)
        step_log_evidence = translate_to_english(
            _redact_evidence(f"{match.group(0)}{body}").rstrip()
        )
        step_evidence.append(
            {
                "run_id": run_id,
                "step_index": step_index,
                "test_name": normalized_test_name,
                "log_evidence": step_log_evidence,
            }
        )

        steps.append(
            {
                "run_id": run_id,
                "step_index": step_index,
                "test_name_raw": test_name_raw,
                "test_name_normalized": normalized_test_name,
                "step_status": step_status,
                "failure_reason_raw": " | ".join(failure_lines),
                "failure_reason_normalized": normalize_name(failure_lines[0])
                if failure_lines
                else "",
                "duration_sec": duration_matches[-1] if duration_matches else "",
                "source_file": str(path),
            }
        )

        metric_occurrences: list[dict[str, object]] = []
        for line_number, line in lines:
            if _is_diagnostic_line(line):
                continue
            if RANGE_PATTERN.search(line) or re.search(
                r"耗时|总耗时|时间要求|elapsed\s+time|time\s+consumption|duration",
                line,
                re.IGNORECASE,
            ):
                continue
            vector = VECTOR_PATTERN.match(line)
            if vector:
                test_results.append(
                    {
                        "run_id": run_id,
                        "step_index": step_index,
                        "test_name": normalized_test_name,
                        "subtest_name": normalize_name(vector.group("name")),
                        "minimum": "",
                        "maximum": "",
                        "value": re.sub(r"\s+", "", vector.group("values")),
                        "unit": "",
                        "result": "unknown",
                        "log_evidence": translate_to_english(_redact_evidence(line)),
                    }
                )
                continue
            for metric in METRIC_PATTERN.finditer(line):
                occurrence = {
                    "line_number": line_number,
                    "name_raw": metric.group("name"),
                    "name": normalize_name(metric.group("name")),
                    "value": metric.group("value"),
                    "unit": _metric_unit(line, metric),
                    "line": line,
                }
                measurement = {
                    "run_id": run_id,
                    "step_index": step_index,
                    "measurement_name": occurrence["name"],
                    "measurement_name_raw": occurrence["name_raw"],
                    "value": occurrence["value"],
                    "unit": occurrence["unit"],
                    "lower_limit": "",
                    "upper_limit": "",
                    "measurement_status": step_status,
                    "source_file": str(path),
                }
                occurrence["measurement"] = measurement
                metric_occurrences.append(occurrence)
                measurements.append(measurement)

        range_occurrences: list[dict[str, object]] = []
        for line_number, line in lines:
            if _is_diagnostic_line(line):
                continue
            for limit_range in RANGE_PATTERN.finditer(line):
                range_occurrences.append(
                    {
                        "line_number": line_number,
                        "minimum": limit_range.group("minimum"),
                        "maximum": limit_range.group("maximum"),
                        "unit": _range_unit(line, limit_range),
                        "label": _range_label(line, limit_range),
                        "line": line,
                    }
                )

        linked_ranges: set[int] = set()
        for metric in metric_occurrences:
            compatible_ranges = [
                (range_index, limit_range)
                for range_index, limit_range in enumerate(range_occurrences)
                if limit_range["unit"] and _units_match(metric, limit_range)
            ]
            exact_ranges = [
                item
                for item in compatible_ranges
                if str(metric["name_raw"]) in str(item[1]["line"])
            ]
            if exact_ranges:
                compatible_ranges = exact_ranges
            else:
                is_current_result = (
                    "当前调试结果" in str(metric["name_raw"])
                    or "current_debugging_result" in str(metric["name"])
                )
                current_result_ranges = [
                    item
                    for item in compatible_ranges
                    if is_current_result
                    and ("结果合格" in str(item[1]["line"]) or "result passed" in str(item[1]["line"]).lower())
                ]
                deviation_ranges = [
                    item
                    for item in compatible_ranges
                    if ("偏差" in str(metric["name_raw"]) or "deviation" in str(metric["name"]))
                    and (
                        "精度" in str(item[1]["label"])
                        or "accuracy" in normalize_name(str(item[1]["label"]))
                    )
                ]
                if current_result_ranges:
                    compatible_ranges = current_result_ranges
                elif deviation_ranges:
                    compatible_ranges = deviation_ranges
                elif len(compatible_ranges) == 1:
                    only_range = compatible_ranges[0]
                    same_unit_metrics = [
                        candidate
                        for candidate in metric_occurrences
                        if _units_match(candidate, only_range[1])
                    ]
                    if len(same_unit_metrics) != 1:
                        compatible_ranges = []
                else:
                    compatible_ranges = []

            linked_range = compatible_ranges[0] if compatible_ranges else None
            if linked_range is not None:
                range_index, limit_range = linked_range
                linked_ranges.add(range_index)
                minimum = str(limit_range["minimum"])
                maximum = str(limit_range["maximum"])
                minimum_number = float(minimum)
                maximum_number = float(maximum)
                value = float(metric["value"])
                numeric_result = (
                    "pass" if minimum_number <= value <= maximum_number else "fail"
                )
                result_line_status = _result_from_text(str(limit_range["line"]))
                result = (
                    "fail"
                    if result_line_status == "fail" or numeric_result == "fail"
                    else result_line_status
                    if result_line_status == "pass"
                    else numeric_result
                )
                subtest_name = str(metric["name"])
                unit = str(metric["unit"]) or str(limit_range["unit"])
                measurement = metric["measurement"]
                measurement["lower_limit"] = limit_range["minimum"]
                measurement["upper_limit"] = limit_range["maximum"]
                result_evidence = "\n".join(
                    dict.fromkeys((str(metric["line"]), str(limit_range["line"])))
                )
            else:
                limit_range = None
                minimum = maximum = ""
                subtest_name = str(metric["name"])
                unit = str(metric["unit"])
                result = "unknown"
                result_evidence = str(metric["line"])

            test_results.append(
                {
                    "run_id": run_id,
                    "step_index": step_index,
                    "test_name": normalized_test_name,
                    "subtest_name": subtest_name,
                    "minimum": minimum,
                    "maximum": maximum,
                    "value": metric["value"],
                    "unit": unit,
                    "result": result,
                    "log_evidence": translate_to_english(
                        _redact_evidence(result_evidence)
                    ),
                }
            )

        for range_index, limit_range in enumerate(range_occurrences):
            if range_index in linked_ranges:
                continue
            result = _result_from_text(str(limit_range["line"]))
            test_results.append(
                {
                    "run_id": run_id,
                    "step_index": step_index,
                    "test_name": normalized_test_name,
                    "subtest_name": normalize_name(str(limit_range["label"])),
                    "minimum": limit_range["minimum"],
                    "maximum": limit_range["maximum"],
                    "value": "",
                    "unit": limit_range["unit"],
                    "result": result,
                    "log_evidence": translate_to_english(
                        _redact_evidence(str(limit_range["line"]))
                    ),
                }
            )

    # Keep column definitions imported here so parser/schema drift is caught early.
    assert set(run) == set(RUN_COLUMNS)
    assert all(set(row) == set(STEP_COLUMNS) for row in steps)
    assert all(set(row) == set(STEP_EVIDENCE_COLUMNS) for row in step_evidence)
    assert all(set(row) == set(MEASUREMENT_COLUMNS) for row in measurements)
    assert all(set(row) == set(TEST_RESULT_COLUMNS) for row in test_results)
    return {
        "run": run,
        "steps": steps,
        "step_evidence": step_evidence,
        "measurements": measurements,
        "test_results": test_results,
    }
