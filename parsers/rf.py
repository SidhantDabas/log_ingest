"""Parser helpers for RF manufacturing test logs."""

import re
from datetime import datetime
from pathlib import Path


RF_COLUMNS = (
    "source_filename",
    "source_filepath",
    "model_number",
    "barcode",
    "log_timestamp",
    "log_date",
    "log_time",
    "barcode_retrieved",
    "barcode_get_status",
    "barcode_checked",
    "mes_barcode_check_status",
    "barcode_check_status",
    "barcode_mes_consumption_ms",
    "zjc_tools_dll_version",
    "connect_studio_version",
    "test_command",
    "telnet_initialization_attempts",
    "telnet_initialization_status",
    "telnet_failure_message",
    "test_execution_time_ms",
    "test_result",
    "cpk_status",
    "cpk_execution_time",
    "mes_return_message",
    "mes_transaction_status",
    "barcode_upload_check_status",
    "mes_submission_time_ms",
    "total_test_time_sec",
    "final_test_result",
    "failure_reason",
    "failure_stage",
    "all_failure_messages",
    "missing_critical_fields",
    "validation_warnings",
    "parse_status",
)

ERROR_COLUMNS = ("source_filename", "source_filepath", "error")
VALIDATION_COLUMNS = ("source_filename", "source_filepath", "warning")

FILENAME_PATTERN = re.compile(
    r"^(?P<model>.+)_(?P<barcode>[A-Za-z0-9-]+)_(?P<timestamp>\d{14})$"
)
NUMBER = r"\d+(?:\.\d+)?"


def _search(pattern: str, text: str, flags: int = re.IGNORECASE) -> re.Match[str] | None:
    return re.search(pattern, text, flags)


def _capture(pattern: str, text: str, group: int | str = 1, flags: int = re.IGNORECASE) -> str | None:
    match = _search(pattern, text, flags)
    return match.group(group).strip() if match else None


def read_log_file(path: Path, encodings: tuple[str, ...] = ("utf-8-sig", "utf-8", "gb18030", "cp1252")) -> tuple[str, str]:
    """Read a log using strict decoding and return its text and chosen encoding."""
    raw = path.read_bytes()
    errors: list[str] = []
    for encoding in encodings:
        try:
            return raw.decode(encoding), encoding
        except UnicodeDecodeError as error:
            errors.append(f"{encoding}: {error}")
    raise UnicodeError(
        f"Unable to decode {path} using configured encodings ({'; '.join(errors)})"
    )


def extract_filename_metadata(path: Path) -> dict[str, object]:
    stem = path.stem
    match = FILENAME_PATTERN.fullmatch(stem)
    model_number = match.group("model") if match else None
    barcode = match.group("barcode") if match else None
    timestamp = match.group("timestamp") if match else None
    log_date = None
    log_time = None
    timestamp_iso = None

    if timestamp:
        try:
            parsed_timestamp = datetime.strptime(timestamp, "%Y%m%d%H%M%S")
        except ValueError:
            timestamp = None
            timestamp_warning = "Filename timestamp is 14 digits but is not a valid date/time."
        else:
            timestamp_iso = parsed_timestamp.isoformat(sep=" ")
            log_date = parsed_timestamp.date().isoformat()
            log_time = parsed_timestamp.time().isoformat()
            timestamp_warning = None
    else:
        timestamp_warning = "Filename does not match model_barcode_YYYYMMDDHHMMSS."

    return {
        "source_filename": path.name,
        "source_filepath": str(path),
        "model_number": model_number,
        "barcode": barcode,
        "log_timestamp": timestamp_iso,
        "log_date": log_date,
        "log_time": log_time,
        "_filename_timestamp_raw": timestamp,
        "_filename_warning": timestamp_warning,
    }


def extract_barcode_information(text: str) -> dict[str, object]:
    barcode_retrieved = _capture(
        r"(?im)^\s*BarCode\s*[=:?]\s*([A-Za-z0-9-]+)", text
    )
    mes_check = _search(
        r"(?im)^.*?([A-Za-z0-9-]+)\s+Mes\s+check\s+sn\s*:\s*"
        r"([A-Za-z0-9-]+)\s*,\s*(PASS|FAIL)\b.*$",
        text,
    )
    barcode_checked = mes_check.group(2).strip() if mes_check else None
    mes_barcode_status = mes_check.group(3).upper() if mes_check else "UNKNOWN"

    if _search(r"(?im)^\s*Get\s+BarCode\s+Success\s*!?", text):
        get_status = "SUCCESS"
    elif _search(r"(?im)^\s*Get\s+BarCode\s+Fail\b|Get\s+BarCode\s+Failed\b", text):
        get_status = "FAIL"
    else:
        get_status = "UNKNOWN"

    barcode_check_status = _checkpoint_status(
        text, "Check barcode", "Check OK!", "Check fail"
    )
    barcode_upload_status = _checkpoint_status(
        text, "BarCode Upload Test Results", "BarCode Check OK!", "BarCode Check Fail"
    )
    consumption = _capture(
        r"CheckMES\s+Consumption\s+Time\s*[?:=]?\s*"
        + f"({NUMBER})\\s*ms",
        text,
    )
    return {
        "barcode_retrieved": barcode_retrieved,
        "barcode_get_status": get_status,
        "barcode_checked": barcode_checked,
        "mes_barcode_check_status": mes_barcode_status,
        "barcode_check_status": barcode_check_status,
        "barcode_mes_consumption_ms": float(consumption) if consumption else None,
        "barcode_upload_check_status": barcode_upload_status,
    }


def _checkpoint_status(
    text: str, heading: str, success_pattern: str, failure_pattern: str
) -> str:
    heading_match = _search(re.escape(heading), text)
    if not heading_match:
        return "UNKNOWN"
    section = text[heading_match.end():]
    next_section = re.search(
        r"(?im)^\s*(?:GetBarCode\s+DataList|User\s+Cur\s+DLL\s+Version|"
        r"\[START\]|BarCode\s+Upload\s+Test\s+Results)\s*$",
        section,
    )
    if next_section:
        section = section[: next_section.start()]
    if _search(success_pattern, section):
        return "OK"
    if _search(failure_pattern, section):
        return "FAIL"
    return "UNKNOWN"


def extract_software_versions(text: str) -> dict[str, object]:
    return {
        "zjc_tools_dll_version": _capture(
            r"FileName\s*\?\s*ZJCTools\.dll\s*\?\s*Version\s*\?\s*"
            r"([A-Za-z0-9._-]+)",
            text,
        ),
        "connect_studio_version": _capture(
            r"FileName\s*\?\s*(?:Comnect|Connect)Studio\.exe\s*\?\s*"
            r"Version\s*\?\s*([A-Za-z0-9._-]+)",
            text,
        ),
    }


def extract_manufacturing_test(text: str) -> dict[str, object]:
    command = _capture(
        r"(?im)^\s*\d+\s*[?：:]\s*(FUN_SEND_CMD\b[^\r\n]*)", text
    )
    telnet_failures = re.findall(r"(?im)^\s*(Init\s+myTelnet\s+fail[^\r\n]*)", text)
    if telnet_failures:
        telnet_status = "FAIL"
    elif _search(r"(?im)Init\s+myTelnet\s+(?:success|succeed|ok)\b", text):
        telnet_status = "SUCCESS"
    else:
        telnet_status = "UNKNOWN"

    test_time = _capture(
        r"Test\s+use\s+times\s*[?:=]\s*(" + NUMBER + r")\s*ms", text
    )
    if test_time is None:
        test_time = _capture(
            r"Test\s+use\s+time\s*[?:=]\s*(" + NUMBER + r")\s*ms", text
        )
    test_result = _bracketed_status(r"Test\s+result", text)

    cpk_text = _capture(r"(?im)^\s*CPK\s+STATUS\s*:\s*(True|False)\b", text)
    cpk_status = cpk_text.upper() if cpk_text else "UNKNOWN"
    cpk_execution_time = _capture(
        r"(?im)^\s*CPK\b[^\r\n]*?(\d{2}:\d{2}:\d{2}\.\d+)", text
    )

    test_section_match = _search(r"\[START\][\s\S]*?(?=\[THE\s+END\])", text)
    test_section = test_section_match.group(0) if test_section_match else ""
    all_failures = list(
        dict.fromkeys(
            line.strip()
            for line in test_section.splitlines()
            if re.search(r"\b(?:fail(?:ed|ure)?|error)\b", line, re.IGNORECASE)
        )
    )

    return {
        "test_command": command,
        "telnet_initialization_attempts": len(telnet_failures),
        "telnet_initialization_status": telnet_status,
        "telnet_failure_message": telnet_failures[-1] if telnet_failures else None,
        "test_execution_time_ms": float(test_time) if test_time else None,
        "test_result": test_result,
        "cpk_status": cpk_status,
        "cpk_execution_time": cpk_execution_time,
        "_test_section": test_section,
        "_manufacturing_failure_messages": all_failures,
    }


def _bracketed_status(label: str, text: str) -> str:
    value = _capture(
        rf"(?im)^\s*{label}\s*:\s*\[\s*(PASS|FAIL)\s*\]", text
    )
    return value.upper() if value else "UNKNOWN"


def extract_mes_information(text: str) -> dict[str, object]:
    mes_line = _capture(r"(?im)^\s*MES\s+Return\s*:\s*([^\r\n]+)", text)
    return_message = None
    transaction_status = None
    if mes_line:
        state = _search(r",\s*State\s*:\s*([^,]+)", mes_line)
        if state:
            transaction_status = state.group(1).strip()
            return_message = mes_line[: state.start()].strip()
        else:
            return_message = mes_line.strip()

    submit_time = _capture(
        r"SubmitMES\s+Consumption\s+Time\s*[?:=]\s*("
        + NUMBER
        + r")\s*ms",
        text,
    )
    return {
        "mes_return_message": return_message,
        "mes_transaction_status": transaction_status,
        "mes_submission_time_ms": float(submit_time) if submit_time else None,
    }


def extract_final_result(text: str) -> dict[str, object]:
    final_result = _bracketed_status(r"Test\s+final\s+result", text)
    total_time = _capture(
        r"(?im)^\s*Test\s+use\s+time\s*:\s*("
        + NUMBER
        + r")\s*sec(?:ond)?s?\s*\.?",
        text,
    )
    return {
        "total_test_time_sec": float(total_time) if total_time else None,
        "final_test_result": final_result,
    }


def validate_record(record: dict[str, object]) -> list[str]:
    warnings: list[str] = []
    filename_barcode = record.get("barcode")
    for field in ("barcode_retrieved", "barcode_checked"):
        observed = record.get(field)
        if filename_barcode and observed and filename_barcode != observed:
            warnings.append(
                f"Filename barcode differs from {field}: "
                f"{filename_barcode!r} vs {observed!r}."
            )

    if record.get("_filename_warning"):
        warnings.append(str(record["_filename_warning"]))
    test_result = record.get("test_result")
    final_result = record.get("final_test_result")
    if test_result in {"PASS", "FAIL"} and final_result in {"PASS", "FAIL"}:
        if test_result != final_result:
            warnings.append(
                f"Manufacturing test result ({test_result}) differs from "
                f"final result ({final_result})."
            )

    mes_message = str(record.get("mes_return_message") or "")
    mes_state = str(record.get("mes_transaction_status") or "")
    message_indicates_fail = bool(re.search(r"\bfail(?:ed|ure)?\b", mes_message, re.I))
    state_indicates_fail = bool(re.search(r"\bfail(?:ed|ure)?\b", mes_state, re.I))
    if mes_message and mes_state and message_indicates_fail != state_indicates_fail:
        warnings.append(
            "MES return disposition and transaction status differ; these are "
            "retained as separate fields and are not used to infer manufacturing outcome."
        )

    critical_fields = (
        "barcode",
        "barcode_retrieved",
        "test_command",
        "test_result",
        "final_test_result",
    )
    missing = [
        field
        for field in critical_fields
        if not record.get(field) or record.get(field) == "UNKNOWN"
    ]
    if missing:
        warnings.append("Missing critical fields: " + ", ".join(missing) + ".")
    if record.get("test_result") == "UNKNOWN":
        warnings.append("Manufacturing test result marker was not found.")
    if record.get("final_test_result") == "UNKNOWN":
        warnings.append("Final test result marker was not found.")
    if record.get("mes_return_message") and record.get("mes_transaction_status") is None:
        warnings.append("MES Return line did not contain a State field.")
    if not _search(r"\[START\]", str(record.get("_raw_log_text", ""))):
        warnings.append("Manufacturing test section marker [START] was not found.")
    return warnings


def parse_log(path: Path, text: str) -> dict[str, object]:
    record: dict[str, object] = extract_filename_metadata(path)
    record.update(extract_barcode_information(text))
    record.update(extract_software_versions(text))
    manufacturing = extract_manufacturing_test(text)
    test_section = str(manufacturing.pop("_test_section"))
    manufacturing_failures = manufacturing.pop("_manufacturing_failure_messages")
    record.update(manufacturing)
    record.update(extract_mes_information(text))
    record.update(extract_final_result(text))
    record["_raw_log_text"] = text

    test_result = record["test_result"]
    telnet_message = record["telnet_failure_message"]
    if test_result == "FAIL":
        record["failure_stage"] = (
            "telnet_initialization" if telnet_message else "manufacturing_test"
        )
        record["failure_reason"] = (
            telnet_message
            or (manufacturing_failures[0] if manufacturing_failures else "Manufacturing test reported FAIL.")
        )
    elif record["final_test_result"] == "FAIL":
        record["failure_stage"] = "final_test"
        record["failure_reason"] = "Final test result reported FAIL."
    elif record["barcode_get_status"] == "FAIL":
        record["failure_stage"] = "barcode_retrieval"
        record["failure_reason"] = "Barcode retrieval reported failure."
    elif record["barcode_check_status"] == "FAIL":
        record["failure_stage"] = "barcode_check"
        record["failure_reason"] = "Barcode check reported failure."
    elif record["barcode_upload_check_status"] == "FAIL":
        record["failure_stage"] = "barcode_upload_check"
        record["failure_reason"] = "Barcode upload check reported failure."
    else:
        record["failure_stage"] = None
        record["failure_reason"] = None

    record["all_failure_messages"] = " | ".join(manufacturing_failures) or None
    warnings = validate_record(record)
    record["validation_warnings"] = " | ".join(warnings) or None
    record["missing_critical_fields"] = _missing_critical_fields(record)
    record["parse_status"] = "parsed"
    record.pop("_raw_log_text")
    return {column: record.get(column) for column in RF_COLUMNS}


def _missing_critical_fields(record: dict[str, object]) -> str | None:
    fields = ("barcode", "barcode_retrieved", "test_command", "test_result", "final_test_result")
    missing = [
        field
        for field in fields
        if not record.get(field) or record.get(field) == "UNKNOWN"
    ]
    return ";".join(missing) if missing else None


def validation_warnings(record: dict[str, object]) -> list[str]:
    return validate_record(record)
