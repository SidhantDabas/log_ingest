"""Extraction rules for coupling-family AmayaOS manufacturing logs."""

from __future__ import annotations

import re

from log_ingest.parsers.amayaos_common import parse_amayaos_text


FAMILY = "coupling"
FAILURE_SIGNATURES = (
    ("OUT_OF_RANGE", re.compile(r"\bout\s+(?:of\s+)?range\b", re.IGNORECASE)),
    ("NOT_FOUND", re.compile(r"\bnot\s+found\b", re.IGNORECASE)),
    ("NOT_MATCH", re.compile(r"\bnot\s+match(?:ed)?\b", re.IGNORECASE)),
    ("FAIL_MARKER", re.compile(r"\bfail(?:ed|ure)?\b", re.IGNORECASE)),
)
DEFAULT_RULES = tuple(
    {
        "priority": str(index * 10),
        "match_failure_signature": signature,
        "reason_code": reason,
        "hint": hint,
    }
    for index, (signature, reason, hint) in enumerate(
        (
            ("OUT_OF_RANGE", "VALUE_OUT_OF_RANGE", "A measured value was outside its stated range."),
            ("NOT_FOUND", "EXPECTED_VALUE_NOT_FOUND", "The log recorded an expected value as not found."),
            ("NOT_MATCH", "VALUE_MISMATCH", "The log recorded a value mismatch."),
            ("FAIL_MARKER", "FAILURE_MARKER", "The selected test evidence contains an explicit fail marker."),
        ),
        start=1,
    )
)


def parse_text(
    text: str, source_filename: str, source_filepath: str, encoding: str
) -> dict[str, object]:
    return parse_amayaos_text(
        text,
        source_filename,
        source_filepath,
        FAMILY,
        encoding,
        FAILURE_SIGNATURES,
    )
