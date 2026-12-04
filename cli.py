import argparse
import csv
import sys
from contextlib import ExitStack
from pathlib import Path

from log_ingest.parsers.registry import PARSER_REGISTRY
from log_ingest.schema import (
    ERROR_COLUMNS,
    MEASUREMENT_COLUMNS,
    RUN_COLUMNS,
    STEP_EVIDENCE_COLUMNS,
    STEP_COLUMNS,
    TEST_RESULT_COLUMNS,
)
from log_ingest.text import clean_text, decode_log

def build_argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Clean and structure machine test logs into CSV files."
    )
    parser.add_argument(
        "--family",
        choices=tuple(PARSER_REGISTRY),
        default="bob_cali",
        help="Log-family parser to use (more families can be registered later).",
    )
    parser.add_argument(
        "--input",
        type=Path,
        required=True,
        help="A log file or directory containing log files.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="Directory where the structured CSV files will be written.",
    )
    return parser


def main() -> None:
    args = build_argument_parser().parse_args()
    if not args.input.exists():
        raise FileNotFoundError(f"Input path does not exist: {args.input}")

    files = [args.input] if args.input.is_file() else sorted(args.input.rglob("*.log"))
    if not files:
        raise FileNotFoundError(f"No .log files found under: {args.input}")

    args.output.mkdir(parents=True, exist_ok=True)
    table_specs = {
        f"{args.family}_runs.csv": RUN_COLUMNS,
        f"{args.family}_steps.csv": STEP_COLUMNS,
        f"{args.family}_step_evidence.csv": STEP_EVIDENCE_COLUMNS,
        f"{args.family}_measurements.csv": MEASUREMENT_COLUMNS,
        f"{args.family}_test_results.csv": TEST_RESULT_COLUMNS,
        "parse_errors.csv": ERROR_COLUMNS,
    }
    counts = {filename: 0 for filename in table_specs}
    parsed_count = 0
    with ExitStack() as stack:
        handles = {
            filename: stack.enter_context(
                (args.output / filename).open("w", encoding="utf-8-sig", newline="")
            )
            for filename in table_specs
        }
        writers = {
            filename: csv.DictWriter(
                handles[filename], fieldnames=columns, extrasaction="ignore"
            )
            for filename, columns in table_specs.items()
        }
        for filename, writer in writers.items():
            writer.writeheader()
            handles[filename].flush()

        for number, path in enumerate(files, start=1):
            try:
                raw_text, encoding = decode_log(path)
                parsed = PARSER_REGISTRY[args.family](
                    path, clean_text(raw_text), encoding
                )
            except UnicodeError as error:
                writers["parse_errors.csv"].writerow(
                    {"source_file": str(path), "error": str(error)}
                )
                counts["parse_errors.csv"] += 1
            else:
                parsed_count += 1
                for key, suffix in (
                    ("run", "runs"),
                    ("steps", "steps"),
                    ("step_evidence", "step_evidence"),
                    ("measurements", "measurements"),
                    ("test_results", "test_results"),
                ):
                    rows = parsed[key] if key != "run" else [parsed[key]]
                    filename = f"{args.family}_{suffix}.csv"
                    writers[filename].writerows(rows)
                    counts[filename] += len(rows)

            if number % 250 == 0:
                for handle in handles.values():
                    handle.flush()
                print(f"Processed {number:,} / {len(files):,} logs")

        for handle in handles.values():
            handle.flush()

    error_count = counts["parse_errors.csv"]
    print(
        f"Processed {len(files)} log(s): {parsed_count} parsed, "
        f"{counts[f'{args.family}_test_results.csv']} test-result row(s), "
        f"{error_count} decode error(s)."
    )
    if error_count:
        print(f"Review decode failures in: {args.output / 'parse_errors.csv'}", file=sys.stderr)
