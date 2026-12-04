# Machine Log Ingestion

Python application that reads manufacturing test logs without changing the source files, validates parsed results, and writes one JSON result per log. The current supported formats are BOB Calibration Test 1 (machine 122) and Coupling & Check Test 1 (machine 125).

## Run

From the repository root, with Python 3.11 or newer:

```powershell
python -m log_ingest --config config/machine_log_parser.toml
```

Select a parser with `--machine bob_cali` or `--machine coupling`. Use `--force` only when intentionally reprocessing files that are already current. Input locations, output location, settle time, worker settings, and machine metadata are configured in `config/machine_log_parser.toml`. Review that file before running on a new host; its current paths are local examples.

## Processing flow

1. **Configuration (`core/config.py`)** loads TOML, resolves configured paths, and checks machine IDs and parser keys for duplicates.
2. **Discovery (`core/discovery.py`)** scans configured input folders and selects eligible log files. It does not move, rename, or delete inputs.
3. **State (`core/state.py`)** stores a fingerprint and processing status in SQLite, allowing unchanged files already parsed with the current parser version to be skipped on later runs.
4. **Worker (`core/worker.py`)** checks file stability, reads bytes, decodes and cleans text, then calls the parser registered for that machine. A per-file problem is returned as a structured error so it does not stop other files.
5. **Parser registry (`core/parsers/registry.py`)** maps a config parser key to its format-specific parser. `bob_cali.py` and `coupling.py` extract machine-specific evidence into a neutral record.
6. **Validation (`core/validation.py`)** checks required record fields and values before output is written.
7. **Writer (`core/writer.py`)** maps the validated record to the MES-shaped JSON and writes it atomically under the configured output root.
8. **Runner (`core/runner.py`)** coordinates discovery, process workers, state updates, error reporting, progress, and the final summary. It is also the current command-line entry point.

`core/common.py` contains shared decoding, normalization, redaction, and parse-error helpers. Parser modules should contain format-specific logic only; the runner and writer should remain machine-neutral.

## Runtime files

- Source logs remain in scheduler-owned input folders and are read-only to this application.
- JSON outputs are written below `output_root`, grouped by machine and date.
- SQLite state, rotating diagnostics, and `errors.jsonl` are written below `state_dir`.
- Runtime data belongs outside version control. The repository `.gitignore` excludes `data/`, databases, and JSONL runtime reports.

Do not delete or separate SQLite `-wal`/`-shm` files while the database is open. Back up the state database using a SQLite-aware backup or while the application is stopped.

## Package map and planned extension points

```text
log_ingest/
  core/runner.py          CLI orchestration and process coordination
  core/config.py          TOML loading and path resolution
  core/discovery.py       input enumeration and eligibility
  core/state.py           resumable SQLite state and error reporting
  core/worker.py          isolated one-file processing
  core/common.py          shared decoding, redaction, parse errors
  core/validation.py      neutral-record validation and output mapping
  core/writer.py          atomic JSON output
  core/parsers/           one implementation per supported log format
  api/                    future optional HTTP API; not required for CLI use
  delivery/               future MES POST queue and retry implementation
  models/                 future shared typed domain models
tests/
  unit/                   parser, validation, config, and state tests
  integration/            runner and output workflow tests
  fixtures/               sanitized, approved sample logs only
config/
  machine_log_parser.toml machine and runtime configuration
```

The `api`, `delivery`, and future parser files are placeholders. They are not active features. MES delivery should be a separate durable step: parse and save locally first, then queue and POST each validated JSON with retry and idempotency handling agreed with the MES team.

## Adding a machine parser

Add a parser module under `core/parsers/`, register its parser key in `registry.py`, and add a machine entry to the TOML config. The parser receives cleaned text, source path, and machine configuration, and returns the neutral record or a structured parse issue. Add sanitized golden fixtures and tests before enabling that machine for bulk processing. Do not add credentials or unredacted production logs to fixtures.

## Tests and dependencies

The current ingestion pipeline uses the Python standard library. Once test dependencies are declared in a dedicated project manifest, run the documented test command from the repository root. Tests and fixtures should live under `tests/`; the existing JSON-ingestion test module is retained while the package is organized.

## Scope

This repository is intended to contain the log-ingestion application, its configuration template, documentation, and sanitized tests. Production logs, generated JSON, SQLite state, MES credentials, unrelated notebooks, and unrelated production-analysis code are excluded.
