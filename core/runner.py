"""Bulk per-log JSON parser for BOB Calibration and Coupling test logs."""

from __future__ import annotations

import argparse
import ctypes
import json
import logging
import logging.handlers
import multiprocessing
import os
import signal
import sqlite3
import sys
import time
from collections import Counter, deque
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from log_ingest.core.common import redact
from log_ingest.core.config import load_config
from log_ingest.core.discovery import Candidate, round_robin_scans
from log_ingest.core.state import StateStore, append_error
from log_ingest.core.worker import parse_one
from log_ingest.core.writer import write_record


def argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Parse BOB and Coupling test logs into one JSON file per log.")
    parser.add_argument("--config", type=Path, default=Path("config/machine_log_parser.toml"))
    parser.add_argument("--machine", choices=("bob_cali", "coupling"), action="append")
    parser.add_argument("--workers", type=int)
    parser.add_argument("--force", action="store_true", help="Reparse files already present in state.")
    parser.add_argument("--max-runtime", type=float, help="Stop discovery after this many seconds; finish active files.")
    parser.add_argument("--file-timeout", type=float, help="Per-file worker timeout in seconds.")
    return parser


def setup_logging(state_dir: Path) -> logging.Logger:
    state_dir.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("machine_log_json")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    file_handler = logging.handlers.RotatingFileHandler(
        state_dir / "runner.log", maxBytes=5_000_000, backupCount=5, encoding="utf-8"
    )
    file_handler.setFormatter(formatter)
    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    logger.addHandler(stream_handler)
    return logger


class RunLock:
    def __init__(self, path: Path):
        self.path = path
        self.fd: int | None = None

    def __enter__(self) -> "RunLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"pid": os.getpid(), "started_at": datetime.now(timezone.utc).isoformat()})
        try:
            self.fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            if _lock_is_stale(self.path):
                try:
                    self.path.unlink()
                    self.fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
                except (OSError, FileExistsError) as error:
                    raise RuntimeError("Another parser run holds the lock.") from error
            else:
                raise RuntimeError("Another parser run holds the lock.")
        os.write(self.fd, payload.encode("utf-8"))
        os.close(self.fd)
        self.fd = None
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            pass


def _lock_is_stale(path: Path) -> bool:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        pid = int(payload["pid"])
        return not _pid_is_running(pid)
    except (OSError, ValueError, KeyError, json.JSONDecodeError):
        try:
            return time.time() - path.stat().st_mtime > 3600
        except OSError:
            return False


def _pid_is_running(pid: int) -> bool:
    if os.name == "nt":
        from ctypes import wintypes
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        open_process = kernel32.OpenProcess
        open_process.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        open_process.restype = wintypes.HANDLE
        handle = open_process(0x00100000 | 0x1000, False, pid)  # SYNCHRONIZE | QUERY_LIMITED_INFORMATION
        if not handle:
            return ctypes.get_last_error() != 87  # ERROR_INVALID_PARAMETER means PID is absent.
        try:
            wait_for = kernel32.WaitForSingleObject
            wait_for.argtypes = (wintypes.HANDLE, wintypes.DWORD)
            wait_for.restype = wintypes.DWORD
            return wait_for(handle, 0) == 0x00000102  # WAIT_TIMEOUT means still running.
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _terminate_pool(pool: ProcessPoolExecutor) -> None:
    processes = list(getattr(pool, "_processes", {}).values())
    pool.shutdown(wait=False, cancel_futures=True)
    for process in processes:
        try:
            process.terminate()
        except (OSError, AttributeError):
            pass
    for process in processes:
        try:
            process.join(timeout=1)
            if process.is_alive():
                process.kill()
        except (OSError, AttributeError):
            pass


def _output_fingerprint(candidate: Candidate, result: dict[str, Any]) -> tuple[int, int]:
    return int(result.get("size", candidate.size)), int(result.get("mtime_ns", candidate.mtime_ns))


def run(args: argparse.Namespace) -> int:
    app, all_machines = load_config(args.config)
    selected = set(args.machine or [])
    machines = [machine for machine in all_machines if not selected or machine["parser_key"] in selected]
    if selected - {machine["parser_key"] for machine in machines}:
        raise ValueError("Requested parser key is not present in config.")
    workers = max(1, int(args.workers or app.get("workers", 4)))
    timeout = float(args.file_timeout or app.get("file_timeout_seconds", 180))
    state_dir = Path(app["state_dir"])
    logger = setup_logging(state_dir)
    lock = state_dir / "run.lock"
    db = StateStore(state_dir / "state.sqlite3", int(app.get("commit_batch_size", 100)))
    errors_path = state_dir / "errors.jsonl"
    started = time.monotonic()
    counts: Counter[str] = Counter()
    error_reasons: Counter[str] = Counter()
    machine_statuses: Counter[str] = Counter()
    reported_error_codes: set[str] = set()
    slow: list[tuple[float, str]] = []
    progress_every = int(app.get("progress_every", 250))
    retry_limit = int(app.get("retry_count", 2))
    retry_backoff = float(app.get("retry_backoff_seconds", 1.0))
    settle_check = float(app.get("settle_check_seconds", 0.25))
    max_runtime = float(args.max_runtime) if args.max_runtime else None
    max_tasks = int(app.get("max_tasks_per_worker", 250))
    max_inflight = max(workers, workers * 2)
    attempts: dict[str, int] = {}
    retry_queue: deque[tuple[Candidate, float]] = deque()
    discoveries = iter(round_robin_scans(machines, float(app.get("settle_seconds", 30))))
    discovery_done = False
    seen = 0
    pending: dict[Any, tuple[Candidate, float]] = {}
    context = multiprocessing.get_context("spawn")
    pool = ProcessPoolExecutor(max_workers=workers, mp_context=context, max_tasks_per_child=max_tasks)
    interrupted = False

    def record_error(candidate: Candidate, status: str, code: str, reason: str, retry: int, line_number: int | None = None) -> None:
        error = {
            "path": candidate.path,
            "machine_id": candidate.machine["machine_id"],
            "status": status,
            "error_code": code,
            "reason": redact(reason),
            "line_number": line_number,
            "retry_count": retry,
            "occurred_at": datetime.now(timezone.utc).isoformat(),
        }
        try:
            append_error(errors_path, error)
        except OSError as write_error:
            logger.error("Could not append errors JSONL (%s).", type(write_error).__name__)
        error_reasons[code] += 1
        machine_statuses[f"{candidate.machine['parser_key']}:{status}"] += 1
        db.record(
            path=os.path.normcase(os.path.abspath(candidate.path)), size=candidate.size,
            mtime_ns=candidate.mtime_ns, parser_version=candidate.machine["parser_version"],
            status=status, error_code=code, error_reason=redact(reason),
            line_number=line_number, retry_count=retry,
        )
        if code not in reported_error_codes:
            logger.warning("%s (further files recorded in errors.jsonl)", redact(reason))
            reported_error_codes.add(code)

    def process_result(candidate: Candidate, result: dict[str, Any], retry: int) -> None:
        nonlocal seen
        duration = float(result.get("duration", 0.0))
        slow.append((duration, candidate.path))
        slow.sort(reverse=True)
        del slow[10:]
        if result["status"] == "failed" and result.get("error_code") in {
            "transient_io", "source_changed", "file_unsettled", "worker_timeout", "worker_crash", "parser_exception"
        } and retry < retry_limit:
            retry_queue.append((candidate, time.monotonic() + retry_backoff * (2 ** retry)))
            counts["retry_scheduled"] += 1
            return
        counts[result["status"]] += 1
        if result["status"] == "parsed":
            machine_statuses[f"{candidate.machine['parser_key']}:parsed"] += 1
            size, mtime_ns = _output_fingerprint(candidate, result)
            try:
                current = os.stat(candidate.path)
            except OSError:
                counts["parsed"] -= 1
                counts["failed"] += 1
                machine_statuses[f"{candidate.machine['parser_key']}:parsed"] -= 1
                record_error(candidate, "failed", "source_changed", "Source disappeared before export.", retry)
                return
            if (current.st_size, current.st_mtime_ns) != (size, mtime_ns):
                counts["parsed"] -= 1
                counts["failed"] += 1
                machine_statuses[f"{candidate.machine['parser_key']}:parsed"] -= 1
                record_error(candidate, "failed", "source_changed", "Source changed before export.", retry)
                return
            source = {
                "path": os.path.abspath(candidate.path),
                "size": size,
                "mtime_ns": mtime_ns,
                "mtime": result["mtime"],
                "encoding": result["encoding"],
            }
            try:
                previous = db.lookup(os.path.normcase(source["path"]), size, mtime_ns, candidate.machine["parser_version"])
                prior_output = previous.get("output_path") if previous else None
                parsed_at = datetime.now().astimezone().isoformat()
                output_path, written, collision_warnings = write_record(
                    result["record"], source, candidate.machine, app, parsed_at,
                    prior_output=prior_output,
                )
                db.record(
                    path=os.path.normcase(source["path"]), size=size, mtime_ns=mtime_ns,
                    parser_version=candidate.machine["parser_version"], status="parsed",
                    record_id=result["record"]["record_id"], output_path=output_path,
                    parsed_at=parsed_at, retry_count=retry,
                )
                counts["written" if written else "identical_output"] += 1
                for warning in collision_warnings:
                    logger.warning("%s %s", warning, Path(output_path).name)
            except Exception as error:
                counts["parsed"] -= 1
                counts["failed"] += 1
                machine_statuses[f"{candidate.machine['parser_key']}:parsed"] -= 1
                record_error(candidate, "failed", "export_error", f"Output validation/write failed ({type(error).__name__}).", retry)
        else:
            record_error(
                candidate, result["status"], result.get("error_code", "unknown"),
                result.get("error_reason", "Unknown parser error."), retry, result.get("line_number"),
            )
        seen += 1
        if seen % progress_every == 0:
            db.flush()
            elapsed = max(time.monotonic() - started, 0.001)
            logger.info("Progress: %s completed; %.1f files/sec", f"{seen:,}", seen / elapsed)

    try:
        with RunLock(lock):
            logger.info("Run started: machines=%s workers=%d", ",".join(m["parser_key"] for m in machines), workers)
            while pending or retry_queue or not discovery_done:
                if max_runtime is not None and time.monotonic() - started >= max_runtime:
                    discovery_done = True
                    logger.warning("Max runtime reached; finishing in-flight files.")

                while len(pending) < max_inflight:
                    if retry_queue and retry_queue[0][1] <= time.monotonic():
                        candidate, _ready = retry_queue.popleft()
                        retry = attempts.get(candidate.path, 0) + 1
                        attempts[candidate.path] = retry
                    elif retry_queue and not retry_queue[0][1] <= time.monotonic():
                        break
                    else:
                        if discovery_done:
                            break
                        try:
                            candidate = next(discoveries)
                        except StopIteration:
                            discovery_done = True
                            break
                        counts["files_seen"] += 1
                        seen_state = db.lookup(
                            os.path.normcase(os.path.abspath(candidate.path)), candidate.size,
                            candidate.mtime_ns, candidate.machine["parser_version"],
                        )
                        if not args.force and db.should_skip(seen_state):
                            counts["already_processed"] += 1
                            continue
                        if candidate.skip_reason:
                            counts["skipped"] += 1
                            record_error(candidate, "skipped", candidate.skip_reason,
                                         "File is newer than the configured settle interval.", 0)
                            seen += 1
                            continue
                        retry = attempts.get(candidate.path, 0)
                    future = pool.submit(parse_one, candidate.path, candidate.machine, settle_check)
                    pending[future] = (candidate, time.monotonic())

                if not pending:
                    if retry_queue:
                        time.sleep(min(0.25, max(0.0, retry_queue[0][1] - time.monotonic())))
                        continue
                    break

                done, _ = wait(tuple(pending), timeout=0.5, return_when=FIRST_COMPLETED)
                for future in done:
                    candidate, submitted = pending.pop(future)
                    try:
                        result = future.result()
                    except Exception as error:
                        result = {
                            "status": "failed", "error_code": "worker_crash",
                            "error_reason": f"Worker failed ({type(error).__name__}).",
                            "path": candidate.path, "duration": time.monotonic() - submitted,
                        }
                    process_result(candidate, result, attempts.get(candidate.path, 0))

                expired = [(future, value) for future, value in pending.items() if time.monotonic() - value[1] > timeout]
                if expired:
                    logger.error("Worker timeout detected; restarting the process pool.")
                    old = list(pending.items())
                    _terminate_pool(pool)
                    for future, (candidate, _submitted) in old:
                        pending.pop(future, None)
                        retry = attempts.get(candidate.path, 0)
                        result = {
                            "status": "failed", "error_code": "worker_timeout" if any(future is f for f, _ in expired) else "worker_crash",
                            "error_reason": "Worker exceeded per-file timeout; work will resume from state.",
                            "path": candidate.path,
                        }
                        process_result(candidate, result, retry)
                    pool = ProcessPoolExecutor(max_workers=workers, mp_context=context, max_tasks_per_child=max_tasks)

            logger.info("Run completed.")
    except KeyboardInterrupt:
        interrupted = True
        logger.warning("Ctrl-C received; stopping discovery and preserving committed state.")
    except RuntimeError as error:
        logger.error("%s", redact(str(error)))
        return 3
    finally:
        if interrupted:
            _terminate_pool(pool)
        else:
            pool.shutdown(wait=True, cancel_futures=True)
        db.close()

    elapsed = max(time.monotonic() - started, 0.001)
    logger.info(
        "Summary: seen=%d already_processed=%d parsed=%d written=%d identical=%d quarantined=%d failed=%d duration=%.1fs rate=%.2f files/sec",
        counts["files_seen"], counts["already_processed"], counts["parsed"], counts["written"],
        counts["identical_output"], counts["quarantined"], counts["failed"], elapsed,
        counts["parsed"] / elapsed,
    )
    if error_reasons:
        logger.info("Errors by reason: %s", json.dumps(dict(error_reasons), sort_keys=True))
    if machine_statuses:
        logger.info("Status by parser: %s", json.dumps(dict(machine_statuses), sort_keys=True))
    for duration, path in slow:
        logger.info("Slow file %.2fs: %s", duration, Path(path).name)
    return 130 if interrupted else (1 if counts["failed"] else 0)


def main() -> None:
    multiprocessing.freeze_support()
    args = argument_parser().parse_args()
    try:
        raise SystemExit(run(args))
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"Configuration/run error: {redact(str(error))}", file=sys.stderr)
        raise SystemExit(2) from error


if __name__ == "__main__":
    main()
