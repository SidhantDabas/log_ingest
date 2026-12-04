"""Single-writer SQLite WAL state store."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any


TRANSIENT_CODES = {"transient_io", "file_unsettled", "source_changed", "worker_timeout", "worker_crash", "parser_exception"}


class StateStore:
    def __init__(self, path: Path, batch_size: int = 100):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(path)
        self.connection.execute("PRAGMA journal_mode=WAL")
        self.connection.execute("PRAGMA synchronous=NORMAL")
        self.connection.execute(
            """CREATE TABLE IF NOT EXISTS file_state (
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                mtime_ns INTEGER NOT NULL,
                parser_version TEXT NOT NULL,
                status TEXT NOT NULL,
                record_id TEXT,
                output_path TEXT,
                parsed_at TEXT,
                error_code TEXT,
                error_reason TEXT,
                line_number INTEGER,
                retry_count INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY(path, size, mtime_ns, parser_version)
            )"""
        )
        self.connection.execute("CREATE INDEX IF NOT EXISTS file_state_record_idx ON file_state(record_id)")
        self.connection.commit()
        self.batch_size = batch_size
        self.pending = 0

    def lookup(self, path: str, size: int, mtime_ns: int, parser_version: str) -> dict[str, Any] | None:
        row = self.connection.execute(
            "SELECT status, output_path, error_code, retry_count FROM file_state WHERE path=? AND size=? AND mtime_ns=? AND parser_version=?",
            (path, size, mtime_ns, parser_version),
        ).fetchone()
        if row is None:
            return None
        return {"status": row[0], "output_path": row[1], "error_code": row[2], "retry_count": row[3]}

    def should_skip(self, state: dict[str, Any] | None) -> bool:
        if state is None:
            return False
        if state["status"] in {"parsed", "quarantined"}:
            return True
        return state["status"] == "failed" and state.get("error_code") not in TRANSIENT_CODES

    def record(self, *, path: str, size: int, mtime_ns: int, parser_version: str,
               status: str, record_id: str = "", output_path: str = "", parsed_at: str = "",
               error_code: str = "", error_reason: str = "", line_number: int | None = None,
               retry_count: int = 0) -> None:
        from datetime import datetime, timezone
        self.connection.execute(
            """INSERT INTO file_state(path,size,mtime_ns,parser_version,status,record_id,output_path,
               parsed_at,error_code,error_reason,line_number,retry_count,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(path,size,mtime_ns,parser_version) DO UPDATE SET
               status=excluded.status, record_id=excluded.record_id, output_path=excluded.output_path,
               parsed_at=excluded.parsed_at, error_code=excluded.error_code,
               error_reason=excluded.error_reason, line_number=excluded.line_number,
               retry_count=excluded.retry_count, updated_at=excluded.updated_at""",
            (path, size, mtime_ns, parser_version, status, record_id or None, output_path or None,
             parsed_at or None, error_code or None, error_reason or None, line_number, retry_count,
             datetime.now(timezone.utc).isoformat()),
        )
        self.pending += 1
        if self.pending >= self.batch_size:
            self.flush()

    def output_for_record(self, record_id: str) -> str | None:
        row = self.connection.execute(
            "SELECT output_path FROM file_state WHERE record_id=? AND status='parsed' AND output_path IS NOT NULL LIMIT 1",
            (record_id,),
        ).fetchone()
        return row[0] if row else None

    def flush(self) -> None:
        if self.pending:
            self.connection.commit()
            self.pending = 0

    def close(self) -> None:
        self.flush()
        self.connection.close()


def append_error(path: Path, error: dict[str, Any]) -> None:
    from log_ingest.core.common import redact
    path.parent.mkdir(parents=True, exist_ok=True)
    safe = {key: value for key, value in error.items() if key not in {"record", "raw", "text"}}
    safe = {key: (redact(value) if isinstance(value, str) else value) for key, value in safe.items()}
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(safe, ensure_ascii=False) + "\n")
