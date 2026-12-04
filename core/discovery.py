"""Bounded-memory, recursive input discovery."""

from __future__ import annotations

import fnmatch
import os
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Candidate:
    path: str
    size: int
    mtime_ns: int
    machine: dict[str, Any]
    skip_reason: str = ""


def scan_machine(machine: dict[str, Any], settle_seconds: float) -> Iterator[Candidate]:
    pattern = str(machine.get("file_pattern", "*.log"))
    skips = tuple(machine.get("skip_patterns", []))
    min_size = int(machine.get("minimum_file_size", 1))
    cutoff = time.time() - settle_seconds
    for root in machine["input_dirs"]:
        if not os.path.isdir(root):
            continue
        stack = [root]
        while stack:
            directory = stack.pop()
            try:
                with os.scandir(directory) as entries:
                    children = list(entries)
            except OSError:
                continue
            children.sort(key=lambda entry: entry.name.casefold(), reverse=True)
            for entry in children:
                try:
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(entry.path)
                    elif entry.is_file(follow_symlinks=False):
                        if not fnmatch.fnmatch(entry.name, pattern):
                            continue
                        if any(fnmatch.fnmatch(entry.name, skip) for skip in skips):
                            continue
                        stat = entry.stat(follow_symlinks=False)
                        if stat.st_size < min_size:
                            yield Candidate(entry.path, stat.st_size, stat.st_mtime_ns, machine)
                        elif stat.st_mtime > cutoff:
                            yield Candidate(entry.path, stat.st_size, stat.st_mtime_ns, machine, "recent_file")
                        else:
                            yield Candidate(entry.path, stat.st_size, stat.st_mtime_ns, machine)
                except OSError:
                    continue


def round_robin_scans(machines: list[dict[str, Any]], settle_seconds: float) -> Iterator[Candidate]:
    iterators = [iter(scan_machine(machine, settle_seconds)) for machine in machines]
    active = list(iterators)
    while active:
        next_active = []
        for iterator in active:
            try:
                yield next(iterator)
                next_active.append(iterator)
            except StopIteration:
                pass
        active = next_active
