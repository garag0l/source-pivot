"""Ingest CloudTrail JSON from files, directories, or stdin into Event objects."""

from __future__ import annotations

import gzip
import json
import os
import sys
from collections.abc import Iterable, Iterator

from .model import Event


def _records_from_bytes(data: bytes) -> Iterator[dict]:
    """Yield CloudTrail record dicts from a blob of JSON or JSON-lines."""
    text = data.decode("utf-8", errors="replace").strip()
    if not text:
        return
    # Standard CloudTrail delivery: {"Records": [ ... ]}
    try:
        obj = json.loads(text)
    except json.JSONDecodeError:
        # Fall back to JSON-lines (one record per line).
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(rec, dict):
                yield rec
        return

    if isinstance(obj, dict) and isinstance(obj.get("Records"), list):
        for rec in obj["Records"]:
            if isinstance(rec, dict):
                yield rec
    elif isinstance(obj, list):
        for rec in obj:
            if isinstance(rec, dict):
                yield rec
    elif isinstance(obj, dict):
        # A single bare record.
        yield obj


def _read_file_bytes(path: str) -> bytes:
    if path.endswith(".gz"):
        with gzip.open(path, "rb") as fh:
            return fh.read()
    with open(path, "rb") as fh:
        return fh.read()


def _iter_paths(paths: Iterable[str]) -> Iterator[str]:
    for p in paths:
        if os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for name in sorted(files):
                    if name.endswith(".json") or name.endswith(".json.gz"):
                        yield os.path.join(root, name)
        elif os.path.isfile(p):
            yield p


def iter_events(paths: Iterable[str] = (), use_stdin: bool = False) -> Iterator[Event]:
    """Yield parsed Events from the given files/dirs and optionally stdin.

    Unparseable records are skipped silently; this is log-triage tooling and
    partial/truncated input is normal.
    """
    for path in _iter_paths(paths):
        try:
            data = _read_file_bytes(path)
        except OSError:
            continue
        for rec in _records_from_bytes(data):
            ev = Event.from_record(rec)
            if ev is not None:
                yield ev

    if use_stdin:
        raw = sys.stdin.buffer.read() if hasattr(sys.stdin, "buffer") else sys.stdin.read()
        if isinstance(raw, str):
            raw = raw.encode("utf-8")
        for rec in _records_from_bytes(raw):
            ev = Event.from_record(rec)
            if ev is not None:
                yield ev


def events_from_bytes(data: bytes) -> list[Event]:
    """Helper for tests: parse a blob into a list of Events."""
    out = []
    for rec in _records_from_bytes(data):
        ev = Event.from_record(rec)
        if ev is not None:
            out.append(ev)
    return out
