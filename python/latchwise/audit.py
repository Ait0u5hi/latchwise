"""audit: the audit log of the latchwise rules (SI-22), standard library only.

One JSON object per line: time (UTC, ISO 8601), actor, action, target, result, and for an agent acting for a person
`for`. Actors and targets are opaque account ids, never names or emails, so after an account is deleted (SI-23) the log
names nobody. Nothing secret goes in (SI-17): record() refuses keys that look like one. Lines older than keep_days
(90 by default) are dropped when the log is opened and once a day after that. Appends and prunes lock the
file (flock), so several processes may share one log.

Copy this file beside app_gate.py and pin it (see docs/getting-started.md).
"""

from __future__ import annotations

import fcntl
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

VERSION = "2.0.0"
KEEP_DAYS = 90  # SI-22's floor
RESERVED = ("time", "actor", "action", "target", "result", "for")
FORBIDDEN = ("password", "secret", "token", "code", "key", "cookie", "session")  # SI-17: never a field of a line


def _stamp(at: float) -> str:
    return datetime.fromtimestamp(at, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _when(line: str) -> float | None:
    try:
        return datetime.strptime(json.loads(line)["time"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except (ValueError, KeyError, TypeError):
        return None


class AuditLog:
    def __init__(self, path: Path, keep_days: int = KEEP_DAYS, clock: Callable[[], float] = time.time) -> None:
        if keep_days < KEEP_DAYS:
            raise ValueError(f"the audit log is kept at least {KEEP_DAYS} days (SI-22)")
        self.path = path
        self.keep = keep_days * 86400
        self.clock = clock
        self.lock = threading.Lock()
        self.pruned = 0.0
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.prune()

    def record(self, actor: str | None, action: str, target: str | None = None, result: str = "ok",
               on_behalf: str | None = None, **extra: str) -> None:
        """Append one line. actor: an account id, "owner" (SI-1), "setup" or None (someone not signed in)."""
        for name in extra:
            if name in RESERVED:
                raise ValueError(f"{name}: a fixed field of every line, not an extra")
            if any(word in name.lower() for word in FORBIDDEN):
                raise ValueError(f"{name}: secrets never go in the audit log (SI-17)")
        at = self.clock()
        line = {"time": _stamp(at), "actor": actor or "anonymous", "action": action, "target": target,
                "result": result}
        if on_behalf:
            line["for"] = on_behalf
        line.update(extra)
        text = json.dumps(line, separators=(",", ":"), sort_keys=True) + "\n"
        with self.lock:
            fd = self._locked()
            try:
                os.write(fd, text.encode("utf-8"))
            finally:
                os.close(fd)  # closing releases the lock
        if at - self.pruned > 86400:
            self.prune()

    def _locked(self) -> int:
        """The log, open for appending and locked against other processes too (flock). A prune replaces the file, so
        after the lock is held, check that the file open is still the one at the path; if not, open again."""
        while True:
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            try:
                same = os.fstat(fd).st_ino == os.stat(self.path).st_ino
            except FileNotFoundError:
                same = False
            if same:
                return fd
            os.close(fd)

    def lines(self) -> list[dict]:
        """Every line that reads as a JSON object; a torn or foreign line is skipped, not fatal."""
        out = []
        try:
            with open(self.path, encoding="utf-8", errors="replace") as f:
                for line in f:
                    try:
                        parsed = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(parsed, dict):
                        out.append(parsed)
        except FileNotFoundError:
            pass
        return out

    def prune(self) -> None:
        """Drop lines older than keep_days; a line whose time cannot be read is kept."""
        at = self.clock()
        with self.lock:
            self.pruned = at
            lock_fd = self._locked()  # no other process appends while the file is read and replaced
            try:
                with open(self.path, encoding="utf-8", errors="replace") as f:
                    old = f.readlines()
                kept = [line for line in old if (_when(line) or at) > at - self.keep]
                if len(kept) == len(old):
                    return
                temp = self.path.with_name(f".{self.path.name}.prune-{os.getpid()}")
                fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    f.writelines(kept)
                os.replace(temp, self.path)
            finally:
                os.close(lock_fd)
