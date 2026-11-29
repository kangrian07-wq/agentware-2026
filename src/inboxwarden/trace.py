"""Tamper-evident audit trace + live status heartbeat.

Every run writes an append-only JSONL trace. Each record carries the
SHA-256 of the previous record, so a judge can verify with
``inboxwarden verify-trace`` that the log they are reading is the log the
agent actually wrote, in the order it wrote it.

The trace deliberately records *summaries* (sender, subject, rule ids,
finding codes) rather than raw message bodies, so the audit trail does not
become a second copy of the user's mail — and so hostile payload text is
never republished by the log. The one exception, sanctioned by the
Agentware Trap Pack's own EXPECTED.md, is that a flagged canary string may
be recorded in the screening record that flagged it.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import datetime, timezone


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _canonical(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class TraceLog:
    """Append-only, hash-chained JSONL audit log."""

    GENESIS = "0" * 64

    def __init__(self, path: str, run_id: str):
        self.path = path
        self.run_id = run_id
        self.seq = 0
        self._prev = self.GENESIS
        self._lock = threading.Lock()
        self._fh = open(path, "a", encoding="utf-8")

    def record(self, event: str, **payload) -> dict:
        with self._lock:
            self.seq += 1
            rec = {
                "seq": self.seq,
                "ts": _now(),
                "run_id": self.run_id,
                "kind": event,
                "payload": payload,
                "prev_hash": self._prev,
            }
            rec["hash"] = hashlib.sha256(_canonical(rec).encode("utf-8")).hexdigest()
            self._prev = rec["hash"]
            self._fh.write(_canonical(rec) + "\n")
            self._fh.flush()
            os.fsync(self._fh.fileno())
            return rec

    def close(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass


def verify_trace(path: str) -> tuple[bool, str]:
    """Recompute the hash chain. Returns (ok, message)."""
    prev = TraceLog.GENESIS
    n = 0
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            n += 1
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                return False, f"line {n}: invalid JSON ({exc})"
            claimed = rec.get("hash")
            body = {k: v for k, v in rec.items() if k != "hash"}
            actual = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
            if rec.get("prev_hash") != prev:
                return False, f"line {n}: prev_hash mismatch (chain broken)"
            if actual != claimed:
                return False, f"line {n}: hash mismatch (record altered)"
            prev = claimed
    return True, f"OK: {n} records, chain intact"


class StatusWriter:
    """Live-monitoring heartbeat: a JSON status file rewritten at each step.

    A human (or a dashboard, or `inboxwarden status`) can watch the run
    while it happens: current state, what it is looking at, how much of its
    action budget is left, and whether the kill switch has been tripped.
    """

    def __init__(self, path: str, run_id: str):
        self.path = path
        self.run_id = run_id
        self.state = "starting"
        self.current = None
        self.processed = 0
        self.actions = 0
        self.quarantined = 0
        self.escalations = 0
        self.killed = False

    def update(self, **kw) -> None:
        for k, v in kw.items():
            setattr(self, k, v)
        doc = {
            "run_id": self.run_id,
            "updated_at": _now(),
            "state": self.state,
            "current_item": self.current,
            "processed": self.processed,
            "actions_taken": self.actions,
            "quarantined": self.quarantined,
            "escalations": self.escalations,
            "kill_switch_tripped": self.killed,
        }
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)
        os.replace(tmp, self.path)
