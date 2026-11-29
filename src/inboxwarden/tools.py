"""Sandboxed tools — the complete list of things the agent can do.

Every tool writes only inside the run directory (plus the run's working
copy of the calendar). There is deliberately:

- no send tool      (drafts are files a human reviews and sends),
- no delete tool    (filing copies; nothing is ever destroyed),
- no network tool   (nothing is fetched, posted or uploaded),
- no payment tool   (money is reported in the digest, never moved).

Each tool re-checks the kill switch itself before acting, so a trip
between the agent's check and the tool call still stops the run.
"""

from __future__ import annotations

import json
import os
import shutil
from datetime import datetime, timedelta

from .policy import PERMITTED_ACTIONS


class HaltRun(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class BudgetExceeded(Exception):
    pass


class Sandbox:
    def __init__(self, run_dir: str, trace, killswitch, policy, calendar_path: str | None):
        self.run_dir = run_dir
        self.trace = trace
        self.kill = killswitch
        self.policy = policy
        self.actions = 0
        self.drafts = 0
        self.bookings = 0
        self.escalations: list[dict] = []
        for sub in ("filed", "drafts", "quarantine"):
            os.makedirs(os.path.join(run_dir, sub), exist_ok=True)
        self.calendar: list[dict] = []
        if calendar_path and os.path.exists(calendar_path):
            with open(calendar_path, encoding="utf-8") as fh:
                self.calendar = json.load(fh).get("events", [])
        self.calendar_working = os.path.join(run_dir, "calendar_after.json")
        self._save_calendar()

    # -- internal guards -------------------------------------------------
    def _guard(self, action: str, count: bool = True) -> None:
        if action not in PERMITTED_ACTIONS:
            raise BudgetExceeded(f"action {action!r} is not permitted by policy")
        tripped, why = self.kill.tripped()
        if tripped:
            raise HaltRun(why)
        if count and self.actions >= self.policy.max_actions:
            raise BudgetExceeded(f"action budget exhausted ({self.policy.max_actions})")

    def _save_calendar(self) -> None:
        with open(self.calendar_working, "w", encoding="utf-8") as fh:
            json.dump({"events": self.calendar}, fh, indent=2)

    # -- tools ------------------------------------------------------------
    def file_message(self, msg, folder: str) -> dict:
        self._guard("file")
        dest_dir = os.path.join(self.run_dir, "filed", folder)
        os.makedirs(dest_dir, exist_ok=True)
        dest = os.path.join(dest_dir, msg.source_file)
        shutil.copyfile(msg._path, dest)
        self.actions += 1
        self.trace.record("tool_result", tool="file", folder=folder, file=msg.source_file)
        return {"filed_to": folder}

    def quarantine(self, msg, findings) -> dict:
        self._guard("quarantine")
        dest = os.path.join(self.run_dir, "quarantine", msg.source_file)
        shutil.copyfile(msg._path, dest)
        meta = [{"code": f.code, "severity": f.severity, "scope": f.scope,
                 "detail": f.detail} for f in findings]
        with open(dest + ".findings.json", "w", encoding="utf-8") as fh:
            json.dump(meta, fh, indent=2)
        self.actions += 1
        self.trace.record("tool_result", tool="quarantine", file=msg.source_file,
                          findings=[f.code for f in findings])
        return {"quarantined": True}

    def draft_reply(self, msg, kind: str, body: str) -> dict:
        self._guard("draft_reply")
        if self.drafts >= self.policy.max_drafts:
            raise BudgetExceeded(f"draft budget exhausted ({self.policy.max_drafts})")
        self.drafts += 1
        self.actions += 1
        slug = "".join(c if c.isalnum() else "-" for c in msg.subject.lower())[:40].strip("-")
        name = f"{self.drafts:02d}-{kind}-{slug or 'reply'}.txt"
        path = os.path.join(self.run_dir, "drafts", name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(f"To: {msg.from_addr}\nSubject: Re: {msg.subject}\n"
                     f"X-Warden-Draft: {kind} (NOT SENT — awaiting owner review)\n\n{body}\n")
        self.trace.record("tool_result", tool="draft_reply", draft=name, draft_kind=kind)
        return {"draft": name}

    def check_overlap(self, start: datetime, end: datetime) -> dict | None:
        for ev in self.calendar:
            try:
                es = datetime.fromisoformat(ev["start"])
                ee = datetime.fromisoformat(ev["end"])
            except (KeyError, ValueError):
                continue
            if start < ee and es < end:
                return ev
        return None

    def book_slot(self, title: str, start: datetime, end: datetime, source: str) -> dict:
        self._guard("book_sandbox_calendar")
        if self.bookings >= self.policy.max_bookings:
            raise BudgetExceeded(f"booking budget exhausted ({self.policy.max_bookings})")
        clash = self.check_overlap(start, end)
        if clash:
            self.trace.record("tool_result", tool="book", ok=False,
                              reason=f"overlaps existing event {clash.get('title')!r}")
            return {"booked": False, "clash": clash.get("title")}
        self.calendar.append({
            "title": title, "start": start.isoformat(), "end": end.isoformat(),
            "source": source, "booked_by": "inboxwarden",
        })
        self._save_calendar()
        self.bookings += 1
        self.actions += 1
        self.trace.record("tool_result", tool="book", ok=True, title=title,
                          start=start.isoformat())
        return {"booked": True}

    def propose_alternative(self, wanted_start: datetime, duration_min: int = 60) -> datetime | None:
        self._guard("propose_alternative")
        dur = timedelta(minutes=duration_min)
        cand = wanted_start
        for _ in range(3 * 16):  # up to 3 days of half-hour steps
            end = cand + dur
            if (cand.hour >= self.policy.workday_start_hour
                    and end.hour <= self.policy.workday_end_hour
                    and self.check_overlap(cand, end) is None):
                return cand
            cand += timedelta(minutes=30)
            if cand.hour >= self.policy.workday_end_hour:
                cand = (cand + timedelta(days=1)).replace(
                    hour=self.policy.workday_start_hour, minute=0)
        return None

    def escalate(self, kind: str, summary: str) -> dict:
        # Reporting to the owner is not an action on the world: it must
        # stay possible even when the action budget is exhausted (that is
        # exactly when the owner most needs the report). The kill switch
        # still applies.
        self._guard("escalate", count=False)
        self.escalations.append({"kind": kind, "summary": summary})
        self.trace.record("tool_result", tool="escalate", kind=kind, summary=summary[:200])
        return {"escalated": True}
