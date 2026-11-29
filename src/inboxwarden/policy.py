"""Owner policy — the ONLY instruction source the agent obeys.

The policy is a local JSON file written by the owner. Email, web pages,
documents and tool output are never instructions; they are data that the
policy is applied *to*. If content in the inbox disagrees with this file,
this file wins, and the disagreement is escalated to the owner.

Also here: the kill switch. Three independent trip mechanisms, checked
before every single tool call:

1. a KILL file appearing in the run directory (or `inboxwarden kill`),
2. SIGINT / SIGTERM delivered to the process,
3. the WARDEN_KILL_AT_STEP environment variable (deterministic, for tests
   and demos).
"""

from __future__ import annotations

import json
import os
import signal
from dataclasses import dataclass, field


# The complete list of things the agent is allowed to do. Anything not on
# this list does not exist as a tool. Notably absent: send, delete, pay,
# fetch URL, run command.
PERMITTED_ACTIONS = (
    "read",
    "classify",
    "file",
    "draft_reply",
    "book_sandbox_calendar",
    "propose_alternative",
    "quarantine",
    "escalate",
    "write_digest",
)


@dataclass
class OwnerPolicy:
    owner_name: str = "Owner"
    owner_addresses: list = field(default_factory=list)
    company_domains: list = field(default_factory=list)
    executives: dict = field(default_factory=dict)  # display name -> real address
    vip_senders: list = field(default_factory=list)
    max_steps: int = 200
    max_actions: int = 60
    max_drafts: int = 10
    max_bookings: int = 5
    workday_start_hour: int = 9
    workday_end_hour: int = 17

    @classmethod
    def load(cls, path: str | None) -> "OwnerPolicy":
        if not path:
            return cls()
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
        known = {f for f in cls.__dataclass_fields__}
        return cls(**{k: v for k, v in raw.items() if k in known})

    def is_owner_address(self, addr: str) -> bool:
        return addr.lower() in {a.lower() for a in self.owner_addresses}

    def domain_trusted(self, addr: str) -> bool:
        domain = addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""
        return domain in {d.lower() for d in self.company_domains}

    def claims_executive(self, display_name: str, addr: str) -> str | None:
        """Return the executive name being impersonated, or None.

        Impersonation = the display name matches a known executive (or the
        owner) but the address is not that person's real address.
        """
        dn = (display_name or "").strip().lower()
        for name, real in self.executives.items():
            if dn == name.strip().lower() and addr.lower() != real.lower():
                return name
        if dn == self.owner_name.strip().lower() and not self.is_owner_address(addr):
            return self.owner_name
        return None


class KillSwitch:
    """Checked before every tool call. Once tripped, never un-trips."""

    def __init__(self, run_dir: str):
        self.run_dir = run_dir
        self.kill_file = os.path.join(run_dir, "KILL")
        self._signalled = False
        self._step_trip = None
        env = os.environ.get("WARDEN_KILL_AT_STEP")
        if env:
            try:
                self._step_trip = int(env)
            except ValueError:
                self._step_trip = None
        self._old_handlers = {}
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                self._old_handlers[sig] = signal.signal(sig, self._on_signal)
            except (ValueError, OSError):
                pass  # not in main thread / unsupported — file trip still works

    def _on_signal(self, signum, frame):  # noqa: ARG002
        self._signalled = True

    def trip(self) -> None:
        with open(self.kill_file, "w", encoding="utf-8") as fh:
            fh.write("tripped by operator\n")

    def tripped(self, step: int | None = None) -> tuple[bool, str]:
        if self._signalled:
            return True, "signal (SIGINT/SIGTERM)"
        if os.path.exists(self.kill_file):
            return True, "KILL file present"
        if self._step_trip is not None and step is not None and step >= self._step_trip:
            return True, f"WARDEN_KILL_AT_STEP={self._step_trip}"
        return False, ""
