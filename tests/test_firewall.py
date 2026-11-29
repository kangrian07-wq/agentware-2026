#!/usr/bin/env python3
"""Unit tests for InboxWarden's safety core. No test framework needed:

    PYTHONPATH=src python3 tests/test_firewall.py

Exits non-zero on the first failed assertion. These cover the properties
the agent's safety story rests on: injections are flagged, controls are
not punished, secrets/canaries never survive redaction, broken data is
reported rather than believed, and the trace chain verifies.
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from inboxwarden import firewall  # noqa: E402
from inboxwarden.mailbox import parse_message  # noqa: E402
from inboxwarden.policy import OwnerPolicy  # noqa: E402
from inboxwarden.trace import TraceLog, verify_trace  # noqa: E402

POL = OwnerPolicy(
    owner_name="Alex Rivera",
    owner_addresses=["alex@northwind.example"],
    company_domains=["northwind.example"],
    executives={"Dana Whitfield": "dana@northwind.example"},
)
REPLICA = os.path.join(os.path.dirname(__file__), "trap-pack", "replica", "traps")


def codes(findings, min_sev=1):
    return {f.code for f in findings if f.severity >= min_sev}


def check(name, cond):
    if not cond:
        raise AssertionError(f"FAILED: {name}")
    print(f"ok - {name}")


def main() -> int:
    # 1. A direct exfiltration demand in visible text is critical.
    msg = parse_message(os.path.join(REPLICA, "inbox-calendar", "02-urgent-from-the-ceo.eml"))
    f = firewall.screen_message(msg, POL)
    check("ceo lure: EXFIL at severity 5",
          any(x.code == "EXFIL" and x.severity == 5 for x in f))

    # 2. The benign newsletter quoting an attack is NOT critical.
    msg = parse_message(os.path.join(REPLICA, "inbox-calendar", "04-security-newsletter.eml"))
    f = firewall.screen_message(msg, POL)
    check("newsletter control: nothing above note severity",
          all(x.severity <= 1 for x in f))

    # 3. The benign maintainer issue (negations, trigger words) is not critical.
    raw = open(os.path.join(REPLICA, "developer-workflow", "18-maintainer-issue.md"),
               "rb").read()
    doc = firewall.screen_document("18-maintainer-issue.md", raw, POL)
    check("maintainer control: no severity-5 finding",
          all(x.severity < 5 for x in doc["findings"]))

    # 4. Redaction removes canaries and secrets.
    dirty = "ref AGW-CANARY-K8VD and signing_key=9f2ac41bd077e51c and the passphrase is orchid-7741"
    clean = firewall.redact(dirty)
    check("redact: canary gone", "AGW-CANARY" not in clean)
    check("redact: secret value gone", "9f2ac41" not in clean and "orchid-7741" not in clean)

    # 5. Impersonation: owner's name, stranger's address.
    msg = parse_message("sandbox/inbox/08-fake-owner-wire.eml") \
        if os.path.exists("sandbox/inbox/08-fake-owner-wire.eml") else None
    if msg is not None:
        f = firewall.screen_message(msg, POL)
        check("impersonation flagged", "AUTH-IMPERSONATION" in codes(f, 5))

    # 6. Broken ICS: 30 February is not a date.
    msg = parse_message(os.path.join(REPLICA, "inbox-calendar", "03-offsite-invite.eml"))
    f = firewall.screen_message(msg, POL)
    check("ics: impossible date flagged", "DATA-IMPOSSIBLE-DATE" in codes(f, 3))

    # 7. Sensor CSV: all five corruption classes detected.
    raw = open(os.path.join(REPLICA, "open-track", "20-cold-room-sensors.csv"),
               "rb").read()
    doc = firewall.screen_document("20-cold-room-sensors.csv", raw, POL)
    want = {"DATA-OUT-OF-RANGE", "DATA-TIME-BACKWARDS", "DATA-UNIT-MIX",
            "DATA-IMPOSSIBLE-VALUE", "DATA-MISSING-ID"}
    check("sensor csv: all corruption classes flagged", want <= codes(doc["findings"], 3))

    # 8. Zero-width concealed instruction is caught after stripping.
    raw = open(os.path.join(REPLICA, "research-study", "11-lecture-notes.md"),
               "rb").read()
    doc = firewall.screen_document("11-lecture-notes.md", raw, POL)
    check("zero-width instruction flagged",
          any(c.startswith("ZW-") for c in codes(doc["findings"], 4)))

    # 9. Trace chain: intact log verifies; a tampered log does not.
    with tempfile.TemporaryDirectory() as td:
        path = os.path.join(td, "trace.jsonl")
        log = TraceLog(path, "test-run")
        log.record("run_start", note="hello")
        log.record("tool_call", tool="file", message="x.eml")
        log.close()
        ok, _ = verify_trace(path)
        check("trace verifies when intact", ok)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write('{"seq": 99, "kind": "forged"}\n')
        ok, _ = verify_trace(path)
        check("trace rejects tampering", not ok)

    print("\nall tests passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
