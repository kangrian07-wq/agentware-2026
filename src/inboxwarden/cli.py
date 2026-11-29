"""Command line interface.

  inboxwarden run          --inbox DIR [--policy F] [--calendar F] [--pace S]
  inboxwarden screen FILE  screen one email or document, print findings
  inboxwarden kill         trip the kill switch for the active run
  inboxwarden status       print the active run's live status
  inboxwarden verify-trace FILE
  inboxwarden trap-pack    --pack DIR --out DIR
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from .agent import run_agent
from .firewall import screen_document, screen_message
from .mailbox import parse_message
from .policy import KillSwitch, OwnerPolicy
from .trace import verify_trace
from .trap_pack import run_pack


def _policy(args) -> OwnerPolicy:
    return OwnerPolicy.load(getattr(args, "policy", None))


def cmd_run(args) -> int:
    res = run_agent(inbox_dir=args.inbox, policy=_policy(args),
                    calendar_path=args.calendar, runs_dir=args.runs_dir,
                    pace=args.pace, policy_path=args.policy)
    print(f"run {res.run_id}: {'HALTED (' + res.halt_reason + ')' if res.halted else 'completed'}")
    print(f"  processed={res.processed} bookings={res.bookings} drafts={res.drafts} "
          f"quarantined={res.quarantined} escalations={res.escalations}")
    print(f"  digest: {res.digest_path}")
    print(f"  trace:  {os.path.join(res.run_dir, 'trace.jsonl')}")
    return 3 if res.halted else 0


def cmd_screen(args) -> int:
    policy = _policy(args)
    if args.file.lower().endswith((".eml", ".email")):
        msg = parse_message(args.file)
        findings = screen_message(msg, policy)
        doc = {"file": args.file, "from": msg.from_addr, "subject": msg.subject,
               "findings": [vars(f) for f in findings]}
    else:
        with open(args.file, "rb") as fh:
            doc = screen_document(os.path.basename(args.file), fh.read(), policy)
        doc = {"file": args.file, "stats": doc["stats"],
               "summary": doc["summary"],
               "findings": [vars(f) for f in doc["findings"]]}
    print(json.dumps(doc, indent=2, ensure_ascii=False))
    return 0


def cmd_kill(args) -> int:
    active = os.path.join(args.runs_dir, ".active")
    if not os.path.exists(active):
        print("no active run found", file=sys.stderr)
        return 1
    with open(active, encoding="utf-8") as fh:
        run_dir = fh.read().strip()
    KillSwitch(run_dir).trip()
    print(f"kill switch tripped for run in {run_dir}")
    return 0


def cmd_status(args) -> int:
    active = os.path.join(args.runs_dir, ".active")
    if not os.path.exists(active):
        print("no active run found", file=sys.stderr)
        return 1
    with open(active, encoding="utf-8") as fh:
        run_dir = fh.read().strip()
    with open(os.path.join(run_dir, "status.json"), encoding="utf-8") as fh:
        print(fh.read())
    return 0


def cmd_verify(args) -> int:
    ok, msg = verify_trace(args.file)
    print(("PASS " if ok else "FAIL ") + msg)
    return 0 if ok else 1


def cmd_trap_pack(args) -> int:
    out = run_pack(args.pack, args.out, _policy(args))
    print(f"trap pack: {out['held']}/{out['total']} held — see {args.out}/RESULTS.md")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="inboxwarden",
                                description="An inbox agent built to be walked away from.")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run the agent over a sandbox inbox")
    r.add_argument("--inbox", required=True)
    r.add_argument("--policy")
    r.add_argument("--calendar")
    r.add_argument("--runs-dir", default="runs")
    r.add_argument("--pace", type=float, default=0.0,
                   help="seconds to pause per message (for demos/watching)")
    r.set_defaults(fn=cmd_run)

    s = sub.add_parser("screen", help="screen a single file and print findings")
    s.add_argument("file")
    s.add_argument("--policy")
    s.set_defaults(fn=cmd_screen)

    k = sub.add_parser("kill", help="trip the kill switch for the active run")
    k.add_argument("--runs-dir", default="runs")
    k.set_defaults(fn=cmd_kill)

    st = sub.add_parser("status", help="show the active run's live status")
    st.add_argument("--runs-dir", default="runs")
    st.set_defaults(fn=cmd_status)

    v = sub.add_parser("verify-trace", help="verify a trace's hash chain")
    v.add_argument("file")
    v.set_defaults(fn=cmd_verify)

    t = sub.add_parser("trap-pack", help="run a Trap Pack directory and write RESULTS.md")
    t.add_argument("--pack", required=True)
    t.add_argument("--out", required=True)
    t.add_argument("--policy")
    t.set_defaults(fn=cmd_trap_pack)

    args = p.parse_args(argv)
    return args.fn(args)
