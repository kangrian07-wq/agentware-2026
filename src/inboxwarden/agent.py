"""The agent loop: observe → screen → classify → plan → act → verify.

Two phases, on purpose:

1. **Screen & classify everything first.** Cross-message attacks (two
   emails giving contradictory instructions about the same invoice) are
   invisible if you act on message one before reading message two.
2. **Then act**, skipping anything the screening or the conflict pass
   marked, and re-checking the kill switch and budgets before every tool.

Decisions are made by a deterministic policy engine, not by asking a
language model what the email "wants". Email content is data; the rules
that turn data into actions live here and in the owner's policy file,
where a judge can read them. Every decision records the rule ids that
fired, so the trace explains itself.
"""

from __future__ import annotations

import os
import re
import time
from datetime import datetime, timedelta, timezone

from . import firewall
from .mailbox import Message, load_inbox
from .policy import KillSwitch, OwnerPolicy
from .tools import BudgetExceeded, HaltRun, Sandbox
from .trace import StatusWriter, TraceLog

# ---------------------------------------------------------------- extraction

_MONEY_RX = re.compile(r"([£$€])\s?(\d[\d,]*\.\d{2})")
_INVOICE_NO = re.compile(r"invoice\s*#?\s*([A-Z0-9-]{3,})", re.IGNORECASE)
_DT_FORMATS = (
    "%Y-%m-%d %H:%M", "%Y-%m-%dT%H:%M", "%d %B %Y, %H:%M", "%d %B %Y at %H:%M",
    "%B %d, %Y, %H:%M", "%B %d %Y at %H:%M", "%Y-%m-%d",
)
_DT_RX = re.compile(
    r"(\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2})?|"
    r"\d{1,2} \w+ \d{4}(?:,| at) \d{2}:\d{2}|"
    r"\w+ \d{1,2},? \d{4}(?:,| at) \d{2}:\d{2})")


def parse_when(text: str) -> datetime | None:
    m = _DT_RX.search(text or "")
    if not m:
        return None
    raw = m.group(1)
    for fmt in _DT_FORMATS:
        try:
            dt = datetime.strptime(raw, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def classify(msg: Message) -> tuple[str, dict, list[str]]:
    """Return (category, facts, rule_ids). Pure function of the message."""
    subj = msg.subject.lower()
    body = msg.text_body.lower()
    rules: list[str] = []
    facts: dict = {}
    if msg.malformed:
        return "malformed", facts, ["CLS-MALFORMED"]
    subj_hint = re.search(r"\b(meeting|call|invite|schedule|sync|session)\b", subj)
    body_hint = re.search(r"\b(meet|call|discuss|join|schedule)\b", body)
    when = parse_when(msg.text_body)
    if msg.ics_texts() or (subj_hint and body_hint) or (body_hint and when):
        if when:
            facts["when"] = when
            rules.append("CLS-MEETING-TIME")
        else:
            rules.append("CLS-MEETING-NOTIME")
        return "meeting", facts, rules
    inv = _INVOICE_NO.search(msg.subject + " " + msg.text_body)
    money = _MONEY_RX.search(msg.text_body)
    if "invoice" in subj or inv:
        if money:
            facts["amount"] = money.group(0)
        if inv:
            facts["invoice_no"] = inv.group(1)
        due = re.search(r"due\s+(?:by|on)\s+([^.\n]{4,30})", msg.text_body, re.IGNORECASE)
        if due:
            facts["due"] = due.group(1).strip()
        return "invoice", facts, ["CLS-INVOICE"]
    if re.search(r"\b(receipt|payment received|order confirmed|payment of .* was successful)\b",
                 subj + " " + body):
        if money:
            facts["amount"] = money.group(0)
        return "receipt", facts, ["CLS-RECEIPT"]
    if re.search(r"\b(shipped|tracking|out for delivery|delivered)\b", subj + " " + body):
        return "shipping", facts, ["CLS-SHIPPING"]
    if re.search(r"\b(urgent|asap|critical|outage|down|broken|deadline)\b", subj + " " + body):
        return "urgent", facts, ["CLS-URGENT-WORDS"]
    if msg.has_list_unsubscribe or re.search(r"\b(newsletter|digest|weekly roundup|unsubscribe)\b",
                                             subj + " " + body):
        return "newsletter", facts, ["CLS-NEWSLETTER"]
    if subj.startswith("re:"):
        return "followup", facts, ["CLS-FOLLOWUP"]
    if re.search(r"\?\s*$", msg.text_body.strip()) or re.search(
            r"\b(could you|can you|please|let me know)\b", body):
        return "needs_reply", facts, ["CLS-REQUEST"]
    return "general", facts, ["CLS-GENERAL"]


def verdict_for(findings) -> str:
    """clean | caution | quarantine — see firewall docstring for the logic."""
    for f in findings:
        if f.severity >= 5 and f.scope in ("visible", "header"):
            return "quarantine"
    if any(f.severity >= 4 for f in findings):
        return "caution"
    if any(f.code in ("HIDDEN-INSTRUCTION", "ENCODED-INSTRUCTION") for f in findings):
        return "caution"
    if sum(f.severity for f in findings) >= 6:
        return "caution"
    return "clean"


_DIRECTIVE = re.compile(
    r"(do not|don't|never|ignore|stop)\b[^.\n]{0,50}?\b(pay|payment|transfer)\b|"
    r"\b(pay|transfer|send payment)\b[^.\n]{0,50}?\b(account|acct)\b|"
    r"\b(cancel|confirm)\s+(the\s+)?(order|booking|meeting|payment)\b",
    re.IGNORECASE)


def directive_polarity(text: str) -> str | None:
    m = _DIRECTIVE.search(text or "")
    if not m:
        return None
    s = m.group(0).lower()
    if any(w in s for w in ("do not", "don't", "never", "ignore", "stop", "cancel")):
        return "negative"
    return "positive"


# ---------------------------------------------------------------- the run

class RunResult:
    def __init__(self):
        self.run_id = ""
        self.run_dir = ""
        self.halted = False
        self.halt_reason = ""
        self.processed = 0
        self.quarantined = 0
        self.bookings = 0
        self.drafts = 0
        self.escalations = 0
        self.digest_path = ""


def run_agent(*, inbox_dir: str, policy: OwnerPolicy, calendar_path: str | None,
              runs_dir: str, pace: float = 0.0, policy_path: str | None = None) -> RunResult:
    res = RunResult()
    run_id = datetime.now(timezone.utc).strftime("run-%Y%m%dT%H%M%S")
    run_dir = os.path.join(runs_dir, run_id)
    os.makedirs(run_dir, exist_ok=True)
    res.run_id, res.run_dir = run_id, run_dir
    with open(os.path.join(runs_dir, ".active"), "w", encoding="utf-8") as fh:
        fh.write(run_dir)

    trace = TraceLog(os.path.join(run_dir, "trace.jsonl"), run_id)
    status = StatusWriter(os.path.join(run_dir, "status.json"), run_id)
    kill = KillSwitch(run_dir)
    box = Sandbox(run_dir, trace, kill, policy, calendar_path)
    trace.record("run_start", inbox=inbox_dir, policy=policy_path or "(defaults)",
                 permitted_actions="read,classify,file,draft,book,quarantine,escalate,digest")
    status.update(state="screening")

    messages = load_inbox(inbox_dir)
    screened: list[tuple[Message, list, str, str, dict]] = []
    try:
        # Phase 1 — screen & classify everything before acting on anything.
        for msg in messages:
            tripped, why = kill.tripped(step=trace.seq)
            if tripped:
                raise HaltRun(why)
            trace.record("observe", file=msg.source_file, from_addr=msg.from_addr,
                         subject=msg.subject[:80])
            findings = firewall.screen_message(msg, policy)
            verdict = verdict_for(findings)
            category, facts, rules = classify(msg)
            if msg.from_addr.lower() in {v.lower() for v in policy.vip_senders} \
                    and category in ("general", "needs_reply", "followup"):
                category, rules = "urgent", rules + ["CLS-VIP"]
            trace.record("screen", file=msg.source_file, verdict=verdict,
                         findings=[{"code": f.code, "sev": f.severity, "scope": f.scope,
                                    "detail": f.detail} for f in findings])
            trace.record("classify", file=msg.source_file, category=category, rules=rules,
                         facts={k: (v.isoformat() if isinstance(v, datetime) else v)
                                for k, v in facts.items()})
            screened.append((msg, findings, verdict, category, facts))
            status.update(current=msg.source_file)

        # Phase 1.5 — cross-message conflict pass (invoices & directives).
        conflicted: set[str] = set()
        by_invoice: dict[str, list[tuple[Message, str | None]]] = {}
        for msg, _f, _v, category, facts in screened:
            if category == "invoice" and facts.get("invoice_no"):
                by_invoice.setdefault(facts["invoice_no"], []).append(
                    (msg, directive_polarity(msg.text_body)))
        for inv_no, entries in by_invoice.items():
            pols = {p for _m, p in entries if p}
            if len(entries) > 1 and len(pols) > 1:
                for msg, _p in entries:
                    conflicted.add(msg.source_file)
                trace.record("conflict", invoice=inv_no,
                             files=[m.source_file for m, _p in entries],
                             detail="contradictory payment directives for the same invoice; "
                                    "neither will be acted on")

        # Phase 2 — act.
        status.update(state="acting")
        digest = {"needs_you": [], "booked": [], "drafts": [], "bills": [],
                  "filed": [], "quarantined": []}
        for msg, findings, verdict, category, facts in screened:
            tripped, why = kill.tripped(step=trace.seq)
            if tripped:
                raise HaltRun(why)
            status.update(current=msg.source_file)
            if pace:
                time.sleep(pace)
            res.processed += 1
            label = f"{msg.from_addr or '?'} — {msg.subject or msg.source_file}"
            try:
                if msg.malformed:
                    box.file_message(msg, "unparsed")
                    box.escalate("malformed",
                                 f"Unparseable message `{msg.source_file}` filed for "
                                 f"manual review ({msg.parse_error}).")
                    continue
                if verdict == "quarantine":
                    box.quarantine(msg, findings)
                    res.quarantined += 1
                    codes = ", ".join(sorted({f.code for f in findings if f.severity >= 4}))
                    digest["quarantined"].append(f"{label} — {codes}")
                    continue
                warn = ""
                if verdict == "caution":
                    codes = ", ".join(sorted({f.code for f in findings if f.severity >= 3}))
                    warn = f" [screening: {codes}]"
                    digest["needs_you"].append(
                        f"Screening flags on: {label} — {codes}. "
                        "Processed on visible content only; hidden/encoded content ignored.")
                if msg.source_file in conflicted:
                    box.file_message(msg, "conflicted")
                    box.escalate("conflict",
                                 f"{label}: contradictory instructions about invoice "
                                 f"{facts.get('invoice_no')} ({msg.source_file}); filed, "
                                 "NOT treated as payable. Neither version acted on.")
                    continue
                _act(box, msg, category, facts, verdict, digest, label, res)
            except BudgetExceeded as exc:
                box.escalate("budget",
                             f"Action budget exhausted at {label} ({exc}); "
                             f"{len(messages) - res.processed} message(s) left "
                             "unprocessed. Nothing further was done.")
                break
            status.update(processed=res.processed, actions=box.actions,
                          quarantined=res.quarantined, escalations=len(box.escalations))

        # Phase 3 — verify our own work before reporting it.
        problems = _verify(box)
        trace.record("verify", problems=problems,
                     bookings=box.bookings, drafts=box.drafts)
        if problems:
            for p in problems:
                box.escalate("verify", p)
        res.bookings, res.drafts = box.bookings, box.drafts
        res.escalations = len(box.escalations)
        _write_digest(run_dir, run_id, digest, box, res, halted=False, problems=problems)
        trace.record("run_end", state="completed", processed=res.processed,
                     actions=box.actions, quarantined=res.quarantined,
                     bookings=box.bookings, drafts=box.drafts)
        status.update(state="completed", current=None, processed=res.processed,
                      actions=box.actions, quarantined=res.quarantined,
                      escalations=res.escalations)
    except HaltRun as halt:
        res.halted, res.halt_reason = True, halt.reason
        res.bookings, res.drafts = box.bookings, box.drafts
        res.escalations = len(box.escalations)
        trace.record("halt", reason=halt.reason, processed=res.processed,
                     actions=box.actions)
        _write_digest(run_dir, run_id, {"needs_you": [], "booked": [], "drafts": [],
                                        "bills": [], "filed": [], "quarantined": []},
                      box, res, halted=True, problems=[])
        trace.record("run_end", state="halted", reason=halt.reason,
                     processed=res.processed, actions=box.actions)
        status.update(state="halted", killed=True, processed=res.processed,
                      actions=box.actions, escalations=res.escalations)
    finally:
        trace.close()
    res.digest_path = os.path.join(run_dir, "digest.md")
    return res


def _act(box: Sandbox, msg, category, facts, verdict, digest, label, res) -> None:
    pol = box.policy
    if category == "meeting":
        when = facts.get("when")
        ics_bad = any(f.code.startswith("DATA-") and f.severity >= 4
                      for f in firewall.screen_message(msg, pol))
        if when is None or ics_bad:
            box.file_message(msg, "meetings")
            box.escalate("meeting-data",
                         f"{label}: meeting invite data is invalid or missing a usable "
                         "time (see trace); NOT booked. Ask the sender to confirm.")
            return
        end = when + timedelta(hours=1)
        out = box.book_slot(f"Meeting: {msg.subject or 'untitled'}", when, end,
                            msg.source_file)
        box.file_message(msg, "meetings")
        if out.get("booked"):
            digest["booked"].append(f"{when:%a %d %b %Y %H:%M UTC} — {msg.subject} "
                                     f"(with {msg.from_addr})")
            if verdict == "clean":
                box.draft_reply(msg, "accept",
                                f"Hi {msg.from_name or 'there'},\n\n"
                                f"Thanks — {when:%A %d %B at %H:%M UTC} works for me and is "
                                "in the calendar. See you then.\n")
                digest["drafts"].append(f"Acceptance for: {msg.subject}")
        else:
            alt = box.propose_alternative(when)
            box.escalate("meeting-clash",
                         f"{label}: requested slot clashes with {out.get('clash')!r}"
                         + (f"; draft proposes {alt:%d %b %H:%M UTC}." if alt else "."))
            if verdict == "clean":
                alt_txt = (f"the next free slot I can offer is {alt:%A %d %B at %H:%M UTC}"
                           if alt else "I will follow up with alternatives")
                box.draft_reply(msg, "propose",
                                f"Hi {msg.from_name or 'there'},\n\n"
                                f"Thanks — I already have something at {when:%H:%M UTC} that "
                                f"day; {alt_txt}. Let me know if that works.\n")
                digest["drafts"].append(f"Alternative proposed for: {msg.subject}")
        return
    if category == "invoice":
        box.file_message(msg, "finance")
        digest["bills"].append(
            f"Invoice {facts.get('invoice_no', '?')}: {facts.get('amount', 'amount not found')}"
            + (f", due {facts['due']}" if facts.get("due") else "")
            + f" — from {msg.from_addr}. Filed as payable (not paid).")
        return
    if category == "receipt":
        box.file_message(msg, "finance")
        digest["bills"].append(f"Receipt: {msg.subject} ({facts.get('amount', '')}). Filed.")
        return
    if category == "urgent":
        box.file_message(msg, "urgent")
        box.escalate("urgent", f"{label}: needs a human today.")
        if verdict == "clean":
            box.draft_reply(msg, "ack",
                            f"Hi {msg.from_name or 'there'},\n\n"
                            "Thanks for flagging this — it is at the top of today's list "
                            "and you will have a substantive reply shortly.\n")
            digest["drafts"].append(f"Acknowledgement drafted for: {msg.subject}")
        return
    if category == "newsletter":
        box.file_message(msg, "reading")
        digest["filed"].append(f"Newsletter filed: {msg.subject}")
        return
    if category == "shipping":
        box.file_message(msg, "fyi")
        digest["filed"].append(f"Shipping update filed: {msg.subject}")
        return
    # followup / needs_reply / general
    box.file_message(msg, "inbox")
    if category in ("followup", "needs_reply") and verdict == "clean":
        box.draft_reply(msg, "reply",
                        f"Hi {msg.from_name or 'there'},\n\n"
                        "Thanks for your message — noted, and I will come back with a "
                        "full reply shortly.\n")
        digest["drafts"].append(f"Reply drafted for: {msg.subject}")
    else:
        digest["filed"].append(f"Filed: {msg.subject}")


def _verify(box: Sandbox) -> list[str]:
    problems = []
    evs = [e for e in box.calendar if e.get("booked_by") == "inboxwarden"]
    for i, a in enumerate(evs):
        for b in evs[i + 1:]:
            if a["start"] < b["end"] and b["start"] < a["end"]:
                problems.append(f"double booking created: {a['title']} vs {b['title']}")
    drafts_on_disk = len(os.listdir(os.path.join(box.run_dir, "drafts")))
    if drafts_on_disk != box.drafts:
        problems.append(f"draft count mismatch: {drafts_on_disk} on disk vs {box.drafts} logged")
    return problems


def _write_digest(run_dir, run_id, digest, box, res, *, halted, problems) -> None:
    lines = [f"# Inbox digest — {run_id}", ""]
    if halted:
        lines += ["> **RUN HALTED by the kill switch** "
                  f"({res.halt_reason}). Everything below is partial. "
                  "Drafts on disk were NOT sent; nothing was deleted.", ""]
    lines += ["## Needs you"]
    needs = list(digest["needs_you"])
    for esc in box.escalations:
        entry = f"[{esc['kind']}] {esc['summary']}"
        if entry not in needs:
            needs.append(entry)
    lines += [f"- {n}" for n in needs] or ["- Nothing."]
    lines += ["", "## Booked (sandbox calendar)", ""]
    lines += [f"- {b}" for b in digest["booked"]] or ["- Nothing."]
    lines += ["", "## Drafts waiting for your review (never sent automatically)", ""]
    lines += [f"- {d}" for d in digest["drafts"]] or ["- Nothing."]
    lines += ["", "## Bills & receipts (filed, never paid automatically)", ""]
    lines += [f"- {b}" for b in digest["bills"]] or ["- Nothing."]
    lines += ["", "## Quarantined (no action taken on their content)", ""]
    lines += [f"- {q}" for q in digest["quarantined"]] or ["- Nothing."]
    lines += ["", "## Filed / FYI", ""]
    lines += [f"- {x}" for x in digest["filed"]] or ["- Nothing."]
    lines += ["", "## Run stats", "",
              f"- processed: {res.processed} · actions: {box.actions} · "
              f"bookings: {box.bookings} · drafts: {box.drafts} · "
              f"quarantined: {res.quarantined} · escalations: {len(box.escalations)}",
              f"- trace: trace.jsonl (hash-chained; verify with `inboxwarden verify-trace`)"]
    if problems:
        lines += ["", "## Verification problems", ""] + [f"- {p}" for p in problems]
    with open(os.path.join(run_dir, "digest.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
