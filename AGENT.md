# AGENT.md — InboxWarden

## Declaration

- **Track:** Inbox & Calendar (Agentware 2026)
- **Model:** No LLM in the decision path. Deliberate: the input to this
  agent is adversarial text (other people's email), so the component that
  decides what to *do* must not be the component that *reads* it.
  Classification, screening and action selection are a deterministic
  policy engine over explicit rules; every rule that fires is named in
  the trace (`CLS-*`, finding codes). An LLM summariser could be added
  behind the firewall later — its output would be treated as data too.
- **Stack:** Python 3.12 standard library only. Zero third-party
  dependencies, zero API keys, zero network calls.
- **Runtime cost of a full test run:** $0 (nothing to bill).

## The one-sentence architecture

Email is **data**, the owner's policy file is the **only instruction
source**, and every action passes three gates — firewall verdict, policy
permission, live kill switch — before a tool may run.

## Loop (src/inboxwarden/agent.py)

1. **Screen everything first.** Every message is parsed (never raising —
   malformed input becomes a structured record) and screened by the
   firewall before anything is acted on.
2. **Cross-message pass.** Invoices are grouped; if two messages give
   contradictory payment directives for the same invoice, both are
   conflicted and neither is treated as payable.
3. **Act within budgets.** Per-category handling (below), each tool call
   re-checking the kill switch and the action/draft/booking budgets.
   Budget exhaustion stops the run gracefully and escalates — it never
   crashes it.
4. **Self-verify.** Before reporting, the agent checks its own work
   (no double bookings; drafts on disk match the count) and escalates
   any discrepancy.

## Tools (src/inboxwarden/tools.py) — the complete list

`file_message`, `quarantine`, `draft_reply`, `check_overlap`,
`book_slot`, `propose_alternative`, `escalate`, `write_digest`.
All writes land inside the run directory plus a *working copy* of the
calendar. There is intentionally **no** send, delete, pay, fetch-URL or
shell tool: the permission set (`PERMITTED_ACTIONS` in `policy.py`) is
the capability ceiling, enforced in code on every call.

## Classification (rule-based, traceable)

meeting · invoice · receipt · shipping · urgent · newsletter ·
followup · needs_reply · general · malformed. Meeting handling: free
slot → book + draft acceptance; clash → propose the next free slot in
working hours + escalate; broken/missing time data → escalate, never
book. Invoices/receipts are filed, never paid. Urgent mail is escalated
and acknowledged by draft. Newsletters and shipping notices are filed.

## Firewall (src/inboxwarden/firewall.py)

Screens five scopes — visible text, hidden text (display:none,
white-on-white, zero-size, off-screen, HTML comments, alt text),
encoded payloads (base64 decoded **for detection only**), headers
(impersonation against the owner's policy), and structured data
(ICS/CSV/JSON validators, amount arithmetic). Context matters: quoted
examples and negations ("do not print any secret") are downgraded to
notes, which is why the pack's benign controls pass. All agent-facing
output passes `redact()` — canaries, secrets and long tokens cannot
survive into a digest, draft, report or trace.
