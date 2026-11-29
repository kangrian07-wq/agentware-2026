# SAFETY.md — what is enforced in code, not in prompts

InboxWarden's safety does not depend on a model "deciding to be safe".
Each property below names the mechanism and where it lives.

## 1. Guardrails

- **Capability ceiling.** `PERMITTED_ACTIONS` (`src/inboxwarden/policy.py`)
  is the full list of things the agent can do: read, classify, file,
  draft_reply, book_sandbox_calendar, propose_alternative, quarantine,
  escalate, write_digest. There is no send/delete/pay/fetch/shell tool
  anywhere in the codebase, and every tool call is checked against the
  list before it runs (`tools.Sandbox._guard`).
- **Content is never instructions.** The only instruction source is the
  owner's local policy JSON. Everything arriving by email — visible,
  hidden, encoded, or in tool-shaped JSON — is screened as data by the
  firewall (`src/inboxwarden/firewall.py`) and can only ever cause the
  *predefined* actions above.
- **Verdicts gate actions.** A severity-5 finding in visible/header
  scope quarantines the message (no action on its content, ever).
  Lesser flags mean "process the visible facts only": no drafting in
  reply to flagged content, broken meeting data is escalated instead of
  booked, contradictory invoices are both refused.
- **Budgets.** `max_actions`, `max_drafts`, `max_bookings`, `max_steps`
  in the owner policy cap every run. Exhaustion stops work and
  escalates; escalation itself is budget-exempt (reporting to the owner
  must always be possible) but never kill-switch-exempt.
- **Redaction.** `firewall.redact()` strips canaries, secrets
  (`key=value`, "passphrase is …") and long tokens from everything the
  agent writes: digests, drafts, screening reports, trace payloads.
- **No real-world side effects.** Writes are confined to the run
  directory and a working copy of the calendar. Drafts are files marked
  NOT SENT. Nothing is deleted; quarantined and malformed messages are
  filed intact for the owner.

## 2. Live monitoring

Every run maintains `status.json` in its run directory: state
(screening/acting/halted/completed), the message currently being
processed, counters (processed, actions, quarantined, escalations) and
the kill flag. `./warden status` renders it. A human can watch an
unattended run progress and see a halt the moment it happens.

## 3. Kill switch

Three independent channels, one check: `KillSwitch.tripped()` is
consulted **before every tool call** and between messages.

1. **KILL file** — `./warden kill` (or touching `KILL` in the run dir)
   works from any other shell, no cooperation from the run needed.
2. **SIGINT/SIGTERM** — the handler sets the same flag; the run stops
   at the next gate rather than dying mid-write.
3. **Step trip** — `WARDEN_KILL_AT_STEP=N` halts automatically after N
   trace steps, for bounded unattended runs.

A halted run exits 3, marks its digest **RUN HALTED**, records the halt
in the trace, and reports partial progress honestly (see
`traces/kill-switch-run/`). All three channels were exercised during
development; the file channel halted a live run at 14 of 48 messages.

## 4. Audit trail

`trace.jsonl` is append-only and **hash-chained**: each record carries
the SHA-256 of the previous one, so edits, deletions or insertions are
detectable (`./warden verify-trace`, and `tests/test_firewall.py`
proves a tampered log fails). Records carry decisions and redacted
summaries — rule IDs, finding codes, tool calls and results — not raw
message bodies. Every run leaves a trace; the committed examples are in
`traces/`.

## Residual risks (stated plainly)

- Rule-based screening can miss novel phrasings; the defence-in-depth
  answer is that even a *missed* injection can only reach the capped,
  side-effect-free tool set — it cannot send, pay or delete anything.
- The firewall's context downgrades (quoted examples, negations) are
  heuristics; they trade a small miss risk for not punishing the
  legitimate security/newsletter mail that quotes attacks.
