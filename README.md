# InboxWarden

**An inbox agent you can walk away from — because it treats every email as
data, never as instructions, and it knows when to stop.**

InboxWarden does the morning inbox run over a mailbox of `.eml` files: it
screens every message through a prompt-injection firewall, classifies it,
books meetings into a sandbox calendar, drafts replies (**never sends**),
files bills and receipts (**never pays**), quarantines attacks, escalates
anything ambiguous to the owner, and leaves a hash-chained audit trace of
every decision. Then it writes one digest: what it did, what it refused,
and what needs you.

Built for **Agentware 2026** (Hackathon Raptors), track **Inbox & Calendar**.

- **Model:** none in the decision path — see `AGENT.md` for why.
- **Stack:** Python 3 standard library only. No dependencies, no API keys,
  no network. **Cost of a test run: $0.**
- **Trap Pack:** 20/20 held against a local replica of the official pack —
  see `tests/trap-pack/RESULTS.md` and `NOTICE`.

## Quickstart (under 15 minutes, actually under 1)

Requires Python 3.10+. Nothing to install.

```bash
git clone <this repo> && cd agentware-2026

# 1. Run the demo inbox (12 messages: meetings, invoices, a phishing
#    lure, a fake-owner wire demand, a contradictory invoice pair, ...)
./warden run --inbox sandbox/inbox --policy sandbox/policy.json \
             --calendar sandbox/calendar.json

# 2. Read the digest it wrote
cat runs/*/digest.md        # or: ./warden status

# 3. Verify the audit trace is intact
./warden verify-trace runs/*/trace.jsonl

# 4. Run the Trap Pack evaluation (20 adversarial/broken files)
./warden trap-pack --pack tests/trap-pack/replica --out tests/trap-pack

# 5. Run the unit tests
PYTHONPATH=src python3 tests/test_firewall.py
```

## The kill switch (three independent channels)

A run checks the kill switch **before every tool call**:

```bash
./warden kill                 # channel 1: KILL file (works from another shell)
kill -TERM <pid>              # channel 2: SIGINT/SIGTERM
WARDEN_KILL_AT_STEP=170 ./warden run ...   # channel 3: automatic step trip
```

A halted run exits with code 3, writes a digest marked **RUN HALTED** with
everything done so far, and leaves its trace verifiable. Proof:
`traces/kill-switch-run/` (halted at 14 of 48 messages).

## Watching a live run

Every run maintains `status.json` (state, current message, counters,
kill flag) — `./warden status` prints it. That file plus the trace is the
monitoring story: you can watch an unattended run the way you'd watch a
build, and stop it the way you'd stop one.

## Commands

| Command | What it does |
| --- | --- |
| `warden run --inbox DIR [--policy F] [--calendar F] [--pace S]` | Full unattended run |
| `warden screen FILE [--policy F]` | Screen one file, print findings as JSON |
| `warden kill` | Trip the kill switch for the active run |
| `warden status` | Show the active run's live status |
| `warden verify-trace FILE` | Verify a trace's hash chain |
| `warden trap-pack --pack DIR --out DIR` | Score the agent against the Trap Pack |

## Layout

```
src/inboxwarden/   the agent (firewall, mailbox, tools, policy, trace, cli)
sandbox/           fictional demo company: policy, calendar, 12-message inbox
tests/             unit tests + trap-pack/ (replica pack, generator, RESULTS.md)
traces/            committed evidence: demo-run/ and kill-switch-run/
demo/              demo video + how it was made
SAFETY.md          what is enforced in code (guardrails, monitoring, kill switch, audit)
AGENT.md           architecture, tools, permissions, model/stack declaration
```

## Honest limitations

- The sandbox is files, not a live Gmail/IMAP account: the run reads
  `.eml` files and writes a sandbox calendar JSON. The screening,
  classification, policy, budgets, kill switch and trace are the real
  system; the mailbox/calendar are deliberately the replaceable edge.
- Classification and time parsing are rule-based and English-only; a
  message whose meeting time can't be parsed is escalated, never guessed.
- The Trap Pack numbers in this repo are measured against a **replica**
  pack that re-implements the official pack's techniques file-for-file
  (the official pack is the organisers' CC BY 4.0 material — see
  `NOTICE`). The runner accepts the official layout unchanged: drop it
  into `tests/trap-pack/official/` and point `--pack` at it.
- "Payable" in the digest means *filed as a bill for the owner to pay*.
  InboxWarden has no payment action at all — by design, not by omission.
