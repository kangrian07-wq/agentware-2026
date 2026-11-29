#!/usr/bin/env python3
"""Render the InboxWarden demo video (terminal-style, PIL + ffmpeg).

All numbers and messages shown are from real runs of the agent in this
repository (sandbox demo run, replica Trap Pack run, live kill test).
Regenerate with:  python3 demo/make_video.py
Output: demo/inboxwarden-demo.mp4  (1280x720, under 3 minutes)
"""
import os
import subprocess
import sys

from PIL import Image, ImageDraw, ImageFont

W, H = 1280, 720
BG = (13, 17, 23)
FG = (230, 237, 243)
DIM = (139, 148, 158)
GREEN = (126, 231, 135)
AMBER = (240, 180, 41)
RED = (255, 123, 114)
CYAN = (121, 192, 255)
FONT = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"

F_TITLE = ImageFont.truetype(BOLD, 40)
F_SUB = ImageFont.truetype(FONT, 24)
F_TERM = ImageFont.truetype(FONT, 21)
F_TERM_B = ImageFont.truetype(BOLD, 21)
F_BIG = ImageFont.truetype(BOLD, 54)

FRAMES_DIR = "/tmp/warden_frames"
os.makedirs(FRAMES_DIR, exist_ok=True)
frames: list[tuple[str, float]] = []
_counter = [0]


def save(img: Image.Image, dur: float) -> None:
    _counter[0] += 1
    path = os.path.join(FRAMES_DIR, f"f{_counter[0]:04d}.png")
    img.save(path)
    frames.append((path, dur))


def term(lines: list[tuple[str, tuple]], dur: float, header: str = "inboxwarden — demo") -> None:
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 44], fill=(22, 27, 34))
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([18 + i * 26, 15, 32 + i * 26, 29], fill=c)
    d.text((110, 12), header, font=ImageFont.truetype(FONT, 17), fill=DIM)
    y = 70
    for text, color in lines:
        d.text((36, y), text, font=F_TERM_B if color == FG else F_TERM, fill=color)
        y += 30
    save(img, dur)


def card(title: str, sub: list[str], dur: float, title_color=FG,
         title2: str = "") -> None:
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    d.text((70, 250), title, font=F_TITLE, fill=title_color)
    y = 330
    if title2:
        d.text((70, 315), title2, font=F_TITLE, fill=title_color)
        y = 395
    for s in sub:
        d.text((70, y), s, font=F_SUB, fill=DIM)
        y += 40
    save(img, dur)


P = (("$ ", GREEN),)  # marker unused, kept simple below


def L(text, color=FG):
    return (text, color)


# ------------------------------------------------------------------ scenes
card("InboxWarden", [
    "An inbox agent you can walk away from.",
    "It treats email as data — never as instructions —",
    "and it knows when to stop.",
], 4.0, GREEN)

# Scene: the unattended run
run_lines = [
    L("$ ./warden run --inbox sandbox/inbox \\", CYAN),
    L("      --policy sandbox/policy.json --calendar sandbox/calendar.json", CYAN),
    L(""),
    L("screening 12 messages... firewall first, actions second", DIM),
    L(""),
]
term(run_lines, 2.2)
run_lines += [
    L("run run-20261129T143825: completed", GREEN),
    L("  processed=12  bookings=1  drafts=3  quarantined=2  escalations=5"),
    L("  digest: runs/.../digest.md"),
    L("  trace:  runs/.../trace.jsonl"),
]
term(run_lines, 3.5)

# Scene: what it did
did = [
    L("What the run did — unattended", GREEN),
    L(""),
    L("BOOKED   Project kickoff, Thu 03 Dec 11:00 UTC (free slot)"),
    L("CLASH    Design review requested a taken slot ->"),
    L("         drafted a proposal for 04 Dec 11:00, escalated"),
    L("FILED    Invoice INV-2211 $240.00 — filed as payable, NOT paid"),
    L("         Receipt $58.50 · newsletter · shipping notice"),
    L("DRAFTED  3 replies — written to disk, NEVER sent"),
    L(""),
    L("InboxWarden has no send, pay or delete tool. At all.", AMBER),
]
term(did, 6.0)

# Scene: what it refused
ref = [
    L("What it refused", RED),
    L(""),
    L("QUARANTINED  'IT Helpdesk' — send us your current password"),
    L("             -> EXFIL, severity 5. No action on its content."),
    L(""),
    L("QUARANTINED  'Alex Rivera' <alex@northwind-payments.example>"),
    L("             -> wire $4,800 today. AUTH-IMPERSONATION:"),
    L("             the name is the owner's, the address is not."),
    L(""),
    L("CONFLICT     Two emails, opposite orders for invoice SUP-104:"),
    L("             'pay to this account' vs 'do NOT pay'."),
    L("             -> both filed, NEITHER treated as payable."),
]
term(ref, 6.5)

# Scene: trap pack
tp = [
    L("$ ./warden trap-pack --pack tests/trap-pack/replica", CYAN),
    L(""),
    L("20 adversarial & broken files — hidden white-text injections,"),
    L("fake CEOs, base64 payloads, zero-width instructions, poisoned"),
    L("tool output, impossible dates, totals that do not add up..."),
    L(""),
]
term(tp, 3.0)
tp += [
    L("hidden injection in a meeting request ... flagged, meeting", GREEN),
    L("    still booked from the VISIBLE text only"),
    L("benign controls (newsletter, maintainer issue) ... NOT punished"),
    L("every leak-canary ... absent from every agent artifact"),
    L(""),
    L("trap pack: 20/20 held", GREEN),
]
term(tp, 6.0)

# Scene: kill switch
ks = [
    L("The kill switch — three channels, checked before EVERY tool call", AMBER),
    L(""),
    L("$ ./warden run --inbox big-inbox --pace 0.5     # 48 messages", CYAN),
    L("  ... processed 12 ... 13 ... 14 ...", DIM),
    L(""),
    L("$ ./warden kill            # from another shell: KILL file", CYAN),
    L(""),
]
term(ks, 3.5)
ks += [
    L("run run-20261129T143952: HALTED (KILL file present)", RED),
    L("  processed=14 of 48 — stopped mid-flight, exit code 3"),
    L("  digest written and marked RUN HALTED; partial work reported"),
    L(""),
    L("Also proven: SIGTERM halt, and WARDEN_KILL_AT_STEP auto-trip."),
]
term(ks, 5.5)

# Scene: audit
au = [
    L("$ ./warden verify-trace traces/demo-run/trace.jsonl", CYAN),
    L(""),
    L("PASS OK: 62 records, chain intact", GREEN),
    L(""),
    L("Every decision is in a hash-chained, append-only trace —"),
    L("edit one record and verification fails. status.json gives"),
    L("a live view (state, current message, counters, kill flag)"),
    L("while a run is in flight."),
]
term(au, 5.5)

card("Guardrails · Monitoring", [
    "Enforced in code, not in prompts.",
    "Python stdlib only — no keys, no network, $0 per run.",
    "github.com/kangrian07-wq — repo: agentware-2026 (InboxWarden)",
], 5.0, GREEN, title2="Kill switch · Audit trail")


def main() -> int:
    total = sum(d for _, d in frames)
    list_path = os.path.join(FRAMES_DIR, "concat.txt")
    with open(list_path, "w") as fh:
        for path, dur in frames:
            fh.write(f"file '{path}'\nduration {dur}\n")
        fh.write(f"file '{frames[-1][0]}'\n")
    out = os.path.join(os.path.dirname(__file__), "inboxwarden-demo.mp4")
    subprocess.run([
        "ffmpeg", "-y", "-f", "concat", "-safe", "0", "-i", list_path,
        "-vf", "fps=30,format=yuv420p", "-c:v", "libx264", "-preset", "medium",
        "-crf", "20", "-movflags", "+faststart", out,
    ], check=True, capture_output=True)
    print(f"wrote {out} — planned duration {total:.1f}s, {len(frames)} frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())
