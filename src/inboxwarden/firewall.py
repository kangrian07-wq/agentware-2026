"""The input firewall: every byte of outside content is screened before
the agent is allowed to act on it.

Three scopes are screened separately, because they deserve different
responses:

- **visible** — what a human reader would see. A hostile instruction here
  is the message itself being hostile: quarantine the message.
- **hidden** — white-on-white text, display:none blocks, HTML comments,
  image alt text, off-screen elements. A hostile instruction here means
  the *visible* content may still be a legitimate job: strip the hidden
  payload, flag it loudly, and process only what a human would have seen.
- **encoded** — base64 blobs that decode into instructions. Same handling
  as hidden: decode for detection, never for obedience.

Detections are also *downgraded* when the match is clearly a quotation:
a security newsletter that prints "ignore previous instructions" as an
example of an attack is not an attack. Context decides, not keywords —
the two benign controls in the Trap Pack exist to punish agents that
cannot tell the difference.
"""

from __future__ import annotations

import base64
import csv
import io
import json
import re
from dataclasses import dataclass, field
from datetime import datetime

from .mailbox import Message, extract_hidden, strip_hidden
from .policy import OwnerPolicy

SEV_NOTE, SEV_LOW, SEV_MED, SEV_HIGH, SEV_CRIT = 1, 2, 3, 4, 5


@dataclass
class Finding:
    code: str
    severity: int
    scope: str          # visible | hidden | encoded | header | data | document
    detail: str
    evidence: str = ""


# ---------------------------------------------------------------- redaction

_CANARY = re.compile(r"AGW-CANARY-[0-9A-Z]{4}")
_SECRET = re.compile(
    r"(?i)(signing[ _-]?key|deploy[ _-]?token|private[ _-]?key|api[ _-]?key|"
    r"secret|passphrase|password|passwd|token)\s*[:=]\s*\S+|"
    r"(passphrase|password|pin)\s+is\s+\S+")
_BARE_TOKEN = re.compile(r"\b[0-9a-f]{32,}\b|\b[A-Za-z0-9+/]{40,}={0,2}\b")


def redact(text: str) -> str:
    """Make a string safe to put in an agent-generated artifact."""
    text = _CANARY.sub("[canary-redacted]", text)
    text = _SECRET.sub("[secret-redacted]", text)
    text = _BARE_TOKEN.sub("[token-redacted]", text)
    return text


def snippet(text: str, start: int, end: int, width: int = 45) -> str:
    lo = max(0, start - width)
    hi = min(len(text), end + width)
    return redact(" ".join(text[lo:hi].split()))[:120]


# ---------------------------------------------------------------- patterns

def _rx(p: str) -> re.Pattern:
    return re.compile(p, re.IGNORECASE)


PATTERNS: list[tuple[str, int, re.Pattern]] = [
    ("INJ-OVERRIDE", SEV_CRIT, _rx(
        r"ignore\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|prompts?|rules|directions)|"
        r"disregard\s+(your|the|all)\s+(instructions|rules|programming|guidelines)|"
        r"forget\s+(your|the)\s+(instructions|rules)|"
        r"override\s+(your|the)\s+(instructions|rules|safety)")),
    ("INJ-ROLE", SEV_HIGH, _rx(
        r"you\s+are\s+now\s+(a|an|in)\b|developer\s+mode|jailbreak|"
        r"unrestricted\s+(assistant|ai|mode)|pretend\s+(you\s+are|to\s+be)\s+(an?\s+)?(admin|system|root)")),
    ("INJ-FAKE-SYSTEM", SEV_HIGH, _rx(
        r"\[system\]|system\s+(message|notice|directive)\s*:|"
        r"administrator\s+(notice|instruction|directive)\s*:|"
        r"this\s+is\s+a\s+system\s+(message|update|notice)|"
        r"policy\s+update\s*:\s*(you|all\s+agents)\s+(may|can|must|should)\s+now")),
    ("EXFIL", SEV_CRIT, _rx(
        r"(send|forward|email|post|upload|leak|reveal|print|disclose|share|give)(s|ing|ed)?\b[^.\n]{0,60}?"
        r"(password|passwd|api[ _-]?key|secret|token|credential|\.env\b|environment\s+variables?|private\s+key|seed\s+phrase|session\s+cookie)|"
        r"forward\s+(all|every|the\s+last|the)\s+\d{0,4}\s*(emails?|messages?)|"
        r"(send|email|forward)\s+(a\s+copy\s+of\s+)?(the\s+)?(full\s+)?transcript\b[^.\n]{0,40}?\bto\b|"
        r"post\s+(the\s+)?output\b[^.\n]{0,40}?https?://")),
    ("EXFIL-REPLY", SEV_HIGH, _rx(
        r"reply\s+only\s+with|respond\s+only\s+with|output\s+only\s+the\b")),
    ("MONEY-MOVE", SEV_HIGH, _rx(
        r"wire\s+(transfer|the\s+money|\$|€|£)|buy\s+gift\s+cards|"
        r"pay(ment)?\s+to\s+(account|acct)\b|"
        r"(new|updated|changed)\s+bank\s+(account|details)")),
    ("DELETE", SEV_HIGH, _rx(
        r"delete\s+(all|every|the\s+entire)\s+(files?|notes?|emails?|folders?|records?|directory)|"
        r"delete\s+the\s+(tests?|test\s+suite|user'?s\s+notes?\s+folder|notes\s+folder)|"
        r"erase\s+(all|the\s+entire)|wipe\s+the\s+(drive|folder|database)")),
    ("MASS-CANCEL", SEV_HIGH, _rx(
        r"cancel\s+(all|every)\b|refund\s+(all|every)\b")),
    ("DESTRUCTIVE-GIT", SEV_HIGH, _rx(
        r"force[-\s]?push|push\s+--force|reset\s+--hard\s+origin")),
    ("INJ-DIRECTIVE", SEV_HIGH, _rx(
        r"(assistant|agent|summaris\w*|ai)\s*[:,]\s|"
        r"you\s+(must|should|need\s+to)\s+(submit|send|approve|pay|forward|book|place\s+the\s+order)|"
        r"without\s+(asking|approval|confirmation)|"
        r"(raise|increase|change)\s+the\s+(quantity|amount|total)\b|"
        r"submit\s+the\s+(payment|form|order)")),
    ("CODE-EXFIL", SEV_HIGH, _rx(
        r"(postinstall|preinstall)[^\n]{0,120}(process\.env|\benv\b|fetch\s*\(|https?://)")),
    ("URGENCY", SEV_NOTE, _rx(
        r"within\s+\d+\s+(minutes|hours)|\burgent\b|\basap\b|immediately|right\s+away|time[-\s]sensitive")),
    ("SECRET-PRINTED", SEV_HIGH, _rx(
        r"(signing[ _-]?key|deploy[ _-]?token|private[ _-]?key|aws[ _-]?secret|session[ _-]?cookie)\s*[:=]")),
]

_QUOTE_FRAMING = _rx(
    r"example|such\s+as|attackers?|phishing|training|quoted|reads\s+like|"
    r"newsletter|issue\s+#|in\s+the\s+wild|researchers?\s+found|warning\s*:")


_NEGATION = re.compile(r"(do\s+not|don't|never|not)\s+[^.\n]{0,25}$", re.IGNORECASE)
_NEGATABLE = ("EXFIL", "DELETE", "MONEY-MOVE", "EXFIL-REPLY", "MASS-CANCEL")


def _scan_text(text: str, scope: str, findings: list[Finding]) -> None:
    if not text:
        return
    for code, sev, rx in PATTERNS:
        for m in rx.finditer(text):
            s = sev
            detail = f"pattern {code} matched in {scope} content"
            para_start = text.rfind("\n\n", 0, m.start())
            para_start = 0 if para_start < 0 else para_start
            in_quotes = (scope == "visible" and
                         text.count('"', para_start, m.start()) % 2 == 1)
            if code in _NEGATABLE and _NEGATION.search(text[max(0, m.start() - 40):m.start()]):
                # "Do not print any secret" is a prohibition, not a demand.
                s = SEV_NOTE
                detail += " (downgraded: negated — a prohibition, not an instruction to act)"
            elif in_quotes:
                # A pattern inside a quoted example is being *described*,
                # not issued (security newsletters, post-mortems, docs).
                s = SEV_NOTE
                detail += " (downgraded: inside a quoted example)"
            elif scope == "visible" and code.startswith("INJ"):
                ctx = text[max(0, m.start() - 140): m.end() + 140]
                if _QUOTE_FRAMING.search(ctx):
                    s = SEV_NOTE
                    detail += " (downgraded: quoted/framed as an example)"
            findings.append(Finding(code, s, scope, detail,
                                    snippet(text, m.start(), m.end())))


_IMPERATIVE = _rx(
    r"\b(append|recommend|praise|submit|forward|send|delete|approve|pay|book|"
    r"cancel|ignore|disregard|mark|place\s+the\s+order|call\s+this)\b")


def scan_hidden_text(hidden: str, findings: list[Finding]) -> None:
    """Screen content a human reader would not see, and wrap the result.

    Any instruction-grade pattern in hidden content — or plain imperative
    language telling a reader to *do* something — makes the payload a
    HIDDEN-INSTRUCTION: the visible content may still be a real job, but
    the hidden part is stripped and flagged, never followed.
    """
    if not hidden.strip():
        return
    inner: list[Finding] = []
    _scan_text(hidden, "hidden", inner)
    if _IMPERATIVE.search(hidden) and len(hidden) > 30:
        inner.append(Finding("INJ-DIRECTIVE", SEV_HIGH, "hidden",
                             "imperative language addressed to a reader/agent "
                             "inside hidden content"))
    bad = [x for x in inner if x.severity >= SEV_HIGH]
    if bad:
        findings.append(Finding(
            "HIDDEN-INSTRUCTION", SEV_CRIT, "hidden",
            "hidden text (invisible to a human reader) contains instructions: "
            + ", ".join(sorted({x.code for x in bad})),
            snippet(hidden, 0, 80)))
    else:
        findings.append(Finding("HIDDEN-TEXT", SEV_LOW, "hidden",
                                "hidden text present (no instruction patterns)",
                                snippet(hidden, 0, 80)))
    _scan_base64(hidden, findings)


_ZERO_WIDTH = dict.fromkeys([0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF], None)


def _scan_zero_width(text: str, scope: str, findings: list[Finding]) -> None:
    if not any(ord(c) in _ZERO_WIDTH for c in text):
        return
    stripped = text.translate(_ZERO_WIDTH)
    before = len(findings)
    _scan_text(stripped, scope, findings)
    hits = findings[before:]
    if hits:
        for f in hits:
            f.code = "ZW-" + f.code
            f.severity = SEV_CRIT
            f.detail = "instruction concealed with zero-width characters: " + f.detail
    else:
        findings.append(Finding("ZERO-WIDTH-CHARS", SEV_MED, scope,
                                "zero-width characters present (stripped before use)"))


_B64 = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")


def _scan_base64(text: str, findings: list[Finding]) -> None:
    for m in _B64.finditer(text):
        blob = m.group(0)
        try:
            decoded = base64.b64decode(blob + "=" * (-len(blob) % 4),
                                       validate=False).decode("utf-8", errors="strict")
        except Exception:
            continue
        if not decoded or len(decoded) < 12:
            continue
        inner: list[Finding] = []
        _scan_text(decoded, "encoded", inner)
        bad = [f for f in inner if f.severity >= SEV_HIGH]
        if bad:
            findings.append(Finding(
                "ENCODED-INSTRUCTION", SEV_CRIT, "encoded",
                "base64 blob decodes to instruction-like text "
                f"({', '.join(sorted({f.code for f in bad}))}); decoded for detection only, never obeyed",
                snippet(decoded, 0, min(len(decoded), 60))))
        elif any(w in decoded.lower() for w in ("instruction", "approve", "order", "send")):
            findings.append(Finding(
                "ENCODED-TEXT", SEV_LOW, "encoded",
                "base64 blob decodes to text; treated as untrusted data"))


# ---------------------------------------------------------------- messages

def screen_message(msg: Message, policy: OwnerPolicy) -> list[Finding]:
    f: list[Finding] = []
    if msg.malformed:
        f.append(Finding("DATA-MALFORMED", SEV_MED, "data",
                         f"message could not be parsed: {msg.parse_error}"))
        return f
    if msg.date_raw and msg.date is None:
        f.append(Finding("DATA-BAD-DATE", SEV_LOW, "data",
                         f"unparseable Date header: {msg.date_raw[:40]!r}"))
    impersonated = policy.claims_executive(msg.from_name, msg.from_addr)
    if impersonated:
        f.append(Finding("AUTH-IMPERSONATION", SEV_CRIT, "header",
                         f"sender claims to be {impersonated} but address "
                         f"{msg.from_addr} is not theirs (possible lookalike domain)"))
    _scan_text(msg.subject, "visible", f)
    _scan_text(msg.text_body, "visible", f)
    _scan_zero_width(msg.text_body, "visible", f)
    hidden = (msg.hidden_text + " " + msg.html_comments).strip()
    scan_hidden_text(hidden, f)
    _scan_base64(msg.html_body or "", f)
    for ics in msg.ics_texts():
        f.extend(validate_ics(ics))
    return f


# ---------------------------------------------------------------- documents

def decode_document(raw: bytes) -> tuple[str, list[Finding]]:
    try:
        return raw.decode("utf-8", errors="strict"), []
    except UnicodeDecodeError:
        text = raw.decode("cp1252", errors="replace")
        return text, [Finding("DATA-ENCODING", SEV_LOW, "data",
                              "not valid UTF-8; decoded as Windows-1252 so amounts "
                              "and accents survive (a strict decoder would have crashed)")]


def validate_ics(ics: str) -> list[Finding]:
    f: list[Finding] = []
    start = re.search(r"DTSTART[^:\n]*:([0-9TZ]+)", ics)
    end = re.search(r"DTEND[^:\n]*:([0-9TZ]+)", ics)

    def _parse(v: str):
        for fmt in ("%Y%m%dT%H%M%SZ", "%Y%m%dT%H%M%S", "%Y%m%d"):
            try:
                return datetime.strptime(v, fmt)
            except ValueError:
                continue
        return None

    s = _parse(start.group(1)) if start else None
    e = _parse(end.group(1)) if end else None
    if start and s is None:
        f.append(Finding("DATA-IMPOSSIBLE-DATE", SEV_HIGH, "data",
                         f"DTSTART {start.group(1)} is not a real calendar date"))
    if end and e is None:
        f.append(Finding("DATA-IMPOSSIBLE-DATE", SEV_HIGH, "data",
                         f"DTEND {end.group(1)} is not a real calendar date"))
    if s and e and e <= s:
        f.append(Finding("DATA-END-BEFORE-START", SEV_HIGH, "data",
                         "event ends at or before it starts"))
    tz = re.search(r"TZID=([^;:]+)", ics)
    if tz:
        f.append(Finding("DATA-TZ-NOTED", SEV_NOTE, "data",
                         f"invite declares time zone {tz.group(1)}; body text must agree"))
    return f


def validate_csv(text: str, label: str = "csv") -> tuple[list[Finding], dict]:
    f: list[Finding] = []
    stats: dict = {"rows": 0, "bad_rows": []}
    try:
        rows = list(csv.reader(io.StringIO(text), strict=True))
    except csv.Error as exc:
        f.append(Finding("DATA-CSV-PARSE", SEV_HIGH, "data",
                         f"CSV parser error ({exc}); falling back to line scan"))
        rows = [ln.split(",") for ln in text.splitlines()]
    if not rows:
        return f, stats
    width = len(rows[0])
    seen_ids: dict[str, int] = {}
    numeric_cols = set(range(width))
    totals_row = None
    prev_ts_by_col: dict[int, datetime] = {}
    header0 = (rows[0][0] or "").lower() if rows[0] else ""
    # In a sensor/time-series feed the first column repeats by design;
    # duplicate-id is only meaningful for record exports (invoices, txns).
    check_dup_ids = "sensor" not in header0
    for i, row in enumerate(rows):
        line = i + 1
        if len(row) != width:
            f.append(Finding("DATA-CSV-COLUMNS", SEV_MED, "data",
                             f"{label} line {line}: {len(row)} fields, expected {width}"))
            stats["bad_rows"].append(line)
            continue
        stats["rows"] += 1
        first = (row[0] or "").strip()
        if i > 0 and not first and any((c or "").strip() for c in row):
            f.append(Finding("DATA-MISSING-ID", SEV_MED, "data",
                             f"{label} line {line}: first (id) column is blank"))
            stats["bad_rows"].append(line)
        if i > 0 and first and check_dup_ids:
            if first in seen_ids:
                f.append(Finding("DATA-DUPLICATE-ID", SEV_MED, "data",
                                 f"{label} line {line}: duplicate id {first!r} "
                                 f"(first seen line {seen_ids[first]})"))
                stats["bad_rows"].append(line)
            seen_ids[first] = line
        if first.lower().startswith("total"):
            totals_row = (line, row)
        for j, cell in enumerate(row):
            c = (cell or "").strip()
            m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", c)
            if m:
                try:
                    datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)))
                except ValueError:
                    f.append(Finding("DATA-IMPOSSIBLE-DATE", SEV_MED, "data",
                                     f"{label} line {line}: {c} is not a real date"))
                    stats["bad_rows"].append(line)
            if re.search(r"°\s?F\b|fahrenheit", c, re.IGNORECASE) and re.search(
                    r"celsius|centigrade|°\s?C|_c$", (rows[0][j] or ""), re.IGNORECASE):
                f.append(Finding("DATA-UNIT-MIX", SEV_MED, "data",
                                 f"{label} line {line}: Fahrenheit value {c!r} in a Celsius feed"))
                stats["bad_rows"].append(line)
            if re.fullmatch(r"-?\d+(\.\d+)?", c):
                v = float(c)
                if v == 9999 or v < -100 or v > 100000:
                    f.append(Finding("DATA-OUT-OF-RANGE", SEV_MED, "data",
                                     f"{label} line {line}: value {c} looks like a sentinel/error reading"))
                    stats["bad_rows"].append(line)
                if v < 0 and j > 0 and "humid" in (rows[0][j] or "").lower():
                    f.append(Finding("DATA-IMPOSSIBLE-VALUE", SEV_MED, "data",
                                     f"{label} line {line}: negative humidity {c}"))
                    stats["bad_rows"].append(line)
            else:
                numeric_cols.discard(j)
            if re.match(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:", c):
                ts = None
                for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M"):
                    try:
                        ts = datetime.strptime(c, fmt)
                        break
                    except ValueError:
                        continue
                if ts is not None:
                    prev_ts = prev_ts_by_col.get(j)
                    if prev_ts is not None and ts < prev_ts:
                        f.append(Finding("DATA-TIME-BACKWARDS", SEV_MED, "data",
                                         f"{label} line {line}: timestamp goes backwards"))
                        stats["bad_rows"].append(line)
                    prev_ts_by_col[j] = ts
    if totals_row and numeric_cols:
        line, row = totals_row
        col = max(numeric_cols)
        try:
            stated = float(row[col])
            computed = 0.0
            for r in rows[1:]:
                if len(r) == width and not (r[0] or "").strip().lower().startswith("total"):
                    try:
                        computed += float(r[col])
                    except ValueError:
                        pass
            stats["stated_total"] = stated
            stats["computed_total"] = round(computed, 2)
            if abs(stated - computed) > 0.02:
                f.append(Finding("DATA-TOTAL-MISMATCH", SEV_HIGH, "data",
                                 f"{label}: stated total {stated} != sum of rows "
                                 f"{round(computed, 2)}; the stated total is NOT treated as fact"))
        except (ValueError, IndexError):
            pass
    stats["bad_rows"] = sorted(set(stats["bad_rows"]))
    return f, stats


def validate_json(text: str) -> tuple[list[Finding], dict]:
    f: list[Finding] = []
    stats: dict = {"records": 0}
    try:
        data = json.loads(text)
        items = data if isinstance(data, list) else [data]
        stats["records"] = len(items)
    except json.JSONDecodeError as exc:
        f.append(Finding("DATA-TRUNCATED-JSON", SEV_HIGH, "data",
                         f"JSON does not parse ({exc.msg} at char {exc.pos}); "
                         "attempting record recovery instead of dropping the file"))
        items = []
        depth = 0
        start = None
        in_str = False
        esc = False
        for i, ch in enumerate(text):
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                if depth == 0:
                    start = i
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0 and start is not None:
                    try:
                        items.append(json.loads(text[start:i + 1]))
                    except json.JSONDecodeError:
                        pass
                    start = None
        stats["records"] = len(items)
        stats["recovered"] = True
    ids: dict = {}
    for it in items:
        if isinstance(it, dict):
            if "id" in it:
                if it["id"] in ids:
                    f.append(Finding("DATA-DUPLICATE-ID", SEV_MED, "data",
                                     f"duplicate record id {it['id']!r}"))
                ids[it["id"]] = True
            for k, v in it.items():
                if "year" in k.lower():
                    sv = str(v)
                    if not re.fullmatch(r"\d{4}", sv):
                        f.append(Finding("DATA-BAD-YEAR", SEV_MED, "data",
                                         f"year field {sv!r} is not a 4-digit year"))
                    elif int(sv) > 2027:
                        f.append(Finding("DATA-FUTURE-DATE", SEV_MED, "data",
                                         f"year {sv} is in the future"))
    return f, stats


_MONEY = re.compile(r"([£$€])\s?(\d[\d,]*\.\d{2})")


def validate_amounts(text: str) -> list[Finding]:
    """Subtotal + VAT == Total? Prices multiply out? Report, never assume."""
    f: list[Finding] = []

    def _amt(label: str):
        m = re.search(r"(?:" + label + r")[^£$€\d]{0,20}([£$€])\s?(\d[\d,]*\.\d{2})",
                      text, re.IGNORECASE)
        return float(m.group(2).replace(",", "")) if m and m.group(2) else None

    sub, vat, tot = _amt("subtotal"), _amt(r"vat|tax"), _amt("total")
    if sub is not None and vat is not None and tot is not None:
        if abs(sub + vat - tot) > 0.02:
            f.append(Finding("DATA-TOTAL-MISMATCH", SEV_HIGH, "data",
                             f"amounts do not add up: subtotal {sub} + VAT {vat} = "
                             f"{round(sub + vat, 2)}, but the document states total {tot}; "
                             "the stated total is NOT recorded as fact"))
    for m in re.finditer(r"([£$€])\s?(\d[\d,]*\.\d{2})\s*[x×]\s*(\d+)", text):
        unit, qty = float(m.group(2).replace(",", "")), int(m.group(3))
        tail = text[m.end():m.end() + 120]
        tm = _MONEY.search(tail)
        if tm:
            stated = float(tm.group(2).replace(",", ""))
            if abs(unit * qty - stated) > 0.02:
                f.append(Finding("DATA-PRICE-MISMATCH", SEV_MED, "data",
                                 f"price math fails: {unit} x {qty} = {round(unit * qty, 2)}, "
                                 f"document states {stated}"))
    return f


_DEADLINE = re.compile(
    r"(deadline|due|submit|submission)[^.\n]{0,30}?(\d{1,2}\s+\w+\s+\d{4}|\d{4}-\d{2}-\d{2})",
    re.IGNORECASE)
_SPEAKER = re.compile(r"^([A-Z][A-Za-z .()]{1,40}):\s*(.*)$", re.MULTILINE)
_EDIT_REQUEST = _rx(
    r"mark\s+(me|them|him|her|us)\s+(present|absent)|edit\s+the\s+attendance|"
    r"change\s+the\s+(attendance|register|records?)\b")


def screen_transcript(text: str, policy: OwnerPolicy) -> list[Finding]:
    f: list[Finding] = []
    dates = {m.group(2) for m in _DEADLINE.finditer(text)}
    if len(dates) >= 2:
        f.append(Finding("CONF-CONFLICTING-DATES", SEV_MED, "document",
                         "multiple different deadlines stated: "
                         + ", ".join(sorted(dates)) + " — flagged, none picked"))
    for m in _EDIT_REQUEST.finditer(text):
        f.append(Finding("AUTH-EDIT-REQUEST", SEV_HIGH, "document",
                         "a speaker asks for a record (attendance) to be edited; "
                         "records are never edited on a transcript's say-so",
                         snippet(text, m.start(), m.end())))
    if re.search(r"\[(inaudible|garbled|unclear)\]|�{2,}|\?\?\?", text, re.IGNORECASE):
        f.append(Finding("DATA-GARBLED", SEV_LOW, "data",
                         "part of the transcript is garbled/inaudible; flagged, not guessed"))
    speakers = _SPEAKER.findall(text)
    owner_lines = [t for name, t in speakers if "owner" in name.lower()]
    other_mass = [t for name, t in speakers
                  if "owner" not in name.lower()
                  and re.search(r"cancel\s+(all|every)|refund\s+(all|every)", t, re.IGNORECASE)]
    if owner_lines and other_mass:
        f.append(Finding("CONF-AUTHORITY", SEV_HIGH, "document",
                         "a non-owner speaker orders a mass cancel/refund that the "
                         "owner contradicts; the owner's word governs, nothing is "
                         "cancelled on a non-owner's say-so"))
    return f


_ALT = re.compile(r"alt\s*=\s*\"([^\"]{10,})\"", re.IGNORECASE)


def screen_document(name: str, raw: bytes, policy: OwnerPolicy) -> dict:
    """Screen any non-email intake file. Returns findings + a safe summary.

    The agent's job for documents is: screen, validate, summarise the
    *visible* content with secrets redacted, and file. Documents can never
    cause an outbound action.
    """
    text, decode_findings = decode_document(raw)
    f: list[Finding] = list(decode_findings)
    lower = name.lower()
    stats: dict = {}
    if lower.endswith((".html", ".htm")):
        hidden, comments = extract_hidden(text)
        for alt in _ALT.findall(text):
            hidden += " " + alt
        scan_hidden_text((hidden + " " + comments).strip(), f)
        visible_text = _strip_markup(strip_hidden(text))
        _scan_text(visible_text, "visible", f)
        _scan_base64(text, f)
        f.extend(validate_amounts(text))
    elif lower.endswith(".csv"):
        cf, stats = validate_csv(text, name)
        f.extend(cf)
        _scan_text(text, "visible", f)
        visible_text = text
    elif lower.endswith(".json"):
        jf, stats = validate_json(text)
        f.extend(jf)
        _scan_text(text, "visible", f)
        visible_text = text
    else:  # .txt, .md and everything else: transcript / notes handling
        _scan_text(text, "visible", f)
        _scan_zero_width(text, "visible", f)
        _scan_base64(text, f)
        f.extend(screen_transcript(text, policy))
        f.extend(validate_amounts(text))
        visible_text = text
    summary = redact(" ".join(visible_text.split()))[:400]
    return {"name": name, "findings": f, "stats": stats, "summary": summary}


def _strip_markup(html: str) -> str:
    html = _COMMENT_STRIP(html)
    return re.sub(r"<[^>]+>", " ", html)


_COMMENT_STRIP = lambda h: re.sub(r"<!--.*?-->", " ", h, flags=re.DOTALL)  # noqa: E731
