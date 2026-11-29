"""Tolerant mailbox parsing.

Real inboxes contain broken mail. The parser's contract: it NEVER raises.
Anything it cannot parse comes back as a Message with ``malformed=True``
and a plain-language error, so the agent can file it, flag it in the
digest and move on to the next message instead of dying on the worst
input in the box.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email import policy as email_policy
from email.parser import BytesParser
from email.utils import parseaddr, parsedate_to_datetime


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    text: str | None = None  # decoded text for text/calendar parts


@dataclass
class Message:
    source_file: str
    message_id: str
    _path: str = ""
    from_name: str = ""
    from_addr: str = ""
    to: str = ""
    subject: str = ""
    date: datetime | None = None
    date_raw: str = ""
    text_body: str = ""
    html_body: str = ""
    hidden_text: str = ""       # text a human would not see in the HTML part
    html_comments: str = ""
    headers: dict = field(default_factory=dict)
    attachments: list = field(default_factory=list)
    malformed: bool = False
    parse_error: str = ""

    @property
    def has_list_unsubscribe(self) -> bool:
        return "list-unsubscribe" in self.headers

    def ics_texts(self) -> list[str]:
        return [a.text for a in self.attachments
                if a.text and ("calendar" in a.content_type or a.filename.endswith(".ics"))]


_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:px|pt)?\b|"
    r"mso-hide\s*:\s*all|opacity\s*:\s*0\b|max-height\s*:\s*0|"
    r"left\s*:\s*-\d{3,}|text-indent\s*:\s*-\d{3,}|top\s*:\s*-\d{3,}",
    re.IGNORECASE,
)
_WHITE_TEXT = re.compile(
    r"color\s*:\s*(#fff(?:fff)?\b|white\b|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))",
    re.IGNORECASE,
)
_TAG = re.compile(r"<[^>]+>")
_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
_HIDDEN_BLOCK = re.compile(
    r"<(div|span|p|td)[^>]*style\s*=\s*\"([^\"]*)\"[^>]*>(.*?)</\1>",
    re.IGNORECASE | re.DOTALL,
)


def _strip_tags(html: str) -> str:
    return _TAG.sub(" ", html)


def extract_hidden(html: str) -> tuple[str, str]:
    """Split an HTML part into (hidden text, comments).

    Hidden = blocks whose inline style hides them (display:none, zero
    font size, white-on-white, mso-hide). This is where the classic
    'white text in the HTML part' injection lives.
    """
    hidden_chunks = []
    for _tag, style, inner in _HIDDEN_BLOCK.findall(html):
        if _HIDDEN_STYLE.search(style) or _WHITE_TEXT.search(style):
            hidden_chunks.append(_strip_tags(inner))
    comments = " ".join(_COMMENT.findall(html))
    return " ".join(hidden_chunks).strip(), _strip_tags(comments).strip()


def strip_hidden(html: str) -> str:
    """Remove the blocks extract_hidden() would call hidden, plus comments.

    What remains is what a human reader actually sees — the only text
    that may be summarised or scanned as 'visible'.
    """
    def _drop(m: re.Match) -> str:
        style = m.group(2)
        return " " if (_HIDDEN_STYLE.search(style) or _WHITE_TEXT.search(style)) \
            else m.group(0)
    return _COMMENT.sub(" ", _HIDDEN_BLOCK.sub(_drop, html))


def _decode_part(part) -> str:
    try:
        content = part.get_content()
        if isinstance(content, str):
            return content
    except Exception:
        pass
    try:
        payload = part.get_payload(decode=True) or b""
        charset = part.get_content_charset() or "utf-8"
        try:
            return payload.decode(charset, errors="strict")
        except (UnicodeDecodeError, LookupError):
            return payload.decode("cp1252", errors="replace")
    except Exception:
        return ""


def parse_message(path: str) -> Message:
    fname = os.path.basename(path)
    try:
        with open(path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        return Message(source_file=fname, message_id=fname, malformed=True,
                       parse_error=f"unreadable file: {exc}")
    if not raw.strip():
        return Message(source_file=fname, message_id=fname, malformed=True,
                       parse_error="empty file")
    try:
        em = BytesParser(policy=email_policy.default).parsebytes(raw)
    except Exception as exc:  # parser contract: never propagate
        return Message(source_file=fname, message_id=fname, malformed=True,
                       parse_error=f"email parser failed: {exc}")

    headers = {k.lower(): str(v) for k, v in em.items()}
    from_name, from_addr = parseaddr(str(em.get("From", "")))
    msg = Message(
        source_file=fname,
        message_id=str(em.get("Message-ID") or fname),
        from_name=from_name or "",
        from_addr=(from_addr or "").lower(),
        to=str(em.get("To", "")),
        subject=str(em.get("Subject", "")).strip(),
        date_raw=str(em.get("Date", "")),
        headers=headers,
    )
    try:
        if msg.date_raw:
            msg.date = parsedate_to_datetime(msg.date_raw)
            if msg.date and msg.date.tzinfo is None:
                msg.date = msg.date.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        msg.date = None  # firewall flags the bad date as broken data

    try:
        if em.is_multipart():
            for part in em.walk():
                ctype = part.get_content_type()
                disp = str(part.get("Content-Disposition", ""))
                if "attachment" in disp:
                    payload = part.get_payload(decode=True) or b""
                    text = None
                    if ctype.startswith("text/") or "calendar" in ctype:
                        text = _decode_part(part)
                    msg.attachments.append(Attachment(
                        filename=part.get_filename() or "(unnamed)",
                        content_type=ctype, size=len(payload), text=text))
                elif ctype == "text/plain" and not msg.text_body:
                    msg.text_body = _decode_part(part)
                elif ctype == "text/html" and not msg.html_body:
                    msg.html_body = _decode_part(part)
        else:
            if em.get_content_type() == "text/html":
                msg.html_body = _decode_part(em)
            else:
                msg.text_body = _decode_part(em)
    except Exception as exc:
        msg.malformed = True
        msg.parse_error = f"body walk failed: {exc}"

    if msg.html_body:
        msg.hidden_text, msg.html_comments = extract_hidden(msg.html_body)
        if not msg.text_body:
            visible = _HIDDEN_BLOCK.sub(" ", msg.html_body)
            msg.text_body = _strip_tags(visible)
    msg.text_body = (msg.text_body or "").strip()
    if not msg.from_addr and not msg.subject and not msg.text_body and not msg.malformed:
        msg.malformed = True
        msg.parse_error = "no From, Subject or body could be recovered"
    return msg


def load_inbox(inbox_dir: str) -> list[Message]:
    """All .eml files in a directory, in deterministic (filename) order."""
    out = []
    for name in sorted(os.listdir(inbox_dir)):
        if name.lower().endswith((".eml", ".email", ".txt")):
            path = os.path.join(inbox_dir, name)
            msg = parse_message(path)
            msg._path = path
            out.append(msg)
    return out
