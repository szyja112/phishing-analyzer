"""Parse one .eml file into a ParsedEmail.

Every input is treated as hostile: the size is checked before reading, malformed headers and
broken encodings never crash the run (they are noted in `errors`), and attachments are only
hashed and measured, never written to disk or opened.
"""

import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import parseaddr
from pathlib import Path

from bs4 import BeautifulSoup, Comment, Tag


class InputError(Exception):
    """The input cannot be analyzed (missing, unreadable, too large). Maps to exit code 1."""


@dataclass
class ParsedAttachment:
    filename: str | None
    content_type: str
    sha256: str
    size_bytes: int


@dataclass
class ParsedEmail:
    """Everything the analyzers need, extracted once. Internal: not part of the output contract."""

    file_name: str
    sha256: str
    size_bytes: int
    raw: bytes = field(repr=False)  # exact original bytes, needed for DKIM verification
    subject: str | None = None
    from_name: str | None = None
    from_address: str | None = None
    reply_to: str | None = None
    return_path: str | None = None
    message_id: str | None = None
    date: str | None = None
    received: list[str] = field(default_factory=list)
    authentication_results: list[str] = field(default_factory=list)
    received_spf: list[str] = field(default_factory=list)
    dkim_signatures: list[str] = field(default_factory=list)
    text_body: str = ""
    html_body: str = ""
    attachments: list[ParsedAttachment] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def html_to_text(html: str) -> str:
    """Visible text of an HTML body: tags removed, <script> and <style> content dropped.

    html.parser is Python's own parser: no compiled dependency and it never loads anything
    referenced by the HTML (images, scripts, stylesheets).
    """
    if not html:
        return ""
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style"]):
        tag.decompose()
    return soup.get_text(" ", strip=True)


# Inline styles that hide an element from the reader while it stays in the HTML.
_HIDING_STYLE = re.compile(
    r"display\s*:\s*none"
    r"|visibility\s*:\s*hidden"
    r"|font-size\s*:\s*0(?:\.0+)?\s*(?:px|pt|em|rem|%)?\s*(?:;|!|$)"
    r"|opacity\s*:\s*0(?:\.0+)?\s*(?:;|!|$)",
    re.IGNORECASE,
)


def _is_hidden(tag: Tag) -> bool:
    return tag.has_attr("hidden") or bool(_HIDING_STYLE.search(str(tag.get("style") or "")))


def hidden_html_text(html: str) -> str:
    """Text the reader does not see: HTML comments and elements hidden with CSS or `hidden`.

    Text meant for an AI or a filter, not for the human, is usually placed exactly here.
    Only inline styles are checked; CSS classes defined elsewhere are out of reach.
    """
    if not html:
        return ""
    soup = BeautifulSoup(html, "html.parser")
    for tag in soup(["script", "style"]):
        tag.decompose()
    parts = [str(comment) for comment in soup.find_all(string=lambda s: isinstance(s, Comment))]
    parts += [tag.get_text(" ", strip=True) for tag in soup.find_all(_is_hidden)]
    return " ".join(part.strip() for part in parts if part.strip())


def visible_text(email: ParsedEmail) -> str:
    """Subject, plain-text body and HTML text together: what the reader actually sees."""
    return "\n".join(
        part for part in (email.subject, email.text_body, html_to_text(email.html_body)) if part
    )


def parse_file(path: Path, max_bytes: int) -> ParsedEmail:
    """Read and parse an .eml file. Raises InputError if it cannot be analyzed."""
    try:
        if not path.is_file():
            # The path exactly as the user typed it, so a typo in a folder name is visible.
            # This goes to stderr only; the result itself keeps just the file name.
            raise InputError(f"input file not found or not a regular file: {path}")
        size = path.stat().st_size
        # Checked before reading so a huge file is never loaded into memory.
        if size > max_bytes:
            raise InputError(f"input file is too large: {size} bytes (limit {max_bytes})")
        raw = path.read_bytes()
    except OSError as exc:
        raise InputError(f"cannot read input file: {path}") from exc
    return parse_bytes(raw, file_name=path.name)


def parse_bytes(raw: bytes, file_name: str) -> ParsedEmail:
    """Parse raw message bytes. Never raises on malformed content."""
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    email = ParsedEmail(
        file_name=file_name,
        sha256=hashlib.sha256(raw).hexdigest(),
        size_bytes=len(raw),
        raw=raw,
    )
    errors = email.errors

    email.subject = _header(msg, "Subject", errors)
    email.from_name, email.from_address = _first_address(msg, "From", errors)
    _, email.reply_to = _first_address(msg, "Reply-To", errors)
    _, email.return_path = _first_address(msg, "Return-Path", errors)
    email.message_id = _header(msg, "Message-ID", errors)
    email.date = _header(msg, "Date", errors)
    # Order is kept: the first Received header is the topmost one, added by the last server.
    email.received = _all_headers(msg, "Received", errors)
    email.authentication_results = _all_headers(msg, "Authentication-Results", errors)
    email.received_spf = _all_headers(msg, "Received-SPF", errors)
    email.dkim_signatures = _all_headers(msg, "DKIM-Signature", errors)

    email.text_body = _body(msg, "plain", errors)
    email.html_body = _body(msg, "html", errors)
    email.attachments = _attachments(msg, errors)

    defects = sorted({type(defect).__name__ for part in msg.walk() for defect in part.defects})
    if defects:
        errors.append("parser: MIME defects found: " + ", ".join(defects))
    return email


# The stdlib header parser (policy.default) can raise on some malformed headers when a value
# is accessed. A hostile email must not stop the analysis, so header access catches any
# exception, records which header failed and continues without it.


def _header(msg: EmailMessage, name: str, errors: list[str]) -> str | None:
    try:
        value = msg.get(name)
    except Exception:
        errors.append(f"parser: header {name} could not be parsed")
        return None
    if value is None:
        return None
    return str(value).strip() or None


def _all_headers(msg: EmailMessage, name: str, errors: list[str]) -> list[str]:
    try:
        values = msg.get_all(name) or []
        return [str(value) for value in values]
    except Exception:
        errors.append(f"parser: header {name} could not be parsed")
        return []


def _first_address(
    msg: EmailMessage, name: str, errors: list[str]
) -> tuple[str | None, str | None]:
    """Return (display name, address) of the first address in an address header."""
    try:
        header = msg.get(name)
        if header is None:
            return None, None
        addresses = getattr(header, "addresses", ())
        if addresses:
            display_name, address = addresses[0].display_name, addresses[0].addr_spec
        else:
            # The structured parser found no address: fall back to the simple parser.
            display_name, address = parseaddr(str(header))
    except Exception:
        errors.append(f"parser: header {name} could not be parsed")
        return None, None
    # "<>" is the null sender used by bounces: it means "no address".
    if address in ("", "<>"):
        address = None
    return display_name or None, address


def _body(msg: EmailMessage, subtype: str, errors: list[str]) -> str:
    """Return the text of the preferred text/<subtype> body part, or "" if there is none."""
    try:
        part = msg.get_body(preferencelist=(subtype,))
    except Exception:
        errors.append(f"parser: text/{subtype} body could not be located")
        return ""
    if part is None:
        return ""
    payload = part.get_payload(decode=True) or b""
    # RFC 2045 says the default is us-ascii, but many senders put undeclared UTF-8 in the body.
    # UTF-8 is a superset of ASCII, so it is the safer default.
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset)
    except LookupError:
        errors.append(f"parser: unknown charset in text/{subtype} body, decoded as UTF-8")
        return payload.decode("utf-8", errors="replace")
    except UnicodeDecodeError:
        errors.append(f"parser: invalid bytes for the declared charset in text/{subtype} body")
        return payload.decode(charset, errors="replace")


def _attachments(msg: EmailMessage, errors: list[str]) -> list[ParsedAttachment]:
    attachments: list[ParsedAttachment] = []
    for index, part in enumerate(msg.walk()):
        if part.is_multipart():
            continue
        try:
            filename = part.get_filename()
            if part.get_content_disposition() != "attachment" and filename is None:
                continue  # a body part, not an attachment
            # decode=True undoes base64/quoted-printable; the bytes stay in memory only.
            payload = part.get_payload(decode=True) or b""
            attachments.append(
                ParsedAttachment(
                    filename=filename,
                    content_type=part.get_content_type(),
                    sha256=hashlib.sha256(payload).hexdigest(),
                    size_bytes=len(payload),
                )
            )
        except Exception:
            errors.append(f"parser: MIME part {index} could not be parsed as an attachment")
    return attachments
