"""A short, clean excerpt of the email body.

Everything that comes from an email is hostile. Before it is shown to a person (text report)
or sent to an AI model it is cleaned: no control characters, no terminal escape sequences, no
clickable links, limited length. The copy for the AI also hides personal data.
"""

import re

from phishing_analyzer.analyzers.urls import TEXT_URL
from phishing_analyzer.domains import clean_text, defang_url
from phishing_analyzer.parser import ParsedEmail, html_to_text

ELLIPSIS = "…"
_EMAIL_ADDRESS = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
# 9 or more digits, also split into groups by single spaces or hyphens: phone numbers
# ("600 123 456", 9 digits in Poland), PESEL (11), account numbers ("61 1090 1014 ...") and card
# numbers. Each digit may be followed by one space or hyphen before the next digit, so the
# whole group counts. Shorter numbers (amounts, dates, parcel prices) stay: they help the
# analysis. Known side effect: a date directly followed by a number ("2026-11-26 12345") is
# one long group and is masked too.
_LONG_NUMBER = re.compile(r"\d(?:[ -]?\d){8,}")


def make_excerpt(email: ParsedEmail, max_chars: int, mask_personal: bool = False) -> str | None:
    """A short sanitized excerpt of the body, or None for an empty body.

    Plain text is preferred; HTML is used without tags when there is no plain-text part.
    Links are defanged so the excerpt can be pasted anywhere without becoming clickable.
    mask_personal=True (the copy sent to the AI) also replaces e-mail addresses with [email]
    and numbers of 9+ digits (also written in groups) with [number]: the model does not need
    them to judge the mail, and they are the victim's personal data. The excerpt shown in the
    report (--include-excerpt) is not masked: it stays on the analyst's machine.
    """
    text = email.text_body.strip() or html_to_text(email.html_body)
    text = clean_text(text)
    if mask_personal:
        text = _EMAIL_ADDRESS.sub("[email]", text)
        text = _LONG_NUMBER.sub("[number]", text)
    text = TEXT_URL.sub(lambda match: defang_url(match.group(0)), text)
    if not text:
        return None
    if len(text) > max_chars:
        text = text[:max_chars].rstrip() + ELLIPSIS
    return text
