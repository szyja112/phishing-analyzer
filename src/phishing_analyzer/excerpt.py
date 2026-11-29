"""Clean, short text from an email: the sanitized excerpt and the cleaning used by reports.

Everything that comes from an email is hostile. Before it is shown to a person (text report)
or to an AI model (milestone 6) it is cleaned here: no control characters, no terminal escape
sequences, no clickable links, limited length.
"""

from phishing_analyzer.analyzers.urls import TEXT_URL
from phishing_analyzer.domains import clean_text, defang_url
from phishing_analyzer.parser import ParsedEmail, html_to_text

ELLIPSIS = "…"


def make_excerpt(email: ParsedEmail, max_chars: int) -> str | None:
    """A short sanitized excerpt of the body, or None for an empty body.

    Plain text is preferred; HTML is used without tags when there is no plain-text part.
    Links are defanged so the excerpt can be pasted anywhere without becoming clickable.
    """
    text = email.text_body.strip() or html_to_text(email.html_body)
    text = clean_text(text)
    text = TEXT_URL.sub(lambda match: defang_url(match.group(0)), text)
    if not text:
        return None
    if len(text) > max_chars:
        text = text[:max_chars].rstrip() + ELLIPSIS
    return text
