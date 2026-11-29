from phishing_analyzer.domains import clean_text
from phishing_analyzer.excerpt import ELLIPSIS, make_excerpt
from phishing_analyzer.parser import parse_bytes


def _mail(body: str, html: bool = False) -> bytes:
    content_type = "text/html" if html else "text/plain"
    return (
        f'From: a@example.com\r\nSubject: t\r\nContent-Type: {content_type}; charset="utf-8"\r\n'
        f"Content-Transfer-Encoding: 8bit\r\n\r\n{body}\r\n"
    ).encode()


def test_clean_text_removes_escape_sequences_and_control_characters():
    assert clean_text("Hi\x1b[2J there\x1b[31m!\x07") == "Hi there!"
    assert clean_text("one\r\nline\tonly") == "one line only"
    assert clean_text("faktura‮gnp.exe") == "fakturagnp.exe"  # right-to-left override


def test_excerpt_defangs_links_and_strips_html():
    raw = _mail("<p>Pay at <a href='https://x.test'>https://evil.test/pay</a> now</p>", html=True)
    excerpt = make_excerpt(parse_bytes(raw, file_name="t.eml"), max_chars=500)
    assert excerpt == "Pay at hxxps://evil[.]test/pay now"


def test_excerpt_is_limited_in_length():
    excerpt = make_excerpt(parse_bytes(_mail("word " * 500), file_name="t.eml"), max_chars=50)
    assert len(excerpt) <= 51
    assert excerpt.endswith(ELLIPSIS)


def test_empty_body_gives_no_excerpt():
    assert make_excerpt(parse_bytes(_mail("   "), file_name="t.eml"), max_chars=50) is None
