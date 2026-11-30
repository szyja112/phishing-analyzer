import pytest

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


@pytest.mark.parametrize(
    ("number", "masked"),
    [
        ("600123456", True),  # phone, 9 digits
        ("600 123 456", True),  # phone in groups
        ("600-123-456", True),
        ("61 1090 1014 0000 0712 1981 2874", True),  # account number in groups
        ("PL61109010140000071219812874", True),  # IBAN with country code: digits masked
        ("4111-1111-1111-1111", True),  # card number
        ("12345678", False),  # 8 digits: not personal enough to hide
        ("2026-11-26", False),  # a date (8 digits)
        ("19,99", False),  # an amount
        ("1 000 000", False),  # 7 digits
    ],
)
def test_long_numbers_are_masked_also_in_groups(number, masked):
    email = parse_bytes(_mail(f"Numer: {number} koniec"), file_name="t.eml")
    excerpt = make_excerpt(email, max_chars=500, mask_personal=True)
    assert ("[number]" in excerpt) is masked
    assert (number in excerpt) is not masked


def test_date_directly_followed_by_a_number_is_masked_too():
    # Known side effect (docs/limitations.md): "2026-11-26 12345" is one group of 13 digits.
    email = parse_bytes(_mail("Termin 2026-11-26 12345 koniec"), file_name="t.eml")
    assert make_excerpt(email, max_chars=500, mask_personal=True) == "Termin [number] koniec"


def test_personal_data_is_masked_only_when_asked():
    body = "Napisz na jan@example.org lub zadzwon 600123456. Kwota 19,99 zl, kod 12345."
    email = parse_bytes(_mail(body), file_name="t.eml")
    masked = make_excerpt(email, max_chars=500, mask_personal=True)
    assert masked == "Napisz na [email] lub zadzwon [number]. Kwota 19,99 zl, kod 12345."
    # The excerpt shown in the report (--include-excerpt) keeps everything.
    assert "jan@example.org" in make_excerpt(email, max_chars=500)
    assert "600123456" in make_excerpt(email, max_chars=500)


def test_empty_body_gives_no_excerpt():
    assert make_excerpt(parse_bytes(_mail("   "), file_name="t.eml"), max_chars=50) is None
