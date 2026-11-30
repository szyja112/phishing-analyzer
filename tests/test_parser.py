import hashlib
from email.message import EmailMessage

import pytest

from phishing_analyzer.parser import InputError, hidden_html_text, parse_bytes, parse_file

LIMIT = 25 * 1024 * 1024


def test_clean_newsletter_headers_and_bodies(fixture_path):
    email = parse_file(fixture_path("clean_newsletter.eml"), LIMIT)
    assert email.file_name == "clean_newsletter.eml"
    assert email.from_name == "Example News"
    assert email.from_address == "news@example.com"
    assert email.return_path == "bounce-123@mail.example.com"
    assert email.reply_to is None
    assert email.message_id == "<newsletter-2026-11@example.com>"
    assert len(email.received) == 1
    assert len(email.authentication_results) == 1
    # multipart/alternative: both versions are extracted
    assert "monthly digest" in email.text_body
    assert "<a href=" in email.html_body
    assert email.attachments == []
    assert email.errors == []


def test_raw_bytes_and_hash_are_kept_exactly(fixture_path):
    path = fixture_path("clean_newsletter.eml")
    email = parse_file(path, LIMIT)
    raw = path.read_bytes()
    assert email.raw == raw
    assert email.sha256 == hashlib.sha256(raw).hexdigest()
    assert email.size_bytes == len(raw)


def test_encoded_subject_is_decoded(fixture_path):
    email = parse_file(fixture_path("spoofed_auth_fail.eml"), LIMIT)
    assert email.subject == "Pilne: weryfikacja konta"
    assert email.reply_to == "helpdesk@collector.invalid"
    assert "zablokowane" in email.text_body


def test_missing_headers_do_not_crash(fixture_path):
    email = parse_file(fixture_path("missing_headers.eml"), LIMIT)
    assert email.from_address is None
    assert email.from_name is None
    assert email.date is None
    assert email.message_id is None
    assert email.received == []


def test_empty_body(fixture_path):
    email = parse_file(fixture_path("empty_body.eml"), LIMIT)
    assert email.text_body.strip() == ""
    assert email.html_body == ""


def test_unknown_charset_is_decoded_and_noted(fixture_path):
    email = parse_file(fixture_path("unknown_charset.eml"), LIMIT)
    assert "declared with a charset" in email.text_body
    assert any("unknown charset" in error for error in email.errors)


def test_invalid_bytes_for_charset_are_replaced_and_noted():
    raw = (
        b"From: a@example.com\r\nSubject: bad bytes\r\n"
        b'Content-Type: text/plain; charset="utf-8"\r\n\r\n'
        b"broken \xff\xfe utf-8\r\n"
    )
    email = parse_bytes(raw, file_name="bad.eml")
    assert "broken" in email.text_body
    assert "�" in email.text_body
    assert any("invalid bytes" in error for error in email.errors)


def test_attachments_are_hashed_and_measured_not_saved(tmp_path):
    msg = EmailMessage()
    msg["From"] = "a@example.com"
    msg["Subject"] = "invoice"
    msg.set_content("see attachment")
    payload = b"MZ fake executable bytes"
    msg.add_attachment(
        payload, maintype="application", subtype="octet-stream", filename="invoice.pdf.exe"
    )
    email = parse_bytes(msg.as_bytes(), file_name="att.eml")

    assert len(email.attachments) == 1
    attachment = email.attachments[0]
    assert attachment.filename == "invoice.pdf.exe"
    assert attachment.content_type == "application/octet-stream"
    assert attachment.size_bytes == len(payload)
    assert attachment.sha256 == hashlib.sha256(payload).hexdigest()
    assert email.text_body.strip() == "see attachment"  # the body is not an attachment
    assert list(tmp_path.iterdir()) == []  # nothing written to disk


def test_file_over_size_limit_is_rejected_before_reading(tmp_path):
    big = tmp_path / "big.eml"
    big.write_bytes(b"x" * 2048)
    with pytest.raises(InputError, match="too large"):
        parse_file(big, max_bytes=1024)


def test_large_attachment_under_limit_is_handled():
    msg = EmailMessage()
    msg["From"] = "a@example.com"
    msg.set_content("big file attached")
    payload = b"\x00" * (3 * 1024 * 1024)
    msg.add_attachment(payload, maintype="application", subtype="zip", filename="data.zip")
    email = parse_bytes(msg.as_bytes(), file_name="big.eml")
    assert email.attachments[0].size_bytes == len(payload)


def test_missing_file_is_an_input_error(tmp_path):
    with pytest.raises(InputError, match="not found"):
        parse_file(tmp_path / "nope.eml", LIMIT)


def test_dkim_signature_headers_are_collected():
    raw = (
        b"DKIM-Signature: v=1; d=example.com; s=a\r\n"
        b"DKIM-Signature: v=1; d=example.net; s=b\r\n"
        b"From: a@example.com\r\n\r\nbody\r\n"
    )
    assert len(parse_bytes(raw, file_name="sig.eml").dkim_signatures) == 2


def test_hidden_html_text():
    html = (
        "<p>Visible</p><!-- a comment --><div style='display:none'>hidden div</div>"
        "<span hidden>hidden span</span><script>var x = 'no scripts'</script>"
    )
    assert hidden_html_text(html) == "a comment hidden div hidden span"
    assert hidden_html_text("") == ""


def test_null_return_path_means_no_address():
    raw = b"Return-Path: <>\r\nFrom: a@example.com\r\n\r\nbody\r\n"
    assert parse_bytes(raw, file_name="bounce.eml").return_path is None


def test_garbage_input_does_not_crash():
    email = parse_bytes(b"\x00\xff\xfe not an email at all \x80\x81", file_name="junk.eml")
    assert email.from_address is None
