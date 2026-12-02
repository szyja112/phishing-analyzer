import json

import pytest

from phishing_analyzer.models import AiAnalysis
from phishing_analyzer.pipeline import AnalyzeOptions, analyze
from phishing_analyzer.report.json_report import render_json, render_jsonl, to_jsonl_event
from phishing_analyzer.report.text import render_text

OFFLINE = AnalyzeOptions(offline=True)

# A hostile mail: terminal escape sequences (clear screen, red color) and a right-to-left
# override hidden in the subject, the sender name and an attachment file name. Encoded the
# way a real mail would carry them (RFC 2047 / RFC 2231), so the parser decodes them.
HOSTILE = (
    "From: =?utf-8?q?Bank=1B[2J?= <a@example.com>\r\n"
    "Subject: =?utf-8?q?Hello=1B[2J=1B[31m_world=E2=80=AE?=\r\n"
    "MIME-Version: 1.0\r\n"
    'Content-Type: multipart/mixed; boundary="b"\r\n\r\n'
    "--b\r\nContent-Type: text/plain\r\n\r\nhi\r\n"
    "--b\r\nContent-Type: application/octet-stream\r\n"
    "Content-Disposition: attachment; filename*=utf-8''evil%1B%5B2J.exe\r\n\r\nx\r\n"
    "--b--\r\n"
)


@pytest.fixture
def hostile_result(tmp_path):
    path = tmp_path / "hostile.eml"
    path.write_bytes(HOSTILE.encode("ascii"))
    return analyze(path, OFFLINE)


def test_parser_really_decoded_the_escape_sequences(hostile_result):
    # Guards the test itself: the raw values DO contain ESC, so the report must remove it.
    assert "\x1b[2J" in hostile_result.message.subject
    assert "\x1b[2J" in hostile_result.message.from_.name
    assert "\x1b[2J" in hostile_result.attachments[0].filename


def test_text_report_removes_control_characters_from_email_values(hostile_result):
    report = render_text(hostile_result)
    assert "\x1b" not in report
    assert "[2J" not in report
    assert "‮" not in report
    assert "Subject:     Hello world" in report
    assert "From:        Bank <a@example.com>" in report
    assert "evil.exe (application/octet-stream" in report


def test_json_outputs_escape_control_characters(hostile_result):
    for output in (render_json(hostile_result), render_jsonl(hostile_result)):
        assert "\x1b" not in output  # JSON writes it as \u001b, never as the raw byte
    assert json.loads(render_jsonl(hostile_result))["subject"].startswith("Hello\x1b[2J")


def test_colors_only_when_asked(fixture_path):
    result = analyze(fixture_path("parcel_fee_pl.eml"), OFFLINE)
    assert "\x1b[" not in render_text(result, color=False)
    assert render_text(result, color=True).startswith("Verdict: \x1b[31mPHISHING\x1b[0m")


def test_text_report_layout(fixture_path):
    report = render_text(analyze(fixture_path("parcel_fee_pl.eml"), OFFLINE))
    lines = report.splitlines()
    assert lines[0] == "Verdict: PHISHING   score 100/100"
    for section in (
        "Message",
        "Authentication",
        "Indicators (6)",
        "URLs (1 found, 1 checked)",
        "Attachments (0)",
    ):
        assert section in lines
    assert "  hxxps://inpost-doplata[.]test/blik  [URL_BRAND_LOOKALIKE]" in lines  # defanged
    assert "https://" not in report
    assert lines[-2] == "Recommended action: block_sender"
    assert len(lines) <= 40


def test_text_report_shows_dkim_signature_summary(fixture_path, dkim_key, tmp_path):
    # Offline, the key cannot be fetched: the signature is listed as temperror.
    raw = dkim_key.sign(fixture_path("empty_body.eml").read_bytes(), "example.com")
    path = tmp_path / "signed.eml"
    path.write_bytes(raw)
    report = render_text(analyze(path, OFFLINE))
    assert "1 signatures checked: 1 temperror" in report


def test_jsonl_event_fields(fixture_path):
    result = analyze(fixture_path("unknown_charset.eml"), OFFLINE)
    line = render_jsonl(result)
    assert line.endswith("\n") and line.count("\n") == 1
    event = json.loads(line)
    assert event["error_count"] == len(result.errors) == 1
    assert event["recommended_action"] == "none"
    assert event["from_domain"] == "example.com"
    assert "url" not in line.lower().replace("url_count", "")  # no URLs at all in jsonl


def test_jsonl_from_domain_is_unknown_without_a_sender(fixture_path):
    # Wazuh writes the value into the alert title; null would show up as "from null".
    result = analyze(fixture_path("missing_headers.eml"), OFFLINE)
    assert result.message.from_.address is None
    event = json.loads(render_jsonl(result))
    assert event["from_domain"] == "unknown"
    # The full json output keeps null: there it means "no From address", without a stand-in.
    assert json.loads(render_json(result))["message"]["from"]["address"] is None


def test_jsonl_url_count_is_the_total(fixture_path):
    result = analyze(fixture_path("link_mismatch.eml"), OFFLINE)
    result = result.model_copy(update={"urls_total": 731, "urls_analyzed": 500})
    assert to_jsonl_event(result).url_count == 731


@pytest.mark.parametrize(
    ("suggested", "disagrees"),
    [("phishing", True), ("suspicious", False), ("clean", False)],
)
def test_ai_disagrees_only_when_more_severe(fixture_path, suggested, disagrees):
    result = analyze(fixture_path("ip_url.eml"), OFFLINE)  # rules say "suspicious"
    ai = AiAnalysis(
        model="test-model",
        summary="s",
        suggested_verdict=suggested,
        recommended_action="none",
        confidence="high",
    )
    event = to_jsonl_event(result.model_copy(update={"ai_analysis": ai}))
    assert event.ai_used is True
    assert event.ai_suggested_verdict == suggested
    assert event.ai_disagrees is disagrees
    assert event.verdict == "suspicious"  # the AI never changes the verdict


def test_jsonl_subject_is_capped(tmp_path):
    path = tmp_path / "long_subject.eml"
    path.write_text("From: a@example.com\nSubject: " + "x" * 5000 + "\n\nbody\n", encoding="utf-8")
    event = to_jsonl_event(analyze(path, OFFLINE))
    assert len(event.subject) == 200
