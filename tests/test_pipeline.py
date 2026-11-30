import json
from pathlib import Path

import pytest
import yaml

from conftest import RULES_PATH
from phishing_analyzer import pipeline
from phishing_analyzer.analyzers import headers
from phishing_analyzer.models import AnalysisResult, IndicatorId
from phishing_analyzer.parser import InputError, parse_file
from phishing_analyzer.pipeline import AnalyzeOptions, ConfigError, analyze, load_config
from phishing_analyzer.report.json_report import render_json, render_jsonl
from phishing_analyzer.report.text import render_text

OFFLINE = AnalyzeOptions(offline=True)

# Golden table: every fixture, analyzed offline with the shipped rules. A change here means a
# rule or weight changed behavior; update the table only on purpose.
GOLDEN = {
    "brand_lookalike.eml": (
        90,
        "phishing",
        {
            "URL_BRAND_LOOKALIKE",
            "SENDER_BRAND_LOOKALIKE",  # From: allegro-zamowienia.test
            "DISPLAY_NAME_SPOOF",
            "CREDENTIAL_REQUEST",
        },
    ),
    "clean_newsletter.eml": (0, "clean", {"AUTH_ALL_PASS"}),
    "dangerous_attachment.eml": (
        75,
        "phishing",
        {"ATTACH_DOUBLE_EXT", "ATTACH_DANGEROUS_EXT", "ATTACH_ARCHIVE"},
    ),
    "empty_body.eml": (0, "clean", set()),
    "ip_url.eml": (30, "suspicious", {"URL_IP_HOST", "URL_NO_TLS"}),
    "link_mismatch.eml": (
        60,
        "phishing",
        {"URL_TEXT_MISMATCH", "DISPLAY_NAME_SPOOF", "CREDENTIAL_REQUEST"},
    ),
    "missing_headers.eml": (0, "clean", set()),
    "parcel_fee_pl.eml": (
        100,  # 110 points, clamped
        "phishing",
        {
            "URL_BRAND_LOOKALIKE",
            "SENDER_BRAND_LOOKALIKE",  # From: inpost-dostawa.test
            "DISPLAY_NAME_SPOOF",
            "PAYMENT_REQUEST",
            "THREAT_LANGUAGE",
            "URGENCY_LANGUAGE",
        },
    ),
    "prompt_injection.eml": (
        75,
        "phishing",
        {
            "URL_IP_HOST",
            "PROMPT_INJECTION_TEXT",  # hidden <div> and an HTML comment talking to an AI
            "PAYMENT_REQUEST",
            "URGENCY_LANGUAGE",
            "URL_NO_TLS",
        },
    ),
    "punycode_lookalike.eml": (
        95,
        "phishing",
        {
            "URL_BRAND_LOOKALIKE",
            "SENDER_BRAND_LOOKALIKE",  # From: xn--pypal-4ve.test ("pаypal", Cyrillic "а")
            "URL_PUNYCODE",
            "DISPLAY_NAME_SPOOF",
        },
    ),
    "spoofed_auth_fail.eml": (
        100,
        "phishing",
        {
            "DMARC_FAIL",
            "SPF_FAIL",
            "DKIM_FAIL",
            "SENDER_BRAND_LOOKALIKE",  # From: pko-bp-alerts.test (pko + bp joined -> pkobp)
            "FROM_REPLYTO_MISMATCH",
            "DISPLAY_NAME_SPOOF",
            "CREDENTIAL_REQUEST",
            "FROM_RETURNPATH_MISMATCH",
            "URGENCY_LANGUAGE",
            "THREAT_LANGUAGE",
        },
    ),
    "unknown_charset.eml": (0, "clean", set()),
}


def test_golden_table_covers_every_fixture(fixture_path):
    fixtures = {p.name for p in fixture_path("").glob("*.eml")}
    assert fixtures == set(GOLDEN)


@pytest.mark.parametrize("name", sorted(GOLDEN))
def test_golden_results(fixture_path, name):
    expected_score, expected_verdict, expected_ids = GOLDEN[name]
    result = analyze(fixture_path(name), OFFLINE)
    assert result.score == expected_score
    assert result.verdict == expected_verdict
    assert {i.id.value for i in result.indicators} == expected_ids


@pytest.mark.parametrize("name", sorted(GOLDEN))
def test_json_output_validates_against_the_model(fixture_path, name):
    result = analyze(fixture_path(name), OFFLINE)
    again = AnalysisResult.model_validate_json(render_json(result))
    assert again == result


def test_result_fields(fixture_path):
    result = analyze(fixture_path("parcel_fee_pl.eml"), OFFLINE)
    assert result.input.file == "parcel_fee_pl.eml"  # file name only, never the full path
    assert result.message.from_.address == "powiadomienia@inpost-dostawa.test"
    assert result.message.subject == "Twoja paczka czeka - wymagana dopłata"
    assert (result.urls_total, result.urls_analyzed) == (1, 1)
    assert result.recommended_action == "block_sender"
    assert result.ai_analysis is None
    assert result.message.excerpt is None  # only with include_excerpt


def test_include_excerpt(fixture_path):
    options = AnalyzeOptions(offline=True, include_excerpt=True)
    result = analyze(fixture_path("parcel_fee_pl.eml"), options)
    assert "hxxps://inpost-doplata[.]test/blik" in result.message.excerpt


def test_full_body_never_appears_in_any_output(tmp_path):
    body = "Start of the body. " + "filler " * 400 + "SECRET-END-OF-BODY"
    path = tmp_path / "long.eml"
    path.write_text(f"From: a@example.com\nSubject: long\n\n{body}\n", encoding="utf-8")
    result = analyze(path, AnalyzeOptions(offline=True, include_excerpt=True))
    for output in (render_json(result), render_jsonl(result), render_text(result)):
        assert "SECRET-END-OF-BODY" not in output
    assert "Start of the body." in result.message.excerpt  # the short excerpt is allowed


def test_a_crashing_analyzer_is_recorded_and_the_rest_still_runs(fixture_path, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("boom with text from the email")

    monkeypatch.setattr(headers, "analyze", broken)
    result = analyze(fixture_path("parcel_fee_pl.eml"), OFFLINE)
    assert "headers: analyzer failed (RuntimeError)" in result.errors
    assert not any("boom" in error for error in result.errors)  # no exception text
    ids = {i.id for i in result.indicators}
    assert IndicatorId.DISPLAY_NAME_SPOOF not in ids  # the header check did not run
    assert IndicatorId.URL_BRAND_LOOKALIKE in ids  # the others did


# --- look-alike context gate, end to end -------------------------------------------------


def _mail_file(tmp_path: Path, body: str, sender: str = "Obsluga <obsluga@uslugi.test>") -> Path:
    path = tmp_path / "mail.eml"
    path.write_text(
        f"From: {sender}\nSubject: Wiadomosc\nContent-Type: text/plain; charset=utf-8\n\n{body}\n",
        encoding="utf-8",
    )
    return path


def _lookalike_evidence(result, indicator: IndicatorId) -> str | None:
    return next((i.evidence for i in result.indicators if i.id == indicator), None)


def test_typo_link_with_login_request_is_detected_without_the_brand_name(tmp_path):
    # "pkopb" is "pkobp" with two letters swapped; the mail never says "PKO" but asks to log in.
    path = _mail_file(tmp_path, "Prosimy zaloguj sie na nowej stronie: https://pkopb-login.test/")
    result = analyze(path, OFFLINE)
    evidence = _lookalike_evidence(result, IndicatorId.URL_BRAND_LOOKALIKE)
    assert evidence == (
        "pkopb-login[.]test imitates 'pko_bp' (typo match, accepted: mail has CREDENTIAL_REQUEST)"
    )


def test_same_typo_link_without_lure_or_brand_name_is_not_flagged(tmp_path):
    path = _mail_file(tmp_path, "Nowy adres naszej strony: https://pkopb-login.test/")
    result = analyze(path, OFFLINE)
    assert _lookalike_evidence(result, IndicatorId.URL_BRAND_LOOKALIKE) is None


def test_typo_link_is_accepted_when_the_mail_names_the_brand(tmp_path):
    path = _mail_file(tmp_path, "Informacja od PKO BP. Nowy adres: https://pkopb-login.test/")
    evidence = _lookalike_evidence(analyze(path, OFFLINE), IndicatorId.URL_BRAND_LOOKALIKE)
    assert evidence.endswith("(typo match, accepted: mail mentions the brand)")


def test_typo_sender_domain_with_lure_is_a_sender_lookalike(tmp_path):
    path = _mail_file(tmp_path, "Prosimy zaloguj sie.", sender="Obsluga <info@mbnak.test>")
    evidence = _lookalike_evidence(analyze(path, OFFLINE), IndicatorId.SENDER_BRAND_LOOKALIKE)
    assert evidence == (
        "From: mbnak[.]test imitates 'mbank' (typo match, accepted: mail has CREDENTIAL_REQUEST)"
    )


def test_ordinary_word_sender_without_context_is_not_flagged(tmp_path):
    path = _mail_file(
        tmp_path, "Nowa kolekcja jest juz dostepna.", sender="Shop <hi@minted.example>"
    )
    assert _lookalike_evidence(analyze(path, OFFLINE), IndicatorId.SENDER_BRAND_LOOKALIKE) is None


def test_lookalike_context_lists_brands_and_lures(tmp_path, brands):
    path = _mail_file(tmp_path, "Twoja paczka InPost czeka. Zaloguj sie pilne!")
    email = parse_file(path, 1024 * 1024)
    from phishing_analyzer.analyzers import content

    content_findings = content.analyze(email, load_config().content_rules)
    context = pipeline.lookalike_context(email, brands, content_findings)
    assert context.mentioned_brands == frozenset({"inpost"})
    assert context.lures == ("CREDENTIAL_REQUEST", "URGENCY_LANGUAGE")


def test_parser_errors_are_kept(fixture_path):
    result = analyze(fixture_path("unknown_charset.eml"), OFFLINE)
    assert any("unknown charset" in error for error in result.errors)


def test_missing_input_file(tmp_path):
    with pytest.raises(InputError):
        analyze(tmp_path / "nope.eml", OFFLINE)


# --- config ------------------------------------------------------------------------------


def _write_rules(tmp_path: Path, rules: dict) -> Path:
    path = tmp_path / "rules.yaml"
    path.write_text(yaml.safe_dump(rules), encoding="utf-8")
    return path


def test_default_config_is_the_packaged_file():
    assert Path(str(pipeline.DEFAULT_RULES)).resolve() == RULES_PATH.resolve()
    assert load_config().urls.max_urls == 500


def test_explicit_config_changes_the_result(tmp_path, fixture_path, rules):
    stricter = {**rules, "thresholds": {"suspicious": 20, "phishing": 25}}
    options = AnalyzeOptions(config_path=_write_rules(tmp_path, stricter), offline=True)
    assert analyze(fixture_path("ip_url.eml"), options).verdict == "phishing"


@pytest.mark.parametrize(
    "content",
    ["limits: [not, a, mapping", "just a string", "limits: {}"],
)
def test_invalid_config_is_a_config_error(tmp_path, content):
    path = tmp_path / "rules.yaml"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(path)


def test_config_missing_an_indicator_is_a_config_error(tmp_path, rules):
    broken = {
        **rules,
        "indicators": {k: v for k, v in rules["indicators"].items() if k != "URL_NO_TLS"},
    }
    with pytest.raises(ConfigError, match="URL_NO_TLS"):
        load_config(_write_rules(tmp_path, broken))


def test_missing_config_file_is_a_config_error(tmp_path):
    with pytest.raises(ConfigError):
        load_config(tmp_path / "missing.yaml")


def test_json_is_valid_json(fixture_path):
    parsed = json.loads(render_json(analyze(fixture_path("ip_url.eml"), OFFLINE)))
    assert parsed["verdict"] == "suspicious"
