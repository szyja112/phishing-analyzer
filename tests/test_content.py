import pytest

from phishing_analyzer.analyzers import content
from phishing_analyzer.analyzers.content import KeywordRule
from phishing_analyzer.models import IndicatorId
from phishing_analyzer.parser import parse_bytes, parse_file

LIMIT = 25 * 1024 * 1024


@pytest.fixture(scope="module")
def keyword_rules(rules):
    return content.load_rules(rules["content"])


def _mail(body: str, subject: str = "test", html: bool = False) -> bytes:
    content_type = "text/html" if html else "text/plain"
    return (
        f"From: a@example.com\r\nSubject: {subject}\r\nMIME-Version: 1.0\r\n"
        f'Content-Type: {content_type}; charset="utf-8"\r\nContent-Transfer-Encoding: 8bit\r\n'
        f"\r\n{body}\r\n"
    ).encode()


def _ids(findings) -> set[IndicatorId]:
    return {f.id for f in findings}


def test_polish_parcel_fee_scam(fixture_path, keyword_rules):
    email = parse_file(fixture_path("parcel_fee_pl.eml"), LIMIT)
    findings = content.analyze(email, keyword_rules)
    assert _ids(findings) == {
        IndicatorId.URGENCY_LANGUAGE,  # "w ciągu 24 godzin"
        IndicatorId.THREAT_LANGUAGE,  # "przesyłka zostanie zwrócona"
        IndicatorId.PAYMENT_REQUEST,  # "dopłatę", "kodem BLIK"
    }
    payment = next(f for f in findings if f.id == IndicatorId.PAYMENT_REQUEST)
    assert "'doplat*'" in payment.evidence
    assert "'blik'" in payment.evidence


def test_clean_newsletter_has_no_content_findings(fixture_path, keyword_rules):
    email = parse_file(fixture_path("clean_newsletter.eml"), LIMIT)
    assert content.analyze(email, keyword_rules) == []


def test_english_credential_request(keyword_rules):
    raw = _mail("Please verify your account and confirm your password today.")
    findings = content.analyze(parse_bytes(raw, file_name="t.eml"), keyword_rules)
    assert IndicatorId.CREDENTIAL_REQUEST in _ids(findings)


def test_stems_match_inflected_polish_forms(keyword_rules):
    for word in ["zablokowane", "zablokowanie", "zablokowania"]:
        raw = _mail(f"Twoje konto zostalo {word}.")
        findings = content.analyze(parse_bytes(raw, file_name="t.eml"), keyword_rules)
        assert IndicatorId.THREAT_LANGUAGE in _ids(findings), word


def test_diacritics_and_case_are_normalized(keyword_rules):
    raw = _mail("PROSIMY O DOPŁATĘ.")
    findings = content.analyze(parse_bytes(raw, file_name="t.eml"), keyword_rules)
    assert IndicatorId.PAYMENT_REQUEST in _ids(findings)


def test_subject_and_html_text_are_searched(keyword_rules):
    raw = _mail(
        "<p>Hello <b>dear</b> customer</p><script>var x='blik';</script>",
        subject="Pilne",
        html=True,
    )
    findings = content.analyze(parse_bytes(raw, file_name="t.eml"), keyword_rules)
    assert _ids(findings) == {IndicatorId.URGENCY_LANGUAGE}  # "blik" in <script> is not text


def test_whole_words_only_without_star(keyword_rules):
    # "pilne" must not match inside "pilnego" (no star in the list), "blik" not in "publikacja"
    raw = _mail("Nie ma nic pilnego, to tylko publikacja.")
    assert content.analyze(parse_bytes(raw, file_name="t.eml"), keyword_rules) == []


def test_stem_needs_the_start_of_a_word():
    rule = KeywordRule(indicator=IndicatorId.THREAT_LANGUAGE, keywords=("zablokow*",))
    raw = _mail("odblokowanie konta")  # contains "blokow" but not at a word start
    assert content.analyze(parse_bytes(raw, file_name="t.eml"), (rule,)) == []


def test_min_matches_threshold():
    rule = KeywordRule(
        indicator=IndicatorId.URGENCY_LANGUAGE, keywords=("pilne", "natychmiast*"), min_matches=2
    )
    one = parse_bytes(_mail("To jest pilne."), file_name="t.eml")
    two = parse_bytes(_mail("Pilne! Natychmiastowa reakcja."), file_name="t.eml")
    assert content.analyze(one, (rule,)) == []
    assert _ids(content.analyze(two, (rule,))) == {IndicatorId.URGENCY_LANGUAGE}


def test_evidence_lists_at_most_three_keywords():
    keywords = ("pilne", "natychmiast*", "niezwlocznie", "urgent", "immediately")
    rule = KeywordRule(indicator=IndicatorId.URGENCY_LANGUAGE, keywords=keywords)
    raw = _mail("Pilne, natychmiast, niezwłocznie, urgent, immediately!")
    (finding,) = content.analyze(parse_bytes(raw, file_name="t.eml"), (rule,))
    assert finding.evidence == "matched: 'pilne'; 'natychmiast*'; 'niezwlocznie' and 2 more"
