import pytest

from phishing_analyzer.analyzers import headers
from phishing_analyzer.domains import LookalikeContext, org_domain
from phishing_analyzer.models import IndicatorId
from phishing_analyzer.parser import parse_bytes, parse_file

# `brands` comes from conftest.py: the brand list of the shipped rules.yaml.
LIMIT = 25 * 1024 * 1024


def _ids(findings) -> set[IndicatorId]:
    return {finding.id for finding in findings}


def _email(from_header: str, extra_headers: str = ""):
    raw = f"From: {from_header}\r\n{extra_headers}Subject: test\r\n\r\nbody\r\n"
    return parse_bytes(raw.encode("utf-8"), file_name="test.eml")


def test_clean_newsletter_has_no_header_findings(fixture_path, brands):
    # Return-Path uses mail.example.com, From uses example.com: same organization.
    email = parse_file(fixture_path("clean_newsletter.eml"), LIMIT)
    assert headers.analyze(email, brands) == []


def test_spoofed_mail_triggers_all_header_indicators(fixture_path, brands):
    email = parse_file(fixture_path("spoofed_auth_fail.eml"), LIMIT)
    findings = headers.analyze(email, brands, LookalikeContext())
    assert _ids(findings) == {
        IndicatorId.FROM_REPLYTO_MISMATCH,
        IndicatorId.FROM_RETURNPATH_MISMATCH,
        IndicatorId.DISPLAY_NAME_SPOOF,
        IndicatorId.SENDER_BRAND_LOOKALIKE,  # exact match: no context needed
    }
    spoof = next(f for f in findings if f.id == IndicatorId.DISPLAY_NAME_SPOOF)
    assert "pko_bp" in spoof.evidence
    assert "pko-bp-alerts.test" in spoof.evidence
    sender = next(f for f in findings if f.id == IndicatorId.SENDER_BRAND_LOOKALIKE)
    assert sender.evidence == "From: pko-bp-alerts[.]test imitates 'pko_bp'"


def test_brand_name_from_legitimate_domain_is_not_spoofing(brands):
    email = _email("PKO Bank Polski <powiadomienia@kampanie.pkobp.pl>")
    assert headers.analyze(email, brands) == []


def test_polish_diacritics_in_display_name_are_normalized(brands):
    email = _email("=?utf-8?q?Urz=C4=85d_Skarbowy?= <zwrot@podatki-zwrot.test>")
    assert _ids(headers.analyze(email, brands)) == {IndicatorId.DISPLAY_NAME_SPOOF}


# "e-Urząd Skarbowy", encoded as the header would be in a real mail.
E_URZAD = "=?utf-8?q?e-Urz=C4=85d_Skarbowy?="


def test_government_sender_under_gov_pl_is_legitimate(brands):
    email = _email(f"{E_URZAD} <noreply@podatki.gov.pl>")
    assert headers.analyze(email, brands) == []


@pytest.mark.parametrize("sender_domain", ["evilgov.pl", "gov.pl.evil.test"])
def test_fake_government_domains_are_spoofing(brands, sender_domain):
    email = _email(f"{E_URZAD} <noreply@{sender_domain}>")
    findings = headers.analyze(email, brands)
    assert _ids(findings) == {IndicatorId.DISPLAY_NAME_SPOOF}
    assert "gov_pl" in findings[0].evidence


def test_brand_keyword_inside_another_word_does_not_match(brands):
    # "ing" must not match inside "Marketing".
    email = _email("Marketing Team <team@example.com>")
    assert headers.analyze(email, brands) == []


@pytest.mark.parametrize(
    "from_header",
    [
        "mBank BLIK <powiadomienia@mbank.pl>",  # BLIK is a topic, the sender is the bank
        "Meta Biegu <zapisy@example.com>",  # "meta" = finish line, not the company
        "Market Outlook <newsletter@example.com>",  # "outlook" as an ordinary word
    ],
)
def test_common_words_are_not_brand_spoofing(brands, from_header):
    assert headers.analyze(_email(from_header), brands) == []


# --- SENDER_BRAND_LOOKALIKE --------------------------------------------------------------


def test_sender_domain_imitating_a_brand(brands):
    email = _email("Obsluga <info@pkobp-pomoc.test>")
    findings = headers.analyze(email, brands, LookalikeContext())  # exact: no context needed
    sender = next(f for f in findings if f.id == IndicatorId.SENDER_BRAND_LOOKALIKE)
    assert sender.evidence == "From: pkobp-pomoc[.]test imitates 'pko_bp'"


def test_reply_to_domain_imitating_a_brand(brands):
    email = _email("Sklep <sklep@example.com>", "Reply-To: zwroty@allegro-zwroty.test\r\n")
    findings = headers.analyze(email, brands, LookalikeContext())
    sender = next(f for f in findings if f.id == IndicatorId.SENDER_BRAND_LOOKALIKE)
    assert sender.evidence == "Reply-To: allegro-zwroty[.]test imitates 'allegro'"


def test_legitimate_brand_sender_is_not_a_lookalike(brands):
    email = _email("PKO Bank Polski <powiadomienia@kampanie.pkobp.pl>")
    assert headers.analyze(email, brands, LookalikeContext()) == []


def test_typo_sender_needs_context(brands):
    email = _email("Shop <hi@minted.example>")
    assert headers.analyze(email, brands, LookalikeContext()) == []
    opened = LookalikeContext(mentioned_brands=frozenset({"vinted"}))
    assert _ids(headers.analyze(email, brands, opened)) == {IndicatorId.SENDER_BRAND_LOOKALIKE}


def test_address_in_display_name_with_other_domain(brands):
    email = _email('"support@bank.example.com" <x@evil.test>')
    findings = headers.analyze(email, brands)
    assert _ids(findings) == {IndicatorId.DISPLAY_NAME_SPOOF}
    assert "example.com" in findings[0].evidence


def test_address_in_display_name_with_same_domain_is_fine(brands):
    email = _email('"news@example.com" <news@mail.example.com>')
    assert headers.analyze(email, brands) == []


def test_missing_from_gives_no_findings(fixture_path, brands):
    email = parse_file(fixture_path("missing_headers.eml"), LIMIT)
    assert headers.analyze(email, brands) == []


def test_brand_entries_in_config_are_complete(brands):
    assert brands, "rules.yaml must define brands"
    for brand in brands:
        assert brand.keywords, brand.name
        assert brand.domains or brand.domain_suffixes, brand.name
        for keyword in brand.keywords:
            assert keyword == keyword.lower(), brand.name


def test_config_domains_are_their_own_org_domain(brands):
    # An entry under `domains` that is not an org domain can never match (like gov.pl);
    # such entries belong under `domain_suffixes`.
    for brand in brands:
        for domain in brand.domains:
            assert org_domain(domain) == domain, f"{brand.name}: {domain}"


def test_unverified_domains_are_not_whitelisted(brands):
    all_domains = {domain for brand in brands for domain in brand.domains}
    assert {"dpd.pl", "pko.pl", "inpost.eu"}.isdisjoint(all_domains)


def test_new_brands_are_present(brands):
    by_name = {brand.name: brand for brand in brands}
    assert set(by_name["meta"].domains) == {"facebook.com", "facebookmail.com"}
    assert by_name["meta"].keywords == ("facebook",)
    assert "blik" not in by_name  # BLIK is a topic of bank mails, not a sender brand
    assert "outlook" not in by_name["microsoft"].keywords
    assert "microsoft outlook" in by_name["microsoft"].keywords
    assert by_name["zus"].domains == ("zus.pl",)
    assert set(by_name["vinted"].domains) == {"vinted.pl", "vinted.com"}
    assert "sharepointonline.com" in by_name["microsoft"].domains
    assert by_name["gov_pl"].domain_suffixes == ("gov.pl",)
    assert by_name["gov_pl"].domains == ()
