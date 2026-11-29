import pytest

from phishing_analyzer.analyzers import urls
from phishing_analyzer.analyzers.urls import UrlSettings
from phishing_analyzer.domains import LookalikeContext
from phishing_analyzer.models import IndicatorId
from phishing_analyzer.parser import parse_bytes, parse_file

LIMIT = 25 * 1024 * 1024


@pytest.fixture(scope="module")
def settings(rules):
    return UrlSettings.from_config(rules["urls"], rules["limits"])


def _html(body: str) -> bytes:
    return (
        "From: a@example.com\r\nSubject: t\r\nMIME-Version: 1.0\r\n"
        'Content-Type: text/html; charset="utf-8"\r\n\r\n' + body + "\r\n"
    ).encode("utf-8")


def _text(body: str) -> bytes:
    return f"From: a@example.com\r\nSubject: t\r\n\r\n{body}\r\n".encode()


def _analyze(email, brands, settings):
    """(analyzed URLs, findings) for tests that do not look at the total count."""
    url_infos, findings, _total = urls.analyze(email, brands, settings)
    return url_infos, findings


def _run(raw: bytes, brands, settings):
    return _analyze(parse_bytes(raw, file_name="t.eml"), brands, settings)


def _ids(findings) -> set[IndicatorId]:
    return {f.id for f in findings}


def _flags_of(url_infos, url: str) -> set[IndicatorId]:
    return set(next(u for u in url_infos if u.url == url).flags)


# --- extraction --------------------------------------------------------------------------


def test_clean_newsletter_has_no_url_findings(fixture_path, brands, settings):
    email = parse_file(fixture_path("clean_newsletter.eml"), LIMIT)
    url_infos, findings = _analyze(email, brands, settings)
    assert [u.url for u in url_infos] == ["https://www.example.com/news"]
    assert url_infos[0].display_text == "www.example.com/news"
    assert findings == []


def test_extraction_skips_non_web_links_and_scripts(brands, settings):
    raw = _html(
        '<a href=" https://a.example.com/x ">A</a> <a href="mailto:x@example.com">mail</a>'
        '<a href="javascript:alert(1)">js</a> <script>var u="https://in-script.example";</script>'
        "Text link https://b.example.com/page."
    )
    url_infos, _ = _run(raw, brands, settings)
    # href is trimmed, trailing "." of a sentence is not part of the URL
    assert [u.url for u in url_infos] == ["https://a.example.com/x", "https://b.example.com/page"]


def test_urls_are_deduplicated_and_capped(brands):
    raw = _text(" ".join(f"https://example.com/{i % 5}" for i in range(50)))
    email = parse_bytes(raw, file_name="t.eml")
    url_infos, _, total = urls.analyze(email, brands, UrlSettings(max_urls=3))
    assert [u.url for u in url_infos] == [f"https://example.com/{i}" for i in range(3)]
    assert total == 5  # 5 distinct URLs, duplicates are not counted


def test_link_over_the_configured_limit_is_skipped_but_counted(brands, settings):
    # max_urls harmless links, then one malicious link as number max_urls + 1. This is the
    # trick the limit invites: hide the bad link behind many good ones.
    harmless = " ".join(f"https://example.com/page/{i}" for i in range(settings.max_urls))
    raw = _text(f"{harmless} http://203.0.113.66/login")
    email = parse_bytes(raw, file_name="t.eml")

    url_infos, findings, total = urls.analyze(email, brands, settings)

    assert settings.max_urls == 500  # the value from rules.yaml
    assert total == settings.max_urls + 1  # -> urls_total
    assert len(url_infos) == settings.max_urls  # -> urls_analyzed
    assert "http://203.0.113.66/login" not in {u.url for u in url_infos}
    # The skipped link was not checked, so its indicators are missing: exactly why the
    # totals must be visible in the result, and why the cut is an indicator of its own.
    ids = {f.id for f in findings}
    assert {IndicatorId.URL_IP_HOST, IndicatorId.URL_NO_TLS}.isdisjoint(ids)
    limit = next(f for f in findings if f.id == IndicatorId.URL_LIMIT_EXCEEDED)
    assert limit.evidence == "checked 500 of 501 URLs"


def test_total_equals_analyzed_under_the_limit(brands, settings):
    raw = _text("https://example.com/a http://203.0.113.66/login")
    url_infos, findings, total = urls.analyze(parse_bytes(raw, file_name="t.eml"), brands, settings)
    assert total == len(url_infos) == 2
    assert IndicatorId.URL_IP_HOST in {f.id for f in findings}
    assert IndicatorId.URL_LIMIT_EXCEEDED not in {f.id for f in findings}


def test_url_info_contract(brands, settings):
    url_infos, _ = _run(_html('<a href="http://evil.test/a">Click</a>'), brands, settings)
    assert url_infos[0].model_dump() == {
        "url": "http://evil.test/a",
        "url_defanged": "hxxp://evil[.]test/a",
        "domain": "evil.test",
        "display_text": "Click",
        "flags": [IndicatorId.URL_NO_TLS],
    }


# --- link text vs target -----------------------------------------------------------------


def test_link_mismatch_fixture(fixture_path, brands, settings):
    email = parse_file(fixture_path("link_mismatch.eml"), LIMIT)
    url_infos, findings = _analyze(email, brands, settings)

    assert IndicatorId.URL_TEXT_MISMATCH in _flags_of(
        url_infos, "https://login.secure-update.test/pkobp/"
    )
    # brand domain in the text: mismatch even through a whitelisted tracking domain
    assert IndicatorId.URL_TEXT_MISMATCH in _flags_of(
        url_infos, "https://example.us1.list-manage.com/track/click?u=1"
    )
    # ordinary newsletter through the same tracker: no mismatch
    assert IndicatorId.URL_TEXT_MISMATCH not in _flags_of(
        url_infos, "https://example.us1.list-manage.com/track/click?u=2"
    )
    # "tutaj" names no domain
    assert _flags_of(url_infos, "https://www.example.com/help") == set()

    mismatch = next(f for f in findings if f.id == IndicatorId.URL_TEXT_MISMATCH)
    assert mismatch.evidence == (
        "text www[.]pkobp[.]pl -> login[.]secure-update[.]test; "
        "text www[.]pkobp[.]pl -> example[.]us1[.]list-manage[.]com"
    )


@pytest.mark.parametrize(
    ("text", "href", "mismatch"),
    [
        ("www.example.com", "https://news.example.com/x", False),  # same organization
        ("pkobp.pl", "https://www.ipko.pl/", False),  # same brand, other domain
        ("https://www.example.com/a", "https://evil.test/a", True),
        ("example.com", "http://203.0.113.5/", True),  # domain shown, IP behind
        ("Zobacz szczegoly", "https://evil.test/", False),  # no domain in the text
    ],
)
def test_text_mismatch_rules(brands, settings, text, href, mismatch):
    url_infos, _ = _run(_html(f'<a href="{href}">{text}</a>'), brands, settings)
    assert (IndicatorId.URL_TEXT_MISMATCH in url_infos[0].flags) is mismatch


# --- host heuristics ---------------------------------------------------------------------


def test_ip_url_fixture_including_decimal_ip(fixture_path, brands, settings):
    email = parse_file(fixture_path("ip_url.eml"), LIMIT)
    url_infos, findings = _analyze(email, brands, settings)
    assert [u.url for u in url_infos] == [
        "http://203.0.113.10/paczka/status",
        "http://3405803786/odbior",  # 203.0.113.10 written as one number
    ]
    assert all(IndicatorId.URL_IP_HOST in u.flags for u in url_infos)
    assert {IndicatorId.URL_IP_HOST, IndicatorId.URL_NO_TLS} <= _ids(findings)


def test_punycode_fixture(fixture_path, brands, settings):
    email = parse_file(fixture_path("punycode_lookalike.eml"), LIMIT)
    url_infos, findings = _analyze(email, brands, settings)
    assert {IndicatorId.URL_PUNYCODE, IndicatorId.URL_BRAND_LOOKALIKE} <= set(url_infos[0].flags)
    lookalike = next(f for f in findings if f.id == IndicatorId.URL_BRAND_LOOKALIKE)
    assert "imitates 'paypal'" in lookalike.evidence


def test_unicode_host_without_punycode_is_flagged(brands, settings):
    url_infos, _ = _run(_text("https://pаypal.test/login"), brands, settings)  # Cyrillic а
    assert IndicatorId.URL_PUNYCODE in url_infos[0].flags
    assert IndicatorId.URL_BRAND_LOOKALIKE in url_infos[0].flags


def test_brand_lookalike_fixture(fixture_path, brands, settings):
    email = parse_file(fixture_path("brand_lookalike.eml"), LIMIT)
    url_infos, findings = _analyze(email, brands, settings)
    for url in [
        "https://allegro-zamowienia.test/zamowienie/123",  # brand as a token
        "https://pkobp.pl.konto-weryfikacja.test/login",  # brand domain as a subdomain
        "https://rnbank.test/panel",  # "rn" looks like "m": mbank
    ]:
        assert IndicatorId.URL_BRAND_LOOKALIKE in _flags_of(url_infos, url), url
    lookalike = next(f for f in findings if f.id == IndicatorId.URL_BRAND_LOOKALIKE)
    assert lookalike.evidence.count("imitates") == 3


@pytest.mark.parametrize(
    "url",
    [
        "https://www.pkobp.pl/",  # the brand itself
        "https://kampanie.mbank.pl/",
        "https://office-supplies.example/",  # "office" is not a look-alike label
        "https://olaf.example/",  # short brand "olx": no edit-distance match
        "https://marketing-tools.example/",  # "ing" only as a whole token
    ],
)
def test_no_lookalike_for_legitimate_or_unrelated_hosts(brands, settings, url):
    url_infos, _ = _run(_text(url), brands, settings)
    assert IndicatorId.URL_BRAND_LOOKALIKE not in url_infos[0].flags


def test_typo_link_is_flagged_only_with_context(brands, settings):
    email = parse_bytes(_text("https://minted.example/sale"), file_name="t.eml")
    closed, _, _ = urls.analyze(email, brands, settings, LookalikeContext())
    assert IndicatorId.URL_BRAND_LOOKALIKE not in closed[0].flags
    lured = LookalikeContext(lures=("PAYMENT_REQUEST",))
    opened, findings, _ = urls.analyze(email, brands, settings, lured)
    assert IndicatorId.URL_BRAND_LOOKALIKE in opened[0].flags
    evidence = next(f.evidence for f in findings if f.id == IndicatorId.URL_BRAND_LOOKALIKE)
    assert evidence.endswith("(typo match, accepted: mail has PAYMENT_REQUEST)")


def test_exact_brand_token_in_link_needs_no_context(brands, settings):
    email = parse_bytes(_text("https://inpost-doplata.test/"), file_name="t.eml")
    url_infos, _, _ = urls.analyze(email, brands, settings, LookalikeContext())
    assert IndicatorId.URL_BRAND_LOOKALIKE in url_infos[0].flags


def test_typo_of_long_brand_name_is_a_lookalike(brands, settings):
    url_infos, _ = _run(_text("https://inpst.test/"), brands, settings)  # one letter missing
    assert IndicatorId.URL_BRAND_LOOKALIKE in url_infos[0].flags


@pytest.mark.parametrize(
    ("url", "indicator"),
    [
        ("https://bit.ly/3abc", IndicatorId.URL_SHORTENER),
        ("https://prize.example.xyz/", IndicatorId.URL_SUSPICIOUS_TLD),
        ("https://pkobp.pl@evil.test/login", IndicatorId.URL_USERINFO_AT),
        ("https://a.b.c.d.evil.test/", IndicatorId.URL_MANY_SUBDOMAINS),
        ("http://example.com/", IndicatorId.URL_NO_TLS),
    ],
)
def test_single_flags(brands, settings, url, indicator):
    url_infos, findings = _run(_text(url), brands, settings)
    assert indicator in url_infos[0].flags
    assert indicator in _ids(findings)


def test_three_subdomains_are_still_fine(brands, settings):
    url_infos, _ = _run(_text("https://a.b.c.example.com/"), brands, settings)
    assert IndicatorId.URL_MANY_SUBDOMAINS not in url_infos[0].flags


def test_bare_www_link_is_not_called_insecure(brands, settings):
    url_infos, _ = _run(_text("see www.example.com/page"), brands, settings)
    assert url_infos[0].url == "www.example.com/page"
    assert IndicatorId.URL_NO_TLS not in url_infos[0].flags


def test_broken_url_does_not_crash(brands, settings):
    # Broken IPv6 brackets make urlsplit raise ValueError; the URL is kept, but unanalyzed.
    url_infos, _ = _run(_html('<a href="http://[::1/broken">x</a>'), brands, settings)
    assert url_infos[0].url == "http://[::1/broken"
    assert url_infos[0].url_defanged == "hxxp://[::1/broken"
    assert url_infos[0].domain is None
    assert url_infos[0].flags == []


def test_password_form(brands, settings):
    raw = _html('<form action="https://evil.test/p"><input type="Password" name="p"></form>')
    _, findings = _run(raw, brands, settings)
    assert IndicatorId.BODY_PASSWORD_FORM in _ids(findings)


def test_one_finding_per_indicator_with_at_most_three_examples(brands, settings):
    raw = _text(" ".join(f"http://203.0.113.{i}/" for i in range(1, 6)))
    _, findings = _run(raw, brands, settings)
    ip = [f for f in findings if f.id == IndicatorId.URL_IP_HOST]
    assert len(ip) == 1
    assert ip[0].evidence.endswith("and 2 more")
    assert "203[.]0[.]113[.]1" in ip[0].evidence  # evidence is defanged
