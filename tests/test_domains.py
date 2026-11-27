import pytest

from phishing_analyzer.domains import (
    Brand,
    contains_keyword,
    defang_url,
    domain_of_address,
    is_brand_domain,
    levenshtein,
    normalize_confusables,
    normalize_text,
    org_domain,
)


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("mail.example.com", "example.com"),
        ("Example.COM.", "example.com"),
        ("a.b.example.co.uk", "example.co.uk"),
        ("podatki.gov.pl", "podatki.gov.pl"),  # gov.pl is a public suffix
        ("mail.evil.test", "evil.test"),  # reserved TLD, not in the suffix list
        ("evil.invalid", "evil.invalid"),
        ("192.0.2.10", None),
        ("localhost", None),
        ("", None),
        (None, None),
    ],
)
def test_org_domain(host, expected):
    assert org_domain(host) == expected


def test_domain_of_address():
    assert domain_of_address("User@Mail.Example.com") == "mail.example.com"
    assert domain_of_address("no-at-sign") is None
    assert domain_of_address(None) is None


def test_is_brand_domain_compares_org_domains():
    brand = Brand(name="pko", keywords=("pko",), domains=("pkobp.pl",))
    assert is_brand_domain("pkobp.pl", brand)
    assert is_brand_domain("kampanie.pkobp.pl", brand)
    assert not is_brand_domain("pkobp.pl.evil.test", brand)
    assert not is_brand_domain("evilpkobp.pl", brand)


def test_org_domain_match_never_works_for_a_public_suffix():
    # gov.pl is on the Public Suffix List: podatki.gov.pl is its own org domain,
    # so listing gov.pl under `domains` matches nothing. That is why domain_suffixes exists.
    brand = Brand(name="gov", keywords=("gov",), domains=("gov.pl",))
    assert not is_brand_domain("podatki.gov.pl", brand)


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("podatki.gov.pl", True),
        ("a.b.gov.pl", True),
        ("PODATKI.GOV.PL.", True),
        ("gov.pl", False),  # the bare suffix is not a sender domain
        ("evilgov.pl", False),  # no dot boundary
        ("gov.pl.evil.test", False),  # suffix in the middle, not at the end
    ],
)
def test_is_brand_domain_with_domain_suffixes(host, expected):
    brand = Brand(name="gov", keywords=("gov",), domain_suffixes=("gov.pl",))
    assert is_brand_domain(host, brand) is expected


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://evil.example/x?a=1", "hxxps://evil[.]example/x?a=1"),
        ("HTTP://evil.example", "hxxp://evil[.]example"),
        ("www.evil.example/login", "www[.]evil[.]example/login"),
        ("http://[::1/broken", "hxxp://[::1/broken"),  # malformed: must not raise
    ],
)
def test_defang_url(url, expected):
    assert defang_url(url) == expected


def test_normalize_text_strips_polish_diacritics():
    assert normalize_text("Urząd Skarbowy ŁÓDŹ") == "urzad skarbowy lodz"


def test_contains_keyword_matches_whole_words_only():
    assert contains_keyword("ing bank slaski", "ing")
    assert not contains_keyword("marketing team", "ing")
    assert contains_keyword("poczta polska s.a.", "poczta polska")


@pytest.mark.parametrize(
    ("a", "b", "distance"),
    [("inpost", "inpost", 0), ("inpost", "inpots", 2), ("mbank", "mbanc", 1), ("", "abc", 3)],
)
def test_levenshtein(a, b, distance):
    assert levenshtein(a, b) == distance
    assert levenshtein(b, a) == distance


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        ("paypa1", "paypal"),
        ("xn--pypal-4ve", "paypal"),  # "pаypal" with a Cyrillic "а"
        ("rnbank", "mbank"),
        ("xn--invalid-punycode-", "xn--invalid-punycode-"),  # not decodable: kept as is
    ],
)
def test_normalize_confusables(label, expected):
    assert normalize_confusables(label) == expected
