import pytest

from phishing_analyzer.domains import (
    Brand,
    LookalikeContext,
    contains_keyword,
    defang_url,
    domain_of_address,
    find_lookalike,
    is_brand_domain,
    lookalike_evidence,
    max_typo_distance,
    normalize_confusables,
    normalize_text,
    org_domain,
    osa_distance,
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
    [
        ("inpost", "inpost", 0),
        ("mbank", "mbanc", 1),  # substitution
        ("inpost", "inpst", 1),  # deletion
        ("inpost", "inposst", 1),  # insertion
        ("pkobp", "pkopb", 1),  # swap of neighbours: 1 with OSA, 2 with Levenshtein
        ("inpost", "inpots", 1),
        ("microsoft", "micorsfot", 2),  # two swaps
        ("", "abc", 3),
        ("abc", "ca", 3),  # restricted: a swapped pair is not edited again
    ],
)
def test_osa_distance(a, b, distance):
    assert osa_distance(a, b) == distance
    assert osa_distance(b, a) == distance


@pytest.mark.parametrize(
    ("label", "limit"),
    [
        ("olx", 0),
        ("dhl", 0),
        ("mbank", 1),
        ("inpost", 1),
        ("allegro", 1),
        ("facebook", 2),
        ("santander", 2),
    ],
)
def test_max_typo_distance_depends_on_length(label, limit):
    assert max_typo_distance(label) == limit


# --- find_lookalike and the context gate -------------------------------------------------


@pytest.mark.parametrize(
    ("host", "brand", "approximate"),
    [
        ("pkobp-login.test", "pko_bp", False),  # brand label as a token
        ("pkobp.pl.evil.test", "pko_bp", False),  # brand domain as a subdomain
        ("rnbank.test", "mbank", False),  # "rn" looks like "m": exact after mapping
        ("pko-bp-alerts.test", "pko_bp", False),  # neighbour tokens joined: pko + bp
        ("pay-pal.test", "paypal", False),
        ("pk-obp.test", "pko_bp", False),  # the hyphen can split the name anywhere
        # The brand label "poczta-polska" has its own hyphen: compared without it.
        ("poczta-polska-dostawa.test", "poczta_polska", False),
        ("pocztapolska-dostawa.test", "poczta_polska", False),
        ("pkopb.test", "pko_bp", True),  # swapped letters
        ("pkopb-login.test", "pko_bp", True),  # typo inside a token
        ("sanatnder.test", "santander", True),
        ("micorsfot.test", "microsoft", True),  # two edits allowed for 8+ letters
        ("minted.example", "vinted", True),  # an ordinary word, still a typo match
    ],
)
def test_find_lookalike(brands, host, brand, approximate):
    match = find_lookalike(host, brands)
    assert match is not None
    assert (match.brand.name, match.approximate) == (brand, approximate)


@pytest.mark.parametrize(
    "host",
    [
        "pkobp.pl",  # the brand itself
        "dpl.example",  # "dpd" is 3 letters: exact only, no typo match
        "microcosm.test",  # 3 edits from "microsoft"
        "inpo.test",  # 2 edits from "inpost" (6 letters allow 1)
        "googleapis.com",  # contains "google", but there is no substring search
        "goo-glee.test",  # joins to "googlee": one letter off, but joined pairs are exact only
    ],
)
def test_no_lookalike(brands, host):
    assert find_lookalike(host, brands) is None


def test_joined_tokens_are_compared_exactly_not_with_typos(brands):
    # "pko-pb" joins to "pkopb", one swap from "pkobp". Typo matching is NOT done on joined
    # pairs, so this is not found through the join (and "pko", "pb" alone are too far).
    assert find_lookalike("pko-pb-alerts.test", brands) is None


def test_exact_match_does_not_need_context(brands):
    evidence = lookalike_evidence("pkobp-login.test", brands, LookalikeContext())
    assert evidence is not None
    assert evidence[1] == "pkobp-login[.]test imitates 'pko_bp'"


def test_typo_match_without_context_is_rejected(brands):
    assert lookalike_evidence("minted.example", brands, LookalikeContext()) is None


@pytest.mark.parametrize(
    ("context", "reason"),
    [
        (LookalikeContext(mentioned_brands=frozenset({"vinted"})), "mail mentions the brand"),
        (LookalikeContext(lures=("CREDENTIAL_REQUEST",)), "mail has CREDENTIAL_REQUEST"),
    ],
)
def test_typo_match_with_context_is_accepted_and_explained(brands, context, reason):
    brand, evidence = lookalike_evidence("minted.example", brands, context)
    assert brand.name == "vinted"
    assert evidence == f"minted[.]example imitates 'vinted' (typo match, accepted: {reason})"


def test_mentioning_another_brand_does_not_open_the_gate(brands):
    context = LookalikeContext(mentioned_brands=frozenset({"allegro"}))
    assert lookalike_evidence("minted.example", brands, context) is None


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
