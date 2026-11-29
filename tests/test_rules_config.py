from pathlib import Path

import pytest
import yaml

from phishing_analyzer.analyzers.content import MIN_STEM_LENGTH, STEM_MARK
from phishing_analyzer.domains import normalize_text, org_domain
from phishing_analyzer.models import IndicatorId

RULES_PATH = Path(__file__).resolve().parents[1] / "config" / "rules.yaml"
ALLOWED_CATEGORIES = {"auth", "headers", "url", "content", "attachment"}


@pytest.fixture(scope="module")
def rules() -> dict:
    return yaml.safe_load(RULES_PATH.read_text(encoding="utf-8"))


def test_every_indicator_id_has_a_rule_and_vice_versa(rules):
    in_code = {indicator.value for indicator in IndicatorId}
    in_config = set(rules["indicators"])
    assert in_code - in_config == set(), "IDs missing in rules.yaml"
    assert in_config - in_code == set(), "rules.yaml has IDs unknown to models.py"


def test_indicator_entries_are_complete(rules):
    for indicator_id, entry in rules["indicators"].items():
        assert entry["category"] in ALLOWED_CATEGORIES, indicator_id
        assert isinstance(entry["weight"], int), indicator_id
        assert entry["description"].strip(), indicator_id


def test_only_auth_all_pass_lowers_the_score(rules):
    negative = {i for i, entry in rules["indicators"].items() if entry["weight"] < 0}
    assert negative == {"AUTH_ALL_PASS"}


def test_thresholds_are_ordered(rules):
    thresholds = rules["thresholds"]
    assert 0 < thresholds["suspicious"] < thresholds["phishing"] <= 100


def test_limits_are_positive(rules):
    assert all(value > 0 for value in rules["limits"].values())


# --- content keywords --------------------------------------------------------------------


def test_content_entries_are_content_indicators(rules):
    for name, entry in rules["content"].items():
        assert rules["indicators"][name]["category"] == "content", name
        assert entry["min_matches"] >= 1, name
        assert entry["keywords"], name


def _all_keywords(rules):
    return [(name, kw) for name, entry in rules["content"].items() for kw in entry["keywords"]]


def test_keywords_are_already_normalized(rules):
    # Lowercase and without diacritics, so what is written is exactly what is matched.
    for name, keyword in _all_keywords(rules):
        assert normalize_text(keyword) == keyword, f"{name}: {keyword}"


def test_stems_have_the_star_only_at_the_end_and_five_letters_before_it(rules):
    for name, keyword in _all_keywords(rules):
        if STEM_MARK not in keyword:
            continue
        assert keyword.count(STEM_MARK) == 1 and keyword.endswith(STEM_MARK), f"{name}: {keyword}"
        last_word = keyword[: -len(STEM_MARK)].split()[-1]
        assert len(last_word) >= MIN_STEM_LENGTH, f"{name}: stem too short: {keyword}"


def test_stem_length_check_itself_rejects_short_stems():
    # Guards the guard: the rule above must fail for a stem like "kon*".
    last_word = "kon*"[:-1].split()[-1]
    assert len(last_word) < MIN_STEM_LENGTH


# --- url and attachment lists ------------------------------------------------------------


@pytest.mark.parametrize("key", ["shorteners", "tracking_redirect_domains"])
def test_url_domain_lists_hold_organizational_domains(rules, key):
    # They are compared with the org domain of a link, so a subdomain here would never match.
    for domain in rules["urls"][key]:
        assert org_domain(domain) == domain, f"{key}: {domain}"


def test_suspicious_tlds_have_no_dot(rules):
    assert all("." not in tld and tld == tld.lower() for tld in rules["urls"]["suspicious_tlds"])


def test_attachment_lists_are_lowercase_without_dots(rules):
    for key, values in rules["attachments"].items():
        for value in values:
            assert value == value.lower() and not value.startswith("."), f"{key}: {value}"


def test_document_and_dangerous_extensions_do_not_overlap(rules):
    section = rules["attachments"]
    assert set(section["document_extensions"]).isdisjoint(section["dangerous_extensions"])
