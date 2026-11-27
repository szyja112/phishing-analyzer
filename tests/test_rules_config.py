from pathlib import Path

import pytest
import yaml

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
