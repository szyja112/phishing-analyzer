import dataclasses

import pytest

from phishing_analyzer import scoring
from phishing_analyzer.models import (
    AuthenticationResult,
    DmarcResult,
    Finding,
    IndicatorId,
    SpfResult,
)
from phishing_analyzer.scoring import ScoringSettings

ID = IndicatorId  # short alias, only to keep the test tables readable


@pytest.fixture(scope="module")
def settings(rules):
    return ScoringSettings.from_config(rules)


def _score(settings, *ids, authentication=None):
    findings = [Finding(id=i, evidence=f"evidence for {i.value}") for i in ids]
    return scoring.score(findings, authentication or AuthenticationResult(), settings)


@pytest.mark.parametrize(
    ("ids", "expected_score", "expected_verdict"),
    [
        ((ID.URL_IP_HOST,), 25, "clean"),  # 25 < 30
        ((ID.URL_IP_HOST, ID.URL_NO_TLS), 30, "suspicious"),  # exactly the suspicious threshold
        ((ID.URL_TEXT_MISMATCH, ID.URL_IP_HOST), 55, "suspicious"),
        ((ID.URL_TEXT_MISMATCH, ID.URL_IP_HOST, ID.URL_NO_TLS), 60, "phishing"),  # exactly 60
    ],
)
def test_thresholds(settings, ids, expected_score, expected_verdict):
    result = _score(settings, *ids)
    assert (result.score, result.verdict) == (expected_score, expected_verdict)


def test_score_is_clamped_to_100(settings):
    result = _score(
        settings, ID.ATTACH_DOUBLE_EXT, ID.ATTACH_DANGEROUS_EXT, ID.URL_TEXT_MISMATCH, ID.DMARC_FAIL
    )
    assert result.score == 100  # 35 + 30 + 30 + 25 = 120


def test_score_is_clamped_to_0(settings):
    result = _score(settings, ID.AUTH_ALL_PASS)
    assert (result.score, result.verdict) == (0, "clean")  # -10 -> 0
    assert result.indicators[0].weight == -10  # the indicator itself keeps its real weight


@pytest.mark.parametrize("blocker", sorted(scoring.AUTH_ALL_PASS_BLOCKERS))
def test_auth_all_pass_is_dropped_next_to_spoofing_signs(settings, blocker):
    result = _score(settings, ID.AUTH_ALL_PASS, blocker)
    assert [i.id for i in result.indicators] == [blocker]


def test_auth_all_pass_stays_otherwise(settings):
    result = _score(settings, ID.AUTH_ALL_PASS, ID.URL_NO_TLS)
    assert {i.id for i in result.indicators} == {ID.AUTH_ALL_PASS, ID.URL_NO_TLS}


@pytest.mark.parametrize(
    ("indicator", "authentication", "expected_weight"),
    [
        (ID.SPF_FAIL, AuthenticationResult(spf=SpfResult(result="fail", confidence="low")), 10),
        (
            ID.SPF_SOFTFAIL,
            AuthenticationResult(spf=SpfResult(result="softfail", confidence="low")),
            5,
        ),
        (
            ID.DMARC_FAIL,
            AuthenticationResult(dmarc=DmarcResult(result="fail", confidence="low")),
            12,
        ),
        (ID.SPF_FAIL, AuthenticationResult(spf=SpfResult(result="fail", confidence="high")), 20),
        (
            ID.DMARC_FAIL,
            AuthenticationResult(dmarc=DmarcResult(result="fail", confidence="high")),
            25,
        ),
    ],
)
def test_low_confidence_halves_the_weight(settings, indicator, authentication, expected_weight):
    (result_indicator,) = _score(settings, indicator, authentication=authentication).indicators
    assert result_indicator.weight == expected_weight
    reduced = expected_weight < settings.indicators[indicator].weight
    assert ("reduced to" in result_indicator.evidence) is reduced


def test_low_confidence_does_not_touch_other_indicators(settings):
    authentication = AuthenticationResult(spf=SpfResult(result="fail", confidence="low"))
    (result_indicator,) = _score(settings, ID.DKIM_FAIL, authentication=authentication).indicators
    assert result_indicator.weight == 20


def test_hard_override_forces_phishing(settings):
    overridden = dataclasses.replace(settings, hard_override=frozenset({ID.URL_NO_TLS}))
    result = _score(overridden, ID.URL_NO_TLS)
    assert (result.score, result.verdict) == (5, "phishing")


def test_indicators_sorted_by_weight_then_id(settings):
    result = _score(
        settings, ID.URL_NO_TLS, ID.URGENCY_LANGUAGE, ID.URL_SHORTENER, ID.ATTACH_DOUBLE_EXT
    )
    assert [i.id for i in result.indicators] == [
        ID.ATTACH_DOUBLE_EXT,  # 35
        ID.URGENCY_LANGUAGE,  # 10, ties sorted by ID
        ID.URL_SHORTENER,  # 10
        ID.URL_NO_TLS,  # 5
    ]


def test_duplicate_findings_become_one_indicator(settings):
    findings = [Finding(id=ID.URL_IP_HOST, evidence="a"), Finding(id=ID.URL_IP_HOST, evidence="b")]
    result = scoring.score(findings, AuthenticationResult(), settings)
    assert len(result.indicators) == 1
    assert result.indicators[0].evidence == "a; b"
    assert result.score == 25  # counted once


def test_indicator_carries_category_and_description_from_rules(settings):
    (indicator,) = _score(settings, ID.SPF_FAIL).indicators
    assert indicator.category == "auth"
    assert indicator.description == settings.indicators[ID.SPF_FAIL].description


@pytest.mark.parametrize(
    ("ids", "action"),
    [
        ((), "none"),
        ((ID.URL_IP_HOST, ID.URL_NO_TLS), "manual_review"),
        ((ID.ATTACH_DOUBLE_EXT, ID.ATTACH_DANGEROUS_EXT), "block_sender"),
    ],
)
def test_recommended_action_follows_the_verdict(settings, ids, action):
    assert _score(settings, *ids).recommended_action == action


# --- config validation -------------------------------------------------------------------


def test_missing_indicator_in_config_is_rejected(rules):
    broken = {
        **rules,
        "indicators": {k: v for k, v in rules["indicators"].items() if k != "SPF_FAIL"},
    }
    with pytest.raises(ValueError, match="SPF_FAIL"):
        ScoringSettings.from_config(broken)


def test_unordered_thresholds_are_rejected(rules):
    with pytest.raises(ValueError, match="thresholds"):
        ScoringSettings.from_config({**rules, "thresholds": {"suspicious": 70, "phishing": 60}})


def test_every_action_has_a_text_in_the_report():
    # A new RecommendedAction value without a sentence would crash the text report.
    from typing import get_args

    from phishing_analyzer.models import RecommendedAction
    from phishing_analyzer.report.text import _ACTION_TEXT

    assert set(_ACTION_TEXT) == set(get_args(RecommendedAction))


def test_invalid_recommended_action_is_rejected(rules):
    scoring_section = {
        **rules["scoring"],
        "recommended_actions": {"clean": "none", "suspicious": "panic", "phishing": "block_sender"},
    }
    with pytest.raises(ValueError, match="recommended_actions"):
        ScoringSettings.from_config({**rules, "scoring": scoring_section})
