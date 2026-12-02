"""MITRE ATT&CK mapping: the table in rules.yaml, and which techniques a result shows."""

import copy

import pytest

from phishing_analyzer import scoring
from phishing_analyzer.models import AuthenticationResult, Finding, IndicatorId
from phishing_analyzer.pipeline import AnalyzeOptions, analyze
from phishing_analyzer.report.json_report import to_jsonl_event
from phishing_analyzer.report.text import render_text
from phishing_analyzer.scoring import PARENT_TECHNIQUE, ScoringSettings

ID = IndicatorId


@pytest.fixture(scope="module")
def settings(rules):
    return ScoringSettings.from_config(rules)


def _techniques(settings, *ids):
    findings = [Finding(id=i, evidence="x") for i in ids]
    result = scoring.score(findings, AuthenticationResult(), settings)
    return result, [technique.id for technique in result.mitre_techniques]


def test_every_table_entry_is_used(rules):
    used = {t for entry in rules["indicators"].values() for t in entry.get("mitre") or []}
    assert set(rules["mitre"]) == used | {PARENT_TECHNIQUE}


def test_user_requested_mappings(rules):
    indicators = rules["indicators"]
    assert "T1566.001" in indicators["ATTACH_DANGEROUS_EXT"]["mitre"]
    assert "T1566.002" in indicators["URL_TEXT_MISMATCH"]["mitre"]
    assert "T1684.001" in indicators["DISPLAY_NAME_SPOOF"]["mitre"]
    assert "T1684.001" in indicators["SENDER_BRAND_LOOKALIKE"]["mitre"]
    assert rules["mitre"]["T1684.001"] == "Social Engineering: Impersonation"


def test_unnamed_technique_is_a_config_error(rules):
    broken = copy.deepcopy(rules)
    broken["indicators"]["URL_IP_HOST"]["mitre"] = ["T9999.999"]
    with pytest.raises(ValueError, match="T9999.999"):
        ScoringSettings.from_config(broken)


def test_malformed_technique_id_is_a_config_error(rules):
    broken = copy.deepcopy(rules)
    broken["mitre"]["phishing"] = "not an id"
    with pytest.raises(ValueError):
        ScoringSettings.from_config(broken)


def test_clean_mail_has_no_techniques(settings):
    result, ids = _techniques(settings, ID.URL_NO_TLS, ID.URL_SHORTENER)
    assert result.verdict == "clean"
    assert ids == []
    # The indicator still carries its own mapping, for the analyst.
    shortener = next(i for i in result.indicators if i.id == ID.URL_SHORTENER)
    assert shortener.mitre == ["T1566.002"]


def test_phishing_mail_lists_sorted_unique_sub_techniques(settings):
    result, ids = _techniques(
        settings, ID.ATTACH_HTML, ID.ATTACH_DOUBLE_EXT, ID.URL_BRAND_LOOKALIKE
    )
    assert result.verdict == "phishing"
    assert ids == ["T1566.001", "T1566.002", "T1583.001", "T1598.002"]
    names = {t.id: t.name for t in result.mitre_techniques}
    assert names["T1566.001"] == "Phishing: Spearphishing Attachment"


def test_bad_mail_without_specific_technique_gets_the_parent(settings):
    # SPF and DKIM failures alone have no technique: a real sender can fail them too.
    result, ids = _techniques(
        settings, ID.SPF_FAIL, ID.DKIM_FAIL, ID.URGENCY_LANGUAGE, ID.URL_LIMIT_EXCEEDED
    )
    assert result.verdict == "phishing"  # 20 + 20 + 10 + 10 = 60
    assert ids == ["T1566"]


def test_dmarc_fail_is_email_spoofing(settings):
    result, ids = _techniques(settings, ID.DMARC_FAIL, ID.SPF_FAIL, ID.URGENCY_LANGUAGE)
    assert result.verdict == "suspicious"  # 25 + 20 + 10 = 55
    assert ids == ["T1684.002"]
    names = {t.id: t.name for t in result.mitre_techniques}
    assert names["T1684.002"] == "Social Engineering: Email Spoofing"


def test_credential_request_is_the_parent_phishing_for_information(settings):
    result, ids = _techniques(
        settings, ID.CREDENTIAL_REQUEST, ID.BODY_PASSWORD_FORM, ID.URGENCY_LANGUAGE
    )
    assert result.verdict == "suspicious"
    assert ids == ["T1598"]
    assert {t.name for t in result.mitre_techniques} == {"Phishing for Information"}


@pytest.mark.parametrize("indicator", ["SPF_FAIL", "DKIM_FAIL", "URL_LIMIT_EXCEEDED"])
def test_indicators_without_mapping(rules, indicator):
    assert not rules["indicators"][indicator].get("mitre")


def test_finding_can_say_its_techniques_do_not_fit(settings):
    findings = [
        Finding(id=ID.REPUTATION_DOMAIN_LISTED, evidence="sender only", mitre_applies=False),
        Finding(id=ID.URGENCY_LANGUAGE, evidence="x"),
    ]
    result = scoring.score(findings, AuthenticationResult(), settings)
    listed = next(i for i in result.indicators if i.id == ID.REPUTATION_DOMAIN_LISTED)
    assert listed.mitre == []
    assert result.verdict == "suspicious"  # 40 + 10
    assert [t.id for t in result.mitre_techniques] == [PARENT_TECHNIQUE]


def test_outputs_carry_the_techniques(fixture_path):
    result = analyze(fixture_path("parcel_fee_pl.eml"), AnalyzeOptions(offline=True))
    ids = [t.id for t in result.mitre_techniques]
    assert ids == ["T1566.002", "T1583.001", "T1684.001"]
    event = to_jsonl_event(result)
    assert event.mitre_techniques == ids
    assert event.malware_attachment is False
    report = render_text(result)
    assert "MITRE ATT&CK" in report and "T1684.001  Social Engineering: Impersonation" in report
