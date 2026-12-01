"""Checks of the Wazuh files in deploy/ without a Wazuh server.

There is no Wazuh here, so these tests check what can go wrong on our side: a renamed field in
JsonlEvent, a verdict without a rule, a wrong rule ID. A small simulator also shows which rule
each test event would reach. It only understands what our rules use (`<field>` with a simple
regex, `negate`, `if_sid`) and assumes that Wazuh turns JSON true/false into the text
"true"/"false". The real check is wazuh-logtest in the lab (docs/wazuh.md).
"""

import json
import re
import xml.etree.ElementTree as ET  # noqa: S405 - only our own files from the repository
from pathlib import Path

import pytest

from phishing_analyzer.models import SCHEMA_VERSION, VERDICT_SEVERITY, JsonlEvent
from phishing_analyzer.pipeline import AnalyzeOptions, analyze
from phishing_analyzer.report.json_report import render_jsonl

DEPLOY = Path(__file__).resolve().parent.parent / "deploy"
RULES_FILE = DEPLOY / "wazuh" / "local_rules.xml"
EVENTS_FILE = DEPLOY / "wazuh" / "test_events.jsonl"
# The rule each line of test_events.jsonl must reach (also listed in docs/wazuh.md).
EXPECTED_RULES = [100101, 100102, 100103, 100104, 100105, 100106]

WazuhRules = dict[int, ET.Element]


def _parse(path: Path) -> ET.Element:
    return ET.parse(path).getroot()  # noqa: S314 - trusted file from the repository


@pytest.fixture(scope="module")
def wazuh_rules() -> WazuhRules:
    return {int(rule.get("id")): rule for rule in _parse(RULES_FILE).iter("rule")}


def _events() -> list[dict]:
    return [json.loads(line) for line in EVENTS_FILE.read_text(encoding="utf-8").splitlines()]


# --- Simulator ------------------------------------------------------------------------------


def _as_text(value: object) -> str | None:
    """A JSON value as the text a rule sees (assumption, to be confirmed with wazuh-logtest)."""
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _matches(rule: ET.Element, event: dict) -> bool:
    for field in rule.findall("field"):
        text = _as_text(event.get(field.get("name")))
        hit = text is not None and re.search(field.text, text) is not None
        if field.get("negate") == "yes":
            hit = not hit
        if not hit:
            return False
    return True


def _first_match(candidates: list[int], wazuh_rules: WazuhRules, event: dict) -> int | None:
    return next((i for i in candidates if _matches(wazuh_rules[i], event)), None)


def reached_rule(wazuh_rules: WazuhRules, event: dict) -> int | None:
    """Like Wazuh: start at a base rule, then go down to the deepest child that matches."""
    bases = [i for i, rule in wazuh_rules.items() if rule.find("decoded_as") is not None]
    current = _first_match(bases, wazuh_rules, event)
    while current is not None:
        children = [i for i, r in wazuh_rules.items() if r.findtext("if_sid") == str(current)]
        child = _first_match(children, wazuh_rules, event)
        if child is None:
            return current
        current = child
    return None


# --- Structure of the rules -----------------------------------------------------------------


def test_rule_ids_are_unique_and_in_the_custom_range(wazuh_rules):
    ids = [rule.get("id") for rule in _parse(RULES_FILE).iter("rule")]
    assert ids and len(ids) == len(set(ids))
    assert all(100000 <= rule_id <= 120000 for rule_id in wazuh_rules)


def test_levels_are_valid(wazuh_rules):
    assert all(0 <= int(rule.get("level")) <= 16 for rule in wazuh_rules.values())
    assert wazuh_rules[100100].get("level") == "0"  # the base rule alone never alerts


def test_every_if_sid_exists(wazuh_rules):
    for rule in wazuh_rules.values():
        parent = rule.findtext("if_sid")
        assert parent is None or int(parent) in wazuh_rules


def test_every_field_and_placeholder_is_a_jsonl_field(wazuh_rules):
    known = set(JsonlEvent.model_fields)
    for rule in wazuh_rules.values():
        for field in rule.findall("field"):
            assert field.get("name") in known
        for name in re.findall(r"\$\((\w+)\)", rule.findtext("description")):
            assert name in known


def test_the_subject_is_never_used():
    # The subject is written by the sender: it must not end up in an alert title.
    text = RULES_FILE.read_text(encoding="utf-8")
    assert "$(subject)" not in text and 'name="subject"' not in text


def test_every_verdict_has_a_rule(wazuh_rules):
    patterns = [
        field.text
        for rule in wazuh_rules.values()
        for field in rule.findall("field")
        if field.get("name") == "verdict"
    ]
    for verdict in VERDICT_SEVERITY:
        assert any(re.search(pattern, verdict) for pattern in patterns), verdict


def test_mitre_ids_are_in_the_rules_table(wazuh_rules, rules):
    # `rules` is the shipped rules.yaml (conftest.py).
    for rule in wazuh_rules.values():
        for mitre_id in rule.iter("id"):
            assert mitre_id.text in rules["mitre"]


# --- Test events ----------------------------------------------------------------------------


def test_test_events_follow_the_current_contract():
    for event in _events():
        JsonlEvent.model_validate(event)
        assert event["schema_version"] == SCHEMA_VERSION


def test_each_test_event_reaches_its_rule(wazuh_rules):
    assert [reached_rule(wazuh_rules, event) for event in _events()] == EXPECTED_RULES


def test_malware_event_ends_at_level_12_under_the_phishing_rule(wazuh_rules):
    # 100106 must be a child of 100105: only then a phishing event with malware ends at 12.
    assert wazuh_rules[100106].findtext("if_sid") == "100105"
    malware_event = next(event for event in _events() if event["malware_attachment"])
    reached = reached_rule(wazuh_rules, malware_event)
    assert reached == 100106
    assert wazuh_rules[reached].get("level") == "12"


def test_real_tool_output_reaches_the_phishing_rule(wazuh_rules, fixture_path):
    result = analyze(fixture_path("parcel_fee_pl.eml"), AnalyzeOptions(offline=True))
    event = json.loads(render_jsonl(result))
    assert reached_rule(wazuh_rules, event) == 100105


def test_other_json_logs_are_not_caught(wazuh_rules):
    assert reached_rule(wazuh_rules, {"event_type": "alert", "verdict": "phishing"}) is None


# --- Agent and logrotate files --------------------------------------------------------------


def test_agent_reads_the_rotated_file():
    localfile = _parse(DEPLOY / "wazuh" / "localfile.xml")
    assert localfile.findtext("log_format") == "json"
    location = localfile.findtext("location")
    logrotate = (DEPLOY / "logrotate" / "phishing-analyzer").read_text(encoding="utf-8")
    assert f"{location} {{" in logrotate
