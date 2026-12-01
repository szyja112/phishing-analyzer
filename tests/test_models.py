import json
import re

import pytest
from pydantic import ValidationError

from phishing_analyzer.models import (
    SCHEMA_VERSION,
    AnalysisResult,
    IndicatorId,
    InputInfo,
    JsonlEvent,
    MessageInfo,
)


def _minimal_result(**overrides) -> AnalysisResult:
    data = {
        "input": InputInfo(file="mail.eml", sha256="0" * 64, size_bytes=10),
        "score": 0,
        "verdict": "clean",
    }
    data.update(overrides)
    return AnalysisResult(**data)


def test_indicator_ids_are_upper_snake_case_and_match_names():
    for indicator in IndicatorId:
        assert re.fullmatch(r"[A-Z]+(_[A-Z]+)*", indicator.value)
        assert indicator.name == indicator.value


def test_top_level_key_order_matches_contract():
    dumped = json.loads(_minimal_result().model_dump_json(by_alias=True))
    assert list(dumped) == [
        "schema_version",
        "analysis_id",
        "timestamp",
        "input",
        "message",
        "authentication",
        "urls",
        "urls_total",
        "urls_analyzed",
        "attachments",
        "reputation",
        "indicators",
        "mitre_techniques",
        "score",
        "verdict",
        "recommended_action",
        "ai_analysis",
        "errors",
    ]


def test_from_field_is_serialized_as_from():
    result = _minimal_result(
        message=MessageInfo(**{"from": {"name": "Bank", "address": "x@example.com"}})
    )
    dumped = json.loads(result.model_dump_json(by_alias=True))
    assert dumped["message"]["from"] == {"name": "Bank", "address": "x@example.com"}
    assert "from_" not in dumped["message"]


def test_defaults_and_timestamp_format():
    result = _minimal_result()
    assert result.schema_version == SCHEMA_VERSION
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", result.timestamp)
    assert result.ai_analysis is None
    # With no data at all, authentication must say "none"/"unknown", never "fail".
    assert result.authentication.spf.result == "none"
    assert result.authentication.dkim.result == "none"
    assert result.authentication.dmarc.policy == "unknown"


def test_url_counts_show_skipped_urls():
    result = _minimal_result(urls_total=501, urls_analyzed=500)
    dumped = json.loads(result.model_dump_json(by_alias=True))
    assert (dumped["urls_total"], dumped["urls_analyzed"]) == (501, 500)
    assert _minimal_result().urls_total == 0  # default for a mail without links


def test_json_round_trip_validates():
    result = _minimal_result()
    again = AnalysisResult.model_validate_json(result.model_dump_json(by_alias=True))
    assert again == result


def test_unknown_keys_are_rejected():
    dumped = json.loads(_minimal_result().model_dump_json(by_alias=True))
    dumped["unexpected"] = 1
    with pytest.raises(ValidationError):
        AnalysisResult.model_validate(dumped)


@pytest.mark.parametrize("score", [-1, 101])
def test_score_must_be_between_0_and_100(score):
    with pytest.raises(ValidationError):
        _minimal_result(score=score)


def test_invalid_verdict_is_rejected():
    with pytest.raises(ValidationError):
        _minimal_result(verdict="maybe")


def test_jsonl_event_is_one_compact_line_with_boolean_ai_disagrees():
    event = JsonlEvent(
        timestamp="2026-11-26T12:00:00Z",
        analysis_id="id",
        input_sha256="0" * 64,
        verdict="phishing",
        score=78,
        indicators=[IndicatorId.SPF_FAIL],
        url_count=3,
        attachment_count=1,
    )
    line = event.model_dump_json()
    assert "\n" not in line
    dumped = json.loads(line)
    assert dumped["event"] == "phishing_analysis"
    assert dumped["ai_disagrees"] is False
    assert dumped["ai_suggested_verdict"] is None
    assert dumped["indicators"] == ["SPF_FAIL"]
