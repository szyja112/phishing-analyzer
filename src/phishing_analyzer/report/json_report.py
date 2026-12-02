"""json (full result) and jsonl (one short line per analysis, for Wazuh) renderers.

Not called json.py on purpose: a module named json.py inside the package would be confused with
Python's own json module.
"""

from phishing_analyzer.domains import domain_of_address
from phishing_analyzer.models import (
    REPUTATION_HITS,
    UNKNOWN_DOMAIN,
    VERDICT_SEVERITY,
    AnalysisResult,
    IndicatorId,
    JsonlEvent,
)

# The jsonl line must stay small (a few KB at most); a subject can be arbitrarily long.
_MAX_SUBJECT_CHARS = 200


def render_json(result: AnalysisResult) -> str:
    """The full result. Control characters from the email are escaped by the JSON encoder."""
    return result.model_dump_json(by_alias=True, indent=2) + "\n"


def to_jsonl_event(result: AnalysisResult) -> JsonlEvent:
    """Flatten a result into the compact SIEM event: no body, no URLs at all."""
    ai = result.ai_analysis
    subject = result.message.subject
    return JsonlEvent(
        timestamp=result.timestamp,
        analysis_id=result.analysis_id,
        input_sha256=result.input.sha256,
        message_id=result.message.message_id,
        verdict=result.verdict,
        score=result.score,
        recommended_action=result.recommended_action,
        from_domain=domain_of_address(result.message.from_.address) or UNKNOWN_DOMAIN,
        subject=subject[:_MAX_SUBJECT_CHARS] if subject else None,
        indicators=[indicator.id for indicator in result.indicators],
        mitre_techniques=[technique.id for technique in result.mitre_techniques],
        url_count=result.urls_total,  # all URLs, not only the analyzed ones
        attachment_count=len(result.attachments),
        error_count=len(result.errors),
        reputation_used=result.reputation.enabled,
        reputation_hits=sum(
            1 for lookup in result.reputation.lookups if lookup.result in REPUTATION_HITS
        ),
        malware_attachment=any(
            indicator.id == IndicatorId.REPUTATION_HASH_MALICIOUS for indicator in result.indicators
        ),
        ai_used=ai is not None,
        ai_suggested_verdict=ai.suggested_verdict if ai else None,
        # True only when the AI is MORE severe than the rules; a Wazuh rule can raise the
        # alert level on it. A milder AI opinion never weakens the rule-based verdict.
        ai_disagrees=ai is not None
        and VERDICT_SEVERITY[ai.suggested_verdict] > VERDICT_SEVERITY[result.verdict],
    )


def render_jsonl(result: AnalysisResult) -> str:
    """One compact JSON object on one line, ending with a newline (appended to a log file)."""
    return to_jsonl_event(result).model_dump_json() + "\n"
