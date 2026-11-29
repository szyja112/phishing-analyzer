"""Findings -> indicators -> score -> verdict. The only place that decides the verdict.

Analyzers only say WHAT they found (Finding: id + evidence). Weight, category and description
come from rules.yaml here, so all tuning happens in one config file and the verdict is always
explainable as "these indicators, these weights, this sum".
"""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import get_args

from phishing_analyzer.models import (
    VERDICT_SEVERITY,
    AuthenticationResult,
    Finding,
    Indicator,
    IndicatorId,
    RecommendedAction,
    Verdict,
    format_examples,
)

# Phishing from a look-alike domain the attacker owns often passes SPF, DKIM and DMARC.
# The AUTH_ALL_PASS bonus (-10) must not push such a mail from "suspicious" down to "clean".
AUTH_ALL_PASS_BLOCKERS = frozenset(
    {
        IndicatorId.URL_BRAND_LOOKALIKE,
        IndicatorId.SENDER_BRAND_LOOKALIKE,
        IndicatorId.DISPLAY_NAME_SPOOF,
        IndicatorId.URL_TEXT_MISMATCH,
    }
)

# Indicators whose weight is reduced when the result they are based on has confidence "low",
# and which part of the authentication result holds that confidence.
LOW_CONFIDENCE_INDICATORS = {
    IndicatorId.SPF_FAIL: "spf",
    IndicatorId.SPF_SOFTFAIL: "spf",
    IndicatorId.DMARC_FAIL: "dmarc",
}

# Taken from the RecommendedAction type itself, so the allowed values live in one place only.
_RECOMMENDED_ACTIONS = frozenset(get_args(RecommendedAction))


@dataclass(frozen=True)
class IndicatorRule:
    category: str
    weight: int
    description: str


@dataclass(frozen=True)
class ScoringSettings:
    indicators: dict[IndicatorId, IndicatorRule]
    suspicious_threshold: int
    phishing_threshold: int
    hard_override: frozenset[IndicatorId]
    low_confidence_factor: float
    recommended_actions: dict[str, RecommendedAction]

    @classmethod
    def from_config(cls, rules: dict) -> "ScoringSettings":
        """Build and validate the scoring part of rules.yaml. Raises ValueError if invalid."""
        indicators = {
            IndicatorId(name): IndicatorRule(
                category=str(entry["category"]),
                weight=int(entry["weight"]),
                description=str(entry["description"]),
            )
            for name, entry in rules["indicators"].items()
        }
        missing = set(IndicatorId) - set(indicators)
        if missing:
            # A missing weight would only show up as a crash in the middle of an analysis.
            raise ValueError(f"indicators missing in rules.yaml: {sorted(missing)}")

        thresholds = rules["thresholds"]
        suspicious, phishing = int(thresholds["suspicious"]), int(thresholds["phishing"])
        if not 0 < suspicious < phishing <= 100:
            raise ValueError("thresholds must satisfy 0 < suspicious < phishing <= 100")

        scoring = rules.get("scoring") or {}
        factor = float(scoring.get("low_confidence_factor", 0.5))
        if not 0 <= factor <= 1:
            raise ValueError("scoring.low_confidence_factor must be between 0 and 1")
        actions = dict(scoring.get("recommended_actions") or {})
        if (
            set(actions) != set(VERDICT_SEVERITY)
            or not set(actions.values()) <= _RECOMMENDED_ACTIONS
        ):
            raise ValueError("scoring.recommended_actions needs a valid action for every verdict")

        return cls(
            indicators=indicators,
            suspicious_threshold=suspicious,
            phishing_threshold=phishing,
            hard_override=frozenset(IndicatorId(i) for i in rules.get("hard_override") or []),
            low_confidence_factor=factor,
            recommended_actions=actions,
        )


@dataclass(frozen=True)
class ScoreResult:
    indicators: list[Indicator]
    score: int
    verdict: Verdict
    recommended_action: RecommendedAction


def _merge(findings: Iterable[Finding]) -> dict[IndicatorId, str]:
    """One entry per indicator ID, as the output contract requires.

    Each analyzer already reports an ID once; merging here is a safety net in case two
    analyzers ever report the same ID.
    """
    evidence: dict[IndicatorId, list[str]] = {}
    for finding in findings:
        evidence.setdefault(finding.id, []).append(finding.evidence)
    return {indicator: format_examples(texts) for indicator, texts in evidence.items()}


def score(
    findings: Iterable[Finding],
    authentication: AuthenticationResult,
    settings: ScoringSettings,
) -> ScoreResult:
    merged = _merge(findings)
    if IndicatorId.AUTH_ALL_PASS in merged and AUTH_ALL_PASS_BLOCKERS & merged.keys():
        del merged[IndicatorId.AUTH_ALL_PASS]

    indicators: list[Indicator] = []
    for indicator_id, evidence in merged.items():
        rule = settings.indicators[indicator_id]
        weight = rule.weight
        part = LOW_CONFIDENCE_INDICATORS.get(indicator_id)
        if part and getattr(authentication, part).confidence == "low":
            # int() rounds down for these positive weights: 25 * 0.5 -> 12.
            weight = int(rule.weight * settings.low_confidence_factor)
            evidence = f"{evidence} [weight {rule.weight} reduced to {weight}: low confidence]"
        indicators.append(
            Indicator(
                id=indicator_id,
                category=rule.category,
                weight=weight,
                description=rule.description,
                evidence=evidence,
            )
        )
    # Heaviest first for the analyst; the ID breaks ties so the order never changes between runs.
    indicators.sort(key=lambda indicator: (-indicator.weight, indicator.id.value))

    total = max(0, min(100, sum(indicator.weight for indicator in indicators)))
    if any(indicator.id in settings.hard_override for indicator in indicators):
        verdict: Verdict = "phishing"
    elif total >= settings.phishing_threshold:
        verdict = "phishing"
    elif total >= settings.suspicious_threshold:
        verdict = "suspicious"
    else:
        verdict = "clean"
    return ScoreResult(
        indicators=indicators,
        score=total,
        verdict=verdict,
        recommended_action=settings.recommended_actions[verdict],
    )
