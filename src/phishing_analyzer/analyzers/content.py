"""Wording heuristics in Polish and English: urgency, threats, credential and payment requests.

All keyword lists live in rules.yaml. Text and keywords are normalized the same way
(lowercase, no diacritics, "ł" -> "l"), so "Dopłać" in the mail matches "doplac*" in the list.
"""

import re
from dataclasses import dataclass

from phishing_analyzer.domains import normalize_text
from phishing_analyzer.models import Finding, IndicatorId, format_examples
from phishing_analyzer.parser import ParsedEmail, visible_text

STEM_MARK = "*"
# A stem shorter than this ("pl*", "kon*") would match half the dictionary.
MIN_STEM_LENGTH = 5


@dataclass(frozen=True)
class KeywordRule:
    indicator: IndicatorId
    keywords: tuple[str, ...]  # normalized; a trailing "*" marks a stem
    min_matches: int = 1


def load_rules(section: dict) -> tuple[KeywordRule, ...]:
    """Build the rules from the `content` section of rules.yaml (one entry per indicator)."""
    return tuple(
        KeywordRule(
            indicator=IndicatorId(name),
            keywords=tuple(normalize_text(keyword) for keyword in entry["keywords"]),
            min_matches=int(entry.get("min_matches", 1)),
        )
        for name, entry in section.items()
    )


def keyword_pattern(keyword: str) -> re.Pattern[str]:
    """Regex for one keyword on normalized text.

    "kod blik" -> the whole phrase between word boundaries.
    "zablokow*" -> any word starting with "zablokow" (zablokowane, zablokowanie...).
    The boundaries are written as "no letter or digit next to it" instead of \\b, because
    \\b would treat the "-" in "e-urzad" as a boundary in an unexpected place.
    """
    if keyword.endswith(STEM_MARK):
        return re.compile(r"(?<![a-z0-9])" + re.escape(keyword[: -len(STEM_MARK)]))
    return re.compile(r"(?<![a-z0-9])" + re.escape(keyword) + r"(?![a-z0-9])")


def analyze(email: ParsedEmail, rules: tuple[KeywordRule, ...]) -> list[Finding]:
    text = normalize_text(visible_text(email))
    findings: list[Finding] = []
    for rule in rules:
        matched = [kw for kw in rule.keywords if keyword_pattern(kw).search(text)]
        if len(matched) >= rule.min_matches:
            # Only our own keywords go into the evidence, never text copied from the mail.
            findings.append(
                Finding(
                    id=rule.indicator,
                    evidence="matched: " + format_examples([f"'{kw}'" for kw in matched]),
                )
            )
    return findings
