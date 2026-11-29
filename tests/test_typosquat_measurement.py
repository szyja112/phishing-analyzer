"""Measurement of brand look-alike detection: how many variants are caught, how many false alarms.

Two inputs in tests/data/:
- typosquat_variants.csv.gz: variants of the brand domains made once by dnstwist in the lab
  (tools/generate_typosquat_variants.py), stored without the public suffix, gzip-compressed;
- legit_domains.txt: domains that must not be flagged.

The false-alarm test is fast and runs with every "pytest". The variant measurement takes about
a minute, so it only runs on purpose: "pytest -m measurement -s" prints the report.
The asserts are a regression guard: they hold the numbers measured when the rules last
changed, so a later change cannot make detection worse (or add false alarms) unnoticed.
"""

import csv
import gzip
from collections import Counter
from pathlib import Path

import pytest

from phishing_analyzer.analyzers.urls import UrlSettings, _check_url
from phishing_analyzer.domains import NO_CONTEXT_CHECK, LookalikeContext, lookalike_evidence
from phishing_analyzer.models import IndicatorId

# A mail that names no brand and uses no lure: typo matches are rejected (the realistic case
# for legitimate domains). The "open" context accepts every typo match: what the detector can
# find when the mail gives a reason, comparable with the baseline measured before the gate.
CLOSED = LookalikeContext()
OPEN = NO_CONTEXT_CHECK

DATA = Path(__file__).resolve().parent / "data"
VARIANTS = DATA / "typosquat_variants.csv.gz"
LEGIT = DATA / "legit_domains.txt"

# Numbers measured with the rules of the current commit (update them only on purpose, with
# the reason in the commit message).
#
# Two rates per measure, because homoglyph variants are over 90% of the data (long names such
# as "microsoft" have huge numbers of character combinations): the overall rate would mostly
# describe homoglyphs. The per-fuzzer average gives every kind of typo the same weight.
#
# Measure 1, look-alike: the variant is recognized as imitating a brand.
# Measure 2, flagged: the link would get URL_BRAND_LOOKALIKE or URL_PUNYCODE, i.e. the report
# warns about it in some way even when the brand itself is not recognized.
#
# History (81604 variants, 64 legitimate domains):
#
# 1) Before the OSA / context-gate change:
#    look-alike: 11.97% overall, 63.0% per fuzzer (transposition 0%, homoglyph 7.1%)
#    flagged:    98.1% overall, 73.5% per fuzzer (homoglyph 99.3% via URL_PUNYCODE)
#    false alarms: 12 (no gate existed)
#
# 2) After OSA distance, 2 typos for 8+ letters, typos in hyphen tokens and the context gate:
#    look-alike, gate open:  77.0% overall, 76.3% per fuzzer (transposition 89.2%,
#                            homoglyph 76.6%, subdomain 37.9%)
#    look-alike, gate closed: 0.1% overall, 3.6% per fuzzer: in a mail that names no brand
#                            and has no lure, typo matches are rejected on purpose
#    flagged, gate open:     98.6% overall, 81.9% per fuzzer
#    false alarms: 1 with the gate closed (google-sheets-tips: an exact token, not a typo),
#                  12 with the gate open (the same ordinary words as before)
#
# 3) After joining neighbour tokens for exact matches ("pko-bp" -> "pkobp"):
#    look-alike, gate open:   77.1% overall, 77.0% per fuzzer (hyphenation 88.8% -> 96.9%)
#    look-alike, gate closed:  0.3% overall, 10.2% per fuzzer (hyphenation 1.9% -> 90.6%:
#                             these are exact matches now, so they need no context)
#    flagged, gate open:      98.6% overall, 82.6% per fuzzer
#    false alarms: unchanged, 1 closed / 12 open (googleapis.com is still not flagged)
#
# The asserts hold the numbers of the latest step, rounded down at the printed precision.
BASELINE_LOOKALIKE_OVERALL = 0.770
BASELINE_LOOKALIKE_AVERAGE = 0.769
BASELINE_LOOKALIKE_CLOSED_AVERAGE = 0.101
BASELINE_FLAGGED_OVERALL = 0.985
BASELINE_FLAGGED_AVERAGE = 0.825
BASELINE_FALSE_ALARMS = 1  # gate closed: a normal mail
BASELINE_FALSE_ALARMS_GATE_OPEN = 12

URL_FLAGS = {IndicatorId.URL_BRAND_LOOKALIKE, IndicatorId.URL_PUNYCODE}


def _is_original(fuzzer: str) -> bool:
    """dnstwist lists the input domain itself as "*original"; it is not a variant."""
    return fuzzer.lstrip("*") == "original"


def _legit_domains() -> list[str]:
    lines = LEGIT.read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


def _rates(total: Counter, caught: Counter) -> tuple[float, float, dict[str, float]]:
    shares = {fuzzer: caught[fuzzer] / total[fuzzer] for fuzzer in total}
    overall = sum(caught.values()) / sum(total.values())
    return overall, sum(shares.values()) / len(shares), shares


def _false_alarms(brands, context: LookalikeContext) -> list[str]:
    flagged = []
    for domain in _legit_domains():
        evidence = lookalike_evidence(domain, brands, context)
        if evidence:
            flagged.append(f"{domain} -> {evidence[0].name}")
    return flagged


def test_false_alarms_on_legitimate_domains(brands):
    closed, opened = _false_alarms(brands, CLOSED), _false_alarms(brands, OPEN)
    total = len(_legit_domains())
    print(f"\nfalse alarms, mail without brand name or lure: {len(closed)} of {total}")
    for line in closed:
        print(f"  {line}")
    print(f"false alarms, gate open (worst case): {len(opened)} of {total}")
    for line in opened:
        print(f"  {line}")
    assert len(closed) <= BASELINE_FALSE_ALARMS
    assert len(opened) <= BASELINE_FALSE_ALARMS_GATE_OPEN


@pytest.mark.measurement
def test_detection_of_dnstwist_variants(brands):
    if not VARIANTS.exists():
        pytest.skip("no variant data yet: run tools/generate_typosquat_variants.py in the lab")
    with gzip.open(VARIANTS, "rt", encoding="utf-8", newline="") as handle:
        rows = [row for row in csv.DictReader(handle) if not _is_original(row["fuzzer"])]

    settings = UrlSettings()
    total, lookalike, lookalike_closed, flagged = Counter(), Counter(), Counter(), Counter()
    for row in rows:
        host = f"{row['name']}.test"  # data has no suffix; .test is a reserved test TLD
        fuzzer = row["fuzzer"]
        total[fuzzer] += 1
        if lookalike_evidence(host, brands, OPEN) is not None:
            lookalike[fuzzer] += 1
            if lookalike_evidence(host, brands, CLOSED) is not None:
                lookalike_closed[fuzzer] += 1
        info, _ = _check_url(f"https://{host}/", None, brands, settings, OPEN)
        if URL_FLAGS & set(info.flags):
            flagged[fuzzer] += 1

    look_overall, look_average, look_shares = _rates(total, lookalike)
    closed_overall, closed_average, closed_shares = _rates(total, lookalike_closed)
    flag_overall, flag_average, flag_shares = _rates(total, flagged)
    print(f"\n{sum(total.values())} variants")
    print(f"  look-alike:          {look_overall:.1%} overall, {look_average:.1%} per fuzzer")
    print(f"  look-alike, no lure: {closed_overall:.1%} overall, {closed_average:.1%} per fuzzer")
    print(f"  flagged:             {flag_overall:.1%} overall, {flag_average:.1%} per fuzzer")
    print(f"  {'fuzzer':14} {'variants':>8} {'look-alike':>11} {'no lure':>9} {'flagged':>9}")
    for fuzzer in sorted(total, key=lambda f: look_shares[f]):
        print(
            f"  {fuzzer:14} {total[fuzzer]:8} {look_shares[fuzzer]:11.1%}"
            f" {closed_shares[fuzzer]:9.1%} {flag_shares[fuzzer]:9.1%}"
        )

    assert look_overall >= BASELINE_LOOKALIKE_OVERALL
    assert look_average >= BASELINE_LOOKALIKE_AVERAGE
    assert closed_average >= BASELINE_LOOKALIKE_CLOSED_AVERAGE
    assert flag_overall >= BASELINE_FLAGGED_OVERALL
    assert flag_average >= BASELINE_FLAGGED_AVERAGE
