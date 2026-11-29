"""Header checks: From vs Reply-To / Return-Path, display-name spoofing and look-alike
sender domains."""

import re
from collections.abc import Sequence

from phishing_analyzer.domains import (
    NO_CONTEXT_CHECK,
    Brand,
    LookalikeContext,
    contains_keyword,
    domain_of_address,
    is_brand_domain,
    lookalike_evidence,
    normalize_text,
    org_domain,
)
from phishing_analyzer.models import Finding, IndicatorId, format_examples
from phishing_analyzer.parser import ParsedEmail

# An e-mail address written inside the display name, e.g. "support@bank.example <x@evil.test>".
_ADDRESS_IN_TEXT = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def analyze(
    email: ParsedEmail,
    brands: Sequence[Brand],
    context: LookalikeContext = NO_CONTEXT_CHECK,
) -> list[Finding]:
    """`context` decides whether typo matches of a brand count (see domains.LookalikeContext);
    pipeline.py always passes the real context of the mail."""
    from_domain = domain_of_address(email.from_address)
    from_org = org_domain(from_domain)
    if from_domain is None or from_org is None:
        return []  # nothing to compare against

    findings: list[Finding] = []
    sender_lookalike = _sender_lookalike(email, brands, context)
    if sender_lookalike:
        findings.append(sender_lookalike)
    for indicator, header_name, address in (
        (IndicatorId.FROM_REPLYTO_MISMATCH, "Reply-To", email.reply_to),
        (IndicatorId.FROM_RETURNPATH_MISMATCH, "Return-Path", email.return_path),
    ):
        finding = _domain_mismatch(indicator, header_name, address, from_org)
        if finding:
            findings.append(finding)

    spoof = _display_name_spoof(email.from_name, from_domain, from_org, brands)
    if spoof:
        findings.append(spoof)
    return findings


def _sender_lookalike(
    email: ParsedEmail, brands: Sequence[Brand], context: LookalikeContext
) -> Finding | None:
    """SENDER_BRAND_LOOKALIKE: the From or Reply-To domain imitates a brand.

    The same check as for links (domains.lookalike_evidence), so "pkobp-alerty.test" in From
    and in a link is judged the same way. Reply-To matters on its own: the answer goes there.
    """
    examples = []
    for header_name, address in (("From", email.from_address), ("Reply-To", email.reply_to)):
        domain = domain_of_address(address)
        if domain is None:
            continue
        lookalike = lookalike_evidence(domain, brands, context)
        if lookalike:
            examples.append(f"{header_name}: {lookalike[1]}")
    if not examples:
        return None
    return Finding(id=IndicatorId.SENDER_BRAND_LOOKALIKE, evidence=format_examples(examples))


def _domain_mismatch(
    indicator: IndicatorId, header_name: str, address: str | None, from_org: str
) -> Finding | None:
    # Organizational domains are compared, so "bounce@mail.example.com" vs "news@example.com"
    # is consistent: big senders routinely use subdomains for bounces and replies.
    other_org = org_domain(domain_of_address(address))
    if other_org is None or other_org == from_org:
        return None
    return Finding(
        id=indicator,
        evidence=f"From domain {from_org}, {header_name} domain {other_org}",
    )


def _display_name_spoof(
    display_name: str | None, from_domain: str, from_org: str, brands: Sequence[Brand]
) -> Finding | None:
    if not display_name:
        return None

    normalized = normalize_text(display_name)
    for brand in brands:
        mentions_brand = any(contains_keyword(normalized, keyword) for keyword in brand.keywords)
        if mentions_brand and not is_brand_domain(from_domain, brand):
            # The display name itself is attacker-controlled text, so only the brand name and
            # the domain go into the evidence.
            return Finding(
                id=IndicatorId.DISPLAY_NAME_SPOOF,
                evidence=(
                    f"display name refers to brand '{brand.name}', sender domain is {from_domain}"
                ),
            )

    for match in _ADDRESS_IN_TEXT.finditer(display_name):
        claimed_org = org_domain(domain_of_address(match.group(0)))
        if claimed_org and claimed_org != from_org:
            return Finding(
                id=IndicatorId.DISPLAY_NAME_SPOOF,
                evidence=(
                    f"display name shows an address at {claimed_org}, "
                    f"sender domain is {from_domain}"
                ),
            )
    return None
