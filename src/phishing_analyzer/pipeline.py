"""The whole analysis of one email: analyze(path, options) -> AnalysisResult.

This module knows nothing about argparse or output formats, so a later GUI or another tool can
reuse it directly. cli.py only parses arguments, calls analyze() and renders the result.
"""

import importlib.resources
import logging
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, TypeVar

import yaml

from phishing_analyzer import ai_triage, scoring
from phishing_analyzer.analyzers import attachments, auth, content, headers, reputation, urls
from phishing_analyzer.dns_resolver import DnsResolver
from phishing_analyzer.domains import (
    Brand,
    LookalikeContext,
    contains_keyword,
    domain_of_address,
    load_brands,
    normalize_host,
    normalize_text,
)
from phishing_analyzer.excerpt import make_excerpt
from phishing_analyzer.models import (
    Address,
    AnalysisResult,
    AttachmentInfo,
    AuthenticationResult,
    Finding,
    IndicatorId,
    InputInfo,
    MessageInfo,
    ReputationResult,
    UrlInfo,
)
from phishing_analyzer.parser import ParsedEmail, parse_file, visible_text

logger = logging.getLogger(__name__)

# The default rules ship inside the package (package data in pyproject.toml), so the result
# does not depend on the folder the tool is started from. Another file only via --config.
DEFAULT_RULES = importlib.resources.files("phishing_analyzer").joinpath("rules.yaml")


class ConfigError(Exception):
    """The rules file cannot be read or is invalid. Maps to exit code 1."""


@dataclass(frozen=True)
class AnalyzeOptions:
    config_path: Path | None = None  # None = the rules.yaml shipped with the package
    offline: bool = False
    ai_mode: Literal["off", "auto", "always"] = "auto"
    include_excerpt: bool = False
    reputation: bool = False  # threat-intel lookups, off by default


@dataclass(frozen=True)
class Config:
    """rules.yaml turned into ready-to-use settings for every part of the analysis."""

    max_file_bytes: int
    excerpt_chars: int
    dns_timeout_seconds: float
    brands: tuple[Brand, ...]
    auth: auth.AuthSettings
    urls: urls.UrlSettings
    content_rules: tuple[content.KeywordRule, ...]
    attachments: attachments.AttachmentSettings
    scoring: scoring.ScoringSettings
    ai: ai_triage.AiSettings
    reputation: reputation.ReputationSettings


def load_config(path: Path | None = None) -> Config:
    """Read and validate the rules file. Raises ConfigError with a readable message."""
    try:
        text = (
            path.read_text(encoding="utf-8") if path else DEFAULT_RULES.read_text(encoding="utf-8")
        )
    except OSError as exc:
        raise ConfigError(f"cannot read config file: {path}") from exc
    try:
        rules = yaml.safe_load(text)
        limits = rules["limits"]
        return Config(
            max_file_bytes=int(limits["max_file_bytes"]),
            excerpt_chars=int(limits["excerpt_chars"]),
            dns_timeout_seconds=float(rules["auth"]["dns_timeout_seconds"]),
            brands=load_brands(rules["brands"]),
            auth=auth.AuthSettings.from_config(rules["auth"]),
            urls=urls.UrlSettings.from_config(rules["urls"], limits),
            content_rules=content.load_rules(rules["content"]),
            attachments=attachments.AttachmentSettings.from_config(rules["attachments"]),
            scoring=scoring.ScoringSettings.from_config(rules),
            ai=ai_triage.AiSettings.from_config(rules.get("ai") or {}),
            reputation=reputation.ReputationSettings.from_config(rules.get("reputation") or {}),
        )
    except (yaml.YAMLError, KeyError, TypeError, ValueError) as exc:
        # A wrong config is a usage problem (exit 1), not a bug in the tool (exit 2).
        raise ConfigError(f"invalid config: {type(exc).__name__}: {exc}") from exc


T = TypeVar("T")


def _run_analyzer(name: str, step: Callable[[], T], fallback: T, errors: list[str]) -> T:
    """Run one analyzer; if it crashes, note it in `errors` and continue with `fallback`.

    One broken check (for example on very unusual hostile input) must not cost the whole
    result: the other checks still run and the analyst sees which one failed. Only the
    exception type is recorded, because its message could contain text from the email.
    """
    try:
        return step()
    except Exception as exc:
        logger.warning("analyzer %s failed: %s", name, type(exc).__name__)
        errors.append(f"{name}: analyzer failed ({type(exc).__name__})")
        return fallback


# Wording that pushes the reader to act. With one of these, a typo of a brand name in a link
# or sender domain counts even if the mail never names the brand.
LURE_INDICATORS = (
    IndicatorId.CREDENTIAL_REQUEST,
    IndicatorId.PAYMENT_REQUEST,
    IndicatorId.URGENCY_LANGUAGE,
)


def lookalike_context(
    email: ParsedEmail, brands: tuple[Brand, ...], content_findings: list[Finding]
) -> LookalikeContext:
    """What the mail says about itself: which brands it names and which lures it uses."""
    # Display name + subject + plain and HTML text (link texts included), normalized the same
    # way as the brand keywords.
    text = normalize_text(" ".join([email.from_name or "", visible_text(email)]))
    mentioned = frozenset(
        brand.name
        for brand in brands
        if any(contains_keyword(text, keyword) for keyword in brand.keywords)
    )
    found = {finding.id for finding in content_findings}
    lures = tuple(indicator.value for indicator in LURE_INDICATORS if indicator in found)
    return LookalikeContext(mentioned_brands=mentioned, lures=lures)


def _message_info(email: ParsedEmail, excerpt: str | None) -> MessageInfo:
    return MessageInfo(
        subject=email.subject,
        from_=Address(name=email.from_name, address=email.from_address),
        reply_to=email.reply_to,
        return_path=email.return_path,
        message_id=email.message_id,
        date=email.date,
        excerpt=excerpt,
    )


def _reputation(
    email: ParsedEmail,
    url_infos: list[UrlInfo],
    attachment_infos: list[AttachmentInfo],
    config: Config,
    options: AnalyzeOptions,
    errors: list[str],
) -> tuple[ReputationResult, list[Finding]]:
    """Threat-intel lookups, only with --reputation. --offline always wins: nothing is sent."""
    if not options.reputation:
        return ReputationResult(), []
    if options.offline:
        errors.append("reputation: skipped because of --offline")
        return ReputationResult(), []
    hosts = reputation.candidate_hosts(
        [domain_of_address(email.from_address), domain_of_address(email.reply_to)],
        url_infos,
        config.brands,
        config.urls.tracking_redirect_domains,
        config.reputation.skip_domains,
    )
    link_hosts = frozenset(normalize_host(url.domain) for url in url_infos if url.domain)
    result, findings, notes = _run_analyzer(
        "reputation",
        lambda: reputation.analyze(
            attachment_infos, hosts, config.reputation, link_hosts=link_hosts
        ),
        (ReputationResult(enabled=True), [], []),
        errors,
    )
    errors.extend(notes)
    return result, findings


def analyze(path: Path, options: AnalyzeOptions | None = None) -> AnalysisResult:
    """Analyze one .eml file. Raises InputError (bad file) or ConfigError (bad rules)."""
    options = options or AnalyzeOptions()
    config = load_config(options.config_path)
    email = parse_file(path, config.max_file_bytes)
    errors = list(email.errors)  # parser problems first, then analyzer problems
    resolver = DnsResolver(timeout=config.dns_timeout_seconds, offline=options.offline)

    # Wording first: its result is part of the context that decides whether typo matches of a
    # brand (in links and sender domains) count.
    content_findings: list[Finding] = _run_analyzer(
        "content", lambda: content.analyze(email, config.content_rules), [], errors
    )
    context = lookalike_context(email, config.brands, content_findings)
    header_findings: list[Finding] = _run_analyzer(
        "headers", lambda: headers.analyze(email, config.brands, context), [], errors
    )
    authentication, auth_findings = _run_analyzer(
        "auth",
        lambda: auth.analyze(email, resolver, config.auth, options.offline),
        (AuthenticationResult(), []),
        errors,
    )
    url_infos, url_findings, urls_total = _run_analyzer(
        "urls",
        lambda: urls.analyze(email, config.brands, config.urls, context),
        ([], [], 0),
        errors,
    )
    attachment_infos, attachment_findings = _run_analyzer(
        "attachments",
        lambda: attachments.analyze(email, config.attachments),
        ([], []),
        errors,
    )

    reputation_result, reputation_findings = _reputation(
        email, url_infos, attachment_infos, config, options, errors
    )

    scored = scoring.score(
        header_findings
        + auth_findings
        + url_findings
        + content_findings
        + attachment_findings
        + reputation_findings,
        authentication,
        config.scoring,
    )
    excerpt = make_excerpt(email, config.excerpt_chars) if options.include_excerpt else None
    result = AnalysisResult(
        input=InputInfo(file=email.file_name, sha256=email.sha256, size_bytes=email.size_bytes),
        message=_message_info(email, excerpt),
        authentication=authentication,
        urls=url_infos,
        urls_total=urls_total,
        urls_analyzed=len(url_infos),
        attachments=attachment_infos,
        reputation=reputation_result,
        indicators=scored.indicators,
        mitre_techniques=scored.mitre_techniques,
        score=scored.score,
        verdict=scored.verdict,
        recommended_action=scored.recommended_action,
        errors=errors,
    )

    # The advisory AI step runs last, on the finished rule-based result. It can only ADD
    # ai_analysis (and errors); the verdict, score, indicators and exit code are already fixed.
    # Its excerpt always hides e-mail addresses and long numbers, even without --include-excerpt.
    ai_excerpt = make_excerpt(email, config.excerpt_chars, mask_personal=True)
    ai_analysis, ai_errors = _run_analyzer(
        "ai",
        lambda: ai_triage.run(result, ai_excerpt, options.ai_mode, options.offline, config.ai),
        (None, []),
        errors,
    )
    return result.model_copy(update={"ai_analysis": ai_analysis, "errors": errors + ai_errors})
