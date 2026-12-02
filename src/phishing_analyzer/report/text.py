"""Short text report for a human analyst (about 40 lines for a typical mail).

Every value that comes from the email (subject, sender, file names, evidence, DKIM reasons...)
goes through safe() first: a hostile subject such as "\\x1b[2J" would otherwise clear the
analyst's terminal or fake report lines. Links are shown defanged only.
"""

import textwrap

from phishing_analyzer.domains import clean_text
from phishing_analyzer.models import AnalysisResult

_MAX_URLS_SHOWN = 10
_MAX_VALUE_CHARS = 160
# The AI text is long prose, so it is wrapped instead of cut. The limits only protect the
# report if a rules file allows the model a very long answer.
_REPORT_WIDTH = 96
_MAX_AI_SUMMARY_CHARS = 1000
_MAX_AI_POINT_CHARS = 400
_MAX_AI_POINTS_SHOWN = 5

_ACTION_TEXT = {
    "none": "No action needed.",
    "manual_review": (
        "Do not click links or open attachments. Check the mail by hand (L1): the rules alone "
        "could not decide."
    ),
    "report_to_user": "Tell the recipient the message looks suspicious and ask them to report it.",
    "escalate_l2": "Confirmed incident: escalate to L2 for a deeper investigation.",
    "block_sender": (
        "Do not click links or open attachments. Report and block the sender; escalate to L2 "
        "if anyone already clicked or replied."
    ),
    "block_domain": (
        "Do not click links or open attachments. Block the sender domain; escalate to L2 if "
        "anyone already clicked or replied."
    ),
}

# ANSI colors for the verdict line only, and only when writing to a terminal.
_COLORS = {"clean": "\x1b[32m", "suspicious": "\x1b[33m", "phishing": "\x1b[31m"}
_RESET = "\x1b[0m"


def safe(value: object, limit: int = _MAX_VALUE_CHARS) -> str:
    """Email-derived value as one clean line: no control characters, length limited."""
    if value is None or value == "":
        return "-"
    text = clean_text(str(value))
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _wrapped(text: str, first_indent: str, next_indent: str) -> list[str]:
    """Break long text into report lines of at most _REPORT_WIDTH characters."""
    return textwrap.wrap(
        text, width=_REPORT_WIDTH, initial_indent=first_indent, subsequent_indent=next_indent
    ) or [first_indent.rstrip()]


def _sender(result: AnalysisResult) -> str:
    sender = result.message.from_
    if sender.name and sender.address:
        return f"{safe(sender.name, 60)} <{safe(sender.address, 80)}>"
    return safe(sender.address or sender.name)


def _auth_lines(result: AnalysisResult) -> list[str]:
    spf, dkim, dmarc = (
        result.authentication.spf,
        result.authentication.dkim,
        result.authentication.dmarc,
    )
    dkim_text = (
        f"{dkim.result} (d={safe(dkim.signing_domain, 60)}, "
        f"{'aligned' if dkim.aligned else 'not aligned'}, source {dkim.source})"
    )
    if dkim.signatures:
        counts: dict[str, int] = {}
        for signature in dkim.signatures:
            counts[signature.result] = counts.get(signature.result, 0) + 1
        summary = ", ".join(f"{n} {name}" for name, n in counts.items())
        dkim_text += f"; {len(dkim.signatures)} signatures checked: {summary}"
    return [
        "Authentication",
        f"  SPF:    {spf.result} (domain {safe(spf.domain, 60)}, source {spf.source}, "
        f"confidence {spf.confidence or '-'})",
        f"  DKIM:   {dkim_text}",
        f"  DMARC:  {dmarc.result} (policy {dmarc.policy}, source {dmarc.source}, "
        f"confidence {dmarc.confidence or '-'})",
    ]


def _reputation_lines(result: AnalysisResult) -> list[str]:
    """Shown only with --reputation. Hosts are stored defanged; details come from outside
    services, so they go through safe() like everything from the mail."""
    reputation = result.reputation
    if not reputation.enabled:
        return []
    count = len(reputation.lookups)
    lines = ["", f"Reputation ({count} {'lookup' if count == 1 else 'lookups'})"]
    for lookup in reputation.lookups:
        value = f"{lookup.value[:16]}..." if lookup.kind == "hash" else safe(lookup.value, 80)
        detail = f" - {safe(lookup.detail, 120)}" if lookup.detail else ""
        cached = " (cached)" if lookup.cached else ""
        lines.append(f"  {lookup.service} {lookup.kind} {value}: {lookup.result}{detail}{cached}")
    if not reputation.lookups:
        lines.append("  none")
    if reputation.not_checked:
        lines.append(
            f"  {reputation.not_checked} lookups not done (per-run limits or a failed service)"
        )
    return lines


def render_text(result: AnalysisResult, color: bool = False) -> str:
    verdict = result.verdict.upper()
    if color:
        verdict = f"{_COLORS[result.verdict]}{verdict}{_RESET}"
    message = result.message
    lines = [
        f"Verdict: {verdict}   score {result.score}/100",
        "",
        "Message",
        f"  File:        {safe(result.input.file)} (sha256 {result.input.sha256[:16]}...)",
        f"  From:        {_sender(result)}",
        f"  Reply-To:    {safe(message.reply_to)}",
        f"  Return-Path: {safe(message.return_path)}",
        f"  Subject:     {safe(message.subject)}",
        f"  Date:        {safe(message.date)}",
        "",
        *_auth_lines(result),
        "",
        f"Indicators ({len(result.indicators)})",
    ]
    lines += [
        f"  {indicator.weight:+4d}  {indicator.id.value}: {safe(indicator.evidence)}"
        for indicator in result.indicators
    ] or ["  none"]
    if result.mitre_techniques:
        lines.append("")
        lines.append("MITRE ATT&CK")
        lines += [f"  {technique.id}  {technique.name}" for technique in result.mitre_techniques]

    lines += ["", f"URLs ({result.urls_total} found, {result.urls_analyzed} checked)"]
    for url in result.urls[:_MAX_URLS_SHOWN]:
        flags = f"  [{', '.join(flag.value for flag in url.flags)}]" if url.flags else ""
        lines.append(f"  {safe(url.url_defanged, 100)}{flags}")
    if len(result.urls) > _MAX_URLS_SHOWN:
        lines.append(f"  ... and {len(result.urls) - _MAX_URLS_SHOWN} more")
    if not result.urls:
        lines.append("  none")

    lines += ["", f"Attachments ({len(result.attachments)})"]
    for attachment in result.attachments:
        flags = (
            f"  [{', '.join(flag.value for flag in attachment.flags)}]" if attachment.flags else ""
        )
        lines.append(
            f"  {safe(attachment.filename, 80)} ({safe(attachment.content_type, 60)}, "
            f"{attachment.size_bytes} bytes){flags}"
        )
    if not result.attachments:
        lines.append("  none")

    lines += _reputation_lines(result)

    if result.ai_analysis:
        ai = result.ai_analysis
        lines += [
            "",
            f"AI analysis (advisory only, does not change the verdict; model {safe(ai.model, 60)})",
            f"  Suggested verdict: {ai.suggested_verdict} (confidence {ai.confidence}), "
            f"suggested action: {ai.recommended_action}",
        ]
        if ai.injection_suspected:
            lines.append("  ! The model suspects the mail tries to manipulate AI analysis.")
        # Stored already cleaned and capped (ai_triage), cleaned again here: the report never
        # trusts its input. The whole summary is shown, wrapped like the rest of the report.
        lines += _wrapped(safe(ai.summary, _MAX_AI_SUMMARY_CHARS), "  ", "  ")
        for point in ai.reasoning[:_MAX_AI_POINTS_SHOWN]:
            lines += _wrapped(safe(point, _MAX_AI_POINT_CHARS), "  - ", "    ")

    if message.excerpt:
        lines += ["", "Excerpt (sanitized)", f"  {safe(message.excerpt, 600)}"]
    if result.errors:
        lines += ["", f"Errors ({len(result.errors)})"]
        lines += [f"  {safe(error)}" for error in result.errors]

    lines += [
        "",
        f"Recommended action: {result.recommended_action}",
        f"  {_ACTION_TEXT[result.recommended_action]}",
    ]
    return "\n".join(lines) + "\n"
