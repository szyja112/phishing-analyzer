"""SPF, DKIM and DMARC checks.

Two sources of truth are combined:
- "header": results written by the recipient's mail server into Authentication-Results.
  That server saw the real connection, so these results drive scoring when they exist.
- "computed": results this tool checks itself (DKIM with dkimpy, SPF with pyspf, DMARC from
  DNS). They are a fallback and a cross-check: a disagreement raises AUTH_RESULT_MISMATCH.

DNS problems never crash the run: they end up as "temperror".
"""

import ipaddress
import logging
import re
import time
from dataclasses import dataclass, field

import dkim
import dkim.util

from phishing_analyzer import dns_resolver
from phishing_analyzer.dns_resolver import DnsTempError, TxtResolver, dkim_dnsfunc
from phishing_analyzer.domains import domain_of_address, normalize_host, org_domain
from phishing_analyzer.models import (
    AuthConfidence,
    AuthenticationResult,
    DkimResult,
    DkimSignature,
    DmarcResult,
    Finding,
    IndicatorId,
    SpfResult,
)
from phishing_analyzer.parser import ParsedEmail

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class AuthSettings:
    """The `auth` section of rules.yaml."""

    trusted_authserv_ids: tuple[str, ...] = ()
    spf_timeout_seconds: float = 10.0
    max_dkim_signatures: int = 5

    @classmethod
    def from_config(cls, section: dict) -> "AuthSettings":
        return cls(
            trusted_authserv_ids=tuple(
                normalize_host(i) for i in section.get("trusted_authserv_ids") or []
            ),
            spf_timeout_seconds=float(section.get("spf_timeout_seconds", 10)),
            max_dkim_signatures=int(section.get("max_dkim_signatures", 5)),
        )


def analyze(
    email: ParsedEmail, resolver: TxtResolver, settings: AuthSettings, offline: bool
) -> tuple[AuthenticationResult, list[Finding]]:
    from_domain = domain_of_address(email.from_address)
    if from_domain is None:
        # Without a From domain there is nothing to authenticate or align against.
        return AuthenticationResult(), []

    header = _select_header(email.authentication_results, settings.trusted_authserv_ids)
    record = _fetch_dmarc_record(resolver, from_domain)

    spf_result, spf_computed = _spf(email, header, offline, settings)
    dkim_result, dkim_computed = _dkim(email, header, resolver, from_domain, record, settings)
    dmarc_result = _dmarc(header, record, spf_result, dkim_result, from_domain)

    result = AuthenticationResult(spf=spf_result, dkim=dkim_result, dmarc=dmarc_result)
    findings = _findings(result, record, from_domain, spf_computed, dkim_computed)
    return result, findings


# --- Authentication-Results -------------------------------------------------------------


@dataclass
class _HeaderAuth:
    """One parsed Authentication-Results header."""

    authserv_id: str
    # method ("spf", "dkim", "dmarc") -> list of (result, properties); DKIM can appear
    # several times when the message has several signatures.
    methods: dict[str, list[tuple[str, dict[str, str]]]] = field(default_factory=dict)

    def first(self, method: str) -> tuple[str, dict[str, str]] | None:
        entries = self.methods.get(method)
        return entries[0] if entries else None


_COMMENT = re.compile(r"\([^()]*\)")
_METHOD = re.compile(r"^\s*([a-z0-9_-]+)\s*=\s*([a-z0-9_-]+)(.*)$", re.IGNORECASE | re.DOTALL)
_PROPERTY = re.compile(r"([a-z0-9_.-]+)\s*=\s*([^\s;]+)", re.IGNORECASE)


def _parse_authentication_results(value: str) -> _HeaderAuth | None:
    """Parse "mx.example.org; spf=pass smtp.mailfrom=a.example; dkim=pass header.d=...".

    Comments in parentheses are removed first (repeatedly, for nested ones).
    """
    previous = None
    while previous != value:
        previous, value = value, _COMMENT.sub(" ", value)
    parts = " ".join(value.split()).split(";")
    authserv_id = parts[0].strip().split(" ")[0].lower() if parts[0].strip() else ""
    if not authserv_id:
        return None
    parsed = _HeaderAuth(authserv_id=authserv_id)
    for part in parts[1:]:
        match = _METHOD.match(part)
        if not match:
            continue
        properties = {key.lower(): val for key, val in _PROPERTY.findall(match.group(3))}
        parsed.methods.setdefault(match.group(1).lower(), []).append(
            (match.group(2).lower(), properties)
        )
    return parsed


def _select_header(values: list[str], trusted_ids: tuple[str, ...]) -> _HeaderAuth | None:
    if not values:
        return None
    if not trusted_ids:
        # Only the topmost header: it was added last, by the recipient's own server.
        # Anything below it may have been written by the sender.
        return _parse_authentication_results(values[0])
    for value in values:
        parsed = _parse_authentication_results(value)
        if parsed and parsed.authserv_id in trusted_ids:
            return parsed
    return None


# Header values are mapped onto the smaller value sets of our output contract.
# A value we do not recognize is ignored (treated as "no header result"), never guessed.
_SPF_HEADER_VALUES = {
    "pass": "pass",
    "fail": "fail",
    "hardfail": "fail",  # old name used by some servers
    "softfail": "softfail",
    "neutral": "neutral",
    "none": "none",
    "temperror": "temperror",
    "permerror": "permerror",
}
_DKIM_HEADER_VALUES = {
    "pass": "pass",
    "fail": "fail",
    "none": "none",
    "temperror": "temperror",
    # A signature exists but was not accepted (broken key, policy): for us that is a fail.
    "permerror": "fail",
    "policy": "fail",
    "neutral": "none",
}
_DMARC_HEADER_VALUES = {
    "pass": "pass",
    "fail": "fail",
    "none": "none",
    "temperror": "temperror",
    # A malformed DMARC record gives the domain owner no usable policy.
    "permerror": "none",
}


def _domain_from_identity(value: str | None) -> str | None:
    """smtp.mailfrom may be a full address or just a domain."""
    if not value:
        return None
    return domain_of_address(value) if "@" in value else normalize_host(value)


# --- SPF ---------------------------------------------------------------------------------

_RECEIVED_FROM = re.compile(r"^\s*from\s+(\S+)(.*?)(?:\sby\s|$)", re.IGNORECASE | re.DOTALL)
_IP_IN_BRACKETS = re.compile(r"\[(?:IPv6:)?([0-9A-Fa-f:.]+)\]")
_RECEIVED_SPF_RESULT = re.compile(r"^\s*([a-z]+)", re.IGNORECASE)
_ENVELOPE_FROM = re.compile(r"envelope-from\s*=\s*\"?([^\s;\"]+)", re.IGNORECASE)


def _header_spf(email: ParsedEmail, header: _HeaderAuth | None) -> tuple[str, str | None] | None:
    entry = header.first("spf") if header else None
    if entry and entry[0] in _SPF_HEADER_VALUES:
        result, properties = entry
        domain = _domain_from_identity(
            properties.get("smtp.mailfrom") or properties.get("smtp.helo")
        )
        return _SPF_HEADER_VALUES[result], domain
    # Fallback: the older Received-SPF header, topmost only for the same reason as above.
    if email.received_spf:
        value = email.received_spf[0]
        match = _RECEIVED_SPF_RESULT.match(value)
        if match and match.group(1).lower() in _SPF_HEADER_VALUES:
            envelope = _ENVELOPE_FROM.search(value)
            domain = _domain_from_identity(envelope.group(1) if envelope else None)
            return _SPF_HEADER_VALUES[match.group(1).lower()], domain
    return None


def _connecting_client(received: list[str]) -> tuple[str | None, str | None]:
    """(public IP, HELO name) of the client in the topmost Received header.

    The topmost Received header was added by the recipient's server; its "from" part names
    the machine that connected to it. Private and reserved addresses are skipped: SPF can
    only judge a public sender address.
    """
    if not received:
        return None, None
    match = _RECEIVED_FROM.match(" ".join(received[0].split()))
    if not match:
        return None, None
    helo = match.group(1)
    for candidate in _IP_IN_BRACKETS.findall(match.group(2)):
        try:
            ip = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if ip.is_global:
            return str(ip), helo
    return None, helo


def _spf(
    email: ParsedEmail, header: _HeaderAuth | None, offline: bool, settings: AuthSettings
) -> tuple[SpfResult, str | None]:
    """Return the SPF result for the report and the computed result (for the cross-check)."""
    header_result = _header_spf(email, header)

    computed: str | None = None
    computed_domain = domain_of_address(email.return_path)
    if not offline:
        ip, helo = _connecting_client(email.received)
        # SPF checks the MAIL FROM address; with a null sender it falls back to the HELO name
        # (RFC 7208, section 2.4).
        mail_from = email.return_path or (f"postmaster@{helo}" if helo else None)
        if ip and mail_from:
            try:
                computed = dns_resolver.spf_check(
                    ip, mail_from, helo or "", settings.spf_timeout_seconds
                )
            except Exception:
                # spf_check never raises by contract; this is only a second safety net.
                computed = "temperror"
            computed_domain = domain_of_address(mail_from)

    if header_result:
        result, domain = header_result
        return SpfResult(result=result, domain=domain, source="header", confidence="high"), computed
    if computed:
        # The IP was taken from a Received header, so the result is only a best guess.
        return (
            SpfResult(result=computed, domain=computed_domain, source="computed", confidence="low"),
            computed,
        )
    if offline:
        return SpfResult(result="temperror", domain=computed_domain, source="none"), None
    return SpfResult(domain=computed_domain), None


# --- DKIM --------------------------------------------------------------------------------


def _is_aligned(domain: str | None, from_domain: str, mode: str) -> bool:
    """DMARC identifier alignment: strict = same domain, relaxed = same org domain."""
    if not domain:
        return False
    if mode == "s":
        return normalize_host(domain) == normalize_host(from_domain)
    org = org_domain(domain)
    return org is not None and org == org_domain(from_domain)


def _pick_dkim(
    outcomes: list[tuple[str, str | None]], from_domain: str, adkim: str
) -> tuple[str, str | None]:
    """Choose one result when there are several signatures: one that passes and aligns with
    From is what DMARC needs, so it wins; then any pass; then an uncertain temperror."""
    passes = [o for o in outcomes if o[0] == "pass"]
    for outcome in passes:
        if _is_aligned(outcome[1], from_domain, adkim):
            return outcome
    if passes:
        return passes[0]
    for outcome in outcomes:
        if outcome[0] == "temperror":
            return outcome
    return outcomes[0]


def _header_dkim(
    header: _HeaderAuth | None, from_domain: str, adkim: str
) -> tuple[str, str | None] | None:
    if not header:
        return None
    # Gmail writes "header.i=@example.com" instead of "header.d=example.com": the domain after
    # the "@" of the signing identity is the fallback when header.d is missing.
    outcomes = [
        (
            _DKIM_HEADER_VALUES[result],
            _domain_from_identity(props.get("header.d") or props.get("header.i")),
        )
        for result, props in header.methods.get("dkim", [])
        if result in _DKIM_HEADER_VALUES
    ]
    return _pick_dkim(outcomes, from_domain, adkim) if outcomes else None


@dataclass(frozen=True)
class DkimSignatureCheck:
    """The outcome of verifying one DKIM-Signature header (for diagnostics and the pick)."""

    index: int  # 0 = topmost DKIM-Signature header
    domain: str | None  # d= tag
    selector: str | None  # s= tag
    # "pass", "fail", "temperror" (DNS did not answer) or "expired" (the x= expiry time has
    # passed). "expired" is not a fail: dkimpy compares x= with the current time, so a valid
    # signature with a short lifetime (Mailgun uses about 2 hours) fails on any archived mail.
    # It only means "checked too late", so it is left out of the result like a temperror.
    result: str
    error: str | None  # why it did not pass, as far as dkimpy tells us


class _DkimErrorLog:
    """Stands in for dkimpy's logger to catch the reasons it logs instead of raising
    (e.g. a missing or broken public key)."""

    def __init__(self) -> None:
        self.messages: list[str] = []

    def error(self, message: str, *args: object) -> None:
        self.messages.append(message % args if args else message)

    warning = error

    def debug(self, *args: object, **kwargs: object) -> None:
        pass  # dkimpy's debug output contains hashes and header data we do not need

    info = debug


# Error texts can contain data from the (hostile) email, so they are kept short.
_MAX_ERROR_CHARS = 200


def _signature_tags(header_value: str) -> dict[str, str]:
    """Read the tags of a DKIM-Signature header ("v=1; d=example.com; s=sel; ...").

    Used for d=, s= and x= so they are known even when dkimpy raises before reading them.
    """
    tags: dict[str, str] = {}
    for part in header_value.split(";"):
        key, sep, value = part.partition("=")
        if sep:
            tags[key.strip().lower()] = "".join(value.split())
    return tags


# dkimpy rejects x= only when it is more than 10 hours in the past (clock leeway, see
# dkim.validate_signature_fields). Using the same threshold means "expired" is reported
# exactly for the signatures dkimpy refused because of x=.
_DKIMPY_CLOCK_LEEWAY_SECONDS = 36000


def _expiry_note(header_value: str) -> str | None:
    """Return a note if the expired x= tag is the ONLY reason dkimpy rejected the signature.

    dkimpy raises the same generic ValidationError for an expired x= as for a broken b= or a
    missing tag, so the exception type cannot tell them apart, and its message text is not a
    stable interface. Instead the signature is validated again with dkimpy's own field check
    after removing x=: if that passes, the expiry was the only problem.
    """
    try:
        tags = dkim.util.parse_tag_value(header_value.encode("utf-8"))
    except Exception:
        return None  # unparsable signature: a plain fail
    expiry, signed_at = tags.get(b"x", b""), tags.get(b"t", b"")
    if not expiry.isdigit():
        return None
    # RFC 6376 3.5: x= must be later than t=. A signature that "expires" when it is created
    # (or before) is a deliberate trick to make it unverifiable, so it stays a fail.
    if signed_at.isdigit() and int(expiry) <= int(signed_at):
        return None
    if int(expiry) >= time.time() - _DKIMPY_CLOCK_LEEWAY_SECONDS:
        return None  # not old enough for dkimpy to reject it: something else failed
    without_expiry = {key: value for key, value in tags.items() if key != b"x"}
    try:
        dkim.validate_signature_fields(without_expiry)
    except dkim.ValidationError:
        return None  # another field is broken too: a plain fail
    expired_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(expiry)))
    return f"expired: signature valid until {expired_at} (x=), cannot be verified any more"


def _verification_order(signatures: list[str], from_domain: str | None) -> list[int]:
    """Indexes of the signatures in the order they are checked.

    Signatures whose d= aligns with From come first: only those can satisfy DMARC, so when
    the limit cuts the list they are the ones worth the time. Relaxed alignment is used for
    the ordering because strict alignment is a subset of it. sorted() is stable, so within
    each group the header order is kept.
    """
    indexes = list(range(len(signatures)))
    if from_domain is None:
        return indexes

    def not_aligned(index: int) -> bool:
        return not _is_aligned(_signature_tags(signatures[index]).get("d"), from_domain, "r")

    return sorted(indexes, key=not_aligned)


def check_dkim_signatures(
    email: ParsedEmail,
    resolver: TxtResolver,
    max_signatures: int,
    from_domain: str | None = None,
) -> list[DkimSignatureCheck]:
    """Verify each DKIM-Signature header on its own (dkimpy's idx parameter selects one).

    At most `max_signatures` are checked (hostile input can carry hundreds); with a From
    domain, the aligned ones are checked first. `index` keeps the original header position.
    """
    lookup = dkim_dnsfunc(resolver)
    checks: list[DkimSignatureCheck] = []
    order = _verification_order(email.dkim_signatures, from_domain)
    for index in order[:max_signatures]:
        tags = _signature_tags(email.dkim_signatures[index])
        log = _DkimErrorLog()
        error: str | None = None
        try:
            if dkim.DKIM(email.raw, logger=log).verify(idx=index, dnsfunc=lookup):
                result = "pass"
            else:
                result = "fail"
                # No logged reason means the key was fine but the signature over the
                # headers did not match.
                error = "; ".join(log.messages) or "signature does not match the signed headers"
        except DnsTempError as exc:
            result, error = "temperror", str(exc)  # DNS did not answer: unknown, not a fail
        except dkim.ValidationError as exc:
            # Checked before the cryptography: tag problems, an expired x=, body hash mismatch.
            note = _expiry_note(email.dkim_signatures[index])
            if note:
                result, error = "expired", note
            else:
                result, error = "fail", f"{type(exc).__name__}: {exc}"
        except dkim.DKIMException as exc:
            result, error = "fail", f"{type(exc).__name__}: {exc}"  # e.g. a broken key
        except Exception as exc:
            # Unexpected error inside dkimpy on hostile input: we could not evaluate it.
            logger.warning("DKIM verification error: %s", type(exc).__name__)
            result, error = "temperror", type(exc).__name__
        checks.append(
            DkimSignatureCheck(
                index=index,
                domain=normalize_host(tags["d"]) if tags.get("d") else None,
                selector=tags.get("s") or None,
                result=result,
                error=error[:_MAX_ERROR_CHARS] if error else None,
            )
        )
    return checks


@dataclass(frozen=True)
class _ComputedDkim:
    result: str
    domain: str | None
    checked: int  # signatures verified (the limit may stop before the end)
    total: int  # DKIM-Signature headers in the message

    @property
    def coverage_note(self) -> str:
        """Tells the analyst when the limit left signatures unchecked."""
        if self.checked < self.total:
            return f"checked {self.checked} of {self.total} signatures"
        return ""


def _computed_dkim(
    all_checks: list[DkimSignatureCheck], total: int, from_domain: str, adkim: str
) -> _ComputedDkim | None:
    # Expired signatures cannot be judged any more, so they do not count. If every signature
    # expired (or there is none), there is no computed result: it cannot disagree with the
    # header, and without a header DKIM is reported as "none".
    checks = [c for c in all_checks if c.result != "expired"]
    if not checks:
        return None
    # The overall result is "pass" if at least one signature passes; signing_domain and
    # aligned then come from that passing signature (one aligned with From preferred).
    result, domain = _pick_dkim([(c.result, c.domain) for c in checks], from_domain, adkim)
    return _ComputedDkim(result=result, domain=domain, checked=len(all_checks), total=total)


def _dkim(
    email: ParsedEmail,
    header: _HeaderAuth | None,
    resolver: TxtResolver,
    from_domain: str,
    record: "_DmarcLookup",
    settings: AuthSettings,
) -> tuple[DkimResult, _ComputedDkim | None]:
    """Return the DKIM result for the report and the computed result (for the cross-check)."""
    adkim = record.adkim
    header_result = _header_dkim(header, from_domain, adkim)
    checks = check_dkim_signatures(email, resolver, settings.max_dkim_signatures, from_domain)
    computed = _computed_dkim(checks, len(email.dkim_signatures), from_domain, adkim)
    # Every verified signature goes into the report, expired ones included, so the analyst
    # can see why a signature present in the mail did not count.
    signatures = [
        DkimSignature(domain=c.domain, selector=c.selector, result=c.result, reason=c.error)
        for c in checks
    ]

    # A header result drives scoring: a saved .eml may have been re-encoded by the mail
    # client, which breaks the signature even though it was valid on arrival.
    if header_result:
        result, domain, source = header_result[0], header_result[1], "header"
    elif computed:
        result, domain, source = computed.result, computed.domain, "computed"
    else:
        return DkimResult(signatures=signatures), None
    return (
        DkimResult(
            result=result,
            signing_domain=domain,
            aligned=_is_aligned(domain, from_domain, adkim),
            source=source,
            signatures=signatures,
        ),
        computed,
    )


# --- DMARC -------------------------------------------------------------------------------

_POLICIES = {"none", "quarantine", "reject"}


@dataclass(frozen=True)
class _DmarcLookup:
    status: str  # "found", "missing" (DNS said no record) or "unknown" (DNS failed)
    policy: str = "none"
    adkim: str = "r"  # alignment mode for DKIM: "r" relaxed (default) or "s" strict
    aspf: str = "r"


def _parse_dmarc_record(record: str, use_subdomain_policy: bool) -> _DmarcLookup:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        key, sep, value = part.partition("=")
        if sep:
            tags[key.strip().lower()] = value.strip().lower()
    policy = tags.get("p", "none")
    # sp= is the policy for subdomains; it applies when the record was found on the
    # organizational domain while From uses a subdomain of it.
    if use_subdomain_policy and tags.get("sp") in _POLICIES:
        policy = tags["sp"]
    return _DmarcLookup(
        status="found",
        policy=policy if policy in _POLICIES else "none",
        adkim="s" if tags.get("adkim") == "s" else "r",
        aspf="s" if tags.get("aspf") == "s" else "r",
    )


def _fetch_dmarc_record(resolver: TxtResolver, from_domain: str) -> _DmarcLookup:
    org = org_domain(from_domain)
    candidates = [(from_domain, False)]
    if org and org != from_domain:
        candidates.append((org, True))  # RFC 7489 fallback to the organizational domain
    for domain, is_fallback in candidates:
        try:
            records = resolver.txt(f"_dmarc.{domain}")
        except DnsTempError:
            return _DmarcLookup(status="unknown")
        dmarc_records = [r for r in records if r.strip().lower().startswith("v=dmarc1")]
        if len(dmarc_records) == 1:
            return _parse_dmarc_record(dmarc_records[0], use_subdomain_policy=is_fallback)
        if len(dmarc_records) > 1:
            # RFC 7489: several records make the policy invalid, as if there were none.
            return _DmarcLookup(status="missing")
    return _DmarcLookup(status="missing")


def _dmarc(
    header: _HeaderAuth | None,
    record: _DmarcLookup,
    spf_result: SpfResult,
    dkim_result: DkimResult,
    from_domain: str,
) -> DmarcResult:
    spf_aligned = spf_result.result == "pass" and _is_aligned(
        spf_result.domain, from_domain, record.aspf
    )
    dkim_aligned = dkim_result.result == "pass" and dkim_result.aligned
    policy = {"found": record.policy, "missing": "missing"}.get(record.status, "unknown")

    entry = header.first("dmarc") if header else None
    if entry and entry[0] in _DMARC_HEADER_VALUES:
        return DmarcResult(
            policy=policy,
            result=_DMARC_HEADER_VALUES[entry[0]],
            spf_aligned=spf_aligned,
            dkim_aligned=dkim_aligned,
            source="header",
            confidence="high",
        )

    if record.status == "unknown":
        return DmarcResult(policy=policy, result="temperror", source="none")
    if record.status == "missing":
        return DmarcResult(policy=policy, result="none", source="computed")

    if spf_aligned or dkim_aligned:
        result = "pass"
    elif "temperror" in (spf_result.result, dkim_result.result):
        result = "temperror"  # one side could not be checked, so a fail is not proven
    else:
        result = "fail"

    confidence: AuthConfidence | None
    if result == "temperror":
        confidence = None
    elif result == "pass" and dkim_aligned:
        confidence = "high"  # DKIM does not depend on the guessed connecting IP
    else:
        # Decided by the SPF side (pass only via SPF, or fail, which needs SPF to fail too):
        # only as trustworthy as SPF itself.
        confidence = "high" if spf_result.source == "header" else "low"
    return DmarcResult(
        policy=policy,
        result=result,
        spf_aligned=spf_aligned,
        dkim_aligned=dkim_aligned,
        source="computed",
        confidence=confidence,
    )


# --- Findings ----------------------------------------------------------------------------


def _findings(
    result: AuthenticationResult,
    record: _DmarcLookup,
    from_domain: str,
    spf_computed: str | None,
    dkim_computed: _ComputedDkim | None,
) -> list[Finding]:
    spf_res, dkim_res, dmarc_res = result.spf, result.dkim, result.dmarc
    findings: list[Finding] = []
    # ", checked 5 of 12 signatures" when the limit stopped the DKIM verification early.
    coverage = dkim_computed.coverage_note if dkim_computed else ""
    coverage_suffix = f", {coverage}" if coverage else ""

    if spf_res.result in ("fail", "softfail"):
        indicator = IndicatorId.SPF_FAIL if spf_res.result == "fail" else IndicatorId.SPF_SOFTFAIL
        findings.append(
            Finding(
                id=indicator,
                evidence=(
                    f"SPF {spf_res.result} for {spf_res.domain or 'unknown domain'} "
                    f"(source: {spf_res.source}, confidence: {spf_res.confidence})"
                ),
            )
        )
    if dkim_res.result == "fail":
        # The coverage note matters only when the fail is our own verdict: a header result
        # was decided by the receiving server, not by our limited check.
        dkim_coverage = coverage_suffix if dkim_res.source == "computed" else ""
        findings.append(
            Finding(
                id=IndicatorId.DKIM_FAIL,
                evidence=(
                    f"DKIM signature of {dkim_res.signing_domain or 'unknown domain'} "
                    f"does not verify (source: {dkim_res.source}{dkim_coverage})"
                ),
            )
        )
    if dmarc_res.result == "fail":
        findings.append(
            Finding(
                id=IndicatorId.DMARC_FAIL,
                evidence=(
                    f"DMARC fail for {from_domain} (policy: {dmarc_res.policy}, "
                    f"source: {dmarc_res.source}, confidence: {dmarc_res.confidence})"
                ),
            )
        )
    if record.status == "missing":
        findings.append(
            Finding(
                id=IndicatorId.DMARC_MISSING,
                evidence=f"no DMARC record for {from_domain} or its organizational domain",
            )
        )

    mismatches = []
    # A computed temperror means "could not check", which cannot disagree with anything.
    if spf_res.source == "header" and spf_computed not in (None, "temperror"):
        if spf_computed != spf_res.result:
            mismatches.append(f"SPF header {spf_res.result}, computed {spf_computed}")
    if dkim_res.source == "header" and dkim_computed and dkim_computed.result != "temperror":
        if dkim_computed.result != dkim_res.result:
            mismatches.append(
                f"DKIM header {dkim_res.result}, computed {dkim_computed.result} "
                f"(re-encoding of a saved .eml by a mail client also breaks DKIM "
                f"signatures{coverage_suffix})"
            )
    if mismatches:
        findings.append(
            Finding(id=IndicatorId.AUTH_RESULT_MISMATCH, evidence="; ".join(mismatches))
        )

    # Reported here; scoring.py drops it again when look-alike or spoofing indicators fired.
    if (
        spf_res.result == "pass"
        and dkim_res.result == "pass"
        and dkim_res.aligned
        and dmarc_res.result == "pass"
    ):
        findings.append(
            Finding(
                id=IndicatorId.AUTH_ALL_PASS,
                evidence=f"SPF, aligned DKIM and DMARC pass for {from_domain}",
            )
        )
    return findings
