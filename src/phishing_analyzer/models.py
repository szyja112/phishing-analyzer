"""Pydantic models that define the output contract of the analyzer.

Every renderer (text, json, jsonl) is built from these models, so this file is the single
source of truth for field names, allowed values and key order. Changing a field name or
removing an allowed value is a breaking change and must bump SCHEMA_VERSION.
"""

import uuid
from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

# 1.1: the "reputation" section (json) and reputation_used / reputation_hits (jsonl) were
# added. 1.2: MITRE ATT&CK techniques (indicators[].mitre, mitre_techniques) and the jsonl
# fields mitre_techniques / malware_attachment. 1.3: jsonl from_domain is "unknown" instead
# of null when there is no sender domain (a reader that tested for null must test for
# "unknown"). Nothing was renamed or removed.
SCHEMA_VERSION = "1.3"
UNKNOWN_DOMAIN = "unknown"


class IndicatorId(StrEnum):
    """Stable indicator IDs. SIEM rules match on these strings, so never rename them casually.

    Weights, categories and descriptions live in rules.yaml, not here.
    """

    # Authentication
    SPF_FAIL = "SPF_FAIL"
    SPF_SOFTFAIL = "SPF_SOFTFAIL"
    DKIM_FAIL = "DKIM_FAIL"
    DMARC_FAIL = "DMARC_FAIL"
    DMARC_MISSING = "DMARC_MISSING"
    AUTH_RESULT_MISMATCH = "AUTH_RESULT_MISMATCH"
    AUTH_ALL_PASS = "AUTH_ALL_PASS"  # noqa: S105 - indicator ID, not a password
    # Headers
    FROM_REPLYTO_MISMATCH = "FROM_REPLYTO_MISMATCH"
    FROM_RETURNPATH_MISMATCH = "FROM_RETURNPATH_MISMATCH"
    DISPLAY_NAME_SPOOF = "DISPLAY_NAME_SPOOF"
    SENDER_BRAND_LOOKALIKE = "SENDER_BRAND_LOOKALIKE"
    # URLs
    URL_TEXT_MISMATCH = "URL_TEXT_MISMATCH"
    URL_IP_HOST = "URL_IP_HOST"
    URL_PUNYCODE = "URL_PUNYCODE"
    URL_BRAND_LOOKALIKE = "URL_BRAND_LOOKALIKE"
    URL_SHORTENER = "URL_SHORTENER"
    URL_SUSPICIOUS_TLD = "URL_SUSPICIOUS_TLD"
    URL_USERINFO_AT = "URL_USERINFO_AT"
    URL_MANY_SUBDOMAINS = "URL_MANY_SUBDOMAINS"
    URL_NO_TLS = "URL_NO_TLS"
    URL_LIMIT_EXCEEDED = "URL_LIMIT_EXCEEDED"
    DOMAIN_YOUNG = "DOMAIN_YOUNG"
    BODY_PASSWORD_FORM = "BODY_PASSWORD_FORM"  # noqa: S105 - indicator ID, not a password
    # Content (wording)
    URGENCY_LANGUAGE = "URGENCY_LANGUAGE"
    THREAT_LANGUAGE = "THREAT_LANGUAGE"
    CREDENTIAL_REQUEST = "CREDENTIAL_REQUEST"
    PAYMENT_REQUEST = "PAYMENT_REQUEST"
    PROMPT_INJECTION_TEXT = "PROMPT_INJECTION_TEXT"
    # Attachments
    ATTACH_DANGEROUS_EXT = "ATTACH_DANGEROUS_EXT"
    ATTACH_DOUBLE_EXT = "ATTACH_DOUBLE_EXT"
    ATTACH_MACRO_OFFICE = "ATTACH_MACRO_OFFICE"
    ATTACH_HTML = "ATTACH_HTML"
    ATTACH_ARCHIVE = "ATTACH_ARCHIVE"
    # Reputation (optional threat-intel lookups, --reputation)
    REPUTATION_HASH_MALICIOUS = "REPUTATION_HASH_MALICIOUS"
    REPUTATION_HASH_SUSPICIOUS = "REPUTATION_HASH_SUSPICIOUS"
    REPUTATION_DOMAIN_LISTED = "REPUTATION_DOMAIN_LISTED"
    REPUTATION_DOMAIN_HISTORY = "REPUTATION_DOMAIN_HISTORY"


Verdict = Literal["clean", "suspicious", "phishing"]
# From least to most severe; used to tell whether the AI suggests a MORE severe verdict.
VERDICT_SEVERITY: dict[str, int] = {"clean": 0, "suspicious": 1, "phishing": 2}

# "header" = read from headers added by the receiving server, "computed" = checked by this
# tool, "none" = no data at all.
AuthSource = Literal["header", "computed", "none"]
# "temperror" also covers --offline: the check was not possible, which is not the same as "fail".
SpfResultValue = Literal["pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"]
DkimResultValue = Literal["pass", "fail", "none", "temperror"]
# "missing" = DNS answered that no DMARC record exists; "unknown" = the record could not be fetched.
DmarcPolicy = Literal["none", "quarantine", "reject", "missing", "unknown"]
DmarcResultValue = Literal["pass", "fail", "none", "temperror"]
# How far an authentication result can be trusted. "low" = based on an IP guessed from a
# Received header. It is a property of a valid result, not an error. None = no result.
AuthConfidence = Literal["high", "low"]

# manual_review = an L1 analyst checks the mail by hand (the rules could not decide);
# escalate_l2 is kept for confirmed incidents that need a deeper investigation.
RecommendedAction = Literal[
    "none", "manual_review", "report_to_user", "block_sender", "block_domain", "escalate_l2"
]
Confidence = Literal["low", "medium", "high"]


def utc_timestamp() -> str:
    """Current time as UTC ISO 8601 with a 'Z' suffix, e.g. 2026-11-26T12:00:00Z."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_analysis_id() -> str:
    return str(uuid.uuid4())


class ContractModel(BaseModel):
    """Base for all output models.

    extra="forbid" makes validation fail on unknown keys, so the golden test catches any
    accidental change to the contract. populate_by_name lets code use `from_` while the JSON
    uses `from`.
    """

    model_config = ConfigDict(extra="forbid", populate_by_name=True)


class Finding(BaseModel):
    """Internal result of an analyzer: which indicator fired and why.

    Analyzers do not know weights; scoring.py turns findings into Indicator objects using
    rules.yaml. This keeps all tuning in one config file.
    """

    id: IndicatorId
    evidence: str
    # False = the MITRE techniques of this indicator (rules.yaml) do not fit this case. Used
    # when a listed host is only the sender's: "Spearphishing Link" needs a link in the mail.
    mitre_applies: bool = True


MAX_EVIDENCE_EXAMPLES = 3


def format_examples(examples: list[str]) -> str:
    """Evidence text for one indicator: at most 3 examples plus "and N more".

    The contract allows one indicator per ID per analysis, however many URLs or attachments
    trigger it; this keeps its evidence short. Duplicates are dropped, order is kept.
    """
    unique = list(dict.fromkeys(examples))
    shown = "; ".join(unique[:MAX_EVIDENCE_EXAMPLES])
    hidden = len(unique) - MAX_EVIDENCE_EXAMPLES
    return f"{shown} and {hidden} more" if hidden > 0 else shown


class InputInfo(ContractModel):
    file: str  # file name only, never the user's full path
    sha256: str
    size_bytes: int = Field(ge=0)


class Address(ContractModel):
    name: str | None = None
    address: str | None = None


class MessageInfo(ContractModel):
    subject: str | None = None
    # "from" is a Python keyword, so the field is called from_ and serialized as "from".
    from_: Address = Field(default_factory=Address, alias="from")
    reply_to: str | None = None
    return_path: str | None = None
    message_id: str | None = None
    date: str | None = None
    # Only filled with --include-excerpt: a short sanitized excerpt, never the full body.
    excerpt: str | None = None


class SpfResult(ContractModel):
    result: SpfResultValue = "none"
    domain: str | None = None
    source: AuthSource = "none"
    confidence: AuthConfidence | None = None


class DkimSignature(ContractModel):
    """One DKIM-Signature header as this tool verified it (full json output only)."""

    domain: str | None = None  # d= tag
    selector: str | None = None  # s= tag
    # "expired": the x= time has passed, so it cannot be judged any more; not counted as fail.
    result: Literal["pass", "fail", "temperror", "expired"]
    reason: str | None = None  # why it did not pass


class DkimResult(ContractModel):
    result: DkimResultValue = "none"
    signing_domain: str | None = None
    aligned: bool = False
    source: AuthSource = "none"
    signatures: list[DkimSignature] = Field(default_factory=list)


class DmarcResult(ContractModel):
    policy: DmarcPolicy = "unknown"
    result: DmarcResultValue = "none"
    spf_aligned: bool = False
    dkim_aligned: bool = False
    source: AuthSource = "none"
    confidence: AuthConfidence | None = None


class AuthenticationResult(ContractModel):
    spf: SpfResult = Field(default_factory=SpfResult)
    dkim: DkimResult = Field(default_factory=DkimResult)
    dmarc: DmarcResult = Field(default_factory=DmarcResult)


class UrlInfo(ContractModel):
    url: str
    url_defanged: str
    domain: str | None = None
    display_text: str | None = None
    flags: list[IndicatorId] = Field(default_factory=list)


class AttachmentInfo(ContractModel):
    filename: str | None = None
    content_type: str | None = None
    sha256: str
    size_bytes: int = Field(ge=0)
    flags: list[IndicatorId] = Field(default_factory=list)


ReputationService = Literal["malwarebazaar", "virustotal", "urlhaus"]
# malicious / suspicious: what a hash service says about a file. listed: URLhaus knows URLs on
# the host that are still online. history: only old (offline) URLs. not_found: the service
# does not know the value. error: the lookup failed (details in errors).
ReputationValue = Literal[
    "malicious", "suspicious", "listed", "history", "clean", "not_found", "error"
]
# Results that raise an indicator (counted as reputation_hits in jsonl).
REPUTATION_HITS = frozenset({"malicious", "suspicious", "listed", "history"})


class ReputationLookup(ContractModel):
    service: ReputationService
    kind: Literal["hash", "domain"]
    value: str  # a SHA-256 hash, or a host name shown defanged (never a full URL)
    result: ReputationValue
    detail: str | None = None  # cleaned and capped: it comes from an outside service
    cached: bool = False  # True = taken from the local cache, no request was sent


class ReputationResult(ContractModel):
    """Optional threat-intel lookups. enabled=False when --reputation was not given."""

    enabled: bool = False
    lookups: list[ReputationLookup] = Field(default_factory=list)
    # Lookups that were NOT done: over the per-run limits, or the service had already failed
    # in this run. Like urls_total vs urls_analyzed, the gap must be visible in the result.
    not_checked: int = Field(default=0, ge=0)


class Indicator(ContractModel):
    id: IndicatorId
    category: str
    weight: int
    description: str
    evidence: str
    # MITRE ATT&CK technique IDs this indicator points to (from rules.yaml), e.g. "T1566.002".
    mitre: list[str] = Field(default_factory=list)


class MitreTechnique(ContractModel):
    id: str  # e.g. "T1566.001"
    name: str  # official ATT&CK name, e.g. "Phishing: Spearphishing Attachment"


class AiAnalysis(ContractModel):
    """Advisory opinion of the LLM. It never changes the verdict, score or indicators."""

    model: str
    summary: str
    reasoning: list[str] = Field(default_factory=list)
    suggested_verdict: Verdict
    recommended_action: RecommendedAction
    confidence: Confidence
    injection_suspected: bool = False


class AnalysisResult(ContractModel):
    """The full result of one analysis: what the `json` format prints."""

    schema_version: str = SCHEMA_VERSION
    analysis_id: str = Field(default_factory=new_analysis_id)
    timestamp: str = Field(default_factory=utc_timestamp)
    input: InputInfo
    message: MessageInfo = Field(default_factory=MessageInfo)
    authentication: AuthenticationResult = Field(default_factory=AuthenticationResult)
    urls: list[UrlInfo] = Field(default_factory=list)
    # Distinct web URLs found in the mail, and how many of them were analyzed. They differ
    # only when the mail has more than limits.max_urls links: the rest is not checked, and
    # the analyst must be able to see that in the result, not only in a log.
    urls_total: int = Field(default=0, ge=0)
    urls_analyzed: int = Field(default=0, ge=0)
    attachments: list[AttachmentInfo] = Field(default_factory=list)
    reputation: ReputationResult = Field(default_factory=ReputationResult)
    indicators: list[Indicator] = Field(default_factory=list)
    # ATT&CK techniques of the indicators, only for suspicious and phishing mails (a clean mail
    # with a plain http link is not an attack). Sorted by ID, each once.
    mitre_techniques: list[MitreTechnique] = Field(default_factory=list)
    score: int = Field(ge=0, le=100)
    verdict: Verdict
    # Follows the rule-based verdict (mapping in rules.yaml), never the AI.
    recommended_action: RecommendedAction = "none"
    ai_analysis: AiAnalysis | None = None
    errors: list[str] = Field(default_factory=list)


class JsonlEvent(ContractModel):
    """One flat, compact line per analysis for Wazuh. No body, no live URLs."""

    event: Literal["phishing_analysis"] = "phishing_analysis"
    schema_version: str = SCHEMA_VERSION
    timestamp: str
    analysis_id: str
    # input_sha256 and message_id let the SIEM correlate repeated analyses of the same mail.
    input_sha256: str
    message_id: str | None = None
    verdict: Verdict
    score: int = Field(ge=0, le=100)
    recommended_action: RecommendedAction = "none"
    # "unknown" instead of null when the mail has no usable From address: Wazuh puts the value
    # into the alert title, where null shows up as the word "null". A real domain always has a
    # dot, so "unknown" can never be mistaken for one.
    from_domain: str = UNKNOWN_DOMAIN
    subject: str | None = None
    indicators: list[IndicatorId] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)  # IDs only, e.g. ["T1566.001"]
    # ALL distinct URLs in the mail (urls_total), not only the analyzed ones, so a mail that
    # hides its malicious link behind hundreds of harmless ones stands out in the SIEM.
    url_count: int = Field(ge=0)
    attachment_count: int = Field(ge=0)
    # Problems during the analysis (broken encoding, a failed check). A SIEM rule can treat a
    # "clean" verdict with errors differently from a clean verdict without them.
    error_count: int = Field(default=0, ge=0)
    # Whether threat-intel lookups ran, and how many of them found something.
    reputation_used: bool = False
    reputation_hits: int = Field(default=0, ge=0)
    # True when an attachment is known malware (REPUTATION_HASH_MALICIOUS). A flat field on
    # purpose: a SIEM rule matches a plain value more reliably than an item inside a list.
    malware_attachment: bool = False
    ai_used: bool = False
    ai_suggested_verdict: Verdict | None = None
    # True only when the AI suggests a MORE severe verdict than the rules. Always a boolean
    # (false when the AI did not run) so a Wazuh rule can match it without null handling.
    ai_disagrees: bool = False
