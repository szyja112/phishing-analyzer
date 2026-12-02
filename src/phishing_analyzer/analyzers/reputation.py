"""Optional threat-intel lookups for attachment hashes and hosts (off by default, --reputation).

What each service receives:
- MalwareBazaar (abuse.ch): the SHA-256 of each attachment.
- VirusTotal (public API v3): the SHA-256 of each attachment. Never a domain: every value
  queried at VirusTotal is added to its public dataset, and the domains of a mail would show
  who was targeted.
- URLhaus (abuse.ch): bare host names of the sender and of the links.

Never sent: the body, full URLs (their paths often hold the victim's address or a token),
headers, or the files themselves. No request ever goes to a URL found in the mail: only the
three fixed API addresses below are contacted.

The result is a list of lookups plus findings. Like every analyzer, this module does not know
weights; scoring.py adds them from rules.yaml.
"""

import ipaddress
import json
import logging
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import get_args

from phishing_analyzer import __version__
from phishing_analyzer.domains import (
    Brand,
    clean_text,
    defang_host,
    is_brand_domain,
    is_ip_address,
    normalize_host,
    org_domain,
)
from phishing_analyzer.models import (
    AttachmentInfo,
    Finding,
    IndicatorId,
    ReputationLookup,
    ReputationResult,
    ReputationService,
    ReputationValue,
    UrlInfo,
    format_examples,
)

logger = logging.getLogger(__name__)

ABUSECH_KEY_VARIABLE = "ABUSECH_AUTH_KEY"
VIRUSTOTAL_KEY_VARIABLE = "VIRUSTOTAL_API_KEY"

# Fixed in the code, not in rules.yaml: a changed config file must never be able to send the
# API keys (or the looked-up values) to another server.
MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
URLHAUS_HOST_URL = "https://urlhaus-api.abuse.ch/v1/host/"
VIRUSTOTAL_FILE_URL = "https://www.virustotal.com/api/v3/files/"

# An answer is read into memory, so its size is capped (a VirusTotal file report with all
# engine results is usually well under 1 MB).
_MAX_RESPONSE_BYTES = 5 * 1024 * 1024
_MAX_DETAIL_CHARS = 200
_MAX_CACHE_ENTRIES = 5000
_SHA256 = re.compile(r"[0-9a-f]{64}")
# Only plain host names are sent: letters, digits, dots and hyphens (punycode is ASCII too).
_HOST_NAME = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
# Results worth keeping in the cache. A failed lookup is not: the next run should try again.
_CACHEABLE = frozenset(get_args(ReputationValue)) - {"error"}


@dataclass(frozen=True)
class ReputationSettings:
    timeout_seconds: float = 10.0
    cache_seconds: int = 24 * 3600
    max_hash_lookups: int = 10
    max_domain_lookups: int = 10
    virustotal_max_lookups: int = 4
    virustotal_min_malicious: int = 5
    skip_domains: frozenset[str] = frozenset()

    @classmethod
    def from_config(cls, section: Mapping) -> "ReputationSettings":
        """Build the settings from the `reputation` section. Raises ValueError if invalid."""
        settings = cls(
            timeout_seconds=float(section.get("timeout_seconds", 10)),
            cache_seconds=int(float(section.get("cache_hours", 24)) * 3600),
            max_hash_lookups=int(section.get("max_hash_lookups", 10)),
            max_domain_lookups=int(section.get("max_domain_lookups", 10)),
            virustotal_max_lookups=int(section.get("virustotal_max_lookups", 4)),
            virustotal_min_malicious=int(section.get("virustotal_min_malicious", 5)),
            skip_domains=frozenset(normalize_host(d) for d in section.get("skip_domains") or []),
        )
        limits = (
            settings.max_hash_lookups,
            settings.max_domain_lookups,
            settings.virustotal_max_lookups,
            settings.cache_seconds,
        )
        # A timeout of 0 would make urllib wait forever on some systems; negative limits or a
        # threshold of 0 engines would make every file "malicious".
        if (
            settings.timeout_seconds <= 0
            or min(limits) < 0
            or settings.virustotal_min_malicious < 1
        ):
            raise ValueError("reputation: timeout must be > 0, limits >= 0, min_malicious >= 1")
        return settings


# --- HTTP ---------------------------------------------------------------------------------


class RequestFailed(Exception):
    """A lookup could not be done (network, TLS, timeout, an unexpected answer)."""


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes


# fetch(url, headers, form_data_or_None, timeout_seconds) -> HttpResponse.
# Tests pass a fake one, so no test ever touches the network.
Fetch = Callable[[str, Mapping[str, str], bytes | None, float], HttpResponse]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect.

    urllib would follow a redirect and send the same headers, the API key included, to the
    new address. An API never needs a redirect, so one is treated as a failed request.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _read_limited(response) -> bytes:
    """Read an http.client response (or an HTTPError, which is one too), at most the cap."""
    body = response.read(_MAX_RESPONSE_BYTES + 1)
    if len(body) > _MAX_RESPONSE_BYTES:
        raise RequestFailed("answer too large")
    return body


def http_fetch(
    url: str, headers: Mapping[str, str], data: bytes | None, timeout: float
) -> HttpResponse:
    """One HTTPS request with certificate checking, a timeout and no redirects.

    POST when `data` is given (form data), GET otherwise. An HTTP error status (404, 429...) is
    returned as a response, because it is an answer the caller has to interpret; only real
    failures (no connection, bad certificate, timeout) raise RequestFailed.
    """
    if not url.startswith("https://"):
        raise RequestFailed("only https is allowed")
    # An explicit context instead of urllib's module-wide default: create_default_context()
    # always checks the certificate chain (CERT_REQUIRED) and the host name, even if some other
    # code replaced the default. Without a valid certificate the key is never sent.
    context = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=context), _NoRedirect()
    )
    request = urllib.request.Request(  # noqa: S310 - https only, fixed API hosts (checked above)
        url,
        data=data,
        headers={"User-Agent": f"phishing-analyzer/{__version__}", **headers},
        method="POST" if data is not None else "GET",
    )
    try:
        # Without a timeout urllib waits forever (the socket default is "no timeout"). The
        # value limits the connection and each read, not the whole request.
        with opener.open(request, timeout=timeout) as response:
            return HttpResponse(status=response.status, body=_read_limited(response))
    except urllib.error.HTTPError as exc:
        try:
            body = _read_limited(exc)
        except (OSError, RequestFailed):
            body = b""
        return HttpResponse(status=exc.code, body=body)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        # TimeoutError and ssl.SSLCertVerificationError are both OSError subclasses. Only the
        # type is kept: the message is not needed and stays out of the output.
        raise RequestFailed(type(exc).__name__) from exc


def _json_object(response: HttpResponse) -> dict:
    """The answer as a JSON object; anything else is a failed lookup."""
    if response.status != 200:
        raise RequestFailed(f"HTTP {response.status}")
    try:
        payload = json.loads(response.body)
    except ValueError as exc:
        raise RequestFailed("answer is not JSON") from exc
    if not isinstance(payload, dict):
        raise RequestFailed("unexpected answer")
    return payload


def _as_int(value: object) -> int:
    """Numbers from an API, which may come as strings ("3") or be missing."""
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


def _detail(text: str | None) -> str | None:
    """Text from an outside service, made safe for every output format: one clean line, capped."""
    if not text:
        return None
    cleaned = clean_text(text)
    return cleaned[:_MAX_DETAIL_CHARS] or None


# --- Services -----------------------------------------------------------------------------

# Each service function returns (result, detail) or raises RequestFailed.
Answer = tuple[ReputationValue, str | None]


def _malwarebazaar(sha256: str, key: str, fetch: Fetch, timeout: float) -> Answer:
    data = urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode("ascii")
    payload = _json_object(fetch(MALWAREBAZAAR_URL, {"Auth-Key": key}, data, timeout))
    status = payload.get("query_status")
    if status == "hash_not_found":
        return "not_found", None
    if status != "ok":
        raise RequestFailed(f"query_status {clean_text(str(status))[:40]}")
    entries = payload.get("data")
    sample = entries[0] if isinstance(entries, list) and entries else {}
    sample = sample if isinstance(sample, dict) else {}
    # MalwareBazaar only lists files reported as malware, so a hit is a confirmed sample.
    signature = sample.get("signature") or "known sample"
    first_seen = sample.get("first_seen")
    detail = f"MalwareBazaar: {signature}" + (f", first seen {first_seen}" if first_seen else "")
    return "malicious", _detail(detail)


def _virustotal(sha256: str, key: str, fetch: Fetch, timeout: float, min_malicious: int) -> Answer:
    response = fetch(VIRUSTOTAL_FILE_URL + sha256, {"x-apikey": key}, None, timeout)
    if response.status == 404:  # NotFoundError: VirusTotal has never seen this file
        return "not_found", None
    if response.status == 401:  # WrongCredentialsError
        raise RequestFailed("HTTP 401, wrong API key")
    if response.status == 429:  # QuotaExceededError or TooManyRequestsError
        raise RequestFailed("HTTP 429, quota exceeded")
    payload = _json_object(response)
    data = payload.get("data")
    attributes = data.get("attributes") if isinstance(data, dict) else None
    stats = attributes.get("last_analysis_stats") if isinstance(attributes, dict) else None
    if not isinstance(stats, dict):
        raise RequestFailed("no last_analysis_stats in the answer")
    malicious = _as_int(stats.get("malicious"))
    engines = sum(_as_int(count) for count in stats.values())
    detail = f"VirusTotal: {malicious} of {engines} engines say malicious"
    if malicious >= min_malicious:
        return "malicious", detail
    if malicious > 0:
        return "suspicious", detail
    return "clean", detail


def _urlhaus(host: str, key: str, fetch: Fetch, timeout: float) -> Answer:
    data = urllib.parse.urlencode({"host": host}).encode("ascii")
    payload = _json_object(fetch(URLHAUS_HOST_URL, {"Auth-Key": key}, data, timeout))
    status = payload.get("query_status")
    if status == "no_results":
        return "not_found", None
    if status != "ok":
        raise RequestFailed(f"query_status {clean_text(str(status))[:40]}")
    urls = payload.get("urls")
    urls = urls if isinstance(urls, list) else []
    online = sum(1 for url in urls if isinstance(url, dict) and url.get("url_status") == "online")
    total = _as_int(payload.get("url_count")) or len(urls)
    detail = f"URLhaus: {total} malware URLs on this host, {online} still online"
    # Old, offline URLs only mean the host was abused once, maybe long ago.
    return ("listed" if online else "history"), detail


# --- Cache --------------------------------------------------------------------------------


def default_cache_file() -> Path:
    """Per-user cache file, outside the repository and outside the folder with the samples."""
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA")
        base = Path(local) if local else Path.home() / "AppData" / "Local"
        return base / "phishing-analyzer" / "reputation-cache.json"
    return Path.home() / ".cache" / "phishing-analyzer" / "reputation-cache.json"


class ReputationCache:
    """Results of earlier lookups, so the same hash or host is not sent again and again.

    This keeps the tool inside the free API limits (VirusTotal: 4 requests a minute) when the
    same mail is analyzed more than once. The file holds only hashes, host names and results.
    A missing or broken file is simply treated as empty.
    """

    def __init__(self, path: Path, max_age_seconds: int, now: Callable[[], float] = time.time):
        self.path = path
        self.max_age_seconds = max_age_seconds
        self._now = now
        self._changed = False
        self._entries = self._load()

    def _load(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}

    def _is_fresh(self, entry: object) -> bool:
        if not isinstance(entry, dict) or not isinstance(entry.get("time"), int | float):
            return False
        return 0 <= self._now() - entry["time"] < self.max_age_seconds

    def get(self, key: str) -> Answer | None:
        entry = self._entries.get(key)
        if not self._is_fresh(entry) or entry.get("result") not in _CACHEABLE:
            return None
        detail = entry.get("detail")
        return entry["result"], _detail(detail) if isinstance(detail, str) else None

    def put(self, key: str, answer: Answer) -> None:
        result, detail = answer
        if result in _CACHEABLE:
            self._entries[key] = {"time": self._now(), "result": result, "detail": detail}
            self._changed = True

    def save(self) -> None:
        """Write fresh entries only (newest first kept), atomically. Failures are only logged."""
        if not self._changed:
            return
        fresh = [(key, entry) for key, entry in self._entries.items() if self._is_fresh(entry)]
        fresh.sort(key=lambda item: item[1]["time"])
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_suffix(".tmp")
            temporary.write_text(json.dumps(dict(fresh[-_MAX_CACHE_ENTRIES:])), encoding="utf-8")
            os.replace(temporary, self.path)  # a crash never leaves half a file behind
        except OSError as exc:
            logger.warning("reputation cache not saved: %s", type(exc).__name__)


# --- Choosing what to look up ---------------------------------------------------------------


def _sendable_host(host: str) -> bool:
    """Public IPv4 addresses and plain host names only (no private IPs, no odd characters)."""
    if is_ip_address(host):
        address = ipaddress.ip_address(host.strip("[]"))
        return address.version == 4 and address.is_global
    return "." in host and _HOST_NAME.fullmatch(host) is not None


def candidate_hosts(
    sender_hosts: Iterable[str | None],
    urls: Sequence[UrlInfo],
    brands: Sequence[Brand],
    tracking_domains: frozenset[str],
    skip_domains: frozenset[str],
) -> list[str]:
    """Hosts worth sending to URLhaus, in order: sender first, then flagged links, then others.

    Skipped: brand domains (a real bank's host says nothing about this mail), click-tracking
    domains of mailing services and the shared hosts in skip_domains (Google Drive, GitHub...),
    which are in URLhaus only because someone once abused them.
    """
    flagged = [url.domain for url in urls if url.flags]
    others = [url.domain for url in urls if not url.flags]
    hosts: list[str] = []
    for raw in [*sender_hosts, *flagged, *others]:
        if not raw:
            continue
        host = normalize_host(raw)
        if host in hosts or not _sendable_host(host):
            continue
        organization = org_domain(host)
        if organization and (organization in skip_domains or organization in tracking_domains):
            continue
        if any(is_brand_domain(host, brand) for brand in brands):
            continue
        hosts.append(host)
    return hosts


# --- The analysis -------------------------------------------------------------------------


class _Session:
    """The lookups of one analysis: cache first, then at most the allowed number of requests.

    After the first failed request a service is not asked again in this run: when the network
    is down, ten lookups would otherwise wait ten timeouts.
    """

    def __init__(self, cache: ReputationCache, request_limits: dict[str, int]):
        self.cache = cache
        self.request_limits = request_limits
        self.requests: dict[str, int] = {}
        self.stopped: set[str] = set()
        self.lookups: list[ReputationLookup] = []
        self.errors: list[str] = []

    def lookup(
        self,
        service: ReputationService,
        kind: str,
        value: str,
        call: Callable[[], Answer],
    ) -> ReputationLookup | None:
        """Look one value up. None = not checked (limit reached or the service stopped)."""
        key = f"{service}:{kind}:{value}"
        shown = defang_host(value) if kind == "domain" else value
        cached = self.cache.get(key)
        if cached:
            lookup = ReputationLookup(
                service=service,
                kind=kind,
                value=shown,
                result=cached[0],
                detail=cached[1],
                cached=True,
            )
            self.lookups.append(lookup)
            return lookup
        used = self.requests.get(service, 0)
        limit = self.request_limits.get(service)  # None = no limit of its own
        if service in self.stopped or (limit is not None and used >= limit):
            return None
        self.requests[service] = used + 1
        try:
            answer = call()
        except RequestFailed as exc:
            self.stopped.add(service)
            self.errors.append(f"reputation: {service} lookup failed ({exc}); service skipped")
            lookup = ReputationLookup(service=service, kind=kind, value=shown, result="error")
        else:
            self.cache.put(key, answer)
            lookup = ReputationLookup(
                service=service, kind=kind, value=shown, result=answer[0], detail=answer[1]
            )
        self.lookups.append(lookup)
        return lookup


def _findings(
    lookups: Sequence[ReputationLookup],
    names: Mapping[str, str],
    link_hosts: frozenset[str] = frozenset(),
) -> list[Finding]:
    examples: dict[IndicatorId, list[str]] = {}
    # A listed host counts as "Spearphishing Link" (MITRE) only if a link in the mail points
    # to it. A hit on the sender's domain alone says nothing about links.
    from_link: dict[IndicatorId, bool] = {}
    shown_link_hosts = {defang_host(host) for host in link_hosts}
    confirmed = {
        item.value for item in lookups if item.kind == "hash" and item.result == "malicious"
    }
    for item in lookups:
        if item.kind == "hash":
            label = f"{names.get(item.value) or 'attachment'} (sha256 {item.value[:16]}...)"
            if item.result == "malicious":
                indicator = IndicatorId.REPUTATION_HASH_MALICIOUS
            elif item.result == "suspicious" and item.value not in confirmed:
                indicator = IndicatorId.REPUTATION_HASH_SUSPICIOUS
            else:
                continue
        else:
            label = item.value  # already defanged
            if item.result == "listed":
                indicator = IndicatorId.REPUTATION_DOMAIN_LISTED
            elif item.result == "history":
                indicator = IndicatorId.REPUTATION_DOMAIN_HISTORY
            else:
                continue
            from_link[indicator] = from_link.get(indicator, False) or (
                item.value in shown_link_hosts
            )
        examples.setdefault(indicator, []).append(f"{label}: {item.detail or item.result}")
    return [
        Finding(
            id=indicator,
            evidence=format_examples(texts),
            mitre_applies=from_link.get(indicator, True),  # hash indicators always apply
        )
        for indicator, texts in examples.items()
    ]


def analyze(
    attachments: Sequence[AttachmentInfo],
    hosts: Sequence[str],
    settings: ReputationSettings,
    environ: Mapping[str, str] = os.environ,
    fetch: Fetch | None = None,
    cache: ReputationCache | None = None,
    link_hosts: frozenset[str] = frozenset(),
) -> tuple[ReputationResult, list[Finding], list[str]]:
    """Look up attachment hashes and hosts. Returns the result, findings and error notes.

    link_hosts: the hosts that links in the mail point to (the rest of `hosts` is the sender).

    Only called with --reputation and never with --offline (pipeline.py decides). A missing
    API key skips that service with a note; a failed request never stops the analysis.
    """
    # Looked up at call time (not as default arguments), so the test fixture can replace them.
    fetch = fetch or http_fetch
    if cache is None:
        cache = ReputationCache(default_cache_file(), settings.cache_seconds)
    timeout = settings.timeout_seconds
    abusech_key = (environ.get(ABUSECH_KEY_VARIABLE) or "").strip()
    virustotal_key = (environ.get(VIRUSTOTAL_KEY_VARIABLE) or "").strip()
    session = _Session(cache, {"virustotal": settings.virustotal_max_lookups})
    if not abusech_key:
        session.errors.append(
            f"reputation: {ABUSECH_KEY_VARIABLE} is not set, MalwareBazaar and URLhaus skipped"
            " (see README: API keys)"
        )
    if not virustotal_key:
        session.errors.append(
            f"reputation: {VIRUSTOTAL_KEY_VARIABLE} is not set, VirusTotal skipped"
            " (see README: API keys)"
        )

    names: dict[str, str] = {}
    for attachment in attachments:
        if attachment.filename and attachment.sha256 not in names:
            names[attachment.sha256] = clean_text(attachment.filename)[:80]
    hashes = list(dict.fromkeys(a.sha256 for a in attachments if _SHA256.fullmatch(a.sha256)))
    not_checked = max(0, len(hashes) - settings.max_hash_lookups)
    not_checked += max(0, len(hosts) - settings.max_domain_lookups)

    try:
        for sha256 in hashes[: settings.max_hash_lookups]:
            bazaar = None
            if abusech_key:
                bazaar = session.lookup(
                    "malwarebazaar",
                    "hash",
                    sha256,
                    partial(_malwarebazaar, sha256, abusech_key, fetch, timeout),
                )
                if bazaar is None:
                    not_checked += 1
            # Already confirmed: keep the small VirusTotal quota for the files still unknown.
            if virustotal_key and not (bazaar and bazaar.result == "malicious"):
                checked = session.lookup(
                    "virustotal",
                    "hash",
                    sha256,
                    partial(
                        _virustotal,
                        sha256,
                        virustotal_key,
                        fetch,
                        timeout,
                        settings.virustotal_min_malicious,
                    ),
                )
                if checked is None:
                    not_checked += 1
        if abusech_key:
            for host in hosts[: settings.max_domain_lookups]:
                checked = session.lookup(
                    "urlhaus", "domain", host, partial(_urlhaus, host, abusech_key, fetch, timeout)
                )
                if checked is None:
                    not_checked += 1
    finally:
        cache.save()

    result = ReputationResult(enabled=True, lookups=session.lookups, not_checked=not_checked)
    return result, _findings(session.lookups, names, link_hosts), session.errors
