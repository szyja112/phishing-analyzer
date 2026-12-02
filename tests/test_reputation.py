"""Tests for the optional threat-intel lookups. No test touches the network.

The HTTP call is a fake (FakeFetch) that records every request, so the tests can also prove
WHAT would be sent: only hashes and bare host names, only to the three fixed API addresses.
"""

import json
import ssl
import urllib.parse
import urllib.request

import pytest

from phishing_analyzer.analyzers import reputation
from phishing_analyzer.analyzers.reputation import (
    MALWAREBAZAAR_URL,
    URLHAUS_HOST_URL,
    VIRUSTOTAL_FILE_URL,
    HttpResponse,
    ReputationCache,
    ReputationSettings,
    RequestFailed,
    candidate_hosts,
)
from phishing_analyzer.models import AttachmentInfo, IndicatorId, UrlInfo
from phishing_analyzer.pipeline import AnalyzeOptions, analyze
from phishing_analyzer.report.json_report import to_jsonl_event
from phishing_analyzer.report.text import render_text

# Taken at import time, before the autouse fixture in conftest.py replaces the module
# attribute with a function that refuses to run. Only used with a patched build_opener.
REAL_HTTP_FETCH = reputation.http_fetch

HASH_A = "a" * 64
HASH_B = "b" * 64
KEYS = {"ABUSECH_AUTH_KEY": "test-abusech", "VIRUSTOTAL_API_KEY": "test-virustotal"}


def _json(status: int, payload: object) -> HttpResponse:
    return HttpResponse(status=status, body=json.dumps(payload).encode())


def bazaar_found(signature: str = "AgentTesla") -> HttpResponse:
    return _json(200, {"query_status": "ok", "data": [{"signature": signature}]})


BAZAAR_NOT_FOUND = _json(200, {"query_status": "hash_not_found"})
URLHAUS_NO_RESULTS = _json(200, {"query_status": "no_results"})
VT_NOT_FOUND = _json(404, {"error": {"code": "NotFoundError"}})
VT_QUOTA = _json(429, {"error": {"code": "QuotaExceededError"}})


def vt_stats(malicious: int, undetected: int = 60) -> HttpResponse:
    stats = {"malicious": malicious, "suspicious": 0, "undetected": undetected, "harmless": 0}
    return _json(200, {"data": {"attributes": {"last_analysis_stats": stats}}})


def urlhaus(statuses: list[str]) -> HttpResponse:
    urls = [{"url_status": status} for status in statuses]
    return _json(200, {"query_status": "ok", "url_count": str(len(urls)), "urls": urls})


class FakeFetch:
    """Answers by API address; records (url, headers, form fields) of every request."""

    def __init__(
        self, bazaar=BAZAAR_NOT_FOUND, virustotal=VT_NOT_FOUND, urlhaus_=URLHAUS_NO_RESULTS
    ):
        self.answers = {"bazaar": bazaar, "virustotal": virustotal, "urlhaus": urlhaus_}
        self.calls: list[tuple[str, dict, dict | None, float]] = []

    def __call__(self, url, headers, data, timeout):
        form = dict(urllib.parse.parse_qsl(data.decode())) if data else None
        self.calls.append((url, dict(headers), form, timeout))
        if url == MALWAREBAZAAR_URL:
            answer = self.answers["bazaar"]
        elif url == URLHAUS_HOST_URL:
            answer = self.answers["urlhaus"]
        elif url.startswith(VIRUSTOTAL_FILE_URL):
            answer = self.answers["virustotal"]
        else:
            raise AssertionError(f"request to an unexpected address: {url}")
        if isinstance(answer, Exception):
            raise answer
        return answer

    def urls(self) -> list[str]:
        return [call[0] for call in self.calls]


@pytest.fixture
def settings(rules) -> ReputationSettings:
    return ReputationSettings.from_config(rules["reputation"])


@pytest.fixture
def cache(tmp_path) -> ReputationCache:
    return ReputationCache(tmp_path / "cache.json", max_age_seconds=3600)


def attachment(sha256: str, name: str = "invoice.exe") -> AttachmentInfo:
    return AttachmentInfo(
        filename=name, content_type="application/octet-stream", sha256=sha256, size_bytes=1
    )


def run(settings, cache, fetch, attachments=(), hosts=(), environ=None):
    return reputation.analyze(
        list(attachments),
        list(hosts),
        settings,
        environ=KEYS if environ is None else environ,
        fetch=fetch,
        cache=cache,
    )


def analyze_stub(reputation_result):
    """A minimal finished result with the given reputation section (for renderer tests)."""
    from phishing_analyzer.models import AnalysisResult, InputInfo

    return AnalysisResult(
        input=InputInfo(file="mail.eml", sha256="0" * 64, size_bytes=1),
        reputation=reputation_result,
        score=0,
        verdict="clean",
    )


def ids(findings) -> set[IndicatorId]:
    return {finding.id for finding in findings}


# --- Settings -----------------------------------------------------------------------------


def test_shipped_settings(settings):
    assert settings.virustotal_max_lookups == 4
    assert settings.virustotal_min_malicious == 5
    assert settings.cache_seconds == 24 * 3600
    assert "google.com" in settings.skip_domains


@pytest.mark.parametrize(
    "bad",
    [{"timeout_seconds": 0}, {"max_hash_lookups": -1}, {"virustotal_min_malicious": 0}],
)
def test_invalid_settings_are_rejected(bad):
    with pytest.raises(ValueError):
        ReputationSettings.from_config(bad)


def test_hash_malicious_is_a_hard_override(rules):
    assert rules["hard_override"] == ["REPUTATION_HASH_MALICIOUS"]


# --- Hash lookups -------------------------------------------------------------------------


def test_malwarebazaar_hit_is_malicious_and_virustotal_is_not_asked(settings, cache):
    fetch = FakeFetch(bazaar=bazaar_found())
    result, findings, errors = run(settings, cache, fetch, [attachment(HASH_A)])
    assert ids(findings) == {IndicatorId.REPUTATION_HASH_MALICIOUS}
    assert "AgentTesla" in findings[0].evidence and "invoice.exe" in findings[0].evidence
    # Confirmed already, so the small VirusTotal quota is kept for unknown files.
    assert fetch.urls() == [MALWAREBAZAAR_URL]
    assert errors == []
    assert result.enabled and result.lookups[0].result == "malicious"


@pytest.mark.parametrize(
    ("malicious", "expected", "indicator"),
    [
        (12, "malicious", IndicatorId.REPUTATION_HASH_MALICIOUS),
        (5, "malicious", IndicatorId.REPUTATION_HASH_MALICIOUS),
        (4, "suspicious", IndicatorId.REPUTATION_HASH_SUSPICIOUS),
        (1, "suspicious", IndicatorId.REPUTATION_HASH_SUSPICIOUS),
        (0, "clean", None),
    ],
)
def test_virustotal_engine_threshold(settings, cache, malicious, expected, indicator):
    fetch = FakeFetch(virustotal=vt_stats(malicious))
    result, findings, _ = run(settings, cache, fetch, [attachment(HASH_A)])
    assert result.lookups[-1].service == "virustotal"
    assert result.lookups[-1].result == expected
    assert ids(findings) == ({indicator} if indicator else set())


def test_unknown_hash_everywhere_gives_no_finding(settings, cache):
    result, findings, errors = run(settings, cache, FakeFetch(), [attachment(HASH_A)])
    assert [lookup.result for lookup in result.lookups] == ["not_found", "not_found"]
    assert findings == [] and errors == []


def test_virustotal_request_uses_the_hash_in_the_path_and_the_key_header(settings, cache):
    fetch = FakeFetch()
    run(settings, cache, fetch, [attachment(HASH_A)])
    url, headers, form, timeout = fetch.calls[1]
    assert url == VIRUSTOTAL_FILE_URL + HASH_A
    assert headers == {"x-apikey": "test-virustotal"}
    assert form is None  # GET
    assert timeout == settings.timeout_seconds


def test_virustotal_limit_per_run(settings, cache):
    hashes = [str(i) * 64 for i in range(1, 7)]  # 6 different hashes
    fetch = FakeFetch()
    result, _, _ = run(settings, cache, fetch, [attachment(h) for h in hashes])
    vt_calls = [url for url in fetch.urls() if url.startswith(VIRUSTOTAL_FILE_URL)]
    assert len(vt_calls) == 4
    assert result.not_checked == 2


def test_virustotal_quota_stops_the_service_for_the_run(settings, cache):
    fetch = FakeFetch(virustotal=VT_QUOTA)
    result, findings, errors = run(settings, cache, fetch, [attachment(HASH_A), attachment(HASH_B)])
    vt = [lookup for lookup in result.lookups if lookup.service == "virustotal"]
    assert [lookup.result for lookup in vt] == ["error"]
    assert result.not_checked == 1
    assert any("virustotal" in error and "429" in error for error in errors)
    assert findings == []


def test_network_failure_is_an_error_entry_not_a_crash(settings, cache):
    fetch = FakeFetch(bazaar=RequestFailed("TimeoutError"))
    result, _, errors = run(settings, cache, fetch, [attachment(HASH_A), attachment(HASH_B)])
    bazaar = [lookup for lookup in result.lookups if lookup.service == "malwarebazaar"]
    assert [lookup.result for lookup in bazaar] == ["error"]  # asked once, then skipped
    assert any("malwarebazaar lookup failed (TimeoutError)" in error for error in errors)


def test_wrong_answer_format_is_an_error(settings, cache):
    fetch = FakeFetch(virustotal=HttpResponse(200, b"<html>not json</html>"))
    result, _, errors = run(settings, cache, fetch, [attachment(HASH_A)])
    assert result.lookups[-1].result == "error"
    assert errors


def test_missing_keys_skip_the_services_with_a_note(settings, cache):
    fetch = FakeFetch()
    result, findings, errors = run(
        settings, cache, fetch, [attachment(HASH_A)], ["evil.test"], environ={}
    )
    assert fetch.calls == []
    assert result.enabled and result.lookups == []
    assert len(errors) == 2
    assert any("ABUSECH_AUTH_KEY" in error for error in errors)
    assert any("VIRUSTOTAL_API_KEY" in error for error in errors)


def test_hostile_text_from_the_api_is_cleaned(settings, cache):
    fetch = FakeFetch(bazaar=bazaar_found("Evil\x1b[2J\nFamily"))
    result, findings, _ = run(settings, cache, fetch, [attachment(HASH_A)])
    assert "\x1b" not in result.lookups[0].detail and "\n" not in result.lookups[0].detail
    assert "\x1b" not in findings[0].evidence


# --- Host lookups -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("statuses", "expected", "indicator"),
    [
        (["online", "offline"], "listed", IndicatorId.REPUTATION_DOMAIN_LISTED),
        (["offline", "offline"], "history", IndicatorId.REPUTATION_DOMAIN_HISTORY),
    ],
)
def test_urlhaus_online_vs_offline(settings, cache, statuses, expected, indicator):
    fetch = FakeFetch(urlhaus_=urlhaus(statuses))
    result, findings, _ = run(settings, cache, fetch, hosts=["bad.evil.test"])
    assert result.lookups[0].result == expected
    assert result.lookups[0].value == "bad[.]evil[.]test"  # stored defanged
    assert ids(findings) == {indicator}
    assert "bad[.]evil[.]test" in findings[0].evidence


def test_sender_only_hit_is_not_called_a_spearphishing_link(settings, cache):
    fetch = FakeFetch(urlhaus_=urlhaus(["online"]))
    _, findings, _ = reputation.analyze(
        [],
        ["sender.evil.test"],
        settings,
        environ=KEYS,
        fetch=fetch,
        cache=cache,
        link_hosts=frozenset(),
    )
    assert [f.mitre_applies for f in findings] == [False]


def test_link_host_hit_keeps_its_technique(settings, cache):
    fetch = FakeFetch(urlhaus_=urlhaus(["online"]))
    _, findings, _ = reputation.analyze(
        [],
        ["sender.evil.test", "link.evil.test"],
        settings,
        environ=KEYS,
        fetch=fetch,
        cache=cache,
        link_hosts=frozenset({"link.evil.test"}),
    )
    assert [f.mitre_applies for f in findings] == [True]


def test_sender_only_hit_end_to_end_gives_no_link_technique(fixture_path, online_without_network):
    online_without_network(FakeFetch(urlhaus_=urlhaus(["online"])))
    # dangerous_attachment.eml has no links: only the sender's domain is looked up.
    result = analyze(
        fixture_path("dangerous_attachment.eml"), AnalyzeOptions(reputation=True, ai_mode="off")
    )
    listed = next(i for i in result.indicators if i.id == IndicatorId.REPUTATION_DOMAIN_LISTED)
    assert listed.mitre == []
    assert "T1566.002" not in [t.id for t in result.mitre_techniques]
    assert "Reputation (" in render_text(result)


def test_report_says_one_lookup(settings, cache):
    from phishing_analyzer.models import ReputationLookup, ReputationResult

    result = analyze_stub(
        ReputationResult(
            enabled=True,
            lookups=[
                ReputationLookup(
                    service="urlhaus", kind="domain", value="a[.]test", result="not_found"
                )
            ],
        )
    )
    assert "Reputation (1 lookup)" in render_text(result)


def test_only_the_bare_host_is_sent_to_urlhaus(settings, cache):
    fetch = FakeFetch()
    run(settings, cache, fetch, hosts=["bad.evil.test"])
    url, headers, form, _ = fetch.calls[0]
    assert url == URLHAUS_HOST_URL
    assert headers == {"Auth-Key": "test-abusech"}
    assert form == {"host": "bad.evil.test"}


def test_domain_limit_per_run(settings, cache):
    hosts = [f"h{i}.evil.test" for i in range(settings.max_domain_lookups + 3)]
    fetch = FakeFetch()
    result, _, _ = run(settings, cache, fetch, hosts=hosts)
    assert len(fetch.calls) == settings.max_domain_lookups
    assert result.not_checked == 3


def test_domains_are_never_sent_to_virustotal(settings, cache):
    fetch = FakeFetch()
    run(settings, cache, fetch, hosts=["bad.evil.test", "other.evil.test"])
    assert all(url == URLHAUS_HOST_URL for url in fetch.urls())


def _url(host: str, flagged: bool = False) -> UrlInfo:
    flags = [IndicatorId.URL_NO_TLS] if flagged else []
    return UrlInfo(url=f"https://{host}/x", url_defanged="-", domain=host, flags=flags)


def test_candidate_hosts_order_and_skips(brands, settings):
    urls = [
        _url("plain.example.test"),
        _url("flagged.evil.test", flagged=True),
        _url("drive.google.com"),  # shared host: skip list
        _url("www.pkobp.pl"),  # brand domain
        _url("x.list-manage.com"),  # click tracking
        _url("10.0.0.1"),  # private IP: pointless and internal
        _url("203.0.113.9"),  # documentation range, not global either
        _url("flagged.evil.test", flagged=True),  # duplicate
    ]
    hosts = candidate_hosts(
        ["sender.evil.test", None],
        urls,
        brands,
        frozenset({"list-manage.com"}),
        settings.skip_domains,
    )
    assert hosts == ["sender.evil.test", "flagged.evil.test", "plain.example.test"]


def test_candidate_hosts_keep_public_ipv4(brands, settings):
    hosts = candidate_hosts([], [_url("8.8.8.8")], brands, frozenset(), settings.skip_domains)
    assert hosts == ["8.8.8.8"]


# --- Cache --------------------------------------------------------------------------------


def test_second_run_uses_the_cache(settings, tmp_path):
    path = tmp_path / "cache.json"
    first = FakeFetch(bazaar=bazaar_found())
    run(settings, ReputationCache(path, 3600), first, [attachment(HASH_A)], ["bad.evil.test"])
    assert path.is_file()

    second = FakeFetch()
    result, findings, _ = run(
        settings, ReputationCache(path, 3600), second, [attachment(HASH_A)], ["bad.evil.test"]
    )
    assert second.calls == []
    assert all(lookup.cached for lookup in result.lookups)
    assert ids(findings) == {IndicatorId.REPUTATION_HASH_MALICIOUS}


def test_expired_entries_are_not_used(settings, tmp_path):
    path = tmp_path / "cache.json"
    clock = [1000.0]
    run(
        settings, ReputationCache(path, 60, now=lambda: clock[0]), FakeFetch(), [attachment(HASH_A)]
    )
    clock[0] += 61
    fetch = FakeFetch()
    run(settings, ReputationCache(path, 60, now=lambda: clock[0]), fetch, [attachment(HASH_A)])
    assert len(fetch.calls) == 2


def test_errors_are_not_cached(settings, tmp_path):
    path = tmp_path / "cache.json"
    run(settings, ReputationCache(path, 3600), FakeFetch(virustotal=VT_QUOTA), [attachment(HASH_A)])
    fetch = FakeFetch()
    run(settings, ReputationCache(path, 3600), fetch, [attachment(HASH_A)])
    assert VIRUSTOTAL_FILE_URL + HASH_A in fetch.urls()


@pytest.mark.parametrize("content", ["{broken", "[1, 2]", '{"x": {"time": "soon"}}'])
def test_broken_cache_file_is_ignored(settings, tmp_path, content):
    path = tmp_path / "cache.json"
    path.write_text(content, encoding="utf-8")
    fetch = FakeFetch()
    run(settings, ReputationCache(path, 3600), fetch, [attachment(HASH_A)])
    assert len(fetch.calls) == 2
    assert isinstance(json.loads(path.read_text(encoding="utf-8")), dict)  # rewritten


# --- HTTP layer (no network: build_opener is replaced) ----------------------------------------


class _FakeResponse:
    status = 200

    def __init__(self, body: bytes):
        self.body = body

    def read(self, limit: int) -> bytes:
        return self.body[:limit]

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _capture_opener(monkeypatch, body=b"{}"):
    seen = {}

    class FakeOpener:
        def open(self, request, timeout):
            seen["request"], seen["timeout"] = request, timeout
            return _FakeResponse(body)

    def fake_build_opener(*handlers):
        seen["handlers"] = handlers
        return FakeOpener()

    monkeypatch.setattr(urllib.request, "build_opener", fake_build_opener)
    return seen


def test_http_fetch_verifies_tls_and_sets_a_timeout(monkeypatch):
    seen = _capture_opener(monkeypatch)
    response = REAL_HTTP_FETCH(URLHAUS_HOST_URL, {"Auth-Key": "k"}, b"host=x.test", 7.5)
    assert response.status == 200
    https = [h for h in seen["handlers"] if isinstance(h, urllib.request.HTTPSHandler)]
    context = https[0]._context
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert seen["timeout"] == 7.5
    assert seen["request"].get_method() == "POST"


def test_http_fetch_refuses_redirects(monkeypatch):
    seen = _capture_opener(monkeypatch)
    REAL_HTTP_FETCH(VIRUSTOTAL_FILE_URL + HASH_A, {}, None, 5)
    redirect = [h for h in seen["handlers"] if isinstance(h, urllib.request.HTTPRedirectHandler)]
    assert redirect
    assert redirect[0].redirect_request(None, None, 302, "Found", {}, "https://other.test/") is None


def test_http_fetch_only_https():
    with pytest.raises(RequestFailed):
        REAL_HTTP_FETCH("http://mb-api.abuse.ch/api/v1/", {}, None, 5)


def test_http_fetch_caps_the_answer_size(monkeypatch):
    _capture_opener(monkeypatch, body=b"x" * (reputation._MAX_RESPONSE_BYTES + 10))
    with pytest.raises(RequestFailed):
        REAL_HTTP_FETCH(URLHAUS_HOST_URL, {}, b"host=x.test", 5)


# --- Pipeline -------------------------------------------------------------------------------


def test_off_by_default(fixture_path):
    result = analyze(fixture_path("dangerous_attachment.eml"), AnalyzeOptions(offline=True))
    assert result.reputation.enabled is False
    assert not any("reputation" in error for error in result.errors)


def test_offline_wins_over_reputation(fixture_path):
    # The autouse fixture makes any real request fail the test, so this also proves none is sent.
    result = analyze(
        fixture_path("dangerous_attachment.eml"), AnalyzeOptions(offline=True, reputation=True)
    )
    assert result.reputation.enabled is False
    assert "reputation: skipped because of --offline" in result.errors


@pytest.fixture
def online_without_network(monkeypatch):
    """A run without --offline (reputation needs that) where DNS and SPF still never leave
    the machine: the resolver behaves as offline, SPF answers temperror, HTTP is faked."""
    from phishing_analyzer import dns_resolver, pipeline

    monkeypatch.setattr(
        pipeline, "DnsResolver", lambda timeout, offline: dns_resolver.DnsResolver(timeout, True)
    )
    monkeypatch.setattr(dns_resolver, "spf_check", lambda *args, **kwargs: "temperror")
    for name, value in KEYS.items():
        monkeypatch.setenv(name, value)

    def install(fetch: FakeFetch) -> FakeFetch:
        monkeypatch.setattr(reputation, "http_fetch", fetch)
        return fetch

    return install


def test_confirmed_hash_forces_phishing_end_to_end(fixture_path, online_without_network):
    path = fixture_path("dangerous_attachment.eml")
    baseline = analyze(path, AnalyzeOptions(offline=True))
    fetch = online_without_network(FakeFetch(bazaar=bazaar_found()))
    result = analyze(path, AnalyzeOptions(reputation=True, ai_mode="off"))

    assert result.reputation.enabled
    assert IndicatorId.REPUTATION_HASH_MALICIOUS in {i.id for i in result.indicators}
    assert result.verdict == "phishing"  # hard override
    assert result.score >= baseline.score
    allowed = {MALWAREBAZAAR_URL, URLHAUS_HOST_URL} | {
        VIRUSTOTAL_FILE_URL + a.sha256 for a in result.attachments
    }
    assert {call[0] for call in fetch.calls} <= allowed  # only the fixed API addresses

    event = to_jsonl_event(result)
    assert event.reputation_used is True
    assert event.reputation_hits >= 1
    assert event.malware_attachment is True  # the flat field the Wazuh rule matches on
    assert "T1566.001" in event.mitre_techniques
    report = render_text(result)
    assert "Reputation (" in report and "malwarebazaar hash" in report


def test_nothing_from_the_body_is_sent(fixture_path, online_without_network):
    fetch = online_without_network(FakeFetch())
    analyze(fixture_path("parcel_fee_pl.eml"), AnalyzeOptions(reputation=True, ai_mode="off"))
    assert fetch.calls  # the parcel scam has link hosts to look up
    for url, _, form, _ in fetch.calls:
        assert url == URLHAUS_HOST_URL
        assert set(form) == {"host"}
        assert "/" not in form["host"] and "?" not in form["host"]  # a host, never a URL
