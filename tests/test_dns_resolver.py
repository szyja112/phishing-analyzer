import dns.exception
import dns.resolver
import pytest

from fake_dns import FakeResolver
from phishing_analyzer import dns_resolver
from phishing_analyzer.dns_resolver import DnsResolver, DnsTempError, dkim_dnsfunc, spf_check


class _Rdata:
    def __init__(self, *strings: bytes) -> None:
        self.strings = strings


def _patch_resolver(monkeypatch, behavior):
    """Replace dnspython's Resolver with one whose resolve() runs `behavior`."""

    class _Resolver:
        def resolve(self, name, rdtype, lifetime):
            return behavior(name, rdtype, lifetime)

    monkeypatch.setattr(dns_resolver.dns.resolver, "Resolver", _Resolver)


def test_offline_raises_without_creating_a_resolver(monkeypatch):
    def _forbidden():
        raise AssertionError("Resolver must not be created with --offline")

    monkeypatch.setattr(dns_resolver.dns.resolver, "Resolver", _forbidden)
    with pytest.raises(DnsTempError):
        DnsResolver(timeout=1, offline=True).txt("_dmarc.example.com")


def test_txt_joins_split_strings(monkeypatch):
    seen = {}

    def behavior(name, rdtype, lifetime):
        seen.update(name=name, rdtype=rdtype, lifetime=lifetime)
        return [_Rdata(b"v=DMARC1; ", b"p=reject")]

    _patch_resolver(monkeypatch, behavior)
    assert DnsResolver(timeout=2).txt("_dmarc.example.com") == ["v=DMARC1; p=reject"]
    assert seen == {"name": "_dmarc.example.com", "rdtype": "TXT", "lifetime": 2}


@pytest.mark.parametrize("error", [dns.resolver.NXDOMAIN, dns.resolver.NoAnswer])
def test_no_record_is_an_empty_list_not_an_error(monkeypatch, error):
    def behavior(name, rdtype, lifetime):
        raise error()

    _patch_resolver(monkeypatch, behavior)
    assert DnsResolver(timeout=1).txt("_dmarc.example.com") == []


@pytest.mark.parametrize(
    "error",
    [dns.exception.Timeout, dns.resolver.NoNameservers, dns.resolver.NoResolverConfiguration],
)
def test_dns_problems_become_temp_errors(monkeypatch, error):
    def behavior(name, rdtype, lifetime):
        raise error()

    _patch_resolver(monkeypatch, behavior)
    with pytest.raises(DnsTempError):
        DnsResolver(timeout=1).txt("_dmarc.example.com")


def test_dkim_dnsfunc_adapts_names_and_values():
    fake = FakeResolver({"sel._domainkey.example.com": ["v=DKIM1; p=abc"]})
    lookup = dkim_dnsfunc(fake)
    assert lookup(b"sel._domainkey.example.com.", timeout=5) == b"v=DKIM1; p=abc"
    assert lookup(b"other._domainkey.example.com.") is None
    assert fake.queries == ["sel._domainkey.example.com", "other._domainkey.example.com"]


def test_dkim_dnsfunc_lets_temp_errors_through():
    lookup = dkim_dnsfunc(FakeResolver(failing={"*"}))
    with pytest.raises(DnsTempError):
        lookup(b"sel._domainkey.example.com.")


# --- spf_check: pyspf itself is mocked, so no DNS query is ever sent ----------------------


def _mock_check2(monkeypatch, outcome):
    calls = []

    def fake_check2(**kwargs):
        calls.append(kwargs)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome, "explanation"

    monkeypatch.setattr(dns_resolver.spf, "check2", fake_check2)
    return calls


@pytest.mark.parametrize("result", sorted(dns_resolver.SPF_RESULTS))
def test_spf_check_returns_known_results(monkeypatch, result):
    _mock_check2(monkeypatch, result)
    assert spf_check("198.51.100.7", "a@example.com", "mail.example.com", timeout=7) == result


def test_spf_check_passes_the_time_budget_to_pyspf(monkeypatch):
    calls = _mock_check2(monkeypatch, "pass")
    spf_check("198.51.100.7", "a@example.com", "mail.example.com", timeout=7)
    assert calls == [
        {
            "i": "198.51.100.7",
            "s": "a@example.com",
            "h": "mail.example.com",
            "timeout": 7,
            "querytime": 7,
        }
    ]


def test_spf_check_maps_unknown_result_to_permerror(monkeypatch):
    _mock_check2(monkeypatch, "ambiguous")
    assert spf_check("198.51.100.7", "a@example.com", "h", timeout=1) == "permerror"


@pytest.mark.parametrize("exc", [ValueError("bad ip"), RuntimeError("boom"), OSError()])
def test_spf_check_maps_exceptions_to_temperror(monkeypatch, exc):
    _mock_check2(monkeypatch, exc)
    assert spf_check("not-an-ip", "a@example.com", "h", timeout=1) == "temperror"
