import re

import pytest

from fake_dns import FakeResolver
from phishing_analyzer import dns_resolver
from phishing_analyzer.analyzers import auth
from phishing_analyzer.analyzers.auth import AuthSettings
from phishing_analyzer.models import IndicatorId
from phishing_analyzer.parser import parse_bytes, parse_file

LIMIT = 25 * 1024 * 1024
SETTINGS = AuthSettings()
# A public address is needed for the "computed SPF" path, because private and documentation
# ranges are skipped. It is never contacted: spf_check is mocked in every test that reaches it.
PUBLIC_IP = "8.8.8.8"
RECEIVED_PUBLIC = (
    f"Received: from mail.example.com (mail.example.com [{PUBLIC_IP}]) by mx.example.org "
    "with ESMTP id x1; Thu, 26 Nov 2026 09:00:00 +0000"
)


def _mail(*headers: str, sender: str = "news@example.com", body: str = "Hello body") -> bytes:
    lines = [
        *headers,
        f"From: Sender <{sender}>",
        "To: reader@example.org",
        "Subject: test",
        "Date: Thu, 26 Nov 2026 09:00:00 +0000",
    ]
    return ("\r\n".join(lines) + "\r\n\r\n" + body + "\r\n").encode("utf-8")


def _run(raw: bytes, resolver=None, offline=False, settings=SETTINGS):
    email = parse_bytes(raw, file_name="test.eml")
    return auth.analyze(email, resolver or FakeResolver(), settings, offline)


def _ids(findings) -> set[IndicatorId]:
    return {finding.id for finding in findings}


@pytest.fixture
def spf_calls(monkeypatch):
    """Mock spf_check (the only door to pyspf). Set .result to choose the answer."""

    class _Mock:
        result: object = "pass"
        calls: list = []

        def __call__(self, ip, mail_from, helo, timeout):
            self.calls.append((ip, mail_from, helo, timeout))
            if isinstance(self.result, Exception):
                raise self.result
            return self.result

    mock = _Mock()
    mock.calls = []
    monkeypatch.setattr(dns_resolver, "spf_check", mock)
    return mock


# --- results taken from the Authentication-Results header --------------------------------


def test_clean_newsletter_uses_header_results(fixture_path, spf_calls):
    email = parse_file(fixture_path("clean_newsletter.eml"), LIMIT)
    resolver = FakeResolver({"_dmarc.example.com": ["v=DMARC1; p=reject"]})
    result, findings = auth.analyze(email, resolver, SETTINGS, offline=False)

    assert result.spf.model_dump() == {
        "result": "pass",
        "domain": "mail.example.com",
        "source": "header",
        "confidence": "high",
    }
    assert result.dkim.result == "pass"
    assert result.dkim.aligned is True
    assert result.dkim.source == "header"
    assert result.dmarc.result == "pass"
    assert result.dmarc.policy == "reject"
    assert result.dmarc.confidence == "high"
    assert _ids(findings) == {IndicatorId.AUTH_ALL_PASS}
    # The Received header uses a documentation (non-public) IP, so SPF was not computed.
    assert spf_calls.calls == []


def test_spoofed_mail_header_failures(fixture_path, spf_calls):
    email = parse_file(fixture_path("spoofed_auth_fail.eml"), LIMIT)
    resolver = FakeResolver({"_dmarc.pko-bp-alerts.test": ["v=DMARC1; p=none"]})
    result, findings = auth.analyze(email, resolver, SETTINGS, offline=False)

    assert (result.spf.result, result.dkim.result, result.dmarc.result) == ("fail",) * 3
    assert result.dkim.aligned is True  # d= is the From domain, the signature just fails
    assert _ids(findings) == {
        IndicatorId.SPF_FAIL,
        IndicatorId.DKIM_FAIL,
        IndicatorId.DMARC_FAIL,
    }


def test_only_the_topmost_authentication_results_is_trusted():
    raw = _mail(
        "Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=example.com",
        # Written by the sender further down the path: must be ignored.
        "Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=example.com",
    )
    result, _ = _run(raw)
    assert result.spf.result == "fail"


def test_trusted_authserv_ids_select_the_header():
    raw = _mail(
        "Authentication-Results: attacker.test; spf=pass smtp.mailfrom=example.com",
        "Authentication-Results: mx.example.org; spf=softfail smtp.mailfrom=example.com",
    )
    settings = AuthSettings(trusted_authserv_ids=("mx.example.org",))
    result, findings = _run(raw, settings=settings)
    assert result.spf.result == "softfail"
    assert IndicatorId.SPF_SOFTFAIL in _ids(findings)


def test_untrusted_headers_only_means_no_header_result():
    raw = _mail("Authentication-Results: attacker.test; spf=pass smtp.mailfrom=example.com")
    settings = AuthSettings(trusted_authserv_ids=("mx.example.org",))
    result, _ = _run(raw, settings=settings)
    assert result.spf.source != "header"


def test_comments_in_authentication_results_are_ignored():
    raw = _mail(
        "Authentication-Results: mx.example.org (Postfix 3.8); "
        "spf=pass (sender is authorized; spf=fail is just text) smtp.mailfrom=example.com"
    )
    result, _ = _run(raw)
    assert result.spf.result == "pass"


def test_received_spf_is_used_when_authentication_results_has_no_spf():
    raw = _mail(
        "Received-SPF: softfail (domain does not designate the sender) "
        "client-ip=198.51.100.7; envelope-from=bounce@example.com"
    )
    result, _ = _run(raw)
    assert (result.spf.result, result.spf.domain, result.spf.source) == (
        "softfail",
        "example.com",
        "header",
    )


def test_unknown_header_value_is_ignored_not_guessed():
    raw = _mail("Authentication-Results: mx.example.org; spf=weird smtp.mailfrom=example.com")
    result, _ = _run(raw)
    assert result.spf.source != "header"


# --- SPF computed with the mocked spf_check -----------------------------------------------


@pytest.mark.parametrize(
    ("spf_answer", "expected_result", "expected_ids"),
    [
        ("pass", "pass", set()),
        ("fail", "fail", {IndicatorId.SPF_FAIL}),
        ("softfail", "softfail", {IndicatorId.SPF_SOFTFAIL}),
        ("temperror", "temperror", set()),
        (RuntimeError("pyspf exploded"), "temperror", set()),  # never a crash
    ],
)
def test_computed_spf_for_each_result(spf_calls, spf_answer, expected_result, expected_ids):
    spf_calls.result = spf_answer
    raw = _mail(RECEIVED_PUBLIC, "Return-Path: <bounce@example.com>")
    result, findings = _run(raw)

    assert result.spf.result == expected_result
    assert result.spf.source == "computed"
    assert result.spf.confidence == "low"  # IP guessed from a Received header
    assert result.spf.domain == "example.com"
    assert spf_calls.calls == [
        (PUBLIC_IP, "bounce@example.com", "mail.example.com", SETTINGS.spf_timeout_seconds)
    ]
    spf_ids = {IndicatorId.SPF_FAIL, IndicatorId.SPF_SOFTFAIL}
    assert _ids(findings) & spf_ids == expected_ids


def test_low_confidence_is_not_an_error(spf_calls):
    raw = _mail(RECEIVED_PUBLIC, "Return-Path: <bounce@example.com>")
    email = parse_bytes(raw, file_name="test.eml")
    auth.analyze(email, FakeResolver(), SETTINGS, offline=False)
    assert email.errors == []


def test_null_sender_uses_the_helo_name(spf_calls):
    raw = _mail(RECEIVED_PUBLIC, "Return-Path: <>")
    _run(raw)
    assert spf_calls.calls[0][1] == "postmaster@mail.example.com"


def test_private_connecting_ip_is_not_checked(spf_calls):
    raw = _mail(
        "Received: from relay (relay [10.0.0.5]) by mx.example.org; Thu, 26 Nov 2026",
        "Return-Path: <bounce@example.com>",
    )
    result, _ = _run(raw)
    assert spf_calls.calls == []
    assert (result.spf.result, result.spf.source, result.spf.confidence) == ("none", "none", None)


def test_header_and_computed_spf_disagree(spf_calls):
    spf_calls.result = "fail"
    raw = _mail(
        "Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=example.com",
        RECEIVED_PUBLIC,
        "Return-Path: <bounce@example.com>",
    )
    result, findings = _run(raw)
    assert result.spf.result == "pass"  # the header still drives scoring
    assert result.spf.source == "header"
    mismatch = next(f for f in findings if f.id == IndicatorId.AUTH_RESULT_MISMATCH)
    assert "SPF header pass, computed fail" in mismatch.evidence


def test_computed_temperror_is_not_a_mismatch(spf_calls):
    spf_calls.result = "temperror"
    raw = _mail(
        "Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=example.com",
        RECEIVED_PUBLIC,
        "Return-Path: <bounce@example.com>",
    )
    _, findings = _run(raw)
    assert IndicatorId.AUTH_RESULT_MISMATCH not in _ids(findings)


# --- offline ----------------------------------------------------------------------------


def test_offline_never_calls_pyspf_and_reports_temperror(spf_calls, dkim_key):
    raw = dkim_key.sign(_mail(RECEIVED_PUBLIC, "Return-Path: <bounce@example.com>"), "example.com")
    resolver = dns_resolver.DnsResolver(timeout=1, offline=True)
    result, findings = _run(raw, resolver=resolver, offline=True)

    assert spf_calls.calls == []
    assert result.spf.model_dump() == {
        "result": "temperror",
        "domain": "example.com",
        "source": "none",
        "confidence": None,
    }
    assert result.dkim.result == "temperror"  # signature present, key not fetchable
    assert result.dmarc.policy == "unknown"
    assert result.dmarc.result == "temperror"
    assert result.dmarc.confidence is None
    assert findings == []  # no DMARC_MISSING: DNS never said "no record"


def test_offline_still_uses_header_results(spf_calls):
    raw = _mail("Authentication-Results: mx.example.org; spf=fail smtp.mailfrom=example.com")
    result, findings = _run(raw, resolver=dns_resolver.DnsResolver(1, offline=True), offline=True)
    assert (result.spf.result, result.spf.source) == ("fail", "header")
    assert IndicatorId.SPF_FAIL in _ids(findings)


# --- DKIM computed with a key generated in the test --------------------------------------


def test_dkim_pass_with_runtime_key(dkim_key):
    raw = dkim_key.sign(_mail(), "example.com")
    resolver = FakeResolver(
        {
            "test._domainkey.example.com": [dkim_key.dns_record],
            "_dmarc.example.com": ["v=DMARC1; p=reject"],
        }
    )
    result, findings = _run(raw, resolver=resolver)

    assert result.dkim.model_dump(exclude={"signatures"}) == {
        "result": "pass",
        "signing_domain": "example.com",
        "aligned": True,
        "source": "computed",
    }
    assert [s.model_dump() for s in result.dkim.signatures] == [
        {"domain": "example.com", "selector": "test", "result": "pass", "reason": None}
    ]
    assert result.dmarc.result == "pass"
    assert result.dmarc.dkim_aligned is True
    assert result.dmarc.confidence == "high"  # decided by DKIM, not by a guessed IP
    assert findings == []  # no AUTH_ALL_PASS: SPF did not pass


def test_dkim_tampered_body_fails(dkim_key):
    raw = dkim_key.sign(_mail(), "example.com").replace(b"Hello body", b"Pay here now")
    resolver = FakeResolver(
        {
            "test._domainkey.example.com": [dkim_key.dns_record],
            "_dmarc.example.com": ["v=DMARC1; p=reject"],
        }
    )
    result, findings = _run(raw, resolver=resolver)
    assert result.dkim.result == "fail"
    assert result.dmarc.result == "fail"
    assert result.dmarc.confidence == "low"  # the SPF side was not known from a header
    assert {IndicatorId.DKIM_FAIL, IndicatorId.DMARC_FAIL} <= _ids(findings)


def test_dkim_missing_key_is_a_fail(dkim_key):
    raw = dkim_key.sign(_mail(), "example.com")
    result, _ = _run(raw, resolver=FakeResolver())
    assert result.dkim.result == "fail"


def test_dkim_dns_failure_is_temperror_not_fail(dkim_key):
    raw = dkim_key.sign(_mail(), "example.com")
    result, findings = _run(raw, resolver=FakeResolver(failing={"test._domainkey.example.com"}))
    assert result.dkim.result == "temperror"
    assert IndicatorId.DKIM_FAIL not in _ids(findings)


def test_dkim_header_pass_but_signature_broken_is_a_mismatch(dkim_key):
    signed = dkim_key.sign(_mail(), "example.com").replace(b"Hello body", b"Changed body")
    raw = b"Authentication-Results: mx.example.org; dkim=pass header.d=example.com\r\n" + signed
    resolver = FakeResolver({"test._domainkey.example.com": [dkim_key.dns_record]})
    result, findings = _run(raw, resolver=resolver)

    assert (result.dkim.result, result.dkim.source) == ("pass", "header")
    mismatch = next(f for f in findings if f.id == IndicatorId.AUTH_RESULT_MISMATCH)
    assert "DKIM header pass, computed fail" in mismatch.evidence
    assert "re-encoding" in mismatch.evidence


def test_header_dkim_pass_without_signature_in_file_is_not_a_mismatch():
    raw = _mail("Authentication-Results: mx.example.org; dkim=pass header.d=example.com")
    _, findings = _run(raw)
    assert IndicatorId.AUTH_RESULT_MISMATCH not in _ids(findings)


def test_dkim_from_another_domain_is_not_aligned(dkim_key):
    raw = dkim_key.sign(_mail(), "mailer.example.net")
    resolver = FakeResolver(
        {
            "test._domainkey.mailer.example.net": [dkim_key.dns_record],
            "_dmarc.example.com": ["v=DMARC1; p=reject"],
        }
    )
    result, findings = _run(raw, resolver=resolver)
    assert result.dkim.result == "pass"
    assert result.dkim.aligned is False
    assert result.dmarc.result == "fail"
    assert IndicatorId.DMARC_FAIL in _ids(findings)


def test_header_dkim_domain_falls_back_to_header_i():
    # Gmail style: header.i=@domain, no header.d=
    raw = _mail("Authentication-Results: mx.google.com; dkim=pass header.i=@example.com")
    result, _ = _run(raw)
    assert (result.dkim.result, result.dkim.signing_domain) == ("pass", "example.com")
    assert result.dkim.aligned is True


def test_two_signatures_one_bad_is_a_pass(dkim_key):
    # The outer signature (example.net) has no key in DNS, the inner one (example.com) is good.
    raw = dkim_key.sign(dkim_key.sign(_mail(), "example.com"), "example.net", selector="gone")
    resolver = FakeResolver({"test._domainkey.example.com": [dkim_key.dns_record]})
    email = parse_bytes(raw, file_name="test.eml")

    checks = auth.check_dkim_signatures(email, resolver, max_signatures=5)
    assert [(c.domain, c.selector, c.result) for c in checks] == [
        ("example.net", "gone", "fail"),
        ("example.com", "test", "pass"),
    ]
    result, findings = auth.analyze(email, resolver, SETTINGS, offline=False)
    assert result.dkim.model_dump(exclude={"signatures"}) == {
        "result": "pass",
        "signing_domain": "example.com",  # taken from the signature that passed
        "aligned": True,
        "source": "computed",
    }
    # Both signatures are listed in the report, in verification order (the one aligned with
    # From first), the bad one with its reason.
    assert [(s.domain, s.result) for s in result.dkim.signatures] == [
        ("example.com", "pass"),
        ("example.net", "fail"),
    ]
    assert "missing public key" in result.dkim.signatures[1].reason
    assert IndicatorId.DKIM_FAIL not in _ids(findings)


def test_aligned_passing_signature_is_preferred(dkim_key):
    raw = dkim_key.sign(dkim_key.sign(_mail(), "example.com"), "mailer.example.net")
    resolver = FakeResolver(
        {
            "test._domainkey.example.com": [dkim_key.dns_record],
            "test._domainkey.mailer.example.net": [dkim_key.dns_record],
        }
    )
    result, _ = _run(raw, resolver=resolver)
    assert (result.dkim.signing_domain, result.dkim.aligned) == ("example.com", True)


def test_two_bad_signatures_are_a_fail(dkim_key):
    raw = dkim_key.sign(dkim_key.sign(_mail(), "example.com"), "example.net")
    result, findings = _run(raw, resolver=FakeResolver())  # no keys at all
    assert result.dkim.result == "fail"
    assert IndicatorId.DKIM_FAIL in _ids(findings)


def test_dkim_error_reason_is_reported(dkim_key):
    raw = dkim_key.sign(_mail(), "example.com").replace(b"Hello body", b"Other body")
    resolver = FakeResolver({"test._domainkey.example.com": [dkim_key.dns_record]})
    (check,) = auth.check_dkim_signatures(parse_bytes(raw, file_name="t.eml"), resolver, 5)
    assert check.result == "fail"
    assert "body hash mismatch" in check.error


# --- more signatures than max_dkim_signatures -------------------------------------------


def _many_signatures(dkim_key, outer_domains: list[str]) -> bytes:
    """example.com signs first (so it ends up as the LAST header), then each outer domain."""
    raw = dkim_key.sign(_mail(), "example.com")
    for domain in outer_domains:
        raw = dkim_key.sign(raw, domain)
    return raw


def test_aligned_signatures_are_checked_first_when_over_the_limit(dkim_key):
    # Header order: example.org, example.net, mailer.test, example.com (aligned, good key).
    raw = _many_signatures(dkim_key, ["mailer.test", "example.net", "example.org"])
    email = parse_bytes(raw, file_name="t.eml")

    checks = auth.check_dkim_signatures(
        email, _key_resolver(dkim_key), max_signatures=2, from_domain="example.com"
    )
    assert [(c.index, c.domain, c.result) for c in checks] == [
        (3, "example.com", "pass"),  # aligned with From: moved to the front
        (0, "example.org", "fail"),  # then the header order
    ]

    result, _ = auth.analyze(
        email, _key_resolver(dkim_key), AuthSettings(max_dkim_signatures=2), False
    )
    assert (result.dkim.result, result.dkim.signing_domain) == ("pass", "example.com")


def test_without_from_domain_the_header_order_is_kept(dkim_key):
    raw = _many_signatures(dkim_key, ["example.net"])
    checks = auth.check_dkim_signatures(parse_bytes(raw, file_name="t.eml"), FakeResolver(), 5)
    assert [c.domain for c in checks] == ["example.net", "example.com"]


def test_dkim_fail_evidence_says_how_many_were_checked(dkim_key):
    raw = _many_signatures(dkim_key, ["example.net", "example.org"])  # 3 signatures, no keys
    settings = AuthSettings(max_dkim_signatures=2)
    result, findings = _run(raw, resolver=FakeResolver(), settings=settings)
    assert result.dkim.result == "fail"
    fail = next(f for f in findings if f.id == IndicatorId.DKIM_FAIL)
    assert "checked 2 of 3 signatures" in fail.evidence


def test_mismatch_evidence_says_how_many_were_checked(dkim_key):
    signed = _many_signatures(dkim_key, ["example.net", "example.org"])
    raw = b"Authentication-Results: mx.example.org; dkim=pass header.d=example.com\r\n" + signed
    settings = AuthSettings(max_dkim_signatures=2)
    _, findings = _run(raw, resolver=FakeResolver(), settings=settings)
    mismatch = next(f for f in findings if f.id == IndicatorId.AUTH_RESULT_MISMATCH)
    assert "checked 2 of 3 signatures" in mismatch.evidence


def test_no_coverage_note_when_every_signature_was_checked(dkim_key):
    raw = _many_signatures(dkim_key, ["example.net"])
    _, findings = _run(raw, resolver=FakeResolver())
    fail = next(f for f in findings if f.id == IndicatorId.DKIM_FAIL)
    assert "checked" not in fail.evidence


# --- expired signatures (x= tag) ------------------------------------------------------------

DAY = 24 * 3600
SIGNED_AT = 1_700_000_000  # 2023-11-14, long enough ago for dkimpy's 10-hour leeway


def _with_times(signed: bytes, t: int, x: int | None) -> bytes:
    """Rewrite the t= tag and add x= in a signed message, to simulate an old signature.

    The cryptographic signature no longer matches afterwards, but dkimpy checks x= first,
    exactly as with a real archived mail whose signature has expired.
    """
    new_tags = f"t={t};" + (f" x={x};" if x is not None else "")
    return re.sub(rb"t=\d+;", new_tags.encode(), signed, count=1)


def _key_resolver(dkim_key, domain="example.com"):
    return FakeResolver({f"test._domainkey.{domain}": [dkim_key.dns_record]})


def test_expired_signature_is_skipped_not_failed(dkim_key):
    raw = _with_times(dkim_key.sign(_mail(), "example.com"), SIGNED_AT, SIGNED_AT + DAY)
    email = parse_bytes(raw, file_name="t.eml")

    (check,) = auth.check_dkim_signatures(email, _key_resolver(dkim_key), 5)
    assert (check.domain, check.result) == ("example.com", "expired")
    assert check.error.startswith("expired: signature valid until 2023-11-15")

    result, findings = auth.analyze(email, _key_resolver(dkim_key), SETTINGS, offline=False)
    assert result.dkim.result == "none"  # all signatures expired, no header
    assert IndicatorId.DKIM_FAIL not in _ids(findings)
    assert IndicatorId.AUTH_RESULT_MISMATCH not in _ids(findings)


def test_expired_signature_does_not_contradict_header_pass(dkim_key):
    signed = _with_times(dkim_key.sign(_mail(), "example.com"), SIGNED_AT, SIGNED_AT + DAY)
    raw = b"Authentication-Results: mx.example.org; dkim=pass header.d=example.com\r\n" + signed
    result, findings = _run(raw, resolver=_key_resolver(dkim_key))
    assert (result.dkim.result, result.dkim.source) == ("pass", "header")
    assert IndicatorId.AUTH_RESULT_MISMATCH not in _ids(findings)


def test_all_signatures_expired_and_no_header_is_none(dkim_key):
    inner = _with_times(dkim_key.sign(_mail(), "example.com"), SIGNED_AT, SIGNED_AT + DAY)
    raw = _with_times(dkim_key.sign(inner, "example.net"), SIGNED_AT, SIGNED_AT + DAY)
    email = parse_bytes(raw, file_name="t.eml")
    checks = auth.check_dkim_signatures(email, FakeResolver(), 5)
    assert [c.result for c in checks] == ["expired", "expired"]
    result, findings = auth.analyze(email, FakeResolver(), SETTINGS, offline=False)
    assert result.dkim.model_dump(exclude={"signatures"}) == {
        "result": "none",
        "signing_domain": None,
        "aligned": False,
        "source": "none",
    }
    # DKIM is "none", but the report still shows the two signatures and why they were skipped.
    assert [s.result for s in result.dkim.signatures] == ["expired", "expired"]
    assert result.dkim.signatures[0].reason.startswith("expired: signature valid until")
    assert IndicatorId.DKIM_FAIL not in _ids(findings)


@pytest.mark.parametrize("expiry", [SIGNED_AT, SIGNED_AT - DAY])
def test_expiry_not_after_signing_time_is_a_fail(dkim_key, expiry):
    # RFC 6376: x= must be greater than t=. Otherwise the signature was made to be dead on
    # arrival, so it must not be excused as "expired".
    raw = _with_times(dkim_key.sign(_mail(), "example.com"), SIGNED_AT, expiry)
    result, findings = _run(raw, resolver=_key_resolver(dkim_key))
    assert result.dkim.result == "fail"
    assert IndicatorId.DKIM_FAIL in _ids(findings)


def test_expired_and_otherwise_broken_signature_is_a_fail(dkim_key):
    signed = _with_times(dkim_key.sign(_mail(), "example.com"), SIGNED_AT, SIGNED_AT + DAY)
    broken = signed.replace(b"q=dns/txt", b"q=dns/other")  # an invalid tag besides x=
    (check,) = auth.check_dkim_signatures(parse_bytes(broken, file_name="t.eml"), FakeResolver(), 5)
    assert check.result == "fail"


def test_recent_signature_without_expiry_still_verifies(dkim_key):
    # Control case: the rewriting helper itself does not hide a real pass/fail.
    raw = dkim_key.sign(_mail(), "example.com")
    (check,) = auth.check_dkim_signatures(
        parse_bytes(raw, file_name="t.eml"), _key_resolver(dkim_key), 5
    )
    assert check.result == "pass"


# --- DMARC record lookup and alignment ----------------------------------------------------


def test_dmarc_falls_back_to_org_domain_and_uses_sp():
    raw = _mail(sender="news@mail.example.com")
    resolver = FakeResolver({"_dmarc.example.com": ["v=DMARC1; p=reject; sp=quarantine"]})
    result, _ = _run(raw, resolver=resolver)
    assert result.dmarc.policy == "quarantine"
    assert resolver.queries == ["_dmarc.mail.example.com", "_dmarc.example.com"]


def test_dmarc_strict_dkim_alignment(dkim_key):
    raw = dkim_key.sign(_mail(sender="news@mail.example.com"), "example.com")
    resolver = FakeResolver(
        {
            "test._domainkey.example.com": [dkim_key.dns_record],
            "_dmarc.example.com": ["v=DMARC1; p=reject; adkim=s"],
        }
    )
    result, _ = _run(raw, resolver=resolver)
    assert result.dkim.result == "pass"
    assert result.dkim.aligned is False  # strict: example.com != mail.example.com
    assert result.dmarc.result == "fail"


@pytest.mark.parametrize(
    ("spf_header", "expected_confidence"),
    [(True, "high"), (False, "low")],
)
def test_dmarc_pass_via_spf_only_inherits_spf_confidence(
    spf_calls, spf_header, expected_confidence
):
    headers = [RECEIVED_PUBLIC, "Return-Path: <bounce@example.com>"]
    if spf_header:
        headers.insert(
            0, "Authentication-Results: mx.example.org; spf=pass smtp.mailfrom=example.com"
        )
    spf_calls.result = "pass"
    resolver = FakeResolver({"_dmarc.example.com": ["v=DMARC1; p=reject"]})
    result, _ = _run(_mail(*headers), resolver=resolver)

    assert result.dmarc.result == "pass"
    assert result.dmarc.spf_aligned is True
    assert result.dmarc.dkim_aligned is False
    assert result.dmarc.source == "computed"
    assert result.dmarc.confidence == expected_confidence


def test_dmarc_missing_record():
    result, findings = _run(_mail(), resolver=FakeResolver())
    assert result.dmarc.policy == "missing"
    assert result.dmarc.result == "none"
    assert result.dmarc.confidence is None
    assert IndicatorId.DMARC_MISSING in _ids(findings)


def test_dmarc_dns_failure_is_unknown_not_missing():
    result, findings = _run(_mail(), resolver=FakeResolver(failing={"_dmarc.example.com"}))
    assert result.dmarc.policy == "unknown"
    assert result.dmarc.result == "temperror"
    assert IndicatorId.DMARC_MISSING not in _ids(findings)


def test_several_dmarc_records_count_as_missing():
    resolver = FakeResolver({"_dmarc.example.com": ["v=DMARC1; p=reject", "v=DMARC1; p=none"]})
    result, _ = _run(_mail(), resolver=resolver)
    assert result.dmarc.policy == "missing"


def test_auth_all_pass_requires_all_three(spf_calls, dkim_key):
    spf_calls.result = "pass"
    raw = dkim_key.sign(_mail(RECEIVED_PUBLIC, "Return-Path: <bounce@example.com>"), "example.com")
    resolver = FakeResolver(
        {
            "test._domainkey.example.com": [dkim_key.dns_record],
            "_dmarc.example.com": ["v=DMARC1; p=reject"],
        }
    )
    _, findings = _run(raw, resolver=resolver)
    assert _ids(findings) == {IndicatorId.AUTH_ALL_PASS}


def test_missing_from_returns_defaults(fixture_path, spf_calls):
    email = parse_file(fixture_path("missing_headers.eml"), LIMIT)
    result, findings = auth.analyze(email, FakeResolver(), SETTINGS, offline=False)
    assert result.spf.result == "none"
    assert result.dmarc.policy == "unknown"
    assert findings == []


def test_settings_from_config():
    settings = AuthSettings.from_config(
        {
            "trusted_authserv_ids": ["MX.Example.org"],
            "spf_timeout_seconds": 4,
            "max_dkim_signatures": 2,
        }
    )
    assert settings == AuthSettings(("mx.example.org",), 4.0, 2)
