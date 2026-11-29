"""The only module that starts DNS queries.

Keeping all DNS access here makes it easy to mock in tests (FakeResolver) and to switch off
with --offline. Third-party libraries called from here (pyspf, dkimpy) may query DNS
internally; pyspf has no parameter for a custom DNS function, so it gets its own wrapper.
"""

import logging
from collections.abc import Callable
from typing import Protocol

import dns.exception
import dns.resolver
import spf

logger = logging.getLogger(__name__)

SPF_RESULTS = frozenset({"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"})


class DnsTempError(Exception):
    """DNS gave no usable answer (timeout, no server, --offline). Reported as "temperror"."""


class TxtResolver(Protocol):
    """Anything that can look up TXT records: the real DnsResolver or the FakeResolver in tests."""

    def txt(self, name: str) -> list[str]:
        """Return the TXT records of `name`; [] means DNS answered "no such record"."""
        ...


class DnsResolver:
    def __init__(self, timeout: float, offline: bool = False) -> None:
        self.timeout = timeout
        self.offline = offline
        # Created on first use: Resolver() reads the system DNS configuration in its
        # constructor, and --offline runs and tests must never touch it.
        self._resolver: dns.resolver.Resolver | None = None

    def txt(self, name: str) -> list[str]:
        if self.offline:
            raise DnsTempError("DNS disabled by --offline")
        try:
            if self._resolver is None:
                self._resolver = dns.resolver.Resolver()
            answer = self._resolver.resolve(name, "TXT", lifetime=self.timeout)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            # A real answer from DNS: the record does not exist. This is NOT an error;
            # for DMARC it is exactly what DMARC_MISSING means.
            return []
        except dns.exception.DNSException as exc:
            # Timeout, no reachable name server, no resolver configuration...
            raise DnsTempError(f"DNS lookup failed for {name}: {type(exc).__name__}") from exc
        # One TXT record can be split into several strings of up to 255 bytes; join them back.
        return [b"".join(rdata.strings).decode("utf-8", errors="replace") for rdata in answer]


def dkim_dnsfunc(resolver: TxtResolver) -> Callable[..., bytes | None]:
    """Adapt our resolver to the DNS function dkimpy expects: (name: bytes, timeout) -> bytes.

    DnsTempError is deliberately not caught: dkimpy turns its own DNS errors into a plain
    "signature invalid", but lets other exceptions through. That way auth.py can report
    "temperror" instead of a false "fail" when DNS is down.
    """

    def lookup(name: bytes, timeout: float = 5) -> bytes | None:
        # dkimpy passes e.g. b"selector._domainkey.example.com." with a trailing dot.
        records = resolver.txt(name.decode("ascii", errors="replace").rstrip("."))
        return records[0].encode("utf-8") if records else None

    return lookup


def spf_check(ip: str, mail_from: str, helo: str, timeout: float) -> str:
    """Evaluate SPF with pyspf and return one of SPF_RESULTS. Never raises.

    Never call this with --offline: pyspf queries DNS on its own.
    """
    try:
        # In pyspf, querytime > 0 is a total time budget for the whole evaluation and it also
        # replaces `timeout` (see spf.query.__init__). Both get the same value for clarity.
        result, _explanation = spf.check2(
            i=ip, s=mail_from, h=helo, timeout=timeout, querytime=timeout
        )
    except Exception as exc:
        # pyspf can raise on malformed input or unexpected DNS data. A failed check is a
        # "could not evaluate" (temperror), never a crash of the whole analysis.
        logger.warning("SPF check failed: %s", type(exc).__name__)
        return "temperror"
    result = str(result).lower()
    if result not in SPF_RESULTS:
        # e.g. pyspf's "ambiguous": the record exists but cannot be evaluated reliably.
        return "permerror"
    return result
