"""URL extraction and heuristics. No URL from an email is ever requested over the network."""

import ipaddress
import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from bs4 import BeautifulSoup

from phishing_analyzer.domains import (
    Brand,
    defang_host,
    defang_url,
    is_brand_domain,
    levenshtein,
    normalize_confusables,
    normalize_host,
    org_domain,
)
from phishing_analyzer.models import Finding, IndicatorId, UrlInfo, format_examples
from phishing_analyzer.parser import ParsedEmail

logger = logging.getLogger(__name__)

# Display text can be long attacker-controlled text; the report keeps only the start of it.
_MAX_DISPLAY_TEXT = 200
# Edit distance 1 on short names gives too many accidental hits ("olx" vs "ola").
_MIN_LABEL_FOR_EDIT_DISTANCE = 5


@dataclass(frozen=True)
class UrlSettings:
    """The `urls` section of rules.yaml plus the URL limit from `limits`."""

    max_urls: int = 500
    max_subdomains: int = 3
    shorteners: frozenset[str] = frozenset()
    suspicious_tlds: frozenset[str] = frozenset()
    tracking_redirect_domains: frozenset[str] = frozenset()

    @classmethod
    def from_config(cls, urls_section: dict, limits_section: dict) -> "UrlSettings":
        def domains(key: str) -> frozenset[str]:
            return frozenset(normalize_host(d) for d in urls_section.get(key) or [])

        return cls(
            max_urls=int(limits_section.get("max_urls", 500)),
            max_subdomains=int(urls_section.get("max_subdomains", 3)),
            shorteners=domains("shorteners"),
            suspicious_tlds=frozenset(
                t.lower().lstrip(".") for t in urls_section.get("suspicious_tlds") or []
            ),
            tracking_redirect_domains=domains("tracking_redirect_domains"),
        )


def analyze(
    email: ParsedEmail, brands: Sequence[Brand], settings: UrlSettings
) -> tuple[list[UrlInfo], list[Finding], int]:
    """Return (analyzed URLs, findings, number of distinct URLs found in total).

    The total is larger than len(analyzed URLs) only when max_urls cut the list; it goes to
    urls_total in the result so the skipped part is visible to the analyst.
    """
    links, has_password_form, total = _extract_links(email, settings.max_urls)

    urls: list[UrlInfo] = []
    examples: dict[IndicatorId, list[str]] = {}
    for url, display_text in links:
        info, url_examples = _check_url(url, display_text, brands, settings)
        urls.append(info)
        for indicator, example in url_examples:
            examples.setdefault(indicator, []).append(example)

    findings = [Finding(id=i, evidence=format_examples(e)) for i, e in examples.items()]
    if total > len(links):
        # The unchecked links are exactly where a bad one can hide behind hundreds of
        # harmless ones, so the cut itself is an indicator.
        findings.append(
            Finding(
                id=IndicatorId.URL_LIMIT_EXCEEDED,
                evidence=f"checked {len(links)} of {total} URLs",
            )
        )
    if has_password_form:
        findings.append(
            Finding(
                id=IndicatorId.BODY_PASSWORD_FORM,
                evidence="HTML body contains a form with a password field",
            )
        )
    return urls, findings, total


# --- extraction --------------------------------------------------------------------------

# A URL in plain text: http(s):// or a bare "www." start, up to whitespace or a character
# that cannot be part of a URL in running text.
TEXT_URL = re.compile(r"(?:https?://|www\.)[^\s<>\"'()\[\]{}]+", re.IGNORECASE)
_TRAILING_PUNCTUATION = ".,;:!?"


def _is_web_url(value: str) -> bool:
    """Only http(s) and bare www. links are analyzed; mailto:, tel:, javascript: etc. are not."""
    lowered = value.lower()
    return lowered.startswith(("http://", "https://", "www."))


def _extract_links(
    email: ParsedEmail, max_urls: int
) -> tuple[list[tuple[str, str | None]], bool, int]:
    """Collect (url, display text) pairs, HTML links first so they keep their link text.

    Returns (links up to max_urls, password form found, number of distinct links in total).
    """
    found: dict[str, str | None] = {}
    has_password_form = False

    def add(url: str, display_text: str | None) -> None:
        url = url.strip()
        if _is_web_url(url) and url not in found:
            found[url] = display_text

    if email.html_body:
        soup = BeautifulSoup(email.html_body, "html.parser")
        for tag in soup(["script", "style"]):
            tag.decompose()  # code is not something the reader clicks
        for tag in soup.find_all(["a", "area"], href=True):
            text = tag.get_text(" ", strip=True)
            add(tag["href"], text[:_MAX_DISPLAY_TEXT] or None)
            # Its text is already recorded as display text; scanning it again below would
            # turn "www.example.com/news" into a second, separate URL.
            tag.decompose()
        for form in soup.find_all("form"):
            if form.get("action"):
                add(form["action"], None)
            if any(
                (field.get("type") or "").lower() == "password" for field in form.find_all("input")
            ):
                has_password_form = True
        html_text = soup.get_text(" ", strip=True)
    else:
        html_text = ""

    for text in (email.text_body, html_text):
        for match in TEXT_URL.finditer(text or ""):
            add(match.group(0).rstrip(_TRAILING_PUNCTUATION), None)

    links = list(found.items())
    total = len(links)
    if total > max_urls:
        # Hostile mails can contain thousands of links; the rest is not analyzed. The caller
        # reports the total in the result, the log line is only for whoever runs the tool.
        logger.warning("only the first %d of %d URLs are analyzed", max_urls, total)
        links = links[:max_urls]
    return links, has_password_form, total


# --- per-URL checks ----------------------------------------------------------------------


def _host_of(url: str) -> tuple[str | None, str | None, str | None]:
    """(scheme, host, userinfo) of a URL; None parts when it cannot be parsed."""
    try:
        parts = urlsplit(url if "://" in url else "http://" + url)
        host = parts.hostname
    except ValueError:
        return None, None, None  # e.g. broken IPv6 brackets: not analyzable, not a crash
    scheme = parts.scheme.lower() if "://" in url else None  # bare "www." has no scheme
    return scheme, normalize_host(host) if host else None, parts.username


def _is_ip_host(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # Browsers also accept an IPv4 address written as one number: http://3232235777/ is
    # 192.168.0.1. Phishers use it because it does not look like an address.
    try:
        value = int(host, 16) if host.lower().startswith("0x") else int(host)
    except ValueError:
        return False
    return 0 <= value < 2**32


def _ascii_host(host: str) -> str:
    """Punycode form of a Unicode host, so the report shows what DNS would see."""
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def _brand_lookalike(host: str, brands: Sequence[Brand]) -> Brand | None:
    """The brand this host imitates, or None.

    Every label except the last one (the TLD) is checked, so both "pkobp-login.test" and
    "pkobp.pl.evil.test" are caught. A label matches a brand label when, after mapping
    look-alike characters, it is equal to it, contains it as a token between hyphens, or is
    one typo away from it (edit distance 1, long names only).
    """
    labels = [normalize_confusables(label) for label in host.split(".")[:-1]]
    for brand in brands:
        if is_brand_domain(host, brand):
            continue  # the brand's own domain is not a look-alike of itself
        for label in labels:
            tokens = re.split(r"[-_]", label)
            for brand_label in brand.lookalike_labels:
                if label == brand_label or brand_label in tokens:
                    return brand
                if (
                    len(brand_label) >= _MIN_LABEL_FOR_EDIT_DISTANCE
                    and levenshtein(label, brand_label) == 1
                ):
                    return brand
    return None


# The visible link text names a domain: "www.pkobp.pl", "https://pkobp.pl/login", "pkobp.pl".
_TEXT_DOMAIN = re.compile(
    r"^(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[:/?#]\S*)?$", re.IGNORECASE
)


def _text_mismatch(
    display_text: str | None, host: str, brands: Sequence[Brand], settings: UrlSettings
) -> str | None:
    """Evidence if the link text shows one domain and the link goes to another, else None."""
    if not display_text:
        return None
    match = _TEXT_DOMAIN.match(display_text.strip())
    if not match:
        return None  # "Click here" names no domain, so nothing can mismatch
    text_host = normalize_host(match.group(1))
    target_org = org_domain(host)
    if org_domain(text_host) == target_org and target_org is not None:
        return None  # same organization: "www.example.com" -> "news.example.com"

    text_brand = next((b for b in brands if is_brand_domain(text_host, b)), None)
    if text_brand and is_brand_domain(host, text_brand):
        return None  # same brand, different domain: "pkobp.pl" -> "ipko.pl"
    if target_org in settings.tracking_redirect_domains and not text_brand:
        # Newsletters link through their mailing service's click tracker. A brand domain in
        # the text is the exception: real brands do not send links through someone else's
        # mailing account, phishing often does.
        return None
    return f"text {defang_host(text_host)} -> {defang_host(host)}"


def _check_url(
    url: str, display_text: str | None, brands: Sequence[Brand], settings: UrlSettings
) -> tuple[UrlInfo, list[tuple[IndicatorId, str]]]:
    defanged = defang_url(url)
    scheme, host, userinfo = _host_of(url)
    flags: list[tuple[IndicatorId, str]] = []

    if host:
        if userinfo is not None:
            # "https://pkobp.pl@evil.test/": everything before "@" is a user name,
            # the browser goes to evil.test.
            flags.append((IndicatorId.URL_USERINFO_AT, defanged))
        if _is_ip_host(host):
            flags.append((IndicatorId.URL_IP_HOST, defanged))
        else:
            ascii_host = _ascii_host(host)
            labels = ascii_host.split(".")
            if not host.isascii() or any(label.startswith("xn--") for label in labels):
                flags.append((IndicatorId.URL_PUNYCODE, f"{defanged} ({defang_host(ascii_host)})"))
            org = org_domain(host)
            if org in settings.shorteners:
                flags.append((IndicatorId.URL_SHORTENER, defanged))
            if host.rsplit(".", 1)[-1] in settings.suspicious_tlds:
                flags.append((IndicatorId.URL_SUSPICIOUS_TLD, defanged))
            if org and host != org:
                subdomain_labels = host[: -len(org) - 1].count(".") + 1
                if subdomain_labels > settings.max_subdomains:
                    flags.append((IndicatorId.URL_MANY_SUBDOMAINS, defanged))
            brand = _brand_lookalike(host, brands)
            if brand:
                flags.append(
                    (
                        IndicatorId.URL_BRAND_LOOKALIKE,
                        f"{defang_host(host)} imitates '{brand.name}'",
                    )
                )
        if scheme == "http":
            flags.append((IndicatorId.URL_NO_TLS, defanged))
        mismatch = _text_mismatch(display_text, host, brands, settings)
        if mismatch:
            flags.append((IndicatorId.URL_TEXT_MISMATCH, mismatch))

    info = UrlInfo(
        url=url,
        url_defanged=defanged,
        domain=host,
        display_text=display_text,
        flags=list(dict.fromkeys(indicator for indicator, _ in flags)),
    )
    return info, flags
