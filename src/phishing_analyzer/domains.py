"""Domain helpers shared by the analyzers: organizational domain, defanging, look-alike checks."""

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import tldextract

# suffix_list_urls=() -> use only the Public Suffix List snapshot bundled with the package.
# By default tldextract downloads the list from the internet, which would break --offline
# and make tests depend on the network. cache_dir=None -> nothing is written to disk.
_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


@dataclass(frozen=True)
class Brand:
    """A brand that phishers like to imitate, loaded from the `brands` section of rules.yaml."""

    name: str
    keywords: tuple[str, ...]  # normalized words that refer to the brand (e.g. "poczta polska")
    # Legitimate organizational domains. A host matches when its org domain is one of them,
    # so "kampanie.pkobp.pl" matches "pkobp.pl".
    domains: tuple[str, ...] = ()
    # Public suffixes owned by the brand as a whole (e.g. "gov.pl"). They need their own list:
    # every "x.gov.pl" is a separate org domain, so the org-domain comparison can never match.
    domain_suffixes: tuple[str, ...] = ()
    # Domain labels that an imitation would copy ("pkobp" in "pkobp-login.test"). By default
    # the first label of each domain; set in rules.yaml when one is too generic ("office").
    lookalike_labels: tuple[str, ...] = ()


def load_brands(section: dict[str, dict]) -> tuple[Brand, ...]:
    """Build Brand objects from the `brands` section of rules.yaml.

    Keywords are normalized here once, so a config entry written with Polish letters still
    matches the normalized display name.
    """
    brands = []
    for name, entry in section.items():
        domains = tuple(normalize_host(domain) for domain in entry.get("domains", []))
        labels = entry.get("lookalike_labels") or [domain.split(".")[0] for domain in domains]
        brands.append(
            Brand(
                name=name,
                keywords=tuple(normalize_text(keyword) for keyword in entry["keywords"]),
                domains=domains,
                domain_suffixes=tuple(
                    normalize_host(suffix) for suffix in entry.get("domain_suffixes", [])
                ),
                lookalike_labels=tuple(dict.fromkeys(label.lower() for label in labels)),
            )
        )
    return tuple(brands)


def normalize_host(host: str) -> str:
    """Lowercase and drop a trailing dot ("Example.COM." -> "example.com")."""
    return host.strip().rstrip(".").lower()


def is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def org_domain(host: str | None) -> str | None:
    """Organizational domain as used by DMARC: the label right under the public suffix.

    "mail.example.co.uk" -> "example.co.uk". Returns None for empty input and IP addresses.
    """
    if not host:
        return None
    host = normalize_host(host)
    if not host or is_ip_address(host):
        return None
    result = _EXTRACT(host)
    if result.suffix:
        return result.top_domain_under_public_suffix or None
    # No known public suffix: reserved test TLDs (.test, .invalid) and internal names.
    # Falling back to the last two labels keeps "mail.evil.test" and "evil.test" together.
    labels = host.split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else None


def domain_of_address(address: str | None) -> str | None:
    """Domain part of an address: 'User@Mail.Example.com' -> 'mail.example.com'."""
    if not address or "@" not in address:
        return None
    return normalize_host(address.rsplit("@", 1)[1]) or None


def is_brand_domain(host: str, brand: Brand) -> bool:
    """True if host belongs to the brand: by org domain, or under one of its domain suffixes.

    The suffix check requires the dot boundary, so "evilgov.pl" and "gov.pl.evil.test" do not
    match "gov.pl". The bare suffix itself does not match either: it is not a sender domain.
    """
    host = normalize_host(host)
    if org_domain(host) in brand.domains:
        return True
    return any(host.endswith("." + suffix) for suffix in brand.domain_suffixes)


def defang_host(host: str) -> str:
    return host.replace(".", "[.]")


def defang_url(url: str) -> str:
    """Make a URL non-clickable for reports: "https://evil.example/x" -> "hxxps://evil[.]example/x"."""
    try:
        parts = urlsplit(url)
    except ValueError:
        # Malformed URL (e.g. broken IPv6 brackets): defang the whole string, never fail.
        return re.sub(r"^http", "hxxp", url, flags=re.IGNORECASE).replace(".", "[.]")
    if not parts.netloc:
        # No scheme ("www.evil.example/x"): urlsplit puts everything into the path.
        return url.replace(".", "[.]")
    scheme = re.sub(r"^http", "hxxp", parts.scheme, flags=re.IGNORECASE)
    return urlunsplit((scheme, defang_host(parts.netloc), parts.path, parts.query, parts.fragment))


def normalize_text(text: str) -> str:
    """Lowercase and strip diacritics: "Urząd Skarbowy" -> "urzad skarbowy".

    NFKD splits "ą" into "a" + a combining mark, which is then dropped. "ł" has no
    decomposition in Unicode, so it is replaced by hand.
    """
    text = text.lower().replace("ł", "l")
    decomposed = unicodedata.normalize("NFKD", text)
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


# ANSI escape sequences such as "\x1b[2J" (clear screen) or "\x1b[31m" (red). Printed in a
# terminal they are commands, not text: a mail subject could wipe or fake the report.
_ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")


def clean_text(text: str) -> str:
    """Remove escape sequences and every control or format character; keep one line.

    Used for every email-derived value that a person will read. Unicode category "C" covers
    control characters (\\x00-\\x1f, \\x7f, \\x1b...) and format characters such as the
    right-to-left override used to disguise file names. Line breaks and tabs become spaces, so
    one header value can never start a fake new report line.
    """
    text = _ANSI_ESCAPE.sub("", text)
    kept: list[str] = []
    for ch in text:
        if ch in "\t\n\r":
            kept.append(" ")
        elif unicodedata.category(ch)[0] != "C":
            kept.append(ch)
    return " ".join("".join(kept).split())


def contains_keyword(normalized_text: str, keyword: str) -> bool:
    """Whole-word match on normalized text, so "ing" does not match inside "marketing"."""
    pattern = r"(?<![a-z0-9])" + re.escape(keyword) + r"(?![a-z0-9])"
    return re.search(pattern, normalized_text) is not None


def levenshtein(a: str, b: str) -> int:
    """Edit distance: the number of single-character insertions, deletions or substitutions."""
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        current = [i]
        for j, char_b in enumerate(b, start=1):
            cost = 0 if char_a == char_b else 1
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost))
        previous = current
    return previous[-1]


# Characters that look like Latin letters. Attackers register e.g. "pаypal" with a Cyrillic "а"
# or "paypa1" with a digit. The list is short on purpose: it covers the common tricks only.
_CONFUSABLES = str.maketrans(
    {
        "0": "o",
        "1": "l",
        "3": "e",
        "5": "s",
        "а": "a",  # Cyrillic
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "у": "y",
        "х": "x",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "ο": "o",  # Greek
        "α": "a",
    }
)
# Letter pairs that render like one letter in many fonts.
_LOOKALIKE_PAIRS = (("rn", "m"), ("vv", "w"))


def decode_idna_label(label: str) -> str:
    """Decode a punycode label ("xn--...") to Unicode; return it unchanged if it is not valid."""
    if not label.startswith("xn--"):
        return label
    try:
        return label.encode("ascii").decode("idna")
    except UnicodeError:
        return label


def normalize_confusables(label: str) -> str:
    """Map a domain label to the Latin form a human would read: "xn--pypal-4ve" -> "paypal"."""
    label = decode_idna_label(label.lower()).translate(_CONFUSABLES)
    for pair, replacement in _LOOKALIKE_PAIRS:
        label = label.replace(pair, replacement)
    return label
