"""Domain helpers shared by the analyzers: organizational domain, defanging, look-alike checks."""

import ipaddress
import re
import unicodedata
from collections.abc import Sequence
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


def osa_distance(a: str, b: str) -> int:
    """Optimal string alignment distance (a restricted Damerau-Levenshtein distance).

    Counts single-character insertions, deletions and substitutions like Levenshtein, plus a
    swap of two neighbouring characters as ONE edit: "pkopb" is 1 away from "pkobp", not 2.
    Swapped letters are one of the most common typosquatting tricks. "Restricted" means a
    swapped pair is not edited again, which keeps the algorithm a simple table.
    """
    rows = [list(range(len(b) + 1))]
    for i in range(1, len(a) + 1):
        row = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            row[j] = min(
                rows[i - 1][j] + 1,  # deletion
                row[j - 1] + 1,  # insertion
                rows[i - 1][j - 1] + cost,  # substitution (or match)
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                row[j] = min(row[j], rows[i - 2][j - 2] + 1)  # swap of neighbours
        rows.append(row)
    return rows[-1][-1]


def max_typo_distance(brand_label: str) -> int:
    """How many edits still count as a typo of this brand label.

    Short names are too close to ordinary words: "olx", "dhl" (under 5 letters) only match
    exactly. 5-7 letters allow one edit; 8 or more allow two, because a long name stays
    recognizable after two typos ("micorsfot") while two edits on a short name reach other words.
    """
    if len(brand_label) >= 8:
        return 2
    if len(brand_label) >= 5:
        return 1
    return 0


@dataclass(frozen=True)
class LookalikeMatch:
    brand: Brand
    # False: the host contains the brand label (after mapping look-alike characters), e.g.
    #        "pkobp-login" or "rnbank". True: only a typo of it, e.g. "pkopb" or "minted".
    approximate: bool


def find_lookalike(host: str, brands: Sequence[Brand]) -> LookalikeMatch | None:
    """The brand this host imitates, or None. Exact matches win over approximate ones.

    Every label except the last one (the TLD) is checked, whole and split into tokens at "-"
    and "_", so "pkobp.pl.evil.test", "pkobp-login.test" and "pkopb-login.test" are all seen.
    Two neighbouring tokens are also joined ("pko-bp-alerts" -> "pkobp", "bpalerts") and
    compared EXACTLY, never with typos: a hyphen inside the brand name is a common trick, but
    typo matching on every joined pair would match far too much. No substring search, so
    "googleapis" is not "google".
    A brand's own domains are never a look-alike of that brand.
    """
    host = normalize_host(host)
    labels = [normalize_confusables(label) for label in host.split(".")[:-1]]
    tokens_per_label = [[t for t in re.split(r"[-_]", label) if t] for label in labels]
    candidates = labels + [token for tokens in tokens_per_label for token in tokens]
    candidates = [c for c in dict.fromkeys(candidates) if c]
    joined_pairs = {
        tokens[i] + tokens[i + 1] for tokens in tokens_per_label for i in range(len(tokens) - 1)
    }
    others = [brand for brand in brands if not is_brand_domain(host, brand)]

    exact_pool = set(candidates) | joined_pairs
    for brand in others:
        for brand_label in brand.lookalike_labels:
            # A brand label can contain a hyphen itself ("poczta-polska"): it never equals one
            # token, so its hyphen-free form ("pocztapolska") is compared with the joined pairs.
            if brand_label in exact_pool or brand_label.replace("-", "") in exact_pool:
                return LookalikeMatch(brand=brand, approximate=False)
    for brand in others:
        for brand_label in brand.lookalike_labels:
            limit = max_typo_distance(brand_label)
            for candidate in candidates:
                # The length check is a cheap shortcut: more letters of difference than the
                # limit can never be within the limit.
                if limit and abs(len(candidate) - len(brand_label)) <= limit:
                    if osa_distance(candidate, brand_label) <= limit:
                        return LookalikeMatch(brand=brand, approximate=True)
    return None


@dataclass(frozen=True)
class LookalikeContext:
    """What the email says about itself, used to accept or reject APPROXIMATE matches.

    A typo match alone is weak evidence: "minted.example" is one letter from "vinted" but is
    an ordinary word. It counts only when the mail gives a reason to suspect imitation: it
    mentions the brand (display name, subject, text, link text) or it pushes the reader to act
    (credential request, payment request, urgency). Exact matches never need this.
    """

    mentioned_brands: frozenset[str] = frozenset()
    lures: tuple[str, ...] = ()  # e.g. ("CREDENTIAL_REQUEST",)
    check_all: bool = False  # True: accept every approximate match (measurement, unit tests)

    def reason_for(self, brand: Brand) -> str | None:
        """Why an approximate match of this brand is accepted, or None to reject it."""
        if self.check_all:
            return "context not checked"
        if brand.name in self.mentioned_brands:
            return "mail mentions the brand"
        if self.lures:
            return f"mail has {self.lures[0]}"
        return None


# Used when a caller gives no context: behaves like the tool before the context gate.
NO_CONTEXT_CHECK = LookalikeContext(check_all=True)


def lookalike_evidence(
    host: str, brands: Sequence[Brand], context: LookalikeContext
) -> tuple[Brand, str] | None:
    """(brand, evidence text) if the host imitates a brand and the context allows it."""
    match = find_lookalike(host, brands)
    if match is None:
        return None
    if not match.approximate:
        return match.brand, f"{defang_host(host)} imitates '{match.brand.name}'"
    reason = context.reason_for(match.brand)
    if reason is None:
        return None
    return match.brand, (
        f"{defang_host(host)} imitates '{match.brand.name}' (typo match, accepted: {reason})"
    )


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
