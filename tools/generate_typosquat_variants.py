"""Generate typosquatting variants of the brand domains with dnstwist (run once, in the lab).

The output is test data for tests/test_typosquat_measurement.py. It is NOT run by the tests
and dnstwist is NOT a dependency of the project: install it only where you run this script.

    pip install dnstwist tldextract PyYAML
    python tools/generate_typosquat_variants.py --output tests/data/typosquat_variants.csv.gz

Use --output rather than shell redirection: in Windows PowerShell 5.1 "> file" writes UTF-16,
which the test cannot read. --output always writes UTF-8 with LF line endings; a name ending
in ".gz" is compressed (about 7x smaller in the repository).

No network traffic: dnstwist runs in its documented passive mode (list format with output
sent to the null device), which only computes permutations and does no DNS lookups.

Only the part of each variant WITHOUT the public suffix is written ("pk0bp", "pkobp-login",
"pko.bp"). The detector compares labels anyway, and this keeps a list of real-looking
phishing domains out of the public repository; the test appends ".test" to every entry.
"""

import argparse
import csv
import gzip
import io
import sys
from pathlib import Path
from typing import TextIO

import dnstwist
import tldextract
import yaml

RULES = Path(__file__).resolve().parents[1] / "src" / "phishing_analyzer" / "rules.yaml"
# The bundled suffix list only, like the tool itself: no download.
EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def without_suffix(host: str) -> str:
    result = EXTRACT(host)
    return ".".join(part for part in (result.subdomain, result.domain) if part)


def write_variants(handle: TextIO) -> None:
    rules = yaml.safe_load(RULES.read_text(encoding="utf-8"))
    writer = csv.writer(handle, lineterminator="\n")
    writer.writerow(["brand", "fuzzer", "name"])
    missing_fuzzer = False
    seen: set[tuple[str, str]] = set()
    for brand, entry in rules["brands"].items():
        for domain in entry.get("domains") or []:
            # Documented passive mode: format "list" + output to the null device.
            rows = dnstwist.run(domain=domain, format="list", output=dnstwist.devnull)
            for row in rows:
                variant = row.get("domain") or row.get("domain-name")
                fuzzer = row.get("fuzzer")
                if fuzzer is None:
                    missing_fuzzer = True
                    fuzzer = "unknown"
                # dnstwist marks the input domain as "*original": it is not a variant.
                if not variant or fuzzer.lstrip("*") == "original":
                    continue
                name = without_suffix(variant)
                if name and (brand, name) not in seen:
                    seen.add((brand, name))
                    writer.writerow([brand, fuzzer, name])
    if missing_fuzzer:
        # The dnstwist README does not document the per-row fields; report it instead of
        # silently writing "unknown" everywhere.
        print("warning: dnstwist rows had no 'fuzzer' field", file=sys.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(description="Write dnstwist variants of the brand domains.")
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="CSV file to write (UTF-8, LF line endings); default: stdout",
    )
    args = parser.parse_args()
    if args.output is None:
        write_variants(sys.stdout)
    elif args.output.suffix == ".gz":
        # mtime=0 and no file name in the gzip header: the same data always gives the same
        # bytes, so regenerating the file does not show up as a change in git.
        with (
            args.output.open("wb") as raw,
            gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed,
            io.TextIOWrapper(compressed, encoding="utf-8", newline="") as handle,
        ):
            write_variants(handle)
        print(f"written: {args.output}", file=sys.stderr)
    else:
        # newline="" lets the csv writer control line endings ("\n"), also on Windows.
        with args.output.open("w", encoding="utf-8", newline="") as handle:
            write_variants(handle)
        print(f"written: {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
