# Phishing Email Analyzer

A command-line tool that analyzes a single `.eml` file for phishing. It checks headers,
SPF/DKIM/DMARC, URLs, wording (Polish and English) and attachments, computes a rule-based score
and verdict, and can optionally ask an LLM for an advisory, analyst-style explanation.

Output formats: a readable `text` report for an analyst, a full `json` object, and a compact
`jsonl` event line for a SIEM (Wazuh). The verdict and the exit code always come from the rules;
the LLM can only add an opinion next to them.

## Status

Work in progress. The end-to-end `analyze` command does not produce a verdict yet: until the
analysis pipeline exists (milestone 5) it exits with code `2` for any existing file.

| Milestone | Scope | State |
|---|---|---|
| 1 | Project scaffold, output models (`models.py`), CLI skeleton, `rules.yaml` weights | done |
| 2 | `.eml` parser, domain helpers, header analyzer, brand list | done |
| 3 | SPF, DKIM, DMARC (`dns_resolver.py`, `auth.py`) with mocked DNS in tests | planned |
| 4 | URL, wording and attachment analyzers | planned |
| 5 | Scoring, pipeline, `text` / `json` / `jsonl` renderers, exit codes | planned |
| 6 | Optional advisory LLM explanation with prompt-injection tests | planned |
| 7 | Optional threat-intel reputation lookups | planned |
| 8 | Wazuh integration and documentation | planned |

### What works today

- **Parser** (`parser.py`): reads one `.eml`, rejects files over the size limit before reading,
  keeps the raw bytes and their SHA-256, decodes broken charsets without crashing (problems are
  recorded in `errors`) and hashes attachments in memory without ever saving or opening them.
- **Domain helpers** (`domains.py`): organizational domain from the bundled Public Suffix List
  (no network), URL defanging (`hxxps://evil[.]example`), edit distance, look-alike character
  mapping, Polish diacritics normalization and whole-word keyword matching.
- **Header analyzer** (`analyzers/headers.py`) raises:
  - `FROM_REPLYTO_MISMATCH` and `FROM_RETURNPATH_MISMATCH`: different organizational domains
    (`mail.example.com` and `example.com` count as the same organization);
  - `DISPLAY_NAME_SPOOF`: the display name names a known brand while the sender domain is not
    on that brand's whitelist, or it shows an address from another domain.
- **Rules** (`config/rules.yaml`): weights, categories and descriptions for every indicator,
  score thresholds, input limits and the brand whitelist.

## Install

Requires Python 3.11 or newer.

```
python -m venv .venv
# Windows: .\.venv\Scripts\Activate.ps1    Debian: . .venv/bin/activate
pip install -e ".[dev]"
```

On Debian the venv needs the `python3-venv` package.

## Try the header analyzer

Run `python` from the repository root with the venv active:

```python
import yaml
from pathlib import Path
from phishing_analyzer.parser import parse_file
from phishing_analyzer.domains import load_brands
from phishing_analyzer.analyzers import headers

brands = load_brands(
    yaml.safe_load(Path("config/rules.yaml").read_text(encoding="utf-8"))["brands"]
)
email = parse_file(Path("tests/fixtures/spoofed_auth_fail.eml"), max_bytes=25 * 1024 * 1024)
for f in headers.analyze(email, brands) or ["(no header indicators)"]:
    print(f if isinstance(f, str) else f"{f.id}: {f.evidence}")
```

Expected for this fixture: `FROM_REPLYTO_MISMATCH`, `FROM_RETURNPATH_MISMATCH` and
`DISPLAY_NAME_SPOOF`. `tests/fixtures/clean_newsletter.eml` gives no header indicators.

## Planned usage

```
phishing-analyzer analyze mail.eml
phishing-analyzer analyze mail.eml --format json --output result.json
phishing-analyzer analyze mail.eml --format jsonl --output events.jsonl
```

Options: `--format {text,json,jsonl}`, `--output PATH` (`jsonl` appends one line, the other
formats overwrite), `--config PATH`, `--offline` (no network at all), `--ai {off,auto,always}`,
`--include-excerpt`. The options are parsed today; the analysis behind them arrives in
milestone 5.

Exit codes: `0` clean, `10` suspicious, `20` phishing, `1` input/usage/config error,
`2` internal error.

## Brand whitelist

`config/rules.yaml` lists brands that phishers imitate (Polish banks, couriers, `gov.pl`,
large online services). Each brand has `keywords` matched in the display name and either
`domains` (legitimate organizational domains, subdomains included) or `domain_suffixes` for
public suffixes such as `gov.pl`, where every `x.gov.pl` is its own organizational domain.

This is a whitelist: a wrong domain on it hides real phishing. Add a domain only after
verifying that the brand owns it. Free mailbox domains (`gmail.com`, `outlook.com`,
`icloud.com`) and `onmicrosoft.com` are deliberately not listed, because anyone can register
an account there.

## Development

```
pytest
ruff check .
```

Layout: `src/phishing_analyzer/` (code), `config/rules.yaml` (all tunable rules),
`tests/` with synthetic fixtures in `tests/fixtures/`.

## Safety

- The tool never makes HTTP requests to URLs found in an email and never opens or executes
  attachments.
- Tests use synthetic fixtures with harmless domains (`example.com`, `.test`, `.invalid`) and
  do not touch the network.
- No keys or secrets are committed, including test keys: DKIM tests will generate their key at
  runtime. API keys belong in `.env` (gitignored); see `.env.example`.
- Real phishing samples belong in `samples/` (gitignored) and should be analyzed only in an
  isolated environment.
