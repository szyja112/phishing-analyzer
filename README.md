# Phishing Email Analyzer

A command-line tool that looks at **one email file** (`.eml`) and tells you how likely it is to
be phishing.

It checks the things a security analyst would check by hand:

- who really sent the mail, and whether the sender's domain allows it (SPF, DKIM, DMARC),
- whether the headers contradict each other,
- where the links really go,
- what the text asks you to do (in Polish and English),
- what the attachments are.

Every finding has a weight. The weights add up to a **score from 0 to 100**, and the score gives
a **verdict**: `clean`, `suspicious` or `phishing`. The verdict comes only from these fixed rules,
so the same email always gets the same result, and every point can be explained.

Later, an AI model can add a short explanation for borderline cases. The AI only gives advice:
it can never change the score or the verdict.

## Project status

This is a work in progress. The analysis checks already work, but the final
`phishing-analyzer analyze` command does not give a verdict yet. Until milestone 5 it stops
with exit code `2` for any file. You can already run every check from Python (see
[Try it](#try-it)).

| # | Milestone | State |
|---|---|---|
| 1 | Project skeleton: output format, command-line options, rule file | done |
| 2 | Email parser and header checks | done |
| 3 | SPF, DKIM and DMARC checks | done |
| 4 | Link, wording and attachment checks | done |
| 5 | Score and verdict, the three report formats, exit codes | next |
| 6 | Optional AI explanation, with tests against prompt injection | planned |
| 7 | Optional reputation lookups (threat-intel services) | planned |
| 8 | Wazuh SIEM integration and documentation | planned |

## What the tool checks

Each check gives **indicators**: short, fixed IDs such as `SPF_FAIL`, each with a piece of
evidence that says why it fired.

| Area | What it looks for | Example indicators |
|---|---|---|
| Headers | Reply-To or Return-Path points to a different company than From; the display name says "PKO Bank Polski" but the address is not the bank's | `FROM_REPLYTO_MISMATCH`, `DISPLAY_NAME_SPOOF` |
| Sender authentication | SPF, DKIM and DMARC fail, the domain has no DMARC policy, or two sources of the result disagree | `SPF_FAIL`, `DKIM_FAIL`, `DMARC_FAIL`, `DMARC_MISSING`, `AUTH_RESULT_MISMATCH` |
| Links | Link text shows one domain but leads to another; IP address instead of a name; punycode; short-link services; brand look-alikes such as `inpost-doplata.test` | `URL_TEXT_MISMATCH`, `URL_IP_HOST`, `URL_BRAND_LOOKALIKE` |
| Wording | Pressure ("within 24 hours"), threats ("your account will be blocked"), requests for passwords or payments ("BLIK code", "pay the fee") | `URGENCY_LANGUAGE`, `CREDENTIAL_REQUEST`, `PAYMENT_REQUEST` |
| Attachments | Programs and scripts, hidden double extensions (`invoice.pdf.exe`), Office files with macros, HTML files, archives | `ATTACH_DANGEROUS_EXT`, `ATTACH_DOUBLE_EXT`, `ATTACH_MACRO_OFFICE` |

All weights, keyword lists and limits are in one file: [`config/rules.yaml`](config/rules.yaml).
You change the rules there, not in the code.

## Install

You need Python 3.11 or newer.

```
python -m venv .venv
# Windows:  .\.venv\Scripts\Activate.ps1
# Linux:    . .venv/bin/activate
pip install -e ".[dev]"
```

On Debian, the `python3-venv` package must be installed first.

## Try it

Run this from the project folder with the virtual environment active. It runs every finished
check on a test email (a fake Polish parcel-fee scam) and prints the indicators. It sends no
network traffic.

```python
from pathlib import Path

import yaml

from phishing_analyzer.analyzers import attachments, auth, content, headers, urls
from phishing_analyzer.dns_resolver import DnsResolver
from phishing_analyzer.domains import load_brands
from phishing_analyzer.parser import parse_file

rules = yaml.safe_load(Path("config/rules.yaml").read_text(encoding="utf-8"))
brands = load_brands(rules["brands"])
email = parse_file(Path("tests/fixtures/parcel_fee_pl.eml"), max_bytes=25 * 1024 * 1024)

# offline=True: no DNS queries at all. Set it to False to check SPF/DKIM/DMARC for real.
resolver = DnsResolver(timeout=3, offline=True)
_, auth_findings = auth.analyze(email, resolver, auth.AuthSettings(), offline=True)
_, url_findings, _ = urls.analyze(
    email, brands, urls.UrlSettings.from_config(rules["urls"], rules["limits"])
)
_, file_findings = attachments.analyze(
    email, attachments.AttachmentSettings.from_config(rules["attachments"])
)

findings = (
    headers.analyze(email, brands)
    + auth_findings
    + url_findings
    + content.analyze(email, content.load_rules(rules["content"]))
    + file_findings
)
for finding in findings:
    print(f"{finding.id}: {finding.evidence}")
```

Expected output:

```
DISPLAY_NAME_SPOOF: display name refers to brand 'inpost', sender domain is inpost-dostawa.test
URL_BRAND_LOOKALIKE: inpost-doplata[.]test imitates 'inpost'
URGENCY_LANGUAGE: matched: 'w ciagu 24 godzin'
THREAT_LANGUAGE: matched: 'przesylka zostanie zwrocona'
PAYMENT_REQUEST: matched: 'doplat*'; 'blik'
```

Other test emails are in [`tests/fixtures/`](tests/fixtures/). For example,
`clean_newsletter.eml` gives only `AUTH_ALL_PASS`: SPF, DKIM and DMARC all pass, which lowers
the score instead of raising it.

Links in the output are **defanged** (`hxxps://evil[.]example`) so nobody can open them by
accident.

## Planned command line (milestone 5)

```
phishing-analyzer analyze mail.eml
phishing-analyzer analyze mail.eml --format json --output result.json
phishing-analyzer analyze mail.eml --format jsonl --output events.jsonl
```

Three output formats from the same data:

- `text`: a short report for a person to read,
- `json`: the full result as one object,
- `jsonl`: one short line per email, added to the end of a log file that a SIEM (Wazuh) reads.

Main options: `--offline` (no network at all), `--ai {off,auto,always}`, `--config PATH`.

Exit codes, so scripts can react to the result: `0` clean, `10` suspicious, `20` phishing,
`1` bad input or options, `2` internal error.

## Important design choices

These choices are made on purpose. Each one avoids a common mistake:

- **The receiving server's result comes first.** The mail server that received the email saw
  the real sender, so its SPF/DKIM/DMARC result (in the `Authentication-Results` header) counts
  for the score. The tool also checks for itself and reports it when the two disagree. Only the
  top header is trusted, because the sender can write fake headers below it.
- **Guessed results are marked.** When the tool has to guess the sender IP from a `Received`
  header, the SPF result gets `confidence: "low"`.
- **"DNS did not answer" is not "fail".** Network problems give `temperror` instead of a
  failure, so a slow DNS server does not make a good email look bad.
- **Expired DKIM signatures are skipped.** Some services sign emails for only a few hours. An
  old saved email with an expired signature is not proof of a fake, so the signature is ignored,
  not counted as failed. A signature that "expires" before it was made still counts as bad.
- **Whitelists must be checked by hand.** The brand list and the list of mail tracking services
  in `rules.yaml` turn warnings off for the domains they contain. A wrong entry there can hide
  real phishing, so every domain must be verified before it is added. Free mail services such as
  `gmail.com` are never on the brand list, because anyone can create an account there.
- **A brand link through a mailing service is still suspicious.** Newsletters often send links
  through tracking services, so those are allowed. But if the link text shows a brand domain
  (for example `pkobp.pl`), it is reported anyway: a real bank does not send links through
  someone else's mailing account.
- **Skipped links are visible.** If an email has more than 500 links, the rest is not checked,
  but the result shows how many were found and how many were checked.

## Safety

- The tool **never opens links** from an email and **never opens or runs attachments**. It only
  reads their names and types. The only network traffic is DNS lookups, and `--offline` turns
  even those off.
- Tests use made-up emails with test domains (`example.com`, `.test`, `.invalid`) and never use
  the network.
- No secrets are stored in the repository, not even test keys. DKIM tests create a temporary key
  in memory. API keys belong in a local `.env` file (see [`.env.example`](.env.example)).
- Real phishing samples belong in the `samples/` folder. Git ignores this folder, so the samples
  never reach the repository. Analyze real phishing only in an isolated environment.

## Development

```
pytest
ruff check .
```

| Folder | Content |
|---|---|
| `src/phishing_analyzer/` | the code; `analyzers/` holds one file per check |
| `config/rules.yaml` | all weights, lists and limits |
| `tests/` | tests; `tests/fixtures/` holds the test emails |
