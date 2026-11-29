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

The tool works end to end: `phishing-analyzer analyze mail.eml` gives a score, a verdict, a
report and an exit code. The optional AI explanation is the next step.

| # | Milestone | State |
|---|---|---|
| 1 | Project skeleton: output format, command-line options, rule file | done |
| 2 | Email parser and header checks | done |
| 3 | SPF, DKIM and DMARC checks | done |
| 4 | Link, wording and attachment checks | done |
| 5 | Score and verdict, the three report formats, exit codes | done |
| 6 | Optional AI explanation, with tests against prompt injection | next |
| 7 | Optional reputation lookups (threat-intel services) | planned |
| 8 | Wazuh SIEM integration and documentation | planned |

## What the tool checks

Each check gives **indicators**: short, fixed IDs such as `SPF_FAIL`, each with a piece of
evidence that says why it fired.

| Area | What it looks for | Example indicators |
|---|---|---|
| Headers | Reply-To or Return-Path points to a different company than From; the display name says "PKO Bank Polski" but the address is not the bank's; the sender domain itself imitates a brand (`inpost-dostawa.test`) | `FROM_REPLYTO_MISMATCH`, `DISPLAY_NAME_SPOOF`, `SENDER_BRAND_LOOKALIKE` |
| Sender authentication | SPF, DKIM and DMARC fail, the domain has no DMARC policy, or two sources of the result disagree | `SPF_FAIL`, `DKIM_FAIL`, `DMARC_FAIL`, `DMARC_MISSING`, `AUTH_RESULT_MISMATCH` |
| Links | Link text shows one domain but leads to another; IP address instead of a name; punycode; short-link services; brand look-alikes such as `inpost-doplata.test` | `URL_TEXT_MISMATCH`, `URL_IP_HOST`, `URL_BRAND_LOOKALIKE` |
| Wording | Pressure ("within 24 hours"), threats ("your account will be blocked"), requests for passwords or payments ("BLIK code", "pay the fee") | `URGENCY_LANGUAGE`, `CREDENTIAL_REQUEST`, `PAYMENT_REQUEST` |
| Attachments | Programs and scripts, hidden double extensions (`invoice.pdf.exe`), Office files with macros, HTML files, archives | `ATTACH_DANGEROUS_EXT`, `ATTACH_DOUBLE_EXT`, `ATTACH_MACRO_OFFICE` |

All weights, keyword lists and limits are in one file:
[`src/phishing_analyzer/rules.yaml`](src/phishing_analyzer/rules.yaml). It is installed with the
package, so the result does not depend on the folder you start the tool from. To use other
rules, copy the file, change it and pass it with `--config my-rules.yaml`.

**How the score works.** Each indicator adds its weight (`AUTH_ALL_PASS` subtracts 10). The sum
is kept between 0 and 100. Below 30 is `clean`, 30 to 59 is `suspicious`, 60 or more is
`phishing`. A failed SPF or DMARC check that is based on a guessed sender address counts only
half.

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

Run this from the project folder with the virtual environment active. The test email is a fake
Polish parcel-fee scam; `--offline` means no network traffic at all.

```
phishing-analyzer analyze tests/fixtures/parcel_fee_pl.eml --offline
```

Output:

```
Verdict: PHISHING   score 100/100

Message
  File:        parcel_fee_pl.eml (sha256 41ce90ae6c3044ea...)
  From:        InPost <powiadomienia@inpost-dostawa.test>
  Reply-To:    -
  Return-Path: -
  Subject:     Twoja paczka czeka - wymagana dopłata
  Date:        Thu, 26 Nov 2026 12:40:00 +0000

Authentication
  SPF:    temperror (domain -, source none, confidence -)
  DKIM:   none (d=-, not aligned, source none)
  DMARC:  temperror (policy unknown, source none, confidence -)

Indicators (6)
   +30  SENDER_BRAND_LOOKALIKE: From: inpost-dostawa[.]test imitates 'inpost'
   +30  URL_BRAND_LOOKALIKE: inpost-doplata[.]test imitates 'inpost'
   +15  DISPLAY_NAME_SPOOF: display name refers to brand 'inpost', sender domain is inpost-dostawa.test
   +15  PAYMENT_REQUEST: matched: 'doplat*'; 'blik'
   +10  THREAT_LANGUAGE: matched: 'przesylka zostanie zwrocona'
   +10  URGENCY_LANGUAGE: matched: 'w ciagu 24 godzin'

URLs (1 found, 1 checked)
  hxxps://inpost-doplata[.]test/blik  [URL_BRAND_LOOKALIKE]

Attachments (0)
  none

Recommended action: block_sender
  Do not click links or open attachments. Report and block the sender; escalate to L2 if anyone already clicked or replied.
```

SPF and DMARC show `temperror` here only because `--offline` turns DNS off. Without
`--offline` the tool checks them for real.

Other test emails are in [`tests/fixtures/`](tests/fixtures/). For example,
`clean_newsletter.eml` gives `clean` with only `AUTH_ALL_PASS`: SPF, DKIM and DMARC all pass,
which lowers the score instead of raising it.

Links in the output are **defanged** (`hxxps://evil[.]example`) so nobody can open them by
accident. Text from the email (subject, sender, file names) is cleaned of control characters
before it is printed, so a hostile subject cannot clear or fake your terminal.

## Command line

```
phishing-analyzer analyze mail.eml
phishing-analyzer analyze mail.eml --format json --output result.json
phishing-analyzer analyze mail.eml --format jsonl --output events.jsonl
```

Three output formats from the same data:

- `text` (default): the short report above, for a person to read,
- `json`: the full result as one object, including every link and DKIM signature,
- `jsonl`: one short line per email, added to the end of a log file that a SIEM (Wazuh) reads.
  It has no email text and no links, only the verdict, score, indicator IDs and counts.

| Option | Meaning |
|---|---|
| `--format {text,json,jsonl}` | output format (default `text`) |
| `--output PATH` | write to a file; `jsonl` adds a line, the others replace the file |
| `--offline` | no network at all: no DNS lookups |
| `--config PATH` | use another rules file |
| `--include-excerpt` | add a short, cleaned piece of the email text |
| `--ai {off,auto,always}` | AI explanation (accepted now, works from milestone 6) |

Exit codes, so scripts can react to the result:

| Code | Meaning |
|---|---|
| `0` | clean |
| `10` | suspicious |
| `20` | phishing |
| `1` | bad input, options or rules file |
| `2` | internal error (a bug in the tool) |

Every result also has a `recommended_action`. It follows the verdict and is set in
`rules.yaml`: `clean` → `none`, `suspicious` → `manual_review` (an L1 analyst checks the mail by
hand), `phishing` → `block_sender`. `escalate_l2` is kept for confirmed incidents.

## Important design choices

These choices are made on purpose. Each one avoids a common mistake:

- **The receiving server's result comes first.** The mail server that received the email saw
  the real sender, so its SPF/DKIM/DMARC result (in the `Authentication-Results` header) counts
  for the score. The tool also checks for itself and reports it when the two disagree. Only the
  top header is trusted, because the sender can write fake headers below it.
- **Guessed results are marked and count less.** When the tool has to guess the sender IP from
  a `Received` header, the SPF result gets `confidence: "low"`, and a failure based on it adds
  only half of its weight to the score.
- **A typo of a brand name needs a reason.** A domain that contains a brand name
  (`pkobp-login.test`, also split by a hyphen: `pko-bp-alerts.test`) is always reported. A domain that is only one or two letters away from
  one (`pkopb-login.test`, `minted.example` vs Vinted) is reported only when the email names the
  brand or asks for a login, a payment or quick action. Otherwise ordinary words such as
  "apply" (Apple) or "minted" would be called fakes. Swapped letters count as one typo, and
  names of 8 or more letters allow two typos.
- **One broken check does not stop the analysis.** If one check fails on unusual input, the
  others still run, and the result lists the problem in `errors` (`error_count` in `jsonl`).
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
  but the result shows how many were found and how many were checked (`urls_total`,
  `urls_analyzed`), and `URL_LIMIT_EXCEEDED` adds 10 points: hiding one bad link behind
  hundreds of harmless ones is itself a warning sign.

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
| `src/phishing_analyzer/` | the code; `analyzers/` holds one file per check, `pipeline.py` runs them all, `scoring.py` decides the verdict, `report/` prints the result |
| `src/phishing_analyzer/rules.yaml` | all weights, lists and limits |
| `tests/` | tests; `tests/fixtures/` holds the test emails |
