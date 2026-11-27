# Phishing Email Analyzer

A command-line tool that analyzes a single `.eml` file for phishing. It checks headers,
SPF/DKIM/DMARC, URLs, wording (Polish and English) and attachments, computes a rule-based score
and verdict, and can optionally ask an LLM for an advisory, analyst-style explanation.

Output formats: a readable `text` report for an analyst, a full `json` object, and a compact
`jsonl` event line for a SIEM (Wazuh).

> Status: work in progress (milestone 1: project scaffold). The analysis itself is not
> implemented yet.

## Install

```
python -m venv .venv
# Windows: .\.venv\Scripts\Activate.ps1    Debian: . .venv/bin/activate
pip install -e ".[dev]"
```

On Debian the venv needs the `python3-venv` package.

## Usage

```
phishing-analyzer analyze mail.eml
phishing-analyzer analyze mail.eml --format json --output result.json
phishing-analyzer analyze mail.eml --format jsonl --output events.jsonl
```

Exit codes: `0` clean, `10` suspicious, `20` phishing, `1` input/usage/config error,
`2` internal error.

## Development

```
pytest
ruff check .
```

The tool never makes HTTP requests to URLs found in an email and never opens attachments.
Tests use synthetic fixtures only and do not touch the network.
