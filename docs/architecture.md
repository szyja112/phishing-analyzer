# Architecture

How one `.eml` file becomes a verdict, which part of the code does what, and where the tool
touches the outside world.

## Flow of one analysis

The steps run in this order (`pipeline.analyze`):

1. `parser.py` reads the `.eml`: headers, text and HTML bodies, links, attachment hashes.
2. `content.py` checks the wording (Polish and English) and prompt-injection text.
3. The look-alike context is built: which brands the mail names, which lures it uses.
4. `headers.py` checks From, Reply-To and Return-Path, spoofed display names and look-alike
   sender domains.
5. `auth.py` checks SPF, DKIM and DMARC.
6. `urls.py` checks every link, including brand look-alikes.
7. `attachments.py` checks attachment names and types (the files are never opened).
8. `reputation.py` (only with `--reputation`) looks up attachment hashes and hosts.
9. `scoring.py` adds the weights from `rules.yaml` and decides the score, the verdict, the
   recommended action and the MITRE techniques.
10. `ai_triage.py` (optional) adds the AI's advice (`ai_analysis`). It cannot change anything
    from step 9.
11. `report/` prints the result as `text`, `json` or `jsonl`.

The order matters in two places:

- **Wording before links and senders.** A domain one letter away from a brand
  (`pkopb-login.test`) is reported only if the mail names the brand or asks for a login, a
  payment or quick action. So `content.py` runs first and its result is the "context".
- **Score before AI.** The verdict, the score and the exit code are final before the AI step
  starts. The AI can only add its opinion (`ai_analysis`), never change the result.

## Modules

| File | Job |
|---|---|
| `cli.py` | arguments, the per-user env file, rendering, exit codes. No analysis logic. |
| `pipeline.py` | runs the whole analysis (`analyze(path, options)`), so another program can reuse it without the command line. A crashing check is caught: it adds a line to `errors` and the rest still runs. |
| `models.py` | the output contract (pydantic models). Every format is built from it. |
| `rules.yaml` | all weights, thresholds, word lists, brands, limits and MITRE techniques. |
| `parser.py` | reads the `.eml` with a size limit, keeps the raw bytes for DKIM, hashes attachments without saving or opening them. |
| `domains.py` | domain helpers: organizational domain, defanging, cleaning text for the terminal, look-alike search. |
| `dns_resolver.py` | the only place that starts DNS queries, so `--offline` and the tests can switch DNS off in one place. |
| `analyzers/` | one file per area: `headers`, `auth`, `urls`, `content`, `attachments`, `reputation`. Each returns findings (`id` + `evidence`) without weights. |
| `scoring.py` | the only place that decides the verdict. |
| `excerpt.py` | a short cleaned piece of the text (for `--include-excerpt` and, masked, for the AI). |
| `ai_triage.py` | optional explanation by a Claude model. |
| `report/` | `text.py`, `json_report.py` (json and jsonl). |

## Trust boundaries

Everything that comes from outside is treated as hostile, also the answers of the services
the tool asks. These are the places where data enters or leaves the tool:

| Boundary | What crosses it | Protection |
|---|---|---|
| Mail → tool | the whole `.eml` | size limit, link limit, no links opened, attachments never opened, control characters removed before printing |
| Tool → DNS | domain names | off with `--offline`; a DNS failure is `temperror`, never `fail` |
| Tool → AI | verdict, indicators, sender domain, subject, a masked excerpt | mail data in one closed JSON block; the answer is cleaned and capped; advice only |
| Tool → abuse.ch / VirusTotal | attachment hashes, host names (never to VirusTotal) | HTTPS with a checked certificate, fixed addresses, no redirects, time limits, per-mail limits |
| Env file → tool | API keys | read only from the user profile, only four known keys; a `.env` in the current folder is ignored |
| Tool → Wazuh | one jsonl line per mail | no mail text, no live links, the subject never in an alert title |

## Output formats

| Format | For | Notes |
|---|---|---|
| `text` | an analyst at the terminal | about 40 lines, links defanged, no colours when not a terminal |
| `json` | scripts, storage | the full result with every link, DKIM signature and lookup |
| `jsonl` | Wazuh | one flat line, appended to the log file |

Exit codes: `0` clean, `10` suspicious, `20` phishing, `1` wrong input or rules file, `2` a bug
in the tool. Examples of all three formats are in [`examples/`](examples/).
