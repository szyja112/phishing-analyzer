# Wazuh setup

How the analyzer's results reach the [Wazuh](https://wazuh.com/) SIEM, and how to check that
it works. The files are in [`deploy/`](../deploy/).

## How it works

```
phishing-analyzer ──appends one line──> events.jsonl ──read by──> Wazuh agent
                                                                       │
                                     alert in the dashboard <── Wazuh manager (rules)
```

- The tool never talks to Wazuh. It only adds one JSON line per mail to a log file
  (`--format jsonl --output <file>`). The line has no mail text and no live links.
- The **agent** on the same machine reads that file (`log_format json`) and sends each line to
  the manager.
- The **manager** turns each line into an alert with the rules in `local_rules.xml`.

## Files

| File | Where it goes | What it does |
|---|---|---|
| [`deploy/wazuh/local_rules.xml`](../deploy/wazuh/local_rules.xml) | manager: `/var/ossec/etc/rules/local_rules.xml` | the alert rules |
| [`deploy/wazuh/localfile.xml`](../deploy/wazuh/localfile.xml) | agent: inside `<ossec_config>` of its `ossec.conf` | read the event log as JSON |
| [`deploy/logrotate/phishing-analyzer`](../deploy/logrotate/phishing-analyzer) | `/etc/logrotate.d/` | a new log file every day, 14 days kept |
| [`deploy/wazuh/test_events.jsonl`](../deploy/wazuh/test_events.jsonl) | nowhere: for `wazuh-logtest` | six made-up lines, one per rule |

The event log path `/var/log/phishing-analyzer/events.jsonl` is an example. Use the same path
in the tool, in `localfile.xml` and in the logrotate file.

## Rules

| Rule | Level | When | MITRE in the rule |
|---|---|---|---|
| 100100 | 0 | every line of the tool (base rule, no alert on its own) | |
| 100101 | 3 | `clean` (shows that the tool works) | |
| 100102 | 5 | `clean`, but `error_count` is not 0: a check failed, the result may be incomplete | |
| 100103 | 7 | `suspicious`: an analyst checks the mail by hand | T1566 |
| 100104 | 8 | `suspicious`, and the advisory AI suggests a more severe verdict | T1566 |
| 100105 | 10 | `phishing` | T1566 |
| 100106 | 12 | `phishing` with a known malware attachment (`malware_attachment` is true) | T1566.001 |

Why it is built this way:

- **One base rule, children by verdict.** Wazuh reports the deepest child that matches, so a
  phishing event with malware ends at 100106 (12), not at 100105 (10). 100106 is a child of
  100105 on purpose: malware always means `phishing` (hard override in `rules.yaml`).
- **The alert title never contains the subject.** The subject is written by the attacker.
  Titles use only values the tool computed: verdict, score and sender domain. A mail without
  a sender domain shows `unknown` (schema 1.3; older versions showed `null`).
- **A flat field for malware.** 100106 matches `malware_attachment`, a plain true/false, not
  an item inside the `indicators` list.
- **"Not 0" without character classes.** Wazuh's default regex type (OS_Regex) has no `[1-9]`,
  so 100102 uses `negate="yes"` on `^0$`.
- **The concrete techniques travel in the event.** The rules carry a fixed MITRE ID, and the
  event itself has `mitre_techniques` (for example `T1566.002`, `T1684.001`), which Wazuh
  shows as `data.mitre_techniques`.

## Setup

Linux, with `sudo`.

**Manager**

1. Back up the rules file:
   `sudo cp /var/ossec/etc/rules/local_rules.xml ~/local_rules.xml.bak`
2. Check that rule IDs 100100-100106 are free:
   `sudo grep -n 'rule id="1001' /var/ossec/etc/rules/local_rules.xml`
3. Add the `<group name="phishing_analyzer,"> ... </group>` block from `local_rules.xml` to the
   end of `/var/ossec/etc/rules/local_rules.xml`. Do not keep an older copy of these rules with
   other IDs: two base rules would catch the same events.
4. Test (next section), then restart: `sudo systemctl restart wazuh-manager`

**Agent** (the machine where the tool runs)

1. Put the `<localfile>` block from `localfile.xml` inside `<ossec_config>` of the agent's
   `ossec.conf`. Only one block for this file, or every line is sent twice.
2. Create the log folder and give it to the user that runs the tool:
   `sudo mkdir -p /var/log/phishing-analyzer`
3. Restart the agent: `sudo systemctl restart wazuh-agent`

**Logrotate**

Copy `deploy/logrotate/phishing-analyzer` to `/etc/logrotate.d/`, replace the placeholder user
`phishing` with the user and group that run the tool, and check it:
`sudo logrotate -d /etc/logrotate.d/phishing-analyzer`

**Run the tool**

Without `sudo`: with `sudo` the tool would look for its env file in `/root`.

```
phishing-analyzer analyze mail.eml --format jsonl --output /var/log/phishing-analyzer/events.jsonl
```

## Test with wazuh-logtest

On the manager, `wazuh-logtest` checks rules right after they are saved, without a restart.

1. `sudo /var/ossec/bin/wazuh-logtest`
2. Paste the lines of `deploy/wazuh/test_events.jsonl` one by one:

| Line | Event | Expected rule | Level |
|---|---|---|---|
| 1 | clean | 100101 | 3 |
| 2 | clean, `error_count` 2 | 100102 | 5 |
| 3 | suspicious | 100103 | 7 |
| 4 | suspicious, `ai_disagrees` true | 100104 | 8 |
| 5 | phishing | 100105 | 10 |
| 6 | phishing, `malware_attachment` true | 100106 | 12 |

3. In "Phase 2: Completed decoding" the decoder must be `json`. In "Phase 3: Completed
   filtering (rules)" check the rule ID, the level and that `$(from_domain)` and `$(score)`
   were filled in.

Lines 4 and 6 depend on how Wazuh writes JSON `true`. The rules expect the text `true`, and
the lab test below confirmed it.

The automatic tests (`tests/test_wazuh_rules.py`) check the same table with a small simulator
that turns JSON `true`/`false` into the text `true`/`false`, as Wazuh does.

## Result in the lab (2026-12-02)

The rules ran in a home lab: a Wazuh manager (wazuh-logtest v4.14.10) and one agent on the
Debian machine with the tool, fed with the test mails from `tests/fixtures/`.

| What | Seen |
|---|---|
| Events in the dashboard (filter `rule.groups: phishing_analyzer`) | 24 in 15 minutes |
| Rules that fired from real runs | 100101 (3), 100102 (5), 100103 (7), 100105 (10) |
| Rules confirmed with wazuh-logtest | 100104 (8) with test line 4, 100106 (12) with test line 6 |
| Example titles | "phishing mail from pko-bp-alerts.test, score 100"; "suspicious mail from kurier-dostawa.test, score 30, manual review needed"; "clean mail from example.com, but the analysis had 1 errors" |
| MITRE | dashboard panel "Phishing" (T1566); logtest of 100106 shows T1566.001 "Spearphishing Attachment", tactic "Initial Access" |
| Exit codes of the 12 test mails | as expected: 0 clean, 10 suspicious, 20 phishing |
| `--reputation` with real keys | URLhaus answered for both hosts of the parcel mail (`not_found`); the second run took them from the cache |

How Wazuh decodes the jsonl line (Phase 2 of wazuh-logtest):

| JSON value | Shown by Wazuh as | Used by |
|---|---|---|
| `true` / `false` | the text `'true'` / `'false'` | 100104 (`ai_disagrees`), 100106 (`malware_attachment`) |
| numbers | text, e.g. `'45'`, `'0'` | 100102 (`error_count` not `^0$`) |
| `null` | the text `'null'` | the reason for `unknown` in `from_domain` |
| lists of strings | one text, e.g. `"['URL_IP_HOST', 'PAYMENT_REQUEST']"` | not used by any rule |

### Screenshots

The Threat Hunting dashboard, filtered to this tool's rules. Levels 3, 5, 7 and 10 appear and
the MITRE panel shows T1566 Phishing:

![Wazuh dashboard with the analyzer's alerts](images/wazuh-dashboard.webp)

The events list: one alert per analyzed mail, with the rule ID, the level and the title built
from the verdict, the sender domain and the score:

![Wazuh events list with the analyzer's alerts](images/wazuh-events.webp)

One title in the list reads "clean mail from null": the lab ran a version from before schema
1.3, which wrote `null` for a mail without a From address. Since 1.3 it is `unknown`.

wazuh-logtest with test line 4 (suspicious, the AI suggests phishing) reaches 100104, level 8:

![wazuh-logtest reaching rule 100104](images/logtest-100104.png)

wazuh-logtest with test line 6 (known malware attachment) reaches 100106, level 12, with
T1566.001:

![wazuh-logtest reaching rule 100106](images/logtest-100106.png)

The tool in the lab: the offline report of the parcel scam, the same mail with `--reputation`
(real URLhaus lookups, `DMARC_MISSING` because DNS is on), and the exit codes of all test
mails:

![Offline report in the lab](images/lab-report-offline.png)

![Report with reputation lookups in the lab](images/lab-report-reputation.png)

![Exit codes of the test mails](images/lab-exit-codes.png)