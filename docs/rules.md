# Rules and weights

Every indicator, its points and the reason for them. The values come from
[`rules.yaml`](../src/phishing_analyzer/rules.yaml); a test (`tests/test_docs.py`) checks that
this table and the file agree. The weights are starting values chosen by reasoning, not
measured on a large set of real mail.

## How the score becomes a verdict

- Every indicator found in the mail adds its weight once, however many links or attachments
  trigger it. The sum is kept between 0 and 100.
- Below 30: `clean`. 30 to 59: `suspicious`. 60 or more: `phishing`.
- `REPUTATION_HASH_MALICIOUS` (known malware) gives `phishing` whatever the sum is.
- SPF and DMARC failures based on a guessed sender IP count with half of their weight.

## The idea behind the numbers

- **Deliberate deception alone is worth a look.** A fake link text, a look-alike domain or a
  hidden double extension (30 or more) reaches `suspicious` on its own.
- **Weak or common signs only add up.** Urgent wording, an http link or a short link (5-15)
  appear in honest mail every day. They change the verdict only together with other signs.
- **Authentication is strong but not certain.** Forwarding breaks SPF and a saved file can
  break DKIM, so no single auth failure reaches `suspicious` alone; DMARC fail (25) comes
  closest.
- **The AI never adds points.** Its opinion is shown next to the result, the score comes only
  from this table.

## Indicators

| Indicator | Category | Weight | MITRE ATT&CK | Why this weight |
|---|---|---|---|---|
| `SPF_FAIL` | auth | 20 | - | The sending server is not allowed to send for the domain. Strong, but forwarded mail fails SPF too, so it does not reach `suspicious` alone. |
| `SPF_SOFTFAIL` | auth | 10 | - | The owner says "probably not allowed": half of a hard fail. |
| `DKIM_FAIL` | auth | 20 | - | A signature exists but does not match. A saved mail may have been re-encoded by the mail client, so it is not weighted higher. |
| `DMARC_FAIL` | auth | 25 | T1684.002 | Neither SPF nor DKIM passed for the From domain: the strongest sign that the From address is forged. |
| `DMARC_MISSING` | auth | 5 | - | Many small, honest domains have no DMARC, so only a small push. |
| `AUTH_RESULT_MISMATCH` | auth | 10 | - | The server's result and the tool's own check disagree: a forged header or a re-encoded mail. Worth a look, not proof. |
| `AUTH_ALL_PASS` | auth | -10 | - | A small bonus for a fully authenticated sender. Dropped when a look-alike or spoofing indicator fired, because attackers pass all three checks with their own domains. |
| `FROM_REPLYTO_MISMATCH` | headers | 15 | - | Answers go to another organization than the sender: a classic of fraud. Help desks do it too, hence not more. |
| `FROM_RETURNPATH_MISMATCH` | headers | 10 | - | Mailing services use their own bounce domains all the time, so it is weak. |
| `DISPLAY_NAME_SPOOF` | headers | 15 | T1684.001 | The name says "PKO Bank Polski" but the address is not the bank's. Strong with other signs, ambiguous alone. |
| `SENDER_BRAND_LOOKALIKE` | headers | 30 | T1684.001, T1583.001 | A sender domain registered to imitate a brand is deliberate deception, and it passes SPF/DKIM/DMARC easily. Reaches `suspicious` alone. |
| `URL_TEXT_MISMATCH` | url | 30 | T1566.002 | The visible link says one place and leads to another: deliberate deception. Reaches `suspicious` alone. |
| `URL_IP_HOST` | url | 25 | T1566.002 | Real companies link to names, not to raw IP addresses. |
| `URL_PUNYCODE` | url | 20 | T1566.002, T1583.001 | Punycode can hide look-alike letters (Cyrillic `а` in a brand name). Also used by real non-Latin domains. |
| `URL_BRAND_LOOKALIKE` | url | 30 | T1566.002, T1583.001 | A link domain that imitates a brand: as strong as a look-alike sender. |
| `URL_SHORTENER` | url | 10 | T1566.002 | Hides the real target; also used by honest marketing. |
| `URL_SUSPICIOUS_TLD` | url | 10 | T1566.002 | Cheap or often abused top-level domains. A statistical hint, hence low. |
| `URL_USERINFO_AT` | url | 20 | T1566.002 | `https://bank.example@evil.example` makes the real host hard to see. Almost never legitimate. |
| `URL_MANY_SUBDOMAINS` | url | 10 | T1566.002 | A long chain hides the real domain at the end. Some CDNs do it too. |
| `URL_NO_TLS` | url | 5 | - | Plain http. Very common in old newsletters, so only 5. |
| `URL_LIMIT_EXCEEDED` | url | 10 | - | More links than the tool checks: a bad link can hide among hundreds of good ones. |
| `DOMAIN_YOUNG` | url | 25 | - | Reserved for a domain-age check (not implemented yet, the tool never raises it). |
| `BODY_PASSWORD_FORM` | url | 20 | T1598 | A password field inside the mail itself: credential theft without even a link. |
| `URGENCY_LANGUAGE` | content | 10 | - | Pressure to act now. Real mails use it too, so it only adds to other signs. |
| `THREAT_LANGUAGE` | content | 10 | - | Threats of blocking or legal action. Same reasoning as urgency. |
| `CREDENTIAL_REQUEST` | content | 15 | T1598 | Asks for a login, password or PIN: the goal of most phishing. |
| `PAYMENT_REQUEST` | content | 15 | - | Asks for money, a small fee or a BLIK code: the goal of the Polish parcel scams. |
| `PROMPT_INJECTION_TEXT` | content | 20 | - | An honest mail never gives orders to an AI. Text that does tries to fool automated analysis. |
| `ATTACH_DANGEROUS_EXT` | attachment | 30 | T1566.001 | Programs and scripts are almost never sent by honest mail. |
| `ATTACH_DOUBLE_EXT` | attachment | 35 | T1566.001 | `invoice.pdf.exe` hides a program behind a document name: deliberate deception, the highest attachment weight. |
| `ATTACH_MACRO_OFFICE` | attachment | 25 | T1566.001 | Macro documents are a common way to start malware. |
| `ATTACH_HTML` | attachment | 20 | T1566.001, T1598.002 | HTML or SVG attachments are often local fake login pages. |
| `ATTACH_ARCHIVE` | attachment | 10 | T1566.001 | Archives hide their content from scanners; also very common in honest mail. |
| `REPUTATION_HASH_MALICIOUS` | reputation | 60 | T1566.001 | The attachment is known malware. Also a hard override: the verdict is `phishing` whatever else the mail looks like. |
| `REPUTATION_HASH_SUSPICIOUS` | reputation | 20 | T1566.001 | Only a few antivirus engines flag the file: often a false positive. |
| `REPUTATION_DOMAIN_LISTED` | reputation | 40 | T1566.002 | Malware links on the same host are online right now. No override: shared hosts get listed too. |
| `REPUTATION_DOMAIN_HISTORY` | reputation | 15 | T1566.002 | The host had malware links in the past only. |

## MITRE ATT&CK techniques

Shown only for `suspicious` and `phishing` mails. A bad mail whose indicators have no
technique gets the parent T1566. IDs and names checked on attack.mitre.org (ATT&CK v20.1).

| ID | Name |
|---|---|
| T1566 | Phishing |
| T1566.001 | Phishing: Spearphishing Attachment |
| T1566.002 | Phishing: Spearphishing Link |
| T1598.002 | Phishing for Information: Spearphishing Attachment |
| T1598 | Phishing for Information |
| T1583.001 | Acquire Infrastructure: Domains |
| T1684.001 | Social Engineering: Impersonation |
| T1684.002 | Social Engineering: Email Spoofing |
