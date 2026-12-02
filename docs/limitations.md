# Known limitations

Things the tool does not do, or does only partly, on purpose or for now. Each entry says what
happens in practice, so an analyst knows how far to trust a result.

## Hidden text in HTML (`PROMPT_INJECTION_TEXT`)

The "(hidden in HTML)" note in the evidence is added only for text hidden in ways visible in
the element itself:

- HTML comments (`<!-- ... -->`),
- inline styles: `display:none`, `visibility:hidden`, `font-size:0`, `opacity:0`,
- the `hidden` attribute.

**Not recognized as hidden:**

- CSS classes defined elsewhere, e.g. `<style>.x{display:none}</style>` with
  `<div class="x">`, or a stylesheet linked from outside (the tool never loads it anyway);
- text in the same colour as the background (`color:#fff` on white);
- text moved off-screen (`position:absolute; left:-9999px`) or squeezed to zero width/height.

**What this means in practice:** the indicator **still fires** for such text, because the
normal text extraction includes it. Only the "(hidden in HTML)" note is missing, so the
analyst does not see from the evidence that the text was hidden. A test
(`test_class_hidden_text_is_found_but_not_called_hidden`) keeps this behaviour documented.

Why not more: telling what is really invisible needs a full CSS engine (cascade, inheritance,
colours, layout). That is out of scope for a static analyzer and would be easy to fool anyway.

## Masking of personal data in the AI excerpt

Before the excerpt is sent to the AI, e-mail addresses become `[email]` and numbers with 9 or
more digits become `[number]`, also when written in groups separated by single spaces or
hyphens (`600 123 456`, `61 1090 1014 ...`).

- **Not masked:** numbers split by other characters (`600.123.456`, `600/123/456`), numbers
  written in words, names, street addresses. The excerpt is at most 500 characters, which
  limits how much can leak.
- **Masked too much:** a date followed directly by a number (`2026-11-26 12345`) forms one
  long group of digits and is masked as a whole.
- The excerpt shown in the report with `--include-excerpt` is **not** masked: it stays on the
  analyst's machine.

## Reputation lookups (`--reputation`)

- **A malicious file on a shared host is not detected.** Only bare host names are sent to
  URLhaus, never full URLs, and big shared hosts (Google Drive, OneDrive, Dropbox, GitHub,
  AWS...) are on `reputation.skip_domains` and are not looked up at all. A link to a malware
  file on `drive.google.com` therefore gives no reputation finding. Sending full URLs would
  catch it, but URL paths often contain the victim's address or a personal token, and the
  host of a shared service says nothing about one file on it. The other checks (link text,
  wording, attachments) still apply.
- **Attachments inside archives are not looked up.** Only the hash of the attachment itself
  is sent; archives are never opened, so a known malware file inside a `.zip` is found only
  if the archive itself is known.
- **New malware is unknown.** A hash lookup only finds files somebody has already reported.
  "not_found" does not mean the file is safe.
- **Free API limits.** VirusTotal's public API allows 4 requests a minute and 500 a day, and
  must not be used commercially. The tool sends at most 4 VirusTotal requests per analysis
  and does not wait between runs; when the quota is used up (HTTP 429) the rest of the run
  skips VirusTotal and says so in `errors`. Results are cached per user for 24 hours.
- **Queried values become public at VirusTotal.** Every hash looked up there is added to its
  dataset. Domains are never sent to VirusTotal for that reason.
- Tested only with a fake HTTP function: the tests never call the real APIs. The first real
  run should be checked by hand with your own keys.

## AI layer

- Tested only with a fake client: the tests never call the real API. The first real call
  should be checked by hand with your own key.
- The model name comes from your env file, so no model is written in the code. The tool sends
  only the model name, `max_tokens`, the system prompt, the mail data and the answer schema;
  it does not set `temperature` or thinking options. It was tested by hand with
  `claude-haiku-5-5` only.
