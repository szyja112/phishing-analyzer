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

## AI layer

- Tested only with a fake client: the tests never call the real API. The first real call
  should be checked by hand with your own key.
- The model name comes from the environment, so the tool sends only parameters every model
  accepts. Model-specific options (thinking settings, refusal fallbacks) are not used.
