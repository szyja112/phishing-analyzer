"""Write the example reports in docs/examples/ (text, json and jsonl for three test mails).

Run from the project folder after a change to the output:

    python tools/generate_examples.py

The analysis runs with --offline (no network) and with a fixed analysis_id and timestamp, so
the files only change when the output really changes. tests/test_docs.py fails when they are
out of date.
"""

from pathlib import Path

from phishing_analyzer.pipeline import AnalyzeOptions, analyze
from phishing_analyzer.report.json_report import render_json, render_jsonl
from phishing_analyzer.report.text import render_text

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures"
OUTPUT = ROOT / "docs" / "examples"
EXAMPLES = ("parcel_fee_pl", "clean_newsletter", "dangerous_attachment")
FIXED = {
    "analysis_id": "00000000-0000-4000-8000-000000000000",
    "timestamp": "2026-12-02T12:00:00Z",
}


def render_examples() -> dict[str, str]:
    """File name -> content, for every example."""
    files: dict[str, str] = {}
    for name in EXAMPLES:
        result = analyze(FIXTURES / f"{name}.eml", AnalyzeOptions(offline=True))
        result = result.model_copy(update=FIXED)
        files[f"{name}.txt"] = render_text(result)
        files[f"{name}.json"] = render_json(result)
        files[f"{name}.jsonl"] = render_jsonl(result)
    return files


def main() -> None:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for file_name, content in render_examples().items():
        (OUTPUT / file_name).write_text(content, encoding="utf-8", newline="\n")
        print(f"written: docs/examples/{file_name}")


if __name__ == "__main__":
    main()
