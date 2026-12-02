"""The documentation must agree with the code: rule weights in docs/rules.md, the example
reports in docs/examples/, and the pictures linked from docs/*.md."""

import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DOCS = ROOT / "docs"


def _load_generator():
    """tools/ is not a package, so the script is loaded from its path."""
    spec = importlib.util.spec_from_file_location(
        "generate_examples", ROOT / "tools" / "generate_examples.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _indicator_rows() -> dict[str, tuple[str, int, str]]:
    """`ID` -> (category, weight, mitre) from the indicator table in docs/rules.md."""
    text = (DOCS / "rules.md").read_text(encoding="utf-8")
    rows = {}
    for match in re.finditer(r"^\| `(\w+)` \| (\w+) \| (-?\d+) \| ([^|]+) \|", text, re.MULTILINE):
        rows[match[1]] = (match[2], int(match[3]), match[4].strip())
    return rows


def test_rules_doc_lists_every_indicator_with_its_weight(rules):
    rows = _indicator_rows()
    assert set(rows) == set(rules["indicators"])
    for name, entry in rules["indicators"].items():
        mitre = ", ".join(entry.get("mitre") or []) or "-"
        assert rows[name] == (entry["category"], entry["weight"], mitre), name


def test_rules_doc_lists_every_mitre_technique(rules):
    text = (DOCS / "rules.md").read_text(encoding="utf-8")
    for technique, name in rules["mitre"].items():
        assert f"| {technique} | {name} |" in text


@pytest.mark.parametrize("name", sorted(_load_generator().render_examples()))
def test_example_reports_are_current(name):
    expected = _load_generator().render_examples()[name]
    path = DOCS / "examples" / name
    assert path.is_file(), f"missing {name}: run python tools/generate_examples.py"
    # read_text turns CRLF into LF, so a Windows checkout compares equal too.
    assert path.read_text(encoding="utf-8") == expected, (
        f"{name} is out of date: run python tools/generate_examples.py"
    )


def test_pictures_linked_from_the_docs_exist():
    for page in DOCS.glob("*.md"):
        for target in re.findall(r"!\[[^\]]*\]\(([^)]+)\)", page.read_text(encoding="utf-8")):
            assert (page.parent / target).is_file(), f"{page.name}: missing picture {target}"
