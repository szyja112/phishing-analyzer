"""Guard rail: the repository must never contain private keys, not even test-only ones.

DKIM tests generate their key at runtime instead (see CLAUDE.md, "Secrets and keys").
"""

from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
# Built from two parts so that this file itself does not contain the marker.
PRIVATE_KEY_MARKER = "PRIVATE" + " KEY"


def test_no_key_files_in_tests():
    key_files = [p for p in TESTS_DIR.rglob("*") if p.suffix.lower() in {".pem", ".key"}]
    assert key_files == []


def test_no_private_key_text_in_tests():
    offenders = [
        p
        for p in TESTS_DIR.rglob("*")
        if p.is_file()
        and p.suffix != ".pyc"
        and PRIVATE_KEY_MARKER in p.read_text(encoding="utf-8", errors="ignore")
    ]
    assert offenders == []
