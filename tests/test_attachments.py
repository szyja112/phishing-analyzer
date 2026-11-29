import hashlib

import pytest

from phishing_analyzer.analyzers import attachments
from phishing_analyzer.analyzers.attachments import AttachmentSettings
from phishing_analyzer.models import IndicatorId
from phishing_analyzer.parser import ParsedAttachment, ParsedEmail, parse_file

LIMIT = 25 * 1024 * 1024
PAYLOAD = b"Harmless test file. This is not a program.\n"


@pytest.fixture(scope="module")
def settings(rules):
    return AttachmentSettings.from_config(rules["attachments"])


def _email(*files: tuple[str | None, str]) -> ParsedEmail:
    email = ParsedEmail(file_name="t.eml", sha256="0" * 64, size_bytes=0, raw=b"")
    email.attachments = [
        ParsedAttachment(filename=name, content_type=ctype, sha256="a" * 64, size_bytes=1)
        for name, ctype in files
    ]
    return email


def _flags(settings, filename, content_type="application/octet-stream") -> set[IndicatorId]:
    infos, _ = attachments.analyze(_email((filename, content_type)), settings)
    return set(infos[0].flags)


def test_dangerous_attachment_fixture(fixture_path, settings):
    email = parse_file(fixture_path("dangerous_attachment.eml"), LIMIT)
    infos, findings = attachments.analyze(email, settings)

    by_name = {info.filename: set(info.flags) for info in infos}
    assert by_name == {
        # both indicators on purpose: .exe is dangerous, hiding it behind .pdf is a second sign
        "faktura.pdf.exe": {IndicatorId.ATTACH_DANGEROUS_EXT, IndicatorId.ATTACH_DOUBLE_EXT},
        "raport.2024.pdf": set(),  # several dots, nothing dangerous
        "backup.tar.gz": {IndicatorId.ATTACH_ARCHIVE},  # an archive, but no double extension
    }
    assert infos[0].sha256 == hashlib.sha256(PAYLOAD).hexdigest()
    assert infos[0].size_bytes == len(PAYLOAD)
    assert {f.id for f in findings} == {
        IndicatorId.ATTACH_DANGEROUS_EXT,
        IndicatorId.ATTACH_DOUBLE_EXT,
        IndicatorId.ATTACH_ARCHIVE,
    }


@pytest.mark.parametrize("filename", ["raport.2024.pdf", "backup.tar.gz", "v1.2.3.zip"])
def test_dotted_names_are_not_double_extensions(settings, filename):
    assert IndicatorId.ATTACH_DOUBLE_EXT not in _flags(settings, filename)


@pytest.mark.parametrize(
    ("filename", "double"),
    [
        ("faktura.pdf.exe", True),
        ("Zdjecie.JPG.scr", True),  # case does not matter
        ("faktura.pdf.exe. ", True),  # trailing dot and space are dropped by Windows
        ("archiwum.zip.exe", False),  # zip is not on the document list: only DANGEROUS_EXT
        ("program.exe.pdf", False),  # last extension is harmless
    ],
)
def test_double_extension_rule(settings, filename, double):
    assert (IndicatorId.ATTACH_DOUBLE_EXT in _flags(settings, filename)) is double


def test_right_to_left_override_is_removed_and_noted(settings):
    name = "faktura‮gnp.exe"  # shown to the user as "fakturaexe.png"
    infos, findings = attachments.analyze(_email((name, "image/png")), settings)
    assert IndicatorId.ATTACH_DANGEROUS_EXT in infos[0].flags
    evidence = next(f.evidence for f in findings if f.id == IndicatorId.ATTACH_DANGEROUS_EXT)
    assert "hiding trick" in evidence
    assert "‮" not in evidence  # the control character itself is not copied


@pytest.mark.parametrize(
    ("filename", "content_type", "indicator"),
    [
        ("umowa.docm", "application/octet-stream", IndicatorId.ATTACH_MACRO_OFFICE),
        (
            "umowa.bin",
            "application/vnd.ms-excel.sheet.macroEnabled.12",
            IndicatorId.ATTACH_MACRO_OFFICE,
        ),
        ("logowanie.html", "application/octet-stream", IndicatorId.ATTACH_HTML),
        ("obraz.svg", "image/svg+xml", IndicatorId.ATTACH_HTML),
        ("paczka.iso", "application/octet-stream", IndicatorId.ATTACH_ARCHIVE),
        ("dane.7z", "application/octet-stream", IndicatorId.ATTACH_ARCHIVE),
        ("invoice.pdf", "application/x-msdownload", IndicatorId.ATTACH_DANGEROUS_EXT),
        (None, "application/x-msdownload", IndicatorId.ATTACH_DANGEROUS_EXT),
    ],
)
def test_detection_by_extension_or_content_type(settings, filename, content_type, indicator):
    assert indicator in _flags(settings, filename, content_type)


@pytest.mark.parametrize(
    ("filename", "content_type"),
    [("raport.pdf", "application/pdf"), ("zdjecie.jpg", "image/jpeg"), (".bashrc", "text/plain")],
)
def test_ordinary_files_have_no_flags(settings, filename, content_type):
    assert _flags(settings, filename, content_type) == set()


def test_missing_file_name_is_described(settings):
    _, findings = attachments.analyze(_email((None, "application/x-msdownload")), settings)
    assert findings[0].evidence == "(no file name) (application/x-msdownload)"


def test_one_finding_per_indicator(settings):
    files = [(f"plik{i}.exe", "application/octet-stream") for i in range(5)]
    _, findings = attachments.analyze(_email(*files), settings)
    assert len(findings) == 1
    assert findings[0].evidence.endswith("and 2 more")


def test_no_attachments(settings):
    assert attachments.analyze(_email(), settings) == ([], [])
