"""Static attachment checks by file name and content type.

Attachments are never opened, unpacked, saved or executed: the parser only kept their name,
content type, size and SHA-256 hash.
"""

import unicodedata
from dataclasses import dataclass

from phishing_analyzer.domains import clean_text
from phishing_analyzer.models import AttachmentInfo, Finding, IndicatorId, format_examples
from phishing_analyzer.parser import ParsedAttachment, ParsedEmail

# The file name is attacker-controlled text that ends up in the report.
_MAX_NAME_IN_EVIDENCE = 100


@dataclass(frozen=True)
class AttachmentSettings:
    """The `attachments` section of rules.yaml (extensions without the dot, lowercase)."""

    dangerous_extensions: frozenset[str] = frozenset()
    dangerous_content_types: frozenset[str] = frozenset()
    document_extensions: frozenset[str] = frozenset()
    macro_extensions: frozenset[str] = frozenset()
    macro_content_types: frozenset[str] = frozenset()
    html_extensions: frozenset[str] = frozenset()
    html_content_types: frozenset[str] = frozenset()
    archive_extensions: frozenset[str] = frozenset()
    archive_content_types: frozenset[str] = frozenset()

    @classmethod
    def from_config(cls, section: dict) -> "AttachmentSettings":
        def values(key: str) -> frozenset[str]:
            return frozenset(str(v).lower().lstrip(".") for v in section.get(key) or [])

        return cls(
            dangerous_extensions=values("dangerous_extensions"),
            dangerous_content_types=values("dangerous_content_types"),
            document_extensions=values("document_extensions"),
            macro_extensions=values("macro_extensions"),
            macro_content_types=values("macro_content_types"),
            html_extensions=values("html_extensions"),
            html_content_types=values("html_content_types"),
            archive_extensions=values("archive_extensions"),
            archive_content_types=values("archive_content_types"),
        )


def _clean_name(filename: str) -> tuple[str, bool]:
    """Return (name used for the checks, whether a hiding trick was removed).

    Two tricks hide the real extension from a human:
    - Unicode format characters such as RIGHT-TO-LEFT OVERRIDE (U+202E): "faktura" + U+202E +
      "gnp.exe" is displayed as "fakturaexe.png". Removing them gives the real name.
    - Trailing dots and spaces ("faktura.pdf.exe. "), which Windows drops when saving.
    """
    without_format = "".join(ch for ch in filename if unicodedata.category(ch) != "Cf")
    cleaned = without_format.strip().rstrip(". ").lower()
    return cleaned, cleaned != filename.strip().lower()


def _extensions(name: str) -> list[str]:
    """Extensions of a file name: 'faktura.pdf.exe' -> ['pdf', 'exe'].

    A leading dot ('.bashrc') starts a hidden file name, not an extension.
    """
    parts = name.lstrip(".").split(".")
    return [part.strip() for part in parts[1:] if part.strip()]


def _describe(attachment: ParsedAttachment, trick: bool) -> str:
    name = attachment.filename or "(no file name)"
    # Escape sequences and control characters could garble the report; the hiding
    # characters are already noted by `trick`.
    printable = clean_text(name)
    text = f"{printable[:_MAX_NAME_IN_EVIDENCE]} ({attachment.content_type})"
    return text + (" [name uses a hiding trick]" if trick else "")


def _flags(
    attachment: ParsedAttachment, settings: AttachmentSettings
) -> tuple[list[IndicatorId], bool]:
    name, trick = _clean_name(attachment.filename or "")
    extensions = _extensions(name)
    last = extensions[-1] if extensions else ""
    content_type = attachment.content_type.lower()
    flags: list[IndicatorId] = []

    if last in settings.dangerous_extensions or content_type in settings.dangerous_content_types:
        flags.append(IndicatorId.ATTACH_DANGEROUS_EXT)
    # Only "document extension, then dangerous extension" counts: "raport.2024.pdf" and
    # "backup.tar.gz" have several dots but nothing dangerous hidden behind a document.
    if (
        len(extensions) >= 2
        and last in settings.dangerous_extensions
        and extensions[-2] in settings.document_extensions
    ):
        flags.append(IndicatorId.ATTACH_DOUBLE_EXT)
    if last in settings.macro_extensions or content_type in settings.macro_content_types:
        flags.append(IndicatorId.ATTACH_MACRO_OFFICE)
    if last in settings.html_extensions or content_type in settings.html_content_types:
        flags.append(IndicatorId.ATTACH_HTML)
    if last in settings.archive_extensions or content_type in settings.archive_content_types:
        flags.append(IndicatorId.ATTACH_ARCHIVE)
    return flags, trick


def analyze(
    email: ParsedEmail, settings: AttachmentSettings
) -> tuple[list[AttachmentInfo], list[Finding]]:
    infos: list[AttachmentInfo] = []
    examples: dict[IndicatorId, list[str]] = {}
    for attachment in email.attachments:
        flags, trick = _flags(attachment, settings)
        infos.append(
            AttachmentInfo(
                filename=attachment.filename,
                content_type=attachment.content_type,
                sha256=attachment.sha256,
                size_bytes=attachment.size_bytes,
                flags=flags,
            )
        )
        for indicator in flags:
            examples.setdefault(indicator, []).append(_describe(attachment, trick))
    findings = [Finding(id=i, evidence=format_examples(e)) for i, e in examples.items()]
    return infos, findings
