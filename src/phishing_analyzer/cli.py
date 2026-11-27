"""Command-line entry point: argument parsing, rendering and exit codes only.

All analysis logic lives in pipeline.py (milestone 5), so it can be reused without the CLI.
Results go to stdout or --output; logs and warnings go to stderr.
"""

import argparse
import logging
import sys
from enum import IntEnum
from pathlib import Path
from typing import NoReturn

from phishing_analyzer import __version__
from phishing_analyzer.models import Verdict

logger = logging.getLogger("phishing_analyzer")


class ExitCode(IntEnum):
    """Exit codes are part of the output contract: scripts and the SIEM side rely on them."""

    CLEAN = 0
    INPUT_ERROR = 1  # bad arguments, unreadable or too large file, invalid config
    INTERNAL_ERROR = 2  # unexpected bug in this tool
    # 10 and 20 leave room between the "result" codes and the "error" codes,
    # so a caller can never confuse a crash with a verdict.
    SUSPICIOUS = 10
    PHISHING = 20


_VERDICT_EXIT_CODES: dict[str, ExitCode] = {
    "clean": ExitCode.CLEAN,
    "suspicious": ExitCode.SUSPICIOUS,
    "phishing": ExitCode.PHISHING,
}


def exit_code_for_verdict(verdict: Verdict) -> ExitCode:
    """Map the rule-based verdict to the process exit code."""
    return _VERDICT_EXIT_CODES[verdict]


class _ArgumentParser(argparse.ArgumentParser):
    """argparse exits with 2 on usage errors, but 2 means "internal error" in our contract.

    Overriding error() makes usage errors exit with 1 (input/usage error) instead.
    Subparsers inherit this class automatically.
    """

    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(ExitCode.INPUT_ERROR, f"{self.prog}: error: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="phishing-analyzer",
        description="Analyze a single .eml file for phishing.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser("analyze", help="analyze one .eml file")
    analyze.add_argument("file", type=Path, help="path to the .eml file")
    analyze.add_argument(
        "--format",
        choices=["text", "json", "jsonl"],
        default="text",
        help="output format (default: text)",
    )
    analyze.add_argument(
        "--output",
        type=Path,
        default=None,
        help="write the result to this file instead of stdout (jsonl appends, others overwrite)",
    )
    analyze.add_argument(
        "--config",
        type=Path,
        default=Path("config/rules.yaml"),
        help="rules file (default: config/rules.yaml)",
    )
    analyze.add_argument(
        "--offline",
        action="store_true",
        help="no network at all: no DNS lookups, no AI, no reputation APIs",
    )
    analyze.add_argument(
        "--ai",
        choices=["off", "auto", "always"],
        default="auto",
        help="advisory LLM explanation: auto = only for suspicious verdicts (default: auto)",
    )
    analyze.add_argument(
        "--include-excerpt",
        action="store_true",
        help="add a short sanitized body excerpt to the output",
    )
    return parser


def _run_analyze(args: argparse.Namespace) -> ExitCode:
    file: Path = args.file
    if not file.is_file():
        logger.error("input file not found or not a regular file: %s", file)
        return ExitCode.INPUT_ERROR

    # The analysis pipeline arrives in milestone 5. Until then the CLI reports honestly
    # that it cannot produce a result instead of printing a fake verdict.
    logger.error("analysis pipeline is not implemented yet")
    return ExitCode.INTERNAL_ERROR


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr
    )
    args = build_parser().parse_args(argv)
    try:
        return int(_run_analyze(args))
    except Exception as exc:
        # Last line of defense. Only the exception type is logged: the message could contain
        # text taken from the (hostile) email.
        logger.error("internal error: %s", type(exc).__name__)
        return int(ExitCode.INTERNAL_ERROR)
