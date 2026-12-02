"""Command-line entry point: argument parsing, rendering and exit codes only.

All analysis logic lives in pipeline.py, so it can be reused without the CLI.
Results go to stdout or --output; logs and warnings go to stderr.
"""

import argparse
import logging
import os
import sys
from collections.abc import MutableMapping
from enum import IntEnum
from pathlib import Path
from typing import NoReturn

from dotenv import dotenv_values

from phishing_analyzer import __version__
from phishing_analyzer.ai_triage import KEY_VARIABLE, MODEL_VARIABLE
from phishing_analyzer.analyzers.reputation import ABUSECH_KEY_VARIABLE, VIRUSTOTAL_KEY_VARIABLE
from phishing_analyzer.models import AnalysisResult, Verdict
from phishing_analyzer.parser import InputError
from phishing_analyzer.pipeline import AnalyzeOptions, ConfigError, analyze
from phishing_analyzer.report.json_report import render_json, render_jsonl
from phishing_analyzer.report.text import render_text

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
        default=None,
        help="rules file (default: the rules.yaml installed with the package)",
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
    analyze.add_argument(
        "--reputation",
        action="store_true",
        help=(
            "look up attachment hashes (MalwareBazaar, VirusTotal) and hosts (URLhaus); "
            "sends hashes and host names only, never the body (off by default)"
        ),
    )
    return parser


ENV_FILE_VARIABLE = "ANALYZER_ENV_FILE"
# The only keys taken from the env file. Anything else in it (ANTHROPIC_BASE_URL above all,
# which would send the API key to another server) is ignored.
ALLOWED_ENV_KEYS = (KEY_VARIABLE, MODEL_VARIABLE, ABUSECH_KEY_VARIABLE, VIRUSTOTAL_KEY_VARIABLE)


def default_env_file() -> Path:
    """The fixed per-user place for the env file: never the current folder.

    A .env next to downloaded samples could be planted by anyone; a file in the user's own
    profile folder cannot.
    """
    if os.name == "nt":
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else Path.home() / "AppData" / "Roaming"
        return base / "phishing-analyzer.env"
    return Path.home() / ".config" / "phishing-analyzer" / ".env"


def _warn_about_misplaced_env_file(expected: Path) -> None:
    """A common mistake: "<folder>/phishing-analyzer/.env" instead of "phishing-analyzer.env".

    Only a hint on stderr, the misplaced file is NOT read: the tool reads exactly one known
    place. The paths go to the log only, never into the result.
    """
    misplaced = expected.with_suffix("") / ".env"
    if expected.suffix == ".env" and misplaced.is_file():
        logger.warning(
            "env file not found at %s, but %s exists; move it there or set %s",
            expected,
            misplaced,
            ENV_FILE_VARIABLE,
        )


def load_env_file(environ: MutableMapping[str, str] = os.environ) -> Path | None:
    """Take the keys in ALLOWED_ENV_KEYS from the env file, if there is one.

    These are ANTHROPIC_API_KEY and ANALYZER_LLM_MODEL (AI) plus ABUSECH_AUTH_KEY and
    VIRUSTOTAL_API_KEY (--reputation).

    The file is ANALYZER_ENV_FILE if set, otherwise default_env_file(). Values already in the
    real environment win. Returns the file that was read, or None.
    """
    path = (
        Path(environ[ENV_FILE_VARIABLE]) if environ.get(ENV_FILE_VARIABLE) else default_env_file()
    )
    if not path.is_file():
        _warn_about_misplaced_env_file(path)
        return None
    values = dotenv_values(path)  # parses only; unlike load_dotenv it sets nothing by itself
    for key in ALLOWED_ENV_KEYS:
        value = values.get(key)
        if value and not environ.get(key):
            environ[key] = value
    logger.debug("env file read: %s", path)  # the path only, never the values
    return path


def _render(result: AnalysisResult, output_format: str, to_terminal: bool) -> str:
    if output_format == "json":
        return render_json(result)
    if output_format == "jsonl":
        return render_jsonl(result)
    # Colors only for a person looking at a terminal, never in files or pipes,
    # and never when the user asked for none (https://no-color.org).
    use_color = to_terminal and "NO_COLOR" not in os.environ
    return render_text(result, color=use_color)


def _write(text: str, output: Path | None, append: bool) -> None:
    if output is None:
        # Redirected stdout on Windows may default to the local code page (e.g. cp1250),
        # where some characters of a subject cannot be encoded. UTF-8 always can.
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        sys.stdout.write(text)
        return
    # jsonl is an event log read by Wazuh: each run adds one line. text and json are one
    # report each, so they replace the file. newline="\n" avoids CRLF on Windows.
    with output.open("a" if append else "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def _run_analyze(args: argparse.Namespace) -> ExitCode:
    options = AnalyzeOptions(
        config_path=args.config,
        offline=args.offline,
        ai_mode=args.ai,
        include_excerpt=args.include_excerpt,
        reputation=args.reputation,
    )
    try:
        result = analyze(args.file, options)
    except (InputError, ConfigError) as exc:
        logger.error("%s", exc)
        return ExitCode.INPUT_ERROR

    to_terminal = args.output is None and sys.stdout.isatty()
    text = _render(result, args.format, to_terminal)
    try:
        _write(text, args.output, append=args.format == "jsonl")
    except OSError as exc:
        logger.error("cannot write output file %s: %s", args.output, type(exc).__name__)
        return ExitCode.INPUT_ERROR
    # The exit code always follows the rule-based verdict, never the AI opinion.
    return exit_code_for_verdict(result.verdict)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.WARNING, format="%(levelname)s: %(message)s", stream=sys.stderr
    )
    args = build_parser().parse_args(argv)
    try:
        load_env_file()
        return int(_run_analyze(args))
    except Exception as exc:
        # Last line of defense. Only the exception type is logged: the message could contain
        # text taken from the (hostile) email.
        logger.error("internal error: %s", type(exc).__name__)
        return int(ExitCode.INTERNAL_ERROR)
