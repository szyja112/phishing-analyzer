import subprocess
import sys

import pytest

from phishing_analyzer.cli import ExitCode, build_parser, exit_code_for_verdict, main


@pytest.mark.parametrize(
    ("verdict", "expected"),
    [("clean", 0), ("suspicious", 10), ("phishing", 20)],
)
def test_exit_code_for_verdict(verdict, expected):
    assert exit_code_for_verdict(verdict) == expected


def test_default_options():
    args = build_parser().parse_args(["analyze", "mail.eml"])
    assert args.format == "text"
    assert args.output is None
    assert args.ai == "auto"
    assert args.offline is False
    assert args.include_excerpt is False


def test_help_exits_with_zero(capsys):
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])
    assert exc_info.value.code == 0
    assert "analyze" in capsys.readouterr().out


@pytest.mark.parametrize(
    "argv",
    [
        [],  # missing subcommand
        ["analyze"],  # missing file
        ["analyze", "mail.eml", "--format", "xml"],  # invalid choice
    ],
)
def test_usage_errors_exit_with_one_not_argparse_default_two(argv):
    with pytest.raises(SystemExit) as exc_info:
        main(argv)
    assert exc_info.value.code == ExitCode.INPUT_ERROR


def test_missing_input_file_is_an_input_error(tmp_path):
    # Run as a real process: pytest captures logging in-process, so only a subprocess shows
    # what actually lands on stdout and stderr.
    missing = tmp_path / "does_not_exist.eml"
    completed = subprocess.run(  # noqa: S603 - fixed argv, no shell, no email-derived input
        [sys.executable, "-m", "phishing_analyzer", "analyze", str(missing)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == ExitCode.INPUT_ERROR
    assert completed.stdout == ""  # errors go to stderr only
    assert "not found" in completed.stderr
