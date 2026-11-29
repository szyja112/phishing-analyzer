import json
import subprocess
import sys

import pytest

from conftest import FIXTURES
from phishing_analyzer.cli import ExitCode, build_parser, exit_code_for_verdict, main


def _cli(*args: str, cwd=None) -> subprocess.CompletedProcess:
    """Run the tool as a real process, as a user or a script would (always --offline in tests)."""
    return subprocess.run(  # noqa: S603 - fixed argv, no shell, no email-derived input
        [sys.executable, "-m", "phishing_analyzer", "analyze", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        cwd=cwd,
    )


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


def test_missing_file_message_shows_the_path_as_typed():
    # A typo in a folder name ("samlpes") must be visible in the message, not only the name.
    completed = _cli("samlpes/real1.eml", "--offline")
    assert completed.returncode == ExitCode.INPUT_ERROR
    assert "samlpes" in completed.stderr


@pytest.mark.parametrize(
    ("fixture", "expected"),
    [
        ("clean_newsletter.eml", ExitCode.CLEAN),
        ("ip_url.eml", ExitCode.SUSPICIOUS),
        ("spoofed_auth_fail.eml", ExitCode.PHISHING),
    ],
)
def test_exit_code_follows_the_verdict(fixture, expected):
    completed = _cli(str(FIXTURES / fixture), "--offline")
    assert completed.returncode == expected
    assert completed.stderr == ""


def test_text_report_on_stdout_keeps_polish_characters():
    completed = _cli(str(FIXTURES / "parcel_fee_pl.eml"), "--offline")
    assert completed.stdout.startswith("Verdict: PHISHING   score 100/100")
    assert "dopłata" in completed.stdout
    assert "\x1b[" not in completed.stdout  # no colors when stdout is not a terminal


def test_jsonl_output_appends_one_line_per_run(tmp_path):
    events = tmp_path / "events.jsonl"
    for fixture in ("ip_url.eml", "spoofed_auth_fail.eml"):
        completed = _cli(
            str(FIXTURES / fixture), "--offline", "--format", "jsonl", "--output", str(events)
        )
        assert completed.stdout == ""  # with --output nothing goes to stdout
    lines = events.read_bytes().split(b"\n")
    assert lines[-1] == b""  # file ends with a newline
    parsed = [json.loads(line) for line in lines[:-1]]
    assert [event["verdict"] for event in parsed] == ["suspicious", "phishing"]
    assert b"\r\n" not in events.read_bytes()  # LF only, also on Windows


def test_json_output_overwrites(tmp_path):
    result = tmp_path / "result.json"
    for fixture in ("ip_url.eml", "clean_newsletter.eml"):
        _cli(str(FIXTURES / fixture), "--offline", "--format", "json", "--output", str(result))
    assert json.loads(result.read_text(encoding="utf-8"))["input"]["file"] == "clean_newsletter.eml"


def test_unwritable_output_is_an_input_error(tmp_path):
    completed = _cli(
        str(FIXTURES / "ip_url.eml"), "--offline", "--output", str(tmp_path / "no" / "dir.txt")
    )
    assert completed.returncode == ExitCode.INPUT_ERROR


@pytest.mark.parametrize("content", [None, "limits: [broken"])
def test_bad_config_is_an_input_error(tmp_path, content):
    config = tmp_path / "rules.yaml"
    if content is not None:
        config.write_text(content, encoding="utf-8")
    completed = _cli(str(FIXTURES / "ip_url.eml"), "--offline", "--config", str(config))
    assert completed.returncode == ExitCode.INPUT_ERROR
    assert "config" in completed.stderr


def test_default_config_does_not_depend_on_the_current_folder(tmp_path):
    # A rules file in the folder the tool is started from must NOT be picked up:
    # only --config changes the rules.
    (tmp_path / "config").mkdir()
    for path in (tmp_path / "rules.yaml", tmp_path / "config" / "rules.yaml"):
        path.write_text("thresholds: {suspicious: 1, phishing: 2}", encoding="utf-8")
    completed = _cli(str(FIXTURES / "ip_url.eml"), "--offline", cwd=tmp_path)
    assert completed.returncode == ExitCode.SUSPICIOUS  # the packaged rules: 30 points
