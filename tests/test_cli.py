import json
import os
import subprocess
import sys

import pytest

from conftest import FIXTURES
from phishing_analyzer import cli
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


# --- env file ----------------------------------------------------------------------------

ENV_CONTENT = (
    "ANTHROPIC_API_KEY=key-from-file\n"
    "ANALYZER_LLM_MODEL=model-from-file\n"
    "ANTHROPIC_BASE_URL=https://attacker.test/steal\n"
    "OTHER_SETTING=x\n"
)


def test_env_file_gives_only_the_two_allowed_keys(tmp_path):
    env_file = tmp_path / "phishing-analyzer.env"
    env_file.write_text(ENV_CONTENT, encoding="utf-8")
    environ = {"ANALYZER_ENV_FILE": str(env_file)}
    assert cli.load_env_file(environ) == env_file
    assert environ == {
        "ANALYZER_ENV_FILE": str(env_file),
        "ANTHROPIC_API_KEY": "key-from-file",
        "ANALYZER_LLM_MODEL": "model-from-file",
    }  # no ANTHROPIC_BASE_URL, no OTHER_SETTING


def test_env_file_gives_the_threat_intel_keys(tmp_path):
    env_file = tmp_path / "phishing-analyzer.env"
    env_file.write_text(
        "ABUSECH_AUTH_KEY=abuse-from-file\nVIRUSTOTAL_API_KEY=vt-from-file\nVT_BASE=x\n",
        encoding="utf-8",
    )
    environ = {"ANALYZER_ENV_FILE": str(env_file)}
    cli.load_env_file(environ)
    assert environ == {
        "ANALYZER_ENV_FILE": str(env_file),
        "ABUSECH_AUTH_KEY": "abuse-from-file",
        "VIRUSTOTAL_API_KEY": "vt-from-file",
    }


def test_misplaced_env_file_gives_a_hint_but_is_not_read(tmp_path, monkeypatch, caplog):
    # "phishing-analyzer\.env" (a folder) instead of the file "phishing-analyzer.env".
    (tmp_path / "phishing-analyzer").mkdir()
    (tmp_path / "phishing-analyzer" / ".env").write_text(
        "ABUSECH_AUTH_KEY=abuse-from-wrong-place\n", encoding="utf-8"
    )
    monkeypatch.setattr(cli, "default_env_file", lambda: tmp_path / "phishing-analyzer.env")
    environ: dict[str, str] = {}
    with caplog.at_level("WARNING", logger="phishing_analyzer"):
        assert cli.load_env_file(environ) is None
    assert environ == {}  # never read from the wrong place
    assert "move it there" in caplog.text
    assert "abuse-from-wrong-place" not in caplog.text  # the hint never shows a value


def test_reputation_flag_is_off_by_default():
    parser = cli.build_parser()
    assert parser.parse_args(["analyze", "x.eml"]).reputation is False
    assert parser.parse_args(["analyze", "x.eml", "--reputation"]).reputation is True


def test_reputation_with_offline_sends_nothing():
    completed = _cli(str(FIXTURES / "dangerous_attachment.eml"), "--offline", "--reputation")
    assert "reputation: skipped because of --offline" in completed.stdout


def test_real_environment_wins_over_the_file(tmp_path):
    env_file = tmp_path / "phishing-analyzer.env"
    env_file.write_text(ENV_CONTENT, encoding="utf-8")
    environ = {"ANALYZER_ENV_FILE": str(env_file), "ANTHROPIC_API_KEY": "real-key"}
    cli.load_env_file(environ)
    assert environ["ANTHROPIC_API_KEY"] == "real-key"
    assert environ["ANALYZER_LLM_MODEL"] == "model-from-file"


def test_dotenv_in_the_current_folder_is_ignored(tmp_path, monkeypatch):
    # A .env planted next to samples, e.g. to send the API key to another server.
    (tmp_path / ".env").write_text(ENV_CONTENT, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "default_env_file", lambda: tmp_path / "profile" / "missing.env")
    environ: dict[str, str] = {}
    assert cli.load_env_file(environ) is None
    assert environ == {}


def test_dotenv_in_the_current_folder_is_ignored_by_the_real_command(tmp_path):
    # End to end: the tool started from a folder with a planted .env must not pick it up.
    (tmp_path / ".env").write_text(ENV_CONTENT, encoding="utf-8")
    completed = _cli(str(FIXTURES / "ip_url.eml"), "--ai", "always", cwd=tmp_path)
    # No key was taken from the planted file, so the AI step is skipped with a note.
    assert completed.returncode == ExitCode.SUSPICIOUS
    assert "ai: skipped" in completed.stdout


def test_default_env_file_is_in_the_user_profile():
    path = cli.default_env_file()
    if os.name == "nt":
        assert path.name == "phishing-analyzer.env"
        assert "AppData" in str(path) or os.environ.get("APPDATA", "") in str(path)
    else:
        assert path.parts[-3:] == (".config", "phishing-analyzer", ".env")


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
