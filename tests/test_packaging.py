"""The default rules must reach a normal (non-editable) installation.

With `pip install -e .` the package is read straight from src/, so a missing package-data
entry would go unnoticed until someone installs the tool for real. These tests build the wheel
that `pip install .` would install and look inside it.

The build runs on a clean copy of the project: an old `*.egg-info` folder left in src/ by an
earlier build lists rules.yaml already, and setuptools would reuse it, so a test on the real
folder passes even when package-data is missing (checked by hand while writing this test).
"""

import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PACKAGE_DATA_LINE = 'phishing_analyzer = ["rules.yaml"]'


def _build_wheel(work_dir: Path, keep_package_data: bool = True) -> list[str]:
    """Copy the project to work_dir, build its wheel offline and return the file list."""
    project = work_dir / "project"
    project.mkdir()
    shutil.copy(ROOT / "pyproject.toml", project)
    shutil.copy(ROOT / "README.md", project)
    shutil.copytree(
        ROOT / "src", project / "src", ignore=shutil.ignore_patterns("*.egg-info", "__pycache__")
    )
    if not keep_package_data:
        pyproject = project / "pyproject.toml"
        text = pyproject.read_text(encoding="utf-8")
        assert PACKAGE_DATA_LINE in text  # the line this test is about must exist
        pyproject.write_text(text.replace(PACKAGE_DATA_LINE, ""), encoding="utf-8")

    out_dir = work_dir / "dist"
    # --no-build-isolation + --no-index: build with the setuptools already installed in the
    # venv (dev dependency) and never download anything; tests must not use the network.
    completed = subprocess.run(  # noqa: S603 - fixed argv, no shell, no email-derived input
        [
            sys.executable,
            "-m",
            "pip",
            "wheel",
            str(project),
            "--no-deps",
            "--no-build-isolation",
            "--no-index",
            "--quiet",
            "--wheel-dir",
            str(out_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr[-2000:]
    (wheel,) = out_dir.glob("phishing_analyzer-*.whl")
    with zipfile.ZipFile(wheel) as archive:
        return archive.namelist()


@pytest.fixture(scope="module")
def wheel_files(tmp_path_factory) -> list[str]:
    return _build_wheel(tmp_path_factory.mktemp("wheel"))


def test_rules_yaml_is_inside_the_wheel(wheel_files):
    assert "phishing_analyzer/rules.yaml" in wheel_files


def test_check_detects_a_missing_package_data_entry(tmp_path):
    # Guards the test above: without the package-data line, rules.yaml must be missing.
    assert "phishing_analyzer/rules.yaml" not in _build_wheel(tmp_path, keep_package_data=False)


def test_wheel_contains_the_code(wheel_files):
    for module in ("cli.py", "pipeline.py", "scoring.py", "analyzers/auth.py", "report/text.py"):
        assert f"phishing_analyzer/{module}" in wheel_files


def test_wheel_contains_no_tests_samples_or_local_files(wheel_files):
    # Real samples, local notes and secrets must never be shipped with the package.
    for name in wheel_files:
        assert not name.startswith(("tests/", "samples/")), name
        assert Path(name).name not in {"CLAUDE.md", ".env"}, name
        assert not name.endswith((".eml", ".pem", ".key")), name
