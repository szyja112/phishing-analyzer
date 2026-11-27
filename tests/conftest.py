from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture
def fixture_path():
    """Return the path of a file in tests/fixtures by name."""

    def _path(name: str) -> Path:
        return FIXTURES / name

    return _path
