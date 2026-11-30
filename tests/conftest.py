import base64
from dataclasses import dataclass
from pathlib import Path

import dkim
import pytest
import rsa
import yaml

import phishing_analyzer
from phishing_analyzer.domains import load_brands

FIXTURES = Path(__file__).resolve().parent / "fixtures"
RULES_PATH = Path(phishing_analyzer.__file__).resolve().parent / "rules.yaml"


@pytest.fixture(autouse=True)
def no_real_ai(monkeypatch, tmp_path):
    """Every test: no API key, no model, no env file of the user, no real API client.

    Without this, a developer with a real key in the environment (or in the per-user env
    file) could make a test send data to the API. A test that needs the AI mocks
    ai_triage.create_client and sets the variables itself.
    """
    from phishing_analyzer import ai_triage
    from phishing_analyzer.analyzers import reputation

    for name in (
        "ANTHROPIC_API_KEY",
        "ANALYZER_LLM_MODEL",
        "ANTHROPIC_BASE_URL",
        reputation.ABUSECH_KEY_VARIABLE,
        reputation.VIRUSTOTAL_KEY_VARIABLE,
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ANALYZER_ENV_FILE", str(tmp_path / "no-such-env-file"))

    def forbidden(*args, **kwargs):
        raise AssertionError("a test tried to create a real API client")

    def no_http(*args, **kwargs):
        raise AssertionError("a test tried to send a real threat-intel request")

    monkeypatch.setattr(ai_triage, "create_client", forbidden)
    # Same for the reputation lookups: no real HTTP, and never the user's own cache file.
    monkeypatch.setattr(reputation, "http_fetch", no_http)
    monkeypatch.setattr(
        reputation, "default_cache_file", lambda: tmp_path / "reputation-cache.json"
    )


@pytest.fixture(scope="session")
def rules() -> dict:
    """The shipped rules.yaml, so tests check the real lists, not invented ones."""
    return yaml.safe_load(RULES_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def brands(rules):
    return load_brands(rules["brands"])


@dataclass(frozen=True)
class DkimTestKey:
    private_pem: bytes  # PKCS#1, accepted by dkimpy's signer
    dns_record: str  # what the selector's TXT record would contain

    def sign(self, raw: bytes, domain: str, selector: str = "test") -> bytes:
        signature = dkim.sign(
            raw,
            selector.encode(),
            domain.encode(),
            self.private_pem,
            include_headers=[b"from", b"to", b"subject", b"date"],
        )
        return signature + raw


@pytest.fixture(scope="session")
def dkim_key() -> DkimTestKey:
    """A throwaway RSA key generated in memory for this test session only.

    No key is ever stored in the repository (see the guard in test_no_secrets.py).
    2048 bits takes a few seconds in pure Python, so it is created once per session.
    The public key is published as RSAPublicKey DER, which dkimpy accepts in the p= tag.
    """
    public, private = rsa.newkeys(2048)
    public_b64 = base64.b64encode(public.save_pkcs1(format="DER")).decode("ascii")
    return DkimTestKey(
        private_pem=private.save_pkcs1(format="PEM"),
        dns_record=f"v=DKIM1; k=rsa; p={public_b64}",
    )


@pytest.fixture
def fixture_path():
    """Return the path of a file in tests/fixtures by name."""

    def _path(name: str) -> Path:
        return FIXTURES / name

    return _path
