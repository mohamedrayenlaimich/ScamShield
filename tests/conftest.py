import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.ai import providers
from backend import db as db_module
from backend import rate_limit
from backend.config import Settings

ENV_VARS = (
    "GEMINI_API_KEY",
    "GROQ_API_KEY",
    "OPENROUTER_API_KEY",
    "GEMINI_MODEL",
    "GROQ_MODEL",
    "OPENROUTER_MODEL",
    "GOOGLE_SAFE_BROWSING_API_KEY",
    "URLHAUS_API_KEY",
)


@pytest.fixture(autouse=True)
def block_real_network(monkeypatch, tmp_path):
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)

    monkeypatch.setattr(
        db_module,
        "settings",
        Settings(database_path=str(tmp_path / "default_test.db")),
    )

    def blocked(*args, **kwargs):
        raise AssertionError("Real network calls are disabled in tests")

    monkeypatch.setattr(providers.httpx, "post", blocked)
    monkeypatch.setattr(providers.httpx, "get", blocked)
    rate_limit.reset_rate_limits()
