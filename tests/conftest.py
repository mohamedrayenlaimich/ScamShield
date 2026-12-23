import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.ai import providers
from backend import rate_limit

ENV_VARS = (
    "GEMINI_API_KEY",
    "GROQ_API_KEY",
    "OPENROUTER_API_KEY",
    "GEMINI_MODEL",
    "GROQ_MODEL",
    "OPENROUTER_MODEL",
)


@pytest.fixture(autouse=True)
def block_real_network(monkeypatch):
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)

    def blocked(*args, **kwargs):
        raise AssertionError("Real network calls are disabled in tests")

    monkeypatch.setattr(providers.httpx, "post", blocked)
    rate_limit.reset_rate_limits()
