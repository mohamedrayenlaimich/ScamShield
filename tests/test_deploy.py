import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def read_file(name: str) -> str:
    return (ROOT / name).read_text(encoding="utf-8")


def test_render_yaml_is_free_and_uses_port_env():
    text = read_file("render.yaml")
    assert "plan: free" in text
    assert "buildCommand: pip install -r requirements.txt" in text
    assert "startCommand: uvicorn backend.main:app --host 0.0.0.0 --port $PORT" in text
    assert "healthCheckPath: /health" in text
    for key in (
        "DATABASE_URL",
        "GEMINI_API_KEY",
        "GROQ_API_KEY",
        "OPENROUTER_API_KEY",
    ):
        assert f"key: {key}" in text


def test_render_yaml_contains_no_connection_strings_or_keys():
    text = read_file("render.yaml")
    lower = text.lower()
    for marker in ("postgresql://", "postgres://", "aiza", "gsk_", "sk-or-", "sk-"):
        assert marker not in lower


def test_requirements_pins_postgres_driver():
    text = read_file("requirements.txt")
    assert re.search(r"^psycopg\[binary\]>=3\.2\.10$", text, re.MULTILINE)


def test_env_example_has_empty_database_url_placeholder():
    text = read_file(".env.example")
    assert "\nDATABASE_URL=\n" in text
    assert "postgresql://" not in text
