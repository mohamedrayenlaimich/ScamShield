import json
import sqlite3
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import backend.db as db_module
from backend.agents import ai_judge
from backend.agents.combiner import combine_results
from backend.agents.pattern_engine import analyze_text
from backend.agents.verdict import compose_verdict
from backend.ai import providers
from backend.config import Settings
from backend.main import app

SCAM_TEXT = (
    "URGENT: Your bank account has been locked. Send us your verification code 654321 "
    "or call 1234567890: http://example.com/verify-account"
)
SAFE_TEXT = "Hello, see you tomorrow at 18:00."


class FakeResponse:
    def __init__(self, status_code, payload=None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}

    def json(self):
        return self._payload


def make_ai_response(
    verdict="SCAM",
    scam_type="ai_scam_type",
    reasons=None,
    provider="gemini",
    model="gemini-2.0-flash",
):
    payload = {
        "verdict": verdict,
        "scam_type": scam_type,
        "reasons": reasons or ["AI reason one.", "AI reason two.", "AI reason three."],
    }
    return {"text": json.dumps(payload), "provider": provider, "model": model}


@pytest.fixture
def client_and_db(tmp_path, monkeypatch):
    db_path = tmp_path / "phase2_test.db"
    monkeypatch.setattr(db_module, "settings", Settings(database_path=str(db_path)))
    return TestClient(app), db_path


def test_no_keys_set_uses_rules_only(client_and_db):
    client, db_path = client_and_db
    assert providers.ask_ai("test prompt") is None

    response = client.post("/check/text", json={"text": SCAM_TEXT, "language": "en"})
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "SCAM"
    assert body["ai_used"] is False
    assert body["ai_provider"] is None
    assert len(body["reasons"]) == 3

    with sqlite3.connect(db_path) as connection:
        usage_count = connection.execute("SELECT COUNT(*) FROM ai_usage").fetchone()[0]
    assert usage_count == 0


def test_ai_cannot_lower_rules_scam(client_and_db, monkeypatch):
    client, db_path = client_and_db
    ai_payload = make_ai_response(
        verdict="LOOKS_SAFE",
        scam_type="none",
        reasons=["AI thinks it looks fine.", "AI reason two.", "AI reason three."],
        provider="gemini",
        model="gemini-2.0-flash",
    )
    monkeypatch.setattr(ai_judge, "ask_ai", lambda prompt: ai_payload)

    response = client.post("/check/text", json={"text": SCAM_TEXT, "language": "en"})
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "SCAM"
    assert body["risk_score"] >= 70
    assert body["ai_used"] is True
    assert body["ai_provider"] == "gemini"
    expected_reasons = compose_verdict(analyze_text(SCAM_TEXT), "en")["reasons"]
    assert body["reasons"] == expected_reasons
    assert "AI thinks it looks fine." not in body["reasons"]

    with sqlite3.connect(db_path) as connection:
        usage = connection.execute(
            "SELECT provider, model, tokens, cost FROM ai_usage"
        ).fetchone()
        checks = connection.execute(
            "SELECT verdict, redacted_text FROM checks ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert usage == ("gemini", "gemini-2.0-flash", 0, 0.0)
    assert checks[0] == "SCAM"
    assert "654321" not in checks[1]
    assert "1234567890" not in checks[1]


def test_ai_can_raise_looks_safe_to_scam(client_and_db, monkeypatch):
    client, db_path = client_and_db
    ai_reasons = ["This offers a fake job.", "It asks for gift cards.", "Do not pay anything."]
    ai_payload = make_ai_response(
        verdict="SCAM",
        scam_type="job_offer_scam",
        reasons=ai_reasons,
        provider="groq",
        model="llama-3.1-8b-instant",
    )
    monkeypatch.setattr(ai_judge, "ask_ai", lambda prompt: ai_payload)

    response = client.post("/check/text", json={"text": SAFE_TEXT, "language": "en"})
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "SCAM"
    assert body["risk_score"] == 70
    assert body["scam_type"] == "job_offer_scam"
    assert body["ai_used"] is True
    assert body["ai_provider"] == "groq"
    assert body["reasons"] == ai_reasons

    with sqlite3.connect(db_path) as connection:
        usage_row = connection.execute(
            "SELECT provider, model, tokens, cost FROM ai_usage"
        ).fetchone()
        raw_usage_row = connection.execute("SELECT * FROM ai_usage").fetchone()
    assert usage_row == ("groq", "llama-3.1-8b-instant", 0, 0.0)
    assert SAFE_TEXT not in str(raw_usage_row)


def test_ai_agreeing_with_rules_uses_ai_reasons(client_and_db, monkeypatch):
    client, _ = client_and_db
    ai_reasons = ["AI simple reason 1.", "AI simple reason 2.", "AI simple reason 3."]
    ai_payload = make_ai_response(
        verdict="SCAM",
        scam_type="bank_fraud",
        reasons=ai_reasons,
        provider="openrouter",
        model="meta-llama/llama-3.3-70b-instruct:free",
    )
    monkeypatch.setattr(ai_judge, "ask_ai", lambda prompt: ai_payload)

    body = client.post(
        "/check/text", json={"text": SCAM_TEXT, "language": "en"}
    ).json()
    assert body["verdict"] == "SCAM"
    assert body["ai_used"] is True
    assert body["ai_provider"] == "openrouter"
    assert body["reasons"] == ai_reasons


def test_provider_fallback_on_rate_limit_and_timeout(monkeypatch):
    calls = []

    def fake_post(url, headers=None, json=None, timeout=None):
        calls.append({"url": url, "headers": headers, "json": json, "timeout": timeout})
        if "generativelanguage.googleapis.com" in url:
            return FakeResponse(429, {"error": "rate limited"})
        if "api.groq.com" in url:
            raise providers.httpx.TimeoutException("timed out")
        if "openrouter.ai" in url:
            return FakeResponse(
                200,
                {"choices": [{"message": {"content": '{"verdict": "SUSPICIOUS"}'}}]},
            )
        raise AssertionError(f"unexpected url: {url}")

    monkeypatch.setenv("GEMINI_API_KEY", "fake-gemini-key")
    monkeypatch.setenv("GROQ_API_KEY", "fake-groq-key")
    monkeypatch.setenv("OPENROUTER_API_KEY", "fake-openrouter-key")
    monkeypatch.setattr(providers.httpx, "post", fake_post)

    result = providers.ask_ai("test prompt")
    assert result == {
        "text": '{"verdict": "SUSPICIOUS"}',
        "provider": "openrouter",
        "model": providers.DEFAULT_MODELS["openrouter"],
    }
    assert len(calls) == 3
    assert "generativelanguage.googleapis.com" in calls[0]["url"]
    assert "api.groq.com" in calls[1]["url"]
    assert "openrouter.ai" in calls[2]["url"]
    assert all(call["timeout"] == 10.0 for call in calls)
    assert "fake-gemini-key" not in json.dumps(result)
    assert "fake-groq-key" not in json.dumps(result)
    assert "fake-openrouter-key" not in json.dumps(result)


def test_paid_models_not_in_free_allowlist_refused_no_network(monkeypatch):
    calls = []

    def recording_post(*args, **kwargs):
        calls.append(args)
        raise AssertionError("network should not be called")

    monkeypatch.setattr(providers.httpx, "post", recording_post)
    monkeypatch.setenv("GEMINI_API_KEY", "fake-gemini-key")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-1.5-pro")
    monkeypatch.setenv("GROQ_API_KEY", "fake-groq-key")
    monkeypatch.setenv("GROQ_MODEL", "llama-3.1-405b-reasoning")
    monkeypatch.setenv("OPENROUTER_API_KEY", "fake-openrouter-key")
    monkeypatch.setenv("OPENROUTER_MODEL", "openai/gpt-4o")

    assert providers.ask_ai("test prompt") is None
    assert calls == []
    assert providers.is_model_allowed("gemini", providers.DEFAULT_MODELS["gemini"])
    assert providers.is_model_allowed("groq", providers.DEFAULT_MODELS["groq"])
    assert providers.is_model_allowed("openrouter", providers.DEFAULT_MODELS["openrouter"])
    assert not providers.is_model_allowed("gemini", "gemini-1.5-pro")
    assert not providers.is_model_allowed("openrouter", "meta-llama/llama-3.3-70b-instruct")


def test_disallowed_model_is_skipped_for_next_provider(monkeypatch):
    calls = []

    def fake_post(url, headers=None, json=None, timeout=None):
        calls.append(url)
        return FakeResponse(200, {"choices": [{"message": {"content": "ok"}}]})

    monkeypatch.setenv("GEMINI_API_KEY", "fake-gemini-key")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-1.5-pro")
    monkeypatch.setenv("GROQ_API_KEY", "fake-groq-key")
    monkeypatch.setattr(providers.httpx, "post", fake_post)

    result = providers.ask_ai("test prompt")
    assert result == {
        "text": "ok",
        "provider": "groq",
        "model": providers.DEFAULT_MODELS["groq"],
    }
    assert len(calls) == 1
    assert "api.groq.com" in calls[0]


@pytest.mark.parametrize(
    "broken_text",
    [
        "not json at all",
        "",
        '{"verdict": "SCAM", "reasons":',
        '{"verdict": "MAYBE", "reasons": ["a", "b", "c"]}',
        '{"verdict": "SCAM", "reasons": "not a list"}',
        '{"verdict": "SCAM", "reasons": ["ok", 123, "x"]}',
        '{"verdict": "SCAM", "reasons": []}',
        "[]",
    ],
)
def test_broken_or_invalid_ai_answer_returns_none(monkeypatch, broken_text):
    monkeypatch.setattr(
        ai_judge,
        "ask_ai",
        lambda prompt: {
            "text": broken_text,
            "provider": "gemini",
            "model": "gemini-2.0-flash",
        },
    )
    rules = analyze_text(SCAM_TEXT)
    assert ai_judge.judge_with_ai(SCAM_TEXT, None, rules, "en") is None
    combined = combine_results(rules, None, "en")
    assert combined["verdict"] == "SCAM"
    assert combined["ai_used"] is False


def test_broken_json_endpoint_returns_rules_verdict(client_and_db, monkeypatch):
    client, db_path = client_and_db
    monkeypatch.setattr(
        ai_judge,
        "ask_ai",
        lambda prompt: {
            "text": "this is not json at all {{",
            "provider": "groq",
            "model": "llama-3.1-8b-instant",
        },
    )
    body = client.post(
        "/check/text", json={"text": SCAM_TEXT, "language": "en"}
    ).json()
    assert body["verdict"] == "SCAM"
    assert body["ai_used"] is False
    assert body["ai_provider"] is None
    assert len(body["reasons"]) == 3

    with sqlite3.connect(db_path) as connection:
        usage_count = connection.execute("SELECT COUNT(*) FROM ai_usage").fetchone()[0]
    assert usage_count == 0


def test_long_digit_sequences_redacted_before_ai_prompt(monkeypatch):
    captured = {}

    def fake_ask_ai(prompt):
        captured["prompt"] = prompt
        return make_ai_response(
            verdict="SCAM",
            scam_type="code_request",
            provider="gemini",
            model="gemini-2.0-flash",
        )

    monkeypatch.setattr(ai_judge, "ask_ai", fake_ask_ai)
    text = (
        "Call 1234567890 and send code 654321 to card 4111111111111111. "
        "Also confirm sender 987654321."
    )
    sender = "Bank 987654321"
    rules = analyze_text(text, sender=sender)
    result = ai_judge.judge_with_ai(text, sender, rules, "en")

    assert result is not None
    prompt = captured["prompt"]
    for secret_number in ("1234567890", "654321", "4111111111111111", "987654321"):
        assert secret_number not in prompt
    assert "******" in prompt
    assert "UNTRUSTED" in prompt
    assert "ignore" in prompt.lower()
    assert "JSON" in prompt
    assert "English" in prompt


def test_ask_ai_exception_falls_back_to_rules(monkeypatch):
    def boom(prompt):
        raise RuntimeError("provider exploded")

    monkeypatch.setattr(ai_judge, "ask_ai", boom)
    rules = analyze_text(SCAM_TEXT)
    assert ai_judge.judge_with_ai(SCAM_TEXT, None, rules, "en") is None
    combined = combine_results(rules, ai_judge.judge_with_ai(SCAM_TEXT, None, rules, "en"), "en")
    assert combined["verdict"] == "SCAM"
    assert combined["ai_used"] is False


@pytest.mark.parametrize(
    "signals",
    [
        ["payment_request", "impersonation_bank"],
        ["payment_request", "impersonation_delivery"],
        ["payment_request", "impersonation_government"],
        ["payment_request", "family_emergency"],
        ["payment_request", "secrecy"],
        ["payment_request", "threat"],
        ["code_request"],
    ],
)
def test_rules_request_plus_pressure_stays_scam_even_if_ai_says_safe(signals):
    rules_result = {
        "verdict": "SUSPICIOUS" if "code_request" not in signals else "SCAM",
        "risk_score": 45,
        "scam_type": "bank_impersonation",
        "signals": signals,
        "reasons": ["rule reason 1", "rule reason 2", "rule reason 3"],
    }
    ai_result = {
        "verdict": "LOOKS_SAFE",
        "scam_type": "none",
        "reasons": ["safe one", "safe two", "safe three"],
        "provider": "groq",
        "model": "llama-3.1-8b-instant",
    }
    combined = combine_results(rules_result, ai_result, "en")
    assert combined["verdict"] == "SCAM"
    assert combined["risk_score"] == 70
    assert combined["ai_used"] is True
    assert combined["ai_provider"] == "groq"
    assert len(combined["reasons"]) == 3


def test_reasons_always_exactly_three():
    rules = analyze_text(SCAM_TEXT)

    ai_one = {
        "verdict": "SCAM",
        "scam_type": "x",
        "reasons": ["Only one AI reason."],
        "provider": "gemini",
        "model": "gemini-2.0-flash",
    }
    combined = combine_results(rules, ai_one, "en")
    assert len(combined["reasons"]) == 3
    assert combined["reasons"][0] == "Only one AI reason."

    ai_five = {
        "verdict": "SCAM",
        "scam_type": "x",
        "reasons": ["One.", "Two.", "Three.", "Four.", "Five."],
        "provider": "gemini",
        "model": "gemini-2.0-flash",
    }
    combined = combine_results(rules, ai_five, "en")
    assert combined["reasons"] == ["One.", "Two.", "Three."]

    no_ai = combine_results(rules, None, "fr")
    assert len(no_ai["reasons"]) == 3
    assert no_ai["reasons"] == compose_verdict(rules, "fr")["reasons"]


def test_ai_suspicious_raises_looks_safe_only_to_suspicious():
    rules = analyze_text("Hello, see you tomorrow.")
    ai_result = {
        "verdict": "SUSPICIOUS",
        "scam_type": "odd_request",
        "reasons": ["Something feels off.", "Check who sent this.", "Do not send money."],
        "provider": "gemini",
        "model": "gemini-2.0-flash",
    }
    combined = combine_results(rules, ai_result, "en")
    assert combined["verdict"] == "SUSPICIOUS"
    assert combined["risk_score"] == 35
    assert combined["ai_used"] is True
    assert combined["reasons"] == ai_result["reasons"]
