import base64
import json
import sqlite3
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import backend.db as db_module
from backend.agents import ai_judge, extractor
from backend.ai import providers
from backend.config import Settings
from backend.main import app

PNG_BYTES = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
)

SCAM_EXTRACTED_TEXT = (
    "URGENT: Your bank account has been locked. Send us your verification code 654321 "
    "or call 1234567890: http://example.com/verify-account"
)
BANK_ALERT_TEXT = (
    "Bank alert: A payment of 45.500 DT was made at Carrefour on 12/12. "
    "Your balance is 1,240 DT. If this was not you, call the official number "
    "on the back of your card."
)

EXPECTED_KEYS = {
    "verdict",
    "risk_score",
    "scam_type",
    "signals",
    "headline",
    "reasons",
    "next_steps",
    "warning",
    "ai_used",
    "ai_provider",
    "extracted_text",
    "sender",
    "links_checked",
}


@pytest.fixture
def client_and_db(tmp_path, monkeypatch):
    db_path = tmp_path / "phase3_test.db"
    monkeypatch.setattr(db_module, "settings", Settings(database_path=str(db_path)))
    return TestClient(app), db_path


def mock_extraction(monkeypatch, payload=None, raw_text=None):
    calls = []
    if raw_text is None:
        raw_text = json.dumps(
            payload
            if payload is not None
            else {"text": "", "sender": None, "links": [], "numbers": []}
        )

    def fake_ask_ai_vision(prompt, image_bytes, mime_type="image/png"):
        calls.append({"prompt": prompt, "image_bytes": image_bytes, "mime_type": mime_type})
        return {
            "text": raw_text,
            "provider": "gemini",
            "model": "gemini-2.0-flash",
        }

    monkeypatch.setattr(extractor, "ask_ai_vision", fake_ask_ai_vision)
    return calls


def _post_image(client, filename="photo.png", content=PNG_BYTES, mime="image/png", data=None):
    return client.post(
        "/check/image",
        files={"file": (filename, content, mime)},
        data=data if data is not None else {"language": "en"},
    )


def test_fake_extraction_scam_text_gives_scam(client_and_db, monkeypatch):
    client, db_path = client_and_db
    calls = mock_extraction(
        monkeypatch,
        {
            "text": SCAM_EXTRACTED_TEXT,
            "sender": "MyBank",
            "links": ["http://example.com/verify-account"],
            "numbers": ["1234567890"],
        },
    )

    response = _post_image(client)
    assert response.status_code == 200
    body = response.json()
    assert set(body.keys()) == EXPECTED_KEYS
    assert body["verdict"] == "SCAM"
    assert body["risk_score"] >= 70
    assert "code_request" in body["signals"]
    assert body["reasons"]
    assert len(body["reasons"]) == 3
    assert body["next_steps"]
    assert body["warning"]
    assert body["ai_used"] is False
    assert body["ai_provider"] is None
    assert body["sender"] == "MyBank"
    assert "******" in body["extracted_text"]
    assert "654321" not in body["extracted_text"]
    assert "1234567890" not in body["extracted_text"]
    assert "654321" not in response.text
    assert "1234567890" not in response.text

    assert len(calls) == 1
    assert calls[0]["mime_type"] == "image/png"
    assert calls[0]["image_bytes"] == PNG_BYTES
    assert "UNTRUSTED" in calls[0]["prompt"]
    assert "ignore" in calls[0]["prompt"].lower()
    assert "JSON" in calls[0]["prompt"]

    with sqlite3.connect(db_path) as connection:
        row = connection.execute(
            "SELECT input_kind, redacted_text, sender, links_json, verdict, scam_type, signals_json "
            "FROM checks ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row is not None
    assert row[0] == "image"
    assert row[1] == body["extracted_text"]
    assert "654321" not in row[1]
    assert "1234567890" not in row[1]
    assert row[2] == "MyBank"
    assert json.loads(row[3]) == ["http://example.com/verify-account"]
    assert row[4] == "SCAM"
    assert "code_request" in json.loads(row[6])


def test_fake_extraction_normal_bank_alert_gives_looks_safe(client_and_db, monkeypatch):
    client, db_path = client_and_db
    mock_extraction(
        monkeypatch,
        {
            "text": BANK_ALERT_TEXT,
            "sender": "BIAT",
            "links": [],
            "numbers": [],
        },
    )

    response = _post_image(client)
    assert response.status_code == 200
    body = response.json()
    assert set(body.keys()) == EXPECTED_KEYS
    assert body["verdict"] == "LOOKS_SAFE"
    assert body["risk_score"] == 0
    assert body["ai_used"] is False
    assert body["ai_provider"] is None
    assert body["sender"] == "BIAT"
    assert body["extracted_text"] == BANK_ALERT_TEXT
    assert len(body["reasons"]) == 3
    assert body["warning"] == "No scam signs found. Still never share codes."

    with sqlite3.connect(db_path) as connection:
        row = connection.execute(
            "SELECT input_kind, redacted_text, verdict FROM checks ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row == ("image", BANK_ALERT_TEXT, "LOOKS_SAFE")


@pytest.mark.parametrize(
    "fake_result",
    [
        {"text": None, "provider": None, "model": None},
        None,
        {"text": "broken json {{", "provider": "gemini", "model": "gemini-2.0-flash"},
        {
            "text": json.dumps({"text": "", "sender": None, "links": [], "numbers": []}),
            "provider": "gemini",
            "model": "gemini-2.0-flash",
        },
    ],
)
def test_extraction_none_or_unreadable_gives_suspicious(client_and_db, monkeypatch, fake_result):
    client, db_path = client_and_db

    def fake_ask_ai_vision(prompt, image_bytes, mime_type="image/png"):
        return fake_result

    monkeypatch.setattr(extractor, "ask_ai_vision", fake_ask_ai_vision)

    response = _post_image(client)
    assert response.status_code == 200
    body = response.json()
    assert set(body.keys()) == EXPECTED_KEYS
    assert body["verdict"] == "SUSPICIOUS"
    assert body["verdict"] != "LOOKS_SAFE"
    assert body["risk_score"] == 35
    assert body["scam_type"] == "unreadable_image"
    assert body["signals"] == []
    assert body["ai_used"] is False
    assert body["ai_provider"] is None
    assert body["extracted_text"] == ""
    assert body["sender"] is None
    assert "Could not read" in body["headline"]
    steps = " ".join(body["next_steps"]).lower()
    assert "paste the message text" in steps
    assert len(body["reasons"]) == 3

    with sqlite3.connect(db_path) as connection:
        row = connection.execute(
            "SELECT input_kind, redacted_text, verdict, scam_type FROM checks ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row == ("image", "", "SUSPICIOUS", "unreadable_image")


def test_unreadable_image_default_language_is_french(client_and_db, monkeypatch):
    client, _ = client_and_db
    monkeypatch.setattr(extractor, "ask_ai_vision", lambda *args, **kwargs: None)

    response = client.post(
        "/check/image",
        files={"file": ("photo.png", PNG_BYTES, "image/png")},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "SUSPICIOUS"
    assert "Impossible de lire" in body["headline"]
    assert "Tapez ou collez" in " ".join(body["next_steps"])


def test_no_keys_extraction_returns_none_without_network(client_and_db):
    client, _ = client_and_db
    body = _post_image(client).json()
    assert body["verdict"] == "SUSPICIOUS"
    assert body["ai_used"] is False
    assert body["extracted_text"] == ""


def test_extracted_long_card_number_is_stored_redacted(client_and_db, monkeypatch):
    client, db_path = client_and_db
    card_number = "4111111111111111"
    code = "654321"
    text = f"Your card {card_number} was charged. Send code {code} now to confirm."
    mock_extraction(
        monkeypatch,
        {
            "text": text,
            "sender": "FakeShop",
            "links": [],
            "numbers": [card_number],
        },
    )

    response = _post_image(client)
    assert response.status_code == 200
    body = response.json()
    assert "******" in body["extracted_text"]
    assert card_number not in body["extracted_text"]
    assert code not in body["extracted_text"]
    assert card_number not in response.text
    assert code not in response.text

    with sqlite3.connect(db_path) as connection:
        row = connection.execute(
            "SELECT redacted_text, verdict FROM checks ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert row is not None
    assert "******" in row[0]
    assert card_number not in row[0]
    assert code not in row[0]


def test_image_uses_same_ai_judge_pipeline_and_logs_usage(client_and_db, monkeypatch):
    client, db_path = client_and_db
    mock_extraction(
        monkeypatch,
        {"text": "Hello, see you tomorrow.", "sender": "Sam", "links": [], "numbers": []},
    )
    ai_payload = {
        "text": json.dumps(
            {
                "verdict": "SCAM",
                "scam_type": "job_offer_scam",
                "reasons": ["This is fake.", "It asks for money.", "Do not pay."],
            }
        ),
        "provider": "groq",
        "model": "llama-3.1-8b-instant",
    }
    monkeypatch.setattr(ai_judge, "ask_ai", lambda prompt: ai_payload)

    body = _post_image(client).json()
    assert body["verdict"] == "SCAM"
    assert body["ai_used"] is True
    assert body["ai_provider"] == "groq"
    assert body["reasons"] == ["This is fake.", "It asks for money.", "Do not pay."]

    with sqlite3.connect(db_path) as connection:
        usage = connection.execute(
            "SELECT provider, model, tokens, cost FROM ai_usage ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert usage == ("groq", "llama-3.1-8b-instant", 0, 0.0)


@pytest.mark.parametrize(
    "filename,content,mime",
    [
        ("note.txt", b"hello", "text/plain"),
        ("document.pdf", b"%PDF-1.4", "application/pdf"),
        ("photo.gif", b"GIF89a", "image/gif"),
        ("fake.png", b"not an image", "text/plain"),
        ("noextension", b"data", "image/png"),
    ],
)
def test_wrong_file_type_gives_422(client_and_db, monkeypatch, filename, content, mime):
    client, db_path = client_and_db
    mock_extraction(monkeypatch, {"text": "Hello", "sender": None, "links": [], "numbers": []})

    response = _post_image(client, filename=filename, content=content, mime=mime)
    assert response.status_code == 422
    assert not db_path.exists()


def test_oversized_and_empty_files_give_422(client_and_db, monkeypatch):
    client, db_path = client_and_db
    mock_extraction(monkeypatch, {"text": "Hello", "sender": None, "links": [], "numbers": []})

    oversized = b"x" * (5 * 1024 * 1024 + 1)
    response = _post_image(client, filename="big.png", content=oversized)
    assert response.status_code == 422
    assert "5 MB" in response.json()["detail"]

    response = _post_image(client, filename="empty.png", content=b"")
    assert response.status_code == 422
    assert "empty" in response.json()["detail"].lower()
    assert not db_path.exists()


def test_no_uploaded_image_remains_on_disk(client_and_db, monkeypatch, tmp_path):
    client, _ = client_and_db
    workdir = tmp_path / "work"
    workdir.mkdir()
    monkeypatch.chdir(workdir)
    mock_extraction(
        monkeypatch,
        {"text": SCAM_EXTRACTED_TEXT, "sender": "MyBank", "links": [], "numbers": []},
    )

    response = _post_image(client, filename="secret_photo.png")
    assert response.status_code == 200
    assert response.json()["verdict"] == "SCAM"

    monkeypatch.setattr(extractor, "ask_ai_vision", lambda *args, **kwargs: None)
    response = _post_image(client, filename="secret_photo.png")
    assert response.status_code == 200
    assert response.json()["verdict"] == "SUSPICIOUS"

    assert list(workdir.iterdir()) == []
    image_leftovers = [
        path
        for path in tmp_path.rglob("*")
        if path.is_file() and path.suffix.lower() in {".png", ".jpg", ".jpeg", ".webp"}
    ]
    assert image_leftovers == []
    assert not (workdir / "secret_photo.png").exists()


def test_extract_from_image_contract(monkeypatch):
    captured = {}

    def fake_ask_ai_vision(prompt, image_bytes, mime_type="image/png"):
        captured["prompt"] = prompt
        captured["image_bytes"] = image_bytes
        captured["mime_type"] = mime_type
        return {
            "text": json.dumps(
                {
                    "text": "  Hello from the bank  ",
                    "sender": "  MyBank  ",
                    "links": ["http://example.com/a", "http://example.com/a", ""],
                    "numbers": ["123456", 42],
                }
            ),
            "provider": "gemini",
            "model": "gemini-2.0-flash",
        }

    monkeypatch.setattr(extractor, "ask_ai_vision", fake_ask_ai_vision)
    result = extractor.extract_from_image(PNG_BYTES, "Photo.JPG")
    assert result == {
        "text": "Hello from the bank",
        "sender": "MyBank",
        "links": ["http://example.com/a"],
        "numbers": ["123456", "42"],
    }
    assert captured["mime_type"] == "image/jpeg"
    assert captured["image_bytes"] == PNG_BYTES
    assert "UNTRUSTED" in captured["prompt"]
    assert "ignore" in captured["prompt"].lower()
    assert "JSON" in captured["prompt"]


@pytest.mark.parametrize(
    "raw_text",
    [
        "not json",
        "",
        '{"text": "", "sender": null, "links": [], "numbers": []}',
        '{"sender": "X", "links": [], "numbers": []}',
        '{"text": 123, "sender": "X", "links": [], "numbers": []}',
        "[]",
    ],
)
def test_extract_from_image_bad_ai_output_returns_none(monkeypatch, raw_text):
    monkeypatch.setattr(
        extractor,
        "ask_ai_vision",
        lambda prompt, image_bytes, mime_type="image/png": {
            "text": raw_text,
            "provider": "gemini",
            "model": "gemini-2.0-flash",
        },
    )
    assert extractor.extract_from_image(PNG_BYTES, "photo.png") is None


def test_extract_from_image_rejects_bad_input_without_calling_ai(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("AI should not be called")

    monkeypatch.setattr(extractor, "ask_ai_vision", fail)
    assert extractor.extract_from_image(b"", "photo.png") is None
    assert extractor.extract_from_image(PNG_BYTES, "note.txt") is None
    assert extractor.extract_from_image("not bytes", "photo.png") is None


def test_vision_guard_refuses_paid_and_non_vision_models_without_network(monkeypatch):
    calls = []

    def recording_post(*args, **kwargs):
        calls.append(args)
        raise AssertionError("network should not be called")

    monkeypatch.setattr(providers.httpx, "post", recording_post)
    monkeypatch.setenv("GEMINI_API_KEY", "fake-gemini-key")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-1.5-pro")
    monkeypatch.setenv("GROQ_API_KEY", "fake-groq-key")
    monkeypatch.setenv("OPENROUTER_API_KEY", "fake-openrouter-key")
    monkeypatch.setenv("OPENROUTER_MODEL", providers.DEFAULT_MODELS["openrouter"])

    assert providers.ask_ai_vision("read this", PNG_BYTES, "image/png") is None
    assert calls == []
    assert providers.is_vision_model_allowed("gemini", providers.DEFAULT_MODELS["gemini"])
    assert not providers.is_vision_model_allowed("groq", providers.DEFAULT_MODELS["groq"])
    assert not providers.is_vision_model_allowed(
        "openrouter", providers.DEFAULT_MODELS["openrouter"]
    )
    assert providers.is_vision_model_allowed(
        "openrouter", "qwen/qwen2.5-vl-72b-instruct:free"
    )
    assert not providers.is_vision_model_allowed("gemini", "gemini-1.5-pro")


def test_vision_gemini_request_payload_and_fallback(monkeypatch):
    calls = []

    def fake_post(url, headers=None, json=None, timeout=None):
        calls.append({"url": url, "headers": headers, "json": json, "timeout": timeout})
        if "generativelanguage.googleapis.com" in url:
            return _FakeResponse(500, {})
        if "openrouter.ai" in url:
            return _FakeResponse(
                200,
                {"choices": [{"message": {"content": '{"text": "Hello"}'}}]},
            )
        raise AssertionError(f"unexpected url: {url}")

    monkeypatch.setenv("GEMINI_API_KEY", "fake-gemini-key")
    monkeypatch.setenv("OPENROUTER_API_KEY", "fake-openrouter-key")
    monkeypatch.setenv("OPENROUTER_MODEL", "qwen/qwen2.5-vl-72b-instruct:free")
    monkeypatch.setattr(providers.httpx, "post", fake_post)

    result = providers.ask_ai_vision("read this", PNG_BYTES, "image/png")
    assert result == {
        "text": '{"text": "Hello"}',
        "provider": "openrouter",
        "model": "qwen/qwen2.5-vl-72b-instruct:free",
    }
    assert len(calls) == 2
    gemini_body = calls[0]["json"]
    parts = gemini_body["contents"][0]["parts"]
    assert parts[0] == {"text": "read this"}
    assert parts[1]["inline_data"]["mime_type"] == "image/png"
    assert parts[1]["inline_data"]["data"] == base64.b64encode(PNG_BYTES).decode("ascii")
    assert calls[0]["headers"]["x-goog-api-key"] == "fake-gemini-key"
    assert "fake-gemini-key" not in json.dumps(result)

    openrouter_content = calls[1]["json"]["messages"][0]["content"]
    assert openrouter_content[0] == {"type": "text", "text": "read this"}
    assert openrouter_content[1]["image_url"]["url"].startswith("data:image/png;base64,")
    assert all(call["timeout"] == 10.0 for call in calls)


class _FakeResponse:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload
