import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend import db as db_module
from backend import rate_limit
from backend.config import Settings
from backend.main import app

DEVICE_ID = "dev-limit-0000000000000001"
PNG_BYTES = b"\x89PNG\r\n\x1a\n"


@pytest.fixture
def client_and_db(tmp_path, monkeypatch):
    db_path = tmp_path / "phase8_limit.db"
    monkeypatch.setattr(db_module, "settings", Settings(database_path=str(db_path)))
    client = TestClient(app)
    return client, db_path


def test_check_text_rate_limit_blocks_after_limit(client_and_db, monkeypatch):
    client, _ = client_and_db
    monkeypatch.setattr(rate_limit, "CHECK_LIMIT", 3)
    payload = {"text": "Hello, see you at 5 pm near the cafe.", "language": "en"}
    for _ in range(3):
        response = client.post("/check/text", json=payload)
        assert response.status_code == 200
    blocked = client.post("/check/text", json=payload)
    assert blocked.status_code == 429
    assert blocked.json()["detail"] == rate_limit.RATE_LIMIT_MESSAGES["en"]
    assert blocked.headers.get("Retry-After") == "60"


def test_check_link_rate_limit_uses_request_language(client_and_db, monkeypatch):
    client, _ = client_and_db
    monkeypatch.setattr(rate_limit, "CHECK_LIMIT", 1)
    payload = {"url": "https://www.example.com", "language": "fr"}
    assert client.post("/check/link", json=payload).status_code == 200
    blocked = client.post("/check/link", json=payload)
    assert blocked.status_code == 429
    assert blocked.json()["detail"] == rate_limit.RATE_LIMIT_MESSAGES["fr"]


def test_check_image_rate_limit_blocks_after_limit(client_and_db, monkeypatch):
    client, _ = client_and_db
    monkeypatch.setattr(rate_limit, "CHECK_LIMIT", 1)
    files = {"file": ("photo.png", PNG_BYTES, "image/png")}
    first = client.post("/check/image", files=files, data={"language": "en"})
    assert first.status_code == 200
    second = client.post("/check/image", files=files, data={"language": "en"})
    assert second.status_code == 429
    assert second.json()["detail"] == rate_limit.RATE_LIMIT_MESSAGES["en"]


def test_verify_code_rate_limit_blocks_after_limit(client_and_db, monkeypatch):
    client, _ = client_and_db
    setup = client.post(
        "/family/setup",
        json={
            "device_id": DEVICE_ID,
            "trusted_name": "Ahmed",
            "trusted_phone": "+216 20 123 456",
            "code_word": "zebrafish",
        },
    )
    assert setup.status_code == 200

    monkeypatch.setattr(rate_limit, "VERIFY_LIMIT", 2)
    payload = {
        "device_id": DEVICE_ID,
        "code_word": "zebrafish",
        "language": "en",
    }
    assert client.post("/family/verify-code", json=payload).status_code == 200
    assert client.post("/family/verify-code", json=payload).status_code == 200
    blocked = client.post("/family/verify-code", json=payload)
    assert blocked.status_code == 429
    assert blocked.json()["detail"] == rate_limit.RATE_LIMIT_MESSAGES["en"]


def test_different_clients_are_limited_separately(client_and_db, monkeypatch):
    client, _ = client_and_db
    monkeypatch.setattr(rate_limit, "CHECK_LIMIT", 1)
    payload = {"text": "Hello, see you at 5 pm.", "language": "en"}
    assert client.post("/check/text", json=payload).status_code == 200
    assert client.post("/check/text", json=payload).status_code == 429
    rate_limit.reset_rate_limits()
    assert client.post("/check/text", json=payload).status_code == 200
