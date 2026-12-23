import sqlite3
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend import db as db_module
from backend.config import Settings
from backend.main import app

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


def read_frontend(name: str) -> str:
    return (FRONTEND_DIR / name).read_text(encoding="utf-8")


@pytest.fixture
def client_and_db(tmp_path, monkeypatch):
    db_path = tmp_path / "phase7_community.db"
    monkeypatch.setattr(db_module, "settings", Settings(database_path=str(db_path)))
    client = TestClient(app)
    return client, db_path


def test_alerts_list_works_and_contains_seeded_examples(client_and_db):
    client, _ = client_and_db
    response = client.get("/community/alerts")
    assert response.status_code == 200
    alerts = response.json()["alerts"]
    assert len(alerts) >= 5
    examples = [alert for alert in alerts if alert["is_example"]]
    assert len(examples) >= 5
    for alert in alerts:
        assert isinstance(alert["id"], int)
        assert alert["scam_type"]
        assert alert["date"]
        warning = alert["warning"]
        assert set(warning) >= {"en", "fr", "derja"}
        for text in (warning["en"], warning["fr"], warning["derja"]):
            assert isinstance(text, str) and text.strip()


def test_seeding_is_idempotent(client_and_db):
    client, db_path = client_and_db
    client.get("/community/alerts")
    first = client.get("/community/alerts").json()["alerts"]
    client.get("/community/alerts")
    second = client.get("/community/alerts").json()["alerts"]
    assert len(first) == len(second)
    with sqlite3.connect(db_path) as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM scam_patterns WHERE is_example = 1"
        ).fetchone()[0]
    assert count == 5


def test_report_stores_only_type_language_and_date(client_and_db):
    client, db_path = client_and_db
    client.get("/community/alerts")
    with sqlite3.connect(db_path) as connection:
        before = connection.execute("SELECT COUNT(*) FROM scam_patterns").fetchone()[0]

    sensitive = {
        "text": "My code is 123456 and my card is 4111111111111111",
        "phone": "+21620123456",
        "link": "https://evil.example.com/steal",
        "name": "Ahmed Ben Ali",
        "code": "654321",
        "message": "Call me back",
    }
    response = client.post(
        "/community/report",
        json={"scam_type": "bank_phishing", "language": "fr", **sensitive},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["ok"] is True
    assert body["scam_type"] == "bank_phishing"
    assert body["language"] == "fr"
    assert body["date"]
    assert "message" not in body
    assert "text" not in body

    with sqlite3.connect(db_path) as connection:
        connection.row_factory = sqlite3.Row
        after = connection.execute("SELECT COUNT(*) FROM scam_patterns").fetchone()[0]
        assert after == before + 1
        row = connection.execute(
            "SELECT * FROM scam_patterns ORDER BY id DESC LIMIT 1"
        ).fetchone()
        assert row["type"] == "bank_phishing"
        assert row["language"] == "fr"
        assert row["first_seen"]
        assert row["is_example"] == 0
        assert row["example_redacted"] is None
        assert row["signals_json"] is None
        dump = " ".join(str(value) for value in tuple(row) if value is not None)
    for value in sensitive.values():
        if value == "654321":
            assert "654321" not in dump
        assert value not in dump
    assert "4111111111111111" not in dump


def test_report_rejects_phone_or_link_as_scam_type(client_and_db):
    client, db_path = client_and_db
    client.get("/community/alerts")
    with sqlite3.connect(db_path) as connection:
        before = connection.execute("SELECT COUNT(*) FROM scam_patterns").fetchone()[0]

    for bad_type in (
        "+21620123456",
        "https://evil.example.com",
        "1234567890123456",
        "my code is 999999",
        "Ahmed Ben Ali",
    ):
        response = client.post(
            "/community/report", json={"scam_type": bad_type, "language": "en"}
        )
        assert response.status_code == 422

    with sqlite3.connect(db_path) as connection:
        after = connection.execute("SELECT COUNT(*) FROM scam_patterns").fetchone()[0]
    assert after == before


def test_report_invalid_language_is_rejected(client_and_db):
    client, _ = client_and_db
    response = client.post(
        "/community/report",
        json={"scam_type": "delivery_scam", "language": "https://evil.example.com"},
    )
    assert response.status_code == 422


def test_report_accepts_all_translated_languages(client_and_db):
    client, _ = client_and_db
    for language in ("en", "fr", "derja"):
        response = client.post(
            "/community/report",
            json={"scam_type": "other", "language": language},
        )
        assert response.status_code == 200
        assert response.json()["language"] == language


def test_reported_alert_appears_in_community_list(client_and_db):
    client, _ = client_and_db
    client.post(
        "/community/report",
        json={"scam_type": "job_scam", "language": "en"},
    )
    alerts = client.get("/community/alerts").json()["alerts"]
    reported = [alert for alert in alerts if alert["scam_type"] == "job_scam"]
    assert reported
    assert any(alert["is_example"] is False for alert in reported)


def test_community_frontend_contract():
    html = read_frontend("index.html")
    js = read_frontend("app.js")
    for element_id in (
        "screen-community",
        "community-alerts",
        "community-report-form",
        "community-scam-type",
        "community-report-warning",
        "community-report-status",
        "btn-report-submit",
    ):
        assert f'id="{element_id}"' in html
    for path in ("/community/alerts", "/community/report"):
        assert path in js
    for option in (
        'value="bank_phishing"',
        'value="delivery_scam"',
        'value="prize_scam"',
        'value="family_impersonation"',
        'value="gift_card_scam"',
        'value="other"',
    ):
        assert option in html
    for key in (
        "navCommunity",
        "communityTitle",
        "communityReportTitle",
        "communityReportSubmit",
        "communityExamplesBadge",
    ):
        assert js.count(f"{key}:") == 3
