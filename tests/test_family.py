import sqlite3
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend import db as db_module
from backend.agents import family as family_module
from backend.config import Settings
from backend.db import EXPECTED_TABLES, init_db
from backend.main import app

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
DEVICE_ID = "dev-test-0000000000000001"


def read_frontend(name: str) -> str:
    return (FRONTEND_DIR / name).read_text(encoding="utf-8")


@pytest.fixture
def client_and_db(tmp_path, monkeypatch):
    db_path = tmp_path / "phase6_test.db"
    monkeypatch.setattr(db_module, "settings", Settings(database_path=str(db_path)))
    family_module.reset_rate_limit()
    client = TestClient(app)
    yield client, db_path
    family_module.reset_rate_limit()


def setup_family(
    client,
    device_id=DEVICE_ID,
    name="Ahmed",
    phone="+216 20 123 456",
    code="zebrafish",
):
    return client.post(
        "/family/setup",
        json={
            "device_id": device_id,
            "trusted_name": name,
            "trusted_phone": phone,
            "code_word": code,
        },
    )


def test_setup_then_status(client_and_db):
    client, _ = client_and_db
    response = setup_family(client)
    assert response.status_code == 200
    assert response.json() == {"ok": True, "trusted_name": "Ahmed"}
    assert "zebrafish" not in response.text

    status = client.get("/family/status", params={"device_id": DEVICE_ID})
    assert status.status_code == 200
    assert status.json() == {
        "configured": True,
        "trusted_name": "Ahmed",
        "trusted_phone": "+216 20 123 456",
    }
    assert "zebrafish" not in status.text
    assert "pbkdf2" not in status.text


def test_status_unknown_device_is_not_configured(client_and_db):
    client, _ = client_and_db
    response = client.get(
        "/family/status",
        params={"device_id": "dev-unknown-0000000000000001"},
    )
    assert response.status_code == 200
    assert response.json() == {
        "configured": False,
        "trusted_name": None,
        "trusted_phone": None,
    }


def test_status_rejects_invalid_device_id(client_and_db):
    client, _ = client_and_db
    for bad_id in ("short", "bad id with spaces!", "x" * 65, ""):
        response = client.get("/family/status", params={"device_id": bad_id})
        assert response.status_code == 422


def test_code_word_is_hashed_never_plain_in_database(client_and_db):
    client, db_path = client_and_db
    code_word = "zebrafish"
    assert setup_family(client, code=code_word).status_code == 200

    raw_bytes = db_path.read_bytes()
    assert code_word.encode("utf-8") not in raw_bytes

    with sqlite3.connect(db_path) as connection:
        row = connection.execute(
            "SELECT code_word_hash FROM family_settings"
        ).fetchone()
    assert row is not None
    stored_hash = row[0]
    assert stored_hash != code_word
    assert code_word not in stored_hash
    assert stored_hash.startswith("pbkdf2_sha256$")
    assert len(stored_hash.split("$")) == 4


def test_setup_again_updates_member_and_code_word(client_and_db):
    client, db_path = client_and_db
    assert setup_family(client, code="firstword").status_code == 200
    assert setup_family(
        client,
        name="Leila",
        phone="+216 21 654 321",
        code="secondword",
    ).status_code == 200

    status = client.get("/family/status", params={"device_id": DEVICE_ID}).json()
    assert status == {
        "configured": True,
        "trusted_name": "Leila",
        "trusted_phone": "+216 21 654 321",
    }

    old_code = client.post(
        "/family/verify-code",
        json={"device_id": DEVICE_ID, "code_word": "firstword", "language": "en"},
    )
    assert old_code.status_code == 200
    assert old_code.json()["match"] is False

    new_code = client.post(
        "/family/verify-code",
        json={"device_id": DEVICE_ID, "code_word": "secondword", "language": "en"},
    )
    assert new_code.status_code == 200
    assert new_code.json()["match"] is True

    with sqlite3.connect(db_path) as connection:
        members = connection.execute(
            "SELECT COUNT(*) FROM family_members"
        ).fetchone()[0]
        settings_rows = connection.execute(
            "SELECT COUNT(*) FROM family_settings"
        ).fetchone()[0]
    assert members == 1
    assert settings_rows == 1


def test_verify_correct_and_wrong_english(client_and_db):
    client, _ = client_and_db
    setup_family(client)

    correct = client.post(
        "/family/verify-code",
        json={"device_id": DEVICE_ID, "code_word": "zebrafish", "language": "en"},
    )
    assert correct.status_code == 200
    assert correct.json() == {
        "match": True,
        "message": (
            "Correct code word. Still call them back on their real number "
            "before sending anything."
        ),
    }

    wrong = client.post(
        "/family/verify-code",
        json={"device_id": DEVICE_ID, "code_word": "shark", "language": "en"},
    )
    assert wrong.status_code == 200
    assert wrong.json() == {
        "match": False,
        "message": (
            "Wrong code word. Do NOT send money. Call your family on their real number now."
        ),
    }


def test_verify_default_language_is_english(client_and_db):
    client, _ = client_and_db
    setup_family(client)
    response = client.post(
        "/family/verify-code",
        json={"device_id": DEVICE_ID, "code_word": "zebrafish"},
    )
    assert response.status_code == 200
    assert response.json()["match"] is True
    assert response.json()["message"].startswith("Correct code word.")


def test_verify_french_and_derja_messages(client_and_db):
    client, _ = client_and_db
    setup_family(client)

    fr_match = client.post(
        "/family/verify-code",
        json={"device_id": DEVICE_ID, "code_word": "zebrafish", "language": "fr"},
    ).json()
    assert fr_match["match"] is True
    assert "Bon code secret" in fr_match["message"]

    fr_wrong = client.post(
        "/family/verify-code",
        json={"device_id": DEVICE_ID, "code_word": "nope", "language": "fr"},
    ).json()
    assert fr_wrong["match"] is False
    assert "Mauvais code secret" in fr_wrong["message"]

    family_module.reset_rate_limit()
    derja_match = client.post(
        "/family/verify-code",
        json={"device_id": DEVICE_ID, "code_word": "zebrafish", "language": "derja"},
    ).json()
    assert derja_match["match"] is True
    assert "sa7i7" in derja_match["message"]

    derja_wrong = client.post(
        "/family/verify-code",
        json={"device_id": DEVICE_ID, "code_word": "nope", "language": "derja"},
    ).json()
    assert derja_wrong["match"] is False
    assert "ghalet" in derja_wrong["message"]


def test_verify_before_setup_returns_404(client_and_db):
    client, _ = client_and_db
    response = client.post(
        "/family/verify-code",
        json={"device_id": DEVICE_ID, "code_word": "zebrafish", "language": "en"},
    )
    assert response.status_code == 404


def test_verify_rejects_empty_code_word(client_and_db):
    client, _ = client_and_db
    setup_family(client)
    response = client.post(
        "/family/verify-code",
        json={"device_id": DEVICE_ID, "code_word": "   "},
    )
    assert response.status_code == 422


def test_verify_rate_limits_after_five_wrong_tries(client_and_db):
    client, _ = client_and_db
    setup_family(client)
    for _ in range(5):
        response = client.post(
            "/family/verify-code",
            json={"device_id": DEVICE_ID, "code_word": "wrongguess", "language": "en"},
        )
        assert response.status_code == 200
        assert response.json()["match"] is False

    sixth = client.post(
        "/family/verify-code",
        json={"device_id": DEVICE_ID, "code_word": "wrongguess", "language": "en"},
    )
    assert sixth.status_code == 429

    correct_while_limited = client.post(
        "/family/verify-code",
        json={"device_id": DEVICE_ID, "code_word": "zebrafish", "language": "en"},
    )
    assert correct_while_limited.status_code == 429


def test_setup_validation_returns_422(client_and_db):
    client, db_path = client_and_db
    bad_payloads = [
        {"device_id": "tooshort", "trusted_name": "Ahmed", "trusted_phone": "123456", "code_word": "abc"},
        {"device_id": "bad device id 0000001", "trusted_name": "Ahmed", "trusted_phone": "123456", "code_word": "abc"},
        {"device_id": "x" * 65, "trusted_name": "Ahmed", "trusted_phone": "123456", "code_word": "abc"},
        {"device_id": DEVICE_ID, "trusted_name": "", "trusted_phone": "123456", "code_word": "abc"},
        {"device_id": DEVICE_ID, "trusted_name": "n" * 61, "trusted_phone": "123456", "code_word": "abc"},
        {"device_id": DEVICE_ID, "trusted_name": "Ahmed", "trusted_phone": "abcdef", "code_word": "abc"},
        {"device_id": DEVICE_ID, "trusted_name": "Ahmed", "trusted_phone": "123", "code_word": "abc"},
        {"device_id": DEVICE_ID, "trusted_name": "Ahmed", "trusted_phone": "123456789012345678901", "code_word": "abc"},
        {"device_id": DEVICE_ID, "trusted_name": "Ahmed", "trusted_phone": "123456", "code_word": "ab"},
        {"device_id": DEVICE_ID, "trusted_name": "Ahmed", "trusted_phone": "123456", "code_word": "c" * 41},
        {"device_id": DEVICE_ID, "trusted_name": "Ahmed", "trusted_phone": "123456"},
    ]
    for payload in bad_payloads:
        response = client.post("/family/setup", json=payload)
        assert response.status_code == 422, payload

    status = client.get("/family/status", params={"device_id": DEVICE_ID})
    assert status.json()["configured"] is False
    assert not db_path.exists() or status.json()["configured"] is False


def test_alert_saves_only_verdict_type_and_time(client_and_db):
    client, db_path = client_and_db
    response = client.post(
        "/family/alert",
        json={
            "device_id": DEVICE_ID,
            "verdict": "SCAM",
            "scam_type": "bank_phishing",
            "language": "en",
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert set(body.keys()) == {"ok", "alert_id", "alert_text"}
    assert body["ok"] is True
    assert isinstance(body["alert_id"], int)
    assert body["alert_text"] == (
        "ScamShield alert: I received a SCAM message (type: bank_phishing). "
        "I did not click or pay. Please call me."
    )

    with sqlite3.connect(db_path) as connection:
        connection.row_factory = sqlite3.Row
        columns = [
            row["name"] for row in connection.execute("PRAGMA table_info(alerts)")
        ]
        row = connection.execute("SELECT * FROM alerts WHERE id = ?", (body["alert_id"],)).fetchone()

    assert set(columns) == {
        "id",
        "check_id",
        "device_id",
        "verdict",
        "scam_type",
        "sent_to",
        "channel",
        "status",
        "created_at",
    }
    assert row["device_id"] == DEVICE_ID
    assert row["verdict"] == "SCAM"
    assert row["scam_type"] == "bank_phishing"
    assert row["check_id"] is None
    assert row["sent_to"] is None
    assert row["channel"] is None
    assert row["status"] is None
    assert row["created_at"]


def test_alert_suspicious_and_translations(client_and_db):
    client, _ = client_and_db
    fr = client.post(
        "/family/alert",
        json={
            "device_id": DEVICE_ID,
            "verdict": "SUSPICIOUS",
            "scam_type": "delivery_fee",
            "language": "fr",
        },
    )
    assert fr.status_code == 200
    assert "SUSPECT" in fr.json()["alert_text"]
    assert "delivery_fee" in fr.json()["alert_text"]
    assert "Appelez-moi" in fr.json()["alert_text"]

    derja = client.post(
        "/family/alert",
        json={
            "device_id": DEVICE_ID,
            "verdict": "SCAM",
            "scam_type": "prize",
            "language": "derja",
        },
    )
    assert derja.status_code == 200
    assert "prize" in derja.json()["alert_text"]
    assert "3ayetli" in derja.json()["alert_text"]


def test_alert_rejects_safe_or_invalid_verdict(client_and_db):
    client, db_path = client_and_db
    for verdict in ("LOOKS_SAFE", "safe", "", "SCAM!"):
        response = client.post(
            "/family/alert",
            json={"device_id": DEVICE_ID, "verdict": verdict, "scam_type": "other"},
        )
        assert response.status_code == 422

    bad_device = client.post(
        "/family/alert",
        json={"device_id": "nope", "verdict": "SCAM", "scam_type": "other"},
    )
    assert bad_device.status_code == 422

    init_db(db_path)
    with sqlite3.connect(db_path) as connection:
        count = connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    assert count == 0


def test_alert_does_not_leak_code_word(client_and_db):
    client, _ = client_and_db
    setup_family(client, code="zebrafish")
    response = client.post(
        "/family/alert",
        json={
            "device_id": DEVICE_ID,
            "verdict": "SCAM",
            "scam_type": "bank_phishing",
            "language": "en",
        },
    )
    assert response.status_code == 200
    assert "zebrafish" not in response.text
    assert "zebrafish" not in str(response.json())


def test_old_database_is_migrated(tmp_path):
    db_path = tmp_path / "legacy.db"
    with sqlite3.connect(db_path) as connection:
        connection.executescript(
            """
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                language TEXT NOT NULL DEFAULT 'fr',
                country TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER REFERENCES users(id),
                input_kind TEXT NOT NULL,
                redacted_text TEXT,
                sender TEXT,
                links_json TEXT,
                risk_score INTEGER,
                verdict TEXT,
                scam_type TEXT,
                signals_json TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                check_id INTEGER NOT NULL REFERENCES checks(id),
                sent_to TEXT,
                channel TEXT,
                status TEXT,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
            INSERT INTO checks (input_kind, verdict) VALUES ('text', 'SCAM');
            INSERT INTO alerts (check_id, sent_to, channel, status)
            VALUES (1, '+21620000000', 'sms', 'pending');
            """
        )

    init_db(db_path)

    with sqlite3.connect(db_path) as connection:
        connection.row_factory = sqlite3.Row
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        } - {"sqlite_sequence"}
        assert tables == set(EXPECTED_TABLES)

        user_columns = {
            row["name"] for row in connection.execute("PRAGMA table_info(users)")
        }
        assert "device_id" in user_columns

        alert_columns = {
            row["name"]: row for row in connection.execute("PRAGMA table_info(alerts)")
        }
        assert {"device_id", "verdict", "scam_type"}.issubset(alert_columns)
        assert alert_columns["check_id"]["notnull"] == 0

        migrated = connection.execute("SELECT * FROM alerts").fetchone()
        assert migrated["check_id"] == 1
        assert migrated["sent_to"] == "+21620000000"
        assert migrated["verdict"] is None

        connection.execute(
            "INSERT INTO alerts (device_id, verdict, scam_type) VALUES (?, ?, ?)",
            (DEVICE_ID, "SCAM", "bank_phishing"),
        )

    init_db(db_path)
    with sqlite3.connect(db_path) as connection:
        count = connection.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    assert count == 2


def test_frontend_has_family_elements():
    html = read_frontend("index.html")
    for element_id in (
        "btn-family",
        "family-name",
        "family-phone",
        "family-code",
        "btn-family-save",
        "family-trusted-name",
        "btn-family-call",
        "btn-family-check-code",
        "btn-family-change",
        "family-verify-input",
        "btn-family-verify-submit",
        "family-result-word",
        "family-result-message",
        "btn-alert-family",
    ):
        assert f'id="{element_id}"' in html
    for screen_id in (
        "screen-family",
        "screen-family-setup",
        "screen-family-success",
        "screen-family-verify",
        "screen-family-result",
    ):
        assert f'id="{screen_id}"' in html
    assert 'btn-family-call' in html
    assert 'href="tel:' in html


def test_frontend_family_js_contract():
    js = read_frontend("app.js")
    for path in (
        "/family/setup",
        "/family/status",
        "/family/verify-code",
        "/family/alert",
    ):
        assert path in js
    assert "scamshield_device_id" in js
    assert "https://wa.me/" in js
    assert "tel:" in js
    assert "sms:?body=" in js
    assert "family-code" in js
    assert js.count("localStorage.setItem") == 3
    assert "localStorage.setItem(DEVICE_STORAGE_KEY" in js
    assert "localStorage.setItem(STORAGE_KEY" in js
    assert "localStorage.setItem(THEME_STORAGE_KEY" in js

    # Alert button only appears for SCAM or SUSPICIOUS.
    assert 'FAMILY_VERDICTS = ["SCAM", "SUSPICIOUS"]' in js
    assert "btn-alert-family" in js
    # Code word input is cleared after saving and never saved in localStorage.
    assert 'byId("family-code").value = ""' in js
    assert "localStorage.setItem(\"scamshield_code_word" not in js
    assert "localStorage.setItem('scamshield_code_word" not in js


def test_frontend_family_labels_exist_in_all_languages():
    js = read_frontend("app.js")
    for key in (
        "btnFamily",
        "familyTitle",
        "familyIntro",
        "familySetupTitle",
        "familyVerifyTitle",
        "btnAlertFamily",
        "familyResultCorrect",
        "familyResultWrong",
        "familyNeedSetup",
    ):
        assert js.count(f"{key}:") == 3, key
