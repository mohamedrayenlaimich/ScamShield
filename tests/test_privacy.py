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
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_module,
        "settings",
        Settings(database_path=str(tmp_path / "phase8_privacy.db")),
    )
    return TestClient(app)


def test_privacy_page_loads_and_is_linked_from_home(client):
    response = client.get("/app/")
    assert response.status_code == 200
    html = response.text
    assert 'id="btn-privacy"' in html
    assert 'id="screen-privacy"' in html
    assert 'id="privacy-title"' in html
    for key in (
        "btnPrivacy",
        "privacyTitle",
        "privacyScreenshots",
        "privacyKept",
        "privacyNoSell",
        "privacyCodes",
        "privacyHelp",
    ):
        assert f'data-i18n="{key}"' in html


def test_privacy_content_covers_required_points_in_all_languages():
    js = read_frontend("app.js")
    for key in (
        "privacyTitle",
        "privacyScreenshots",
        "privacyKept",
        "privacyNoSell",
        "privacyCodes",
        "privacyHelp",
    ):
        assert js.count(f"{key}:") == 3, key
    translations = js.split("var TRANSLATIONS = {", 1)[1]
    english = translations.split("en: {", 1)[1].split("fr: {", 1)[0]
    assert "never stored" in english
    assert "never sell your data" in english
    assert "not a guarantee" in english
    assert "salted hashes" in english


def test_wakeup_loading_state_exists_in_all_languages():
    html = read_frontend("index.html")
    js = read_frontend("app.js")
    assert 'id="screen-loading"' in html
    assert 'id="wakeup-note"' in html
    assert 'data-i18n="wakeupNote"' in html
    assert js.count("wakeupNote:") == 3
    translations = js.split("var TRANSLATIONS = {", 1)[1]
    english = translations.split("en: {", 1)[1].split("fr: {", 1)[0]
    assert "One moment" in english


def test_health_route_answers(client):
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["app"] == "scamshield-family"
