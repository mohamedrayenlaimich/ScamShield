import sqlite3
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.db import EXPECTED_TABLES, init_db
from backend.main import app


@pytest.fixture
def client():
    return TestClient(app)


def test_health_returns_ok(client):
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["app"] == "scamshield-family"
    assert body["phase"] == 0


def test_init_db_creates_all_tables(tmp_path):
    db_path = tmp_path / "test_scamshield.db"
    init_db(db_path)
    assert db_path.exists()

    with sqlite3.connect(db_path) as connection:
        rows = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()

    tables = {row[0] for row in rows} - {"sqlite_sequence"}
    assert len(EXPECTED_TABLES) == 8
    assert tables == set(EXPECTED_TABLES)
