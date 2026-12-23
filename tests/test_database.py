import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend import db as db_module
from backend.config import Settings, load_settings
from backend.db import EXPECTED_TABLES, init_db

FAKE_DATABASE_URL = "postgresql://user:not-a-real-secret@example.neon.tech/scamshield"


class FakeCursor:
    def __init__(self, log):
        self.log = log
        self._row = None
        self._rows = []

    def execute(self, sql, params=None):
        self.log.append((sql, params))
        if "RETURNING id" in sql:
            self._row = {"id": 77}
        elif sql.strip().upper().startswith("SELECT"):
            self._rows = []
        return self

    def fetchone(self):
        return self._row

    def fetchall(self):
        return list(self._rows)

    def __iter__(self):
        return iter(self._rows)


class FakeRawConnection:
    def __init__(self):
        self.log = []
        self.commits = 0
        self.closed = False

    def cursor(self):
        return FakeCursor(self.log)

    def commit(self):
        self.commits += 1

    def rollback(self):
        pass

    def close(self):
        self.closed = True


def test_database_url_unset_uses_sqlite(tmp_path, monkeypatch):
    db_path = tmp_path / "local.db"
    monkeypatch.setattr(
        db_module, "settings", Settings(database_path=str(db_path), database_url="")
    )

    def fail_connect(url):
        raise AssertionError("Postgres must not be used without DATABASE_URL")

    monkeypatch.setattr(db_module, "_connect_postgres", fail_connect)

    connection = db_module.get_connection()
    assert isinstance(connection, sqlite3.Connection)
    connection.close()

    init_db()
    with sqlite3.connect(db_path) as raw:
        tables = {
            row[0]
            for row in raw.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            ).fetchall()
        }
    assert tables - {"sqlite_sequence"} == set(EXPECTED_TABLES)


def test_database_url_set_selects_postgres(monkeypatch):
    fake = FakeRawConnection()
    calls = []

    def fake_connect(url):
        calls.append(url)
        return fake

    monkeypatch.setattr(
        db_module, "settings", Settings(database_url=FAKE_DATABASE_URL)
    )
    monkeypatch.setattr(db_module, "_connect_postgres", fake_connect)

    connection = db_module.get_connection()
    assert isinstance(connection, db_module._PostgresConnection)
    assert calls == [FAKE_DATABASE_URL]


def test_fresh_postgres_init_creates_all_tables(monkeypatch):
    fake = FakeRawConnection()
    monkeypatch.setattr(
        db_module, "settings", Settings(database_url=FAKE_DATABASE_URL)
    )
    monkeypatch.setattr(db_module, "_connect_postgres", lambda url: fake)

    init_db()

    statements = [sql for sql, _ in fake.log]
    joined = "\n".join(statements)
    for table in EXPECTED_TABLES:
        assert f"CREATE TABLE IF NOT EXISTS {table}" in joined
    assert "AUTOINCREMENT" not in joined
    assert "SERIAL PRIMARY KEY" in joined
    assert "idx_users_device_id" in joined
    assert fake.commits >= 1
    assert fake.closed is True


def test_postgres_adapter_translates_placeholders_and_returns_id():
    fake = FakeRawConnection()
    connection = db_module._PostgresConnection(fake)

    cursor = connection.execute(
        "INSERT INTO checks (input_kind, verdict) VALUES (?, ?)", ("text", "SCAM")
    )
    sql, params = fake.log[-1]
    assert cursor.lastrowid == 77
    assert "?" not in sql
    assert "%s" in sql
    assert sql.endswith("RETURNING id")
    assert params == ("text", "SCAM")

    connection.execute(
        "INSERT INTO family_settings (user_id, code_word_hash) VALUES (?, ?)",
        (1, "hash"),
    )
    settings_sql = fake.log[-1][0]
    assert "RETURNING" not in settings_sql


def test_database_url_is_not_in_settings_repr():
    monkeypatch = pytest.MonkeyPatch()
    try:
        monkeypatch.setenv("DATABASE_URL", FAKE_DATABASE_URL)
        settings = load_settings()
    finally:
        monkeypatch.undo()
    assert settings.database_url == FAKE_DATABASE_URL
    assert "not-a-real-secret" not in repr(settings)


def test_port_reads_from_environment_with_default(monkeypatch):
    monkeypatch.delenv("PORT", raising=False)
    assert load_settings().port == 8000
    monkeypatch.setenv("PORT", "9123")
    assert load_settings().port == 9123
    monkeypatch.setenv("PORT", "not-a-port")
    assert load_settings().port == 8000
