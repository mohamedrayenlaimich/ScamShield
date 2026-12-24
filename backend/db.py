import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import Union

from .config import settings

DBPath = Union[str, Path, None]

EXPECTED_TABLES = (
    "users",
    "family_members",
    "family_settings",
    "checks",
    "alerts",
    "scam_patterns",
    "training_progress",
    "ai_usage",
    "domain_intel",
)

ALERTS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    check_id INTEGER REFERENCES checks(id),
    device_id TEXT,
    verdict TEXT,
    scam_type TEXT,
    sent_to TEXT,
    channel TEXT,
    status TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
"""

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    language TEXT NOT NULL DEFAULT 'fr',
    country TEXT,
    device_id TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS family_members (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL REFERENCES users(id),
    name TEXT NOT NULL,
    relation TEXT,
    contact TEXT NOT NULL,
    is_trusted INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS family_settings (
    user_id INTEGER PRIMARY KEY REFERENCES users(id),
    code_word_hash TEXT,
    alert_on_red INTEGER NOT NULL DEFAULT 1,
    alert_on_orange INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS checks (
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

CREATE TABLE IF NOT EXISTS scam_patterns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,
    language TEXT NOT NULL,
    example_redacted TEXT,
    signals_json TEXT,
    first_seen TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    reports INTEGER NOT NULL DEFAULT 0,
    is_example INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS training_progress (
    user_id INTEGER PRIMARY KEY REFERENCES users(id),
    streak INTEGER NOT NULL DEFAULT 0,
    correct INTEGER NOT NULL DEFAULT 0,
    total INTEGER NOT NULL DEFAULT 0,
    last_played TEXT
);

CREATE TABLE IF NOT EXISTS ai_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    tokens INTEGER NOT NULL DEFAULT 0,
    cost REAL NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS domain_intel (
    domain TEXT NOT NULL,
    kind TEXT NOT NULL,
    result_json TEXT NOT NULL,
    fetched_at REAL NOT NULL,
    PRIMARY KEY (domain, kind)
);
"""


def _insert_target(sql: str) -> str:
    parts = sql.strip().split()
    if len(parts) >= 3 and parts[0].upper() == "INSERT" and parts[1].upper() == "INTO":
        return parts[2].strip('"').split("(")[0].lower()
    return ""


def _translate_sql(sql: str) -> str:
    return sql.replace("?", "%s")


def _database_url() -> str:
    return (getattr(settings, "database_url", "") or "").strip()


def _use_postgres(db_path: DBPath = None) -> bool:
    return db_path is None and bool(_database_url())


def _connect_postgres(url: str):
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as exc:
        raise RuntimeError(
            "DATABASE_URL is set but the PostgreSQL driver is not installed."
        ) from exc
    return psycopg.connect(url, row_factory=dict_row)


class _EmptyCursor:
    def fetchone(self):
        return None

    def fetchall(self):
        return []

    def __iter__(self):
        return iter(())


class _PostgresCursor:
    def __init__(self, cursor, lastrowid=None):
        self._cursor = cursor
        self.lastrowid = lastrowid

    def fetchone(self):
        return self._cursor.fetchone()

    def fetchall(self):
        return self._cursor.fetchall()

    def __iter__(self):
        return iter(self._cursor)


class _PostgresConnection:
    def __init__(self, raw):
        self._raw = raw

    def execute(self, sql: str, params=()):
        stripped = sql.strip()
        if stripped.upper().startswith("PRAGMA "):
            return _PostgresCursor(_EmptyCursor())

        translated = _translate_sql(sql)
        returns_id = False
        if (
            _insert_target(stripped) in PG_ID_TABLES
            and "RETURNING" not in stripped.upper()
        ):
            translated = translated.rstrip().rstrip(";") + " RETURNING id"
            returns_id = True

        cursor = self._raw.cursor()
        if params:
            cursor.execute(translated, tuple(params))
        else:
            cursor.execute(translated)

        lastrowid = None
        if returns_id:
            row = cursor.fetchone()
            if row is not None:
                if isinstance(row, dict):
                    lastrowid = row.get("id")
                else:
                    try:
                        lastrowid = row["id"]
                    except (TypeError, KeyError, IndexError):
                        lastrowid = row[0] if len(row) else None
        return _PostgresCursor(cursor, lastrowid)

    def executescript(self, script: str):
        for statement in script.split(";"):
            if statement.strip():
                self.execute(statement)

    def commit(self):
        self._raw.commit()

    def rollback(self):
        self._raw.rollback()

    def close(self):
        self._raw.close()


def get_connection(db_path: DBPath = None):
    if _use_postgres(db_path):
        return _PostgresConnection(_connect_postgres(_database_url()))
    path = str(db_path or settings.database_path)
    if path != ":memory:":
        Path(path).parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


PG_SCHEMA = SCHEMA.replace("INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY")
PG_ALERTS_TABLE_SQL = ALERTS_TABLE_SQL.replace(
    "INTEGER PRIMARY KEY AUTOINCREMENT", "SERIAL PRIMARY KEY"
)
PG_ID_TABLES = frozenset(
    {"users", "family_members", "checks", "alerts", "scam_patterns", "ai_usage"}
)


def _ensure_column(connection, table: str, column: str, definition: str) -> None:
    columns = {
        row["name"] for row in connection.execute(f"PRAGMA table_info({table})")
    }
    if column not in columns:
        connection.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def _migrate_alerts(connection) -> None:
    columns = {
        row["name"]: row for row in connection.execute("PRAGMA table_info(alerts)")
    }
    needs_rebuild = (
        "device_id" not in columns
        or "verdict" not in columns
        or "scam_type" not in columns
        or bool(columns["check_id"]["notnull"])
    )
    if not needs_rebuild:
        return

    connection.execute("ALTER TABLE alerts RENAME TO alerts_legacy")
    connection.execute(ALERTS_TABLE_SQL)
    connection.execute(
        """
        INSERT INTO alerts (id, check_id, sent_to, channel, status, created_at)
        SELECT id, check_id, sent_to, channel, status, created_at
        FROM alerts_legacy
        """
    )
    connection.execute("DROP TABLE alerts_legacy")


def init_db(db_path: DBPath = None) -> None:
    if _use_postgres(db_path):
        with closing(get_connection(db_path)) as connection:
            connection.executescript(PG_SCHEMA)
            connection.execute(PG_ALERTS_TABLE_SQL)
            connection.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_device_id ON users(device_id)"
            )
            connection.commit()
        return

    with closing(get_connection(db_path)) as connection:
        connection.executescript(SCHEMA)
        connection.execute(ALERTS_TABLE_SQL)
        _ensure_column(connection, "users", "device_id", "TEXT")
        _ensure_column(
            connection, "scam_patterns", "is_example", "INTEGER NOT NULL DEFAULT 0"
        )
        connection.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_device_id ON users(device_id)"
        )
        _migrate_alerts(connection)
        connection.commit()


def save_check(
    input_kind: str,
    redacted_text: str,
    sender,
    links: list,
    risk_score: int,
    verdict: str,
    scam_type: str,
    signals: list,
    user_id=None,
    db_path: DBPath = None,
) -> int:
    init_db(db_path)
    with closing(get_connection(db_path)) as connection:
        cursor = connection.execute(
            """
            INSERT INTO checks (
                user_id, input_kind, redacted_text, sender, links_json,
                risk_score, verdict, scam_type, signals_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                input_kind,
                redacted_text,
                sender,
                json.dumps(links),
                risk_score,
                verdict,
                scam_type,
                json.dumps(signals),
            ),
        )
        connection.commit()
        return cursor.lastrowid


def save_ai_usage(
    provider: str,
    model: str,
    tokens: int = 0,
    cost: float = 0.0,
    db_path: DBPath = None,
) -> int:
    init_db(db_path)
    with closing(get_connection(db_path)) as connection:
        cursor = connection.execute(
            """
            INSERT INTO ai_usage (provider, model, tokens, cost)
            VALUES (?, ?, ?, ?)
            """,
            (provider, model, int(tokens or 0), float(cost or 0.0)),
        )
        connection.commit()
        return cursor.lastrowid


def get_domain_intel(
    domain: str,
    kind: str,
    max_age_seconds: float,
    db_path: DBPath = None,
):
    try:
        with closing(get_connection(db_path)) as connection:
            row = connection.execute(
                """
                SELECT result_json, fetched_at FROM domain_intel
                WHERE domain = ? AND kind = ?
                """,
                (domain, kind),
            ).fetchone()
    except Exception:
        return None
    if not row:
        return None
    try:
        fetched_at = float(row["fetched_at"])
        if time.time() - fetched_at > max_age_seconds:
            return None
        return json.loads(row["result_json"])
    except Exception:
        return None


def save_domain_intel(
    domain: str,
    kind: str,
    result,
    db_path: DBPath = None,
    fetched_at: float = None,
) -> None:
    timestamp = time.time() if fetched_at is None else float(fetched_at)
    payload = json.dumps(result)
    init_db(db_path)
    with closing(get_connection(db_path)) as connection:
        connection.execute(
            """
            INSERT INTO domain_intel (domain, kind, result_json, fetched_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT (domain, kind) DO UPDATE SET
                result_json = ?,
                fetched_at = ?
            """,
            (domain, kind, payload, timestamp, payload, timestamp),
        )
        connection.commit()
