import hashlib
import hmac
import re
import secrets
import time
from contextlib import closing

from ..db import get_connection, init_db
from .verdict import resolve_language

DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9-]{16,64}$")
PHONE_RE = re.compile(r"^[0-9+ ]{6,20}$")

PBKDF2_PREFIX = "pbkdf2_sha256"
PBKDF2_ITERATIONS = 120000

RATE_LIMIT_WINDOW_SECONDS = 600
MAX_WRONG_TRIES = 5
_failed_attempts = {}


class RateLimitedError(Exception):
    pass


VERIFY_MESSAGES = {
    "en": {
        "match": "Correct code word. Still call them back on their real number before sending anything.",
        "no_match": "Wrong code word. Do NOT send money. Call your family on their real number now.",
    },
    "fr": {
        "match": "Bon code secret. Rappelez quand même la personne sur son vrai numéro avant d'envoyer quoi que ce soit.",
        "no_match": "Mauvais code secret. N'envoyez PAS d'argent. Appelez votre famille sur son vrai numéro maintenant.",
    },
    "derja": {
        "match": "El code word sa7i7. Ama 3ayetlhom 3al numero 7a9i9i mte3hom 9bal ma tsifet ay 7aja.",
        "no_match": "El code word ghalet. Ma tsifetch flous. 3ayet l'3ayltik 3al numero 7a9i9i mte3hom tawwa.",
    },
}

ALERT_VERDICT_LABELS = {
    "en": {"SCAM": "SCAM", "SUSPICIOUS": "SUSPICIOUS"},
    "fr": {"SCAM": "ARNAQUE", "SUSPICIOUS": "SUSPECT"},
    "derja": {"SCAM": "SCAM", "SUSPICIOUS": "SUSPICIOUS"},
}


def validate_device_id(device_id) -> str:
    if not isinstance(device_id, str) or not DEVICE_ID_RE.fullmatch(device_id):
        raise ValueError("device_id must be 16-64 letters, numbers or dashes")
    return device_id


def validate_trusted_name(name) -> str:
    if not isinstance(name, str):
        raise ValueError("trusted_name is required")
    cleaned = name.strip()
    if not 1 <= len(cleaned) <= 60:
        raise ValueError("trusted_name must be 1-60 characters")
    return cleaned


def validate_trusted_phone(phone) -> str:
    if not isinstance(phone, str):
        raise ValueError("trusted_phone is required")
    cleaned = phone.strip()
    if not PHONE_RE.fullmatch(cleaned) or not any(ch.isdigit() for ch in cleaned):
        raise ValueError("trusted_phone must be 6-20 digits, + or spaces")
    return cleaned


def validate_code_word(code_word) -> str:
    if not isinstance(code_word, str):
        raise ValueError("code_word must be 3-40 characters")
    cleaned = code_word.strip()
    if not 3 <= len(cleaned) <= 40:
        raise ValueError("code_word must be 3-40 characters")
    return cleaned


def hash_code_word(code_word: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        code_word.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
    )
    return f"{PBKDF2_PREFIX}${PBKDF2_ITERATIONS}${salt.hex()}${digest.hex()}"


def verify_code_word(code_word: str, stored_hash: str) -> bool:
    if not isinstance(stored_hash, str):
        return False
    parts = stored_hash.split("$")
    if len(parts) != 4 or parts[0] != PBKDF2_PREFIX:
        return False
    try:
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
    except (ValueError, TypeError):
        return False
    if iterations <= 0:
        return False
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        (code_word or "").encode("utf-8"),
        salt,
        iterations,
    ).hex()
    return hmac.compare_digest(digest, parts[3])


def _prune_attempts(device_id: str, now: float) -> list:
    attempts = _failed_attempts.get(device_id, [])
    attempts = [stamp for stamp in attempts if now - stamp < RATE_LIMIT_WINDOW_SECONDS]
    if attempts:
        _failed_attempts[device_id] = attempts
    else:
        _failed_attempts.pop(device_id, None)
    return attempts


def is_rate_limited(device_id: str) -> bool:
    return len(_prune_attempts(device_id, time.monotonic())) >= MAX_WRONG_TRIES


def _record_wrong_attempt(device_id: str) -> None:
    now = time.monotonic()
    attempts = _prune_attempts(device_id, now)
    attempts.append(now)
    _failed_attempts[device_id] = attempts


def reset_rate_limit(device_id=None) -> None:
    if device_id is None:
        _failed_attempts.clear()
    else:
        _failed_attempts.pop(device_id, None)


def _get_user_id(connection, device_id: str):
    row = connection.execute(
        "SELECT id FROM users WHERE device_id = ?", (device_id,)
    ).fetchone()
    return row["id"] if row else None


def _get_or_create_user(connection, device_id: str) -> int:
    user_id = _get_user_id(connection, device_id)
    if user_id is not None:
        return user_id
    cursor = connection.execute(
        "INSERT INTO users (name, language, device_id) VALUES (?, ?, ?)",
        ("ScamShield Family", "fr", device_id),
    )
    return cursor.lastrowid


def setup_family(
    device_id,
    trusted_name,
    trusted_phone,
    code_word,
    db_path=None,
) -> dict:
    device_id = validate_device_id(device_id)
    trusted_name = validate_trusted_name(trusted_name)
    trusted_phone = validate_trusted_phone(trusted_phone)
    code_word = validate_code_word(code_word)
    code_word_hash = hash_code_word(code_word)

    init_db(db_path)
    with closing(get_connection(db_path)) as connection:
        user_id = _get_or_create_user(connection, device_id)
        connection.execute(
            "DELETE FROM family_members WHERE user_id = ?", (user_id,)
        )
        connection.execute(
            """
            INSERT INTO family_members (user_id, name, relation, contact, is_trusted)
            VALUES (?, ?, ?, ?, 1)
            """,
            (user_id, trusted_name, "trusted", trusted_phone),
        )
        connection.execute(
            """
            INSERT INTO family_settings (
                user_id, code_word_hash, alert_on_red, alert_on_orange
            ) VALUES (?, ?, 1, 1)
            ON CONFLICT(user_id) DO UPDATE SET
                code_word_hash = excluded.code_word_hash,
                alert_on_red = 1,
                alert_on_orange = 1
            """,
            (user_id, code_word_hash),
        )
        connection.commit()

    reset_rate_limit(device_id)
    return {"trusted_name": trusted_name}


def get_family_status(device_id, db_path=None) -> dict:
    device_id = validate_device_id(device_id)
    init_db(db_path)
    with closing(get_connection(db_path)) as connection:
        user_id = _get_user_id(connection, device_id)
        if user_id is None:
            return {"configured": False, "trusted_name": None, "trusted_phone": None}

        member = connection.execute(
            """
            SELECT name, contact FROM family_members
            WHERE user_id = ? AND is_trusted = 1
            ORDER BY id DESC LIMIT 1
            """,
            (user_id,),
        ).fetchone()
        setting = connection.execute(
            "SELECT code_word_hash FROM family_settings WHERE user_id = ?",
            (user_id,),
        ).fetchone()

    if member is None or setting is None or not setting["code_word_hash"]:
        return {"configured": False, "trusted_name": None, "trusted_phone": None}

    return {
        "configured": True,
        "trusted_name": member["name"],
        "trusted_phone": member["contact"],
    }


def check_family_code(device_id, code_word, language=None, db_path=None) -> dict:
    device_id = validate_device_id(device_id)
    if (
        not isinstance(code_word, str)
        or not code_word.strip()
        or len(code_word) > 200
    ):
        raise ValueError("code_word is required")
    code_word = code_word.strip()

    init_db(db_path)
    with closing(get_connection(db_path)) as connection:
        user_id = _get_user_id(connection, device_id)
        if user_id is None:
            raise LookupError("Family is not set up yet.")
        setting = connection.execute(
            "SELECT code_word_hash FROM family_settings WHERE user_id = ?",
            (user_id,),
        ).fetchone()

    if setting is None or not setting["code_word_hash"]:
        raise LookupError("Family is not set up yet.")

    if is_rate_limited(device_id):
        raise RateLimitedError("Too many wrong tries. Wait 10 minutes and try again.")

    matched = verify_code_word(code_word, setting["code_word_hash"])
    if matched:
        reset_rate_limit(device_id)
    else:
        _record_wrong_attempt(device_id)

    lang = resolve_language(language or "en")
    message = VERIFY_MESSAGES[lang]["match" if matched else "no_match"]
    return {"match": matched, "message": message}


def build_alert_text(verdict: str, scam_type: str, language: str = "fr") -> str:
    lang = resolve_language(language)
    label = ALERT_VERDICT_LABELS[lang][verdict]
    if lang == "en":
        return (
            f"ScamShield alert: I received a {verdict} message (type: {scam_type}). "
            "I did not click or pay. Please call me."
        )
    if lang == "fr":
        return (
            f"Alerte ScamShield : j'ai reçu un message {label} (type : {scam_type}). "
            "Je n'ai pas cliqué et je n'ai pas payé. Appelez-moi s'il vous plaît."
        )
    return (
        f"Tanbih ScamShield: wselni message {label} (nou3: {scam_type}). "
        "Ma klikitch w ma khallastch. 3ayetli y3aychek."
    )


def create_alert(device_id, verdict, scam_type, language="fr", db_path=None) -> dict:
    device_id = validate_device_id(device_id)
    clean_verdict = verdict.strip().upper() if isinstance(verdict, str) else ""
    if clean_verdict not in ("SCAM", "SUSPICIOUS"):
        raise ValueError("verdict must be SCAM or SUSPICIOUS")

    if isinstance(scam_type, str):
        clean_type = scam_type.strip()[:80] or "unknown"
    else:
        clean_type = "unknown"

    init_db(db_path)
    with closing(get_connection(db_path)) as connection:
        cursor = connection.execute(
            "INSERT INTO alerts (device_id, verdict, scam_type) VALUES (?, ?, ?)",
            (device_id, clean_verdict, clean_type),
        )
        connection.commit()
        alert_id = cursor.lastrowid

    return {
        "alert_id": alert_id,
        "alert_text": build_alert_text(clean_verdict, clean_type, language or "fr"),
    }
