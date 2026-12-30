import json
import re
import sqlite3
import sys
from collections import Counter
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import backend.db as db_module
from backend.agents.pattern_engine import analyze_text, redact_text
from backend.agents.verdict import compose_verdict
from backend.config import Settings
from backend.main import app

MESSAGES_PATH = Path(__file__).with_name("test-messages.json")
VERDICTS = ("SCAM", "SUSPICIOUS", "LOOKS_SAFE")


def load_messages():
    with MESSAGES_PATH.open(encoding="utf-8") as handle:
        return json.load(handle)


def test_dataset_counts_and_links():
    messages = load_messages()
    assert len(messages) == 60
    counts = Counter(message["expected"] for message in messages)
    assert dict(counts) == {"SCAM": 32, "SUSPICIOUS": 6, "LOOKS_SAFE": 22}
    for message in messages:
        for field in ("text", "sender", "language", "expected"):
            assert field in message
        assert message["language"] in {"en", "fr", "derja"}
        assert message["expected"] in VERDICTS
        for url in re.findall(r"https?://\S+", message["text"]):
            assert url.startswith(("http://example.com", "https://example.com"))


def test_acceptance_on_labeled_messages():
    messages = load_messages()
    confusion = {expected: {got: 0 for got in VERDICTS} for expected in VERDICTS}
    mismatches = []

    for index, message in enumerate(messages):
        analysis = analyze_text(message["text"], sender=message.get("sender"))
        expected = message["expected"]
        got = analysis["verdict"]
        confusion[expected][got] += 1
        if got != expected:
            mismatches.append(
                (index, expected, got, analysis["risk_score"], analysis["signals"], message["text"])
            )

    print("\nConfusion summary (expected vs got):")
    print("expected\\got | " + " | ".join(f"{verdict:>11}" for verdict in VERDICTS))
    for expected in VERDICTS:
        row = " | ".join(f"{confusion[expected][got]:>11}" for got in VERDICTS)
        print(f"{expected:<12} | {row}")
    print("Totals:", {verdict: confusion[verdict][verdict] for verdict in VERDICTS})
    for mismatch in mismatches:
        print("MISMATCH:", mismatch)

    assert confusion["SCAM"]["LOOKS_SAFE"] == 0, "a SCAM was judged LOOKS_SAFE"
    assert confusion["SCAM"]["SCAM"] >= 29, "fewer than 29 of 32 SCAM judged SCAM"
    assert confusion["LOOKS_SAFE"]["SCAM"] == 0, "a LOOKS_SAFE message was judged SCAM"
    assert confusion["SUSPICIOUS"]["LOOKS_SAFE"] == 0, "a SUSPICIOUS message was judged LOOKS_SAFE"


def test_redaction_hides_long_numbers():
    text = "Call 1234567890 or use code 987654, ref 12345 and 54321."
    redacted = redact_text(text)
    assert redacted == "Call ****** or use code ******, ref 12345 and 54321."
    assert "1234567890" not in redacted
    assert "987654" not in redacted


def test_redaction_hides_grouped_numbers():
    samples = [
        "card 1234 5678 9012 3456",
        "card 1234-5678-9012-3456",
        "call +216 98 123 456",
        "call 98.123.456",
        "code 482 913",
        "IBAN TN59 1000 6000 1234 5678 9012",
    ]
    for sample in samples:
        redacted = redact_text(sample)
        assert "******" in redacted, sample
        assert not any(char.isdigit() for char in redacted), sample


def test_redaction_keeps_short_numbers():
    text = "Phase 11, pay 50 DT in 3 days, ref 12345."
    assert redact_text(text) == text


def test_never_share_code_message_is_looks_safe():
    samples = [
        "Your verification code is 482913. Never share this code with anyone, not even our staff.",
        "Votre code de vérification est 482913. Ne le partagez jamais avec personne, même pas avec notre personnel.",
        "Code mte3ek huwa 482913. 3omrek ma ta3tih l7ad, hatta el bank.",
    ]
    for sample in samples:
        analysis = analyze_text(sample)
        assert analysis["verdict"] == "LOOKS_SAFE", sample
        assert analysis["signals"] == [], sample
        composed = compose_verdict(analysis, "en")
        assert composed["warning"] == "No scam signs found. Still never share codes."

    asking = analyze_text("Your verification code is 482913. Reply with this code to confirm your identity.")
    assert asking["verdict"] == "SCAM"
    assert "code_request" in asking["signals"]


def test_legit_bank_alert_is_not_scam():
    alert = (
        "Bank alert: A payment of 45.500 DT was made at Carrefour on 12/12. "
        "Your balance is 1,240 DT. If this was not you, call the official number "
        "on the back of your card."
    )
    analysis = analyze_text(alert)
    assert analysis["verdict"] == "LOOKS_SAFE"
    assert analysis["signals"] == []


def test_single_weak_signal_stays_suspicious_or_lower():
    urgent = analyze_text("It is urgent, please reply when you can.")
    assert urgent["verdict"] in {"SUSPICIOUS", "LOOKS_SAFE"}
    prize = analyze_text("Congratulations, you won a voucher!")
    assert prize["verdict"] == "SUSPICIOUS"


def test_compose_verdict_languages_and_safety_text():
    analysis = analyze_text(
        "URGENT: send us your verification code: http://example.com/verify-account"
    )
    for language in ("en", "fr", "derja"):
        composed = compose_verdict(analysis, language)
        assert len(composed["reasons"]) == 3
        assert composed["next_steps"]
        assert composed["headline"]
        assert composed["warning"]

    english = compose_verdict(analysis, "en")
    steps = " ".join(english["next_steps"]).lower()
    assert "do not click" in steps
    assert "do not pay" in steps
    assert "share any code" in steps
    assert "number you already know" in steps

    safe = compose_verdict(analyze_text("Hello, see you tomorrow."), "en")
    assert safe["warning"] == "No scam signs found. Still never share codes."
    assert len(safe["reasons"]) == 3


def test_check_text_saves_redacted_text(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_module,
        "settings",
        Settings(database_path=str(tmp_path / "checks_test.db")),
    )
    client = TestClient(app)
    raw_code = "654321"
    raw_phone = "1234567890"
    text = (
        f"URGENT: Your bank account has been locked. Send us your verification code {raw_code} "
        f"or call {raw_phone}: http://example.com/verify-account"
    )
    response = client.post(
        "/check/text",
        json={"text": text, "sender": "MyBank", "language": "en"},
    )
    assert response.status_code == 200
    body = response.json()
    assert set(body.keys()) == {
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
        "links_checked",
    }
    assert body["verdict"] == "SCAM"
    assert len(body["reasons"]) == 3
    assert body["ai_used"] is False
    assert body["ai_provider"] is None

    with sqlite3.connect(tmp_path / "checks_test.db") as connection:
        row = connection.execute(
            "SELECT input_kind, redacted_text, sender, links_json, verdict, signals_json "
            "FROM checks ORDER BY id DESC LIMIT 1"
        ).fetchone()

    assert row is not None
    input_kind, redacted_text, sender, links_json, verdict, signals_json = row
    assert input_kind == "text"
    assert sender == "MyBank"
    assert verdict == "SCAM"
    assert "******" in redacted_text
    assert raw_code not in redacted_text
    assert raw_phone not in redacted_text
    assert "http://example.com/verify-account" in json.loads(links_json)
    assert isinstance(json.loads(signals_json), list)


def test_check_text_redacts_grouped_numbers_and_sender(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_module,
        "settings",
        Settings(database_path=str(tmp_path / "grouped_redaction_test.db")),
    )
    client = TestClient(app)
    response = client.post(
        "/check/text",
        json={
            "text": "URGENT: pay with card 1234 5678 9012 3456 now.",
            "sender": "+216 98 123 456",
            "language": "en",
        },
    )
    assert response.status_code == 200

    with sqlite3.connect(tmp_path / "grouped_redaction_test.db") as connection:
        redacted_text, sender = connection.execute(
            "SELECT redacted_text, sender FROM checks ORDER BY id DESC LIMIT 1"
        ).fetchone()

    assert sender == "******"
    assert "1234" not in redacted_text
    assert "5678" not in redacted_text
    assert "******" in redacted_text


def test_check_text_rejects_empty_and_too_long_text(tmp_path, monkeypatch):
    monkeypatch.setattr(
        db_module,
        "settings",
        Settings(database_path=str(tmp_path / "reject_test.db")),
    )
    client = TestClient(app)

    assert client.post("/check/text", json={"text": ""}).status_code == 422
    assert client.post("/check/text", json={"text": "   "}).status_code == 422
    assert client.post("/check/text", json={"text": "a" * 5001}).status_code == 422
    assert client.post("/check/text", json={}).status_code == 422


def test_check_text_rejects_only_long_lengths_without_saving(tmp_path, monkeypatch):
    db_path = tmp_path / "empty_checks.db"
    monkeypatch.setattr(db_module, "settings", Settings(database_path=str(db_path)))
    client = TestClient(app)
    client.post("/check/text", json={"text": "", "language": "en"})
    assert not db_path.exists()
