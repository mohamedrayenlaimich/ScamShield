import json
import socket
import sqlite3
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import backend.db as db_module
from backend.agents import extractor
from backend.agents.link_guard import analyze_link, compose_link_result
from backend.config import Settings
from backend.main import app

SCAM_OR_SUSPICIOUS_LINKS = [
    "paypal-secure.example.xyz/login",
    "banque-verify.example.top",
    "poste-livraison.example.xyz",
    "http://192.168.1.10/login",
    "https://www.google.com@evil.example/",
    "http://bit.ly/login-now",
    "https://paypal.com.evil.example/",
]

CLEAN_LINKS = [
    ("https://www.google.com", "www.google.com"),
    ("https://www.paypal.com", "www.paypal.com"),
    ("https://www.university.edu/admissions", "www.university.edu"),
]

LINK_ENDPOINT_KEYS = {
    "verdict",
    "risk_score",
    "domain",
    "signals",
    "headline",
    "reasons",
    "next_steps",
    "warning",
}


@pytest.fixture
def client_and_db(tmp_path, monkeypatch):
    db_path = tmp_path / "phase4_test.db"
    monkeypatch.setattr(db_module, "settings", Settings(database_path=str(db_path)))
    return TestClient(app), db_path


@pytest.mark.parametrize("url", SCAM_OR_SUSPICIOUS_LINKS)
def test_scam_links_are_never_looks_safe(url):
    result = analyze_link(url)
    assert set(result.keys()) == {"url", "domain", "risk_score", "verdict", "signals", "reasons"}
    assert result["verdict"] in {"SCAM", "SUSPICIOUS"}
    assert result["risk_score"] >= 35
    assert result["signals"]
    assert len(result["reasons"]) == 3
    assert result["domain"]


@pytest.mark.parametrize(
    "url,expected_signals,expected_verdict",
    [
        (
            "paypal-secure.example.xyz/login",
            {"brand_lookalike", "suspicious_tld", "login_words_in_path"},
            "SCAM",
        ),
        (
            "https://paypal.com.evil.example/",
            {"brand_in_subdomain"},
            "SCAM",
        ),
        (
            "https://paypal-secure.example.com/",
            {"brand_lookalike"},
            "SUSPICIOUS",
        ),
        (
            "https://user@example.com/",
            {"at_sign_trick"},
            "SUSPICIOUS",
        ),
        (
            "https://xn--pypal-4ve.com/",
            {"punycode"},
            "SUSPICIOUS",
        ),
        (
            "http://192.168.1.10/",
            {"ip_address_host"},
            "SCAM",
        ),
        (
            "http://bit.ly/abc",
            {"url_shortener"},
            "SCAM",
        ),
        (
            "https://example.com/%20%21%22%23",
            {"encoded_characters"},
            "SUSPICIOUS",
        ),
    ],
)
def test_individual_signals_and_scoring(url, expected_signals, expected_verdict):
    result = analyze_link(url)
    assert expected_signals.issubset(set(result["signals"]))
    assert result["verdict"] == expected_verdict


def test_lookalike_plus_suspicious_tld_or_login_words_is_scam():
    tld_case = analyze_link("https://paypal-secure.example.xyz/")
    assert "brand_lookalike" in tld_case["signals"]
    assert "suspicious_tld" in tld_case["signals"]
    assert tld_case["verdict"] == "SCAM"

    login_case = analyze_link("https://paypal-secure.example.com/login")
    assert "brand_lookalike" in login_case["signals"]
    assert "login_words_in_path" in login_case["signals"]
    assert login_case["verdict"] == "SCAM"


@pytest.mark.parametrize("url,domain", CLEAN_LINKS)
def test_clean_links_are_looks_safe(url, domain):
    result = analyze_link(url)
    assert result["verdict"] == "LOOKS_SAFE"
    assert result["risk_score"] == 0
    assert result["signals"] == []
    assert result["domain"] == domain
    assert len(result["reasons"]) == 3

    composed = compose_link_result(result, "en")
    assert composed["warning"] == "No scam signs found. Still never share codes."


def test_real_brand_domain_and_subdomains_have_no_brand_signal():
    for url in ("https://paypal.com", "https://www.paypal.com", "https://mail.paypal.com"):
        result = analyze_link(url)
        assert result["verdict"] == "LOOKS_SAFE"
        assert not ({"brand_lookalike", "brand_in_subdomain"} & set(result["signals"]))


@pytest.mark.parametrize(
    "raw_url",
    [
        "",
        "   ",
        "not a link",
        "hello",
        "https://",
        "ftp://example.com/file",
        "javascript:alert(1)",
        None,
        123,
        ["https://google.com"],
    ],
)
def test_invalid_input_is_suspicious_never_safe(raw_url):
    result = analyze_link(raw_url)
    assert result["verdict"] == "SUSPICIOUS"
    assert result["risk_score"] == 35
    assert result["signals"] == ["invalid_link"]
    assert len(result["reasons"]) == 3


def test_link_guard_uses_no_network(monkeypatch):
    def blocked(*args, **kwargs):
        raise AssertionError("Link Guard must not open network sockets")

    monkeypatch.setattr(socket, "socket", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    result = analyze_link("http://paypal-secure.example.xyz/login")
    assert result["verdict"] == "SCAM"
    invalid = analyze_link("not a link")
    assert invalid["verdict"] == "SUSPICIOUS"


def test_link_endpoint_scam_link_en(client_and_db):
    client, _ = client_and_db
    response = client.post(
        "/check/link",
        json={"url": "http://paypal-secure.example.xyz/login", "language": "en"},
    )
    assert response.status_code == 200
    body = response.json()
    assert set(body.keys()) == LINK_ENDPOINT_KEYS
    assert body["verdict"] == "SCAM"
    assert body["domain"] == "paypal-secure.example.xyz"
    assert "brand_lookalike" in body["signals"]
    assert len(body["reasons"]) == 3
    steps = " ".join(body["next_steps"]).lower()
    assert "do not click this link" in steps
    assert "official app or website yourself" in steps
    assert "never enter codes or card numbers from a link someone sent you" in steps


def test_link_endpoint_clean_link(client_and_db):
    client, _ = client_and_db
    response = client.post(
        "/check/link",
        json={"url": "https://www.paypal.com", "language": "en"},
    )
    assert response.status_code == 200
    body = response.json()
    assert set(body.keys()) == LINK_ENDPOINT_KEYS
    assert body["verdict"] == "LOOKS_SAFE"
    assert body["risk_score"] == 0
    assert body["signals"] == []
    assert body["warning"] == "No scam signs found. Still never share codes."
    assert len(body["reasons"]) == 3


def test_link_endpoint_garbage_is_suspicious(client_and_db):
    client, _ = client_and_db
    response = client.post("/check/link", json={"url": "not a link"})
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "SUSPICIOUS"
    assert body["signals"] == ["invalid_link"]
    assert body["headline"] == "ATTENTION — ce lien est suspect."


@pytest.mark.parametrize("language", ["en", "fr", "derja"])
def test_link_endpoint_languages_have_three_reasons_and_steps(client_and_db, language):
    client, _ = client_and_db
    for verdict_url in (
        "http://paypal-secure.example.xyz/login",
        "https://www.google.com",
    ):
        response = client.post(
            "/check/link",
            json={"url": verdict_url, "language": language},
        )
        assert response.status_code == 200
        body = response.json()
        assert len(body["reasons"]) == 3
        assert body["headline"]
        assert body["warning"]
        assert len(body["next_steps"]) >= 3


def test_link_endpoint_rejects_empty_and_too_long(client_and_db):
    client, _ = client_and_db
    assert client.post("/check/link", json={"url": ""}).status_code == 422
    assert client.post("/check/link", json={"url": "   "}).status_code == 422
    assert client.post("/check/link", json={"url": "a" * 2001}).status_code == 422
    assert client.post("/check/link", json={}).status_code == 422


def test_calm_text_with_scam_link_is_raised(client_and_db):
    client, _ = client_and_db
    text = "Hello, see you tomorrow at 18:00. http://paypal-secure.example.xyz/login"
    response = client.post("/check/text", json={"text": text, "language": "en"})
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "SCAM"
    assert body["risk_score"] >= 70
    assert len(body["reasons"]) == 3
    assert len(body["links_checked"]) == 1
    checked = body["links_checked"][0]
    assert checked["domain"] == "paypal-secure.example.xyz"
    assert checked["verdict"] == "SCAM"
    assert "brand_lookalike" in checked["signals"]
    assert "login_words_in_path" in checked["signals"]


def test_calm_text_with_clean_link_stays_looks_safe(client_and_db):
    client, _ = client_and_db
    text = "Hello, see you tomorrow at 18:00. https://www.google.com"
    response = client.post("/check/text", json={"text": text, "language": "en"})
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "LOOKS_SAFE"
    assert body["risk_score"] == 0
    assert body["warning"] == "No scam signs found. Still never share codes."
    assert len(body["links_checked"]) == 1
    checked = body["links_checked"][0]
    assert checked["domain"] == "www.google.com"
    assert checked["verdict"] == "LOOKS_SAFE"
    assert checked["signals"] == []


def test_link_guard_never_lowers_rules_verdict(client_and_db):
    client, _ = client_and_db
    text = (
        "URGENT: Your bank account has been locked. Send us your verification code 654321 "
        "right now. https://www.google.com"
    )
    response = client.post("/check/text", json={"text": text, "language": "en"})
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "SCAM"
    assert body["risk_score"] >= 70
    assert body["links_checked"][0]["verdict"] == "LOOKS_SAFE"


def test_text_without_links_has_empty_links_checked(client_and_db):
    client, _ = client_and_db
    response = client.post("/check/text", json={"text": "Hello, see you tomorrow."})
    assert response.status_code == 200
    assert response.json()["links_checked"] == []


def test_max_five_links_are_checked(client_and_db):
    client, _ = client_and_db
    urls = [
        "https://www.google.com",
        "https://www.paypal.com",
        "https://www.university.edu/admissions",
        "https://www.example.com",
        "https://www.wikipedia.org",
        "https://www.github.com",
    ]
    response = client.post(
        "/check/text",
        json={"text": "Hello. " + " ".join(urls), "language": "en"},
    )
    assert response.status_code == 200
    body = response.json()
    assert len(body["links_checked"]) == 5
    assert [item["url"] for item in body["links_checked"]] == urls[:5]


def test_checks_table_saves_redacted_links_and_link_signals(client_and_db):
    client, db_path = client_and_db
    raw_token = "1234567890"
    text = f"Hello. http://paypal-secure.example.xyz/login?token={raw_token}"
    response = client.post("/check/text", json={"text": text, "language": "en"})
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "SCAM"
    assert raw_token not in response.text
    assert "******" in body["links_checked"][0]["url"]

    with sqlite3.connect(db_path) as connection:
        row = connection.execute(
            "SELECT links_json, signals_json FROM checks ORDER BY id DESC LIMIT 1"
        ).fetchone()

    saved_links = json.loads(row[0])
    saved_signals = json.loads(row[1])
    assert len(saved_links) == 1
    assert raw_token not in saved_links[0]
    assert "******" in saved_links[0]
    assert "paypal-secure.example.xyz" in saved_links[0]
    assert "brand_lookalike" in saved_signals
    assert "login_words_in_path" in saved_signals


def test_image_pipeline_uses_link_guard(client_and_db, monkeypatch):
    client, db_path = client_and_db

    def fake_ask_ai_vision(prompt, image_bytes, mime_type="image/png"):
        return {
            "text": json.dumps(
                {
                    "text": "Hello, see you tomorrow. http://paypal-secure.example.xyz/login",
                    "sender": "Sam",
                    "links": [],
                    "numbers": [],
                }
            ),
            "provider": "gemini",
            "model": "gemini-2.0-flash",
        }

    monkeypatch.setattr(extractor, "ask_ai_vision", fake_ask_ai_vision)

    response = client.post(
        "/check/image",
        files={"file": ("photo.png", b"fake-png", "image/png")},
        data={"language": "en"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["verdict"] == "SCAM"
    assert body["links_checked"][0]["domain"] == "paypal-secure.example.xyz"
    assert body["links_checked"][0]["verdict"] == "SCAM"

    with sqlite3.connect(db_path) as connection:
        row = connection.execute(
            "SELECT links_json, signals_json FROM checks ORDER BY id DESC LIMIT 1"
        ).fetchone()
    assert "paypal-secure.example.xyz" in json.loads(row[0])[0]
    assert "brand_lookalike" in json.loads(row[1])
