import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.agents import reputation
from backend.agents.link_guard import analyze_link
from backend.agents.pattern_engine import analyze_text

SCAM_MESSAGES = [
    "Scan this QR code to receive your refund of 450 TND.",
    "Arbah flous mel telephone, 100 dinar twalli 1000 fi semaine, ab3ath taw 9bal ma youfa el offre.",
    "Invest 100 dinar and earn 1000 dinar in 7 days guaranteed profit. Send USDT now, places limited.",
    "Part time job from home, earn 300 TND per day liking videos. Pay 50 TND registration fee to start.",
]

SCAM_LINKS = [
    "https://g00gle-login.com/verify",
    "https://faceb00k-security.com/login",
    "https://amaz0n-delivery.top/track",
    "https://paypa1-secure.com/login",
    "https://secure.bankofamerica.com.evil-host.com/login",
    "https://walletedinar.com/",
    "https://walletedinar.org/",
    "https://walletedinar.net/",
    "https://walletedinar.com.tn/",
    "https://d17-activation.xyz/login",
    "https://biat-secure-login.com/verify",
    "https://ooredoo-promo-win.top/claim",
]

SAFE_MESSAGES = [
    "Votre solde est de 1 250,400 TND. Aucune action requise. Votre banque ne vous demandera jamais votre code.",
    "Reunion parents demain a 17h a l'ecole, salle 3.",
]

SAFE_LINKS = [
    "https://en.wikipedia.org/wiki/Scam",
    "https://www.sesame.com.tn",
    "https://www.google.com",
    "https://d17.tn",
    "https://poste.tn",
]


@pytest.mark.parametrize("text", SCAM_MESSAGES)
def test_live_audit_scam_messages(text):
    assert analyze_text(text)["verdict"] == "SCAM"


@pytest.mark.parametrize("url", SCAM_LINKS)
def test_live_audit_scam_links(url):
    assert analyze_link(url)["verdict"] == "SCAM"


@pytest.mark.parametrize("text", SAFE_MESSAGES)
def test_live_audit_safe_messages(text):
    assert analyze_text(text)["verdict"] == "LOOKS_SAFE"


@pytest.mark.parametrize("url", SAFE_LINKS)
def test_live_audit_safe_links(url):
    assert analyze_link(url)["verdict"] == "LOOKS_SAFE"


def mock_link_layers(monkeypatch, sources=None, age_days=3650):
    result = {"malicious": bool(sources), "sources": list(sources or [])}
    monkeypatch.setattr(
        reputation,
        "check_reputation",
        lambda url, domain: dict(result),
    )
    monkeypatch.setattr(
        reputation,
        "get_domain_age_days",
        lambda domain: age_days,
    )


def test_live_audit_mocked_safe_browsing_hit_is_scam(monkeypatch):
    mock_link_layers(monkeypatch, sources=["safe_browsing"])
    result = analyze_link("https://normal-example.com/")
    assert result["verdict"] == "SCAM"
    assert "reputation_safe_browsing" in result["signals"]


def test_live_audit_mocked_openphish_hit_is_scam(monkeypatch):
    mock_link_layers(monkeypatch, sources=["openphish"])
    result = analyze_link("https://normal-example.com/")
    assert result["verdict"] == "SCAM"
    assert "reputation_openphish" in result["signals"]


def test_live_audit_mocked_three_day_old_domain_with_login_lure_is_scam(monkeypatch):
    mock_link_layers(monkeypatch, age_days=3)
    result = analyze_link("https://new-login.com/")
    assert result["verdict"] == "SCAM"
    assert "new_domain" in result["signals"]


def test_live_audit_mocked_old_domain_with_clean_reputation_is_looks_safe(monkeypatch):
    mock_link_layers(monkeypatch, age_days=3650)
    result = analyze_link("https://old-example-site.com/")
    assert result["verdict"] == "LOOKS_SAFE"
    assert result["signals"] == []


def test_live_audit_mocked_timeout_errors_never_crash_or_upgrade_to_safe(monkeypatch):
    def timeout_check(url, domain):
        raise TimeoutError("timed out")

    def timeout_age(domain):
        raise TimeoutError("timed out")

    monkeypatch.setattr(reputation, "check_reputation", timeout_check)
    monkeypatch.setattr(reputation, "get_domain_age_days", timeout_age)

    assert analyze_link("https://paypal-secure.example.xyz/login")["verdict"] == "SCAM"
    assert analyze_link("https://paypal-secure.example.com/")["verdict"] == "SUSPICIOUS"
    assert analyze_link("https://www.google.com")["verdict"] == "LOOKS_SAFE"
