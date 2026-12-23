import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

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
]

SAFE_MESSAGES = [
    "Votre solde est de 1 250,400 TND. Aucune action requise. Votre banque ne vous demandera jamais votre code.",
    "Reunion parents demain a 17h a l'ecole, salle 3.",
]

SAFE_LINKS = [
    "https://en.wikipedia.org/wiki/Scam",
    "https://www.sesame.com.tn",
    "https://www.google.com",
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
