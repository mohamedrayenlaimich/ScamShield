import json
import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.main import app

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


def read_frontend(name: str) -> str:
    return (FRONTEND_DIR / name).read_text(encoding="utf-8")


def test_app_serves_index_with_200():
    client = TestClient(app)
    response = client.get("/app")
    assert response.status_code == 200
    assert "ScamShield" in response.text


def test_manifest_and_service_worker_are_served():
    client = TestClient(app)
    manifest_response = client.get("/app/manifest.webmanifest")
    assert manifest_response.status_code == 200
    sw_response = client.get("/app/sw.js")
    assert sw_response.status_code == 200
    assert "CACHE_NAME" in sw_response.text


def test_manifest_contents_and_icons():
    manifest = json.loads(read_frontend("manifest.webmanifest"))
    assert manifest["name"] == "ScamShield"
    assert manifest["short_name"] == "Shield"
    assert manifest["display"] == "standalone"
    assert manifest["theme_color"]
    assert manifest["start_url"].startswith("/app")

    sizes = {icon["sizes"] for icon in manifest["icons"]}
    assert {"192x192", "512x512"}.issubset(sizes)

    client = TestClient(app)
    for icon in manifest["icons"]:
        response = client.get(icon["src"])
        assert response.status_code == 200
        assert "<svg" in response.text


def test_index_has_required_buttons_and_ids():
    html = read_frontend("index.html")
    for element_id in (
        "btn-check-message",
        "btn-check-photo",
        "btn-check-link",
        "btn-emergency",
        "btn-submit-message",
        "btn-submit-photo",
        "btn-submit-link",
        "btn-listen",
        "btn-another",
    ):
        assert f'id="{element_id}"' in html
    for lang in ('data-lang="en"', 'data-lang="fr"', 'data-lang="derja"'):
        assert lang in html
    assert "Before you click, ask the Shield." in html
    assert 'accept="image/png,image/jpeg,image/webp,.png,.jpg,.jpeg,.webp"' in html
    assert "/app/style.css" in html
    assert "/app/app.js" in html
    assert "/app/manifest.webmanifest" in html


def test_app_js_calls_api_and_speech():
    js = read_frontend("app.js")
    assert "/check/text" in js
    assert "/check/image" in js
    assert "/check/link" in js
    assert "speechSynthesis" in js
    assert "en-US" in js
    assert "fr-FR" in js
    assert "ar-TN" in js
    assert "localStorage" in js
    assert "links_checked" in js
    assert "MAX_PHOTO_BYTES = 5 * 1024 * 1024" in js
    assert "localhost" not in js
    assert "127.0.0.1" not in js


def test_style_has_huge_buttons_and_verdict_colors():
    css = read_frontend("style.css")
    assert "min-height: 72px" in css
    assert ".verdict-scam" in css
    assert ".verdict-suspicious" in css
    assert ".verdict-safe" in css
    assert "@import" not in css
    assert "http://" not in css
    assert "https://" not in css


def test_service_worker_caches_shell_and_never_api():
    sw = read_frontend("sw.js")
    shell_block = sw.split("var APP_SHELL = [", 1)[1].split("];", 1)[0]
    for shell_file in ("index.html", "style.css", "app.js", "manifest.webmanifest"):
        assert shell_file in shell_block
    assert "/check" not in shell_block
    assert "/health" not in shell_block
    assert 'url.pathname.indexOf("/app/")' in sw
    assert "caches.match" in sw


def test_frontend_has_no_secrets_or_external_resources():
    forbidden = [
        "GEMINI_API_KEY",
        "GROQ_API_KEY",
        "OPENROUTER_API_KEY",
        "AIza",
        "sk-",
        "api_key",
        "apiKey",
    ]
    files = [path for path in FRONTEND_DIR.rglob("*") if path.is_file()]
    assert files
    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for marker in forbidden:
            assert marker not in text, f"{marker} found in {path.name}"

    html = read_frontend("index.html")
    assert 'src="http://' not in html
    assert 'src="https://' not in html
    assert 'href="http://' not in html
    assert 'href="https://' not in html
    assert "cdn" not in html.lower()
