import re
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.agents import (
    community,
    extractor,
    family,
    link_guard,
    pattern_engine,
    trainer,
    verdict,
)
from backend.main import app

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
LANGUAGES = ("en", "fr", "derja")
VOID_TAGS = {
    "area",
    "base",
    "br",
    "col",
    "embed",
    "hr",
    "img",
    "input",
    "link",
    "meta",
    "param",
    "source",
    "track",
    "wbr",
}


def read_frontend(name: str) -> str:
    return (FRONTEND_DIR / name).read_text(encoding="utf-8")


def extract_translation_block(js: str) -> str:
    marker = "var TRANSLATIONS = {"
    start = js.index(marker) + len(marker) - 1
    depth = 0
    quote = None
    escaped = False
    for index in range(start, len(js)):
        char = js[index]
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            continue
        if char in ('"', "'"):
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return js[start + 1 : index]
    raise AssertionError("TRANSLATIONS block is not closed")


def extract_translation_packs(js: str) -> dict:
    block = extract_translation_block(js)
    packs = {}
    for language in LANGUAGES:
        match = re.search(
            r"^    " + language + r": \{\n(.*?)^    \},?$",
            block,
            re.M | re.S,
        )
        assert match, f"missing translation pack: {language}"
        language_block = match.group(1)
        key_matches = list(
            re.finditer(r"^      ([A-Za-z0-9_]+):", language_block, re.M)
        )
        assert key_matches, f"empty translation pack: {language}"
        entries = {}
        for index, key_match in enumerate(key_matches):
            end = (
                key_matches[index + 1].start()
                if index + 1 < len(key_matches)
                else len(language_block)
            )
            raw_value = language_block[key_match.end() : end].strip()
            entries[key_match.group(1)] = raw_value.rstrip(",").strip()
        packs[language] = entries
    return packs


def is_allowed_visible_text(value: str) -> bool:
    value = value.strip()
    if not value or not any(char.isalpha() for char in value):
        return True
    if value == "ScamShield":
        return True
    return value.startswith(("http://", "https://"))


class VisibleTextAudit(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []
        self.findings = []

    def check_attributes(self, tag: str, attrs: dict) -> None:
        attribute_hooks = (
            ("placeholder", "data-i18n-placeholder"),
            ("aria-label", "data-i18n-aria-label"),
            ("title", "data-i18n-title"),
            ("alt", "data-i18n-alt"),
        )
        for attribute, hook in attribute_hooks:
            value = attrs.get(attribute)
            if value and not is_allowed_visible_text(value) and hook not in attrs:
                self.findings.append(f"{tag}[{attribute}]={value!r} at {self.getpos()}")
        if tag == "meta" and attrs.get("name") == "description":
            value = attrs.get("content", "")
            if value and not is_allowed_visible_text(value) and "data-i18n-content" not in attrs:
                self.findings.append(f"meta[content]={value!r} at {self.getpos()}")

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        self.check_attributes(tag, attributes)
        if tag not in VOID_TAGS:
            self.stack.append((tag, attributes))

    def handle_startendtag(self, tag, attrs):
        self.check_attributes(tag, dict(attrs))

    def handle_endtag(self, tag):
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index][0] == tag:
                del self.stack[index:]
                return

    def handle_data(self, data):
        value = data.strip()
        if is_allowed_visible_text(value):
            return
        tags = [tag for tag, _ in self.stack]
        if any(tag in ("script", "style", "svg", "symbol") for tag in tags):
            return
        if any("data-i18n" in attrs for _, attrs in self.stack):
            return
        self.findings.append(f"text {value!r} at {self.getpos()}")


def scan_js_visible_literals(js: str) -> list:
    findings = []
    patterns = (
        r"\.(?:textContent|innerText|innerHTML|placeholder|title|alt)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')",
        r"\.setAttribute\(\s*['\"](?:aria-label|placeholder|title|alt)['\"]\s*,\s*(?:\"([^\"]*)\"|'([^']*)')",
        r"\bshowToast\(\s*(?:\"([^\"]*)\"|'([^']*)')",
        r"\bnew Error\(\s*(?:\"([^\"]*)\"|'([^']*)')",
        r"\b(?:alert|confirm|prompt)\(\s*(?:\"([^\"]*)\"|'([^']*)')",
        r"\bdocument\.title\s*=\s*(?:\"([^\"]*)\"|'([^']*)')",
    )
    for pattern in patterns:
        for match in re.finditer(pattern, js):
            value = match.group(1) if match.group(1) is not None else match.group(2)
            if value and not is_allowed_visible_text(value):
                line = js.count("\n", 0, match.start()) + 1
                findings.append(f"line {line}: {value!r}")
    return findings


def test_all_translation_keys_exist_in_all_three_languages():
    js = read_frontend("app.js")
    packs = extract_translation_packs(js)
    assert set(packs) == set(LANGUAGES)
    english_keys = set(packs["en"])
    assert len(english_keys) >= 200
    for language in LANGUAGES:
        assert set(packs[language]) == english_keys, language
        for key, raw_value in packs[language].items():
            assert raw_value, f"empty value for {key} in {language}"
            if raw_value.startswith("["):
                assert raw_value.endswith("]"), f"malformed array for {key} in {language}"
                language_items = re.findall(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'', raw_value)
                assert language_items, f"empty array for {key} in {language}"
        en_arrays = {
            key: len(re.findall(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'', raw))
            for key, raw in packs["en"].items()
            if raw.startswith("[")
        }
        for key, count in en_arrays.items():
            assert count == len(
                re.findall(
                    r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'',
                    packs[language][key],
                )
            ), f"array length differs for {key} in {language}"

    html = read_frontend("index.html")
    html_keys = set(re.findall(r'data-i18n(?:-[a-z-]+)?="([^"]+)"', html))
    script_keys = set(re.findall(r'\bt\("([^"]+)"\)', js))
    assert html_keys, "no translation keys referenced from index.html"
    assert html_keys.issubset(english_keys)
    assert script_keys.issubset(english_keys)


def test_no_hardcoded_user_visible_strings_in_html_and_js():
    findings = []
    audit = VisibleTextAudit()
    audit.feed(read_frontend("index.html"))
    findings.extend(f"index.html: {finding}" for finding in audit.findings)
    findings.extend(
        f"app.js: {finding}"
        for finding in scan_js_visible_literals(read_frontend("app.js"))
    )
    assert findings == [], findings


def test_full_seven_screen_navigation_and_mobile_more_sheet():
    html = read_frontend("index.html")
    css = read_frontend("style.css")
    js = read_frontend("app.js")

    for element_id in (
        "nav-home",
        "nav-check",
        "nav-family",
        "nav-learn",
        "nav-community",
        "nav-emergency",
        "nav-privacy",
        "nav-more",
        "more-sheet",
        "more-sheet-panel",
        "btn-more-close",
        "more-community",
        "more-emergency",
        "more-privacy",
    ):
        assert f'id="{element_id}"' in html
    for screen_id in (
        "screen-home",
        "screen-message",
        "screen-family",
        "screen-learn",
        "screen-community",
        "screen-emergency",
        "screen-privacy",
    ):
        assert f'id="{screen_id}"' in html

    assert 'aria-controls="more-sheet"' in html
    assert 'aria-expanded="false"' in html
    assert 'role="dialog"' in html
    assert 'aria-modal="true"' in html
    assert "grid-template-columns: repeat(7, minmax(0, 1fr))" in css
    assert "grid-template-columns: repeat(5, minmax(0, 1fr))" in css
    assert ".more-sheet[hidden]" in css
    assert ".nav-more-btn" in css
    assert ".more-nav-btn" in css
    assert "function openMoreSheet(" in js
    assert "function closeMoreSheet(" in js
    assert "function bindMoreSheet(" in js
    assert "refreshVerdictLanguage" in js
    assert 'postJson("/check/text"' in js
    assert 'postJson("/check/link"' in js


@pytest.mark.parametrize("language", LANGUAGES)
def test_backend_reason_tables_are_complete_for_every_language(language):
    for signal in pattern_engine.SIGNAL_ORDER:
        assert verdict.SIGNAL_REASONS[language].get(signal, "").strip(), signal
    assert set(pattern_engine.SIGNAL_ORDER).issubset(set(verdict.SIGNAL_PRIORITY))
    for signal in link_guard.SIGNAL_ORDER:
        assert link_guard.LINK_SIGNAL_REASONS[language].get(signal, "").strip(), signal
    for scam_type in community.SCAM_TYPES:
        assert community.WARNING_TEXTS[scam_type][language].strip(), scam_type
    for example in trainer.EXAMPLES:
        assert example["explanations"][language].strip(), example["id"]
    for key in family.VERIFY_MESSAGES[language]:
        assert family.VERIFY_MESSAGES[language][key].strip(), key
    for key in family.ALERT_VERDICT_LABELS[language]:
        assert family.ALERT_VERDICT_LABELS[language][key].strip(), key
    unreadable = extractor.UNREADABLE_RESPONSES[language]
    assert unreadable["headline"].strip()
    assert unreadable["warning"].strip()
    assert all(item.strip() for item in unreadable["reasons"])
    assert all(item.strip() for item in unreadable["next_steps"])


@pytest.mark.parametrize("language", LANGUAGES)
def test_check_text_returns_verdict_text_in_selected_language(language):
    client = TestClient(app)
    scam_message = (
        "Urgent! This is your bank. Send us the SMS code now "
        "or your account will be closed."
    )
    scam_response = client.post(
        "/check/text",
        json={"text": scam_message, "language": language},
    )
    assert scam_response.status_code == 200
    scam = scam_response.json()
    assert scam["verdict"] == "SCAM"
    assert scam["headline"] == verdict.HEADLINES["SCAM"][language]
    assert scam["warning"] == verdict.WARNINGS["SCAM"][language]
    allowed_reasons = set(verdict.SIGNAL_REASONS[language].values())
    assert scam["reasons"]
    assert all(reason in allowed_reasons for reason in scam["reasons"])
    for other_language in LANGUAGES:
        if other_language != language:
            other_reasons = set(verdict.SIGNAL_REASONS[other_language].values())
            assert not any(reason in other_reasons for reason in scam["reasons"])

    safe_response = client.post(
        "/check/text",
        json={"text": "Bonjour, je suis bien arrivée à la maison. À demain.", "language": language},
    )
    assert safe_response.status_code == 200
    safe = safe_response.json()
    assert safe["verdict"] == "LOOKS_SAFE"
    assert safe["headline"] == verdict.HEADLINES["LOOKS_SAFE"][language]
    assert safe["warning"] == verdict.WARNINGS["LOOKS_SAFE"][language]
    assert safe["reasons"] == verdict.SAFE_REASONS[language]
