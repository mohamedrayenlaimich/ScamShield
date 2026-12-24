from datetime import datetime, timedelta, timezone

import httpx
import pytest

from backend.agents import reputation
from backend.agents.link_guard import analyze_link, compose_link_result


class FakeResponse:
    def __init__(self, status_code=200, json_data=None, text=""):
        self.status_code = status_code
        self._json = json_data
        self.text = text

    def json(self):
        return self._json


def rdap_payload(days_ago: int) -> dict:
    registered = (datetime.now(timezone.utc) - timedelta(days=days_ago)).isoformat()
    return {
        "events": [
            {"eventAction": "registration", "eventDate": registered},
            {"eventAction": "last changed", "eventDate": registered},
        ]
    }


def install_http(
    monkeypatch,
    *,
    safe_browsing=None,
    urlhaus=None,
    openphish_text="",
    rdap=None,
    fail=None,
):
    calls = []

    def fake_post(url, **kwargs):
        calls.append(("POST", url, kwargs))
        if fail is not None:
            raise fail
        if "safebrowsing" in url:
            payload = safe_browsing if safe_browsing is not None else {"matches": []}
            return FakeResponse(200, payload)
        if "urlhaus" in url:
            payload = urlhaus if urlhaus is not None else {"query_status": "no_results"}
            return FakeResponse(200, payload)
        return FakeResponse(404, {})

    def fake_get(url, **kwargs):
        calls.append(("GET", url, kwargs))
        if fail is not None:
            raise fail
        if "openphish" in url:
            return FakeResponse(200, text=openphish_text)
        if "rdap.org" in url:
            if rdap is None:
                return FakeResponse(404, {})
            return FakeResponse(200, rdap)
        return FakeResponse(404, {})

    monkeypatch.setattr(reputation.httpx, "post", fake_post)
    monkeypatch.setattr(reputation.httpx, "get", fake_get)
    return calls


@pytest.fixture(autouse=True)
def reset_openphish():
    reputation.reset_openphish_cache()
    yield
    reputation.reset_openphish_cache()


@pytest.mark.parametrize(
    "url",
    [
        "https://walletedinar.com/",
        "https://www.walletedinar.org/login",
        "https://login.walletedinar.net/",
        "https://walletedinar.com.tn/verify",
    ],
)
def test_d17_blocklist_domains_and_subdomains_are_scam(url):
    result = analyze_link(url)
    assert result["verdict"] == "SCAM"
    assert result["risk_score"] >= 70
    assert "blocklist_d17" in result["signals"]


@pytest.mark.parametrize("language", ["en", "fr", "derja"])
def test_d17_blocklist_reason_names_official_site_in_all_languages(language):
    result = analyze_link("https://walletedinar.com/")
    reasons = compose_link_result(result, language)["reasons"]
    assert any("d17.tn" in reason for reason in reasons)


@pytest.mark.parametrize(
    "url",
    [
        "https://d17-activation.xyz/login",
        "https://biat-secure-login.com/verify",
        "https://ooredoo-promo-win.top/claim",
        "https://attijari-verify.tn/login",
        "https://steg-pay.com/",
        "https://b1at-secure-login.com/verify",
    ],
)
def test_tunisian_brand_lookalikes_are_scam(url):
    result = analyze_link(url)
    assert result["verdict"] == "SCAM"
    assert "tunisian_brand_lookalike" in result["signals"]


@pytest.mark.parametrize(
    "url",
    [
        "https://stb-secure-login.com/",
        "https://bna-verify.tn/",
        "https://bh-activation.com/",
        "https://tt-compte.net/",
        "https://stb-login.tn/",
    ],
)
def test_short_tunisian_brands_need_lure_words(url):
    result = analyze_link(url)
    assert result["verdict"] == "SCAM"
    assert "tunisian_brand_lookalike" in result["signals"]


def test_short_brand_without_lure_does_not_trigger_tunisian_brand():
    result = analyze_link("https://stb.example.com/")
    assert "tunisian_brand_lookalike" not in result["signals"]


@pytest.mark.parametrize(
    "url",
    [
        "https://d17.tn/",
        "https://www.d17.tn/",
        "https://poste.tn/",
        "https://www.poste.tn/",
        "https://www.sesame.com.tn/",
        "https://www.google.com/",
        "https://poste.tn",
    ],
)
def test_official_tunisian_domains_and_clean_links_stay_looks_safe(url):
    result = analyze_link(url)
    assert result["verdict"] == "LOOKS_SAFE"
    assert result["risk_score"] == 0
    assert result["signals"] == []


def test_tn_suffix_alone_is_not_proof_of_safety():
    result = analyze_link("https://biat-secure.tn/")
    assert result["verdict"] == "SCAM"
    assert "tunisian_brand_lookalike" in result["signals"]


def test_safe_browsing_hit_is_scam_and_sends_only_the_url(monkeypatch):
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "test-key")
    calls = install_http(
        monkeypatch,
        safe_browsing={"matches": [{"threatType": "SOCIAL_ENGINEERING"}]},
        openphish_text="",
        rdap=rdap_payload(3650),
    )
    result = analyze_link("https://totally-normal.example/")
    assert result["verdict"] == "SCAM"
    assert "reputation_safe_browsing" in result["signals"]
    reasons = compose_link_result(result, "en")["reasons"]
    assert any("Google Safe Browsing" in reason for reason in reasons)

    sb_calls = [call for call in calls if "safebrowsing" in call[1]]
    assert len(sb_calls) == 1
    payload = sb_calls[0][2]["json"]
    assert payload["threatInfo"]["threatEntries"] == [
        {"url": "https://totally-normal.example/"}
    ]
    assert all(call[2].get("timeout", 0) <= 3 for call in calls)


def test_urlhaus_hit_is_scam(monkeypatch):
    monkeypatch.setenv("URLHAUS_API_KEY", "test-key")
    calls = install_http(
        monkeypatch,
        urlhaus={"query_status": "is_listed"},
        openphish_text="",
        rdap=rdap_payload(3650),
    )
    result = analyze_link("https://normal-site.example/")
    assert result["verdict"] == "SCAM"
    assert "reputation_urlhaus" in result["signals"]

    urlhaus_calls = [call for call in calls if "urlhaus" in call[1]]
    assert len(urlhaus_calls) == 1
    assert urlhaus_calls[0][2]["data"] == {"url": "https://normal-site.example/"}
    assert urlhaus_calls[0][2]["timeout"] <= 3


def test_openphish_feed_match_is_scam(monkeypatch):
    install_http(
        monkeypatch,
        openphish_text="https://phishy.example/login\nhttps://other.example/a\n",
        rdap=rdap_payload(3650),
    )
    result = analyze_link("https://phishy.example/account")
    assert result["verdict"] == "SCAM"
    assert "reputation_openphish" in result["signals"]


def test_missing_keys_skip_keyed_sources_gracefully(monkeypatch):
    calls = install_http(
        monkeypatch,
        openphish_text="",
        rdap=rdap_payload(3650),
    )
    result = analyze_link("https://www.google.com/")
    assert result["verdict"] == "LOOKS_SAFE"
    assert not any(
        "safebrowsing" in call[1] or "urlhaus" in call[1] for call in calls
    )


@pytest.mark.parametrize(
    "failure",
    [
        httpx.TimeoutException("timed out"),
        RuntimeError("network down"),
    ],
)
def test_source_timeout_or_error_never_crashes_or_upgrades_to_safe(
    monkeypatch, failure
):
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "test-key")
    monkeypatch.setenv("URLHAUS_API_KEY", "test-key")
    install_http(monkeypatch, fail=failure)

    clean = analyze_link("https://calm-old.example/")
    assert clean["verdict"] == "LOOKS_SAFE"

    suspicious = analyze_link("https://paypal-secure.example.com/")
    assert suspicious["verdict"] == "SUSPICIOUS"

    scam = analyze_link("https://paypal-secure.example.xyz/login")
    assert scam["verdict"] == "SCAM"


def test_reputation_is_cached_per_domain_for_six_hours(monkeypatch):
    monkeypatch.setenv("URLHAUS_API_KEY", "test-key")
    calls = install_http(
        monkeypatch,
        urlhaus={"query_status": "no_results"},
        openphish_text="",
        rdap=rdap_payload(3650),
    )

    first = reputation.check_reputation(
        "https://cached-site.example/a", "cached-site.example"
    )
    second = reputation.check_reputation(
        "https://cached-site.example/b", "cached-site.example"
    )

    assert first["malicious"] is False
    assert second["malicious"] is False
    assert len([call for call in calls if "urlhaus" in call[1]]) == 1
    assert len([call for call in calls if "openphish" in call[1]]) == 1


def test_openphish_feed_is_cached_in_memory(monkeypatch):
    get_calls = {"count": 0}

    def fake_get(url, **kwargs):
        assert "openphish" in url
        get_calls["count"] += 1
        return FakeResponse(200, text="https://feed-phish.example/login\n")

    monkeypatch.setattr(reputation.httpx, "get", fake_get)
    first_domains, first_loaded = reputation._get_openphish_domains()
    second_domains, second_loaded = reputation._get_openphish_domains()

    assert first_loaded is True
    assert second_loaded is True
    assert "feed-phish.example" in first_domains
    assert first_domains == second_domains
    assert get_calls["count"] == 1


def test_three_day_old_domain_with_login_lure_is_scam(monkeypatch):
    calls = install_http(
        monkeypatch,
        openphish_text="",
        rdap=rdap_payload(3),
    )
    result = analyze_link("https://new-login.com/")
    assert result["verdict"] == "SCAM"
    assert "new_domain" in result["signals"]

    reasons = compose_link_result(result, "en")["reasons"]
    assert any("created a few days ago" in reason for reason in reasons)
    assert any("rdap.org/domain/new-login.com" in call[1] for call in calls)
    assert not any(
        "new-login.com" in call[1] and "rdap.org/domain/" not in call[1]
        for call in calls
    )


@pytest.mark.parametrize(
    "language,needle",
    [
        ("fr", "quelques jours"),
        ("derja", "chwaya ayam"),
    ],
)
def test_new_domain_reason_in_french_and_derja(monkeypatch, language, needle):
    install_http(monkeypatch, openphish_text="", rdap=rdap_payload(3))
    result = analyze_link("https://new-login.com/")
    reasons = " ".join(compose_link_result(result, language)["reasons"])
    assert needle in reasons


def test_young_domain_with_other_warning_raises_one_level(monkeypatch):
    install_http(monkeypatch, openphish_text="", rdap=rdap_payload(10))
    result = analyze_link("https://freshsite.com/login")
    assert "login_words_in_path" in result["signals"]
    assert "new_domain" in result["signals"]
    assert result["verdict"] == "SCAM"


def test_young_domain_with_no_warning_signal_does_not_change_verdict(monkeypatch):
    install_http(monkeypatch, openphish_text="", rdap=rdap_payload(10))
    result = analyze_link("https://freshsite.com/")
    assert "new_domain" not in result["signals"]
    assert result["verdict"] == "LOOKS_SAFE"


def test_old_domain_with_clean_reputation_mocks_stays_looks_safe(monkeypatch):
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "test-key")
    monkeypatch.setenv("URLHAUS_API_KEY", "test-key")
    install_http(
        monkeypatch,
        safe_browsing={"matches": []},
        urlhaus={"query_status": "no_results"},
        openphish_text="",
        rdap=rdap_payload(3650),
    )
    result = analyze_link("https://old-clean-site.com/")
    assert result["verdict"] == "LOOKS_SAFE"
    assert result["risk_score"] == 0
    assert result["signals"] == []


def test_rdap_failure_never_changes_verdict_or_crashes(monkeypatch):
    install_http(
        monkeypatch,
        openphish_text="",
        rdap=RuntimeError("rdap unavailable"),
    )
    assert analyze_link("https://old-clean-site.com/")["verdict"] == "LOOKS_SAFE"
    assert analyze_link("https://freshsite.com/login")["verdict"] == "SUSPICIOUS"
    assert (
        analyze_link("https://paypal-secure.example.xyz/login")["verdict"]
        == "SCAM"
    )


def test_clean_reputation_layers_never_lower_a_scam(monkeypatch):
    monkeypatch.setenv("GOOGLE_SAFE_BROWSING_API_KEY", "test-key")
    monkeypatch.setenv("URLHAUS_API_KEY", "test-key")
    install_http(
        monkeypatch,
        safe_browsing={"matches": []},
        urlhaus={"query_status": "no_results"},
        openphish_text="",
        rdap=rdap_payload(3650),
    )
    result = analyze_link("https://biat-secure-login.com/verify")
    assert result["verdict"] == "SCAM"
    assert result["risk_score"] >= 70
