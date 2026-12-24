import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx

from .. import db as db_module
from ..config import settings

REQUEST_TIMEOUT = 3.0
REPUTATION_CACHE_SECONDS = 6 * 60 * 60
DOMAIN_AGE_CACHE_SECONDS = 24 * 60 * 60
OPENPHISH_REFRESH_SECONDS = 6 * 60 * 60

SAFE_BROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v1/url/"
OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
RDAP_URL = "https://rdap.org/domain/{domain}"

_openphish_lock = threading.Lock()
_openphish_state = {"domains": frozenset(), "last_attempt": 0.0, "loaded": False}


def reset_openphish_cache() -> None:
    with _openphish_lock:
        _openphish_state["domains"] = frozenset()
        _openphish_state["last_attempt"] = 0.0
        _openphish_state["loaded"] = False


def _get_key(env_name: str, settings_attr: str) -> str:
    value = os.getenv(env_name, "")
    if not value:
        value = getattr(settings, settings_attr, "") or ""
    return value.strip()


def _cache_get(domain: str, kind: str, max_age_seconds: float):
    try:
        return db_module.get_domain_intel(domain, kind, max_age_seconds)
    except Exception:
        return None


def _cache_save(domain: str, kind: str, result) -> None:
    try:
        db_module.save_domain_intel(domain, kind, result)
    except Exception:
        return


def _safe_browsing_hit(url: str, api_key: str) -> bool:
    payload = {
        "client": {"clientId": "scamshield-family", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    response = httpx.post(
        SAFE_BROWSING_URL,
        params={"key": api_key},
        json=payload,
        timeout=REQUEST_TIMEOUT,
    )
    if response.status_code != 200:
        return False
    data = response.json()
    return isinstance(data, dict) and bool(data.get("matches"))


def _check_safe_browsing(url: str, api_key: str):
    if not api_key:
        return False, False
    try:
        return _safe_browsing_hit(url, api_key), True
    except Exception:
        return False, False


def _urlhaus_hit(url: str, api_key: str) -> bool:
    response = httpx.post(
        URLHAUS_URL,
        headers={"Auth-Key": api_key},
        data={"url": url},
        timeout=REQUEST_TIMEOUT,
    )
    if response.status_code != 200:
        return False
    data = response.json()
    if not isinstance(data, dict):
        return False
    status = str(data.get("query_status", "")).strip().lower()
    if status in {"is_listed", "listed", "malicious"}:
        return True
    if status in {"no_results", "not_listed", "invalid_url"}:
        return False
    return bool(data.get("urlhaus_reference"))


def _check_urlhaus(url: str, api_key: str):
    if not api_key:
        return False, False
    try:
        return _urlhaus_hit(url, api_key), True
    except Exception:
        return False, False


def _fetch_openphish_text() -> str:
    response = httpx.get(
        OPENPHISH_FEED_URL,
        timeout=REQUEST_TIMEOUT,
        follow_redirects=True,
    )
    if response.status_code != 200:
        raise RuntimeError("openphish feed unavailable")
    return response.text


def _parse_openphish_domains(text: str) -> frozenset:
    domains = set()
    for line in (text or "").splitlines():
        candidate = line.strip()
        if not candidate or candidate.startswith("#"):
            continue
        if "://" not in candidate:
            candidate = "http://" + candidate
        try:
            host = (urlsplit(candidate).hostname or "").lower().strip(".")
        except Exception:
            continue
        if not host:
            continue
        domains.add(host)
        if host.startswith("www."):
            domains.add(host[4:])
    return frozenset(domains)


def _get_openphish_domains():
    now = time.time()
    with _openphish_lock:
        if now - _openphish_state["last_attempt"] < OPENPHISH_REFRESH_SECONDS:
            return _openphish_state["domains"], bool(_openphish_state["loaded"])
        try:
            text = _fetch_openphish_text()
            domains = _parse_openphish_domains(text)
            loaded = True
        except Exception:
            domains = _openphish_state["domains"]
            loaded = False
        _openphish_state["domains"] = domains
        _openphish_state["last_attempt"] = now
        _openphish_state["loaded"] = loaded
        return domains, loaded


def _check_openphish(domain: str, url_host: str = ""):
    try:
        domains, loaded = _get_openphish_domains()
        candidates = {domain}
        if url_host:
            candidates.add(url_host.lower().strip("."))
        hit = any(candidate in domains for candidate in candidates)
        return hit, loaded
    except Exception:
        return False, False


def _source_results(url: str, domain: str) -> list:
    safe_browsing_key = _get_key(
        "GOOGLE_SAFE_BROWSING_API_KEY", "google_safe_browsing_api_key"
    )
    urlhaus_key = _get_key("URLHAUS_API_KEY", "urlhaus_api_key")
    try:
        url_host = (urlsplit(url).hostname or "").lower().strip(".")
    except Exception:
        url_host = ""

    tasks = []
    with ThreadPoolExecutor(max_workers=3) as executor:
        if safe_browsing_key:
            tasks.append(
                (
                    "safe_browsing",
                    executor.submit(_check_safe_browsing, url, safe_browsing_key),
                )
            )
        if urlhaus_key:
            tasks.append(
                ("urlhaus", executor.submit(_check_urlhaus, url, urlhaus_key))
            )
        tasks.append(
            ("openphish", executor.submit(_check_openphish, domain, url_host))
        )

        results = []
        for source, future in tasks:
            try:
                hit, answered = future.result()
            except Exception:
                hit, answered = False, False
            results.append((source, bool(hit), bool(answered)))
    return results


def check_reputation(url: str, domain: str) -> dict:
    safe_url = url.strip() if isinstance(url, str) else ""
    safe_domain = domain.strip().lower().strip(".") if isinstance(domain, str) else ""
    if not safe_domain:
        return {"malicious": False, "sources": []}

    cached = _cache_get(safe_domain, "reputation", REPUTATION_CACHE_SECONDS)
    if isinstance(cached, dict) and isinstance(cached.get("sources"), list):
        return {
            "malicious": bool(cached.get("malicious")),
            "sources": list(cached.get("sources") or []),
        }

    try:
        results = _source_results(safe_url, safe_domain)
    except Exception:
        results = []

    hit_sources = [source for source, hit, _ in results if hit]
    answered_any = any(answered for _, _, answered in results)
    result = {"malicious": bool(hit_sources), "sources": hit_sources}
    if answered_any:
        _cache_save(safe_domain, "reputation", result)
    return result


def _extract_registration_date(data) -> str:
    if not isinstance(data, dict):
        return None
    events = data.get("events")
    if not isinstance(events, list):
        return None
    for event in events:
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction", "")).strip().lower()
        if action in {"registration", "registered", "created"}:
            event_date = event.get("eventDate")
            if isinstance(event_date, str) and event_date.strip():
                return event_date.strip()
    return None


def _parse_registration_datetime(value) -> datetime:
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            parsed = datetime.strptime(text[:10], "%Y-%m-%d")
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _age_days_from_date(value) -> int:
    registered = _parse_registration_datetime(value)
    if registered is None:
        return None
    delta = datetime.now(timezone.utc) - registered
    seconds = delta.total_seconds()
    if seconds < 0:
        return None
    return int(seconds // 86400)


def get_domain_age_days(domain: str) -> int:
    safe_domain = domain.strip().lower().strip(".") if isinstance(domain, str) else ""
    if not safe_domain:
        return None

    cached = _cache_get(safe_domain, "domain_age", DOMAIN_AGE_CACHE_SECONDS)
    if isinstance(cached, dict) and cached.get("registration_date"):
        age = _age_days_from_date(cached.get("registration_date"))
        if age is not None:
            return age

    try:
        response = httpx.get(
            RDAP_URL.format(domain=safe_domain),
            headers={"Accept": "application/rdap+json, application/json"},
            timeout=REQUEST_TIMEOUT,
            follow_redirects=True,
        )
        if response.status_code != 200:
            return None
        data = response.json()
        registration_date = _extract_registration_date(data)
        if not registration_date:
            return None
        age = _age_days_from_date(registration_date)
        if age is None:
            return None
        _cache_save(
            safe_domain,
            "domain_age",
            {"registration_date": registration_date},
        )
        return age
    except Exception:
        return None
