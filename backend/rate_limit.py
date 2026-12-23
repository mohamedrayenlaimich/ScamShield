import threading
import time

WINDOW_SECONDS = 60
CHECK_LIMIT = 30
VERIFY_LIMIT = 20

RATE_LIMIT_MESSAGES = {
    "en": "Too many checks in a short time. Please wait one minute and try again.",
    "fr": "Trop de vérifications en peu de temps. Attendez une minute puis réessayez.",
    "derja": "Barcha vérifications fi wa9t 9sir. Stanna minute w 3aoued jarreb.",
}

_requests = {}
_lock = threading.Lock()


def reset_rate_limits() -> None:
    with _lock:
        _requests.clear()


def _allow(key: str, limit: int, window: int = WINDOW_SECONDS) -> bool:
    now = time.monotonic()
    with _lock:
        stamps = [stamp for stamp in _requests.get(key, []) if now - stamp < window]
        if len(stamps) >= limit:
            _requests[key] = stamps
            return False
        stamps.append(now)
        _requests[key] = stamps
        return True


def client_ip(request) -> str:
    client = getattr(request, "client", None)
    host = getattr(client, "host", None) if client is not None else None
    return host or "unknown"


def allow_check_request(request) -> bool:
    return _allow(f"check:{client_ip(request)}", CHECK_LIMIT)


def allow_verify_request(request, device_id: str = "") -> bool:
    who = device_id.strip() if isinstance(device_id, str) and device_id.strip() else client_ip(request)
    return _allow(f"verify:{who}", VERIFY_LIMIT)


def rate_limit_message(language=None) -> str:
    from .agents.verdict import resolve_language

    return RATE_LIMIT_MESSAGES[resolve_language(language)]
