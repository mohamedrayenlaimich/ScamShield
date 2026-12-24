import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Settings:
    app_env: str = "dev"
    database_path: str = "scamshield.db"
    database_url: str = field(default="", repr=False)
    port: int = 8000
    default_language: str = "fr"
    gemini_api_key: str = field(default="", repr=False)
    groq_api_key: str = field(default="", repr=False)
    openrouter_api_key: str = field(default="", repr=False)
    google_safe_browsing_api_key: str = field(default="", repr=False)
    urlhaus_api_key: str = field(default="", repr=False)


def _load_port() -> int:
    raw = (os.getenv("PORT", "") or "").strip()
    if not raw:
        return 8000
    try:
        port = int(raw)
    except ValueError:
        return 8000
    return port if 1 <= port <= 65535 else 8000


def load_settings() -> Settings:
    return Settings(
        app_env=os.getenv("APP_ENV", "dev"),
        database_path=os.getenv("DATABASE_PATH", "scamshield.db"),
        database_url=(os.getenv("DATABASE_URL", "") or "").strip(),
        port=_load_port(),
        default_language=os.getenv("DEFAULT_LANGUAGE", "fr"),
        gemini_api_key=os.getenv("GEMINI_API_KEY", ""),
        groq_api_key=os.getenv("GROQ_API_KEY", ""),
        openrouter_api_key=os.getenv("OPENROUTER_API_KEY", ""),
        google_safe_browsing_api_key=os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", ""),
        urlhaus_api_key=os.getenv("URLHAUS_API_KEY", ""),
    )


settings = load_settings()
