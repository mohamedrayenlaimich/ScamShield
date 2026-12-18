import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Settings:
    app_env: str = "dev"
    database_path: str = "scamshield.db"
    default_language: str = "fr"
    gemini_api_key: str = field(default="", repr=False)
    groq_api_key: str = field(default="", repr=False)
    openrouter_api_key: str = field(default="", repr=False)


def load_settings() -> Settings:
    return Settings(
        app_env=os.getenv("APP_ENV", "dev"),
        database_path=os.getenv("DATABASE_PATH", "scamshield.db"),
        default_language=os.getenv("DEFAULT_LANGUAGE", "fr"),
        gemini_api_key=os.getenv("GEMINI_API_KEY", ""),
        groq_api_key=os.getenv("GROQ_API_KEY", ""),
        openrouter_api_key=os.getenv("OPENROUTER_API_KEY", ""),
    )


settings = load_settings()
