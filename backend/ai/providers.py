import base64
import os

import httpx

TIMEOUT_SECONDS = 10.0

PROVIDER_ORDER = ("gemini", "groq", "openrouter")

KEY_ENV = {
    "gemini": "GEMINI_API_KEY",
    "groq": "GROQ_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
}

MODEL_ENV = {
    "gemini": "GEMINI_MODEL",
    "groq": "GROQ_MODEL",
    "openrouter": "OPENROUTER_MODEL",
}

# $0 guard: only models with a free tier may ever be called.
FREE_MODELS = {
    "gemini": frozenset(
        {
            "gemini-2.0-flash",
            "gemini-2.0-flash-lite",
            "gemini-2.5-flash",
            "gemini-2.5-flash-lite",
            "gemini-1.5-flash",
            "gemini-1.5-flash-8b",
        }
    ),
    "groq": frozenset(
        {
            "llama-3.1-8b-instant",
            "llama-3.3-70b-versatile",
            "gemma2-9b-it",
        }
    ),
    "openrouter": frozenset(
        {
            "meta-llama/llama-3.3-70b-instruct:free",
            "meta-llama/llama-3.1-8b-instruct:free",
            "meta-llama/llama-3.2-3b-instruct:free",
            "google/gemma-2-9b-it:free",
            "mistralai/mistral-7b-instruct:free",
            "qwen/qwen-2.5-72b-instruct:free",
            "qwen/qwen2.5-vl-72b-instruct:free",
        }
    ),
}

DEFAULT_MODELS = {
    "gemini": "gemini-2.0-flash",
    "groq": "llama-3.1-8b-instant",
    "openrouter": "meta-llama/llama-3.3-70b-instruct:free",
}

# Free vision-capable models only. Every entry must also be in FREE_MODELS.
VISION_MODELS = {
    "gemini": frozenset(
        {
            "gemini-2.0-flash",
            "gemini-2.0-flash-lite",
            "gemini-2.5-flash",
            "gemini-2.5-flash-lite",
            "gemini-1.5-flash",
            "gemini-1.5-flash-8b",
        }
    ),
    "groq": frozenset(),
    "openrouter": frozenset({"qwen/qwen2.5-vl-72b-instruct:free"}),
}

VISION_MIME_TYPES = frozenset({"image/png", "image/jpeg", "image/webp"})

GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
GROQ_URL = "https://api.groq.com/openai/v1/chat/completions"
OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions"


def is_model_allowed(provider: str, model: str) -> bool:
    return isinstance(model, str) and model in FREE_MODELS.get(provider, frozenset())


def is_vision_model_allowed(provider: str, model: str) -> bool:
    return (
        isinstance(model, str)
        and model in FREE_MODELS.get(provider, frozenset())
        and model in VISION_MODELS.get(provider, frozenset())
    )


def _gemini_text(data: dict) -> str:
    candidates = data.get("candidates") or []
    if not candidates:
        return ""
    content = candidates[0].get("content") or {}
    parts = content.get("parts") or []
    return "".join(
        part.get("text", "") for part in parts if isinstance(part, dict)
    ).strip()


def _chat_text(data: dict) -> str:
    choices = data.get("choices") or []
    if not choices:
        return ""
    message = choices[0].get("message") or {}
    content = message.get("content")
    return content.strip() if isinstance(content, str) else ""


def _call_gemini(model: str, api_key: str, prompt: str) -> str:
    response = httpx.post(
        GEMINI_URL.format(model=model),
        headers={
            "x-goog-api-key": api_key,
            "Content-Type": "application/json",
        },
        json={
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {"temperature": 0},
        },
        timeout=TIMEOUT_SECONDS,
    )
    if response.status_code != 200:
        return ""
    return _gemini_text(response.json())


def _call_chat(url: str, model: str, api_key: str, prompt: str) -> str:
    response = httpx.post(
        url,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        json={
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0,
        },
        timeout=TIMEOUT_SECONDS,
    )
    if response.status_code != 200:
        return ""
    return _chat_text(response.json())


def ask_ai(prompt: str):
    if not isinstance(prompt, str) or not prompt.strip():
        return None

    for provider in PROVIDER_ORDER:
        api_key = (os.getenv(KEY_ENV[provider], "") or "").strip()
        if not api_key:
            continue

        model = (os.getenv(MODEL_ENV[provider], "") or DEFAULT_MODELS[provider]).strip()
        if not is_model_allowed(provider, model):
            continue

        try:
            if provider == "gemini":
                text = _call_gemini(model, api_key, prompt)
            elif provider == "groq":
                text = _call_chat(GROQ_URL, model, api_key, prompt)
            else:
                text = _call_chat(OPENROUTER_URL, model, api_key, prompt)
        except Exception:
            continue

        if text:
            return {"text": text, "provider": provider, "model": model}

    return None


def _call_gemini_vision(
    model: str, api_key: str, prompt: str, encoded_image: str, mime_type: str
) -> str:
    response = httpx.post(
        GEMINI_URL.format(model=model),
        headers={
            "x-goog-api-key": api_key,
            "Content-Type": "application/json",
        },
        json={
            "contents": [
                {
                    "parts": [
                        {"text": prompt},
                        {
                            "inline_data": {
                                "mime_type": mime_type,
                                "data": encoded_image,
                            }
                        },
                    ]
                }
            ],
            "generationConfig": {"temperature": 0},
        },
        timeout=TIMEOUT_SECONDS,
    )
    if response.status_code != 200:
        return ""
    return _gemini_text(response.json())


def _call_openrouter_vision(
    model: str, api_key: str, prompt: str, encoded_image: str, mime_type: str
) -> str:
    response = httpx.post(
        OPENROUTER_URL,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        json={
            "model": model,
            "messages": [
                {
                    "role": "user",
                    "content": [
                        {"type": "text", "text": prompt},
                        {
                            "type": "image_url",
                            "image_url": {
                                "url": f"data:{mime_type};base64,{encoded_image}"
                            },
                        },
                    ],
                }
            ],
            "temperature": 0,
        },
        timeout=TIMEOUT_SECONDS,
    )
    if response.status_code != 200:
        return ""
    return _chat_text(response.json())


def ask_ai_vision(prompt: str, image_bytes: bytes, mime_type: str = "image/png"):
    if not isinstance(prompt, str) or not prompt.strip():
        return None
    if not isinstance(image_bytes, (bytes, bytearray)) or not image_bytes:
        return None
    if not isinstance(mime_type, str) or mime_type not in VISION_MIME_TYPES:
        return None

    encoded_image = base64.b64encode(bytes(image_bytes)).decode("ascii")

    for provider in PROVIDER_ORDER:
        api_key = (os.getenv(KEY_ENV[provider], "") or "").strip()
        if not api_key:
            continue

        model = (os.getenv(MODEL_ENV[provider], "") or DEFAULT_MODELS[provider]).strip()
        if not is_vision_model_allowed(provider, model):
            continue

        try:
            if provider == "gemini":
                text = _call_gemini_vision(
                    model, api_key, prompt, encoded_image, mime_type
                )
            elif provider == "openrouter":
                text = _call_openrouter_vision(
                    model, api_key, prompt, encoded_image, mime_type
                )
            else:
                continue
        except Exception:
            continue

        if text:
            return {"text": text, "provider": provider, "model": model}

    return None
