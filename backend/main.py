from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from .agents.pattern_engine import analyze_text, extract_links, redact_text
from .agents.verdict import compose_verdict
from .config import settings
from .db import init_db, save_check


class TextCheckRequest(BaseModel):
    text: str
    sender: Optional[str] = None
    language: Optional[str] = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="ScamShield Family", version="0.1.0", lifespan=lifespan)


@app.get("/")
def root():
    return {"message": "ScamShield Family — before you click, ask the Shield"}


@app.get("/health")
def health():
    return {"status": "ok", "app": "scamshield-family", "phase": 0}


@app.post("/check/text")
def check_text(payload: TextCheckRequest):
    raw_text = payload.text
    if not raw_text or not raw_text.strip() or len(raw_text) > 5000:
        raise HTTPException(status_code=422, detail="text must be between 1 and 5000 characters")

    analysis = analyze_text(raw_text, sender=payload.sender)
    language = payload.language or settings.default_language
    composed = compose_verdict(analysis, language)

    save_check(
        input_kind="text",
        redacted_text=redact_text(raw_text),
        sender=payload.sender,
        links=extract_links(raw_text),
        risk_score=analysis["risk_score"],
        verdict=analysis["verdict"],
        scam_type=analysis["scam_type"],
        signals=analysis["signals"],
    )

    return {
        "verdict": analysis["verdict"],
        "risk_score": analysis["risk_score"],
        "scam_type": analysis["scam_type"],
        "signals": analysis["signals"],
        "headline": composed["headline"],
        "reasons": composed["reasons"],
        "next_steps": composed["next_steps"],
        "warning": composed["warning"],
    }
