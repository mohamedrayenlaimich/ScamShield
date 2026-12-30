from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .agents.ai_judge import judge_with_ai
from .agents.community import list_alerts, report_scam
from .agents.combiner import combine_results
from .agents.extractor import (
    extract_from_image,
    mime_type_for_filename,
    unreadable_image_result,
)
from .agents.family import (
    RateLimitedError,
    check_family_code,
    create_alert,
    get_family_status,
    setup_family,
)
from .agents.link_guard import analyze_link, compose_link_result
from .agents.pattern_engine import analyze_text, extract_links, redact_text
from .agents.trainer import answer_question, get_next_example, get_progress
from .agents.verdict import compose_verdict, resolve_language
from .config import settings
from .db import init_db, save_ai_usage, save_check
from .rate_limit import (
    allow_check_request,
    allow_verify_request,
    rate_limit_message,
)

MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_LINKS = 5
MAX_URL_LENGTH = 2000
ALLOWED_IMAGE_MIME_TYPES = frozenset(
    {"image/png", "image/jpeg", "image/jpg", "image/webp"}
)
RISK_ORDER = {"LOOKS_SAFE": 0, "SUSPICIOUS": 1, "SCAM": 2}
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"


class TextCheckRequest(BaseModel):
    text: str
    sender: Optional[str] = None
    language: Optional[str] = None


class LinkCheckRequest(BaseModel):
    url: str
    language: Optional[str] = None


class FamilySetupRequest(BaseModel):
    device_id: str
    trusted_name: str
    trusted_phone: str
    code_word: str


class FamilyVerifyRequest(BaseModel):
    device_id: str
    code_word: str
    language: Optional[str] = "en"


class FamilyAlertRequest(BaseModel):
    device_id: str
    verdict: str
    scam_type: str = ""
    language: Optional[str] = "fr"


class TrainingAnswerRequest(BaseModel):
    example_id: int
    answer: str
    device_id: Optional[str] = None
    language: Optional[str] = "en"


class CommunityReportRequest(BaseModel):
    scam_type: str
    language: Optional[str] = None


def _unique_links(links) -> list:
    unique = []
    for link in links or []:
        if not isinstance(link, str):
            continue
        link = link.strip()
        if link and link not in unique:
            unique.append(link)
        if len(unique) >= MAX_LINKS:
            break
    return unique


def _check_links(links: list):
    checked = []
    results = []
    for link in links:
        result = analyze_link(link)
        results.append(result)
        checked.append(
            {
                "url": redact_text(result["url"]),
                "domain": result["domain"],
                "verdict": result["verdict"],
                "signals": result["signals"],
            }
        )
    return checked, results


def _link_signals(link_results: list) -> list:
    merged = []
    for result in link_results:
        for signal in result["signals"]:
            if signal not in merged:
                merged.append(signal)
    return merged


def _raise_with_links(combined: dict, composed: dict, link_results: list, language: str):
    if not link_results:
        return combined, composed
    worst = max(
        link_results,
        key=lambda result: (
            RISK_ORDER.get(result["verdict"], 1),
            result["risk_score"],
        ),
    )
    if RISK_ORDER.get(worst["verdict"], 1) <= RISK_ORDER.get(combined["verdict"], 0):
        return combined, composed

    link_composed = compose_link_result(worst, language)
    score = max(int(combined.get("risk_score", 0)), int(worst["risk_score"]))
    if worst["verdict"] == "SCAM":
        score = min(100, max(score, 70))
    else:
        score = min(69, max(score, 35))

    reasons = []
    for reason in list(link_composed["reasons"]) + list(combined.get("reasons", [])):
        if isinstance(reason, str) and reason.strip() and reason not in reasons:
            reasons.append(reason)
        if len(reasons) == 3:
            break

    updated = dict(combined)
    updated.update(
        {
            "verdict": worst["verdict"],
            "risk_score": score,
            "scam_type": "malicious_link" if worst["verdict"] == "SCAM" else "suspicious_link",
            "reasons": reasons[:3],
        }
    )
    updated_composed = dict(composed)
    updated_composed.update(
        {
            "headline": link_composed["headline"],
            "reasons": reasons[:3],
            "next_steps": link_composed["next_steps"],
            "warning": link_composed["warning"],
        }
    )
    return updated, updated_composed


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(title="ScamShield Family", version="0.4.0", lifespan=lifespan)


@app.get("/")
def root():
    return {"message": "ScamShield Family — before you click, ask the Shield"}


@app.get("/health")
def health():
    return {"status": "ok", "app": "scamshield-family", "phase": 8}


@app.post("/check/text")
def check_text(payload: TextCheckRequest, request: Request):
    if not allow_check_request(request):
        raise HTTPException(
            status_code=429,
            detail=rate_limit_message(payload.language or settings.default_language),
            headers={"Retry-After": "60"},
        )
    raw_text = payload.text
    if not raw_text or not raw_text.strip() or len(raw_text) > 5000:
        raise HTTPException(status_code=422, detail="text must be between 1 and 5000 characters")

    language = resolve_language(payload.language or settings.default_language)
    analysis = analyze_text(raw_text, sender=payload.sender)
    ai_result = judge_with_ai(raw_text, payload.sender, analysis, language)
    combined = combine_results(analysis, ai_result, language)
    composed = compose_verdict(combined, language)

    links = _unique_links(extract_links(raw_text))
    links_checked, link_results = _check_links(links)
    combined, composed = _raise_with_links(combined, composed, link_results, language)

    saved_signals = list(combined["signals"])
    for signal in _link_signals(link_results):
        if signal not in saved_signals:
            saved_signals.append(signal)

    save_check(
        input_kind="text",
        redacted_text=redact_text(raw_text),
        sender=redact_text(payload.sender) if payload.sender else None,
        links=[redact_text(link) for link in links],
        risk_score=combined["risk_score"],
        verdict=combined["verdict"],
        scam_type=combined["scam_type"],
        signals=saved_signals,
    )

    if combined["ai_used"]:
        save_ai_usage(
            provider=combined["ai_provider"] or "unknown",
            model=combined["ai_model"] or "unknown",
            tokens=0,
            cost=0.0,
        )

    return {
        "verdict": combined["verdict"],
        "risk_score": combined["risk_score"],
        "scam_type": combined["scam_type"],
        "signals": combined["signals"],
        "headline": composed["headline"],
        "reasons": combined["reasons"],
        "next_steps": composed["next_steps"],
        "warning": composed["warning"],
        "ai_used": combined["ai_used"],
        "ai_provider": combined["ai_provider"],
        "links_checked": links_checked,
    }


@app.post("/check/link")
def check_link(payload: LinkCheckRequest, request: Request):
    if not allow_check_request(request):
        raise HTTPException(
            status_code=429,
            detail=rate_limit_message(payload.language or settings.default_language),
            headers={"Retry-After": "60"},
        )
    if not payload.url or not payload.url.strip() or len(payload.url) > MAX_URL_LENGTH:
        raise HTTPException(
            status_code=422,
            detail="url must be between 1 and 2000 characters",
        )

    language = resolve_language(payload.language or settings.default_language)
    result = analyze_link(payload.url)
    composed = compose_link_result(result, language)

    return {
        "verdict": result["verdict"],
        "risk_score": result["risk_score"],
        "domain": result["domain"],
        "signals": result["signals"],
        "headline": composed["headline"],
        "reasons": composed["reasons"],
        "next_steps": composed["next_steps"],
        "warning": composed["warning"],
    }


@app.post("/check/image")
async def check_image(
    request: Request,
    file: UploadFile = File(...),
    language: Optional[str] = Form(None),
):
    if not allow_check_request(request):
        raise HTTPException(
            status_code=429,
            detail=rate_limit_message(language or settings.default_language),
            headers={"Retry-After": "60"},
        )
    filename = file.filename or ""
    try:
        if mime_type_for_filename(filename) is None:
            raise HTTPException(
                status_code=422,
                detail="only png, jpg, jpeg, and webp images are accepted",
            )
        content_type = (file.content_type or "").lower().split(";")[0].strip()
        if (
            content_type
            and content_type not in ALLOWED_IMAGE_MIME_TYPES
            and content_type != "application/octet-stream"
        ):
            raise HTTPException(
                status_code=422,
                detail="only png, jpg, jpeg, and webp images are accepted",
            )
        image_bytes = await file.read(MAX_IMAGE_BYTES + 1)
        if not image_bytes:
            raise HTTPException(status_code=422, detail="image file is empty")
        if len(image_bytes) > MAX_IMAGE_BYTES:
            raise HTTPException(status_code=422, detail="image must be 5 MB or smaller")
    finally:
        await file.close()

    lang = resolve_language(language or settings.default_language)
    extracted = extract_from_image(image_bytes, filename)

    if extracted is None:
        result = unreadable_image_result(lang)
        save_check(
            input_kind="image",
            redacted_text="",
            sender=None,
            links=[],
            risk_score=result["risk_score"],
            verdict=result["verdict"],
            scam_type=result["scam_type"],
            signals=result["signals"],
        )
        return {
            **result,
            "extracted_text": "",
            "sender": None,
            "links_checked": [],
        }

    raw_text = extracted["text"]
    sender = extracted["sender"]
    redacted_extracted = redact_text(raw_text)

    analysis = analyze_text(raw_text, sender=sender)
    ai_result = judge_with_ai(raw_text, sender, analysis, lang)
    combined = combine_results(analysis, ai_result, lang)
    composed = compose_verdict(combined, lang)

    links = _unique_links(list(extracted["links"]) + extract_links(raw_text))
    links_checked, link_results = _check_links(links)
    combined, composed = _raise_with_links(combined, composed, link_results, lang)

    saved_signals = list(combined["signals"])
    for signal in _link_signals(link_results):
        if signal not in saved_signals:
            saved_signals.append(signal)

    save_check(
        input_kind="image",
        redacted_text=redacted_extracted,
        sender=redact_text(sender) if sender else None,
        links=[redact_text(link) for link in links],
        risk_score=combined["risk_score"],
        verdict=combined["verdict"],
        scam_type=combined["scam_type"],
        signals=saved_signals,
    )

    if combined["ai_used"]:
        save_ai_usage(
            provider=combined["ai_provider"] or "unknown",
            model=combined["ai_model"] or "unknown",
            tokens=0,
            cost=0.0,
        )

    return {
        "verdict": combined["verdict"],
        "risk_score": combined["risk_score"],
        "scam_type": combined["scam_type"],
        "signals": combined["signals"],
        "headline": composed["headline"],
        "reasons": combined["reasons"],
        "next_steps": composed["next_steps"],
        "warning": composed["warning"],
        "ai_used": combined["ai_used"],
        "ai_provider": combined["ai_provider"],
        "extracted_text": redacted_extracted,
        "sender": sender,
        "links_checked": links_checked,
    }


@app.post("/family/setup")
def family_setup(payload: FamilySetupRequest):
    try:
        result = setup_family(
            device_id=payload.device_id,
            trusted_name=payload.trusted_name,
            trusted_phone=payload.trusted_phone,
            code_word=payload.code_word,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"ok": True, "trusted_name": result["trusted_name"]}


@app.get("/family/status")
def family_status(device_id: str = ""):
    try:
        return get_family_status(device_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/family/verify-code")
def family_verify_code(payload: FamilyVerifyRequest, request: Request):
    if not allow_verify_request(request, payload.device_id):
        raise HTTPException(
            status_code=429,
            detail=rate_limit_message(payload.language or "en"),
            headers={"Retry-After": "60"},
        )
    try:
        return check_family_code(
            device_id=payload.device_id,
            code_word=payload.code_word,
            language=payload.language,
        )
    except RateLimitedError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/family/alert")
def family_alert(payload: FamilyAlertRequest):
    try:
        result = create_alert(
            device_id=payload.device_id,
            verdict=payload.verdict,
            scam_type=payload.scam_type,
            language=payload.language or "fr",
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {
        "ok": True,
        "alert_id": result["alert_id"],
        "alert_text": result["alert_text"],
    }


@app.get("/training/next")
def training_next(device_id: Optional[str] = None):
    try:
        return get_next_example(device_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.post("/training/answer")
def training_answer(payload: TrainingAnswerRequest):
    try:
        return answer_question(
            example_id=payload.example_id,
            answer=payload.answer,
            device_id=payload.device_id,
            language=payload.language or "en",
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/training/progress")
def training_progress(device_id: Optional[str] = None):
    try:
        return get_progress(device_id)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@app.get("/community/alerts")
def community_alerts():
    return list_alerts()


@app.post("/community/report")
def community_report(payload: CommunityReportRequest):
    try:
        return report_scam(payload.scam_type, payload.language)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


app.mount("/app", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
