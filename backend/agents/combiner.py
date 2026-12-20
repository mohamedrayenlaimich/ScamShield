from .pattern_engine import IMPERSONATION_SIGNALS
from .verdict import compose_verdict, resolve_language

RISK_ORDER = {"LOOKS_SAFE": 0, "SUSPICIOUS": 1, "SCAM": 2}
REQUEST_SIGNALS = frozenset({"code_request", "payment_request"})
PRESSURE_SIGNALS = frozenset(IMPERSONATION_SIGNALS) | {"secrecy", "threat"}

PAD_REASONS = {
    "en": [
        "Be careful with money, codes and personal information.",
        "Check with a family member you trust before acting.",
        "When in doubt, do not reply, do not pay and do not click.",
    ],
    "fr": [
        "Restez prudent avec l'argent, les codes et les informations personnelles.",
        "Demandez à un proche de confiance avant d'agir.",
        "En cas de doute, ne répondez pas, ne payez pas et ne cliquez pas.",
    ],
    "derja": [
        "Koun 7adher m3a el flous, el codes w el ma3loumat personnelles.",
        "Se2el 7ad men 3ayltik tsi9 bih 9bal ma ta3mel 7aja.",
        "Ken 3andek chouk, ma tjawebch, ma tkhallesch w ma t7allch lien.",
    ],
}


def _rules_forced_scam(signals) -> bool:
    found = set(signals or [])
    if "code_request" in found:
        return True
    return bool(found & REQUEST_SIGNALS) and bool(found & PRESSURE_SIGNALS)


def _risk_score(base_score, final_verdict: str) -> int:
    try:
        base = int(base_score)
    except (TypeError, ValueError):
        base = 0
    base = max(0, min(100, base))
    if final_verdict == "SCAM":
        return min(100, max(base, 70))
    if final_verdict == "SUSPICIOUS":
        return min(69, max(base, 35))
    return base


def _exactly_three(primary, fallback, language: str, final_verdict: str) -> list:
    lang = resolve_language(language)
    reasons = []
    for source in (primary, fallback):
        if not isinstance(source, list):
            continue
        for reason in source:
            if isinstance(reason, str) and reason.strip() and reason.strip() not in reasons:
                reasons.append(reason.strip())
            if len(reasons) >= 3:
                break
        if len(reasons) >= 3:
            break
    if len(reasons) < 3:
        for pad in PAD_REASONS.get(lang, PAD_REASONS["fr"]):
            if pad not in reasons:
                reasons.append(pad)
            if len(reasons) >= 3:
                break
    while len(reasons) < 3:
        reasons.append(PAD_REASONS["en"][len(reasons)])
    return reasons[:3]


def _clean_label(value, default: str) -> str:
    return value.strip() if isinstance(value, str) and value.strip() else default


def combine_results(rules_result: dict, ai_result, language: str = "fr") -> dict:
    lang = resolve_language(language)
    rules_result = rules_result or {}
    signals = list(rules_result.get("signals") or [])

    rule_verdict = rules_result.get("verdict")
    if rule_verdict not in RISK_ORDER:
        rule_verdict = "SUSPICIOUS"
    if _rules_forced_scam(signals):
        rule_verdict = "SCAM"

    rules_analysis = dict(rules_result)
    rules_analysis["verdict"] = rule_verdict
    rules_analysis["signals"] = signals
    rules_reasons = compose_verdict(rules_analysis, lang)["reasons"]

    rules_type = _clean_label(rules_result.get("scam_type"), "none")

    ai_verdict = None
    if isinstance(ai_result, dict):
        candidate = ai_result.get("verdict")
        if isinstance(candidate, str) and candidate in RISK_ORDER:
            ai_verdict = candidate

    if ai_verdict is None:
        return {
            "verdict": rule_verdict,
            "risk_score": _risk_score(rules_result.get("risk_score", 0), rule_verdict),
            "scam_type": rules_type,
            "signals": signals,
            "reasons": _exactly_three(rules_reasons, [], lang, rule_verdict),
            "ai_used": False,
            "ai_provider": None,
            "ai_model": None,
        }

    ai_rank = RISK_ORDER[ai_verdict]
    rule_rank = RISK_ORDER[rule_verdict]
    final_verdict = ai_verdict if ai_rank > rule_rank else rule_verdict
    if _rules_forced_scam(signals):
        final_verdict = "SCAM"

    ai_reasons = ai_result.get("reasons")
    if ai_rank >= rule_rank:
        reasons = _exactly_three(ai_reasons, rules_reasons, lang, final_verdict)
    else:
        reasons = _exactly_three(rules_reasons, ai_reasons, lang, final_verdict)

    scam_type = rules_type
    if ai_rank > rule_rank:
        ai_type = _clean_label(ai_result.get("scam_type"), "")
        if ai_type:
            scam_type = ai_type
        elif final_verdict == "SCAM":
            scam_type = "ai_detected_scam"
        elif final_verdict == "SUSPICIOUS":
            scam_type = "ai_suspicious"

    return {
        "verdict": final_verdict,
        "risk_score": _risk_score(rules_result.get("risk_score", 0), final_verdict),
        "scam_type": scam_type,
        "signals": signals,
        "reasons": reasons,
        "ai_used": True,
        "ai_provider": _clean_label(ai_result.get("provider"), "unknown"),
        "ai_model": _clean_label(ai_result.get("model"), "unknown"),
    }
