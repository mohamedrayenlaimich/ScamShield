from contextlib import closing

from ..db import get_connection, init_db
from .verdict import resolve_language

SCAM_TYPES = (
    "bank_phishing",
    "delivery_scam",
    "prize_scam",
    "family_impersonation",
    "gift_card_scam",
    "government_impersonation",
    "investment_scam",
    "job_scam",
    "tech_support_scam",
    "marketplace_scam",
    "other",
)

SEED_ALERTS = (
    "bank_phishing",
    "delivery_scam",
    "prize_scam",
    "family_impersonation",
    "gift_card_scam",
)

WARNING_TEXTS = {
    "bank_phishing": {
        "en": "Fake bank messages ask for your SMS code or send a login link. Never share codes.",
        "fr": "De faux messages bancaires demandent votre code SMS ou envoient un lien. Ne partagez jamais vos codes.",
        "derja": "Messages fake mte3 bank yatlbou code SMS wala lien. 3omrek ma ta3ti el codes.",
    },
    "delivery_scam": {
        "en": "Fake parcel messages ask for a small delivery fee through a link. Do not pay it.",
        "fr": "De faux messages de colis demandent de petits frais de livraison par un lien. Ne payez pas.",
        "derja": "Messages fake mte3 colis yatlbou frais livraison sghir bel lien. Ma tkhallesch.",
    },
    "prize_scam": {
        "en": "Fake prize messages say you won and ask for a fee or your details. Ignore them.",
        "fr": "De faux messages de prix disent que vous avez gagné et demandent des frais. Ignorez-les.",
        "derja": "Messages fake y9oulou rbeht prix w yatlbou flous. Ignorihom.",
    },
    "family_impersonation": {
        "en": "Scammers pretend to be family with a new number and ask for urgent money. Call the old number first.",
        "fr": "Des arnaqueurs se font passer pour un proche avec un nouveau numéro et demandent de l'argent urgent. Appelez l'ancien numéro d'abord.",
        "derja": "Scammers y3amlou rou7hom 3ayla b numero jdid w yatlbou flous musta3jel. 3ayet lel numero el 9dim 9bal.",
    },
    "gift_card_scam": {
        "en": "Fake boss or friend messages ask for gift card codes by message. Never send card codes.",
        "fr": "De faux messages de patron ou d'ami demandent des codes de cartes cadeaux. N'envoyez jamais de codes.",
        "derja": "Messages fake mte3 patron wala sa7eb yatlbou codes mte3 cartes cadeaux. 3omrek ma tsifet codes.",
    },
    "government_impersonation": {
        "en": "Fake government messages use threats and payment links. Check only at official offices.",
        "fr": "De faux messages officiels utilisent des menaces et des liens de paiement. Vérifiez seulement aux guichets officiels.",
        "derja": "Messages fake mte3 dawla yesta3mlou threats w liens mte3 khlas. Verifi bark fi bureaux officiels.",
    },
    "investment_scam": {
        "en": "Fake investment messages promise guaranteed fast profit. Real investments never guarantee profit.",
        "fr": "De faux messages d'investissement promettent un gain rapide garanti. Un vrai investissement ne garantit jamais le gain.",
        "derja": "Messages fake mte3 investissement y9oulou profit garanti fi sari3. El investissement el 7a9i9i ma yadhmench profit.",
    },
    "job_scam": {
        "en": "Fake job messages ask for a registration fee before work. Real jobs never ask you to pay first.",
        "fr": "De fausses offres d'emploi demandent des frais d'inscription avant de travailler. Un vrai travail ne demande jamais de payer.",
        "derja": "Offres fake mte3 khedma yatlbou frais inscription 9bal el khedma. El khedma el 7a9i9ia 3omrou ma tatlob khlas.",
    },
    "tech_support_scam": {
        "en": "Fake computer warnings ask for money or remote access. Real companies do not do this by message.",
        "fr": "De fausses alertes informatiques demandent de l'argent ou un accès à distance. Les vraies entreprises ne font pas ça par message.",
        "derja": "Avertissements fake mte3 ordinateur yatlbou flous wala accès à distance. Les vraies entreprises ma ya3mlouch hadha bel message.",
    },
    "marketplace_scam": {
        "en": "Fake buyers ask for your card number or confirmation code. Never share them.",
        "fr": "De faux acheteurs demandent votre numéro de carte ou un code de confirmation. Ne les partagez jamais.",
        "derja": "Acheteurs fake yatlbou numero mte3 carte wala code confirmation. 3omrek ma ta3tihom.",
    },
    "other": {
        "en": "Be careful with unexpected messages that ask for money, codes, or fast action.",
        "fr": "Méfiez-vous des messages inattendus qui demandent de l'argent, des codes ou d'agir vite.",
        "derja": "Koun 7adher men messages ma taw9a3homch yatlbou flous, codes, wala a3mel fissa.",
    },
}

DEFAULT_WARNING = WARNING_TEXTS["other"]


def warning_for(scam_type: str) -> dict:
    return dict(WARNING_TEXTS.get(scam_type, DEFAULT_WARNING))


def _seed_examples(connection) -> None:
    count = connection.execute(
        "SELECT COUNT(*) AS count FROM scam_patterns WHERE is_example = 1"
    ).fetchone()["count"]
    if count:
        return
    for scam_type in SEED_ALERTS:
        connection.execute(
            """
            INSERT INTO scam_patterns (type, language, is_example)
            VALUES (?, ?, 1)
            """,
            (scam_type, "en"),
        )


def init_community(db_path=None) -> None:
    init_db(db_path)
    with closing(get_connection(db_path)) as connection:
        _seed_examples(connection)
        connection.commit()


def list_alerts(limit: int = 50, db_path=None) -> dict:
    init_community(db_path)
    try:
        safe_limit = max(1, min(int(limit), 100))
    except (TypeError, ValueError):
        safe_limit = 50
    with closing(get_connection(db_path)) as connection:
        rows = connection.execute(
            """
            SELECT id, type, first_seen, is_example
            FROM scam_patterns
            ORDER BY datetime(first_seen) DESC, id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()
    alerts = [
        {
            "id": row["id"],
            "scam_type": row["type"],
            "warning": warning_for(row["type"]),
            "date": row["first_seen"],
            "is_example": bool(row["is_example"]),
        }
        for row in rows
    ]
    return {"alerts": alerts}


def report_scam(scam_type, language=None, db_path=None) -> dict:
    if not isinstance(scam_type, str):
        raise ValueError("scam_type must be a known scam type")
    cleaned = scam_type.strip().lower()
    if cleaned not in SCAM_TYPES:
        raise ValueError("scam_type must be a known scam type")

    if language is None or (isinstance(language, str) and not language.strip()):
        lang = "en"
    elif isinstance(language, str) and language.strip().lower() in {
        "en",
        "english",
        "fr",
        "french",
        "francais",
        "derja",
        "tunisian",
        "tn",
        "ar",
    }:
        lang = resolve_language(language)
    else:
        raise ValueError("language must be en, fr, or derja")

    init_community(db_path)
    with closing(get_connection(db_path)) as connection:
        cursor = connection.execute(
            """
            INSERT INTO scam_patterns (type, language, is_example)
            VALUES (?, ?, 0)
            """,
            (cleaned, lang),
        )
        connection.commit()
        row = connection.execute(
            "SELECT first_seen FROM scam_patterns WHERE id = ?",
            (cursor.lastrowid,),
        ).fetchone()

    return {
        "ok": True,
        "scam_type": cleaned,
        "language": lang,
        "date": row["first_seen"],
    }
