from contextlib import closing

from ..db import get_connection, init_db
from .verdict import resolve_language

TRAINING_ANSWERS = ("SCAM", "LOOKS_SAFE")
DEFAULT_DEVICE_ID = "training-guest-device"
SCORE_PER_CORRECT = 10


EXAMPLES = [
    {
        "id": 1,
        "text": (
            "Dear customer, your bank account is blocked. Send the 6-digit code "
            "from SMS now to reactivate it."
        ),
        "answer": "SCAM",
        "scam_type": "bank_phishing",
        "explanations": {
            "en": "A real bank never asks for your SMS code. Never share it.",
            "fr": "Une vraie banque ne demande jamais votre code SMS. Ne le partagez jamais.",
            "derja": "El bank el 7a9i9i 3omrou ma yatlob el code SMS. 3omrek ma ta3tih l7ad.",
        },
    },
    {
        "id": 2,
        "text": (
            "Congratulations! You won 5,000 dinars. Click "
            "https://claim-prize.example.com and pay a small fee to receive it."
        ),
        "answer": "SCAM",
        "scam_type": "prize_scam",
        "explanations": {
            "en": "You cannot win a prize you never entered for, and real prizes never ask for a fee.",
            "fr": "On ne gagne pas un prix sans avoir joué, et un vrai prix ne demande jamais de frais.",
            "derja": "Ma tarba7ch prix enti ma charektch fih, w el prix el 7a9i9i 3omrou ma yatlob flous.",
        },
    },
    {
        "id": 3,
        "text": (
            "Your parcel is on hold. Pay 2 dinars delivery fee at "
            "https://delivery-pay.example.com to release it today."
        ),
        "answer": "SCAM",
        "scam_type": "delivery_scam",
        "explanations": {
            "en": "Unexpected delivery fees with a rush link are a common trap.",
            "fr": "Des frais de livraison inattendus avec un lien urgent sont un piège classique.",
            "derja": "Frais livraison ma taw9a3homch m3a lien musta3jel hadha fak 3adi.",
        },
    },
    {
        "id": 4,
        "text": (
            "Hi Mom, this is my new number. I lost my phone and need 300 dinars "
            "urgently. Send it to this account and do not tell Dad."
        ),
        "answer": "SCAM",
        "scam_type": "family_impersonation",
        "explanations": {
            "en": "A new number asking for money and secrecy is a classic family scam. Call the old number first.",
            "fr": "Un nouveau numéro qui demande de l'argent en secret est une arnaque classique. Appelez l'ancien numéro d'abord.",
            "derja": "Numero jdid yatlob flous w y9oulek ma t9olch l7ad hadha scam mte3 3ayla. 3ayet lel numero el 9dim 9bal.",
        },
    },
    {
        "id": 5,
        "text": (
            "Your boss needs 5 gift cards for clients today. Send the card codes "
            "by message and keep it secret from the team."
        ),
        "answer": "SCAM",
        "scam_type": "gift_card_scam",
        "explanations": {
            "en": "Gift card codes paid by message are almost always a scam, even if it looks like your boss.",
            "fr": "Les codes de cartes cadeaux envoyés par message sont presque toujours une arnaque, même si cela ressemble à votre patron.",
            "derja": "Codes mte3 cartes cadeaux bel message barcha marrat scam, hatta ken ybane patron mte3ek.",
        },
    },
    {
        "id": 6,
        "text": (
            "Tax office: you owe 120 dinars. Pay immediately at "
            "https://tax-pay.example.org or your account will be closed."
        ),
        "answer": "SCAM",
        "scam_type": "government_impersonation",
        "explanations": {
            "en": "Threats and a payment link in the same message are a scam warning sign.",
            "fr": "Des menaces et un lien de paiement dans le même message sont un signe d'arnaque.",
            "derja": "Threats w lien mte3 khlas fi nafs el message hadha signe mte3 scam.",
        },
    },
    {
        "id": 7,
        "text": (
            "Guaranteed profit! Send 100 dinars in crypto today and get double "
            "in 24 hours. Message me fast, places are limited."
        ),
        "answer": "SCAM",
        "scam_type": "investment_scam",
        "explanations": {
            "en": "Guaranteed double money in one day does not exist. This is a trap.",
            "fr": "Doubler son argent en un jour n'existe pas. C'est un piège.",
            "derja": "Falous ytda3fou fi nhar ma fammach. Hadha fak.",
        },
    },
    {
        "id": 8,
        "text": (
            "Your email account will be deleted today. Log in at "
            "https://mail-secure.example.com to keep it."
        ),
        "answer": "SCAM",
        "scam_type": "phishing_link",
        "explanations": {
            "en": "A scary deadline and a login link are trying to steal your password.",
            "fr": "Une date limite effrayante et un lien de connexion servent à voler votre mot de passe.",
            "derja": "Deadline mkhawfa w lien mte3 login yheb yisra9 mot de passe mte3ek.",
        },
    },
    {
        "id": 9,
        "text": (
            "Easy job from home: earn 50 dinars per day. Pay 20 dinars "
            "registration fee first to start."
        ),
        "answer": "SCAM",
        "scam_type": "job_scam",
        "explanations": {
            "en": "A real job never asks you to pay a fee before you start working.",
            "fr": "Un vrai travail ne demande jamais de payer des frais avant de commencer.",
            "derja": "El khedma el 7a9i9ia 3omrou ma tatlob menek tkhalles 9bal ma tebda.",
        },
    },
    {
        "id": 10,
        "text": (
            "Support team: your computer is infected. Reply YES now to install "
            "the repair tool and pay 49 dinars."
        ),
        "answer": "SCAM",
        "scam_type": "tech_support_scam",
        "explanations": {
            "en": "Unexpected computer warnings that ask for money are fake support scams.",
            "fr": "Les alertes informatiques inattendues qui demandent de l'argent sont de fausses arnaques au support.",
            "derja": "Avertissements ordinateur ma taw9a3homch w yatlbou flous hadhom fake support scams.",
        },
    },
    {
        "id": 11,
        "text": (
            "I will pay double for your item. Send me your card number and the "
            "code I send you so I can transfer the money."
        ),
        "answer": "SCAM",
        "scam_type": "marketplace_scam",
        "explanations": {
            "en": "Never share your card number or a confirmation code with a buyer.",
            "fr": "Ne partagez jamais votre numéro de carte ni un code de confirmation avec un acheteur.",
            "derja": "3omrek ma ta3ti numero mte3 carte wala code mte3 confirmation l'acheteur.",
        },
    },
    {
        "id": 12,
        "text": (
            "Hello, we met online. I sent you a gift but customs needs 200 dinars "
            "from you first. Send it now and keep it between us."
        ),
        "answer": "SCAM",
        "scam_type": "romance_scam",
        "explanations": {
            "en": "A gift that needs your money first plus secrecy is a scam.",
            "fr": "Un cadeau qui demande d'abord votre argent, avec du secret, est une arnaque.",
            "derja": "Cadeau yatlob flous menek 9bal m3a sirri a7dhra hadha scam.",
        },
    },
    {
        "id": 13,
        "text": (
            "Hello, this is your dental clinic. Your appointment is tomorrow at "
            "10:00. Reply 1 to confirm or 2 to reschedule."
        ),
        "answer": "LOOKS_SAFE",
        "scam_type": "none",
        "explanations": {
            "en": "This is a normal appointment reminder. It asks for no money, code, or link.",
            "fr": "C'est un rappel de rendez-vous normal. Il ne demande ni argent, ni code, ni lien.",
            "derja": "Hadha rappel rendez-vous 3adi. Ma yatlobch flous, code, wala lien.",
        },
    },
    {
        "id": 14,
        "text": (
            "Your order #4821 has been delivered to the front desk. Thank you "
            "for shopping with us."
        ),
        "answer": "LOOKS_SAFE",
        "scam_type": "none",
        "explanations": {
            "en": "A simple delivery confirmation with no payment or link is normal.",
            "fr": "Une simple confirmation de livraison sans paiement ni lien est normale.",
            "derja": "Confirmation livraison 3adia bla khlas wala lien, kol chay mrigel.",
        },
    },
    {
        "id": 15,
        "text": (
            "Your monthly statement is ready in your banking app. We never ask "
            "for your code by message."
        ),
        "answer": "LOOKS_SAFE",
        "scam_type": "none",
        "explanations": {
            "en": "It points to the official app, asks for nothing, and warns you about codes.",
            "fr": "Il renvoie vers l'application officielle, ne demande rien et vous prévient sur les codes.",
            "derja": "Yhedik lel app officielle, ma yatlobch chay, w y7adherek men el codes.",
        },
    },
    {
        "id": 16,
        "text": (
            "Good morning, we are visiting on Sunday for lunch. Let me know if "
            "you need anything from the market."
        ),
        "answer": "LOOKS_SAFE",
        "scam_type": "none",
        "explanations": {
            "en": "A normal family message. No money, code, or urgent link is requested.",
            "fr": "Un message familial normal. Aucun argent, code ou lien urgent n'est demandé.",
            "derja": "Message 3ayla 3adi. Ma fammach taleb flous, code, wala lien musta3jel.",
        },
    },
    {
        "id": 17,
        "text": (
            "Friendly reminder: your electricity bill is due on the 20th. You "
            "can pay at your usual office or official app."
        ),
        "answer": "LOOKS_SAFE",
        "scam_type": "none",
        "explanations": {
            "en": "A calm bill reminder with usual payment channels is normal.",
            "fr": "Un rappel de facture calme avec les canaux de paiement habituels est normal.",
            "derja": "Rappel facture hédi m3a les canaux de paiement el 3adiin, hadha 3adi.",
        },
    },
    {
        "id": 18,
        "text": (
            "Your library book is ready to pick up. We are open from 9:00 to "
            "17:00, Monday to Saturday."
        ),
        "answer": "LOOKS_SAFE",
        "scam_type": "none",
        "explanations": {
            "en": "A plain pickup notice with opening hours has no scam signs.",
            "fr": "Un simple avis de retrait avec les horaires n'a aucun signe d'arnaque.",
            "derja": "Avis 3adi mte3 retrait m3a horaires, ma fih hatta signe mte3 scam.",
        },
    },
    {
        "id": 19,
        "text": (
            "Dear parents, the school is closed on Monday for a holiday. "
            "Classes resume on Tuesday."
        ),
        "answer": "LOOKS_SAFE",
        "scam_type": "none",
        "explanations": {
            "en": "A normal school announcement asking for nothing.",
            "fr": "Une annonce scolaire normale qui ne demande rien.",
            "derja": "Annonce 3adia mte3 el school ma tatlobch chay.",
        },
    },
    {
        "id": 20,
        "text": (
            "Your prescription is ready at the pharmacy. Bring your ID when "
            "you come to pick it up."
        ),
        "answer": "LOOKS_SAFE",
        "scam_type": "none",
        "explanations": {
            "en": "A normal pharmacy pickup message with no payment link or code.",
            "fr": "Un message normal de pharmacie sans lien de paiement ni code.",
            "derja": "Message 3adi mte3 pharmacie bla lien mte3 khlas wala code.",
        },
    },
    {
        "id": 21,
        "text": (
            "Weather service: heavy rain is expected tonight. Stay safe and "
            "avoid unnecessary travel."
        ),
        "answer": "LOOKS_SAFE",
        "scam_type": "none",
        "explanations": {
            "en": "A public weather warning with no money, code, or link.",
            "fr": "Une alerte météo publique sans argent, code ni lien.",
            "derja": "Alerte météo 3adia bla flous, code, wala lien.",
        },
    },
    {
        "id": 22,
        "text": (
            "Thank you for your donation. Your receipt is saved in your "
            "account under the donations section."
        ),
        "answer": "LOOKS_SAFE",
        "scam_type": "none",
        "explanations": {
            "en": "A simple receipt notice. Nothing is requested from you.",
            "fr": "Un simple avis de reçu. Rien ne vous est demandé.",
            "derja": "Avis 3adi mte3 reçu. Ma tatlobch menek chay.",
        },
    },
    {
        "id": 23,
        "text": (
            "Hi, are we still meeting for coffee at 5 pm? Text me when you arrive."
        ),
        "answer": "LOOKS_SAFE",
        "scam_type": "none",
        "explanations": {
            "en": "A friendly plan with a friend. No money, code, or link.",
            "fr": "Un plan sympa avec un ami. Ni argent, ni code, ni lien.",
            "derja": "Plan 3adi m3a sa7bek. La flous, la code, wala lien.",
        },
    },
    {
        "id": 24,
        "text": (
            "Welcome to our new website at https://www.example.com. You can "
            "find our opening hours there."
        ),
        "answer": "LOOKS_SAFE",
        "scam_type": "none",
        "explanations": {
            "en": "This is a simple information message with a plain example link, no pressure or payment.",
            "fr": "C'est un simple message d'information avec un lien d'exemple, sans pression ni paiement.",
            "derja": "Message 3adi m3a lien exemple, bla pression wala khlas.",
        },
    },
]

EXAMPLES_BY_ID = {example["id"]: example for example in EXAMPLES}
_last_example_by_device = {}


def _normalize_device_id(device_id) -> str:
    if device_id is None:
        return DEFAULT_DEVICE_ID
    if not isinstance(device_id, str):
        raise ValueError("device_id must be a string")
    cleaned = device_id.strip()
    if not cleaned:
        return DEFAULT_DEVICE_ID
    if len(cleaned) > 64:
        raise ValueError("device_id is too long")
    return cleaned


def reset_training_state(device_id=None) -> None:
    if device_id is None:
        _last_example_by_device.clear()
    else:
        _last_example_by_device.pop(device_id, None)


def _normalize_answer(answer):
    if not isinstance(answer, str):
        return None
    cleaned = answer.strip().upper().replace(" ", "_")
    if cleaned in TRAINING_ANSWERS:
        return cleaned
    return None


def _get_or_create_user(connection, device_id: str) -> int:
    row = connection.execute(
        "SELECT id FROM users WHERE device_id = ?", (device_id,)
    ).fetchone()
    if row:
        return row["id"]
    cursor = connection.execute(
        "INSERT INTO users (name, language, device_id) VALUES (?, ?, ?)",
        ("ScamShield Learner", "en", device_id),
    )
    return cursor.lastrowid


def get_next_example(device_id=None) -> dict:
    key = _normalize_device_id(device_id)
    last_id = _last_example_by_device.get(key)
    if last_id in EXAMPLES_BY_ID:
        index = next(
            i for i, example in enumerate(EXAMPLES) if example["id"] == last_id
        )
        next_index = (index + 1) % len(EXAMPLES)
    else:
        next_index = 0
    example = EXAMPLES[next_index]
    _last_example_by_device[key] = example["id"]
    return {
        "example_id": example["id"],
        "text": example["text"],
        "total_examples": len(EXAMPLES),
    }


def _progress_from_row(row) -> dict:
    total = int(row["total"]) if row else 0
    correct = int(row["correct"]) if row else 0
    streak = int(row["streak"]) if row else 0
    return {
        "total_answered": total,
        "correct_count": correct,
        "score": correct * SCORE_PER_CORRECT,
        "streak": streak,
    }


def _get_progress_row(connection, user_id):
    return connection.execute(
        "SELECT streak, correct, total FROM training_progress WHERE user_id = ?",
        (user_id,),
    ).fetchone()


def get_progress(device_id=None, db_path=None) -> dict:
    key = _normalize_device_id(device_id)
    init_db(db_path)
    with closing(get_connection(db_path)) as connection:
        row = connection.execute(
            "SELECT id FROM users WHERE device_id = ?", (key,)
        ).fetchone()
        if row is None:
            return _progress_from_row(None)
        progress_row = _get_progress_row(connection, row["id"])
    return _progress_from_row(progress_row)


def answer_question(
    example_id, answer, device_id=None, language="en", db_path=None
) -> dict:
    example = EXAMPLES_BY_ID.get(example_id)
    if example is None:
        raise LookupError("training example not found")
    normalized_answer = _normalize_answer(answer)
    if normalized_answer is None:
        raise ValueError("answer must be SCAM or LOOKS_SAFE")

    key = _normalize_device_id(device_id)
    lang = resolve_language(language or "en")
    is_correct = normalized_answer == example["answer"]

    init_db(db_path)
    with closing(get_connection(db_path)) as connection:
        user_id = _get_or_create_user(connection, key)
        progress_row = _get_progress_row(connection, user_id)
        if progress_row is None:
            total = 0
            correct = 0
            streak = 0
        else:
            total = int(progress_row["total"])
            correct = int(progress_row["correct"])
            streak = int(progress_row["streak"])
        total += 1
        if is_correct:
            correct += 1
            streak += 1
        else:
            streak = 0
        connection.execute(
            """
            INSERT INTO training_progress (user_id, streak, correct, total, last_played)
            VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(user_id) DO UPDATE SET
                streak = excluded.streak,
                correct = excluded.correct,
                total = excluded.total,
                last_played = CURRENT_TIMESTAMP
            """,
            (user_id, streak, correct, total),
        )
        connection.commit()

    explanations = dict(example["explanations"])
    return {
        "correct": is_correct,
        "correct_answer": example["answer"],
        "your_answer": normalized_answer,
        "explanation": explanations[lang],
        "explanations": explanations,
        "scam_type": example["scam_type"],
        "score": correct * SCORE_PER_CORRECT,
        "total_answered": total,
        "correct_count": correct,
        "streak": streak,
    }
