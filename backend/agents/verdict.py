SIGNAL_PRIORITY = (
    "code_request",
    "qr_money_request",
    "investment_scam",
    "job_task_scam",
    "payment_request",
    "gift_card_crypto",
    "impersonation_bank",
    "impersonation_delivery",
    "impersonation_government",
    "family_emergency",
    "secrecy",
    "threat",
    "prize",
    "suspicious_link",
    "urgency",
)

LANGUAGE_ALIASES = {
    "en": "en",
    "english": "en",
    "fr": "fr",
    "french": "fr",
    "francais": "fr",
    "derja": "derja",
    "tunisian": "derja",
    "tn": "derja",
    "ar": "derja",
}

HEADLINES = {
    "SCAM": {
        "en": "SCAM! Do not pay and do not share codes.",
        "fr": "ARNAQUE ! Ne payez pas et ne partagez aucun code.",
        "derja": "SCAM! Ma tkhalles chay w ma ta3ti hatta code.",
    },
    "SUSPICIOUS": {
        "en": "BE CAREFUL — this looks suspicious.",
        "fr": "ATTENTION — ce message est suspect.",
        "derja": "RAD BALAK — el message hadha ychabbah fel scam.",
    },
    "LOOKS_SAFE": {
        "en": "LOOKS SAFE — but stay careful.",
        "fr": "SEMBLE SÛR — mais restez prudent.",
        "derja": "YBAN SALIM — ama 3ad koun 7adher.",
    },
}

WARNINGS = {
    "SCAM": {
        "en": "Do not pay, do not share codes or personal information, and do not click any links.",
        "fr": "Ne payez pas, ne partagez aucun code ni information personnelle, et ne cliquez sur aucun lien.",
        "derja": "Ma tkhalles, ma ta3ti hatta code wala ma3louma khousousiya, w ma t7allch hatta lien.",
    },
    "SUSPICIOUS": {
        "en": "Be careful: do not pay, do not share codes or personal information, and do not click links until you check with someone you trust.",
        "fr": "Attention : ne payez pas, ne partagez aucun code ni information personnelle, et ne cliquez sur aucun lien avant de vérifier avec une personne de confiance.",
        "derja": "Rad balak: ma tkhalles, ma ta3ti hatta code wala ma3louma khousousiya, w ma t7allch liens 9bal ma tverifi m3a 7ad tsi9 bih.",
    },
    "LOOKS_SAFE": {
        "en": "No scam signs found. Still never share codes.",
        "fr": "Aucun signe d'arnaque. Ne partagez quand même jamais vos codes.",
        "derja": "Ma famma hatta 3alama mte3 scam. Ama 3omrek ma ta3ti el codes.",
    },
}

SAFE_REASONS = {
    "en": [
        "No scam signs found in this message.",
        "Nobody is asking for money, codes, passwords, or fast action.",
        "Still be careful: never share codes with anyone.",
    ],
    "fr": [
        "Aucun signe d'arnaque dans ce message.",
        "Personne ne demande d'argent, de code, de mot de passe ni d'agir vite.",
        "Restez prudent quand même : ne partagez jamais vos codes.",
    ],
    "derja": [
        "Ma famma hatta 3alama mte3 scam fi el message hadha.",
        "7ad ma yatlob flous, code, kelmet es-serr wala 7aja mosta3jla.",
        "3ad koun 7adher: 3omrek ma ta3ti el codes l7ad.",
    ],
}

SIGNAL_REASONS = {
    "en": {
        "code_request": "Someone is asking for a code or password. Real banks never ask for this.",
        "qr_money_request": "The message asks you to scan a QR code and send money. That is a strong scam sign.",
        "investment_scam": "The message promises fast guaranteed profit. Real investments never guarantee profit.",
        "job_task_scam": "The message offers easy money for tasks or a job but asks you to pay first. Real jobs never ask you to pay first.",
        "payment_request": "Someone is asking you to pay or send money.",
        "gift_card_crypto": "Someone wants payment by gift card or crypto. Scammers love this.",
        "impersonation_bank": "Someone pretends to be your bank or a security team.",
        "impersonation_delivery": "Someone says a parcel or delivery has a problem.",
        "impersonation_government": "Someone pretends to be the government, police, or tax office.",
        "family_emergency": "Someone pretends to be family in trouble or with a new number.",
        "secrecy": "Someone asks you to keep it secret or hide it from family.",
        "threat": "Someone threatens you or says your account will be closed.",
        "prize": "Someone says you won a prize. This is often a trap.",
        "suspicious_link": "The message has a link that looks dangerous. Do not open it.",
        "urgency": "Someone pushes you to act fast. That is a warning sign.",
    },
    "fr": {
        "code_request": "Quelqu'un demande un code ou un mot de passe. Une vraie banque ne demande jamais ça.",
        "qr_money_request": "Le message vous demande de scanner un code QR et d'envoyer de l'argent. C'est un signe d'arnaque fort.",
        "investment_scam": "Le message promet un gain rapide garanti. Un vrai investissement ne garantit jamais le gain.",
        "job_task_scam": "Le message propose de l'argent facile pour des tâches ou un emploi mais demande de payer d'abord. Un vrai travail ne demande jamais de payer d'abord.",
        "payment_request": "Quelqu'un vous demande de payer ou d'envoyer de l'argent.",
        "gift_card_crypto": "Quelqu'un veut un paiement par carte cadeau ou crypto. Les arnaqueurs adorent ça.",
        "impersonation_bank": "Quelqu'un se fait passer pour votre banque ou pour la sécurité.",
        "impersonation_delivery": "Quelqu'un dit qu'il y a un problème avec un colis ou une livraison.",
        "impersonation_government": "Quelqu'un se fait passer pour l'État, la police ou les impôts.",
        "family_emergency": "Quelqu'un se fait passer pour un proche en difficulté ou avec un nouveau numéro.",
        "secrecy": "Quelqu'un vous demande de garder le secret ou de cacher le message à votre famille.",
        "threat": "Quelqu'un vous menace ou dit que votre compte va être fermé.",
        "prize": "Quelqu'un dit que vous avez gagné un prix. C'est souvent un piège.",
        "suspicious_link": "Le message contient un lien qui semble dangereux. Ne l'ouvrez pas.",
        "urgency": "Quelqu'un vous presse d'agir vite. C'est un signe d'alerte.",
    },
    "derja": {
        "code_request": "7ad yatlob menek code wala kelmet es-serr. El bank el 7a9i9i 3omrou ma yatlob hadha.",
        "qr_money_request": "El message yatlob menek tscan code QR w tsifet flous. Hadha 3alama 9wiya mte3 scam.",
        "investment_scam": "El message y9oul profit fissa w madhmoun. El istithmar el 7a9i9i 3omrou ma yadhmen profit.",
        "job_task_scam": "El message y9oul flous sAhla b mham wala khedma ama yatlob menek tkhalles 9bal. El khedma el 7a9i9ia 3omrou ma tatlob khlas 9bal.",
        "payment_request": "7ad yatlob menek tkhalles wala tsifet flous.",
        "gift_card_crypto": "7ad yheb khlas b'kart hadiya wala crypto. El scammers y7ebbou hadha.",
        "impersonation_bank": "7ad y3amel rou7ou bank mte3ek wala faric el aman.",
        "impersonation_delivery": "7ad y9oul famma mochkla fi wasl wala tawsila.",
        "impersonation_government": "7ad y3amel rou7ou el dawla wala el bolis wala el dariba.",
        "family_emergency": "7ad y3amel rou7ou men 3ayltik fi mochkla wala 3andou numero jdid.",
        "secrecy": "7ad yatlob menek tkhabbi el 7aja wala ma t9olhach lel 3ayla.",
        "threat": "7ad yhaddedek wala y9oul el 7sab mte3ek bech yetsakker.",
        "prize": "7ad y9oul rbeht jawayez. Hadha barcha marrat fakh.",
        "suspicious_link": "El message fih lien ychabbah khatar. Ma t7allouch.",
        "urgency": "7ad y9oullek a3mel 7aja fissa. Hadha 3alama mte3 khatar.",
    },
}

FILLER_REASONS = {
    "SCAM": {
        "en": [
            "Even if it looks real, do not pay and do not share codes.",
            "Stop and check with a family member before you do anything.",
        ],
        "fr": [
            "Même si ça semble vrai, ne payez pas et ne partagez aucun code.",
            "Arrêtez-vous et demandez à un proche avant de faire quoi que ce soit.",
        ],
        "derja": [
            "Hatta ken ybane 7a9i9i, ma tkhallesch w ma ta3ti hatta code.",
            "Wa9ef w se2el 7ad men 3ayltik 9bal ma ta3mel ay 7aja.",
        ],
    },
    "SUSPICIOUS": {
        "en": [
            "If you are not sure, do not reply, do not pay, and do not click.",
            "Show this message to a family member you trust.",
        ],
        "fr": [
            "En cas de doute, ne répondez pas, ne payez pas et ne cliquez pas.",
            "Montrez ce message à un proche de confiance.",
        ],
        "derja": [
            "Ken mouch mout2akked, ma tjawebch, ma tkhallesch, w ma t7allch lien.",
            "Warri el message hadha l7ad men 3ayltik tsi9 bih.",
        ],
    },
}

NEXT_STEPS = {
    "SCAM": {
        "en": [
            "Do not click any link and do not call any number in this message.",
            "Do not pay any money and do not share any code, password or card number.",
            "Call your real bank or a family member on a number you already know.",
            "Block the sender and tell a trusted family member right away.",
        ],
        "fr": [
            "Ne cliquez sur aucun lien et n'appelez aucun numéro de ce message.",
            "Ne payez aucun argent et ne partagez aucun code, mot de passe ou numéro de carte.",
            "Appelez votre vraie banque ou un proche sur un numéro que vous connaissez déjà.",
            "Bloquez l'expéditeur et prévenez tout de suite un proche de confiance.",
        ],
        "derja": [
            "Ma t7allch hatta lien w ma ta3yetch l7ad men el numero elli fi el message.",
            "Ma tkhalles hatta flous w ma ta3ti hatta code, kelmet es-serr wala numero mte3 el kart.",
            "3ayet lel bank el 7a9i9i wala l7ad men 3ayltik men numero enti ta3rfou deja.",
            "Bloqui el sender w 9oll 7ad men 3ayltik tsi9 bik tawa.",
        ],
    },
    "SUSPICIOUS": {
        "en": [
            "Do not click any link and do not pay any money yet.",
            "Do not share any code, password or card number.",
            "Call your real bank or a family member on a number you already know and ask them to check.",
            "If you cannot check, delete the message and do not reply.",
        ],
        "fr": [
            "Ne cliquez sur aucun lien et ne payez pas d'argent pour le moment.",
            "Ne partagez aucun code, mot de passe ou numéro de carte.",
            "Appelez votre vraie banque ou un proche sur un numéro que vous connaissez déjà pour vérifier.",
            "Si vous ne pouvez pas vérifier, supprimez le message sans répondre.",
        ],
        "derja": [
            "Ma t7allch hatta lien w ma tkhallesch hatta flous tawa.",
            "Ma ta3ti hatta code, kelmet es-serr wala numero mte3 el kart.",
            "3ayet lel bank el 7a9i9i wala l7ad men 3ayltik men numero enti ta3rfou deja bech tverifi.",
            "Ken ma tnajemch tverifi, amsa7 el message w ma tjawebch.",
        ],
    },
    "LOOKS_SAFE": {
        "en": [
            "You can relax, but always be careful with money and codes.",
            "Never share codes, passwords or card numbers with anyone.",
            "If something feels wrong, call your real bank or a family member on a number you already know.",
        ],
        "fr": [
            "Vous pouvez être tranquille, mais restez toujours prudent avec l'argent et les codes.",
            "Ne partagez jamais vos codes, mots de passe ou numéros de carte.",
            "Si quelque chose vous semble bizarre, appelez votre vraie banque ou un proche sur un numéro que vous connaissez déjà.",
        ],
        "derja": [
            "Tnajem terta7, ama 3ad koun 7adher m3a el flous w el codes.",
            "3omrek ma ta3ti code, kelmet es-serr wala numero mte3 el kart l7ad.",
            "Ken 7asset 7aja mch 3adiya, 3ayet lel bank el 7a9i9i wala l7ad men 3ayltik men numero enti ta3rfou deja.",
        ],
    },
}


def resolve_language(language) -> str:
    if not language:
        return "fr"
    return LANGUAGE_ALIASES.get(str(language).strip().lower(), "fr")


def compose_verdict(analysis: dict, language: str = "fr") -> dict:
    lang = resolve_language(language)
    verdict = analysis.get("verdict", "SUSPICIOUS")
    if verdict not in HEADLINES:
        verdict = "SUSPICIOUS"
    signals = analysis.get("signals", [])

    headline = HEADLINES[verdict][lang]
    warning = WARNINGS[verdict][lang]

    if verdict == "LOOKS_SAFE":
        reasons = list(SAFE_REASONS[lang])
    else:
        ordered = [s for s in SIGNAL_PRIORITY if s in signals]
        reasons = [SIGNAL_REASONS[lang][s] for s in ordered[:3] if s in SIGNAL_REASONS[lang]]
        for filler in FILLER_REASONS.get(verdict, FILLER_REASONS["SUSPICIOUS"])[lang]:
            if len(reasons) >= 3:
                break
            reasons.append(filler)
        reasons = reasons[:3]

    next_steps = list(NEXT_STEPS[verdict][lang])

    return {
        "headline": headline,
        "reasons": reasons,
        "next_steps": next_steps,
        "warning": warning,
    }
