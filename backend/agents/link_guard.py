import re
from urllib.parse import urlsplit

from . import reputation
from .verdict import resolve_language

MAX_URL_LENGTH = 2000
SCAM_THRESHOLD = 70
SUSPICIOUS_THRESHOLD = 35

SIGNAL_ORDER = (
    "invalid_link",
    "blocklist_d17",
    "tunisian_brand_lookalike",
    "reputation_safe_browsing",
    "reputation_urlhaus",
    "reputation_openphish",
    "reputation_known_scam",
    "new_domain",
    "ip_address_host",
    "at_sign_trick",
    "punycode",
    "url_shortener",
    "suspicious_tld",
    "brand_typo",
    "brand_lookalike",
    "brand_in_subdomain",
    "lure_in_subdomain",
    "many_hyphens_or_numbers",
    "very_long_domain",
    "many_subdomains",
    "http_not_https",
    "login_words_in_path",
    "encoded_characters",
)

# Points per signal (capped at 100).
# invalid_link 35, blocklist_d17 100, tunisian_brand_lookalike 100,
# reputation_* 100, new_domain 35, ip_address_host 50, at_sign_trick 40,
# punycode 40, url_shortener 45, suspicious_tld 40, brand_typo 75,
# brand_lookalike 40, brand_in_subdomain 45, lure_in_subdomain 75,
# many_hyphens_or_numbers 25, very_long_domain 20, many_subdomains 25,
# http_not_https 25, login_words_in_path 35, encoded_characters 20.
SIGNAL_WEIGHTS = {
    "invalid_link": 35,
    "blocklist_d17": 100,
    "tunisian_brand_lookalike": 100,
    "reputation_safe_browsing": 100,
    "reputation_urlhaus": 100,
    "reputation_openphish": 100,
    "reputation_known_scam": 100,
    "new_domain": 35,
    "ip_address_host": 50,
    "at_sign_trick": 40,
    "punycode": 40,
    "url_shortener": 45,
    "suspicious_tld": 40,
    "brand_typo": 75,
    "brand_lookalike": 40,
    "brand_in_subdomain": 45,
    "lure_in_subdomain": 75,
    "many_hyphens_or_numbers": 25,
    "very_long_domain": 20,
    "many_subdomains": 25,
    "http_not_https": 25,
    "login_words_in_path": 35,
    "encoded_characters": 20,
}

SHORTENER_DOMAINS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "is.gd",
        "ow.ly",
        "buff.ly",
        "rebrand.ly",
        "tiny.cc",
        "lnkd.in",
        "s.id",
        "bl.ink",
        "t.ly",
        "v.gd",
        "adf.ly",
        "bit.do",
        "cli.gs",
    }
)

SUSPICIOUS_TLDS = frozenset(
    {
        "xyz",
        "top",
        "click",
        "live",
        "online",
        "site",
        "fun",
        "icu",
        "buzz",
        "link",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "zip",
        "mov",
        "rest",
        "cam",
        "work",
        "loan",
        "win",
        "vip",
        "club",
        "bcf",
    }
)

# Known brand name -> its real domain (None means no single real domain).
BRAND_DOMAINS = {
    "paypal": "paypal.com",
    "amazon": "amazon.com",
    "apple": "apple.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "whatsapp": "whatsapp.com",
    "netflix": "netflix.com",
    "bankofamerica": "bankofamerica.com",
    "chase": "chase.com",
    "citibank": "citibank.com",
    "wellsfargo": "wellsfargo.com",
    "barclays": "barclays.com",
    "hsbc": "hsbc.com",
    "societegenerale": "societegenerale.com",
    "bnpparibas": "bnpparibas.com",
    "banque": None,
    "poste": "poste.tn",
    "dhl": "dhl.com",
    "fedex": "fedex.com",
}

LURE_SUBDOMAIN_WORDS = frozenset({"secure", "login", "verify"})

CONFIRMED_SCAM_DOMAINS = frozenset(
    {
        "walletedinar.com",
        "walletedinar.org",
        "walletedinar.net",
        "walletedinar.com.tn",
    }
)

TN_LURE_WORDS = frozenset(
    {"login", "verify", "secure", "wallet", "pay", "compte", "activation"}
)
AGE_LURE_WORDS = TN_LURE_WORDS | frozenset(
    {"claim", "free", "winner", "update", "confirm", "password"}
)

TN_BRANDS = (
    {
        "name": "d17",
        "keywords": ("d17",),
        "phrases": (),
        "official": ("d17.tn",),
        "short": False,
    },
    {
        "name": "edinar",
        "keywords": ("edinar",),
        "phrases": (("e", "dinar"),),
        "official": ("edinar.tn", "edinar.com.tn"),
        "short": False,
    },
    {
        "name": "poste tunisienne",
        "keywords": ("poste",),
        "phrases": (("poste", "tunisienne"),),
        "official": ("poste.tn",),
        "short": False,
    },
    {
        "name": "biat",
        "keywords": ("biat",),
        "phrases": (),
        "official": ("biat.com.tn", "biat.tn"),
        "short": False,
    },
    {
        "name": "attijari",
        "keywords": ("attijari",),
        "phrases": (),
        "official": ("attijaribank.com.tn", "attijaribank.tn", "attijari.tn"),
        "short": False,
    },
    {
        "name": "bna",
        "keywords": ("bna",),
        "phrases": (),
        "official": ("bna.com.tn", "bna.tn"),
        "short": True,
    },
    {
        "name": "stb",
        "keywords": ("stb",),
        "phrases": (),
        "official": ("stb.com.tn", "stb.tn"),
        "short": True,
    },
    {
        "name": "bh",
        "keywords": ("bh",),
        "phrases": (),
        "official": ("bh.com.tn", "bh.tn"),
        "short": True,
    },
    {
        "name": "amen bank",
        "keywords": ("amenbank",),
        "phrases": (("amen", "bank"),),
        "official": ("amenbank.com.tn", "amenbank.tn"),
        "short": False,
    },
    {
        "name": "ooredoo",
        "keywords": ("ooredoo",),
        "phrases": (),
        "official": ("ooredoo.tn", "ooredoo.com.tn", "ooredoo.com"),
        "short": False,
    },
    {
        "name": "orange",
        "keywords": ("orange",),
        "phrases": (),
        "official": ("orange.tn", "orange.com", "orange.fr"),
        "short": False,
    },
    {
        "name": "tunisie telecom",
        "keywords": ("tunisietelecom",),
        "phrases": (("tunisie", "telecom"),),
        "official": ("tunisietelecom.tn", "tt.com.tn"),
        "short": False,
    },
    {
        "name": "tt",
        "keywords": ("tt",),
        "phrases": (),
        "official": ("tunisietelecom.tn", "tt.com.tn"),
        "short": True,
    },
    {
        "name": "steg",
        "keywords": ("steg",),
        "phrases": (),
        "official": ("steg.com.tn", "steg.tn"),
        "short": False,
    },
    {
        "name": "sonede",
        "keywords": ("sonede",),
        "phrases": (),
        "official": ("sonede.com.tn", "sonede.tn"),
        "short": False,
    },
    {
        "name": "cnam",
        "keywords": ("cnam",),
        "phrases": (),
        "official": ("cnam.nat.tn", "cnam.tn"),
        "short": False,
    },
    {
        "name": "cnss",
        "keywords": ("cnss",),
        "phrases": (),
        "official": ("cnss.tn", "cnss.nat.tn"),
        "short": False,
    },
)

REPUTATION_SIGNALS = {
    "safe_browsing": "reputation_safe_browsing",
    "urlhaus": "reputation_urlhaus",
    "openphish": "reputation_openphish",
}

BRAND_PRESENCE_SIGNALS = frozenset(
    {
        "brand_typo",
        "brand_lookalike",
        "brand_in_subdomain",
        "tunisian_brand_lookalike",
    }
)

TWO_LEVEL_SUFFIXES = frozenset(
    {
        "com.tn",
        "org.tn",
        "net.tn",
        "ind.tn",
        "gov.tn",
        "edu.tn",
        "com.fr",
        "co.uk",
        "org.uk",
        "ac.uk",
        "co.jp",
        "com.au",
        "net.au",
        "org.au",
        "com.br",
        "com.mx",
        "co.in",
        "com.tr",
        "com.ma",
        "com.dz",
        "com.ly",
        "com.eg",
        "com.sa",
        "co.za",
    }
)

LEET_TO_LETTER = str.maketrans("01345@", "oleasa")
LEET_TO_I = str.maketrans("01345@", "oieasa")
TN_LEET_TO_I = str.maketrans("013457@", "oieasta")
TN_LEET_TO_L = str.maketrans("013457@", "oleasta")

LOGIN_PATH_WORDS = (
    "login",
    "verify",
    "secure",
    "update",
    "confirm",
    "password",
    "wallet",
    "claim",
    "free",
    "winner",
)

IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
DIGIT_RUN_RE = re.compile(r"\d{5,}")
PERCENT_ESCAPE_RE = re.compile(r"%[0-9a-fA-F]{2}")
SCHEME_LIKE_RE = re.compile(r"^(javascript|data|file|ftp|mailto|tel):", re.IGNORECASE)

LINK_SIGNAL_REASONS = {
    "en": {
        "invalid_link": "This does not look like a normal web link, so we cannot trust it.",
        "blocklist_d17": "This is a fake D17 / La Poste website. The official site is d17.tn.",
        "tunisian_brand_lookalike": "This website copies a Tunisian bank, telecom, or public company name, but it is not the official website.",
        "reputation_safe_browsing": "This is a known scam site reported worldwide by Google Safe Browsing.",
        "reputation_urlhaus": "This is a known scam site reported worldwide by the URLhaus abuse database.",
        "reputation_openphish": "This is a known phishing site reported worldwide by the OpenPhish list.",
        "reputation_known_scam": "This is a known scam site reported worldwide by safety databases.",
        "new_domain": "This website was created a few days ago, real banks and companies are years old.",
        "ip_address_host": "This link uses numbers instead of a real website name.",
        "at_sign_trick": "The @ sign hides the real website this link goes to.",
        "punycode": "This link uses lookalike letters to fake a website name.",
        "url_shortener": "This is a short link that hides where it really goes.",
        "suspicious_tld": "This website ending is often used by scammers.",
        "brand_typo": "This link swaps letters or numbers in a famous company name to fake it.",
        "brand_lookalike": "This link pretends to be a famous company, but it is not the real website.",
        "brand_in_subdomain": "This link puts a famous company name in the wrong place to trick you.",
        "lure_in_subdomain": "This link hides security or login words under another website name to trick you.",
        "many_hyphens_or_numbers": "This website name has many hyphens or numbers. Scammers often do this.",
        "very_long_domain": "This website name is unusually long. That is a warning sign.",
        "many_subdomains": "This link has too many parts in its website name. That is a warning sign.",
        "http_not_https": "This link is not secure. Do not log in or pay on it.",
        "login_words_in_path": "This link asks you to log in, verify, or claim something. Scammers use this trick.",
        "encoded_characters": "This link is written in a hidden way that scammers often use.",
    },
    "fr": {
        "invalid_link": "Ce lien ne ressemble pas à un lien normal, donc nous ne pouvons pas lui faire confiance.",
        "blocklist_d17": "C'est un faux site D17 / La Poste. Le site officiel est d17.tn.",
        "tunisian_brand_lookalike": "Ce site copie le nom d'une banque, d'un opérateur ou d'une entreprise publique tunisienne, mais ce n'est pas le site officiel.",
        "reputation_safe_browsing": "C'est un site d'arnaque connu signalé dans le monde entier par Google Safe Browsing.",
        "reputation_urlhaus": "C'est un site d'arnaque connu signalé dans le monde entier par la base d'abus URLhaus.",
        "reputation_openphish": "C'est un site d'hameçonnage connu signalé dans le monde entier par la liste OpenPhish.",
        "reputation_known_scam": "C'est un site d'arnaque connu signalé dans le monde entier par les bases de sécurité.",
        "new_domain": "Ce site a été créé il y a quelques jours, les vraies banques et entreprises existent depuis des années.",
        "ip_address_host": "Ce lien utilise des chiffres au lieu d'un vrai nom de site.",
        "at_sign_trick": "Le signe @ cache le vrai site vers lequel ce lien va.",
        "punycode": "Ce lien utilise des lettres qui se ressemblent pour imiter un nom de site.",
        "url_shortener": "C'est un lien court qui cache où il va vraiment.",
        "suspicious_tld": "Cette fin de site est souvent utilisée par les arnaqueurs.",
        "brand_typo": "Ce lien échange des lettres ou des chiffres dans un nom d'entreprise connu pour l'imiter.",
        "brand_lookalike": "Ce lien prétend être une grande entreprise, mais ce n'est pas le vrai site.",
        "brand_in_subdomain": "Ce lien met le nom d'une grande entreprise au mauvais endroit pour vous piéger.",
        "lure_in_subdomain": "Ce lien cache des mots de sécurité ou de connexion sous un autre nom de site pour vous piéger.",
        "many_hyphens_or_numbers": "Ce nom de site a beaucoup de tirets ou de chiffres. Les arnaqueurs font souvent ça.",
        "very_long_domain": "Ce nom de site est anormalement long. C'est un signe d'alerte.",
        "many_subdomains": "Ce lien a trop de morceaux dans son nom de site. C'est un signe d'alerte.",
        "http_not_https": "Ce lien n'est pas sécurisé. Ne vous connectez pas et ne payez pas dessus.",
        "login_words_in_path": "Ce lien vous demande de vous connecter, vérifier ou réclamer quelque chose. Les arnaqueurs utilisent ce piège.",
        "encoded_characters": "Ce lien est écrit d'une façon cachée que les arnaqueurs utilisent souvent.",
    },
    "derja": {
        "invalid_link": "El lien hadha ma ychabbahch lien normal, donc ma najemch nti9 bih.",
        "blocklist_d17": "Hedha site mzayef mte3 D17 / La Poste. El site officiel howa d17.tn.",
        "tunisian_brand_lookalike": "El site hadha y9alled ism banka wala telecom wala societe publique tounsia, ama mouch el site officiel.",
        "reputation_safe_browsing": "Hedha site scam ma3rouf w mreporti 3lih fi el 3alam el kol men Google Safe Browsing.",
        "reputation_urlhaus": "Hedha site scam ma3rouf w mreporti 3lih fi el 3alam el kol men el base URLhaus.",
        "reputation_openphish": "Hedha site phishing ma3rouf w mreporti 3lih fi el 3alam el kol fi liste OpenPhish.",
        "reputation_known_scam": "Hedha site scam ma3rouf w mreporti 3lih fi el 3alam el kol men el bases de securite.",
        "new_domain": "El site hadha t3amel men chwaya ayam, el banques w el societes 7a9i9in 3andhom snin.",
        "ip_address_host": "El lien hadha yesta3mel ar9am fi blas ism site 7a9i9i.",
        "at_sign_trick": "El signe @ ykhabbi el site 7a9i9i elli el lien hadha yemchi lel.",
        "punycode": "El lien hadha yesta3mel 7rouf ychabbhou bech y9alled ism site.",
        "url_shortener": "Hedha lien 9sir ykhabbi lel yemchi 7a9 7a9i9i.",
        "suspicious_tld": "El nihaya mte3 el site hadha barcha marrat yesta3melha el scammers.",
        "brand_typo": "El lien hadha ybeddel 7rouf wala ar9am fi ism societe ma3roufa bech y9alledha.",
        "brand_lookalike": "El lien hadha y3amel rou7ou societe kbira, ama mouch el site 7a9i9i.",
        "brand_in_subdomain": "El lien hadha 7at ism societe kbira fi blas ghalta bech y7ayrek.",
        "lure_in_subdomain": "El lien hadha ykhabbi kelmet securite wala login ta7t ism site akher bech y7ayrek.",
        "many_hyphens_or_numbers": "Ism el site hadha fih barcha tirets wala ar9am. El scammers y3amlou haka.",
        "very_long_domain": "Ism el site hadha twil barcha. Hadha signe mte3 khatar.",
        "many_subdomains": "El lien hadha fih barcha 7keyet fi ism el site. Hadha signe mte3 khatar.",
        "http_not_https": "El lien hadha mouch securise. Ma todkholch w ma tkhallesch 3lih.",
        "login_words_in_path": "El lien hadha yatlob menek todkhol wala tverifi wala ta5ou 7aja. El scammers yesta3mlou el 7ila hadha.",
        "encoded_characters": "El lien hadha mektoub b'tari9a mkhabyia elli el scammers yesta3mlouha barcha.",
    },
}

SAFE_REASONS = {
    "en": [
        "No scam signs found in this link.",
        "The website name looks normal and the link uses https.",
        "Still be careful: never share codes or card numbers.",
    ],
    "fr": [
        "Aucun signe d'arnaque dans ce lien.",
        "Le nom du site semble normal et le lien utilise https.",
        "Restez prudent quand même : ne partagez jamais vos codes ni numéros de carte.",
    ],
    "derja": [
        "Ma famma hatta 3alama mte3 scam fi el lien hadha.",
        "Ism el site ybane normal w el lien yesta3mel https.",
        "3ad koun 7adher: 3omrek ma ta3ti el codes wala numero mte3 el carte.",
    ],
}

FILLER_REASONS = {
    "en": [
        "When in doubt, do not click this link.",
        "Ask a family member you trust before you open it.",
    ],
    "fr": [
        "En cas de doute, ne cliquez pas sur ce lien.",
        "Demandez à un proche de confiance avant de l'ouvrir.",
    ],
    "derja": [
        "Ken 3andek chouk, ma t7allch el lien hadha.",
        "Se2el 7ad men 3ayltik tsi9 bih 9bal ma t7allou.",
    ],
}

HEADLINES = {
    "SCAM": {
        "en": "SCAM LINK — do not click this link.",
        "fr": "LIEN D'ARNAQUE — ne cliquez pas sur ce lien.",
        "derja": "LIEN SCAM — ma t7allch el lien hadha.",
    },
    "SUSPICIOUS": {
        "en": "BE CAREFUL — this link looks suspicious.",
        "fr": "ATTENTION — ce lien est suspect.",
        "derja": "RAD BALAK — el lien hadha ychabbah fel scam.",
    },
    "LOOKS_SAFE": {
        "en": "LOOKS SAFE — but stay careful.",
        "fr": "SEMBLE SÛR — mais restez prudent.",
        "derja": "YBAN SAFE — ama 3ad koun 7adher.",
    },
}

WARNINGS = {
    "SCAM": {
        "en": "Do not click this link, do not enter codes or card numbers, and go to the official app or website yourself.",
        "fr": "Ne cliquez pas sur ce lien, ne saisissez aucun code ni numéro de carte, et allez vous-même sur l'application ou le site officiel.",
        "derja": "Ma t7allch el lien hadha, ma tektebch code wala numero mte3 el carte, w o93od lel application wala site officiel rouhek.",
    },
    "SUSPICIOUS": {
        "en": "Be careful with this link: do not click it, do not enter codes or card numbers, and go to the official app or website yourself.",
        "fr": "Attention avec ce lien : ne cliquez pas dessus, ne saisissez aucun code ni numéro de carte, et allez vous-même sur l'application ou le site officiel.",
        "derja": "Rad balak m3a el lien hadha: ma t7allouch, ma tektebch code wala numero mte3 el carte, w o93od lel application wala site officiel rouhek.",
    },
    "LOOKS_SAFE": {
        "en": "No scam signs found. Still never share codes.",
        "fr": "Aucun signe d'arnaque. Ne partagez quand même jamais vos codes.",
        "derja": "Ma famma hatta 3alama mte3 scam. Ama 3omrek ma ta3ti el codes.",
    },
}

NEXT_STEPS = {
    "SCAM": {
        "en": [
            "Do not click this link.",
            "Go to the official app or website yourself, using a name you already know.",
            "Never enter codes or card numbers from a link someone sent you.",
            "Delete the message and tell a family member you trust.",
        ],
        "fr": [
            "Ne cliquez pas sur ce lien.",
            "Allez vous-même sur l'application ou le site officiel, avec un nom que vous connaissez déjà.",
            "Ne saisissez jamais de code ni de numéro de carte depuis un lien qu'on vous a envoyé.",
            "Supprimez le message et parlez-en à un proche de confiance.",
        ],
        "derja": [
            "Ma t7allch el lien hadha.",
            "O93od lel application wala site officiel rouhek, b'ism enti ta3rfou.",
            "3omrek ma tekteb code wala numero mte3 el carte men lien b3athouhlek 7ad.",
            "Amsa7 el message w 9oll 7ad men 3ayltik tsi9 bik.",
        ],
    },
    "SUSPICIOUS": {
        "en": [
            "Do not click this link.",
            "Go to the official app or website yourself, using a name you already know.",
            "Never enter codes or card numbers from a link someone sent you.",
            "If you cannot check, delete the message and do not reply.",
        ],
        "fr": [
            "Ne cliquez pas sur ce lien.",
            "Allez vous-même sur l'application ou le site officiel, avec un nom que vous connaissez déjà.",
            "Ne saisissez jamais de code ni de numéro de carte depuis un lien qu'on vous a envoyé.",
            "Si vous ne pouvez pas vérifier, supprimez le message sans répondre.",
        ],
        "derja": [
            "Ma t7allch el lien hadha.",
            "O93od lel application wala site officiel rouhek, b'ism enti ta3rfou.",
            "3omrek ma tekteb code wala numero mte3 el carte men lien b3athouhlek 7ad.",
            "Ken ma tnajemch tverifi, amsa7 el message w ma tjawebch.",
        ],
    },
    "LOOKS_SAFE": {
        "en": [
            "You can relax, but always be careful with links.",
            "Never enter codes or card numbers from a link someone sent you.",
            "If something feels wrong, go to the official app or website yourself.",
        ],
        "fr": [
            "Vous pouvez être tranquille, mais restez toujours prudent avec les liens.",
            "Ne saisissez jamais de code ni de numéro de carte depuis un lien qu'on vous a envoyé.",
            "Si quelque chose vous semble bizarre, allez vous-même sur l'application ou le site officiel.",
        ],
        "derja": [
            "Tnajem terta7, ama 3ad koun 7adher m3a el liens.",
            "3omrek ma tekteb code wala numero mte3 el carte men lien b3athouhlek 7ad.",
            "Ken 7asset 7aja mch normal, o93ed lel application wala site officiel rouhek.",
        ],
    },
}


def _invalid_result(raw_url) -> dict:
    display_url = raw_url.strip() if isinstance(raw_url, str) else ""
    result = {
        "url": display_url,
        "domain": "",
        "risk_score": SIGNAL_WEIGHTS["invalid_link"],
        "verdict": "SUSPICIOUS",
        "signals": ["invalid_link"],
    }
    result["reasons"] = compose_link_result(result, "en")["reasons"]
    return result


def _parse_url(raw_url):
    if not isinstance(raw_url, str):
        return None
    candidate = raw_url.strip()
    if not candidate or len(candidate) > MAX_URL_LENGTH:
        return None
    if re.search(r"\s", candidate):
        return None

    if "://" in candidate:
        parts = urlsplit(candidate)
        scheme = (parts.scheme or "").lower()
        if scheme not in ("http", "https"):
            return None
    else:
        if SCHEME_LIKE_RE.match(candidate):
            return None
        if candidate.startswith("//"):
            parts = urlsplit("http:" + candidate)
        else:
            parts = urlsplit("http://" + candidate)
        scheme = "http"

    try:
        host = parts.hostname
        parts.port
    except ValueError:
        return None

    if not host:
        return None
    host = host.lower()
    if "." not in host or host.startswith(".") or host.endswith(".") or ".." in host:
        return None

    return {
        "url": candidate,
        "scheme": scheme,
        "host": host,
        "path": parts.path or "",
        "netloc": parts.netloc or "",
    }


def _is_ip_host(host: str) -> bool:
    if ":" in host:
        return True
    if IPV4_RE.match(host):
        return all(int(part) <= 255 for part in host.split("."))
    return False


def _leet_variants(token: str) -> set:
    token = token.lower()
    return {token, token.translate(LEET_TO_LETTER), token.translate(LEET_TO_I)}


def _domain_info(host: str):
    labels = host.lower().strip(".").split(".")
    suffix_len = 1
    if len(labels) >= 3 and ".".join(labels[-2:]) in TWO_LEVEL_SUFFIXES:
        suffix_len = 2
    reg_start = len(labels) - suffix_len - 1
    if reg_start <= 0:
        registered = host
        sub_labels = []
    else:
        registered = ".".join(labels[reg_start:])
        sub_labels = labels[:reg_start]
    while sub_labels and sub_labels[0] == "www":
        sub_labels = sub_labels[1:]
    return registered, sub_labels, labels


def _brand_signals(host: str) -> list:
    labels = host.split(".")
    tokens = []
    for label in labels:
        for token in label.split("-"):
            if token:
                tokens.append(token)
    _, sub_labels, _ = _domain_info(host)
    found = []

    def add(signal: str):
        if signal not in found:
            found.append(signal)

    for brand, real_domain in BRAND_DOMAINS.items():
        matched_tokens = [token for token in tokens if brand in _leet_variants(token)]
        if not matched_tokens:
            continue
        if real_domain and (host == real_domain or host.endswith("." + real_domain)):
            continue
        if any(token.lower() != brand for token in matched_tokens):
            add("brand_typo")

        brand_in_subdomain = bool(
            real_domain
            and (
                host.startswith(real_domain + ".")
                or ("." + real_domain + ".") in host
            )
        )
        if not brand_in_subdomain:
            for label in sub_labels:
                if brand in _leet_variants(label):
                    brand_in_subdomain = True
                    break
        if brand_in_subdomain:
            add("brand_in_subdomain")
        else:
            add("brand_lookalike")
    return found


def _has_lure_in_subdomain(sub_labels: list) -> bool:
    lure_tokens = []
    for label in sub_labels:
        for token in label.split("-"):
            if token in LURE_SUBDOMAIN_WORDS:
                lure_tokens.append(token)
    if not lure_tokens:
        return False
    if len(sub_labels) >= 2 or len(lure_tokens) >= 2:
        return True
    embedded_tlds = {"com", "net", "org", "co", "tn", "fr", "info", "biz"}
    return any(label in embedded_tlds for label in sub_labels)


def _host_tokens(host: str) -> list:
    return [token for token in re.split(r"[.\-_]+", (host or "").lower()) if token]


def _path_tokens(path: str) -> list:
    return [token for token in re.split(r"[^a-z0-9]+", (path or "").lower()) if token]


def _tn_leet_variants(value: str) -> set:
    token = (value or "").lower()
    return {token, token.translate(TN_LEET_TO_I), token.translate(TN_LEET_TO_L)}


def _token_matches_any_lure(token: str, lure_words) -> bool:
    return bool(_tn_leet_variants(token) & set(lure_words))


def _has_lure_word(parsed: dict, lure_words) -> bool:
    tokens = _host_tokens(parsed["host"]) + _path_tokens(parsed["path"])
    return any(_token_matches_any_lure(token, lure_words) for token in tokens)


def _keyword_in_token(token: str, keyword: str, short: bool) -> bool:
    token_variants = _tn_leet_variants(token)
    keyword_variants = _tn_leet_variants(keyword)
    if short:
        return bool(token_variants & keyword_variants)
    if keyword in token.lower():
        return True
    if token_variants & keyword_variants:
        return True
    for normalized_keyword in keyword_variants:
        if len(normalized_keyword) < 4:
            continue
        if any(normalized_keyword in variant for variant in token_variants):
            return True
    return False


def _phrase_in_tokens(tokens: list, phrase: tuple) -> bool:
    if not phrase or len(tokens) < len(phrase):
        return False
    for start in range(len(tokens) - len(phrase) + 1):
        matched = True
        for offset, phrase_token in enumerate(phrase):
            if not (
                _tn_leet_variants(tokens[start + offset])
                & _tn_leet_variants(phrase_token)
            ):
                matched = False
                break
        if matched:
            return True
    return False


def _host_is_official(host: str, official_domains) -> bool:
    return any(
        host == official or host.endswith("." + official)
        for official in official_domains
    )


def _blocklist_signal(host: str):
    for domain in CONFIRMED_SCAM_DOMAINS:
        if host == domain or host.endswith("." + domain):
            return "blocklist_d17"
    return None


def _tn_brand_match(parsed: dict) -> bool:
    host = parsed["host"]
    tokens = _host_tokens(host)
    has_lure = _has_lure_word(parsed, TN_LURE_WORDS)
    for brand in TN_BRANDS:
        if _host_is_official(host, brand["official"]):
            continue
        matched = any(
            _keyword_in_token(token, keyword, brand["short"])
            for token in tokens
            for keyword in brand["keywords"]
        )
        if not matched:
            for phrase in brand.get("phrases", ()):
                if _phrase_in_tokens(tokens, phrase):
                    matched = True
                    break
        if not matched:
            continue
        if brand["short"] and not has_lure:
            continue
        return True
    return False


def _has_brand_or_lure(parsed: dict, signals) -> bool:
    if set(signals) & BRAND_PRESENCE_SIGNALS:
        return True
    if _blocklist_signal(parsed["host"]):
        return True
    if _tn_brand_match(parsed):
        return True
    tokens = _host_tokens(parsed["host"])
    for brand in BRAND_DOMAINS:
        if any(brand in _leet_variants(token) for token in tokens):
            return True
    return _has_lure_word(parsed, AGE_LURE_WORDS)


def _detect_signals(parsed: dict) -> list:
    host = parsed["host"]
    labels = host.split(".")
    path_lower = parsed["path"].lower()
    full_url = parsed["url"]
    found = set()

    blocklist_signal = _blocklist_signal(host)
    if blocklist_signal:
        found.add(blocklist_signal)
    if _tn_brand_match(parsed):
        found.add("tunisian_brand_lookalike")

    if _is_ip_host(host):
        found.add("ip_address_host")
    if "@" in parsed["netloc"]:
        found.add("at_sign_trick")
    if any(label.startswith("xn--") for label in labels):
        found.add("punycode")

    bare_host = host[4:] if host.startswith("www.") else host
    if bare_host in SHORTENER_DOMAINS or any(
        bare_host.endswith("." + domain) for domain in SHORTENER_DOMAINS
    ):
        found.add("url_shortener")

    if labels[-1] in SUSPICIOUS_TLDS:
        found.add("suspicious_tld")

    for signal in _brand_signals(host):
        found.add(signal)

    _, sub_labels, _ = _domain_info(host)
    if _has_lure_in_subdomain(sub_labels):
        found.add("lure_in_subdomain")

    if host.count("-") >= 3 or DIGIT_RUN_RE.search(host):
        found.add("many_hyphens_or_numbers")
    if len(host) >= 40:
        found.add("very_long_domain")
    if len(sub_labels) >= 2:
        found.add("many_subdomains")
    if parsed["scheme"] != "https":
        found.add("http_not_https")
    if any(word in path_lower for word in LOGIN_PATH_WORDS):
        found.add("login_words_in_path")
    if len(PERCENT_ESCAPE_RE.findall(full_url)) >= 3:
        found.add("encoded_characters")

    return [signal for signal in SIGNAL_ORDER if signal in found]


def compose_link_result(result: dict, language: str = "fr") -> dict:
    lang = resolve_language(language)
    verdict = result.get("verdict", "SUSPICIOUS")
    if verdict not in HEADLINES:
        verdict = "SUSPICIOUS"
    signals = result.get("signals") or []

    if verdict == "LOOKS_SAFE":
        reasons = list(SAFE_REASONS[lang])[:3]
    else:
        reasons = []
        for signal in SIGNAL_ORDER:
            if signal in signals:
                reason = LINK_SIGNAL_REASONS[lang].get(signal)
                if reason and reason not in reasons:
                    reasons.append(reason)
            if len(reasons) >= 3:
                break
        for filler in FILLER_REASONS[lang]:
            if len(reasons) >= 3:
                break
            if filler not in reasons:
                reasons.append(filler)
        reasons = reasons[:3]

    return {
        "headline": HEADLINES[verdict][lang],
        "reasons": reasons,
        "next_steps": list(NEXT_STEPS[verdict][lang]),
        "warning": WARNINGS[verdict][lang],
    }


def analyze_link(url) -> dict:
    parsed = _parse_url(url)
    if parsed is None:
        return _invalid_result(url)

    signals = _detect_signals(parsed)
    score = min(100, sum(SIGNAL_WEIGHTS[signal] for signal in signals))
    signal_set = set(signals)

    if "brand_lookalike" in signal_set and (
        signal_set & {"suspicious_tld", "login_words_in_path"}
    ):
        score = max(score, SCAM_THRESHOLD)

    if signal_set & {"brand_in_subdomain"}:
        score = max(score, SCAM_THRESHOLD)

    if signal_set & {"brand_lookalike", "brand_in_subdomain", "at_sign_trick"}:
        score = max(score, SUSPICIOUS_THRESHOLD)

    if signals:
        # Uncertainty is never LOOKS_SAFE: any signal is at least SUSPICIOUS.
        score = max(score, SUSPICIOUS_THRESHOLD)

    if score >= SCAM_THRESHOLD:
        verdict = "SCAM"
    elif score >= SUSPICIOUS_THRESHOLD:
        verdict = "SUSPICIOUS"
    else:
        verdict = "LOOKS_SAFE"
        score = 0

    registered_domain = _domain_info(parsed["host"])[0]

    try:
        reputation_result = reputation.check_reputation(
            parsed["url"], registered_domain
        )
    except Exception:
        reputation_result = {"malicious": False, "sources": []}

    if isinstance(reputation_result, dict) and reputation_result.get("malicious"):
        rep_signals = []
        for source in reputation_result.get("sources") or []:
            signal = REPUTATION_SIGNALS.get(source)
            if signal and signal not in rep_signals:
                rep_signals.append(signal)
        if not rep_signals:
            rep_signals.append("reputation_known_scam")
        for signal in rep_signals:
            if signal not in signals:
                signals.append(signal)
        verdict = "SCAM"
        score = max(score, SCAM_THRESHOLD)

    try:
        age_days = reputation.get_domain_age_days(registered_domain)
    except Exception:
        age_days = None

    if isinstance(age_days, int):
        brand_or_lure = _has_brand_or_lure(parsed, signals)
        if age_days < 7 and brand_or_lure:
            if "new_domain" not in signals:
                signals.append("new_domain")
            verdict = "SCAM"
            score = max(score, SCAM_THRESHOLD)
        elif age_days < 30 and (signals or brand_or_lure):
            if "new_domain" not in signals:
                signals.append("new_domain")
            if verdict == "LOOKS_SAFE":
                verdict = "SUSPICIOUS"
            elif verdict == "SUSPICIOUS":
                verdict = "SCAM"
            if verdict == "SCAM":
                score = max(score, SCAM_THRESHOLD)
            else:
                score = max(score, SUSPICIOUS_THRESHOLD)

    if verdict == "SCAM":
        score = min(100, max(score, SCAM_THRESHOLD))
    elif verdict == "SUSPICIOUS":
        score = min(69, max(score, SUSPICIOUS_THRESHOLD))
    else:
        score = 0

    signal_set = set(signals)
    ordered_signals = [signal for signal in SIGNAL_ORDER if signal in signal_set]

    result = {
        "url": parsed["url"],
        "domain": parsed["host"],
        "risk_score": int(score),
        "verdict": verdict,
        "signals": ordered_signals,
    }
    result["reasons"] = compose_link_result(result, "en")["reasons"]
    return result
