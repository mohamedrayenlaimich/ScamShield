import re
import unicodedata
from urllib.parse import urlparse

SIGNAL_ORDER = (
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

# Scoring weights (points per signal):
# urgency 35, prize 40, suspicious_link 40, impersonation_bank 40,
# impersonation_delivery 40, impersonation_government 40,
# family_emergency 45, secrecy 45, threat 50, payment_request 50,
# gift_card_crypto 55, code_request 75, qr_money_request 75,
# investment_scam 75, job_task_scam 75.
# 70-100 = SCAM, 35-69 = SUSPICIOUS, 0-34 = LOOKS_SAFE.
# Simple single signals stay below 70; code requests and the composite
# QR-money, investment-profit, and job-task patterns are strong scam signals.
SIGNAL_WEIGHTS = {
    "urgency": 35,
    "prize": 40,
    "suspicious_link": 40,
    "impersonation_bank": 40,
    "impersonation_delivery": 40,
    "impersonation_government": 40,
    "family_emergency": 45,
    "secrecy": 45,
    "threat": 50,
    "payment_request": 50,
    "gift_card_crypto": 55,
    "code_request": 75,
    "qr_money_request": 75,
    "investment_scam": 75,
    "job_task_scam": 75,
}

SCAM_THRESHOLD = 70
SUSPICIOUS_THRESHOLD = 35

IMPERSONATION_SIGNALS = frozenset(
    {
        "impersonation_bank",
        "impersonation_delivery",
        "impersonation_government",
        "family_emergency",
    }
)

PAYMENT_SIGNALS = frozenset({"payment_request", "gift_card_crypto"})

STRONG_SCAM_SIGNALS = frozenset(
    {"qr_money_request", "investment_scam", "job_task_scam"}
)

PRESSURE_SIGNALS = frozenset(
    {"urgency", "threat", "secrecy", "prize"} | set(PAYMENT_SIGNALS) | set(IMPERSONATION_SIGNALS)
)

URL_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"')]+")

SHORTENER_DOMAINS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "goo.gl",
        "cutt.ly",
        "rebrand.ly",
        "is.gd",
        "shorturl.at",
        "rb.gy",
    }
)

SUSPICIOUS_TLDS = frozenset(
    {
        "xyz",
        "top",
        "click",
        "link",
        "live",
        "zip",
        "mov",
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "buzz",
        "rest",
        "cam",
        "work",
        "loan",
        "win",
    }
)

SUSPICIOUS_HOST_WORDS = (
    "verify",
    "secure",
    "login",
    "account",
    "update",
    "confirm",
    "recover",
    "wallet",
    "bonus",
    "prize",
    "cadeau",
    "gift",
    "billing",
)

LURE_PATH_WORDS = (
    "verify",
    "verification",
    "login",
    "signin",
    "secure",
    "update",
    "confirm",
    "account",
    "compte",
    "claim",
    "prize",
    "gift",
    "wallet",
    "password",
    "otp",
    "pay",
    "paiement",
    "payment",
    "billing",
    "bank",
    "bonus",
    "reschedule",
    "track",
    "colis",
    "livraison",
    "tax",
)

SIGNAL_PATTERNS = {
    "urgency": [
        r"\burgent\w*\b",
        r"\bimmediately\b",
        r"\bright now\b",
        r"\bact now\b",
        r"\basap\b",
        r"\bhurry\b",
        r"\bquickly\b",
        r"\blast (chance|warning|notice)\b",
        r"\bfinal (warning|notice|chance)\b",
        r"\bwithin \d+ (hours?|minutes?|hrs?)\b",
        r"\bexpires? (today|tonight)\b",
        r"\blimited time\b",
        r"\b(don'?t|do not) delay\b",
        r"\bno time to lose\b",
        r"\btake action now\b",
        r"\bimmediatement\b",
        r"\btout de suite\b",
        r"\bdes maintenant\b",
        r"\bdans (les )?\d+ heures\b",
        r"\bdans (les )?\d+ minutes\b",
        r"\bavant ce soir\b",
        r"\bau plus vite\b",
        r"\brapidement\b",
        r"\bdernier (avertissement|rappel|delai|avis)\b",
        r"\bne tardez pas\b",
        r"\bsans attendre\b",
        r"\bdelai (de |d')?\d+\s*(h|heures?|jours?)\b",
        r"\b3ajel\w*\b",
        r"\bajel\w*\b",
        r"\b(daruri|dharuri|dhururi|daroura)\b",
        r"\b(fissa|fis3a|fi s3a|fi s3a)\b",
        r"\b(ekher|akher) (faresa|forsa|chance)\b",
        r"\b9bal ma (yetsakker|yitsakker|yefdha|yekhlis)\b",
        r"\blazem tawa\b",
        r"\btawa tawa\b",
        r"\bfissa fissa\b",
        r"عاجل",
        r"ضروري",
        r"فورا",
        r"حالا",
        r"في اسرع وقت",
        r"لازم توة",
        r"اخر فرص[ةه]",
        r"قبل ما يتسكر",
        r"في \d+ (دقيقة|دقائق|دقايق|ساعة|ساعات|يوم|ايام)",
    ],
    "payment_request": [
        r"\bpay\b",
        r"\bpaying\b",
        r"\bpay (a |an |the |this )?(small |processing |delivery |customs |service |activation |release )*(fee|fees|amount|money|now|immediately|\d+)\b",
        r"\bpay (the |a |your )?(fine|fee|balance|invoice|bill|tax|taxes|penalty|charge|cost)\b",
        r"\b(processing|delivery|customs|shipping|handling|service|activation|release|transfer) fee\b",
        r"\bfee of \d+",
        r"\b(send|transfer|wire|deposit|give|need|want|request|ask for)\b[^.!?\n]{0,30}\b(money|cash|funds|amount|\d+\s*(dt|dinars?|dollars?|euros?|usd|usdt|eur|tnd|€|\$|£))\b",
        r"\bsend (me |us )?(money|cash|funds)\b",
        r"\b(bank|wire|money) transfer\b",
        r"\btransfer\b[^.!?\n]{0,30}\b(money|funds|amount|\d+|dinars?|dt|eur|usd|euros?|dollars?)\b",
        r"\bdeposit\b[^.!?\n]{0,25}\b(money|cash|funds|\d+|dt|dinars?)\b",
        r"\btop ?up\b",
        r"\brecharge\b",
        r"\bpayment (required|needed|due|requested)\b",
        r"\bpay(er|ez|ons|ent|ant|e|ee|es)\b",
        r"\bregl(er|ez|ons|ent|e)\b",
        r"\bvers(er|ez|ons|ent|e)\b",
        r"\b(envoy|envoi)\w*\b[^.!?\n]{0,30}\b(argent|somme|montant|\d+\s*(dt|dinars?|euros?|dollars?|usd|eur|tnd|€|\$))\b",
        r"\b(transfer\w*|virement|virez|virer|vire)\b[^.!?\n]{0,30}\b(argent|somme|montant|\d+\s*(dt|dinars?|euros?|dollars?|usd|eur|tnd|€|\$))\b",
        r"\bvirement\b",
        r"\bfrais (de |du |des |d')?(livraison|dossier|douane|service|traitement|retrait|envoi|transaction|transfert)\b",
        r"\bfrais\b[^.!?\n]{0,20}\b(livraison|dossier|douane|service|traitement|retrait)\b",
        r"\brecharge\w*\b",
        r"\bcredit (telephonique|telephone|mobile)\b",
        r"\bpaiement (requis|demande|obligatoire|immediat)\b",
        r"\bdeposer?\b[^.!?\n]{0,20}\b(argent|somme|montant|\d+)\b",
        r"\b(khales|khalles|khelles|khelless|khaless|khalsou|khallsou|5alles|5ales|5alsou|5allsou)\b",
        r"\b(edfa3|edfe3|defa3|adfa3|5alles)\b",
        r"\b(7awwel|7awel|hawwel|hawel|7awwlou)\b[^.!?\n]{0,25}\b(felous|flous|floos|dinar|dinars|dt|argent|compte)\b",
        r"\b(sifet|sift|sifetli|siftli|sifetlou|siftlou|ba3ath|b3ath)\b[^.!?\n]{0,25}\b(felous|flous|floos|dinar|dinars|dt|argent|money)\b",
        r"\b(felous|flous|floos)\b[^.!?\n]{0,20}\b(sifet|sift|sifetli|siftli|khalles|edfa3)\b",
        r"\b(virman|virement|transfert)\b",
        r"\b(recharge|kredit)\b",
        r"\b(sifetli|a3tini|ab3athli)\b[^.!?\n]{0,25}\b(felous|flous|floos|dinar|dinars|dt)\b",
        r"(اخلص|ادفع|دفع|حول|حولي|تحويل|حوالة)[^.!?\n]{0,25}(فلوس|دينار|مبلغ|رصيد|كريدي|\d+)",
        r"(فلوس|دينار|مبلغ)[^.!?\n]{0,20}(ابعث|ارسل|حول|اعطي|عطيني|لازم|نحتاج)",
        r"(ابعث|ارسل|حول|اعطي|عطيني|ادفع|اخلص)[^.!?\n]{0,25}(فلوس|دينار|مبلغ|\d+)",
        r"(رسوم|مصاريف) (التوصيل|الشحن|الخدمة|الملف|الجمارك|التسليم)",
        r"(شحن|تعبئة|كريدي)[^.!?\n]{0,15}(الرصيد|رصيد|الهاتف|الخط|الكارت)",
    ],
    "code_request": [
        r"\b(send|share|give|tell|provide|communicate|forward|read|reveal|reply with|confirm|what'?s|what is)\b[^.!?\n]{0,40}\b(codes?|otp|pin|passcode|password|cvv|verification code|security code|one[- ]time code|card number)\b",
        r"\b(need|require|want|ask for|asking for)\b[^.!?\n]{0,30}\b(codes?|otp|pin|passcode|password|cvv|verification code|security code|card number)\b",
        r"\b(envoi|envoy|donn|communiqu|partag|transmet|transfer|indiqu|confirm|demand|reclam|exig)\w*\b[^.!?\n]{0,35}\b(codes?|otp|pin|mot de passe|code de verification|code secret|cvv|numero de carte)\b",
        r"\b(sifet|sifetli|sift|siftli|a3ti|a3tini|3tini|9olli|9ouli|golli|gouli|9ol|gol|hki|hkitli|ta3tini|t9olli|tsifetli|tsiftli|ab3athli|ab3ath|tab3athli|tab3ath|ta3tina|t9oul)\b[^.!?\n]{0,30}\b(codes?|kode|otp|pin|mot de passe|password|numero (el |mte3 el )?carte|carte mte3ek)\b",
        r"(ابعث|ابعثلي|ارسل|ارسللي|تابعثلي|تبعثلي|تارسللي|اعطني|اعطيني|عطيني|تعطيني|قولي|قوليلي|قلي|تقوليلي|تقلي|مدلي|حكيلي|زودني|نحتاج|محتاج|لازم)[^.!?\n]{0,30}(كود|الكود|رمز|الرمز|كلمة السر|كلمة المرور|الرقم السري|باسوورد|mot de passe)",
    ],
    "impersonation_bank": [
        r"\bthis is (your |the )?bank\b",
        r"\bwe are (your |the )?bank\b",
        r"\bfrom (your |the )?bank (security|fraud)\b",
        r"\bbank security\b",
        r"\bsecurity (team|department|service|center)\b",
        r"\bfraud (team|department|prevention)\b",
        r"\bthis is (the )?(security|fraud|support) team\b",
        r"\bto protect your account\b",
        r"\b(suspicious|unusual|unauthorized) (activity|login|transaction|access|connection|attempt)\b",
        r"\b(account|card|profile|membership)\b[^.!?\n]{0,25}\b(is |has been |was |are )?(locked|suspended|blocked|frozen|compromised|deactivated|restricted|disabled)\b",
        r"\b(locked|suspended|blocked|frozen|compromised|deactivated)\b[^.!?\n]{0,10}\b(account|card|profile)\b",
        r"\bverify (your |the )?(account|identity|card|information|details)\b",
        r"\bconfirm (your |the )?(identity|account|card|information|details)\b",
        r"\bupdate (your |the )?(account|card|banking) (details|information|info)\b",
        r"\breactivate (your |the )?account\b",
        r"\bsecure your account\b",
        r"\baccount (verification|review|security)\b",
        r"\bconseiller (bancaire|de securite|de votre banque)\b",
        r"\bagent (bancaire|de securite|de votre banque)\b",
        r"\bservice (securite|anti-fraude|fraude)\b",
        r"\b(activite|connexion|transaction|operation|acces)\b[^.!?\n]{0,15}\b(suspecte?|inhabituelle?|anormale?|non autorisee?)\b",
        r"\b(suspecte?|inhabituelle?|anormale?)\b[^.!?\n]{0,15}\b(activite|connexion|transaction|operation)\b",
        r"\b(compte|carte|connexion|acces|profil)\b[^.!?\n]{0,35}\b(suspendu|suspendue|bloque|bloquee|verrouille|verrouillee|gele|gelee|compromis|compromise|restreint|restreinte|desactive|desactivee)\b",
        r"\b(suspendu|suspendue|bloque|bloquee|verrouille|verrouillee|gele|gelee|compromis|desactive)\b[^.!?\n]{0,15}\b(compte|carte|profil)\b",
        r"\b(verifi\w*|confir\w*|reactiv\w*|mett\w* a jour|mise a jour|mettre a jour|securis\w*)\b[^.!?\n]{0,25}\b(compte|identite|carte|informations?|coordonnees bancaires|donnees)\b",
        r"\b(verification|mise a jour|securisation) (du |de votre |de mon )?(compte|identite|carte)\b",
        r"\bproteger votre compte\b",
        r"\bsecuriser votre compte\b",
        r"\b(compte|carte)\b[^.!?\n]{0,30}\b(tsakker|tsakkret|tetsakker|maw9ouf|maw9oufa|bloque|bloquee|bloqui|verrouille|gele|m7assar|msakker)\b",
        r"\b(tsakker|tsakkret|tetsakker|maw9ouf|bloque|bloquee)\b[^.!?\n]{0,20}\b(compte|carte)\b",
        r"\b(bank|compte)\b[^.!?\n]{0,30}\b(mochkla|probleme|mo9kla)\b",
        r"\b(3andek|3andkom|famma)\b[^.!?\n]{0,30}\b(activite suspecte|mochkla fi compte)\b",
        r"\b(verifi|verifiw|tverifi|verifia|confirmi)\b[^.!?\n]{0,25}\b(compte|carte|identite|informations?)\b",
        r"\blazem tverifi\b",
        r"\b(7dith|mise a jour|maj)\b[^.!?\n]{0,20}\b(compte|informations?|carte)\b",
        r"\b(equipe|service) (securite|de securite|anti-fraude)\b",
        r"(حسابك|بطاقتك|حسابكم)[^.!?\n]{0,25}(موقوف|مغلق|مجمد|مقفل|مخترق|معلق|تم ايقافه|تم اغلاقه)",
        r"(موقوف|مغلق|مجمد|مقفل|مخترق|ايقاف|اغلاق)[^.!?\n]{0,20}(حسابك|بطاقتك|حسابكم)",
        r"(نشاط|دخول|معاملة|عملية|اتصال) (مشبوه|مشبوهة|غير معتاد|غير معتادة|مريب|مريبة)",
        r"(تحقق|تحققوا|تاكد|تاكدوا|اكد|اكدوا|حدث|حدثوا|تحديث)[^.!?\n]{0,25}(حسابك|حسابكم|هويتك|بطاقتك|بياناتك|معلوماتك)",
        r"(فريق|قسم|خدمة) (الامن|الامان|مكافحة الاحتيال|الاحتيال|الحماية)",
        r"(موظف البنك|مستشارك البنكي|مستشار البنك|انت من البنك)",
        r"(حساب|بطاقة) (للتحقق|للتاكد|معلق|مقفل)",
    ],
    "impersonation_delivery": [
        r"\b(your |the )?(parcel|package|order|delivery|shipment)\b[^.!?\n]{0,35}\b(on hold|held|blocked|stuck|waiting|lost|returned|failed|pending|cannot be delivered|can'?t be delivered|could not be delivered|delayed)\b",
        r"\b(delivery|parcel|package|shipment) (failed|attempt|problem|issue)\b",
        r"\b(delivery|customs|shipping) (fee|charge|payment)\b",
        r"\b(dhl|fedex|ups|aramex|la poste|tunisie poste|chronopost|colissimo)\b[^.!?\n]{0,35}\b(parcel|package|colis|delivery|livraison|fee|frais|pay|payer|on hold|blocked)\b",
        r"\b(reschedule|reprogrammer|reprogrammez|replanifier)\b[^.!?\n]{0,25}\b(delivery|livraison|colis|parcel|package)\b",
        r"\b(delivery|livraison|colis|parcel|package)\b[^.!?\n]{0,25}\b(reschedule|reprogrammer|reprogrammez|replanifier)\b",
        r"\b(parcel|package|colis)\b[^.!?\n]{0,20}\b(is waiting|awaiting|en attente|bloque|bloquee|retenu|retenue|suspendu|suspendue|on hold)\b",
        r"\b(colis|livraison|commande)\b[^.!?\n]{0,35}\b(bloque|bloquee|retenu|retenue|en attente|suspendu|suspendue|impossible|echouee?|echoue|perdu|perdue)\b",
        r"\b(colis|kolis|paket|paquet|commande|livraison)\b[^.!?\n]{0,35}\b(bloque|bloquee|maw9ouf|maw9oufa|en attente|ma wselch|mawselch|tla3 fih|mch normal|probleme|mochkla|tsakker|t7abes|twa9ef|wa9ef|m7abes|ma yemchich)\b",
        r"\b(la poste|tunisie poste|dhl|fedex|aramex|chronopost)\b[^.!?\n]{0,30}\b(colis|kolis|livraison|frais|khalles)\b",
        r"\b(frais|khlas|paiement)\b[^.!?\n]{0,15}\b(el livraison|livraison|el colis|colis)\b",
        r"(طردك|شحنتك|طلبك|الطرد|الشحنة|الطلب|الكوليس|كوليس)[^.!?\n]{0,25}(موقوف|معلق|متوقف|محجوز|لم يصل|ما وصلش|مشكل|تالف|مفقود|محتجز)",
        r"(إعادة|اعادة) (جدولة|توصيل) (الطلب|الشحنة|الطرد|الكوليس)",
        r"(dhl|aramex|laposte|tunisie poste|البوسطة)[^.!?\n]{0,25}(طرد|شحنة|كوليس|توصيل|رسوم|ادفع|اخلص)",
    ],
    "impersonation_government": [
        r"\b(government|tax authority|tax office|customs|police|court|irs)\b[^.!?\n]{0,35}\b(notice|fine|penalty|unpaid|owe|owed|legal action|lawsuit|arrest|warrant|summons|seized|pay|payment)\b",
        r"\b(unpaid|overdue) (tax|taxes|fine|ticket|bill)\b",
        r"\b(you owe|owe)\b[^.!?\n]{0,20}\b(tax|taxes|fine|fees|money)\b",
        r"\b(face|avoid) (legal action|prosecution|arrest|a fine)\b",
        r"\b(social security|benefits)\b[^.!?\n]{0,30}\b(suspended|stopped|blocked|update|verify|pay|claim)\b",
        r"\b(traffic|parking) (fine|ticket)\b[^.!?\n]{0,30}\b(pay|unpaid|overdue)\b",
        r"\bpay (your |the )?(tax|taxes|fine|ticket)\b",
        r"\b(gouvernement|impots?|tresor public|douane|police|tribunal|amende|cnss|securite sociale|allocations?)\b[^.!?\n]{0,35}\b(amende|penalite|impaye|impayee|payer|payez|paiement|poursuites?|action (en )?justice|arrestation|mandat|saisie|avertissement|avis|mise en demeure|suspendu|suspendue|bloque|regulariser)\b",
        r"\b(amende|impots?|taxe|taxes)\b[^.!?\n]{0,20}\b(impaye|impayee|impayes|retard|non paye|non payee)\b",
        r"\b(vous devez|doit)\b[^.!?\n]{0,20}\b(amende|impots?|taxes?|\d+\s*dt)\b",
        r"\b(poursuites? judiciaires?|action en justice|arrestation|saisie)\b",
        r"\b(mise en demeure|avis d'?imposition|avertissement officiel|avis officiel)\b",
        r"\b(allocations?|cnss|retraite)\b[^.!?\n]{0,25}\b(suspendue?s?|bloquee?s?|mise a jour|verifier|justificatif)\b",
        r"\b(douane|douana|impot|impots|contributions|amende|gharama|tribunal|police|bolissia|l'etat|etat)\b[^.!?\n]{0,35}\b(amende|gharama|khalles|khales|paye|khlas|poursuites?|7abs|arrestation|maw9ouf|tsakker|dossier|avis|notifikation|3andek|5alless|edfa3)\b",
        r"\b(3andek|3andkom|famma)\b[^.!?\n]{0,20}\b(amende|gharama|dossier fi el douane|dette)\b",
        r"\b(khalles|khales|khalsou|5alles|5alless)\b[^.!?\n]{0,25}\b(el douane|el douana|el amende|gharama|el gouvernement|el police|el tribunal)\b",
        r"\b(el douane|el douana|el gouvernement|el police|el bolissia|el tribunal|el recette|el finance)\b[^.!?\n]{0,35}\b(khalles|khales|khlas|edfa3|amende|gharama|poursuites?|7abs|maw9ouf|dossier|notifikation|3andek)\b",
        r"(الحكومة|الضرائب|الديوانة|الجمارك|الشرطة|المحكمة|الامن|البلدية|التامين|الصندوق)[^.!?\n]{0,35}(غرامة|خطية|مخالفة|متاخر|لم تدفع|يجب الدفع|ادفع|دفع|تسديد|مستحقات|مبلغ|دينار|متابعة|عقوبة|سجن|ايقاف|حجز|تبليغ|انذار|مستندات)",
        r"(غرامة|خطية|مخالفة|ضرائب|مستحقات)[^.!?\n]{0,25}(غير مدفوعة|متاخرة|لم تدفع|يجب|عليك|ادفع|سدد|خلاص)",
        r"(عليك|لديك|عندك)[^.!?\n]{0,15}(غرامة|خطية|مخالفة|مستحقات)[^.!?\n]{0,25}(ادفع|سدد|خلاص|دفع)",
        r"(ادفع|سدد|اخلص|خلص)[^.!?\n]{0,20}(غرامة|خطية|الضرائب|الديوانة|مستحقات)",
        r"(متابعة قضائية|عقوبة|سجن|ايقاف|حجز)[^.!?\n]{0,20}(ان لم|اذا لم|في حال)",
    ],
    "prize": [
        r"\byou('?ve| have)? won\b",
        r"\byou are (a |the )?(lucky )?winner\b",
        r"\bwinner\b[^.!?\n]{0,20}\b(prize|award|claim|selected)\b",
        r"\byou were selected\b",
        r"\bclaim your (prize|reward|gift|voucher|bonus)\b",
        r"\byour (prize|reward|voucher|gift)\b[^.!?\n]{0,20}\b(ready|waiting|claim)\b",
        r"\bcongratulations\b[^.!?\n]{0,30}\b(won|winner|prize|selected|claim)\b",
        r"\b(lucky|free) (winner|gift|voucher|iphone|trip|ticket)\b",
        r"\bfree (iphone|gift card|voucher|trip|cruise)\b",
        r"\b(award|prize|voucher|iphone|smartphone|lottery|jackpot)\b[^.!?\n]{0,25}\b(claim|won|winner|selected|free)\b",
        r"\bvous avez gagne\b",
        r"\bvous etes (le |la )?(grand |heureux )?(gagnant|gagnante|gagne)\b",
        r"\b(felicitation\w*|mabrouk|bravo).{0,30}\b(gagne|gagnit|gagnant|rbeht|rba7t|reb7et|fze3t|fzezt|winner|lot|prix|selectionne|offert|remporte)\b",
        r"\b(gagne|gagnez|remportez)\b[^.!?\n]{0,20}\b(un |une |le |la )?(prix|lot|cadeau|iphone|smartphone|voyage|bon d'achat|voucher|telephone|argent)\b",
        r"\breclamez\b[^.!?\n]{0,20}\b(votre |le |un )?(prix|lot|cadeau|bon d'achat|recompense)\b",
        r"\b(votre|un|le) (prix|lot|cadeau|bon d'achat|recompense)\b[^.!?\n]{0,25}\b(gagne|a gagner|attendre|disponible|reclamer|recuperer)\b",
        r"\btirage au sort\b[^.!?\n]{0,25}\b(gagne|gagnant|selectionne|participer)\b",
        r"\bvous avez ete selectionne\b",
        r"\bmabrouk\b.{0,25}\b(rbeht|rba7t|reb7et|rbaht|rb7t|fze3t|fzezt|fazet|fazt|gagne|gagnit|winner|gagnant)\b",
        r"\b(rbeht|rba7t|reb7et|rbaht|rb7t|fze3t|fzezt|fazet|fazt)\b[^.!?\n]{0,20}\b(prix|lot|cadeau|voucher|iphone|bon d'achat|argent|felous|flous|floos|dinar|dt)\b",
        r"(مبروك|تهانينا).{0,25}(فزت|ربحت|رابح|فائز|جائزة|جائزتك|هدية مجانية|قسيمة|ايفون)",
        r"(فزت|ربحت|رابح|فائز)[^.!?\n]{0,25}(جائزة|جائزتك|هدية|ايفون|هاتف|قسيمة|مبلغ|دينار|دولار|رحلة|تلفاز|لابتوب)",
        r"(جائزة|جائزتك|هدية مجانية|قسيمة|كوبون)[^.!?\n]{0,25}(استلم|استلام|اضغط|اربح|مجانا|مجانية|تنتظرك|جاهزة)",
    ],
    "threat": [
        r"\b(account|card|service|number|line|sim|membership|subscription|profile)\b[^.!?\n]{0,30}\b(will be|going to be|will soon be|has been|is)\b[^.!?\n]{0,15}\b(suspended|closed|terminated|cancelled|deactivated|deleted|frozen)\b",
        r"\b(will be|be) (suspended|closed|terminated|cancelled|deactivated|deleted|blocked|arrested|prosecuted|reported)\b",
        r"\b(or|otherwise|else)\b[^.!?\n]{0,25}\b(arrested|prosecuted|sued|legal action|police|reported|fine|penalty|lose|lost|deleted|published|shared|blocked|suspended)\b",
        r"\b(face|avoid) (legal action|prosecution|arrest|a fine|charges|lawsuit)\b",
        r"\b(we will|we'?ll|i will|i'?ll)\b[^.!?\n]{0,25}\b(publish|share|post|release|send|tell|report|delete|erase|expose|leak|lock|sue)\b[^.!?\n]{0,30}\b(photos?|pictures?|videos?|files?|data|contacts?|family|everyone|boss|wife|husband|police|account|device|phone)\b",
        r"\b(lose|losing) (access|your account|everything|all your)\b",
        r"\b(permanently|immediately) (delete|close|suspend|block|lock)\b",
        r"\b(you will|you'?ll) (lose|be arrested|be charged|be sued|regret)\b",
        r"\b(face legal action|lawsuit|warrant for your arrest|prosecution)\b",
        r"\b(we have|we'?ve got|we got) your\b[^.!?\n]{0,30}\b(photos?|pictures?|videos?|files?|data|contacts?|passwords?|account|device|phone|webcam)\b",
        r"\b(compte|service|abonnement|forfait|ligne|numero|carte|profil|acces)\b[^.!?\n]{0,30}\b(sera|seront|va etre|allez etre|est|sont|a ete|ont ete)\b[^.!?\n]{0,15}\b(suspendu|suspendue|ferme|fermee|bloque|bloquee|resilie|resiliee|supprime|supprimee|desactive|desactivee|gele|gelee|expire)\b",
        r"\b(sera|seront|va etre|allez etre|a ete|ont ete)\b[^.!?\n]{0,12}\b(suspendu|suspendue|ferme|fermee|resilie|resiliee|supprime|supprimee|desactive|desactivee)\b",
        r"\b(si vous ne|si tu ne)\b[^.!?\n]{0,30}\b(payez|payes|reglez|envoyez|repondez|cooperez|cooperes|cliquez)\b",
        r"\b(sinon|autrement|faute de quoi)\b[^.!?\n]{0,25}\b(poursuites?|plainte|arrestation|amende|police|justice|supprime|publie|partage|bloque|suspendu|ferme)\b",
        r"\b(nous (allons|publierons|partagerons|enverrons|supprimerons|dirons)|nous publierons|nous partagerons|nous enverrons|nous supprimerons)\b[^.!?\n]{0,35}\b(photos?|images?|videos?|fichiers?|donnees|contacts?|famille|tout le monde|police|compte|appareil|telephone)\b",
        r"\b(vos|tes) (photos|images|videos|fichiers|donnees|contacts|messages|mots de passe)\b[^.!?\n]{0,30}\b(si vous|sinon|ou nous|sous peine)\b",
        r"\b(poursuites? judiciaires?|action en justice|plainte|arrestation|mandat d'?arret|saisie|huissier)\b",
        r"\b(perdre|perdrez|perdra) (l'?acces|votre compte|tout)\b",
        r"\b(regretterez|vous allez regretter)\b",
        r"\b(plus acces|n'?aurez plus acces|perdrez l'?acces)\b",
        r"\b(compte|compte mte3ek|carte|ligne|numero|service|abonnement)\b[^.!?\n]{0,30}\b(bech|bch|rahou bech|rah bech|ghadi|tawa)\b[^.!?\n]{0,20}\b(yetsakker|yitsakker|tsakker|yetsakkret|yetsakkar|yitsakkar|yefdha|yitsed|yetsed|yemchi|ymout|yit9as|yit9ass|y7abes|ytsakkret|yemchi fih)\b",
        r"\b(compte|compte mte3ek|carte|ligne)\b[^.!?\n]{0,25}\b(yetsakker|yitsakker|tsakker|yetsakkret|maw9ouf|maw9oufa|yemchi fih|yefdha|yitsed|yetsed)\b",
        r"\b(tsakker|yetsakker|yitsakker|tsakkret|yetsakkret|maw9ouf|maw9oufa|yefdha|yitsed|yetsed)\b[^.!?\n]{0,20}\b(compte|compte mte3ek|carte|ligne)\b",
        r"\b(ma tkhallesch|ma t5allesch|ma tkhalessch|ma tsifetch|ma tsiftech|ma tjawebch|ma t9awemch)\b[^.!?\n]{0,35}\b(nchoufou|yetsakker|yemchi fih|yetsaffa|nemchiw lel police|nchkiw bik|naba3thou|ncharkou|n9atlou|n7attou|el police|el 7abs|el photos?|el videos?)\b",
        r"\b(bech|bch|rahou bech|rah bech|tawa)\b[^.!?\n]{0,30}\b(ncharkou|ncharkouhom|nchrou|nchariw|naba3thouhom|n9atlouhom|n7attouhom|naba3thou|n7attou|n9atlou|ndabrou|n9alou|nchkiw bik|nemchiw lel police|naksou|nkassou|n7armou)\b",
        r"\b(nonchrou|ncharkou|ncharkouhom|nchariw|n9atlouhom|n7attouhom)\b[^.!?\n]{0,30}\b(photos?|tasawe?r|videos?|fichiers?|3ayla|el 3ayla|tout le monde|el nas|el police|compte|mte3ek)\b",
        r"\b(el police|el bolissia|el 7abs|el tribunal|el mahkma|el adala)\b[^.!?\n]{0,30}\b(ila|ken|idha|bech|rah|tawa|ghadi)\b",
        r"\b(bech|rah|tawa|ghadi)\b[^.!?\n]{0,20}\b(el police|el bolissia|el 7abs|el tribunal|el mahkma)\b",
        r"\b(khalles|khalles|5alles|5alless|edfa3|5add|sifet)\b[^.!?\n]{0,25}\b(wala|walla|sinon)\b[^.!?\n]{0,30}\b(bech|rah|ncharkou|el police|yetsakker|naba3thou|ndabrou|n7attou)\b",
        r"(حسابك|بطاقتك|خطك|رقمك|اشتراكك|خدمتك|ملفك)[^.!?\n]{0,25}(سيتم|سوف|راح|باش|يتم|تم)[^.!?\n]{0,20}(ايقاف|اغلاق|تعليق|حذف|الغاء|تجميد|قفل|حجب|مصادرة)",
        r"(حسابك|بطاقتك|خطك|رقمك|اشتراكك)[^.!?\n]{0,20}(موقوف|مغلق|محذوف|ملغى|مجمد|مقفل|معلق)",
        r"(سيتم|سوف|راح|باش|يتم|تم)[^.!?\n]{0,20}(ايقاف|اغلاق|تعليق|حذف|الغاء|تجميد|قفل|حجب)[^.!?\n]{0,20}(حسابك|بطاقتك|خطك|رقمك|اشتراكك|خدمتك)",
        r"(اذا لم|ان لم|في حال لم)[^.!?\n]{0,25}(تدفع|تسدد|تجاوب|ترد|تتعاون|تنقر|تؤكد|تاكد)[^.!?\n]{0,40}(سيتم|سوف|سنقوم|راح|سننشر|سنحذف|سنسلم|سنبلغ|الشرطة|القضاء|المحكمة|السجن|غرامة|عقوبة|نشر|حذف)",
        r"(سننشر|سنشارك|سنرسل|سنحذف|سنكشف|سنقوم بنشر|سنقوم بحذف)[^.!?\n]{0,30}(صورك|صور|فيديوهاتك|ملفاتك|بياناتك|معلوماتك|جهات الاتصال|عائلتك|للجميع|للناس|للشرطة)",
        r"(لدينا|عندنا|بحوزتنا|حصلنا على)[^.!?\n]{0,20}(صورك|فيديوهاتك|ملفاتك|بياناتك|معلوماتك|جهات الاتصال)",
        r"(او|والا)[^.!?\n]{0,25}(سنتصرف|سننشر|سنشارك|سنحذف|سنسلمك|الشرطة|القضاء|المحكمة|السجن|غرامة|عقوبة|نشر|حذف)",
        r"(ملاحقة قضائية|متابعة قضائية|عقوبة السجن|غرامة كبيرة|مذكرة توقيف|اعتقال|سجن|محكمة|القضاء|الشرطة ست|ابلاغ الشرطة)",
        r"(ستفقد|ستخسر|لن تتمكن من|لن تستطيع)[^.!?\n]{0,20}(الوصول|الدخول|استخدام|حسابك|بطاقتك|كل شيء)",
    ],
    "secrecy": [
        r"\b(don'?t|do not|never)\s+(tell|inform|mention|say)\b(?![^.!?\n]{0,30}\b(code|password|pin|otp|cvv|card number)\b)[^.!?\n]{0,30}\b(anyone|anybody|mom|mum|dad|papa|mama|parents?|family|wife|husband|bank|police|staff|friends?)\b",
        r"\b(keep|this is|just between)\b[^.!?\n]{0,20}\b(secret|between us|our secret|private|to yourself)\b",
        r"\b(delete|erase|remove) (this|the) (message|text|sms|conversation|chat)\b",
        r"\b(no one|nobody) (else )?(needs to know|must know|should know)\b",
        r"\b(don'?t|do not) (let|allow)\b[^.!?\n]{0,15}\b(anyone|anybody|your (family|parents|husband|wife))\b[^.!?\n]{0,15}\b(know|see|read)\b",
        r"\bne (le )?(dis|dites|parle|parlez|raconte|racontez|mentionne|mentionnez)\b[^.!?\n]{0,25}\b(a personne|a ta famille|a tes parents|a ton (pere|mari|frere|copain)|a ta (mere|femme|soeur|copine)|a papa|a maman|a la police|a la banque|aux autres|a tous|a tout le monde)\b",
        r"\bn'?en parle[sz]?\b[^.!?\n]{0,15}\ba personne\b",
        r"\b(sois|soyez|reste|restez) discret\w*\b",
        r"\bentre (nous|toi et moi)\b",
        r"\bnotre secret\b|\b(c'?est )?un secret\b",
        r"\bdiscretement\b|\bsecretement\b|\ben secret\b",
        r"\b(ne le |ne la )?(montre|montrez|dis|dites) a personne\b",
        r"\b(supprime|supprimez|efface|effacez|enleve|enlevez) (ce |le |la )?(message|sms|texte|conversation)\b",
        r"\b(personne ne doit (le )?savoir|que personne ne (le )?sache|personne d'?autre ne doit savoir)\b",
        r"\b(ma t9olch|ma t9olech|ma t9olhach|ma t9ouli|ma tgolch|ma t9oullich|mat9olch|ma t9olhach|ma t9oul|ma tgoul|mat9oul|ma t9oulch)\b[^.!?\n]{0,25}\b(l7ad|l'had|l 7ad|la7ad|lhad|lahad|l3ayla|l 3ayla|l 3a2ila|el 3ayla|el 3a2ila|lel 3ayla|lel 3a2ila|waldek|waldeek|bouk|bouki|oumek|oumik|omk|5alek|5alik|khaltik|baba|mama|papa|maman|el bank|el police|el 7akem|7ad)\b",
        r"\b(ma t7darch|ma ta7darch|ma t7kichech|ma t7kich|ma tahdarch|ma t7kihach)\b[^.!?\n]{0,20}\b(3la|ala|hadha|hedha|el message|el sujet)\b",
        r"\b(beyn w beinek|beyni w beinek|beyn w beinkom|beyni w beinkom|beynna|beyn w beynna)\b",
        r"\b(hadha secret|hadha entre nous|kallemni fi secret|fi secret|3la 9anat|be secret|b'ser)\b",
        r"\b(reste|restez|koun|kounou) discret\w*\b",
        r"\b(amsa7|emse7|fassa5|fasse5|fasa5|7ayyed|7ayyad)\b[^.!?\n]{0,15}\b(el message|el sms|el conversation|hadha el message|el chat)\b",
        r"\b(7ad ma y3ref|7atta 7ad ma y3ref|7ad ma yelzmou y3ref|7atta 7ad ma yelzmou y3ref)\b",
        r"(لا تقول|لا تقولي|لا تقولوا|لا تخبر|لا تخبري|لا تخبروا|ما تقول|ما تقولي|ما تخبر|ماتقول|ماتخبر)[^.!?\n]{0,25}(لحد|لاحد|لأي حد|لأي شخص|لاهلك|لعايلتك|لعائلتك|لأبوك|لأمك|لزوجك|لزوجتك|لابوك|لامك|لبابا|لماما|للعايلة|للعائلة|للبنك|للشرطة|حتى لاحد|حتى لحد)",
        r"(بين وبينك|بيني وبينك|بيننا|سر بيننا|سرنا|في السر|بسرية|خليها بيناتنا|هذه سرية|هذا سر|كن حذرا)",
        r"(احذف|امسح|ازل)[^.!?\n]{0,15}(الرسالة|الرساله|هذه الرسالة|المحادثة|الرسائل|الاثر)",
        r"(لا يلزم ان يعرف احد|لا يجب ان يعرف احد|لا احد يحتاج ان يعرف|ما يلزم حد يعرف)",
    ],
    "gift_card_crypto": [
        r"\bgift ?cards?\b",
        r"\b(itunes|amazon|google play|steam|pcs|transcash|paysafecard|playstation|xbox)\b(?:\s+gift)?\s+cards?\b",
        r"\b(itunes|steam|pcs|transcash|paysafecard)\b",
        r"\b(crypto\w*|bitcoin|btc|ethereum|usdt|tether|binance|coinbase|metamask)\b",
        r"\b(wallet|portefeuille) (crypto|bitcoin|electronique|numerique)\b",
        r"\bto this wallet\b",
        r"\bcartes? cadeaux?\b",
        r"\bkart (cadeau|itunes|amazon|steam|pcs)\b",
        r"\b(portefeuille (numerique|electronique|crypto))\b",
        r"(بطاق[ةه]|بطاقات) (هدية|ايتونز|امازون|ستيم|جوجل|بلاي|بيتيل)",
        r"(بيتكوين|كريبتو|عملة رقمية|محفظة رقمية|usdt|bitcoin)",
    ],
}

QR_CONTEXT_PATTERNS = [
    r"\bqr\b",
    r"\bqr\s*code\b",
    r"\bscan\w*\b",
    r"\bscanne[rz]?\b",
    r"(?:كود|رمز)\s*(?:qr|كيوار)",
    r"(?:امسح|مسح|سكان)",
]

QR_MONEY_PATTERNS = [
    r"\b(refund\w*|rembours\w*|reimburs\w*)\b",
    r"\b(payment|paiement|pay|payez|payer|transfer\w*|virement|versement|send|envoy\w*|wire|deposit\w*)\b",
    r"\b(money|cash|funds|argent|flous|felous|floos|dinar\w*|tnd|dt|usdt|dollar\w*|euros?|crypto\w*)\b",
    r"\b\d[\d\s,.]*\s*(?:tnd|dt|dinar\w*|dollars?|usd|eur|euros?)\b",
    r"(?:فلوس|دينار|مبلغ|اموال|تحويل|دفع|ادفع|ابعث|ارسل|استرجاع|استرداد)",
]

QR_RECEIVE_PATTERNS = [
    r"\b(receive|recevoir|recevez|recu|recue|este9bel|est9bel|este9bl|teste9bel)\b",
    r"(?:استقبل|استلم|تحصل|قبض)",
]

INVEST_PROFIT_PATTERNS = [
    r"\b(guaranteed|assured|risk[- ]free)\s+(profit|return|returns|income|gain|gains|earning)\b",
    r"\b(profit|rendement|benefice|gain|gains)\s+(garanti|garantie|garantis|garanties|assure|assuree|fixe)\b",
    r"\b(earn|earning|gain|make|gagner|gagnez|empocher|arbah|erbah|irbah|rbeh|rba7)\b[^.!?\n]{0,35}\b\d[\d\s,.]*\s*(?:tnd|dt|dinar\w*|dollars?|usd|eur|euros?|€|\$|£|%)?[^.!?\n]{0,30}\b(in|within|per|a|par|dans|en|fi|chaque|every)\b[^.!?\n]{0,15}\b\d+\s*(day|days|jour|jours|week|weeks|semaine|semaines|month|months|mois|nhar|ayam|yom)\b",
    r"\b(gagner|gagnez|empocher|gagne)\b[^.!?\n]{0,30}\b\d[\d\s,.]*\s*(?:tnd|dt|dinar\w*|dollars?|usd|eur|euros?|€|\$|£)?[^.!?\n]{0,25}\b(en|dans)\s*\d+\s*(jour|jours|semaine|semaines|mois)\b",
    r"\b(double|doubling|doubler|doublez|tdouble|ytdouble|ndouble)\b[^.!?\n]{0,25}\b(money|argent|flous|felous|floos|invest\w*|capital|dinar\w*|tnd|dt)\b",
    r"\b(money|argent|flous|felous|floos|invest\w*|capital)\b[^.!?\n]{0,20}\b(double|doubling|doubler|tdouble|ytdouble)\b",
    r"\b(arbah|erbah|irbah|rbeh|rba7)\b[^.!?\n]{0,20}\b(flous|felous|floos|argent|money|dinar\w*|dt|tnd|usd|euros?)\b",
]

INVEST_ACTION_PATTERNS = [
    r"\b(invest\w*|investi\w*|investir|investissez|investissement)\b",
    r"\b(send|sending|envoy\w*|transfer\w*|wire|deposit\w*|deposer|deposez|verser|payer|payez)\b[^.!?\n]{0,30}\b(money|cash|funds|argent|flous|felous|floos|usdt|btc|bitcoin|crypto\w*|dinar\w*|tnd|dt|dollars?|usd|euros?|€|\$)\b",
    r"\b(ab3ath|b3ath|sifet|sift|ابعث|ارسل|حول)\b[^.!?\n]{0,25}\b(flous|felous|floos|dinar\w*|dt|tnd|usdt|argent|money|فلوس|دينار|مبلغ|اموال)\b",
]

EARNINGS_WORD_PATTERNS = [
    r"\b(earn\w*|gagn\w*|arbah\w*|erbah\w*|rbeh\w*|rba7\w*|profit\w*|revenu\w*|income\w*|salaire\w*)\b",
    r"(?:ربح|اكسب|كسب|دخل|مدخول)",
]

MEL_TELEPHONE_PATTERNS = [
    r"\b(mel|men|min|3la|ala|par|via)\s+(el\s+|le\s+)?(telephone|tel|portable|phone|whatsapp|internet|online)\b",
]

JOB_CONTEXT_PATTERNS = [
    r"\b(part[- ]?time|full[- ]?time)\b",
    r"\b(job|work|working|task|tasks|gig|emploi|travail|tache|taches|mission|missions)\b",
    r"\b(from home|work from home|a domicile|travailler de chez soi|men dar|mel dar|fi dar|en ligne|online)\b",
    r"\b(video|videos|posts?)\b[^.!?\n]{0,20}\b(tasks?|taches?|missions?)\b",
    r"(العمل من المنزل|عمل من المنزل|خدمة من المنزل|وظيفة|مهمة|مهام|اعجاب|فيديوهات)",
]

JOB_INCOME_PATTERNS = [
    r"\b(earn|earning|earnings|gain|gagner|gagnez|empocher|recevoir|arbah|erbah|irbah|rba7)\b[^.!?\n]{0,30}\b\d[\d\s,.]*\s*(?:tnd|dt|dinar\w*|dollars?|usd|eur|euros?|€|\$|£)\b",
    r"\b\d[\d\s,.]*\s*(?:tnd|dt|dinar\w*|dollars?|usd|eur|euros?|€|\$|£)\b[^.!?\n]{0,20}\b(per|a|par|chaque|every|fi)\s*(day|jour|nhar|week|semaine|hour|heure)\b",
    r"\b(earn|earning|gain|gagner|gagnez)\b[^.!?\n]{0,25}\b(per day|a day|daily|par jour|chaque jour|fi nhar)\b",
    r"(ربح|اكسب|كسب)[^.!?\n]{0,20}(يوم|اليوم|دينار|درهم)",
]

JOB_FEE_PATTERNS = [
    r"\b(registration|signup|sign-up|joining|enrollment|inscription|activation|formation|training)\s+(fee|fees|cost|payment)\b",
    r"\b(frais|cout|paiement)\s+(?:d'?inscription|de\s+dossier|de\s+formation|d'?activation|de\s+demarrage)\b",
    r"\b(pay|paying|payez|payer|verser|envoyer|send)\b[^.!?\n]{0,25}\b(fee|frais|deposit|depot|registration|inscription)\b",
    r"\b(pay|payez|payer|verser|send|envoyez)\b[^.!?\n]{0,30}\b(to start|pour commencer|bech tabda|bech tebda|to begin|avant de commencer|registration|inscription)\b",
    r"(رسوم|مصاريف|دفع|ادفع|خلاص)[^.!?\n]{0,20}(تسجيل|بداية|للبدء|التسجيل)",
    r"\b(khalles|khales|khelles|edfa3|sifet)\b[^.!?\n]{0,20}\b(flous|felous|floos|dinar\w*|dt|tnd|inscription|bech tabda)\b",
]

JOB_LIKE_VIDEO_PATTERNS = [
    r"\b(liking|like|likes|aimer|regarder)\b[^.!?\n]{0,20}\b(videos?|posts?|publications?|reels?)\b",
    r"\b(videos?)\b[^.!?\n]{0,15}\b(liking|likes?|tasks?|taches?)\b",
    r"(?:اعجاب|لايك)[^.!?\n]{0,15}(?:فيديو|فيديوهات|منشور)",
]

MONEY_MULTIPLICATION_RE = re.compile(
    r"(\d[\d\s,.]{0,12}?)\s*(?:dinar\w*|dt|tnd|dollars?|usd|eur|euros?|€|\$|£)?"
    r"\s*(?:twalli|twalla|tewali|tewalla|ywelli|ywalli|twelli)\s*"
    r"(\d[\d\s,.]{0,12}?)(?=\s|$|[^\d])",
    re.IGNORECASE,
)

CODE_ENTER_PATTERNS = [
    r"\b(enter|type|saisissez|entrez|saisir|ادخل|دخل)\b[^.!?\n]{0,25}\b(code|otp|pin|password|mot de passe)\b[^.!?\n]{0,25}\b(here|below|link|page|site|website|form|ici|ci-dessous|lien|formulaire|هنا|رابط)\b",
]

CODE_ENTER_SIMPLE_PATTERNS = [
    r"\b(enter|type|saisissez|entrez|saisir|ادخل|دخل)\b[^.!?\n]{0,25}\b(code|otp|pin|password|mot de passe)\b",
]

CODE_FOLLOWUP_PATTERNS = [
    r"\b(send|share|give|tell|forward|read|type|enter|text|whatsapp)\s+(it|this|that|them|the code|the number)\b[^.!?\n]{0,30}\b(agent|staff|team|support|bank|officer|us|me|him|her|them|this number|my number|our number|whatsapp|representative)\b",
    r"\b(donn|envoi|envoy|communiqu|partag|transmet|passe)\w*[ -]?(le|la|les)[ -]?(moi|nous)?\b",
    r"\b(a3tih|a3tihou|3tih|3tihou|a3tiha|sifetou|siftou|sifetha|9olha|9olhou|9oulih)\b",
    r"(ابعته|ابعتها|ارسله|ارسلها|اعطنيه|اعطينيه|اعطنيها|عطنيها|قوله|قولها)",
]

CODE_CONTEXT_PATTERNS = [
    r"\b(code|otp|pin|passcode|password|cvv|mot de passe|code secret|code de verification|verification code)\b",
    r"(رمز|كود|الكود|كلمة السر|كلمة المرور|الرقم السري|التحقق)",
]

CODE_PRESENT_PATTERNS = [
    r"\b(code|otp|pin|passcode|password|mot de passe)\b[^.!?\n]{0,35}\b\d{4,8}\b",
    r"(رمز|كود|الكود|كلمة السر|كلمة المرور)[^.!?\n]{0,35}\d{4,8}",
]

KEEP_SECRET_PATTERNS = [
    r"\bnever\s+(share|give|disclose|reveal|send|tell)\b[^.!?\n]{0,30}\b(code|otp|pin|password|passcode|cvv|card|verification)\b",
    r"\b(do not|don'?t)\s+(share|give|disclose|reveal|send|tell)\b[^.!?\n]{0,30}\b(code|otp|pin|password|passcode|cvv|card|verification)\b",
    r"\b(do not|don'?t|never)\s+share\s+(it|this|them)\b",
    r"\bwe (will )?never (ask|call|text|message|request)\b[^.!?\n]{0,35}\b(code|otp|pin|password|card|verification)\b",
    r"\bno one (from|at) (the |our )?(bank|company|support|team)\b[^.!?\n]{0,25}\b(will )?(ask|need|request)\b[^.!?\n]{0,20}\b(code|otp|pin|password|card)\b",
    r"\bnot even (our|the) (staff|bank|employees)\b",
    r"\bkeep (this|the|your) (code|otp|pin|password) (private|secret|safe)\b",
    r"\bnever tell (anyone|anybody)\b[^.!?\n]{0,25}\b(code|otp|pin|password|card)\b",
    r"\bne (le |la |les )?(partagez|partage|donnez|donne|communiquez|communique|divulguez|divulgue|transmettez|transmets)\b[^.!?\n]{0,30}\b(pas|jamais|a personne|avec personne|avec qui que ce soit)\b",
    r"\bne (partagez|partage|donnez|donne|communiquez|communique|divulguez|divulgue)\b[^.!?\n]{0,25}\b(votre |ton |le |ce )?(code|otp|pin|mot de passe|code de verification|code secret|cvv|numero de carte)\b[^.!?\n]{0,30}\b(pas|jamais|a personne|avec personne)\b",
    r"\bmeme pas (avec )?(notre |le |nos )?(personnel|banque|equipe|staff)\b",
    r"\bnous ne (vous )?demand\w* jamais\b[^.!?\n]{0,30}\b(code|mot de passe|pin|otp|carte)\b",
    r"\bpersonne ne vous demandera (jamais )?(votre |de )?(code|mot de passe|pin|otp)\b",
    r"\b(aucun|notre) (agent|conseiller|employe|membre du personnel)\b[^.!?\n]{0,25}\bne vous demandera\b",
    r"\bne (le |la )?(dis|dites|communique|communiquez|donne|donnez) (jamais |pas )?a personne\b",
    r"\b(ma ta3tihach|ma ta3tihch|ma ta3tiha|mat3tihach|mat3tihch|ma t9olhach|mat9olhach|ma tsifethach|matsifethach|ma tsifthach|ma tsifetch|ma t7kihach)\b",
    r"\b(3omrek|omrek|3omrik|omrik|ma3omrek)\b[^.!?\n]{0,12}\bma\b[^.!?\n]{0,15}\b(ta3ti|ta3tih|ta3tihach|t9ol|t9olli|tsifet|tsift)\b",
    r"\b(7ad ma yatlobk|7atta 7ad ma yatlobk|7ad ma yatlobek|7atta 7ad ma yatlobek)\b[^.!?\n]{0,25}\b(code|otp|pin|mot de passe|code secret)\b",
    r"\b7atta (el bank|el poste|el agent|el bank mte3ek)\b[^.!?\n]{0,20}\bma (yatlobkch|yatlobekch|yatlob)\b",
    r"\b(el bank|el poste)\b[^.!?\n]{0,20}\bma (yatlobkch|yatlobekch) el (code|mot de passe|pin)\b",
    r"(لا تشارك|لا تشاركي|لا تشاركوا|لا تعطي|لا تعطيها|لا تعطيه|لا تقول|لا تقولي|لا تخبر|لا تنشر|لا ترسل)[^.!?\n]{0,25}(الكود|كود|رمز|الرمز|كلمة السر|كلمة المرور|الرقم السري|رمز التحقق|الباسوورد|mot de passe)",
    r"(عمرك|ماتعطي|ما تعطي|ما تعطيش)[^.!?\n]{0,20}(الكود|كود|رمز|الرمز|كلمة السر|كلمة المرور|الرقم السري|رمز التحقق)",
    r"(عمرك|ماتعطي|ما تعطي)[^.!?\n]{0,12}ما[^.!?\n]{0,15}(تعطي|تقول|ترسل|تشارك)",
    r"(لا يطلب|ما يطلب|ولا حد يطلب|حتى موظفي)[^.!?\n]{0,30}(الكود|كود|رمز|كلمة السر|كلمة المرور)",
]

FAMILY_ADDRESS_PATTERNS = [
    r"\b(mom|mommy|mum|mummy|mama|mother|dad|daddy|papa|father|grandma|grandmother|grandpa|grandfather|granny|nana|grandad|mamie|mamy|mami|papy|papi|maman|mere|pere|son|daughter|grandson|granddaughter|nephew|niece|fils|fille|neveu|niece|weld(?:i|ek|ik)?|bent(?:i|ek|ik)?|binti|moman|baba|babi|tata|yemma|3mti|5alti)\b",
    r"(ماما|بابا|يما|امي|ابي|جدتي|جدي|خالتي|عمتي|ابنك|بنتك|حفيدك|حفيدتك|امك|ابوك)",
]

FAMILY_EMERGENCY_PATTERNS = [
    r"\b(new number|changed my number|changed number|my phone (broke|is broken|died|was stolen|lost)|phone broke|lost my phone|using a friend'?s phone|friend'?s (phone|number)|borrowing (a |this )?phone|in (the )?hospital|had an accident|car accident|in trouble|need help|need money|i need you|i need money)\b",
    r"\b(nouveau numero|change de numero|change mon numero|mon telephone est casse|telephone casse|perdu mon telephone|telephone d'un ami|chez un ami|a l'hopital|j'ai eu un accident|accident|besoin d'aide|besoin d'argent|j'ai besoin de toi|j'ai besoin d'argent)\b",
    r"\b(numero jdid|badalt numero|badalt el numero|tel mte3i m7atteb|telfouni t7at|tel mte3i tkhassar|telephone mte3i tdaha|talfoun mte3i mchat|nsta3mel tel sa7bi|tel sa7bi|rani fi l'hopital|fi l'hopital|3malt accident|famma mochkla|m7taj flous|m7taj felous|m7taj m3awna|n7tajek|rani fi mochkla|ab3athli flous)\b",
    r"\b(ab3athli|sifetli|a3tini)\b[^.!?\n]{0,20}\b(flous|felous|floos)\b",
    r"\b(walleti|portefeuille|sac|telephone|telfoun|tel|portable|cartable|chari|karhba)\b[^.!?\n]{0,20}\b(tsar9\w*|tsra9\w*|tser9\w*|mssar9\w*|ser9\w*|vol\w*)\b",
    r"(رقم جديد|بدلت الرقم|تليفوني تخرب|هاتفي تخرب|هاتف صاحبي|تليفون صاحبي|في المستشفى|عملت حادث|حادث|محتاج فلوس|محتاج مساعدة|محتاجك|في مشكلة)",
]

NEGATION_RE = re.compile(
    r"(?:\b(?:never|not|don'?t|do not|does not|no one|nobody|ne|jamais|personne|aucun|mouch|mch|3omrek|omrek)\b|عمرك|ما|لا|مش)"
)

COMPILED_SIGNAL_PATTERNS = {
    name: [re.compile(pattern) for pattern in patterns]
    for name, patterns in SIGNAL_PATTERNS.items()
}
COMPILED_QR_CONTEXT = [re.compile(p) for p in QR_CONTEXT_PATTERNS]
COMPILED_QR_MONEY = [re.compile(p) for p in QR_MONEY_PATTERNS]
COMPILED_QR_RECEIVE = [re.compile(p) for p in QR_RECEIVE_PATTERNS]
COMPILED_INVEST_PROFIT = [re.compile(p) for p in INVEST_PROFIT_PATTERNS]
COMPILED_INVEST_ACTION = [re.compile(p) for p in INVEST_ACTION_PATTERNS]
COMPILED_EARNINGS_WORD = [re.compile(p) for p in EARNINGS_WORD_PATTERNS]
COMPILED_MEL_TELEPHONE = [re.compile(p) for p in MEL_TELEPHONE_PATTERNS]
COMPILED_JOB_CONTEXT = [re.compile(p) for p in JOB_CONTEXT_PATTERNS]
COMPILED_JOB_INCOME = [re.compile(p) for p in JOB_INCOME_PATTERNS]
COMPILED_JOB_FEE = [re.compile(p) for p in JOB_FEE_PATTERNS]
COMPILED_JOB_LIKE_VIDEO = [re.compile(p) for p in JOB_LIKE_VIDEO_PATTERNS]
COMPILED_CODE_ENTER = [re.compile(p) for p in CODE_ENTER_PATTERNS]
COMPILED_CODE_ENTER_SIMPLE = [re.compile(p) for p in CODE_ENTER_SIMPLE_PATTERNS]
COMPILED_CODE_FOLLOWUP = [re.compile(p) for p in CODE_FOLLOWUP_PATTERNS]
COMPILED_CODE_CONTEXT = [re.compile(p) for p in CODE_CONTEXT_PATTERNS]
COMPILED_CODE_PRESENT = [re.compile(p) for p in CODE_PRESENT_PATTERNS]
COMPILED_KEEP_SECRET = [re.compile(p) for p in KEEP_SECRET_PATTERNS]
COMPILED_FAMILY_ADDRESS = [re.compile(p) for p in FAMILY_ADDRESS_PATTERNS]
COMPILED_FAMILY_EMERGENCY = [re.compile(p) for p in FAMILY_EMERGENCY_PATTERNS]


def normalize_text(text: str) -> str:
    text = (text or "").lower()
    text = unicodedata.normalize("NFKD", text)
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    text = re.sub(r"[\u064b-\u065f\u0670\u0640]", "", text)
    text = re.sub(r"[أإآٱ]", "ا", text)
    text = re.sub(r"[’`´]", "'", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


def extract_links(text: str) -> list:
    links = []
    for match in URL_RE.finditer(text or ""):
        link = match.group(0).rstrip(".,;:!?)")
        if link not in links:
            links.append(link)
    return links


_IBAN_RE = re.compile(
    r"\b[A-Za-z]{2}\d{2}(?:[ ]?[A-Za-z0-9]{4}){2,}(?:[ ]?[A-Za-z0-9]{1,3})?\b"
)
_GROUPED_NUMBER_RE = re.compile(r"\+?\d+(?:[ ./-]\d+)+|\d{6,}")


def _mask_grouped_number(match) -> str:
    value = match.group(0)
    digit_count = sum(1 for char in value if char.isdigit())
    return "******" if digit_count >= 6 else value


def redact_text(text: str) -> str:
    redacted = _IBAN_RE.sub("******", text or "")
    return _GROUPED_NUMBER_RE.sub(_mask_grouped_number, redacted)


def _matches_any(compiled_patterns, text: str) -> bool:
    return any(pattern.search(text) for pattern in compiled_patterns)


def _is_negated(text: str, start: int) -> bool:
    segment = text[:start]
    cut = max(segment.rfind("."), segment.rfind("!"), segment.rfind("?"), segment.rfind("\n"))
    segment = segment[cut + 1 :]
    return bool(NEGATION_RE.search(segment))


def _matches_any_unnegated(compiled_patterns, text: str) -> bool:
    for pattern in compiled_patterns:
        for match in pattern.finditer(text):
            if _is_negated(text, match.start()):
                continue
            prefix = text[max(0, match.start() - 20) : match.start()]
            if re.search(r"\b(without|sans)\b", prefix):
                continue
            return True
    return False


def _has_qr_money_request(text: str) -> bool:
    if not _matches_any(COMPILED_QR_CONTEXT, text):
        return False
    if _matches_any(COMPILED_QR_MONEY, text):
        return True
    return _matches_any(COMPILED_QR_RECEIVE, text) and bool(
        re.search(r"\b\d[\d\s,.]*\s*(?:tnd|dt|dinar\w*|dollars?|usd|eur|euros?)\b", text)
    )


def _has_money_multiplication(text: str) -> bool:
    for small_raw, large_raw in MONEY_MULTIPLICATION_RE.findall(text):
        try:
            small = int(re.sub(r"[\s,.]", "", small_raw))
            large = int(re.sub(r"[\s,.]", "", large_raw))
        except ValueError:
            continue
        if large > small:
            return True
    return False


def _has_investment_scam(text: str) -> bool:
    if _has_money_multiplication(text):
        return True
    if re.search(
        r"\b(arbah|erbah|irbah|rbeh|rba7)\b[^.!?\n]{0,20}\b(flous|felous|floos)\b",
        text,
    ):
        return True
    if _matches_any(COMPILED_MEL_TELEPHONE, text) and _matches_any(
        COMPILED_EARNINGS_WORD, text
    ):
        return True
    return _matches_any(COMPILED_INVEST_PROFIT, text) and _matches_any(
        COMPILED_INVEST_ACTION, text
    )


def _has_job_task_scam(text: str) -> bool:
    has_income = _matches_any(COMPILED_JOB_INCOME, text)
    has_fee = _matches_any_unnegated(COMPILED_JOB_FEE, text)
    has_like = _matches_any(COMPILED_JOB_LIKE_VIDEO, text)
    has_context = _matches_any(COMPILED_JOB_CONTEXT, text)
    if has_income and has_fee:
        return True
    if has_like and (has_income or has_fee or has_context):
        return True
    return False


def _is_suspicious_link(url: str) -> bool:
    candidate = url if "://" in url else "http://" + url
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    if not host:
        return True
    bare_host = host[4:] if host.startswith("www.") else host
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host) or ":" in host:
        return True
    if bare_host in SHORTENER_DOMAINS or any(bare_host.endswith("." + d) for d in SHORTENER_DOMAINS):
        return True
    tld = bare_host.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        return True
    if any(word in bare_host for word in SUSPICIOUS_HOST_WORDS) and ("-" in bare_host or tld not in {"com", "org", "net", "tn"}):
        return True
    path = (parsed.path or "").lower()
    if any(word in path for word in LURE_PATH_WORDS):
        return True
    return False


def _has_suspicious_link(text: str):
    for link in extract_links(text):
        if _is_suspicious_link(link):
            return True
    return False


def _has_code_present(text: str) -> bool:
    return _matches_any(COMPILED_CODE_PRESENT, text)


def _has_keep_secret_warning(text: str) -> bool:
    return _matches_any(COMPILED_KEEP_SECRET, text)


def _has_code_request(text: str, suspicious_link_present: bool) -> bool:
    has_code_context = _matches_any(COMPILED_CODE_CONTEXT, text)
    groups = [COMPILED_SIGNAL_PATTERNS["code_request"], COMPILED_CODE_ENTER]
    if suspicious_link_present:
        groups.append(COMPILED_CODE_ENTER_SIMPLE)
    if has_code_context:
        groups.append(COMPILED_CODE_FOLLOWUP)
    for patterns in groups:
        for pattern in patterns:
            for match in pattern.finditer(text):
                if not _is_negated(text, match.start()):
                    return True
    return False


def _has_family_emergency(text: str) -> bool:
    return _matches_any(COMPILED_FAMILY_ADDRESS, text) and _matches_any(COMPILED_FAMILY_EMERGENCY, text)


def _detect_signals(text: str, suspicious_link_present: bool) -> list:
    found = []
    for signal in SIGNAL_ORDER:
        if signal == "code_request":
            matched = _has_code_request(text, suspicious_link_present)
        elif signal == "qr_money_request":
            matched = _has_qr_money_request(text)
        elif signal == "investment_scam":
            matched = _has_investment_scam(text)
        elif signal == "job_task_scam":
            matched = _has_job_task_scam(text)
        elif signal == "suspicious_link":
            matched = suspicious_link_present
        elif signal == "family_emergency":
            matched = _has_family_emergency(text)
        else:
            matched = _matches_any(COMPILED_SIGNAL_PATTERNS[signal], text)
        if matched:
            found.append(signal)
    return found


def _pick_scam_type(signal_set: set, verdict: str) -> str:
    if "code_request" in signal_set:
        return "code_request_scam"
    if "qr_money_request" in signal_set:
        return "qr_payment_scam"
    if "investment_scam" in signal_set:
        return "investment_scam"
    if "job_task_scam" in signal_set:
        return "job_task_scam"
    payment_like = bool(signal_set & PAYMENT_SIGNALS)
    if payment_like and "family_emergency" in signal_set:
        return "family_emergency_scam"
    if payment_like and "impersonation_delivery" in signal_set:
        return "delivery_fee_scam"
    if payment_like and "impersonation_government" in signal_set:
        return "government_scam"
    if payment_like and "impersonation_bank" in signal_set:
        return "bank_impersonation_scam"
    if payment_like and "prize" in signal_set:
        return "prize_scam"
    if payment_like and "secrecy" in signal_set:
        return "secrecy_payment_scam"
    if payment_like and "threat" in signal_set:
        return "threat_payment_scam"
    if "gift_card_crypto" in signal_set:
        return "gift_card_crypto_scam"
    if payment_like:
        return "payment_request"
    if "family_emergency" in signal_set:
        return "family_emergency"
    if "impersonation_delivery" in signal_set:
        return "delivery_impersonation"
    if "impersonation_government" in signal_set:
        return "government_impersonation"
    if "impersonation_bank" in signal_set:
        return "bank_impersonation"
    if "prize" in signal_set:
        return "prize_bait"
    if "threat" in signal_set:
        return "threat"
    if "secrecy" in signal_set:
        return "secrecy_request"
    if "suspicious_link" in signal_set:
        return "suspicious_link"
    if "urgency" in signal_set:
        return "urgency_pressure"
    return "none" if verdict == "LOOKS_SAFE" else "uncertain"


def _reasons_for(signals: list, verdict: str) -> list:
    reason_key = verdict.lower()
    if verdict == "LOOKS_SAFE":
        return [
            "No scam signs found in this message.",
            "Nobody is asking for money, codes, passwords, or fast action.",
            "Still be careful: never share codes with anyone.",
        ]
    signal_reasons = {
        "code_request": "Someone is asking for a code or password. Real banks never ask for this.",
        "qr_money_request": "Someone wants you to scan a QR code to get or send money. This is a common scam.",
        "investment_scam": "Someone promises fast or guaranteed profit. Scammers use fake investments to take your money.",
        "job_task_scam": "Someone offers easy money from home but asks for a fee or tasks first. This is a common job scam.",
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
    }
    ordered = [s for s in SIGNAL_ORDER if s in signals]
    reasons = [signal_reasons[s] for s in ordered[:3]]
    fillers = (
        [
            "Even if it looks real, do not pay and do not share codes.",
            "Stop and check with a family member before you do anything.",
        ]
        if verdict == "SCAM"
        else [
            "If you are not sure, do not reply, do not pay, and do not click.",
            "Show this message to a family member you trust.",
        ]
    )
    for filler in fillers:
        if len(reasons) >= 3:
            break
        reasons.append(filler)
    return reasons[:3]


def analyze_text(text: str, sender=None) -> dict:
    normalized = normalize_text(text)
    suspicious_link_present = _has_suspicious_link(text or "")
    signals = _detect_signals(normalized, suspicious_link_present)

    signal_set = set(signals)
    score = min(100, sum(SIGNAL_WEIGHTS[s] for s in signals))

    code_present = _has_code_present(normalized)
    keep_secret = _has_keep_secret_warning(normalized)

    forced_scam = (
        "code_request" in signal_set
        or bool(signal_set & STRONG_SCAM_SIGNALS)
        or (
            bool(signal_set & PAYMENT_SIGNALS)
            and (
                bool(signal_set & IMPERSONATION_SIGNALS)
                or bool(signal_set & {"secrecy", "threat"})
            )
        )
        or (
            "suspicious_link" in signal_set
            and bool(signal_set & PRESSURE_SIGNALS)
        )
    )

    code_message_is_legit = (
        code_present
        and keep_secret
        and "code_request" not in signal_set
        and not (
            signal_set
            & (
                set(PAYMENT_SIGNALS)
                | set(IMPERSONATION_SIGNALS)
                | set(STRONG_SCAM_SIGNALS)
                | {"threat", "prize", "suspicious_link"}
            )
        )
    )

    if code_message_is_legit:
        signals = []
        signal_set = set()
        score = 0
        verdict = "LOOKS_SAFE"
    elif forced_scam or score >= SCAM_THRESHOLD:
        verdict = "SCAM"
        score = max(score, SCAM_THRESHOLD)
    elif signals and score >= SUSPICIOUS_THRESHOLD:
        verdict = "SUSPICIOUS"
    elif signals:
        verdict = "SUSPICIOUS"
        score = SUSPICIOUS_THRESHOLD
    else:
        verdict = "LOOKS_SAFE"
        score = 0

    scam_type = _pick_scam_type(signal_set, verdict)
    reasons = _reasons_for(signals, verdict)

    return {
        "risk_score": int(score),
        "verdict": verdict,
        "scam_type": scam_type,
        "signals": signals,
        "reasons": reasons,
    }
