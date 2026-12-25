(function () {
  "use strict";

  var STORAGE_KEY = "scamshield_lang";
  var DEVICE_STORAGE_KEY = "scamshield_device_id";
  var THEME_STORAGE_KEY = "scamshield_theme";
  var EMPTY_ALERTS_SVG =
    '<svg class="empty-art" viewBox="0 0 160 110" aria-hidden="true">' +
    '<circle class="empty-art-bg" cx="80" cy="55" r="46"/>' +
    '<rect class="empty-art-line" x="50" y="34" width="60" height="44" rx="9"/>' +
    '<path class="empty-art-line" d="M60 50h40M60 62h26"/>' +
    '<path class="empty-art-accent" d="M116 24l3.5 7 7.5 1-5.5 5 1.5 7.5-7-3.5-7 3.5 1.5-7.5-5.5-5 7.5-1z"/>' +
    "</svg>";
  var DEVICE_ID_PATTERN = /^[A-Za-z0-9-]{16,64}$/;
  var FAMILY_VERDICTS = ["SCAM", "SUSPICIOUS"];
  var MAX_PHOTO_BYTES = 5 * 1024 * 1024;
  var MAX_MESSAGE_CHARS = 5000;
  var MAX_LINK_CHARS = 2000;
  var ALLOWED_PHOTO_TYPES = ["image/png", "image/jpeg", "image/jpg", "image/webp"];
  var ALLOWED_PHOTO_EXTENSIONS = ["png", "jpg", "jpeg", "webp"];
  var ALLOWED_VERDICTS = ["SCAM", "SUSPICIOUS", "LOOKS_SAFE"];
  var VERDICT_CLASSES = ["verdict-scam", "verdict-suspicious", "verdict-safe"];

  var SPEECH_LANG = {
    en: "en-US",
    fr: "fr-FR",
    derja: "ar-TN"
  };

  var VERDICT_WORD_KEYS = {
    SCAM: "verdictWordScam",
    SUSPICIOUS: "verdictWordSuspicious",
    LOOKS_SAFE: "verdictWordSafe"
  };

  var LINK_VERDICT_WORD_KEYS = {
    SCAM: "linkVerdictScam",
    SUSPICIOUS: "linkVerdictSuspicious",
    LOOKS_SAFE: "linkVerdictSafe"
  };

  var TRANSLATIONS = {
    en: {
      tagline: "Before you click, ask the Shield.",
      homeTitle: "What do you want to check?",
      btnMessage: "Check a message",
      btnPhoto: "Add a screenshot",
      btnLink: "Check a link or number",
      btnEmergency: "I already clicked or paid",
      homeNote: "Free and private. No account needed.",
      btnBack: "Back",
      messageTitle: "Check a message or link",
      messageLabel: "Paste the message here",
      messagePlaceholder: "Paste the message here",
      senderLabel: "Sender (optional)",
      senderPlaceholder: "Name or phone number",
      btnCheck: "CHECK",
      messageEmpty: "Please paste the message first.",
      messageTooLong: "This message is too long. Please paste a shorter message.",
      photoTitle: "Add a screenshot",
      btnPickPhoto: "Choose a screenshot",
      photoNoFile: "Please pick a photo first.",
      photoTooBig: "This photo is bigger than 5 MB. Please pick a smaller photo.",
      photoBadType: "Please pick a PNG, JPG or WEBP photo.",
      linkTitle: "Check a link or number",
      linkLabel: "Paste a link or phone number",
      linkPlaceholder: "https://... or +216 ...",
      linkEmpty: "Please paste a link or phone number first.",
      linkTooLong: "This link is too long. Please paste a shorter link.",
      checking: "Checking... wait",
      errorHeadline: "Could not check.",
      errorText: "Do not click anything. Ask family first.",
      btnBackHome: "Back",
      reasonsTitle: "Why?",
      stepsTitle: "What to do",
      linksTitle: "Links in this message",
      btnListen: "Listen",
      btnAnother: "Check another",
      emergencyTitle: "I already clicked or paid",
      emergencyIntro: "Stay calm. Follow these steps.",
      emergencySteps: [
        "Do not panic. It can happen to anyone.",
        "Call your bank now, ask to freeze the card.",
        "Change passwords, starting with email and bank.",
        "Do not answer the scammer again.",
        "Tell a family member. You are not alone."
      ],
      btnFamily: "My family",
      familyTitle: "My family",
      familyIntro: "Set up one trusted person and a secret code word. If a message asks for money, check the code word first.",
      familyTrustedLabel: "Your trusted person",
      btnCallFamily: "Call my family",
      btnFamilyCheckCode: "Check a code word",
      btnFamilyChange: "Change family or code word",
      familyNotSet: "No family member saved yet. Set up your trusted person now.",
      btnFamilyStart: "Set up my family",
      familyLoadFailed: "Could not load your family. Please try again.",
      familySetupTitle: "Set up your family",
      familyNameLabel: "Trusted person's name",
      familyNamePlaceholder: "For example: My son Ahmed",
      familyPhoneLabel: "Their phone number",
      familyPhonePlaceholder: "For example: +216 20 123 456",
      familyCodeLabel: "Secret code word (3 to 40 characters)",
      familyCodePlaceholder: "A word only your family knows",
      familySetupNote: "Your code word is stored scrambled, never in plain text. Never send it in a message.",
      btnFamilySave: "SAVE",
      familyNameEmpty: "Please write the person's name.",
      familyNameLong: "This name is too long (60 characters maximum).",
      familyPhoneBad: "Please enter a valid phone number (6 to 20 digits).",
      familyCodeBad: "The code word must be 3 to 40 characters.",
      familySaveFailed: "Could not save. Please try again.",
      familyNeedSetup: "Set up your family and code word first, then press Alert my family again.",
      familySuccessTitle: "Family saved",
      familySuccessText: "The code word is stored scrambled. Share it with your family only by voice, never in a message.",
      btnFamilyDone: "Back to my family",
      familyVerifyTitle: "Check a code word",
      familyVerifyIntro: "Ask the caller for the code word. Type it here to check it.",
      familyVerifyLabel: "Code word",
      familyVerifyPlaceholder: "Type the code word here",
      btnFamilyVerify: "CHECK CODE WORD",
      familyVerifyEmpty: "Please type the code word first.",
      familyVerifyFailed: "Could not check right now. Call your family on their real number.",
      familyVerifyTooMany: "Too many wrong tries. Wait 10 minutes, then call your family on their real number.",
      familyVerifyNotReady: "Family is not set up yet.",
      familyResultCorrect: "CORRECT",
      familyResultWrong: "WRONG",
      btnFamilyResultBack: "Back to my family",
      btnAlertFamily: "Alert my family",
      familyAlertFailed: "Could not send the alert. Call your family on their real number now.",
      navHome: "Home",
      navLearn: "Learn",
      navCommunity: "Community",
      navFamily: "Family",
      learnTitle: "Learn",
      learnIntro: "Practice spotting scams with simple examples. You will see the answer after you choose.",
      trainingMessageLabel: "Is this a scam?",
      btnTrainScam: "SCAM",
      btnTrainSafe: "LOOKS SAFE",
      statScore: "Score",
      statAnswered: "Answered",
      statCorrect: "Correct",
      trainingLoading: "Loading an example...",
      trainingLoadFailed: "Could not load an example. Please try again.",
      trainingProgressFailed: "Could not load your progress.",
      trainingCorrectLabel: "Correct!",
      trainingWrongLabel: "Not quite.",
      trainingAnswerIs: "Correct answer:",
      trainingNext: "Next",
      trainingAnswerFailed: "Could not check your answer. Please try again.",
      trainingNoExample: "Please wait for an example first.",
      communityTitle: "Community",
      communityIntro: "See recent scam warnings from the community. They never contain personal data.",
      communityExamplesBadge: "Example",
      communityLoadFailed: "Could not load community alerts. Please try again.",
      communityNoAlerts: "No alerts yet.",
      communityReportTitle: "Report a scam type",
      communityReportLabel: "Scam type",
      communityReportSubmit: "Report scam type",
      communityReportSuccess: "Thank you. The scam type was reported without any personal data.",
      communityReportFailed: "Could not send your report. Please try again.",
      communityDateLabel: "Date",
      typeBankPhishing: "Bank phishing",
      typeDeliveryScam: "Delivery scam",
      typePrizeScam: "Prize scam",
      typeFamilyImpersonation: "Family impersonation",
      typeGiftCardScam: "Gift card scam",
      typeGovernmentImpersonation: "Government impersonation",
      typeInvestmentScam: "Investment scam",
      typeJobScam: "Job scam",
      typeTechSupportScam: "Tech support scam",
      typeMarketplaceScam: "Marketplace scam",
      typeOther: "Other scam",
      btnPrivacy: "Privacy",
      wakeupNote: "One moment... if the app is waking up, this can take up to a minute. Please wait and do not close the app.",
      privacyTitle: "Privacy",
      privacyScreenshots: "Screenshots are processed to read the message and are never stored.",
      privacyKept: "We keep only minimal data: your family circle (trusted contact and hashed code word), the verdict and scam type for alerts, training progress, and the scam type you report in the community.",
      privacyNoSell: "We never sell your data. Community reports store only the scam type, date, and language, never message text, phone numbers, links, names, or codes.",
      privacyCodes: "Code words are stored only as salted hashes. Codes and card numbers are redacted before storage.",
      privacyHelp: "The verdict is help to protect you. It is not a guarantee that a message or link is safe; if we are not sure, we say SUSPICIOUS.",
      navCheck: "Check",
      navEmergency: "Emergency",
      navPrivacy: "Privacy",
      homeEyebrow: "FREE FAMILY SCAM CHECKER",
      quickActionsTitle: "Choose how to check",
      quickPasteDesc: "Paste any message you received.",
      quickLinkDesc: "Check a link or phone number before opening it.",
      quickPhotoDesc: "Upload a screenshot and we will read it.",
      homeAlertsTitle: "Recent community alerts",
      homeAlertsLoading: "Loading recent alerts...",
      homeAlertsViewAll: "View all community alerts",
      homeFamilyTitle: "Your family circle",
      homeFamilyEmpty: "Add one trusted person and a secret code word.",
      homeFamilyReady: "Trusted person: {name}",
      checkIntro: "Paste a message, add a screenshot, or paste a link. We look for common scam signs.",
      photoDropHint: "PNG, JPG or WEBP · up to 5 MB",
      btnCheckPhoto: "Check photo",
      btnCheckLink: "Check link",
      howItWorksTitle: "How it works",
      howStep1Title: "Paste or upload",
      howStep1: "Add the message, link, or screenshot you want to check.",
      howStep2Title: "We look for warning signs",
      howStep2: "We check known scam patterns, risky links, and suspicious sender details.",
      howStep3Title: "See what to do next",
      howStep3: "You get a clear verdict, simple reasons, and next steps.",
      loadingStep1: "Reading the message...",
      loadingStep2: "Checking the link...",
      loadingStep3: "Looking for scam signs...",
      familyCodeCardTitle: "Secret code word",
      familyPreviewTitle: "Alert preview",
      familyPreviewBadge: "SCAM",
      familyPreviewType: "Bank phishing",
      familyPreviewNote: "Family alerts show only the verdict and scam type — never message text, links, or codes.",
      emergencyCallBank: "Call bank",
      emergencyBlockCard: "Block card",
      emergencyActionNote: "Use the phone number on the back of your bank card. Never call a number from the suspicious message.",
      learnProgressLabel: "Practice progress",
      rateLimitMessage: "Too many checks in a short time. Please wait one minute and try again.",
      heroHeadline: "Check before you click.",
      heroSubline: "Paste a message, link, or screenshot and see clearly if it looks like a scam — in seconds.",
      heroCta: "Check a message now",
      trustLabel: "Good to know",
      trustFree: "Free",
      trustNoAccount: "No account",
      trustNoScreenshots: "Screenshots never stored",
      demoTitle: "Try an example",
      demoIntro: "Tap one to see a verdict in 5 seconds. These examples are invented.",
      demoBadgeScam: "SCAM",
      demoBadgeSafe: "LOOKS SAFE",
      demoBankTitle: "Bank code scam",
      demoBankPreview: "“Send us the SMS code to unlock your account.”",
      demoFamilyTitle: "Family money scam",
      demoFamilyPreview: "“Mom, new number, send money for the hospital.”",
      demoSafeTitle: "Safe family message",
      demoSafePreview: "“Hi, this is your daughter. I am home safely.”",
      demoRunHint: "Tap to check",
      demoBankText: "URGENT: Your bank account is blocked. Send us the 6-digit code you received by SMS to unlock it now.",
      demoBankSender: "Bank Security",
      demoFamilyText: "Mom, it's me. I lost my phone, this is my new number. I need 300 DT urgently for the hospital. Don't tell Dad.",
      demoFamilySender: "Unknown number",
      demoSafeText: "Hi, this is your daughter. I arrived home safely. We will eat dinner at 7 like usual. See you soon!",
      demoSafeSender: "Family",
      riskLabel: "Risk level",
      riskHigh: "High",
      riskMedium: "Medium",
      riskLow: "Low",
      themeToggle: "Dark mode",
      btnInstall: "Install app",
      footerMade: "Made to protect families.",
      footerPrivacy: "Privacy",
      toastClose: "Close",
      toastFamilyAlert: "Family alert opened. Call them on a number you know.",
      toastReportSent: "Thank you. Your report was sent with no personal data.",
      toastInstalled: "ScamShield is installed.",
      brandFamily: "Family",
      metaDescription: "ScamShield Family - before you click, ask the Shield.",
      navMainLabel: "Main navigation",
      languageLabel: "Language",
      langEnglish: "English",
      langFrench: "Français",
      langDerja: "Derja",
      moreTitle: "More",
      moreClose: "Close",
      moreNavLabel: "More navigation",
      verdictWordScam: "SCAM",
      verdictWordSuspicious: "BE CAREFUL",
      verdictWordSafe: "NO OBVIOUS SIGNS",
      linkVerdictScam: "Danger",
      linkVerdictSuspicious: "Be careful",
      linkVerdictSafe: "No obvious signs"
    },
    fr: {
      tagline: "Avant de cliquer, demandez au Bouclier.",
      homeTitle: "Que voulez-vous vérifier ?",
      btnMessage: "Vérifier un message",
      btnPhoto: "Ajouter une capture d'écran",
      btnLink: "Vérifier un lien ou un numéro",
      btnEmergency: "J'ai déjà cliqué ou payé",
      homeNote: "Gratuit et privé. Aucun compte nécessaire.",
      btnBack: "Retour",
      messageTitle: "Vérifier un message ou un lien",
      messageLabel: "Collez le message ici",
      messagePlaceholder: "Collez le message ici",
      senderLabel: "Expéditeur (optionnel)",
      senderPlaceholder: "Nom ou numéro de téléphone",
      btnCheck: "VÉRIFIER",
      messageEmpty: "Collez d'abord le message.",
      messageTooLong: "Ce message est trop long. Collez un message plus court.",
      photoTitle: "Ajouter une capture d'écran",
      btnPickPhoto: "Choisir une capture d'écran",
      photoNoFile: "Choisissez d'abord une photo.",
      photoTooBig: "Cette photo dépasse 5 Mo. Choisissez une photo plus petite.",
      photoBadType: "Choisissez une photo PNG, JPG ou WEBP.",
      linkTitle: "Vérifier un lien ou un numéro",
      linkLabel: "Collez un lien ou un numéro",
      linkPlaceholder: "https://... ou +216 ...",
      linkEmpty: "Collez d'abord un lien ou un numéro.",
      linkTooLong: "Ce lien est trop long. Collez un lien plus court.",
      checking: "Vérification... attendez",
      errorHeadline: "Impossible de vérifier.",
      errorText: "Ne cliquez sur rien. Demandez d'abord à un proche.",
      btnBackHome: "Retour",
      reasonsTitle: "Pourquoi ?",
      stepsTitle: "Que faire",
      linksTitle: "Liens dans ce message",
      btnListen: "Écouter",
      btnAnother: "Vérifier autre chose",
      emergencyTitle: "J'ai déjà cliqué ou payé",
      emergencyIntro: "Restez calme. Suivez ces étapes.",
      emergencySteps: [
        "Ne paniquez pas. Cela peut arriver à tout le monde.",
        "Appelez votre banque maintenant et demandez à bloquer la carte.",
        "Changez vos mots de passe, en commençant par l'e-mail et la banque.",
        "Ne répondez plus à l'arnaqueur.",
        "Parlez-en à un proche. Vous n'êtes pas seul."
      ],
      btnFamily: "Ma famille",
      familyTitle: "Ma famille",
      familyIntro: "Enregistrez une personne de confiance et un code secret. Si un message demande de l'argent, vérifiez d'abord le code secret.",
      familyTrustedLabel: "Votre personne de confiance",
      btnCallFamily: "Appeler ma famille",
      btnFamilyCheckCode: "Vérifier un code secret",
      btnFamilyChange: "Modifier la famille ou le code secret",
      familyNotSet: "Aucun proche enregistré. Configurez votre personne de confiance maintenant.",
      btnFamilyStart: "Configurer ma famille",
      familyLoadFailed: "Impossible de charger votre famille. Réessayez.",
      familySetupTitle: "Configurer votre famille",
      familyNameLabel: "Nom de la personne de confiance",
      familyNamePlaceholder: "Par exemple : Mon fils Ahmed",
      familyPhoneLabel: "Son numéro de téléphone",
      familyPhonePlaceholder: "Par exemple : +216 20 123 456",
      familyCodeLabel: "Code secret (3 à 40 caractères)",
      familyCodePlaceholder: "Un mot que seule votre famille connaît",
      familySetupNote: "Votre code secret est enregistré brouillé, jamais en clair. Ne l'envoyez jamais dans un message.",
      btnFamilySave: "ENREGISTRER",
      familyNameEmpty: "Écrivez d'abord le nom de la personne.",
      familyNameLong: "Ce nom est trop long (60 caractères maximum).",
      familyPhoneBad: "Entrez un numéro de téléphone valide (6 à 20 chiffres).",
      familyCodeBad: "Le code secret doit contenir 3 à 40 caractères.",
      familySaveFailed: "Impossible d'enregistrer. Réessayez.",
      familyNeedSetup: "Configurez d'abord votre famille et votre code secret, puis appuyez de nouveau sur Alerter ma famille.",
      familySuccessTitle: "Famille enregistrée",
      familySuccessText: "Le code secret est enregistré brouillé. Partagez-le avec votre famille seulement de vive voix, jamais dans un message.",
      btnFamilyDone: "Retour à ma famille",
      familyVerifyTitle: "Vérifier un code secret",
      familyVerifyIntro: "Demandez le code secret à la personne qui appelle. Tapez-le ici pour le vérifier.",
      familyVerifyLabel: "Code secret",
      familyVerifyPlaceholder: "Tapez le code secret ici",
      btnFamilyVerify: "VÉRIFIER LE CODE",
      familyVerifyEmpty: "Tapez d'abord le code secret.",
      familyVerifyFailed: "Vérification impossible maintenant. Appelez votre famille sur son vrai numéro.",
      familyVerifyTooMany: "Trop d'essais faux. Attendez 10 minutes, puis appelez votre famille sur son vrai numéro.",
      familyVerifyNotReady: "La famille n'est pas encore configurée.",
      familyResultCorrect: "CORRECT",
      familyResultWrong: "FAUX",
      btnFamilyResultBack: "Retour à ma famille",
      btnAlertFamily: "Alerter ma famille",
      familyAlertFailed: "Impossible d'envoyer l'alerte. Appelez votre famille sur son vrai numéro maintenant.",
      navHome: "Accueil",
      navLearn: "Apprendre",
      navCommunity: "Communauté",
      navFamily: "Famille",
      learnTitle: "Apprendre",
      learnIntro: "Entraînez-vous à repérer les arnaques avec des exemples simples. La réponse s'affiche après votre choix.",
      trainingMessageLabel: "Est-ce une arnaque ?",
      btnTrainScam: "ARNAQUE",
      btnTrainSafe: "SEMBLE SÛR",
      statScore: "Score",
      statAnswered: "Répondu",
      statCorrect: "Correct",
      trainingLoading: "Chargement d'un exemple...",
      trainingLoadFailed: "Impossible de charger un exemple. Réessayez.",
      trainingProgressFailed: "Impossible de charger votre progression.",
      trainingCorrectLabel: "Correct !",
      trainingWrongLabel: "Pas tout à fait.",
      trainingAnswerIs: "Bonne réponse :",
      trainingNext: "Suivant",
      trainingAnswerFailed: "Impossible de vérifier votre réponse. Réessayez.",
      trainingNoExample: "Attendez d'abord un exemple.",
      communityTitle: "Communauté",
      communityIntro: "Voyez les avertissements d'arnaque récents de la communauté. Ils ne contiennent jamais de données personnelles.",
      communityExamplesBadge: "Exemple",
      communityLoadFailed: "Impossible de charger les alertes de la communauté. Réessayez.",
      communityNoAlerts: "Aucune alerte pour le moment.",
      communityReportTitle: "Signaler un type d'arnaque",
      communityReportLabel: "Type d'arnaque",
      communityReportSubmit: "Signaler le type d'arnaque",
      communityReportSuccess: "Merci. Le type d'arnaque a été signalé sans aucune donnée personnelle.",
      communityReportFailed: "Impossible d'envoyer votre signalement. Réessayez.",
      communityDateLabel: "Date",
      typeBankPhishing: "Hameçonnage bancaire",
      typeDeliveryScam: "Arnaque livraison",
      typePrizeScam: "Arnaque au prix",
      typeFamilyImpersonation: "Usurpation d'un proche",
      typeGiftCardScam: "Arnaque carte cadeau",
      typeGovernmentImpersonation: "Usurpation de l'État",
      typeInvestmentScam: "Arnaque investissement",
      typeJobScam: "Arnaque emploi",
      typeTechSupportScam: "Faux support informatique",
      typeMarketplaceScam: "Arnaque entre particuliers",
      typeOther: "Autre arnaque",
      btnPrivacy: "Confidentialité",
      wakeupNote: "Un instant... l'application est peut-être en train de démarrer. Cela peut prendre jusqu'à une minute. Patientez et ne fermez pas l'application.",
      privacyTitle: "Confidentialité",
      privacyScreenshots: "Les captures d'écran sont traitées pour lire le message et ne sont jamais enregistrées.",
      privacyKept: "Nous gardons seulement des données minimales : votre cercle familial (proche de confiance et code secret brouillé), le verdict et le type d'arnaque pour les alertes, votre progression d'entraînement et le type d'arnaque signalé dans la communauté.",
      privacyNoSell: "Nous ne vendons jamais vos données. Les signalements communautaires gardent seulement le type d'arnaque, la date et la langue, jamais le texte, les numéros, les liens, les noms ou les codes.",
      privacyCodes: "Les codes secrets sont enregistrés seulement sous forme de hachage salé. Les codes et numéros de carte sont effacés avant l'enregistrement.",
      privacyHelp: "Le verdict est une aide pour vous protéger. Ce n'est pas une garantie qu'un message ou un lien est sûr ; en cas de doute, nous disons SUSPECT.",
      navCheck: "Vérifier",
      navEmergency: "Urgence",
      navPrivacy: "Confidentialité",
      homeEyebrow: "VÉRIFICATEUR FAMILIAL GRATUIT",
      quickActionsTitle: "Choisissez comment vérifier",
      quickPasteDesc: "Collez n'importe quel message reçu.",
      quickLinkDesc: "Vérifiez un lien ou un numéro avant de l'ouvrir.",
      quickPhotoDesc: "Ajoutez une capture d'écran, nous la lisons.",
      homeAlertsTitle: "Alertes récentes de la communauté",
      homeAlertsLoading: "Chargement des alertes récentes...",
      homeAlertsViewAll: "Voir toutes les alertes de la communauté",
      homeFamilyTitle: "Votre cercle familial",
      homeFamilyEmpty: "Ajoutez une personne de confiance et un code secret.",
      homeFamilyReady: "Personne de confiance : {name}",
      checkIntro: "Collez un message, ajoutez une capture d'écran ou collez un lien. Nous cherchons les signes d'arnaque courants.",
      photoDropHint: "PNG, JPG ou WEBP · jusqu'à 5 Mo",
      btnCheckPhoto: "Vérifier la photo",
      btnCheckLink: "Vérifier le lien",
      howItWorksTitle: "Comment ça marche",
      howStep1Title: "Collez ou ajoutez",
      howStep1: "Ajoutez le message, le lien ou la capture d'écran à vérifier.",
      howStep2Title: "Nous cherchons les signes d'alerte",
      howStep2: "Nous vérifions les schémas d'arnaque connus, les liens à risque et les expéditeurs suspects.",
      howStep3Title: "Voyez quoi faire ensuite",
      howStep3: "Vous obtenez un verdict clair, des raisons simples et les prochaines étapes.",
      loadingStep1: "Lecture du message...",
      loadingStep2: "Vérification du lien...",
      loadingStep3: "Recherche de signes d'arnaque...",
      familyCodeCardTitle: "Code secret",
      familyPreviewTitle: "Aperçu de l'alerte",
      familyPreviewBadge: "ARNAQUE",
      familyPreviewType: "Hameçonnage bancaire",
      familyPreviewNote: "Les alertes familiales montrent seulement le verdict et le type d'arnaque — jamais le texte, les liens ou les codes.",
      emergencyCallBank: "Appeler la banque",
      emergencyBlockCard: "Bloquer la carte",
      emergencyActionNote: "Utilisez le numéro au dos de votre carte bancaire. N'appelez jamais un numéro écrit dans le message suspect.",
      learnProgressLabel: "Progression de l'entraînement",
      rateLimitMessage: "Trop de vérifications en peu de temps. Attendez une minute puis réessayez.",
      heroHeadline: "Vérifiez avant de cliquer.",
      heroSubline: "Collez un message, un lien ou une capture d'écran et voyez clairement si cela ressemble à une arnaque — en quelques secondes.",
      heroCta: "Vérifier un message maintenant",
      trustLabel: "Bon à savoir",
      trustFree: "Gratuit",
      trustNoAccount: "Aucun compte",
      trustNoScreenshots: "Captures jamais enregistrées",
      demoTitle: "Essayez un exemple",
      demoIntro: "Touchez-en un pour voir un verdict en 5 secondes. Ces exemples sont inventés.",
      demoBadgeScam: "ARNAQUE",
      demoBadgeSafe: "SEMBLE SÛR",
      demoBankTitle: "Arnaque au code bancaire",
      demoBankPreview: "« Envoyez-nous le code SMS pour débloquer votre compte. »",
      demoFamilyTitle: "Arnaque à l'argent de la famille",
      demoFamilyPreview: "« Maman, nouveau numéro, envoie de l'argent pour l'hôpital. »",
      demoSafeTitle: "Message familial sûr",
      demoSafePreview: "« Bonjour, c'est ta fille. Je suis bien arrivée. »",
      demoRunHint: "Touchez pour vérifier",
      demoBankText: "URGENT : Votre compte bancaire est bloqué. Envoyez-nous le code à 6 chiffres reçu par SMS pour le débloquer maintenant.",
      demoBankSender: "Sécurité banque",
      demoFamilyText: "Maman, c'est moi. J'ai perdu mon téléphone, c'est mon nouveau numéro. J'ai besoin de 300 DT tout de suite pour l'hôpital. Ne dis rien à Papa.",
      demoFamilySender: "Numéro inconnu",
      demoSafeText: "Bonjour, c'est ta fille. Je suis bien arrivée à la maison. On mange à 19h comme d'habitude. À bientôt !",
      demoSafeSender: "Famille",
      riskLabel: "Niveau de risque",
      riskHigh: "Élevé",
      riskMedium: "Moyen",
      riskLow: "Faible",
      themeToggle: "Mode sombre",
      btnInstall: "Installer l'application",
      footerMade: "Fait pour protéger les familles.",
      footerPrivacy: "Confidentialité",
      toastClose: "Fermer",
      toastFamilyAlert: "Alerte familiale ouverte. Appelez votre proche sur un numéro que vous connaissez.",
      toastReportSent: "Merci. Votre signalement a été envoyé sans donnée personnelle.",
      toastInstalled: "ScamShield est installé.",
      brandFamily: "Famille",
      metaDescription: "ScamShield Family - avant de cliquer, demandez au Bouclier.",
      navMainLabel: "Navigation principale",
      languageLabel: "Langue",
      langEnglish: "English",
      langFrench: "Français",
      langDerja: "Derja",
      moreTitle: "Plus",
      moreClose: "Fermer",
      moreNavLabel: "Plus de navigation",
      verdictWordScam: "ARNAQUE",
      verdictWordSuspicious: "ATTENTION",
      verdictWordSafe: "AUCUN SIGNE ÉVIDENT",
      linkVerdictScam: "Dangereux",
      linkVerdictSuspicious: "Attention",
      linkVerdictSafe: "Aucun signe évident"
    },
    derja: {
      tagline: "9bal ma tnzel, se2el el Shield.",
      homeTitle: "Chnoua theb tverifi?",
      btnMessage: "Verifi message",
      btnPhoto: "Zid taswira",
      btnLink: "Verifi lien wala numero",
      btnEmergency: "Klikit wala khallast",
      homeNote: "Bla flous w ma testa7elch tsajjel. Khousousi.",
      btnBack: "Rja3",
      messageTitle: "Verifi message wala lien",
      messageLabel: "Paste el message houni",
      messagePlaceholder: "Paste el message houni",
      senderLabel: "Chkoun b3athou (ikhtiyari)",
      senderPlaceholder: "Ism wala numero",
      btnCheck: "VERIFI",
      messageEmpty: "Paste el message 9bal.",
      messageTooLong: "El message twil barcha. Paste message a9sar.",
      photoTitle: "Zid taswira",
      btnPickPhoto: "Ekhtar taswira",
      photoNoFile: "Ekhtar taswira 9bal.",
      photoTooBig: "Taswira kbira aktar men 5 MB. Ekhtar taswira sghira.",
      photoBadType: "Ekhtar taswira PNG, JPG wala WEBP.",
      linkTitle: "Verifi lien wala numero",
      linkLabel: "Paste lien wala numero",
      linkPlaceholder: "https://... wala +216 ...",
      linkEmpty: "Paste lien wala numero 9bal.",
      linkTooLong: "El lien twil barcha. Paste lien a9sar.",
      checking: "Kan verifi... chwaya sbr",
      errorHeadline: "Ma njemnach nverifiw.",
      errorText: "Ma tnzel 3la hatta 7aja. Se2el 3ayltik 9bal.",
      btnBackHome: "Rja3",
      reasonsTitle: "3lech?",
      stepsTitle: "Chnoua ta3mel",
      linksTitle: "El links fi el message",
      btnListen: "Sma3",
      btnAnother: "Verifi 7aja okhra",
      emergencyTitle: "Klikit wala khallast",
      emergencyIntro: "Koun hedhi. A3mel el khotouat hadhi.",
      emergencySteps: [
        "Ma tpanikich. Haja tsir l'kol chad.",
        "3ayet lel bank tawwa w 9ollhom ybloquiw el kart.",
        "Baddel el code secret mte3ek, 9bal el email w el bank.",
        "Ma tjawebch el scammer 3awd.",
        "9oll 7ad men 3ayltik. Mouch wa7dek."
      ],
      btnFamily: "3aylti",
      familyTitle: "3aylti",
      familyIntro: "Sajel chakhs wa7ed thi9a w code word sirri. Ken message yatleb flous, verifi el code word 9bal.",
      familyTrustedLabel: "El chakhs el thi9a mte3ek",
      btnCallFamily: "3ayet l'3aylti",
      btnFamilyCheckCode: "Verifi code word",
      btnFamilyChange: "Baddel 3ayla wala code word",
      familyNotSet: "Mazel ma sajeltech 7ad men 3ayltik. Sajjel el chakhs el thi9a tawwa.",
      btnFamilyStart: "Sajjel 3aylti",
      familyLoadFailed: "Ma njemnach nchargiw 3ayltik. 3awed jarreb.",
      familySetupTitle: "Sajjel 3ayltik",
      familyNameLabel: "Ism el chakhs el thi9a",
      familyNamePlaceholder: "Mathalan: Weldy Ahmed",
      familyPhoneLabel: "Numero telifoun mte3ou",
      familyPhonePlaceholder: "Mathalan: +216 20 123 456",
      familyCodeLabel: "Code word sirri (3 7atta 40 7arf)",
      familyCodePlaceholder: "Kelma ta3refha 3ayltik bark",
      familySetupNote: "El code word mte3ek yetsajel mkhallat, 7atta 7ad ma y9rah. Ma tsifetouch 3omrek fi message.",
      btnFamilySave: "SAJEL",
      familyNameEmpty: "Ekteb ism el chakhs 9bal.",
      familyNameLong: "El ism twil barcha (akthar men 60 7arf).",
      familyPhoneBad: "Ekteb numero telifoun sa7i7 (6 7atta 20 ra9m).",
      familyCodeBad: "El code word lezmou 3 7atta 40 7arf.",
      familySaveFailed: "Ma njemnach nsajlou. 3awed jarreb.",
      familyNeedSetup: "Sajjel 3ayltik w el code word 9bal, w ba3d a3mel tanbih l'3ayltik.",
      familySuccessTitle: "El 3ayla tsajlet",
      familySuccessText: "El code word yetsajel mkhallat. 9ollou l'3ayltik bel klem bark, mouch fi message.",
      btnFamilyDone: "Rja3 l'3aylti",
      familyVerifyTitle: "Verifi code word",
      familyVerifyIntro: "Es2el el chakhs elli 3ayetlek 3al code word. Ektebou houni bech tverifih.",
      familyVerifyLabel: "Code word",
      familyVerifyPlaceholder: "Ekteb el code word houni",
      btnFamilyVerify: "VERIFI EL CODE",
      familyVerifyEmpty: "Ekteb el code word 9bal.",
      familyVerifyFailed: "Ma njemnach nverifiw tawwa. 3ayet l'3ayltik 3al numero 7a9i9i mte3hom.",
      familyVerifyTooMany: "Barcha jarayeb ghalta. Stanna 10 d9a2e9, w ba3d 3ayet l'3ayltik 3al numero 7a9i9i mte3hom.",
      familyVerifyNotReady: "El 3ayla mazel ma tsajeltech.",
      familyResultCorrect: "SA7I7",
      familyResultWrong: "GHALET",
      btnFamilyResultBack: "Rja3 l'3aylti",
      btnAlertFamily: "Nebbeh 3aylti",
      familyAlertFailed: "Ma njemnach nsifto et-tanbih. 3ayet l'3ayltik 3al numero 7a9i9i tawwa.",
      navHome: "Dar",
      navLearn: "T3allem",
      navCommunity: "El 7oma",
      navFamily: "3aylti",
      learnTitle: "T3allem",
      learnIntro: "T3allem t3ref el scams b'amthila sahlin. El jawab ybane ba3d ma tkhtar.",
      trainingMessageLabel: "Hedha scam?",
      btnTrainScam: "SCAM",
      btnTrainSafe: "YBAN SALIM",
      statScore: "No9at",
      statAnswered: "Jweb",
      statCorrect: "Sa7i7",
      trainingLoading: "Kan nchargiw methal...",
      trainingLoadFailed: "Ma njemnach nchargiw methal. 3awed jarreb.",
      trainingProgressFailed: "Ma njemnach nchargiw et-ta9addom mte3ek.",
      trainingCorrectLabel: "Sa7i7!",
      trainingWrongLabel: "Mouch 7a9 el jawab.",
      trainingAnswerIs: "El jawab el sa7i7:",
      trainingNext: "Li jey",
      trainingAnswerFailed: "Ma njemnach nverifiw el jawab mte3ek. 3awed jarreb.",
      trainingNoExample: "Stanna chwaya 3al methal 9bal.",
      communityTitle: "El 7oma",
      communityIntro: "Chouf et-tanbihat el jdad mte3 el scams men el 7oma. 3omrhom ma fihom ma3loumat khousousiya.",
      communityExamplesBadge: "Methal",
      communityLoadFailed: "Ma njemnach nchargiw et-tanbihat mte3 el 7oma. 3awed jarreb.",
      communityNoAlerts: "Mazel ma fammach tanbihat.",
      communityReportTitle: "Balagh 3al nou3 el scam",
      communityReportLabel: "Nou3 el scam",
      communityReportSubmit: "Balagh 3al nou3 el scam",
      communityReportSuccess: "Chokran. Nou3 el scam tsajel bla hatta ma3louma khousousiya.",
      communityReportFailed: "Ma njemnach nsifto el balagh. 3awed jarreb.",
      communityDateLabel: "Tari5",
      typeBankPhishing: "Phishing mte3 bank",
      typeDeliveryScam: "Scam mte3 wasl",
      typePrizeScam: "Scam mte3 jawayez",
      typeFamilyImpersonation: "Y3amel rou7ou 3ayla",
      typeGiftCardScam: "Scam mte3 kart hadiya",
      typeGovernmentImpersonation: "Y3amel rou7ou dawla",
      typeInvestmentScam: "Scam mte3 istithmar",
      typeJobScam: "Scam khedma",
      typeTechSupportScam: "Support fake mte3 PC",
      typeMarketplaceScam: "Scam bin nass",
      typeOther: "Scam akher",
      btnPrivacy: "Khousousiya",
      wakeupNote: "Chwaya sbr... el app tnejem tkoun mazel tefye9. Haja tnejem tekhdem 7atta d9i9a. Stanna w ma tsekkarch el app.",
      privacyTitle: "Khousousiya",
      privacyScreenshots: "Taswirat ech-chan yetraitiw bech n9raw el message w 3omrhom ma yetsajlou.",
      privacyKept: "Ma n7afdou ken ma3loumat 9lila: dayra 3ayltik (chakhs thi9a w kelmet es-serr mkhamma), el verdict w nou3 el scam lel tanbihat, ta9addom mte3 t3allom, w nou3 el scam elli treportih fi el 7oma.",
      privacyNoSell: "3omrek ma nbi3ou ma3loumat mte3ek. El balaghat fi el 7oma y7afdou ken nou3 el scam, et-tari5, w el lougha, mouch el message, numero, lien, ism, wala code.",
      privacyCodes: "El codes secrets yetsajlou ken 3al chkel hash m3a sel. El codes w numeros mte3 kart yemchiw 9bal ma yetsajlou.",
      privacyHelp: "El verdict hadha 3awn bech y7mik. Mouch ma3nah elli el message wala lien salim; ken mouch mut2akked, n9oulou RAD BALAK (SUSPICIOUS).",
      navCheck: "Chouf",
      navEmergency: "Mosta3jel",
      navPrivacy: "Khousousiya",
      homeEyebrow: "MOTAH9I9 3AYLI BLA FLOUS",
      quickActionsTitle: "Khtar kifech tverifi",
      quickPasteDesc: "Elsek ay message 9baltou.",
      quickLinkDesc: "Verifi lien wala numero 9bal ma t7ellou.",
      quickPhotoDesc: "Zid taswira w n9rawha.",
      homeAlertsTitle: "Tanbihat jdad mte3 el 7oma",
      homeAlertsLoading: "Kan nchargiw et-tanbihat...",
      homeAlertsViewAll: "Chouf kol et-tanbihat mte3 el 7oma",
      homeFamilyTitle: "Dayra 3ayltik",
      homeFamilyEmpty: "Zid chakhs wa7ed thi9a w code word sirri.",
      homeFamilyReady: "El chakhs el thi9a: {name}",
      checkIntro: "Paste message, zid taswira, wala paste lien. Nchoufou 3alama mte3 scam el m3a3roufin.",
      photoDropHint: "PNG, JPG wala WEBP · 7atta 5 MB",
      btnCheckPhoto: "Chouf et-taswira",
      btnCheckLink: "Chouf el lien",
      howItWorksTitle: "Kifech tekhdem",
      howStep1Title: "Paste wala zid",
      howStep1: "Zid el message, el lien, wala taswira elli theb tverifiha.",
      howStep2Title: "Nchoufou 3alama el khatar",
      howStep2: "Nchoufou el patterns mte3 scam el m3a3roufin, el links el khatrin, w el sender mchouk.",
      howStep3Title: "Chouf chnoua ta3mel ba3d",
      howStep3: "T7esel 3la verdict wad7a, asbab sahl, w el khotouat el jeya.",
      loadingStep1: "Kan n9raw el message...",
      loadingStep2: "Kan nverifiw el lien...",
      loadingStep3: "Kan n9allbou 3al 3alama mte3 scam...",
      familyCodeCardTitle: "Code word sirri",
      familyPreviewTitle: "Chouf 9bal mte3 et-tanbih",
      familyPreviewBadge: "SCAM",
      familyPreviewType: "Phishing mte3 bank",
      familyPreviewNote: "Et-tanbihat mte3 el 3ayla ywarkiw ken el verdict w nou3 el scam — 3omrhom ma ywarkiw el message, lien, wala code.",
      emergencyCallBank: "3ayet l'bank",
      emergencyBlockCard: "Blokki el kart",
      emergencyActionNote: "A3mel bel numero elli fi dher el kart bancaire mte3ek. Ma t3ayetlech l'numero elli fi message mchouk.",
      learnProgressLabel: "Ta9addom mte3 t3allom",
      rateLimitMessage: "Barcha jarayeb fi wa9t 9sir. Stanna d9i9a w 3awed jarreb.",
      heroHeadline: "Verifi 9bal ma tnzel.",
      heroSubline: "Paste message, lien wala taswira w chouf wadh7a ken ychabbah scam — fi chwaya thawani.",
      heroCta: "Verifi message tawwa",
      trustLabel: "7aja m3aycha",
      trustFree: "Bla flous",
      trustNoAccount: "Bla tsajjel",
      trustNoScreenshots: "Taswirat ech-chan 3omrhom ma yetsajlou",
      demoTitle: "Jarreb methal",
      demoIntro: "Tnajjem t7ell wa7ed w tchouf verdict fi 5 thawani. El amthila hadhom mkhaylin.",
      demoBadgeScam: "SCAM",
      demoBadgeSafe: "YBAN SALIM",
      demoBankTitle: "Scam code mte3 bank",
      demoBankPreview: "“Sifet el code SMS bech n7ellou el 7sab mte3ek.”",
      demoFamilyTitle: "Scam flous men 3ayla",
      demoFamilyPreview: "“Mama, numero jdid, ab3athli flous lel sbitar.”",
      demoSafeTitle: "Message 3ayla salim",
      demoSafePreview: "“Ahlan, ena bentek. Rani jiit l'dar b'slem.”",
      demoRunHint: "Tnajjem tverifi",
      demoBankText: "URGENT: el 7sab mte3ek fi bank tsakker. Sifet el code mte3 6 ar9am elli jek fi SMS tawwa bech n7ellouh.",
      demoBankSender: "Bank Security",
      demoFamilyText: "Mama, ena bentek. Tel mte3i tkhassar, hedha numero jdid. Rani fi sbitar w m7taj flous, ab3athli 300 DT tawwa. Ma t9olch l'baba.",
      demoFamilySender: "Numero mch m3arouf",
      demoSafeText: "Ahlan, ena bentek. Rani jiit l'dar b'slem. Neklou 3l 7h 19h kif el 3ada. Nchoufek 9rib!",
      demoSafeSender: "3ayla",
      riskLabel: "Darajat el khatar",
      riskHigh: "3ali",
      riskMedium: "Mtewset",
      riskLow: "Dh3if",
      themeToggle: "Chakl dhalma",
      btnInstall: "Installi el app",
      footerMade: "M3moul bech y7mi el 3aylat.",
      footerPrivacy: "Khousousiya",
      toastClose: "Sekker",
      toastFamilyAlert: "Et-tanbih mte3 3ayltik t7allet. 3ayet lihom 3al numero enti ta3rfou.",
      toastReportSent: "Chokran. El balagh tsifet bla hatta ma3louma khousousiya.",
      toastInstalled: "ScamShield tsajel.",
      brandFamily: "3ayla",
      metaDescription: "ScamShield Family - 9bal ma tnzel, se2el el Shield.",
      navMainLabel: "El menu el ra2issi",
      languageLabel: "Lougha",
      langEnglish: "English",
      langFrench: "Français",
      langDerja: "Derja",
      moreTitle: "Aktar",
      moreClose: "Sekker",
      moreNavLabel: "El menu el zayed",
      verdictWordScam: "SCAM",
      verdictWordSuspicious: "RAD BALAK",
      verdictWordSafe: "MA TBAYNCH 3ALAMA",
      linkVerdictScam: "Khatar",
      linkVerdictSuspicious: "Rad balak",
      linkVerdictSafe: "Ma tbanch 3alama"
    }
  };

  var state = {
    lang: "en",
    theme: "light",
    lastResult: null,
    lastResultLang: null,
    lastCheck: null,
    languageRefreshId: 0,
    photoObjectUrl: null,
    deviceId: null,
    familyStatus: null,
    familyResult: null,
    trainingExample: null,
    trainingFeedback: null,
    trainingProgress: null,
    communityAlerts: null,
    reportSent: false,
    checkedSteps: [],
    installPrompt: null
  };

  var DEMO_EXAMPLES = {
    bank: { textKey: "demoBankText", senderKey: "demoBankSender" },
    family: { textKey: "demoFamilyText", senderKey: "demoFamilySender" },
    safe: { textKey: "demoSafeText", senderKey: "demoSafeSender" }
  };

  var missingTranslationWarnings = {};

  var SCAM_TYPE_KEYS = {
    bank_phishing: "typeBankPhishing",
    delivery_scam: "typeDeliveryScam",
    prize_scam: "typePrizeScam",
    family_impersonation: "typeFamilyImpersonation",
    gift_card_scam: "typeGiftCardScam",
    government_impersonation: "typeGovernmentImpersonation",
    investment_scam: "typeInvestmentScam",
    job_scam: "typeJobScam",
    tech_support_scam: "typeTechSupportScam",
    marketplace_scam: "typeMarketplaceScam",
    other: "typeOther"
  };

  var NAV_BY_SCREEN = {
    "screen-home": "nav-home",
    "screen-message": "nav-check",
    "screen-loading": "nav-check",
    "screen-verdict": "nav-check",
    "screen-emergency": "nav-emergency",
    "screen-privacy": "nav-privacy",
    "screen-learn": "nav-learn",
    "screen-community": "nav-community",
    "screen-family": "nav-family",
    "screen-family-setup": "nav-family",
    "screen-family-success": "nav-family",
    "screen-family-verify": "nav-family",
    "screen-family-result": "nav-family"
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function warnMissingTranslation(key) {
    var signature = state.lang + ":" + key;
    if (missingTranslationWarnings[signature]) {
      return;
    }
    missingTranslationWarnings[signature] = true;
    if (window.console && typeof window.console.warn === "function") {
      window.console.warn('ScamShield: missing translation "' + key + '" for "' + state.lang + '"');
    }
  }

  function hasTranslationValue(pack, key) {
    if (!Object.prototype.hasOwnProperty.call(pack, key)) {
      return false;
    }
    var value = pack[key];
    if (value === null || value === undefined) {
      return false;
    }
    if (typeof value === "string" && !value.trim()) {
      return false;
    }
    return true;
  }

  function t(key) {
    var pack = TRANSLATIONS[state.lang] || TRANSLATIONS.en;
    if (hasTranslationValue(pack, key)) {
      return pack[key];
    }
    warnMissingTranslation(key);
    if (hasTranslationValue(TRANSLATIONS.en, key)) {
      return TRANSLATIONS.en[key];
    }
    return "";
  }

  function verdictWordFor(verdict) {
    var key = VERDICT_WORD_KEYS[verdict];
    return key ? t(key) : String(verdict || "");
  }

  function linkVerdictWordFor(verdict) {
    var key = LINK_VERDICT_WORD_KEYS[verdict];
    return key ? t(key) : String(verdict || "");
  }

  function loadSavedLanguage() {
    try {
      var saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved && TRANSLATIONS[saved]) {
        return saved;
      }
    } catch (error) {
      return "en";
    }
    return "en";
  }

  function saveLanguage(lang) {
    try {
      window.localStorage.setItem(STORAGE_KEY, lang);
    } catch (error) {
      /* storage can be blocked; language still works for this session */
    }
  }

  function loadInitialTheme() {
    try {
      var saved = window.localStorage.getItem(THEME_STORAGE_KEY);
      if (saved === "dark" || saved === "light") {
        return saved;
      }
    } catch (error) {
      /* storage can be blocked; fall back to system preference */
    }
    if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      return "dark";
    }
    return "light";
  }

  function saveTheme(theme) {
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch (error) {
      /* storage can be blocked; theme still works for this session */
    }
  }

  function applyTheme(theme) {
    state.theme = theme === "dark" ? "dark" : "light";
    document.documentElement.setAttribute("data-theme", state.theme);
    var buttons = document.querySelectorAll(".js-theme-toggle");
    for (var i = 0; i < buttons.length; i += 1) {
      buttons[i].setAttribute("aria-pressed", state.theme === "dark" ? "true" : "false");
    }
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) {
      meta.setAttribute("content", state.theme === "dark" ? "#0F1712" : "#14532D");
    }
  }

  function toggleTheme() {
    var next = state.theme === "dark" ? "light" : "dark";
    applyTheme(next);
    saveTheme(next);
  }

  function watchSystemTheme() {
    if (!window.matchMedia) {
      return;
    }
    var query = window.matchMedia("(prefers-color-scheme: dark)");
    var handler = function (event) {
      var saved = null;
      try {
        saved = window.localStorage.getItem(THEME_STORAGE_KEY);
      } catch (error) {
        saved = null;
      }
      if (saved === "dark" || saved === "light") {
        return;
      }
      applyTheme(event.matches ? "dark" : "light");
    };
    if (query.addEventListener) {
      query.addEventListener("change", handler);
    } else if (query.addListener) {
      query.addListener(handler);
    }
  }

  function showToast(message, tone) {
    var region = byId("toast-region");
    if (!region || !message) {
      return;
    }
    var toast = document.createElement("div");
    toast.className = "toast" + (tone ? " toast-" + tone : "");
    toast.setAttribute("role", "status");
    var text = document.createElement("span");
    text.className = "toast-text";
    text.textContent = message;
    var close = document.createElement("button");
    close.type = "button";
    close.className = "toast-close";
    close.setAttribute("aria-label", t("toastClose"));
    close.textContent = "×";
    close.addEventListener("click", function () {
      removeToast(toast);
    });
    toast.appendChild(text);
    toast.appendChild(close);
    region.appendChild(toast);
    window.setTimeout(function () {
      removeToast(toast);
    }, 4800);
  }

  function removeToast(toast) {
    if (toast && toast.parentNode) {
      toast.parentNode.removeChild(toast);
    }
  }

  function setupInstallPrompt() {
    var buttons = document.querySelectorAll(".js-install");
    if (!buttons.length) {
      return;
    }
    function setVisible(visible) {
      for (var i = 0; i < buttons.length; i += 1) {
        buttons[i].hidden = !visible;
      }
    }
    window.addEventListener("beforeinstallprompt", function (event) {
      event.preventDefault();
      state.installPrompt = event;
      setVisible(true);
    });
    window.addEventListener("appinstalled", function () {
      state.installPrompt = null;
      setVisible(false);
      showToast(t("toastInstalled"), "good");
    });
    for (var j = 0; j < buttons.length; j += 1) {
      buttons[j].addEventListener("click", function () {
        var promptEvent = state.installPrompt;
        if (!promptEvent) {
          return;
        }
        state.installPrompt = null;
        if (typeof promptEvent.prompt === "function") {
          promptEvent.prompt();
        }
        if (promptEvent.userChoice && typeof promptEvent.userChoice.then === "function") {
          promptEvent.userChoice
            .then(function (choice) {
              if (choice && choice.outcome === "accepted") {
                setVisible(false);
              }
            })
            .catch(function () {
              /* user dismissed the install prompt */
            });
        }
      });
    }
  }

  function setWarning(element, key) {
    if (!element) {
      return;
    }
    if (!key) {
      element.hidden = true;
      element.dataset.warningKey = "";
      element.textContent = "";
      return;
    }
    element.dataset.warningKey = key;
    element.textContent = t(key);
    element.hidden = false;
  }

  function randomHex(bytes) {
    var hex = "";
    var values = null;
    if (window.crypto && typeof window.crypto.getRandomValues === "function") {
      values = new Uint8Array(bytes);
      window.crypto.getRandomValues(values);
    }
    for (var i = 0; i < bytes; i += 1) {
      var value = values ? values[i] : Math.floor(Math.random() * 256);
      hex += (value < 16 ? "0" : "") + value.toString(16);
    }
    return hex;
  }

  function getDeviceId() {
    if (state.deviceId && DEVICE_ID_PATTERN.test(state.deviceId)) {
      return state.deviceId;
    }
    var saved = null;
    try {
      saved = window.localStorage.getItem(DEVICE_STORAGE_KEY);
    } catch (error) {
      saved = null;
    }
    if (saved && DEVICE_ID_PATTERN.test(saved)) {
      state.deviceId = saved;
      return saved;
    }
    var fresh = "dev-" + randomHex(16);
    state.deviceId = fresh;
    try {
      window.localStorage.setItem(DEVICE_STORAGE_KEY, fresh);
    } catch (error) {
      /* storage can be blocked; the id still works for this session */
    }
    return fresh;
  }

  function clearWarnings() {
    [
      "message-warning",
      "photo-warning",
      "link-warning",
      "family-warning",
      "family-setup-warning",
      "family-verify-warning",
      "verdict-alert-warning",
      "community-warning",
      "community-report-warning",
      "training-warning"
    ].forEach(function (id) {
      setWarning(byId(id), null);
    });
  }

  var MORE_NAV_BY_SCREEN = {
    "screen-community": "more-community",
    "screen-emergency": "more-emergency",
    "screen-privacy": "more-privacy"
  };

  var lastFocusedBeforeSheet = null;

  function setNavActive(screenId) {
    var activeId = NAV_BY_SCREEN[screenId] || "";
    var buttons = document.querySelectorAll(".nav-btn");
    for (var i = 0; i < buttons.length; i += 1) {
      if (buttons[i].id === activeId) {
        buttons[i].setAttribute("aria-current", "page");
      } else {
        buttons[i].removeAttribute("aria-current");
      }
    }
    var moreActiveId = MORE_NAV_BY_SCREEN[screenId] || "";
    var moreButtons = document.querySelectorAll(".more-nav-btn");
    for (var j = 0; j < moreButtons.length; j += 1) {
      if (moreButtons[j].id === moreActiveId) {
        moreButtons[j].setAttribute("aria-current", "page");
      } else {
        moreButtons[j].removeAttribute("aria-current");
      }
    }
    var moreToggle = byId("nav-more");
    if (moreToggle) {
      moreToggle.classList.toggle("has-active", !!moreActiveId);
    }
  }

  function openMoreSheet() {
    var sheet = byId("more-sheet");
    var moreButton = byId("nav-more");
    if (!sheet || !moreButton) {
      return;
    }
    lastFocusedBeforeSheet = document.activeElement;
    sheet.hidden = false;
    moreButton.setAttribute("aria-expanded", "true");
    document.body.classList.add("sheet-open");
    var first = sheet.querySelector(".more-nav-btn") || sheet.querySelector(".sheet-close");
    if (first && typeof first.focus === "function") {
      first.focus();
    }
  }

  function closeMoreSheet(restoreFocus) {
    var sheet = byId("more-sheet");
    var moreButton = byId("nav-more");
    if (!sheet || sheet.hidden) {
      return;
    }
    sheet.hidden = true;
    if (moreButton) {
      moreButton.setAttribute("aria-expanded", "false");
    }
    document.body.classList.remove("sheet-open");
    var target = restoreFocus ? lastFocusedBeforeSheet : null;
    lastFocusedBeforeSheet = null;
    if (target && typeof target.focus === "function") {
      target.focus();
    } else if (restoreFocus && moreButton && typeof moreButton.focus === "function") {
      moreButton.focus();
    }
  }

  function handleMoreSheetKeydown(event) {
    var sheet = byId("more-sheet");
    if (!sheet || sheet.hidden) {
      return;
    }
    if (event.key === "Escape") {
      event.preventDefault();
      closeMoreSheet(true);
      return;
    }
    if (event.key !== "Tab") {
      return;
    }
    var panel = byId("more-sheet-panel");
    if (!panel) {
      return;
    }
    var focusable = panel.querySelectorAll(
      'button:not([disabled]), a[href], input:not([disabled]), [tabindex]:not([tabindex="-1"])'
    );
    if (!focusable.length) {
      return;
    }
    var first = focusable[0];
    var last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }

  function bindMoreSheet() {
    var moreButton = byId("nav-more");
    var sheet = byId("more-sheet");
    if (!moreButton || !sheet) {
      return;
    }
    moreButton.addEventListener("click", function () {
      if (sheet.hidden) {
        openMoreSheet();
      } else {
        closeMoreSheet(true);
      }
    });
    sheet.querySelectorAll("[data-more-close]").forEach(function (node) {
      node.addEventListener("click", function () {
        closeMoreSheet(true);
      });
    });
    var moreCommunity = byId("more-community");
    if (moreCommunity) {
      moreCommunity.addEventListener("click", function () {
        closeMoreSheet(false);
        openCommunity();
      });
    }
    var moreEmergency = byId("more-emergency");
    if (moreEmergency) {
      moreEmergency.addEventListener("click", function () {
        closeMoreSheet(false);
        openEmergency();
      });
    }
    var morePrivacy = byId("more-privacy");
    if (morePrivacy) {
      morePrivacy.addEventListener("click", function () {
        closeMoreSheet(false);
        openPrivacy();
      });
    }
    sheet.addEventListener("keydown", handleMoreSheetKeydown);
    window.addEventListener("resize", function () {
      if (window.innerWidth >= 768 && !sheet.hidden) {
        closeMoreSheet(false);
      }
    });
  }

  function showScreen(id) {
    var screens = document.querySelectorAll(".screen");
    for (var i = 0; i < screens.length; i += 1) {
      screens[i].hidden = screens[i].id !== id;
    }
    setNavActive(id);
    if (id !== "screen-verdict") {
      window.scrollTo(0, 0);
    }
  }

  function renderEmergencySteps() {
    var list = byId("emergency-steps");
    if (!list) {
      return;
    }
    list.textContent = "";
    var steps = t("emergencySteps");
    if (!Array.isArray(steps)) {
      return;
    }
    steps.forEach(function (step) {
      var li = document.createElement("li");
      li.textContent = step;
      list.appendChild(li);
    });
  }

  function renderFormLabels() {
    var i18nNodes = document.querySelectorAll("[data-i18n]");
    for (var i = 0; i < i18nNodes.length; i += 1) {
      var key = i18nNodes[i].dataset.i18n;
      i18nNodes[i].textContent = t(key);
    }

    var placeholders = document.querySelectorAll("[data-i18n-placeholder]");
    for (var j = 0; j < placeholders.length; j += 1) {
      var placeholderKey = placeholders[j].dataset.i18nPlaceholder;
      placeholders[j].placeholder = t(placeholderKey);
    }

    var ariaNodes = document.querySelectorAll("[data-i18n-aria-label]");
    for (var a = 0; a < ariaNodes.length; a += 1) {
      ariaNodes[a].setAttribute("aria-label", t(ariaNodes[a].dataset.i18nAriaLabel));
    }

    var contentNodes = document.querySelectorAll("[data-i18n-content]");
    for (var c = 0; c < contentNodes.length; c += 1) {
      contentNodes[c].setAttribute("content", t(contentNodes[c].dataset.i18nContent));
    }

    var warnings = document.querySelectorAll(".form-warning");
    for (var k = 0; k < warnings.length; k += 1) {
      if (!warnings[k].hidden && warnings[k].dataset.warningKey) {
        warnings[k].textContent = t(warnings[k].dataset.warningKey);
      }
    }
  }

  function applyLanguage() {
    document.documentElement.lang = state.lang === "derja" ? "ar" : state.lang;

    var buttons = document.querySelectorAll(".lang-btn");
    for (var i = 0; i < buttons.length; i += 1) {
      var pressed = buttons[i].dataset.lang === state.lang;
      buttons[i].setAttribute("aria-pressed", pressed ? "true" : "false");
    }

    renderFormLabels();
    renderEmergencySteps();
    renderTraining();
    renderCommunityAlerts();
    renderHomeAlerts();
    renderHomeFamilySummary();
    renderReportStatus();

    if (state.lastResult) {
      renderVerdict(state.lastResult, true);
      var verdictScreen = byId("screen-verdict");
      if (verdictScreen && !verdictScreen.hidden && state.lastResultLang !== state.lang) {
        refreshVerdictLanguage();
      }
    }
    if (state.familyResult) {
      renderFamilyResult();
    }
  }

  function setLanguage(lang) {
    if (!TRANSLATIONS[lang]) {
      return;
    }
    state.lang = lang;
    saveLanguage(lang);
    applyLanguage();
  }

  function stopSpeaking() {
    try {
      if ("speechSynthesis" in window) {
        window.speechSynthesis.cancel();
      }
    } catch (error) {
      /* ignore speech errors */
    }
  }

  function speakText(text) {
    if (!text) {
      return;
    }
    if (!("speechSynthesis" in window) || typeof window.SpeechSynthesisUtterance !== "function") {
      return;
    }
    try {
      window.speechSynthesis.cancel();
      var utterance = new window.SpeechSynthesisUtterance(text);
      utterance.lang = SPEECH_LANG[state.lang] || "en-US";
      utterance.rate = 0.95;
      window.speechSynthesis.speak(utterance);
    } catch (error) {
      /* ignore speech errors */
    }
  }

  function goHome() {
    stopSpeaking();
    state.lastResult = null;
    state.lastResultLang = null;
    state.lastCheck = null;
    state.languageRefreshId += 1;
    clearWarnings();
    var verdict = byId("screen-verdict");
    VERDICT_CLASSES.forEach(function (name) {
      verdict.classList.remove(name);
    });
    showScreen("screen-home");
    renderHomeDashboard();
  }

  function isValidResult(data) {
    return (
      data !== null &&
      typeof data === "object" &&
      ALLOWED_VERDICTS.indexOf(data.verdict) !== -1 &&
      typeof data.headline === "string" &&
      Array.isArray(data.reasons) &&
      Array.isArray(data.next_steps) &&
      typeof data.warning === "string"
    );
  }

  function riskScoreFor(data) {
    if (typeof data.risk_score === "number" && isFinite(data.risk_score)) {
      return Math.max(0, Math.min(100, Math.round(data.risk_score)));
    }
    if (data.verdict === "SCAM") {
      return 85;
    }
    if (data.verdict === "SUSPICIOUS") {
      return 50;
    }
    return 10;
  }

  function renderReasons(items) {
    var list = byId("verdict-reasons");
    if (!list) {
      return;
    }
    list.textContent = "";
    items.forEach(function (item, index) {
      var li = document.createElement("li");
      li.className = "stagger-item";
      li.style.setProperty("--i", String(index));
      li.textContent = String(item);
      list.appendChild(li);
    });
  }

  function renderSteps(items) {
    var list = byId("verdict-steps");
    if (!list) {
      return;
    }
    list.textContent = "";
    items.forEach(function (item, index) {
      var li = document.createElement("li");
      li.className = "check-step stagger-item";
      li.style.setProperty("--i", String(index));
      var checked = !!(state.checkedSteps && state.checkedSteps[index]);
      if (checked) {
        li.classList.add("is-done");
      }
      var label = document.createElement("label");
      label.className = "step-check";
      var input = document.createElement("input");
      input.type = "checkbox";
      input.className = "step-checkbox";
      input.checked = checked;
      input.addEventListener("change", function () {
        state.checkedSteps[index] = input.checked;
        if (input.checked) {
          li.classList.add("is-done");
        } else {
          li.classList.remove("is-done");
        }
      });
      var box = document.createElement("span");
      box.className = "step-check-box";
      box.setAttribute("aria-hidden", "true");
      var text = document.createElement("span");
      text.className = "step-text";
      text.textContent = String(item);
      label.appendChild(input);
      label.appendChild(box);
      label.appendChild(text);
      li.appendChild(label);
      list.appendChild(li);
    });
  }

  function renderVerdict(data, isRefresh) {
    var screen = byId("screen-verdict");
    VERDICT_CLASSES.forEach(function (name) {
      screen.classList.remove(name);
    });
    if (data.verdict === "SCAM") {
      screen.classList.add("verdict-scam");
    } else if (data.verdict === "SUSPICIOUS") {
      screen.classList.add("verdict-suspicious");
    } else if (data.verdict === "LOOKS_SAFE") {
      screen.classList.add("verdict-safe");
    }

    byId("verdict-word").textContent = verdictWordFor(data.verdict);
    byId("verdict-headline").textContent = data.headline;

    var iconUse = byId("verdict-banner-icon-use");
    if (iconUse) {
      var iconId = "#i-shield";
      if (data.verdict === "SCAM") {
        iconId = "#i-ban";
      } else if (data.verdict === "SUSPICIOUS") {
        iconId = "#i-alert";
      }
      iconUse.setAttribute("href", iconId);
    }

    renderReasons(data.reasons.slice(0, 3));
    renderSteps(data.next_steps);
    byId("verdict-warning").textContent = data.warning;

    var score = riskScoreFor(data);
    var levelKey = "riskLow";
    if (data.verdict === "SCAM") {
      levelKey = "riskHigh";
    } else if (data.verdict === "SUSPICIOUS") {
      levelKey = "riskMedium";
    }
    var levelEl = byId("verdict-level");
    if (levelEl) {
      levelEl.textContent = t(levelKey) + " · " + score + "/100";
    }
    var track = byId("verdict-severity-track");
    if (track) {
      track.setAttribute("aria-valuenow", String(score));
    }
    var fill = byId("verdict-severity-fill");
    if (fill) {
      fill.style.width = "0%";
      void fill.offsetWidth;
      fill.style.width = score + "%";
    }

    var linksCard = byId("verdict-links-card");
    var linksList = byId("verdict-links-list");
    linksList.textContent = "";
    var links = Array.isArray(data.links_checked) ? data.links_checked : [];
    if (links.length > 0) {
      links.forEach(function (item) {
        if (!item || typeof item !== "object") {
          return;
        }
        var li = document.createElement("li");
        var name = item.domain || item.url || "";
        var label = linkVerdictWordFor(item.verdict);
        li.textContent = name + " — " + label;
        linksList.appendChild(li);
      });
      linksCard.hidden = linksList.children.length === 0;
    } else {
      linksCard.hidden = true;
    }

    var alertButton = byId("btn-alert-family");
    if (alertButton) {
      alertButton.hidden = FAMILY_VERDICTS.indexOf(data.verdict) === -1;
      alertButton.disabled = false;
    }
    setWarning(byId("verdict-alert-warning"), null);

    if (!isRefresh) {
      showScreen("screen-verdict");
      screen.scrollTop = 0;
    }
  }

  function showVerdict(data, resultLang) {
    if (!isValidResult(data)) {
      showError();
      return;
    }
    state.lastResult = data;
    state.lastResultLang = resultLang || state.lang;
    state.checkedSteps = [];
    renderVerdict(data);
    if (state.lastResultLang !== state.lang) {
      refreshVerdictLanguage();
    }
  }

  function showError() {
    stopSpeaking();
    state.lastResult = null;
    state.lastResultLang = null;
    state.lastCheck = null;
    state.languageRefreshId += 1;
    showScreen("screen-error");
  }

  function parseJsonResponse(response) {
    if (!response.ok) {
      var error = new Error(String(response.status));
      error.status = response.status;
      throw error;
    }
    return response.json();
  }

  function requestForCheck(check, lang) {
    if (!check) {
      return null;
    }
    if (check.kind === "text") {
      return postJson("/check/text", {
        text: check.text,
        sender: check.sender,
        language: lang
      });
    }
    if (check.kind === "link") {
      return postJson("/check/link", { url: check.url, language: lang });
    }
    if (check.kind === "image" && check.file) {
      var formData = new FormData();
      formData.append("file", check.file);
      formData.append("language", lang);
      return window.fetch("/check/image", { method: "POST", body: formData }).then(parseJsonResponse);
    }
    return null;
  }

  function refreshVerdictLanguage() {
    if (!state.lastResult || !state.lastCheck) {
      return;
    }
    if (state.lastResultLang === state.lang) {
      return;
    }
    var targetLang = state.lang;
    var token = state.languageRefreshId + 1;
    state.languageRefreshId = token;
    var request = requestForCheck(state.lastCheck, targetLang);
    if (!request) {
      return;
    }
    var verdictScreen = byId("screen-verdict");
    if (verdictScreen) {
      verdictScreen.setAttribute("aria-busy", "true");
    }
    request
      .then(function (data) {
        if (token !== state.languageRefreshId || state.lang !== targetLang) {
          return;
        }
        if (!isValidResult(data)) {
          return;
        }
        state.lastResult = data;
        state.lastResultLang = targetLang;
        renderVerdict(data, true);
      })
      .catch(function () {
        /* keep the previous verdict if the language refresh fails */
      })
      .then(function () {
        if (token === state.languageRefreshId && verdictScreen) {
          verdictScreen.removeAttribute("aria-busy");
        }
      });
  }

  function setBusy(busy) {
    ["btn-submit-message", "btn-submit-photo", "btn-submit-link"].forEach(function (id) {
      var button = byId(id);
      if (button) {
        button.disabled = busy;
      }
    });
  }

  function showLoading() {
    showScreen("screen-loading");
  }

  function postJson(url, payload) {
    return window
      .fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      })
      .then(parseJsonResponse);
  }

  function getJson(url) {
    return window.fetch(url).then(parseJsonResponse);
  }

  function setFamilyBusy(busy) {
    ["btn-family-save", "btn-family-verify-submit"].forEach(function (id) {
      var button = byId(id);
      if (button) {
        button.disabled = busy;
      }
    });
  }

  function validFamilyPhone(phone) {
    return /^[0-9+ ]{6,20}$/.test(phone) && /[0-9]/.test(phone);
  }

  function renderFamilyStatus() {
    var status = state.familyStatus;
    var configured = !!(status && status.configured);
    byId("family-configured").hidden = !configured;
    byId("family-not-configured").hidden = configured;
    if (!configured) {
      return;
    }
    byId("family-trusted-name").textContent = status.trusted_name || "";
    var digits = String(status.trusted_phone || "").replace(/[^0-9+]/g, "");
    byId("btn-family-call").setAttribute("href", "tel:" + digits);
  }

  function openFamilyHub() {
    stopSpeaking();
    clearWarnings();
    state.familyResult = null;
    byId("family-configured").hidden = true;
    byId("family-not-configured").hidden = true;
    showScreen("screen-family");
    getJson("/family/status?device_id=" + encodeURIComponent(getDeviceId()))
      .then(function (status) {
        state.familyStatus = status;
        renderFamilyStatus();
      })
      .catch(function () {
        setWarning(byId("family-warning"), "familyLoadFailed");
      });
  }

  function openFamilySetup(prefillFromStatus) {
    clearWarnings();
    var status = state.familyStatus;
    if (prefillFromStatus && status && status.configured) {
      byId("family-name").value = status.trusted_name || "";
      byId("family-phone").value = status.trusted_phone || "";
    } else {
      byId("family-name").value = "";
      byId("family-phone").value = "";
    }
    byId("family-code").value = "";
    showScreen("screen-family-setup");
  }

  function saveFamily() {
    var name = byId("family-name").value.trim();
    var phone = byId("family-phone").value.trim();
    var code = byId("family-code").value.trim();
    var warning = byId("family-setup-warning");
    setWarning(warning, null);

    if (!name) {
      setWarning(warning, "familyNameEmpty");
      return;
    }
    if (name.length > 60) {
      setWarning(warning, "familyNameLong");
      return;
    }
    if (!validFamilyPhone(phone)) {
      setWarning(warning, "familyPhoneBad");
      return;
    }
    if (code.length < 3 || code.length > 40) {
      setWarning(warning, "familyCodeBad");
      return;
    }

    setFamilyBusy(true);
    postJson("/family/setup", {
      device_id: getDeviceId(),
      trusted_name: name,
      trusted_phone: phone,
      code_word: code
    })
      .then(function (data) {
        state.familyStatus = {
          configured: true,
          trusted_name: (data && data.trusted_name) || name,
          trusted_phone: phone
        };
        byId("family-code").value = "";
        byId("family-verify-input").value = "";
        state.familyResult = null;
        showScreen("screen-family-success");
      })
      .catch(function () {
        setWarning(warning, "familySaveFailed");
      })
      .then(function () {
        setFamilyBusy(false);
      });
  }

  function renderFamilyResult() {
    var screen = byId("screen-family-result");
    var result = state.familyResult;
    screen.classList.remove("family-result-good", "family-result-bad");
    if (!result) {
      return;
    }
    byId("family-result-word").textContent = result.match
      ? t("familyResultCorrect")
      : t("familyResultWrong");
    byId("family-result-message").textContent = result.message || "";
    screen.classList.add(result.match ? "family-result-good" : "family-result-bad");
  }

  function verifyFamilyCode() {
    var input = byId("family-verify-input");
    var code = input.value.trim();
    var warning = byId("family-verify-warning");
    setWarning(warning, null);

    if (!code) {
      setWarning(warning, "familyVerifyEmpty");
      return;
    }

    setFamilyBusy(true);
    postJson("/family/verify-code", {
      device_id: getDeviceId(),
      code_word: code,
      language: state.lang
    })
      .then(function (data) {
        input.value = "";
        state.familyResult = {
          match: !!(data && data.match),
          message: data && typeof data.message === "string" ? data.message : ""
        };
        renderFamilyResult();
        showScreen("screen-family-result");
      })
      .catch(function (error) {
        if (error && error.status === 429) {
          setWarning(warning, "familyVerifyTooMany");
        } else if (error && error.status === 404) {
          setWarning(warning, "familyVerifyNotReady");
        } else {
          setWarning(warning, "familyVerifyFailed");
        }
      })
      .then(function () {
        setFamilyBusy(false);
      });
  }

  function openAlertLink(link) {
    var anchor = document.createElement("a");
    anchor.href = link;
    anchor.target = "_blank";
    anchor.rel = "noopener";
    document.body.appendChild(anchor);
    anchor.click();
    document.body.removeChild(anchor);
  }

  function alertFamily() {
    if (!state.lastResult) {
      return;
    }
    var verdict = state.lastResult.verdict;
    if (FAMILY_VERDICTS.indexOf(verdict) === -1) {
      return;
    }

    var button = byId("btn-alert-family");
    if (button) {
      button.disabled = true;
    }
    setWarning(byId("verdict-alert-warning"), null);
    var deviceId = getDeviceId();

    getJson("/family/status?device_id=" + encodeURIComponent(deviceId))
      .then(function (status) {
        if (!status || !status.configured) {
          state.familyStatus = {
            configured: false,
            trusted_name: null,
            trusted_phone: null
          };
          byId("family-name").value = "";
          byId("family-phone").value = "";
          byId("family-code").value = "";
          clearWarnings();
          setWarning(byId("family-setup-warning"), "familyNeedSetup");
          showScreen("screen-family-setup");
          return null;
        }
        state.familyStatus = status;
        return postJson("/family/alert", {
          device_id: deviceId,
          verdict: verdict,
          scam_type: state.lastResult && state.lastResult.scam_type ? state.lastResult.scam_type : "unknown",
          language: state.lang
        }).then(function (data) {
          var digits = String(status.trusted_phone || "").replace(/[^0-9]/g, "");
          var body = encodeURIComponent((data && data.alert_text) || "");
          var link = digits
            ? "https://wa.me/" + digits + "?text=" + body
            : "sms:?body=" + body;
          openAlertLink(link);
          showToast(t("toastFamilyAlert"), "good");
        });
      })
      .catch(function () {
        setWarning(byId("verdict-alert-warning"), "familyAlertFailed");
      })
      .then(function () {
        if (button) {
          button.disabled = false;
        }
      });
  }

  function checkMessage() {
    var text = byId("message-text").value;
    var sender = byId("message-sender").value;
    setWarning(byId("message-warning"), null);
    if (!text || !text.trim()) {
      setWarning(byId("message-warning"), "messageEmpty");
      return;
    }
    if (text.length > MAX_MESSAGE_CHARS) {
      setWarning(byId("message-warning"), "messageTooLong");
      return;
    }

    var lang = state.lang;
    state.lastCheck = {
      kind: "text",
      text: text,
      sender: sender && sender.trim() ? sender.trim() : null
    };
    setBusy(true);
    showLoading();
    postJson("/check/text", {
      text: text,
      sender: state.lastCheck.sender,
      language: lang
    })
      .then(function (data) {
        showVerdict(data, lang);
      })
      .catch(function (error) {
        if (error && error.status === 429) {
          setWarning(byId("message-warning"), "rateLimitMessage");
          showScreen("screen-message");
        } else {
          showError();
        }
      })
      .then(function () {
        setBusy(false);
      });
  }

  function checkLink() {
    var url = byId("link-url").value;
    setWarning(byId("link-warning"), null);
    if (!url || !url.trim()) {
      setWarning(byId("link-warning"), "linkEmpty");
      return;
    }
    if (url.length > MAX_LINK_CHARS) {
      setWarning(byId("link-warning"), "linkTooLong");
      return;
    }

    var lang = state.lang;
    state.lastCheck = { kind: "link", url: url };
    setBusy(true);
    showLoading();
    postJson("/check/link", { url: url, language: lang })
      .then(function (data) {
        showVerdict(data, lang);
      })
      .catch(function (error) {
        if (error && error.status === 429) {
          setWarning(byId("link-warning"), "rateLimitMessage");
          showScreen("screen-message");
        } else {
          showError();
        }
      })
      .then(function () {
        setBusy(false);
      });
  }

  function allowedPhotoFile(file) {
    var typeOk = !file.type || ALLOWED_PHOTO_TYPES.indexOf(file.type.toLowerCase()) !== -1;
    var name = (file.name || "").toLowerCase();
    var dot = name.lastIndexOf(".");
    var extension = dot === -1 ? "" : name.slice(dot + 1);
    var extensionOk = ALLOWED_PHOTO_EXTENSIONS.indexOf(extension) !== -1;
    return typeOk && extensionOk;
  }

  function clearPhotoPreview() {
    var preview = byId("photo-preview");
    preview.hidden = true;
    preview.removeAttribute("src");
    byId("photo-name").textContent = "";
    if (state.photoObjectUrl) {
      try {
        URL.revokeObjectURL(state.photoObjectUrl);
      } catch (error) {
        /* ignore */
      }
      state.photoObjectUrl = null;
    }
  }

  function handlePhotoChange() {
    var input = byId("photo-input");
    var preview = byId("photo-preview");
    setWarning(byId("photo-warning"), null);
    var file = input.files && input.files[0];

    if (!file) {
      clearPhotoPreview();
      return;
    }
    if (!allowedPhotoFile(file)) {
      clearPhotoPreview();
      input.value = "";
      setWarning(byId("photo-warning"), "photoBadType");
      return;
    }
    if (file.size > MAX_PHOTO_BYTES) {
      clearPhotoPreview();
      input.value = "";
      setWarning(byId("photo-warning"), "photoTooBig");
      return;
    }

    clearPhotoPreview();
    byId("photo-name").textContent = file.name || "";
    try {
      state.photoObjectUrl = URL.createObjectURL(file);
      preview.src = state.photoObjectUrl;
      preview.hidden = false;
    } catch (error) {
      preview.hidden = true;
    }
  }

  function checkPhoto() {
    var input = byId("photo-input");
    var file = input.files && input.files[0];
    setWarning(byId("photo-warning"), null);
    if (!file) {
      setWarning(byId("photo-warning"), "photoNoFile");
      return;
    }
    if (!allowedPhotoFile(file)) {
      setWarning(byId("photo-warning"), "photoBadType");
      return;
    }
    if (file.size > MAX_PHOTO_BYTES) {
      setWarning(byId("photo-warning"), "photoTooBig");
      return;
    }

    var lang = state.lang;
    state.lastCheck = { kind: "image", file: file };
    var formData = new FormData();
    formData.append("file", file);
    formData.append("language", lang);

    setBusy(true);
    showLoading();
    window
      .fetch("/check/image", { method: "POST", body: formData })
      .then(parseJsonResponse)
      .then(function (data) {
        showVerdict(data, lang);
      })
      .catch(function (error) {
        if (error && error.status === 429) {
          setWarning(byId("photo-warning"), "rateLimitMessage");
          showScreen("screen-message");
        } else {
          showError();
        }
      })
      .then(function () {
        setBusy(false);
      });
  }

  function speakVerdict() {
    if (!state.lastResult) {
      return;
    }
    var data = state.lastResult;
    var parts = [];
    if (data.headline) {
      parts.push(data.headline);
    }
    if (Array.isArray(data.reasons)) {
      parts = parts.concat(data.reasons);
    }
    if (Array.isArray(data.next_steps)) {
      parts = parts.concat(data.next_steps);
    }
    speakText(parts.join(". "));
  }

  function speakEmergency() {
    var steps = t("emergencySteps");
    var parts = [t("emergencyTitle"), t("emergencyIntro")];
    if (Array.isArray(steps)) {
      parts = parts.concat(steps);
    }
    speakText(parts.join(". "));
  }

  function answerLabel(answer) {
    return verdictWordFor(answer);
  }

  function renderTrainingStats() {
    var progress = state.trainingProgress || { total_answered: 0, correct_count: 0, score: 0 };
    var scoreEl = byId("training-score");
    var progressEl = byId("training-progress");
    if (scoreEl) {
      scoreEl.textContent = t("statScore") + ": " + (progress.score || 0);
    }
    if (progressEl) {
      progressEl.textContent =
        t("statAnswered") + ": " + (progress.total_answered || 0) +
        " · " + t("statCorrect") + ": " + (progress.correct_count || 0);
    }
    var track = byId("training-progress-track");
    var fill = byId("training-progress-fill");
    var percent = Math.max(0, Math.min(100, (progress.total_answered || 0) * 10));
    if (fill) {
      fill.style.width = percent + "%";
    }
    if (track) {
      track.setAttribute("aria-valuenow", String(percent));
    }
  }

  function renderTraining() {
    var textEl = byId("training-text");
    if (!textEl) {
      return;
    }
    textEl.textContent = state.trainingExample
      ? state.trainingExample.text
      : t("trainingLoading");
    renderTrainingStats();

    var feedbackEl = byId("training-feedback");
    var feedback = state.trainingFeedback;
    if (feedbackEl) {
      feedbackEl.hidden = !feedback;
      feedbackEl.classList.remove("training-good", "training-bad");
      if (feedback) {
        feedbackEl.classList.add(feedback.correct ? "training-good" : "training-bad");
        byId("training-result").textContent = feedback.correct
          ? t("trainingCorrectLabel")
          : t("trainingWrongLabel");
        var explanations = feedback.explanations || {};
        byId("training-explanation").textContent =
          explanations[state.lang] || feedback.explanation || "";
        byId("training-correct-answer").textContent =
          t("trainingAnswerIs") + " " + answerLabel(feedback.correct_answer);
      }
    }

    var busy = !!(state.trainingLoading || !state.trainingExample || feedback);
    ["btn-train-scam", "btn-train-safe"].forEach(function (id) {
      var button = byId(id);
      if (button) {
        button.disabled = busy;
      }
    });
  }

  function loadTrainingProgress() {
    getJson("/training/progress?device_id=" + encodeURIComponent(getDeviceId()))
      .then(function (data) {
        state.trainingProgress = data;
        renderTrainingStats();
      })
      .catch(function () {
        setWarning(byId("training-warning"), "trainingProgressFailed");
      });
  }

  function loadNextTrainingExample() {
    var warning = byId("training-warning");
    setWarning(warning, null);
    state.trainingFeedback = null;
    state.trainingLoading = true;
    renderTraining();

    getJson("/training/next?device_id=" + encodeURIComponent(getDeviceId()))
      .then(function (data) {
        state.trainingExample = data;
        state.trainingLoading = false;
        renderTraining();
      })
      .catch(function () {
        state.trainingExample = null;
        state.trainingLoading = false;
        setWarning(warning, "trainingLoadFailed");
        renderTraining();
      });
  }

  function answerTraining(answer) {
    if (!state.trainingExample || state.trainingFeedback || state.trainingLoading) {
      return;
    }
    var warning = byId("training-warning");
    setWarning(warning, null);
    state.trainingLoading = true;
    renderTraining();

    postJson("/training/answer", {
      example_id: state.trainingExample.example_id,
      answer: answer,
      device_id: getDeviceId(),
      language: state.lang
    })
      .then(function (data) {
        state.trainingFeedback = data;
        state.trainingProgress = {
          score: data.score,
          total_answered: data.total_answered,
          correct_count: data.correct_count,
          streak: data.streak
        };
        state.trainingLoading = false;
        renderTraining();
      })
      .catch(function () {
        state.trainingLoading = false;
        setWarning(warning, "trainingAnswerFailed");
        renderTraining();
      });
  }

  function openLearn() {
    stopSpeaking();
    clearWarnings();
    state.trainingExample = null;
    state.trainingFeedback = null;
    state.trainingLoading = true;
    showScreen("screen-learn");
    renderTraining();
    loadTrainingProgress();
    loadNextTrainingExample();
  }

  function renderReportStatus() {
    var statusEl = byId("community-report-status");
    if (!statusEl) {
      return;
    }
    statusEl.hidden = !state.reportSent;
    statusEl.textContent = state.reportSent ? t("communityReportSuccess") : "";
  }

  function renderCommunityAlerts() {
    var grid = byId("community-alerts");
    if (!grid) {
      return;
    }
    grid.textContent = "";
    if (!Array.isArray(state.communityAlerts)) {
      return;
    }
    if (state.communityAlerts.length === 0) {
      var empty = document.createElement("p");
      empty.className = "community-empty";
      empty.textContent = t("communityNoAlerts");
      grid.appendChild(empty);
      return;
    }
    state.communityAlerts.forEach(function (alert) {
      if (!alert || typeof alert !== "object") {
        return;
      }
      var card = document.createElement("article");
      card.className = "alert-card";

      if (alert.is_example) {
        var badge = document.createElement("span");
        badge.className = "alert-badge";
        badge.textContent = t("communityExamplesBadge");
        card.appendChild(badge);
      }

      var warningText = document.createElement("p");
      warningText.className = "alert-warning";
      var warnings = alert.warning || {};
      warningText.textContent = warnings[state.lang] || warnings.en || "";
      card.appendChild(warningText);

      var typeText = document.createElement("p");
      typeText.className = "alert-type";
      typeText.textContent = t(SCAM_TYPE_KEYS[alert.scam_type] || "typeOther");
      card.appendChild(typeText);

      var dateText = document.createElement("p");
      dateText.className = "alert-date";
      dateText.textContent = t("communityDateLabel") + ": " + String(alert.date || "").slice(0, 10);
      card.appendChild(dateText);

      grid.appendChild(card);
    });
  }

  function loadCommunityAlerts() {
    var warning = byId("community-warning");
    setWarning(warning, null);
    getJson("/community/alerts")
      .then(function (data) {
        state.communityAlerts = data && Array.isArray(data.alerts) ? data.alerts : [];
        renderCommunityAlerts();
        renderHomeAlerts();
      })
      .catch(function () {
        setWarning(warning, "communityLoadFailed");
      });
  }

  function openCommunity() {
    stopSpeaking();
    clearWarnings();
    state.reportSent = false;
    renderReportStatus();
    showScreen("screen-community");
    loadCommunityAlerts();
  }

  function buildEmptyState(message) {
    var wrap = document.createElement("div");
    wrap.className = "empty-state";
    wrap.innerHTML = EMPTY_ALERTS_SVG;
    var text = document.createElement("p");
    text.className = "empty-state-text";
    text.textContent = message;
    wrap.appendChild(text);
    return wrap;
  }

  function buildAlertSkeleton() {
    var wrap = document.createElement("div");
    wrap.className = "skeleton-stack";
    wrap.setAttribute("aria-hidden", "true");
    for (var i = 0; i < 2; i += 1) {
      var bar = document.createElement("span");
      bar.className = "skeleton-bar" + (i === 1 ? " skeleton-short" : "");
      wrap.appendChild(bar);
    }
    return wrap;
  }

  function renderHomeAlerts() {
    var list = byId("home-alerts");
    if (!list) {
      return;
    }
    list.textContent = "";
    if (!Array.isArray(state.communityAlerts)) {
      var loading = document.createElement("p");
      loading.className = "visually-hidden";
      loading.textContent = t("homeAlertsLoading");
      list.appendChild(loading);
      list.appendChild(buildAlertSkeleton());
      return;
    }
    if (state.communityAlerts.length === 0) {
      list.appendChild(buildEmptyState(t("communityNoAlerts")));
      return;
    }
    state.communityAlerts.slice(0, 3).forEach(function (alert) {
      if (!alert || typeof alert !== "object") {
        return;
      }
      var item = document.createElement("article");
      item.className = "home-alert-item";
      var warningText = document.createElement("p");
      warningText.className = "home-alert-warning";
      var warnings = alert.warning || {};
      warningText.textContent = warnings[state.lang] || warnings.en || "";
      item.appendChild(warningText);
      var meta = document.createElement("p");
      meta.className = "home-alert-meta";
      meta.textContent =
        t(SCAM_TYPE_KEYS[alert.scam_type] || "typeOther") +
        " · " +
        String(alert.date || "").slice(0, 10);
      item.appendChild(meta);
      list.appendChild(item);
    });
  }

  function loadHomeAlerts() {
    getJson("/community/alerts")
      .then(function (data) {
        state.communityAlerts = data && Array.isArray(data.alerts) ? data.alerts : [];
        renderCommunityAlerts();
        renderHomeAlerts();
      })
      .catch(function () {
        if (!Array.isArray(state.communityAlerts)) {
          state.communityAlerts = [];
        }
        renderHomeAlerts();
      });
  }

  function renderHomeFamilySummary() {
    var text = byId("home-family-text");
    if (!text) {
      return;
    }
    var status = state.familyStatus;
    if (status && status.configured && status.trusted_name) {
      text.textContent = t("homeFamilyReady").replace("{name}", status.trusted_name);
    } else {
      text.textContent = t("homeFamilyEmpty");
    }
  }

  function loadHomeFamilySummary() {
    getJson("/family/status?device_id=" + encodeURIComponent(getDeviceId()))
      .then(function (status) {
        state.familyStatus = status;
        renderHomeFamilySummary();
      })
      .catch(function () {
        renderHomeFamilySummary();
      });
  }

  function renderHomeDashboard() {
    renderHomeAlerts();
    renderHomeFamilySummary();
    loadHomeAlerts();
    loadHomeFamilySummary();
  }

  function runDemo(demoId) {
    var demo = DEMO_EXAMPLES[demoId];
    if (!demo) {
      return;
    }
    stopSpeaking();
    clearWarnings();
    byId("message-text").value = t(demo.textKey);
    byId("message-sender").value = t(demo.senderKey);
    checkMessage();
  }

  function openCheck(focusTarget) {
    stopSpeaking();
    clearWarnings();
    showScreen("screen-message");
    var target = null;
    if (focusTarget === "photo") {
      target = byId("photo-dropzone");
    } else if (focusTarget === "link") {
      target = byId("link-url");
    } else {
      target = byId("message-text");
    }
    if (!target) {
      return;
    }
    try {
      target.focus({ preventScroll: true });
    } catch (error) {
      target.focus();
    }
    if (target.scrollIntoView) {
      target.scrollIntoView({ block: "center" });
    }
  }

  function openEmergency() {
    clearWarnings();
    stopSpeaking();
    var note = byId("emergency-action-note");
    if (note) {
      note.hidden = true;
      note.textContent = "";
    }
    showScreen("screen-emergency");
  }

  function showEmergencyAction(key) {
    var note = byId("emergency-action-note");
    if (!note) {
      return;
    }
    note.textContent = t(key);
    note.hidden = false;
  }

  function openPrivacy() {
    stopSpeaking();
    clearWarnings();
    showScreen("screen-privacy");
  }

  function submitCommunityReport(event) {
    if (event && typeof event.preventDefault === "function") {
      event.preventDefault();
    }
    var select = byId("community-scam-type");
    var warning = byId("community-report-warning");
    setWarning(warning, null);
    state.reportSent = false;
    renderReportStatus();
    if (!select || !select.value) {
      setWarning(warning, "communityReportFailed");
      return;
    }

    var button = byId("btn-report-submit");
    if (button) {
      button.disabled = true;
    }
    postJson("/community/report", {
      scam_type: select.value,
      language: state.lang
    })
      .then(function () {
        state.reportSent = true;
        renderReportStatus();
        showToast(t("toastReportSent"), "good");
        loadCommunityAlerts();
      })
      .catch(function () {
        setWarning(warning, "communityReportFailed");
      })
      .then(function () {
        if (button) {
          button.disabled = false;
        }
      });
  }

  function bindEvents() {
    document.querySelectorAll(".lang-btn").forEach(function (button) {
      button.addEventListener("click", function () {
        setLanguage(button.dataset.lang);
      });
    });

    document.querySelectorAll(".js-theme-toggle").forEach(function (button) {
      button.addEventListener("click", toggleTheme);
    });

    bindMoreSheet();

    document.querySelectorAll("[data-demo]").forEach(function (button) {
      button.addEventListener("click", function () {
        runDemo(button.dataset.demo);
      });
    });

    var footerPrivacy = byId("btn-footer-privacy");
    if (footerPrivacy) {
      footerPrivacy.addEventListener("click", openPrivacy);
    }

    document.querySelectorAll(".js-back").forEach(function (button) {
      button.addEventListener("click", goHome);
    });

    byId("btn-check-message").addEventListener("click", function () {
      openCheck("message");
    });
    byId("btn-quick-message").addEventListener("click", function () {
      openCheck("message");
    });
    byId("btn-check-photo").addEventListener("click", function () {
      openCheck("photo");
    });
    byId("btn-check-link").addEventListener("click", function () {
      openCheck("link");
    });
    byId("btn-emergency").addEventListener("click", openEmergency);
    byId("btn-family").addEventListener("click", openFamilyHub);
    byId("btn-family-start").addEventListener("click", function () {
      openFamilySetup(false);
    });
    byId("btn-family-change").addEventListener("click", function () {
      openFamilySetup(true);
    });
    byId("btn-family-setup-back").addEventListener("click", openFamilyHub);
    byId("btn-family-save").addEventListener("click", saveFamily);
    byId("btn-family-done").addEventListener("click", function () {
      clearWarnings();
      renderFamilyStatus();
      showScreen("screen-family");
    });
    byId("btn-family-check-code").addEventListener("click", function () {
      clearWarnings();
      byId("family-verify-input").value = "";
      showScreen("screen-family-verify");
      byId("family-verify-input").focus();
    });
    byId("btn-family-verify-back").addEventListener("click", function () {
      clearWarnings();
      showScreen("screen-family");
    });
    byId("btn-family-verify-submit").addEventListener("click", verifyFamilyCode);
    byId("btn-family-result-back").addEventListener("click", function () {
      clearWarnings();
      showScreen("screen-family");
    });
    byId("btn-alert-family").addEventListener("click", alertFamily);

    byId("btn-submit-message").addEventListener("click", checkMessage);
    byId("btn-submit-photo").addEventListener("click", checkPhoto);
    byId("btn-submit-link").addEventListener("click", checkLink);

    byId("photo-input").addEventListener("change", handlePhotoChange);
    var dropzone = byId("photo-dropzone");
    if (dropzone) {
      dropzone.addEventListener("keydown", function (event) {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          byId("photo-input").click();
        }
      });
    }

    byId("btn-listen").addEventListener("click", speakVerdict);
    byId("btn-emergency-listen").addEventListener("click", speakEmergency);
    byId("btn-emergency-call-bank").addEventListener("click", function () {
      showEmergencyAction("emergencyActionNote");
    });
    byId("btn-emergency-block-card").addEventListener("click", function () {
      showEmergencyAction("emergencyActionNote");
    });
    byId("btn-another").addEventListener("click", goHome);
    byId("btn-home-community").addEventListener("click", openCommunity);

    byId("nav-home").addEventListener("click", goHome);
    byId("nav-check").addEventListener("click", function () {
      openCheck("message");
    });
    byId("nav-learn").addEventListener("click", openLearn);
    byId("nav-community").addEventListener("click", openCommunity);
    byId("nav-family").addEventListener("click", openFamilyHub);
    byId("nav-emergency").addEventListener("click", openEmergency);
    byId("nav-privacy").addEventListener("click", openPrivacy);
    byId("btn-privacy").addEventListener("click", openPrivacy);
    byId("btn-train-scam").addEventListener("click", function () {
      answerTraining("SCAM");
    });
    byId("btn-train-safe").addEventListener("click", function () {
      answerTraining("LOOKS_SAFE");
    });
    byId("btn-training-next").addEventListener("click", loadNextTrainingExample);
    byId("community-report-form").addEventListener("submit", submitCommunityReport);
  }

  function handleSharedText() {
    var params = new URLSearchParams(window.location.search);
    var parts = ["title", "text", "url"]
      .map(function (key) {
        return params.get(key);
      })
      .filter(function (value) {
        return typeof value === "string" && value.trim();
      });

    if (parts.length === 0) {
      return;
    }

    byId("message-text").value = parts.join("\n");
    showScreen("screen-message");
    try {
      window.history.replaceState(null, "", "/app/");
    } catch (error) {
      /* ignore */
    }
  }

  function registerServiceWorker() {
    if (!("serviceWorker" in navigator)) {
      return;
    }
    window.addEventListener("load", function () {
      navigator.serviceWorker.register("/app/sw.js", { scope: "/app/" }).catch(function () {
        /* offline shell is optional; the app still works online */
      });
    });
  }

  function init() {
    state.lang = loadSavedLanguage();
    applyTheme(loadInitialTheme());
    watchSystemTheme();
    getDeviceId();
    bindEvents();
    applyLanguage();
    setupInstallPrompt();
    showScreen("screen-home");
    renderHomeDashboard();
    handleSharedText();
    registerServiceWorker();
  }

  init();
})();
