(function () {
  "use strict";

  var STORAGE_KEY = "scamshield_lang";
  var DEVICE_STORAGE_KEY = "scamshield_device_id";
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

  var VERDICT_WORDS = {
    en: { SCAM: "SCAM", SUSPICIOUS: "BE CAREFUL", LOOKS_SAFE: "LOOKS SAFE" },
    fr: { SCAM: "ARNAQUE", SUSPICIOUS: "ATTENTION", LOOKS_SAFE: "SEMBLE SÛR" },
    derja: { SCAM: "SCAM", SUSPICIOUS: "RAD BALAK", LOOKS_SAFE: "YBAN SAFE" }
  };

  var LINK_VERDICT_WORDS = {
    en: { SCAM: "Danger", SUSPICIOUS: "Be careful", LOOKS_SAFE: "Looks safe" },
    fr: { SCAM: "Dangereux", SUSPICIOUS: "Attention", LOOKS_SAFE: "Semble sûr" },
    derja: { SCAM: "Khatar", SUSPICIOUS: "Rad balak", LOOKS_SAFE: "Yban safe" }
  };

  var TRANSLATIONS = {
    en: {
      tagline: "Before you click, ask the Shield.",
      homeTitle: "What do you want to check?",
      btnMessage: "Check a message",
      btnPhoto: "Check a photo",
      btnLink: "Check a link",
      btnEmergency: "I already clicked or paid",
      homeNote: "Free and private. No account needed.",
      btnBack: "Back",
      messageTitle: "Check a message",
      messageLabel: "Paste the message here",
      messagePlaceholder: "Paste the message here",
      senderLabel: "Sender (optional)",
      senderPlaceholder: "Name or phone number",
      btnCheck: "CHECK",
      messageEmpty: "Please paste the message first.",
      messageTooLong: "This message is too long. Please paste a shorter message.",
      photoTitle: "Check a photo",
      btnPickPhoto: "Pick a screenshot",
      photoNoFile: "Please pick a photo first.",
      photoTooBig: "This photo is bigger than 5 MB. Please pick a smaller photo.",
      photoBadType: "Please pick a PNG, JPG or WEBP photo.",
      linkTitle: "Check a link",
      linkLabel: "Paste the link here",
      linkPlaceholder: "https://...",
      linkEmpty: "Please paste the link first.",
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
      familyAlertFailed: "Could not send the alert. Call your family on their real number now."
    },
    fr: {
      tagline: "Avant de cliquer, demandez au Bouclier.",
      homeTitle: "Que voulez-vous vérifier ?",
      btnMessage: "Vérifier un message",
      btnPhoto: "Vérifier une photo",
      btnLink: "Vérifier un lien",
      btnEmergency: "J'ai déjà cliqué ou payé",
      homeNote: "Gratuit et privé. Aucun compte nécessaire.",
      btnBack: "Retour",
      messageTitle: "Vérifier un message",
      messageLabel: "Collez le message ici",
      messagePlaceholder: "Collez le message ici",
      senderLabel: "Expéditeur (optionnel)",
      senderPlaceholder: "Nom ou numéro de téléphone",
      btnCheck: "VÉRIFIER",
      messageEmpty: "Collez d'abord le message.",
      messageTooLong: "Ce message est trop long. Collez un message plus court.",
      photoTitle: "Vérifier une photo",
      btnPickPhoto: "Choisir une capture d'écran",
      photoNoFile: "Choisissez d'abord une photo.",
      photoTooBig: "Cette photo dépasse 5 Mo. Choisissez une photo plus petite.",
      photoBadType: "Choisissez une photo PNG, JPG ou WEBP.",
      linkTitle: "Vérifier un lien",
      linkLabel: "Collez le lien ici",
      linkPlaceholder: "https://...",
      linkEmpty: "Collez d'abord le lien.",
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
      familyAlertFailed: "Impossible d'envoyer l'alerte. Appelez votre famille sur son vrai numéro maintenant."
    },
    derja: {
      tagline: "9bal ma tnzel, se2el el Shield.",
      homeTitle: "Chnoua theb tverifi?",
      btnMessage: "Verifi message",
      btnPhoto: "Verifi taswira",
      btnLink: "Verifi lien",
      btnEmergency: "Déjà klikit wala khallast",
      homeNote: "Gratuit w privé. Ma testa7elch compte.",
      btnBack: "Rja3",
      messageTitle: "Verifi message",
      messageLabel: "Paste el message houni",
      messagePlaceholder: "Paste el message houni",
      senderLabel: "Chkoun b3athou (optionnel)",
      senderPlaceholder: "Ism wala numero",
      btnCheck: "VERIFI",
      messageEmpty: "Paste el message 9bal.",
      messageTooLong: "El message twil barcha. Paste message a9sar.",
      photoTitle: "Verifi taswira",
      btnPickPhoto: "Ekhtar taswira",
      photoNoFile: "Ekhtar taswira 9bal.",
      photoTooBig: "Taswira kbira aktar men 5 MB. Ekhtar taswira sghira.",
      photoBadType: "Ekhtar taswira PNG, JPG wala WEBP.",
      linkTitle: "Verifi lien",
      linkLabel: "Paste el lien houni",
      linkPlaceholder: "https://...",
      linkEmpty: "Paste el lien 9bal.",
      linkTooLong: "El lien twil barcha. Paste lien a9sar.",
      checking: "Kan verifi... chwaya sbr",
      errorHeadline: "Ma njemnach nverifiw.",
      errorText: "Ma tnzel 3la hatta 7aja. Se2el 3ayltik 9bal.",
      btnBackHome: "Rja3",
      reasonsTitle: "3lech?",
      stepsTitle: "Chnoua ta3mel",
      linksTitle: "Les liens fi el message",
      btnListen: "Sma3",
      btnAnother: "Verifi 7aja okhra",
      emergencyTitle: "Déjà klikit wala khallast",
      emergencyIntro: "Koun hedhi. A3mel el khotouat hadhi.",
      emergencySteps: [
        "Ma tpanikich. Haja tsir l'kol chad.",
        "3ayet lel bank tawwa w 9ollhom ybloquiw el carte.",
        "Baddel el mots de passe, 9bal el email w el bank.",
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
      familyNotSet: "Mazel ma sajeltech 7ad men 3ayltik. Configure el chakhs el thi9a tawwa.",
      btnFamilyStart: "Configure 3aylti",
      familyLoadFailed: "Ma njemnach nchargiw 3ayltik. 3awed jarreb.",
      familySetupTitle: "Configure 3ayltik",
      familyNameLabel: "Ism el chakhs el thi9a",
      familyNamePlaceholder: "Mathalan: Weldy Ahmed",
      familyPhoneLabel: "Numero telifoun mte3ou",
      familyPhonePlaceholder: "Mathalan: +216 20 123 456",
      familyCodeLabel: "Code word sirri (3 à 40 caractères)",
      familyCodePlaceholder: "Kelma ta3refha 3ayltik bark",
      familySetupNote: "El code word mte3ek yetsajel mkhallat, mouch en clair. Ma tsifetouch 3omrek fi message.",
      btnFamilySave: "SAJEL",
      familyNameEmpty: "Ekteb ism el chakhs 9bal.",
      familyNameLong: "El ism twil barcha (60 caractère maximum).",
      familyPhoneBad: "Ekteb numero telifoun sa7i7 (6 à 20 chiffre).",
      familyCodeBad: "El code word lezmou 3 à 40 caractère.",
      familySaveFailed: "Ma njemnach nsajlou. 3awed jarreb.",
      familyNeedSetup: "Configure 3ayltik w el code word 9bal, w ba3d a3mel Alerter ma famille.",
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
      familyVerifyTooMany: "Barcha essais ghalta. Sta7na 10 minutes, w ba3d 3ayet l'3ayltik 3al numero 7a9i9i mte3hom.",
      familyVerifyNotReady: "El 3ayla mazel ma tconfiguretc.",
      familyResultCorrect: "SA7I7",
      familyResultWrong: "GHALET",
      btnFamilyResultBack: "Rja3 l'3aylti",
      btnAlertFamily: "Nebbeh 3aylti",
      familyAlertFailed: "Ma njemnach nsifto el alerte. 3ayet l'3ayltik 3al numero 7a9i9i tawwa."
    }
  };

  var state = {
    lang: "en",
    lastResult: null,
    photoObjectUrl: null,
    deviceId: null,
    familyStatus: null,
    familyResult: null
  };

  function byId(id) {
    return document.getElementById(id);
  }

  function t(key) {
    var pack = TRANSLATIONS[state.lang] || TRANSLATIONS.en;
    if (Object.prototype.hasOwnProperty.call(pack, key)) {
      return pack[key];
    }
    return TRANSLATIONS.en[key] || key;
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
      "verdict-alert-warning"
    ].forEach(function (id) {
      setWarning(byId(id), null);
    });
  }

  function showScreen(id) {
    var screens = document.querySelectorAll(".screen");
    for (var i = 0; i < screens.length; i += 1) {
      screens[i].hidden = screens[i].id !== id;
    }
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
      if (key === "homeNote" || key === "emergencyIntro" || key === "btnBackHome") {
        i18nNodes[i].textContent = t(key);
      } else {
        i18nNodes[i].textContent = t(key);
      }
    }

    var placeholders = document.querySelectorAll("[data-i18n-placeholder]");
    for (var j = 0; j < placeholders.length; j += 1) {
      var placeholderKey = placeholders[j].dataset.i18nPlaceholder;
      placeholders[j].placeholder = t(placeholderKey);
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

    if (state.lastResult) {
      renderVerdict(state.lastResult);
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
    clearWarnings();
    var verdict = byId("screen-verdict");
    VERDICT_CLASSES.forEach(function (name) {
      verdict.classList.remove(name);
    });
    showScreen("screen-home");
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

  function fillList(listId, items) {
    var list = byId(listId);
    list.textContent = "";
    items.forEach(function (item) {
      var li = document.createElement("li");
      li.textContent = String(item);
      list.appendChild(li);
    });
  }

  function renderVerdict(data) {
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

    var wordPack = VERDICT_WORDS[state.lang] || VERDICT_WORDS.en;
    byId("verdict-word").textContent = wordPack[data.verdict] || data.verdict;
    byId("verdict-headline").textContent = data.headline;

    fillList("verdict-reasons", data.reasons.slice(0, 3));
    fillList("verdict-steps", data.next_steps);
    byId("verdict-warning").textContent = data.warning;

    var linksCard = byId("verdict-links-card");
    var linksList = byId("verdict-links-list");
    linksList.textContent = "";
    var links = Array.isArray(data.links_checked) ? data.links_checked : [];
    if (links.length > 0) {
      var linkLabels = LINK_VERDICT_WORDS[state.lang] || LINK_VERDICT_WORDS.en;
      links.forEach(function (item) {
        if (!item || typeof item !== "object") {
          return;
        }
        var li = document.createElement("li");
        var name = item.domain || item.url || "";
        var label = linkLabels[item.verdict] || String(item.verdict || "");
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

    showScreen("screen-verdict");
    screen.scrollTop = 0;
  }

  function showVerdict(data) {
    if (!isValidResult(data)) {
      showError();
      return;
    }
    state.lastResult = data;
    renderVerdict(data);
  }

  function showError() {
    stopSpeaking();
    state.lastResult = null;
    showScreen("screen-error");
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
      .then(function (response) {
        if (!response.ok) {
          var error = new Error("Request failed");
          error.status = response.status;
          throw error;
        }
        return response.json();
      });
  }

  function getJson(url) {
    return window.fetch(url).then(function (response) {
      if (!response.ok) {
        var error = new Error("Request failed");
        error.status = response.status;
        throw error;
      }
      return response.json();
    });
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

    setBusy(true);
    showLoading();
    postJson("/check/text", {
      text: text,
      sender: sender && sender.trim() ? sender.trim() : null,
      language: state.lang
    })
      .then(function (data) {
        showVerdict(data);
      })
      .catch(function () {
        showError();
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

    setBusy(true);
    showLoading();
    postJson("/check/link", { url: url, language: state.lang })
      .then(function (data) {
        showVerdict(data);
      })
      .catch(function () {
        showError();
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

    var formData = new FormData();
    formData.append("file", file);
    formData.append("language", state.lang);

    setBusy(true);
    showLoading();
    window
      .fetch("/check/image", { method: "POST", body: formData })
      .then(function (response) {
        if (!response.ok) {
          throw new Error("Request failed");
        }
        return response.json();
      })
      .then(function (data) {
        showVerdict(data);
      })
      .catch(function () {
        showError();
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

  function bindEvents() {
    document.querySelectorAll(".lang-btn").forEach(function (button) {
      button.addEventListener("click", function () {
        setLanguage(button.dataset.lang);
      });
    });

    document.querySelectorAll(".js-back").forEach(function (button) {
      button.addEventListener("click", goHome);
    });

    byId("btn-check-message").addEventListener("click", function () {
      clearWarnings();
      showScreen("screen-message");
      byId("message-text").focus();
    });
    byId("btn-check-photo").addEventListener("click", function () {
      clearWarnings();
      showScreen("screen-photo");
    });
    byId("btn-check-link").addEventListener("click", function () {
      clearWarnings();
      showScreen("screen-link");
      byId("link-url").focus();
    });
    byId("btn-emergency").addEventListener("click", function () {
      clearWarnings();
      stopSpeaking();
      showScreen("screen-emergency");
    });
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

    byId("btn-listen").addEventListener("click", speakVerdict);
    byId("btn-emergency-listen").addEventListener("click", speakEmergency);
    byId("btn-another").addEventListener("click", goHome);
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
    getDeviceId();
    bindEvents();
    applyLanguage();
    showScreen("screen-home");
    handleSharedText();
    registerServiceWorker();
  }

  init();
})();
