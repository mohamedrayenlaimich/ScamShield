(function () {
  "use strict";

  var STORAGE_KEY = "scamshield_lang";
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
      ]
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
      ]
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
      ]
    }
  };

  var state = {
    lang: "en",
    lastResult: null,
    photoObjectUrl: null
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

  function clearWarnings() {
    ["message-warning", "photo-warning", "link-warning"].forEach(function (id) {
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
          throw new Error("Request failed");
        }
        return response.json();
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
    bindEvents();
    applyLanguage();
    showScreen("screen-home");
    handleSharedText();
    registerServiceWorker();
  }

  init();
})();
