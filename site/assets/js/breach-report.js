(function () {
  "use strict";

  var INTAKE_ORIGIN = "https://intake.eyeeh.ca";
  var FETCH_TIMEOUT_MS = 15000;
  var PROGRESS_ANNOUNCE_INTERVAL_MS = 1000;
  var THEME_STORAGE_KEY = "eyeeh-theme";
  var LANG_STORAGE_KEY = "eyeeh-lang";
  var MIN_INCIDENT_DATE = "1990-01-01";
  var TIP_ID_RE = /^tip_[0-9a-f]{16}(?:[0-9a-f]{16})?$/;
  var DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
  var BLOCKED_HOST_SUFFIXES = [
    ".localhost",
    ".local",
    ".internal",
    ".arpa",
    ".corp",
    ".lan",
    ".localdomain"
  ];

  var ALLOWED_TAGS = Object.create(null);
  ["a", "code", "div", "p", "span", "strong", "ul", "li"].forEach(function (t) {
    ALLOWED_TAGS[t] = true;
  });
  var FORBIDDEN_ATTR_RE = /^(on|style$|srcdoc$|formaction$)/i;

  var I18N = {
    doc_title: [
      "EyeEh \u2014 Report a Potential Canadian Data Breach",
      "EyeEh \u2014 Signaler une fuite canadienne potentielle"
    ],
    tagline: ["Public Breach Tip Intake", "Signalement public de fuite"],
    nav_primary: ["Primary", "Navigation principale"],
    nav_menu: ["Menu", "Menu"],
    nav_status: ["Status", "\u00c9tat"],
    nav_sectors: ["Sectors", "Secteurs"],
    nav_network: ["Network (CA)", "R\u00e9seau (CA)"],
    nav_atlas: ["Atlas", "Atlas"],
    nav_breaches: ["Breaches", "Fuites"],
    nav_knowledge: ["Knowledge", "Guides"],
    nav_intelligence: ["Intelligence", "Renseignements"],
    nav_builder: ["Custom Builder", "Concepteur"],
    lang_group: ["Language", "Langue"],
    theme_group: ["Color theme", "Th\u00e8me de couleur"],
    theme_system: ["System", "Syst\u00e8me"],
    theme_light: ["Light", "Clair"],
    theme_dark: ["Dark", "Sombre"],
    skip_to_main: ["Skip to main content", "Aller au contenu principal"],
    bc_report: ["Report a Potential Breach", "Signaler une fuite potentielle"],
    page_heading: ["Report a Potential Canadian Breach", "Signaler une fuite canadienne potentielle"],
    btn_back_breaches: ["\u2190 Back to Breaches Feed", "\u2190 Retour aux fuites"],
    btn_verify_registry: ["Verify Entity Registry", "V\u00e9rifier un registre d'entit\u00e9s"],
    page_tagline: [
      "Tips enter EyeEh's private staging queue (intake.eyeeh.ca) for human verification before anything is published. Submitting here does NOT replace mandatory statutory reporting to CCCS, OPC, IPC, OIPC, or CAI.",
      "Les signalements entrent dans la file priv\u00e9e d'EyeEh (intake.eyeeh.ca) pour v\u00e9rification humaine. Ce formulaire ne remplace PAS la d\u00e9claration l\u00e9gale obligatoire au CCC, au CPVP, \u00e0 la CIPVP ou \u00e0 la CAI."
    ],
    safety_title: [
      "Do NOT submit personal, health, or secret data:",
      "N'envoyez AUCUNE donn\u00e9e personnelle, m\u00e9dicale ou secr\u00e8te :"
    ],
    safety_body: [
      "Never paste SINs, health card numbers (OHIP), patient charts, payment card numbers, passwords, private keys, API tokens, or stolen data dumps. Automated checks in your browser and on the server block sensitive identifiers immediately.",
      "Ne collez jamais de NAS, num\u00e9ros de carte sant\u00e9, dossiers m\u00e9dicaux, num\u00e9ros de carte de paiement, mots de passe, cl\u00e9s priv\u00e9es ou jetons API."
    ],
    form_heading: ["Submit a Sanitized Breach Tip", "Soumettre un signalement \u00e9pur\u00e9"],
    pow_note: [
      "To deter automated spam without CAPTCHAs or tracking cookies, your browser solves a brief SHA-256 Proof-of-Work challenge right before sending.",
      "Pour limiter les pourriels sans CAPTCHA ni t\u00e9moin de suivi, votre navigateur r\u00e9sout un bref d\u00e9fi de preuve de travail SHA-256 juste avant l'envoi."
    ],
    lbl_entity: ["Entity / Organization Name *", "Nom de l'entit\u00e9 ou organisation *"],
    lbl_domain: ["Primary Domain (optional)", "Domaine principal (facultatif)"],
    ph_domain: ["example.ca", "exemple.ca"],
    lbl_sector: ["Sector *", "Secteur *"],
    opt_sector_fs: ["Financial Services & Banking", "Services financiers et bancaires"],
    opt_sector_hc: ["Healthcare & Life Sciences", "Sant\u00e9 et sciences de la vie"],
    opt_sector_rh: ["Retail, Hospitality & POS", "Commerce de d\u00e9tail, h\u00f4tellerie et PDV"],
    opt_sector_ps: ["Public Sector & GovTech", "Secteur public et GovTech"],
    opt_sector_ls: ["Logistics, Aviation & Supply Chain", "Logistique, aviation et cha\u00eene d'approvisionnement"],
    opt_sector_pr: ["Legal, Accounting & Professional Services", "Services juridiques, comptables et professionnels"],
    opt_sector_tm: ["Telecom, MSP & IT Infrastructure", "T\u00e9l\u00e9coms, FSI/MSP et infrastructure TI"],
    opt_sector_er: ["Education & Research", "\u00c9ducation et recherche"],
    opt_sector_eu: ["Energy, Resources & Utilities", "\u00c9nergie, ressources et services publics"],
    opt_sector_sc: ["SaaS, Cloud & Digital Commerce", "SaaS, infonuagique et commerce num\u00e9rique"],
    opt_sector_other: ["Other / Unknown", "Autre / inconnu"],
    lbl_pt: ["Primary Jurisdiction *", "Juridiction principale *"],
    opt_pt_ca: ["Federal / Pan-Canadian (CA)", "F\u00e9d\u00e9ral / pancanadien (CA)"],
    opt_pt_bc: ["British Columbia (BC)", "Colombie-Britannique (BC)"],
    opt_pt_ab: ["Alberta (AB)", "Alberta (AB)"],
    opt_pt_sk: ["Saskatchewan (SK)", "Saskatchewan (SK)"],
    opt_pt_mb: ["Manitoba (MB)", "Manitoba (MB)"],
    opt_pt_on: ["Ontario (ON)", "Ontario (ON)"],
    opt_pt_qc: ["Qu\u00e9bec (QC)", "Qu\u00e9bec (QC)"],
    opt_pt_nb: ["New Brunswick (NB)", "Nouveau-Brunswick (NB)"],
    opt_pt_ns: ["Nova Scotia (NS)", "Nouvelle-\u00c9cosse (NS)"],
    opt_pt_pe: ["Prince Edward Island (PE)", "\u00cele-du-Prince-\u00c9douard (PE)"],
    opt_pt_nl: ["Newfoundland and Labrador (NL)", "Terre-Neuve-et-Labrador (NL)"],
    opt_pt_yt: ["Yukon (YT)", "Yukon (YT)"],
    opt_pt_nt: ["Northwest Territories (NT)", "Territoires du Nord-Ouest (NT)"],
    opt_pt_nu: ["Nunavut (NU)", "Nunavut (NU)"],
    lbl_category: ["Report Category *", "Cat\u00e9gorie de signalement *"],
    opt_cat_suspected: ["Suspected Exposure / Unverified", "Exposition suspect\u00e9e / non v\u00e9rifi\u00e9e"],
    opt_cat_confirmed: ["Confirmed Breach (Official Notice)", "Fuite confirm\u00e9e (avis officiel)"],
    opt_cat_ransomware: ["Ransomware / Extortion Claim", "Ran\u00e7ongiciel / revendication d'extorsion"],
    opt_cat_regulator: ["Regulator / Privacy Notice", "Avis d'organisme de r\u00e9glementation"],
    opt_cat_vuln: ["Vulnerability Disclosure (Private Sensitive)", "Divulgation de vuln\u00e9rabilit\u00e9 (priv\u00e9e sensible)"],
    lbl_severity: ["Estimated Severity *", "Gravit\u00e9 estim\u00e9e *"],
    opt_sev_medium: ["Medium", "Moyenne"],
    opt_sev_low: ["Low", "Faible"],
    opt_sev_high: ["High", "\u00c9lev\u00e9e"],
    opt_sev_critical: ["Critical", "Critique"],
    lbl_date: ["Incident / Discovery Date (optional)", "Date de l'incident / d\u00e9couverte (facultatif)"],
    lbl_role: ["Your Role *", "Votre r\u00f4le *"],
    opt_role_observer: ["Public Observer", "Observateur public"],
    opt_role_affected: ["Affected Individual", "Personne touch\u00e9e"],
    opt_role_researcher: ["Security Researcher", "Chercheur en s\u00e9curit\u00e9"],
    opt_role_org: ["Organization Representative", "Repr\u00e9sentant de l'organisation"],
    opt_role_whistleblower: ["Employee / Whistleblower (Private Sensitive)", "Employ\u00e9 / lanceur d'alerte (priv\u00e9 sensible)"],
    opt_role_journalist: ["Journalist", "Journaliste"],
    lbl_summary: ["Sanitized Summary * (20\u20132,000 characters)", "R\u00e9sum\u00e9 \u00e9pur\u00e9 * (20 \u00e0 2 000 caract\u00e8res)"],
    ph_summary: [
      "Describe what happened, approximate scope, and how this was observed \u2014 without pasting any personal data, passwords, or private keys.",
      "D\u00e9crivez l'incident, l'ampleur approximative et comment il a \u00e9t\u00e9 observ\u00e9 \u2014 sans coller de donn\u00e9es personnelles, mots de passe ou cl\u00e9s priv\u00e9es."
    ],
    lbl_data_types: ["Reportedly Affected Data Categories (optional)", "Cat\u00e9gories de donn\u00e9es touch\u00e9es (facultatif)"],
    dt_names: ["Names / Contacts", "Noms / coordonn\u00e9es"],
    dt_emails: ["Email Addresses", "Adresses courriel"],
    dt_creds: ["Credentials / Hashes", "Identifiants / hachages"],
    dt_financial: ["Financial / Payment", "Donn\u00e9es financi\u00e8res / paiement"],
    dt_gov: ["Government IDs", "Pi\u00e8ces d'identit\u00e9 gouvernementales"],
    dt_health: ["Health Records (PHI)", "Dossiers m\u00e9dicaux (RPS)"],
    dt_hr: ["Employee / HR", "Employ\u00e9s / RH"],
    dt_customer: ["Customer Records", "Dossiers clients"],
    dt_code: ["Internal Docs / Code", "Documents internes / code"],
    dt_unknown: ["Unknown", "Inconnu"],
    lbl_urls: [
      "Public Evidence / Official Notice URLs (optional, up to 5 HTTPS links, one per line)",
      "URL publiques / avis officiels (facultatif, max 5 liens HTTPS, un par ligne)"
    ],
    ph_urls: ["https://example.ca/security-notice", "https://exemple.ca/avis-securite"],
    lbl_contact: [
      "Optional Private Follow-Up Contact (email, Telegram, or Signal \u2014 never shown publicly)",
      "Contact priv\u00e9 de suivi (facultatif : courriel, Telegram ou Signal \u2014 jamais publi\u00e9)"
    ],
    btn_submit: ["Screen & Submit Tip", "V\u00e9rifier et soumettre"],
    btn_copy_fallback: ["Copy Sanitized Summary", "Copier le r\u00e9sum\u00e9 \u00e9pur\u00e9"],
    btn_reset: ["Clear Form", "Effacer"],
    lookup_heading: ["Check Tip Receipt Status", "V\u00e9rifier le statut d'un signalement"],
    lookup_note: [
      "Enter your receipt ID (e.g. tip_0123456789abcdef\u2026) to check its review status. No entity, summary text, or submission counts are ever returned publicly.",
      "Entrez votre identifiant de re\u00e7u (ex. tip_0123456789abcdef\u2026) pour v\u00e9rifier son \u00e9tat de r\u00e9vision. Aucun nom d'entit\u00e9, r\u00e9sum\u00e9 ou compteur n'est retourn\u00e9 publiquement."
    ],
    receipt_status_prefix: ["Status: ", "Statut : "],
    receipt_updated_prefix: ["Updated: ", "Mis \u00e0 jour : "],
    lbl_receipt_id: ["Tip Receipt ID", "Identifiant de re\u00e7u"],
    ph_receipt_id: ["tip_0123456789abcdef...", "tip_0123456789abcdef..."],
    btn_lookup: ["Check Status", "V\u00e9rifier"],
    direct_heading: ["Direct & Official Statutory Reporting Channels", "Canaux directs et d\u00e9clarations l\u00e9gales officielles"],
    direct_card_title: ["Direct Encrypted / Private Contact", "Contact priv\u00e9 / chiffr\u00e9 direct"],
    direct_card_prefix: [
      "Prefer not to use the web form? Send a sanitized summary directly via ",
      "Vous pr\u00e9f\u00e9rez ne pas utiliser le formulaire Web ? Envoyez un r\u00e9sum\u00e9 \u00e9pur\u00e9 directement \u00e0 "
    ],
    direct_card_mid: [" or ", " ou au "],
    regulators_card_title: ["CCCS & Privacy Regulators", "CCC et commissaires \u00e0 la vie priv\u00e9e"],
    footer_privacy_label: ["Privacy guarantee:", "Garantie de confidentialit\u00e9 :"],
    footer_privacy_body: [
      "No tracking cookies, no raw client IP storage, and private triage quarantine only.",
      "Aucun t\u00e9moin de suivi, aucune adresse IP brute stock\u00e9e et quarantaine de triage priv\u00e9e uniquement."
    ],
    footer_govdata: ["GovData (CA)", "GovData (CA)"],
    footer_github: ["GitHub Repository", "D\u00e9p\u00f4t GitHub"],
    footer_privacy_policy: ["Privacy Policy", "Politique de confidentialit\u00e9"],
    footer_security_policy: ["Security Policy", "Politique de s\u00e9curit\u00e9"],
    footer_license: ["Apache-2.0 License \u00a9 2026 Andrew Paolucci", "Licence Apache-2.0 \u00a9 2026 Andrew Paolucci"],
    chars_suffix: [" / 2,000 characters", " / 2 000 caract\u00e8res"],
    err_entity: ["Entity name must be 2\u2013160 characters.", "Le nom de l'entit\u00e9 doit contenir de 2 \u00e0 160 caract\u00e8res."],
    err_domain: [
      "Primary domain must be a valid public domain name (e.g. example.ca).",
      "Le domaine principal doit \u00eatre un nom de domaine public valide (ex. exemple.ca)."
    ],
    err_date: [
      "Incident date must be a valid calendar date between 1990-01-01 and tomorrow.",
      "La date de l'incident doit \u00eatre une date valide entre 1990-01-01 et demain."
    ],
    err_summary: ["Summary must be 20\u20132,000 characters.", "Le r\u00e9sum\u00e9 doit contenir de 20 \u00e0 2 000 caract\u00e8res."],
    err_contact_len: [
      "Follow-up contact must be at most 160 characters.",
      "Le contact de suivi doit contenir au plus 160 caract\u00e8res."
    ],
    err_url_limit: ["Provide at most 5 public HTTPS evidence URLs.", "Fournissez au plus 5 URL HTTPS publiques."],
    err_url_invalid: [
      "Invalid evidence URL (HTTPS port 443 public hosts only): ",
      "URL invalide (HTTPS port 443 et h\u00f4tes publics uniquement) : "
    ],
    err_pii_key: ["Private key block detected", "Bloc de cl\u00e9 priv\u00e9e d\u00e9tect\u00e9"],
    err_pii_token: ["API token, Bearer credential, or DB URI secret detected", "Jeton API, secret Bearer ou URI BD d\u00e9tect\u00e9"],
    err_pii_health: ["Health card / OHIP / RAMQ / PHN pattern detected", "Num\u00e9ro de carte sant\u00e9 / OHIP / RAMQ / PHN d\u00e9tect\u00e9"],
    err_pii_creds: ["Multiple credential dump lines detected", "Plusieurs lignes d'identifiants d\u00e9tect\u00e9es"],
    err_pii_sin: ["Possible Canadian SIN detected", "NAS canadien potentiel d\u00e9tect\u00e9"],
    err_pii_card: ["Possible payment card number detected", "Num\u00e9ro de carte de paiement potentiel d\u00e9tect\u00e9"],
    status_sensitive_blocked: ["Sensitive data blocked: ", "Donn\u00e9es sensibles bloqu\u00e9es : "],
    status_remove_sensitive: [
      ". Remove sensitive values before copying.",
      ". Retirez les valeurs sensibles avant de copier."
    ],
    status_copied_fallback: [
      "Sanitized summary copied. Send directly to security@enhancedheuristics.ca or +1 (437) 332-1211 (Telegram TitanHoldCA / Signal).",
      "R\u00e9sum\u00e9 \u00e9pur\u00e9 copi\u00e9. Envoyez-le \u00e0 security@enhancedheuristics.ca ou au +1 (437) 332-1211 (Telegram TitanHoldCA / Signal)."
    ],
    status_clipboard_fail: ["Clipboard unavailable. Select text manually.", "Presse-papiers indisponible. Copiez le texte manuellement."],
    status_clipboard_unsupported: ["Clipboard unavailable in this browser.", "Presse-papiers non pris en charge par ce navigateur."],
    status_fix_before_submit: ["Please fix before submitting:", "Veuillez corriger avant l'envoi :"],
    status_blocked_prefix: ["BLOCKED: ", "BLOQU\u00c9 : "],
    status_requesting_pow: [
      "Requesting Proof-of-Work challenge from intake.eyeeh.ca\u2026",
      "Demande du d\u00e9fi de preuve de travail \u00e0 intake.eyeeh.ca\u2026"
    ],
    status_solving_pow_bits_pre: ["Solving anti-spam Proof-of-Work (", "R\u00e9solution de la preuve de travail anti-pourriel ("],
    status_solving_pow_bits_post: [" bits) locally in your browser\u2026", " bits) dans votre navigateur\u2026"],
    status_solving_pow_hashes_post: [" hashes checked)\u2026", " hachages v\u00e9rifi\u00e9s)\u2026"],
    status_pow_timeout: [
      "Proof-of-Work solver timed out before finding a solution. Retry or use Copy Sanitized Summary.",
      "D\u00e9lai d\u00e9pass\u00e9 pour le calcul de preuve de travail. R\u00e9essayez ou utilisez Copier le r\u00e9sum\u00e9 \u00e9pur\u00e9."
    ],
    status_pow_refreshing: [
      "Challenge expired while solving; requesting a fresh challenge\u2026",
      "Le d\u00e9fi a expir\u00e9 pendant le calcul ; demande d'un nouveau d\u00e9fi\u2026"
    ],
    status_submitting: [
      "Submitting sanitized tip to private triage queue\u2026",
      "Envoi du signalement \u00e9pur\u00e9 vers la file de triage priv\u00e9e\u2026"
    ],
    status_rejected_prefix: ["Submission rejected (", "Envoi refus\u00e9 ("],
    status_rejected_default: ["Check fields and try again.", "V\u00e9rifiez les champs et r\u00e9essayez."],
    status_forbidden_region: [
      "Access restricted (HTTP 403). Automated intake is restricted to Canada; use Copy Sanitized Summary and email security@enhancedheuristics.ca.",
      "Acc\u00e8s restreint (HTTP 403). Le signalement automatis\u00e9 est limit\u00e9 au Canada ; copiez le r\u00e9sum\u00e9 \u00e9pur\u00e9 et envoyez-le \u00e0 security@enhancedheuristics.ca."
    ],
    status_rate_limited: [
      "Rate limit reached (HTTP 429). Wait briefly and try again, or send directly to security@enhancedheuristics.ca.",
      "Limite de requ\u00eates atteinte (HTTP 429). Patientez un instant ou envoyez directement \u00e0 security@enhancedheuristics.ca."
    ],
    status_daily_cap: [
      "Daily automated intake cap reached (HTTP 503). Send sanitized summaries directly to security@enhancedheuristics.ca.",
      "Plafond quotidien atteint (HTTP 503). Envoyez votre r\u00e9sum\u00e9 \u00e9pur\u00e9 directement \u00e0 security@enhancedheuristics.ca."
    ],
    status_received_title: ["Tip received! Receipt ID: ", "Signalement re\u00e7u ! Identifiant : "],
    status_save_receipt: [
      "Save your receipt ID to check review status later.",
      "Conservez votre identifiant pour v\u00e9rifier l'avancement plus tard."
    ],
    status_unreachable_title: [
      "Intake service unreachable right now. ",
      "Le service de signalement est temporairement inaccessible. "
    ],
    status_unreachable_body: [
      "Click \"Copy Sanitized Summary\" above and send directly to security@enhancedheuristics.ca or +1 (437) 332-1211 (Telegram TitanHoldCA / Signal).",
      "Cliquez sur \u00ab Copier le r\u00e9sum\u00e9 \u00e9pur\u00e9 \u00bb ci-dessus et envoyez-le \u00e0 security@enhancedheuristics.ca ou au +1 (437) 332-1211 (Telegram TitanHoldCA / Signal)."
    ],
    status_bad_json_resp: [
      "Unexpected response from intake service (non-JSON gateway error).",
      "R\u00e9ponse inattendue du service (erreur passerelle non JSON)."
    ],
    lookup_invalid_id: [
      "Enter a valid receipt ID (tip_ followed by 16 or 32 lowercase hex characters).",
      "Entrez un identifiant valide (tip_ suivi de 16 ou 32 caract\u00e8res hexad\u00e9cimaux minuscules)."
    ],
    lookup_not_found: ["Receipt ID not found.", "Identifiant de re\u00e7u introuvable."],
    lookup_unreachable: [
      "Unable to reach intake.eyeeh.ca. Try again later.",
      "Impossible de joindre intake.eyeeh.ca. R\u00e9essayez plus tard."
    ]
  };

  var currentLang = "en";
  function tr(key) {
    var entry = I18N[key];
    if (!entry) return key;
    return currentLang === "fr" ? entry[1] : entry[0];
  }

  function isBlockedHost(hostname) {
    var h = String(hostname || "").toLowerCase();
    if (!h || h === "localhost" || h.endsWith(".")) return true;
    for (var i = 0; i < BLOCKED_HOST_SUFFIXES.length; i += 1) {
      if (h.endsWith(BLOCKED_HOST_SUFFIXES[i])) return true;
    }
    if (h.indexOf(":") !== -1 || h.indexOf("[") !== -1) return true;
    if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return true;
    if (/^\d+(?:\.\d+){1,3}$/.test(h)) return true;
    if (!DOMAIN_RE.test(h)) return true;
    return false;
  }

  function safeHttpsUrl(raw) {
    if (typeof raw !== "string") return null;
    var trimmed = raw.trim();
    if (!trimmed || trimmed.length > 512 || /[\u0000-\u001f\u007f\\]/.test(trimmed)) return null;
    var parsed;
    try { parsed = new URL(trimmed); } catch (_e) { return null; }
    if (parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password) return null;
    if (parsed.port && parsed.port !== "443") return null;
    if (isBlockedHost(parsed.hostname)) return null;
    return parsed.toString();
  }

  function el(tag, attrs, children) {
    var lower = String(tag || "").toLowerCase();
    if (!ALLOWED_TAGS[lower]) throw new Error("Disallowed tag: " + lower);
    var node = document.createElement(lower);
    if (attrs && typeof attrs === "object") {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (FORBIDDEN_ATTR_RE.test(k)) throw new Error("Disallowed attribute: " + k);
        if (k === "href") {
          var checked = safeHttpsUrl(String(v));
          if (!checked) throw new Error("Unsafe href: " + String(v));
          node.setAttribute("href", checked);
          return;
        }
        node.setAttribute(k, v === true ? "" : String(v));
      });
    }
    if (children !== null && children !== undefined && children !== false) {
      var list = Array.isArray(children) ? children : [children];
      list.forEach(function (c) {
        if (c === null || c === undefined || c === false) return;
        if (typeof c === "string" || typeof c === "number") {
          node.appendChild(document.createTextNode(String(c)));
        } else {
          node.appendChild(c);
        }
      });
    }
    return node;
  }

  function passesLuhn(digits) {
    if (!/^\d+$/.test(digits)) return false;
    var sum = 0;
    var alt = false;
    for (var i = digits.length - 1; i >= 0; i -= 1) {
      var n = Number(digits[i]);
      if (alt) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      alt = !alt;
    }
    return sum > 0 && sum % 10 === 0;
  }

  function hasPaymentCardBinAndLength(digits) {
    if (/^4\d{12}(?:\d{3})?(?:\d{3})?$/.test(digits)) return true;
    if (/^(?:5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12})$/.test(digits)) return true;
    if (/^3[47]\d{13}$/.test(digits)) return true;
    if (/^(?:6011\d{12}|65\d{14}|64[4-9]\d{13})$/.test(digits)) return true;
    if (/^3(?:0[0-5]|[68]\d)\d{11}$/.test(digits)) return true;
    if (/^35(?:2[89]|[3-8]\d)\d{12}$/.test(digits)) return true;
    if (/^62\d{14,17}$/.test(digits)) return true;
    return false;
  }

  function normalizeForPrivacyScan(text) {
    return String(text || "")
      .normalize("NFKC")
      .replace(/[\p{Pd}\u2212]/gu, "-")
      .replace(/\p{Zs}/gu, " ")
      .replace(/[\p{Cf}\u034F\uFE00-\uFE0F]+/gu, "");
  }

  var CRA_BN_RE = /\b\d{9}\s?(?:RC|RP|RT|RM|RZ|RR|RD|RE|RN|RG|SL|LT|ZA)\d{4}\b/gi;
  var IPV4_LITERAL_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
  var URL_TOKEN_RE = /https?:\/\/[^\s?#]{1,512}/gi;
  var SIN_RE = /\b(\d{3})[\s.\-\/]?(\d{3})[\s.\-\/]?(\d{3})\b/g;
  var OHIP_LABELED_RE = /\b(?:ohip|health[ \t]{0,4}card)(?:[ \t]{0,4}(?:#|no\.?|number))?[ \t]{0,4}[:=]?[ \t]{0,4}\d{4}[-\s]?\d{3}[-\s]?\d{3}(?:[-\s]?[A-Z]{2})?\b/i;
  var OHIP_UNLABELED_RE = /\b\d{4}[-\s]\d{3}[-\s]\d{3}[-\s]?[A-Z]{2}\b|\b\d{10}-[A-Z]{2}\b/;
  var RAMQ_LABELED_RE = /\b(?:ramq|nam|assurance[ \t]{1,4}maladie)(?:[ \t]{0,4}(?:#|no\.?|number|num[e\u00e9]ro))?[ \t]{0,4}[:=]?[ \t]{0,4}[A-Z]{4}[-\s]?\d{4}[-\s]?\d{4}\b/i;
  var RAMQ_UNLABELED_RE = /\b[A-Z]{4}[-\s]\d{2}(?:0[1-9]|1[0-2]|5[1-9]|6[0-2])[-\s](?:0[1-9]|[12]\d|3[01])\d{2}\b/;
  var PHN_RE = /\b(?:phn|care[ \t]{0,4}card|personal[ \t]{1,4}health[ \t]{1,4}(?:number|id))(?:[ \t]{0,4}(?:#|no\.?|number))?[ \t]{0,4}[:=]?[ \t]{0,4}\d{3,4}[-\s]?\d{3}[-\s]?\d{3,4}\b/i;
  var CARD_RE = /\b\d(?:[\s.\-\/]?\d){12,18}\b/g;
  var PEM_RE = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/i;
  var TOKEN_RE = /\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[baprs]-[A-Za-z0-9-]{20,}|eyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}|cf(?:at|ut)?_[A-Za-z0-9_-]{30,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{30,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{30,})\b/;
  var BEARER_HEADER_RE = /\bAuthorization[ \t]{0,4}:[ \t]{0,8}Bearer[ \t]{1,8}[A-Za-z0-9._~+/=-]{20,}\b/i;
  var DB_URI_CRED_RE = /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql):\/\/[^/\s:@]{1,64}:[^/\s@]{4,128}@[^\s/]{2,}/i;
  var CRED_COLON_LINE_RE = /^[ \t]{0,16}[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,10}[A-Za-z]{2,63}[ \t]{0,8}[:\t|][ \t]{0,8}[^\s]{6,256}(?:[ \t]{1,4}\([^)\r\n]{1,32}\))?[ \t]{0,16}$/gm;
  var CRED_CSV_LINE_RE = /^[ \t]{0,16}[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,10}[A-Za-z]{2,63}[,;][^\s,;]{6,256}(?:[,;][^\r\n]{0,64})?[ \t]{0,16}$/gm;

  function detectClientPiiOrSecrets(draft) {
    var d = draft && typeof draft === "object" ? draft : {};
    var corpus = normalizeForPrivacyScan(
      [
        d.entity_name || "",
        d.entity_domain || "",
        d.summary || "",
        d.reporter_contact || ""
      ].concat(Array.isArray(d.evidence_urls) ? d.evidence_urls : []).join("\n")
    );

    var reasons = [];
    if (PEM_RE.test(corpus)) reasons.push(tr("err_pii_key"));
    if (TOKEN_RE.test(corpus) || BEARER_HEADER_RE.test(corpus) || DB_URI_CRED_RE.test(corpus)) {
      reasons.push(tr("err_pii_token"));
    }
    if (
      OHIP_LABELED_RE.test(corpus) ||
      OHIP_UNLABELED_RE.test(corpus) ||
      RAMQ_LABELED_RE.test(corpus) ||
      RAMQ_UNLABELED_RE.test(corpus) ||
      PHN_RE.test(corpus)
    ) {
      reasons.push(tr("err_pii_health"));
    }
    var colonCreds = corpus.match(CRED_COLON_LINE_RE) || [];
    var csvCreds = corpus.match(CRED_CSV_LINE_RE) || [];
    if (colonCreds.length + csvCreds.length >= 2) reasons.push(tr("err_pii_creds"));

    var sinCorpus = corpus
      .replace(CRA_BN_RE, " ")
      .replace(IPV4_LITERAL_RE, " ")
      .replace(URL_TOKEN_RE, function (u) { return u.replace(/\/\d{9}(?=\/|$)/g, "/"); });
    SIN_RE.lastIndex = 0;
    var m;
    while ((m = SIN_RE.exec(sinCorpus)) !== null) {
      var sin = m[1] + m[2] + m[3];
      if (sin[0] !== "0" && sin[0] !== "8" && passesLuhn(sin)) {
        reasons.push(tr("err_pii_sin"));
        break;
      }
    }

    CARD_RE.lastIndex = 0;
    while ((m = CARD_RE.exec(corpus)) !== null) {
      var digits = m[0].replace(/[\s.\-\/]/g, "");
      if (
        digits.length >= 13 &&
        digits.length <= 19 &&
        hasPaymentCardBinAndLength(digits) &&
        passesLuhn(digits)
      ) {
        reasons.push(tr("err_pii_card"));
        break;
      }
    }
    return reasons;
  }

  function isValidIncidentDate(raw, nowMs) {
    if (raw === null || raw === undefined || raw === "") return true;
    var trimmed = String(raw).trim();
    if (!trimmed) return true;
    if (!/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) return false;
    var parsedMs = Date.parse(trimmed + "T00:00:00Z");
    if (!Number.isFinite(parsedMs) || new Date(parsedMs).toISOString().slice(0, 10) !== trimmed) {
      return false;
    }
    var maxDate = new Date((nowMs || Date.now()) + 86400000).toISOString().slice(0, 10);
    return trimmed >= MIN_INCIDENT_DATE && trimmed <= maxDate;
  }

  function validateDraft(draft, nowMs) {
    var errors = [];
    var d = draft && typeof draft === "object" ? draft : {};
    var entity = String(d.entity_name || "").trim();
    var entityLenErr = entity.length < 2 || entity.length > 160;
    if (entityLenErr) errors.push(tr("err_entity"));

    var domain = String(d.entity_domain || "").trim().toLowerCase();
    var domainErr = Boolean(domain && (!DOMAIN_RE.test(domain) || isBlockedHost(domain)));
    if (domainErr) {
      errors.push(tr("err_domain"));
    }

    var dateErr = !isValidIncidentDate(d.incident_date, nowMs);
    if (dateErr) {
      errors.push(tr("err_date"));
    }

    var summary = String(d.summary || "").trim();
    var summaryLenErr = summary.length < 20 || summary.length > 2000;
    if (summaryLenErr) errors.push(tr("err_summary"));

    var urls = Array.isArray(d.evidence_urls) ? d.evidence_urls : [];
    var urlsCountErr = urls.length > 5;
    if (urlsCountErr) errors.push(tr("err_url_limit"));
    var badUrlsErr = false;
    urls.forEach(function (u) {
      if (!safeHttpsUrl(u)) {
        badUrlsErr = true;
        errors.push(tr("err_url_invalid") + u);
      }
    });

    var contact = String(d.reporter_contact || "").trim();
    var contactLenErr = contact.length > 160;
    if (contactLenErr) errors.push(tr("err_contact_len"));

    var entityPii = detectClientPiiOrSecrets({ entity_name: entity });
    var domainPii = detectClientPiiOrSecrets({ entity_domain: domain });
    var summaryPii = detectClientPiiOrSecrets({ summary: summary });
    var urlsPii = detectClientPiiOrSecrets({ evidence_urls: urls });
    var contactPii = detectClientPiiOrSecrets({ reporter_contact: contact });

    var piiReasons = detectClientPiiOrSecrets({
      entity_name: entity,
      entity_domain: domain,
      summary: summary,
      reporter_contact: contact,
      evidence_urls: urls
    });
    return {
      ok: errors.length === 0 && piiReasons.length === 0,
      errors: errors,
      piiReasons: piiReasons,
      fieldErrors: {
        entity: entityLenErr || entityPii.length > 0,
        domain: domainErr || domainPii.length > 0,
        date: dateErr,
        summary: summaryLenErr || summaryPii.length > 0,
        urls: urlsCountErr || badUrlsErr || urlsPii.length > 0,
        contact: contactLenErr || contactPii.length > 0
      }
    };
  }

  function countLeadingZeroBits(bytes) {
    var count = 0;
    for (var i = 0; i < bytes.length; i += 1) {
      var byte = bytes[i];
      if (byte === 0) { count += 8; continue; }
      for (var bit = 7; bit >= 0; bit -= 1) {
        if ((byte & (1 << bit)) === 0) count += 1;
        else return count;
      }
    }
    return count;
  }

  var SHA256_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];
  // Pre-allocated scratch buffers eliminate ~500k per-hash Uint8Array allocations during PoW solving.
  var SHA256_W = new Int32Array(64);
  var SHA256_PAD_SCRATCH = new Uint8Array(512);
  var SHA256_OUT_SCRATCH = new Uint8Array(32);

  function sha256DigestBytesInto(bytes, out) {
    var len = bytes.length;
    var bitLen = len * 8;
    var paddedLen = Math.ceil((len + 9) / 64) * 64;
    var padded = paddedLen <= SHA256_PAD_SCRATCH.length ? SHA256_PAD_SCRATCH : new Uint8Array(paddedLen);
    padded.set(bytes, 0);
    padded[len] = 0x80;
    padded.fill(0, len + 1, paddedLen - 8);
    var hi = Math.floor(bitLen / 0x100000000);
    var lo = bitLen >>> 0;
    padded[paddedLen - 8] = (hi >>> 24) & 0xff;
    padded[paddedLen - 7] = (hi >>> 16) & 0xff;
    padded[paddedLen - 6] = (hi >>> 8) & 0xff;
    padded[paddedLen - 5] = hi & 0xff;
    padded[paddedLen - 4] = (lo >>> 24) & 0xff;
    padded[paddedLen - 3] = (lo >>> 16) & 0xff;
    padded[paddedLen - 2] = (lo >>> 8) & 0xff;
    padded[paddedLen - 1] = lo & 0xff;

    var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    var w = SHA256_W;

    for (var offset = 0; offset < paddedLen; offset += 64) {
      for (var i = 0; i < 16; i += 1) {
        var j = offset + i * 4;
        w[i] = (padded[j] << 24) | (padded[j + 1] << 16) | (padded[j + 2] << 8) | padded[j + 3];
      }
      for (var i2 = 16; i2 < 64; i2 += 1) {
        var x = w[i2 - 15];
        var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        var y = w[i2 - 2];
        var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        w[i2] = (w[i2 - 16] + s0 + w[i2 - 7] + s1) | 0;
      }
      var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (var r = 0; r < 64; r += 1) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var ch = (e & f) ^ ((~e) & g);
        var t1 = (h + S1 + ch + SHA256_K[r] + w[r]) | 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
      h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
    }

    out[0] = (h0 >>> 24) & 0xff; out[1] = (h0 >>> 16) & 0xff; out[2] = (h0 >>> 8) & 0xff; out[3] = h0 & 0xff;
    out[4] = (h1 >>> 24) & 0xff; out[5] = (h1 >>> 16) & 0xff; out[6] = (h1 >>> 8) & 0xff; out[7] = h1 & 0xff;
    out[8] = (h2 >>> 24) & 0xff; out[9] = (h2 >>> 16) & 0xff; out[10] = (h2 >>> 8) & 0xff; out[11] = h2 & 0xff;
    out[12] = (h3 >>> 24) & 0xff; out[13] = (h3 >>> 16) & 0xff; out[14] = (h3 >>> 8) & 0xff; out[15] = h3 & 0xff;
    out[16] = (h4 >>> 24) & 0xff; out[17] = (h4 >>> 16) & 0xff; out[18] = (h4 >>> 8) & 0xff; out[19] = h4 & 0xff;
    out[20] = (h5 >>> 24) & 0xff; out[21] = (h5 >>> 16) & 0xff; out[22] = (h5 >>> 8) & 0xff; out[23] = h5 & 0xff;
    out[24] = (h6 >>> 24) & 0xff; out[25] = (h6 >>> 16) & 0xff; out[26] = (h6 >>> 8) & 0xff; out[27] = h6 & 0xff;
    out[28] = (h7 >>> 24) & 0xff; out[29] = (h7 >>> 16) & 0xff; out[30] = (h7 >>> 8) & 0xff; out[31] = h7 & 0xff;
    return out;
  }

  function computePowMaxIterations(targetBits) {
    var clamped = Math.max(8, Math.min(28, Math.floor(Number(targetBits) || 18)));
    return Math.max(5000000, Math.min(2000000000, 10 * Math.pow(2, clamped)));
  }

  function solvePowChallenge(challengeToken, difficultyBits, onProgress, expiresAtSec) {
    var enc = new TextEncoder();
    var target = Math.max(8, Math.min(28, Math.floor(Number(difficultyBits) || 18)));
    var maxIterations = computePowMaxIterations(target);
    var prefixBytes = enc.encode(challengeToken + ":");
    var nonce = 0;
    var buf = new Uint8Array(prefixBytes.length + 16);
    buf.set(prefixBytes, 0);

    return new Promise(function (resolve, reject) {
      function step() {
        if (typeof expiresAtSec === "number" && Number.isFinite(expiresAtSec) && Date.now() / 1000 >= expiresAtSec - 10) {
          var expErr = new Error("pow_expired");
          expErr.code = "pow_expired";
          reject(expErr);
          return;
        }
        var batchEnd = Math.min(maxIterations, nonce + 4096);
        while (nonce < batchEnd) {
          var s = String(nonce);
          for (var i = 0; i < s.length; i += 1) {
            buf[prefixBytes.length + i] = s.charCodeAt(i);
          }
          var view = buf.subarray(0, prefixBytes.length + s.length);
          if (countLeadingZeroBits(sha256DigestBytesInto(view, SHA256_OUT_SCRATCH)) >= target) {
            resolve(s);
            return;
          }
          nonce += 1;
        }
        if (nonce >= maxIterations) {
          var timeoutErr = new Error(tr("status_pow_timeout"));
          timeoutErr.code = "pow_timeout";
          reject(timeoutErr);
          return;
        }
        if (typeof onProgress === "function") onProgress(nonce);
        setTimeout(step, 0);
      }
      step();
    });
  }

  function buildFallbackReportText(draft) {
    var d = draft && typeof draft === "object" ? draft : {};
    var lines = [
      "EyeEh Sanitized Breach Tip (Fallback Submission)",
      "Entity: " + String(d.entity_name || ""),
      "Domain: " + String(d.entity_domain || "(none)"),
      "Sector: " + String(d.sector_slug || ""),
      "Jurisdiction: " + String(d.jurisdiction || ""),
      "Category: " + String(d.incident_category || ""),
      "Severity: " + String(d.severity || ""),
      "Incident Date: " + String(d.incident_date || "(unspecified)"),
      "Reporter Role: " + String(d.reporter_role || ""),
      "Affected Data Types: " + ((d.affected_data_types || []).join(", ") || "(unspecified)"),
      "Evidence URLs: " + ((d.evidence_urls || []).join(", ") || "(none)"),
      "",
      "Summary:",
      String(d.summary || "")
    ];
    return lines.join("\n");
  }

  globalThis.__EYEEH_BREACH_REPORT_PURE__ = {
    INTAKE_ORIGIN: INTAKE_ORIGIN,
    TIP_ID_RE: TIP_ID_RE,
    safeHttpsUrl: safeHttpsUrl,
    isBlockedHost: isBlockedHost,
    el: el,
    detectClientPiiOrSecrets: detectClientPiiOrSecrets,
    validateDraft: validateDraft,
    countLeadingZeroBits: countLeadingZeroBits,
    computePowMaxIterations: computePowMaxIterations,
    solvePowChallenge: solvePowChallenge,
    buildFallbackReportText: buildFallbackReportText
  };

  if (typeof window === "undefined" || typeof document === "undefined" || typeof fetch !== "function") {
    return;
  }

  function applyTheme(choice) {
    var valid = choice === "light" || choice === "dark" ? choice : "system";
    if (valid === "system") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.setAttribute("data-theme", valid);
    document.querySelectorAll("[data-theme-choice]").forEach(function (btn) {
      btn.setAttribute("aria-pressed", btn.getAttribute("data-theme-choice") === valid ? "true" : "false");
    });
    try { localStorage.setItem(THEME_STORAGE_KEY, valid); } catch (_e) {}
  }

  function createTimeoutSignal(ms) {
    if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
      return AbortSignal.timeout(ms);
    }
    return undefined;
  }

  async function readJsonResponse(res) {
    if (!res) return null;
    var rawText = typeof res.text === "function" ? await res.text() : "";
    if (!rawText) return {};
    try {
      return JSON.parse(rawText);
    } catch (_e) {
      return null;
    }
  }

  function applyLang(choice) {
    var valid = choice === "fr" ? "fr" : "en";
    currentLang = valid;
    var idx = valid === "fr" ? 1 : 0;
    document.documentElement.setAttribute("lang", valid === "fr" ? "fr-CA" : "en");
    document.title = tr("doc_title");
    document.querySelectorAll("[data-i18n]").forEach(function (node) {
      var k = node.getAttribute("data-i18n");
      if (I18N[k]) node.textContent = I18N[k][idx];
    });
    document.querySelectorAll("[data-i18n-aria]").forEach(function (node) {
      var k = node.getAttribute("data-i18n-aria");
      if (I18N[k]) node.setAttribute("aria-label", I18N[k][idx]);
    });
    document.querySelectorAll("[data-i18n-placeholder]").forEach(function (node) {
      var k = node.getAttribute("data-i18n-placeholder");
      if (I18N[k]) node.setAttribute("placeholder", I18N[k][idx]);
    });
    document.querySelectorAll("[data-lang-choice]").forEach(function (btn) {
      btn.setAttribute("aria-pressed", btn.getAttribute("data-lang-choice") === valid ? "true" : "false");
    });
    var summaryEl = document.getElementById("br-summary");
    var countEl = document.getElementById("br-summary-count");
    if (summaryEl && countEl) {
      countEl.textContent = summaryEl.value.length + tr("chars_suffix");
    }
    try { localStorage.setItem(LANG_STORAGE_KEY, valid); } catch (_e) {}
  }

  function clearFieldValidation(inp) {
    if (!inp) return;
    inp.removeAttribute("aria-invalid");
    if (inp.id === "br-summary") inp.setAttribute("aria-describedby", "br-summary-count");
    else inp.removeAttribute("aria-describedby");
  }

  function markFieldInvalid(inp, statusId) {
    if (!inp) return;
    inp.setAttribute("aria-invalid", "true");
    if (inp.id === "br-summary") inp.setAttribute("aria-describedby", "br-summary-count " + statusId);
    else inp.setAttribute("aria-describedby", statusId);
  }

  function showStatus(box, tone, nodes, shouldFocus) {
    while (box.firstChild) box.removeChild(box.firstChild);
    box.setAttribute("data-tone", tone || "info");
    box.hidden = false;
    (Array.isArray(nodes) ? nodes : [nodes]).forEach(function (n) {
      if (typeof n === "string") box.appendChild(document.createTextNode(n));
      else if (n) box.appendChild(n);
    });
    if (shouldFocus && typeof box.focus === "function") {
      box.focus();
    }
  }

  function readDraft() {
    var urlsRaw = (document.getElementById("br-urls").value || "")
      .split(/\r?\n/)
      .map(function (s) { return s.trim(); })
      .filter(Boolean);
    var dataTypes = Array.prototype.slice
      .call(document.querySelectorAll('input[name="data_type"]:checked'))
      .map(function (c) { return c.value; });
    var domainVal = (document.getElementById("br-domain").value || "").trim().toLowerCase();
    var dateVal = (document.getElementById("br-date").value || "").trim();
    var contactVal = (document.getElementById("br-contact").value || "").trim();

    return {
      entity_name: (document.getElementById("br-entity").value || "").trim(),
      entity_domain: domainVal || null,
      sector_slug: document.getElementById("br-sector").value,
      jurisdiction: document.getElementById("br-pt").value,
      incident_category: document.getElementById("br-category").value,
      severity: document.getElementById("br-severity").value,
      incident_date: dateVal || null,
      summary: (document.getElementById("br-summary").value || "").trim(),
      affected_data_types: dataTypes,
      evidence_urls: urlsRaw,
      reporter_role: document.getElementById("br-role").value,
      reporter_contact: contactVal || null
    };
  }

  function renderHttpStatusError(box, status, body) {
    if (status === 403 && (!body || !body.error)) {
      showStatus(box, "error", tr("status_forbidden_region"), true);
      return;
    }
    if (status === 429) {
      showStatus(box, "error", tr("status_rate_limited"), true);
      return;
    }
    if (status === 503 && (!body || body.error === "intake_daily_cap_reached")) {
      showStatus(box, "error", (body && body.message) ? body.message : tr("status_daily_cap"), true);
      return;
    }
    if (!body) {
      showStatus(box, "error", [
        el("strong", null, tr("status_rejected_prefix") + "HTTP " + status + "): "),
        tr("status_bad_json_resp")
      ], true);
      return;
    }
    var nodes = [
      el("strong", null, tr("status_rejected_prefix") + (body.error || ("HTTP " + status)) + "): "),
      body.message || tr("status_rejected_default")
    ];
    if (Array.isArray(body.errors) && body.errors.length > 0) {
      nodes = [
        el("strong", null, tr("status_rejected_prefix") + (body.error || ("HTTP " + status)) + "):"),
        el("ul", null, body.errors.map(function (msg) { return el("li", null, String(msg)); }))
      ];
    } else if (Array.isArray(body.reasons) && body.reasons.length > 0) {
      nodes.push(el("p", null, body.reasons.join(", ")));
    }
    showStatus(box, "error", nodes, true);
  }

  function boot() {
    var savedTheme = "system";
    var savedLang = "en";
    try {
      savedTheme = localStorage.getItem(THEME_STORAGE_KEY) || "system";
      savedLang = localStorage.getItem(LANG_STORAGE_KEY) || "en";
    } catch (_e) {}
    applyTheme(savedTheme);
    applyLang(savedLang);

    document.querySelectorAll("[data-theme-choice]").forEach(function (b) {
      b.addEventListener("click", function () { applyTheme(b.getAttribute("data-theme-choice")); });
    });
    document.querySelectorAll("[data-lang-choice]").forEach(function (b) {
      b.addEventListener("click", function () { applyLang(b.getAttribute("data-lang-choice")); });
    });

    var summaryInput = document.getElementById("br-summary");
    var summaryCount = document.getElementById("br-summary-count");
    if (summaryInput && summaryCount) {
      summaryInput.addEventListener("input", function () {
        summaryCount.textContent = summaryInput.value.length + tr("chars_suffix");
      });
    }

    var form = document.getElementById("breach-report-form");
    var statusBox = document.getElementById("br-status");
    var submitBtn = document.getElementById("br-submit-btn");
    var exportBtn = document.getElementById("br-export-btn");
    var fieldIds = ["br-entity", "br-domain", "br-date", "br-summary", "br-urls", "br-contact"];

    if (form) {
      fieldIds.forEach(function (fieldId) {
        var inp = document.getElementById(fieldId);
        if (inp) {
          inp.addEventListener("input", function () { clearFieldValidation(inp); });
        }
      });
      form.addEventListener("reset", function () {
        window.setTimeout(function () {
          if (summaryCount) summaryCount.textContent = "0" + tr("chars_suffix");
          if (statusBox) statusBox.hidden = true;
          fieldIds.forEach(function (fieldId) { clearFieldValidation(document.getElementById(fieldId)); });
          form.querySelectorAll("[aria-invalid]").forEach(function (n) { n.removeAttribute("aria-invalid"); });
        }, 0);
      });
    }

    function applyDraftFieldErrors(check) {
      var fe = (check && check.fieldErrors) || {};
      var pairs = [
        ["br-entity", Boolean(fe.entity)],
        ["br-domain", Boolean(fe.domain)],
        ["br-date", Boolean(fe.date)],
        ["br-summary", Boolean(fe.summary)],
        ["br-urls", Boolean(fe.urls)],
        ["br-contact", Boolean(fe.contact)]
      ];
      pairs.forEach(function (pair) {
        var node = document.getElementById(pair[0]);
        if (!node) return;
        if (pair[1]) markFieldInvalid(node, "br-status");
        else clearFieldValidation(node);
      });
    }

    if (exportBtn) {
      exportBtn.addEventListener("click", function () {
        var draft = readDraft();
        var check = validateDraft(draft);
        if (check.piiReasons.length) {
          applyDraftFieldErrors(check);
          showStatus(statusBox, "error", [
            el("strong", null, tr("status_sensitive_blocked")),
            check.piiReasons.join("; ") + tr("status_remove_sensitive")
          ], true);
          return;
        }
        var text = buildFallbackReportText(draft);
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          navigator.clipboard.writeText(text).then(function () {
            showStatus(statusBox, "ok", tr("status_copied_fallback"), true);
          }).catch(function () {
            showStatus(statusBox, "error", tr("status_clipboard_fail"), true);
          });
        } else {
          showStatus(statusBox, "error", tr("status_clipboard_unsupported"), true);
        }
      });
    }

    async function fetchAndSolvePow() {
      var lastProgressMs = 0;
      for (var attempt = 0; attempt < 2; attempt += 1) {
        showStatus(statusBox, "info", attempt === 0 ? tr("status_requesting_pow") : tr("status_pow_refreshing"), false);
        var chRes = await fetch(INTAKE_ORIGIN + "/v1/challenge", {
          credentials: "omit",
          signal: createTimeoutSignal(FETCH_TIMEOUT_MS)
        });
        var ch = await readJsonResponse(chRes);
        if (!chRes.ok) {
          var httpErr = new Error("Challenge HTTP " + chRes.status);
          httpErr.httpStatus = chRes.status;
          httpErr.httpBody = ch;
          throw httpErr;
        }
        if (!ch || typeof ch.challenge_token !== "string") {
          throw new Error("Malformed challenge payload");
        }

        lastProgressMs = Date.now();
        showStatus(
          statusBox,
          "info",
          tr("status_solving_pow_bits_pre") + ch.difficulty_bits + tr("status_solving_pow_bits_post"),
          false
        );
        try {
          var nonce = await solvePowChallenge(
            ch.challenge_token,
            ch.difficulty_bits,
            function (tries) {
              var now = Date.now();
              if (now - lastProgressMs >= PROGRESS_ANNOUNCE_INTERVAL_MS) {
                lastProgressMs = now;
                showStatus(
                  statusBox,
                  "info",
                  tr("status_solving_pow_bits_pre") +
                    tries.toLocaleString(currentLang === "fr" ? "fr-CA" : "en-CA") +
                    tr("status_solving_pow_hashes_post"),
                  false
                );
              }
            },
            ch.expires_at
          );
          return { challenge_token: ch.challenge_token, nonce: nonce };
        } catch (solveErr) {
          if (solveErr && solveErr.code === "pow_expired" && attempt === 0) {
            continue;
          }
          throw solveErr;
        }
      }
      throw new Error("Unable to solve Proof-of-Work challenge");
    }

    if (form) {
      form.addEventListener("submit", async function (ev) {
        ev.preventDefault();
        if (submitBtn && submitBtn.disabled) return;
        var draft = readDraft();
        var check = validateDraft(draft);
        if (!check.ok) {
          applyDraftFieldErrors(check);
          var items = check.errors.concat(check.piiReasons.map(function (r) { return tr("status_blocked_prefix") + r; }));
          showStatus(statusBox, "error", [
            el("strong", null, tr("status_fix_before_submit")),
            el("ul", null, items.map(function (msg) { return el("li", null, msg); }))
          ], true);
          return;
        }

        if (submitBtn) submitBtn.disabled = true;
        try {
          var powSolution = await fetchAndSolvePow();

          showStatus(statusBox, "info", tr("status_submitting"), false);
          var payload = Object.assign({}, draft, { pow: powSolution });
          var postRes = await fetch(INTAKE_ORIGIN + "/v1/tips", {
            method: "POST",
            credentials: "omit",
            signal: createTimeoutSignal(FETCH_TIMEOUT_MS),
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload)
          });
          var body = await readJsonResponse(postRes);
          if (!postRes.ok) {
            renderHttpStatusError(statusBox, postRes.status, body);
            return;
          }
          if (!body || typeof body.id !== "string") {
            throw new Error("Non-JSON 200 response from /v1/tips");
          }
          document.getElementById("br-receipt-id").value = body.id || "";
          var metaLine = tr("receipt_status_prefix") + body.status;
          showStatus(statusBox, "ok", [
            el("p", null, [el("strong", null, tr("status_received_title")), el("code", null, body.id || "")]),
            el("p", null, metaLine),
            el("p", null, body.notice || tr("status_save_receipt"))
          ], true);
        } catch (err) {
          if (err && typeof err.httpStatus === "number") {
            renderHttpStatusError(statusBox, err.httpStatus, err.httpBody);
          } else if (err && err.code === "pow_timeout") {
            showStatus(statusBox, "error", tr("status_pow_timeout"), true);
          } else {
            showStatus(statusBox, "error", [
              el("strong", null, tr("status_unreachable_title")),
              tr("status_unreachable_body")
            ], true);
          }
        } finally {
          if (submitBtn) submitBtn.disabled = false;
        }
      });
    }

    var lookupForm = document.getElementById("br-lookup-form");
    var lookupBox = document.getElementById("br-lookup-status");
    var lookupBtn = document.getElementById("br-lookup-btn");
    var receiptInput = document.getElementById("br-receipt-id");
    var lookupInFlight = false;
    if (receiptInput) {
      receiptInput.addEventListener("input", function () { clearFieldValidation(receiptInput); });
    }
    if (lookupForm) {
      lookupForm.addEventListener("submit", async function (ev) {
        ev.preventDefault();
        if (lookupInFlight) return;
        var id = ((receiptInput && receiptInput.value) || "").trim();
        if (!TIP_ID_RE.test(id)) {
          if (receiptInput) markFieldInvalid(receiptInput, "br-lookup-status");
          showStatus(lookupBox, "error", tr("lookup_invalid_id"), true);
          return;
        }
        if (receiptInput) clearFieldValidation(receiptInput);
        lookupInFlight = true;
        if (lookupBtn) lookupBtn.disabled = true;
        try {
          var res = await fetch(INTAKE_ORIGIN + "/v1/tips/" + encodeURIComponent(id), {
            credentials: "omit",
            signal: createTimeoutSignal(FETCH_TIMEOUT_MS)
          });
          var data = await readJsonResponse(res);
          if (!res.ok) {
            if (res.status === 403 && (!data || !data.error)) {
              showStatus(lookupBox, "error", tr("status_forbidden_region"), true);
              return;
            }
            if (res.status === 429) {
              showStatus(lookupBox, "error", tr("status_rate_limited"), true);
              return;
            }
            showStatus(
              lookupBox,
              "error",
              (data && data.message) ? data.message : (!data ? tr("status_bad_json_resp") : tr("lookup_not_found")),
              true
            );
            return;
          }
          if (!data || typeof data.id !== "string") {
            showStatus(lookupBox, "error", tr("status_bad_json_resp"), true);
            return;
          }
          showStatus(lookupBox, "ok", [
            el("strong", null, data.id + ": "),
            tr("receipt_status_prefix") +
              data.status +
              " \u00b7 " +
              tr("receipt_updated_prefix") +
              data.updated_at
          ], true);
        } catch (_e) {
          showStatus(lookupBox, "error", tr("lookup_unreachable"), true);
        } finally {
          lookupInFlight = false;
          if (lookupBtn) lookupBtn.disabled = false;
        }
      });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
