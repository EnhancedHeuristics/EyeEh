(function () {
  "use strict";

  var THEME_STORAGE_KEY = "eyeeh-theme";
  var LANG_STORAGE_KEY = "eyeeh-lang";
  var ASSESSMENT_STORAGE_KEY = "eyeeh-kb-med-assessment-v1";
  var VENDOR_STORAGE_KEY = "eyeeh-kb-med-vendor-v1";
  var REG_CHECKLIST_STORAGE_KEY = "eyeeh-kb-reg-checklist-v1";
  var FUND_CHECKLIST_STORAGE_KEY = "eyeeh-kb-fund-checklist-v1";
  var AWARDS_PAGE_SIZE = 25;
  var COPY_FEEDBACK_MS = 1800;

  var VALID_TABS = ["overview", "assessment", "vendor", "breach", "funding", "legal"];
  var VALID_REG_TABS = ["overview", "sectors", "operators", "checklist"];
  var VALID_FUND_TABS = ["programs", "tax", "readiness"];
  var SECTOR_LABELS = {
    "financial-services": "Financial Services & Banking",
    "healthcare": "Healthcare & Life Sciences",
    "retail-hospitality": "Retail, Hospitality & POS",
    "public-sector": "Public Sector & GovTech",
    "logistics-supply-chain": "Logistics, Aviation & Supply Chain",
    "professional-services": "Legal, Accounting & Professional Services",
    "telecom-msp": "Telecom, MSP & IT Infrastructure",
    "education-research": "Education & Research",
    "energy-utilities": "Energy, Resources & Utilities",
    "saas-digital-commerce": "SaaS, Cloud & Digital Commerce"
  };
  var SECTOR_LABELS_FR = {
    "financial-services": "Services financiers et bancaires",
    "healthcare": "Santé et sciences de la vie",
    "retail-hospitality": "Commerce de détail, hôtellerie et PDV",
    "public-sector": "Secteur public et GovTech",
    "logistics-supply-chain": "Logistique, aviation et chaîne d'approvisionnement",
    "professional-services": "Services juridiques, comptables et professionnels",
    "telecom-msp": "Télécoms, FSI et infrastructure TI",
    "education-research": "Éducation et recherche",
    "energy-utilities": "Énergie, ressources et services publics",
    "saas-digital-commerce": "SaaS, infonuagique et commerce numérique"
  };
  var ACCESS_LABELS = {
    free_online: "Free Online",
    paid_online: "Paid Online",
    registry_agent: "Registry Agent",
    direct_request: "Direct Request"
  };
  var ACCESS_LABELS_FR = {
    free_online: "Gratuit en ligne",
    paid_online: "Payant en ligne",
    registry_agent: "Agent de registre",
    direct_request: "Demande directe"
  };
  var INSTRUMENT_LABELS = {
    grant: "Grant / Contribution",
    repayable_contribution: "Repayable Contribution",
    tax_credit: "Tax Credit",
    co_investment: "Co-Investment / Debt / Equity",
    voucher_talent: "Voucher / Talent",
    procurement: "Procurement / VOR"
  };
  var INSTRUMENT_LABELS_FR = {
    grant: "Subvention / Contribution",
    repayable_contribution: "Contribution remboursable",
    tax_credit: "Crédit d'impôt",
    co_investment: "Co-investissement / Prêt / Capital",
    voucher_talent: "Bon / Talents",
    procurement: "Approvisionnement / VOR"
  };
  var ALLOWED_TAGS = {
    a: true, article: true, aside: true, button: true, code: true, div: true,
    em: true, h2: true, h3: true, h4: true, input: true, label: true, li: true,
    meter: true, nav: true, ol: true, option: true, p: true, pre: true, section: true,
    select: true, span: true, strong: true, table: true, tbody: true, td: true,
    th: true, thead: true, tr: true, ul: true
  };
  var FORBIDDEN_ATTR_RE = /^(on|style$|srcdoc$|formaction$)/i;

  var I18N = {
    tagline: ["Regulated-Industry Knowledgebase", "Base de connaissances sectorielle"],
    nav_primary: ["Primary", "Navigation principale"],
    nav_menu: ["Menu", "Menu"],
    nav_status: ["Status", "État"],
    nav_sectors: ["Sectors", "Secteurs"],
    nav_network: ["Network (CA)", "Réseau (CA)"],
    nav_atlas: ["Atlas", "Atlas"],
    nav_breaches: ["Breaches", "Fuites"],
    nav_knowledge: ["Knowledge", "Guides"],
    nav_intelligence: ["Intelligence", "Renseignements"],
    nav_builder: ["Custom Builder", "Concepteur"],
    lang_group: ["Language", "Langue"],
    theme_group: ["Color theme", "Thème de couleur"],
    theme_system: ["System", "Système"],
    theme_light: ["Light", "Clair"],
    theme_dark: ["Dark", "Sombre"],
    skip_to_main: ["Skip to main content", "Aller au contenu principal"],
    bc_home: ["EyeEh", "EyeEh"],
    bc_knowledge: ["Knowledgebase", "Guides"],
    kb_all_industries: ["All Industries", "Tous les secteurs"],
    hub_title: ["Regulated-Industry IT Knowledgebase", "Base de connaissances TI pour secteurs réglementés"],
    hub_tagline: [
      "Practical, plain-English IT accountability playbooks, interactive self-assessments, vendor contract checklists, breach response sheets, and Canadian policy/funding trackers built on one reusable framework.",
      "Guides pratiques de gouvernance TI, auto-évaluations interactives, vérifications contractuelles, plans de réponse aux incidents et suivis de financement canadien bâtis sur un modèle réutilisable."
    ],
    hub_industries_heading: ["Industry Playbooks & Roadmap", "Guides sectoriels et feuille de route"],
    hub_blueprint_heading: ["Reusable 10-Module Regulated-Industry Blueprint", "Modèle réutilisable en 10 modules"],
    hub_blueprint_note: [
      "Every regulated-industry playbook added to EyeEh follows the same pure-static, zero-XSS, JSON-driven schema so future verticals launch without changing Worker or R2 infrastructure.",
      "Chaque nouveau guide sectoriel suit le même schéma JSON statique et sans XSS, sans modifier les Workers ni R2."
    ],
    filter_all: ["All", "Tous"],
    filter_active: ["Published", "Publiés"],
    filter_planned: ["Planned", "Prévus"],
    search_label: ["Search industries or frameworks", "Rechercher un secteur ou cadre"],
    btn_live_sector: ["Live Healthcare Status \u2192", "État santé en direct \u2192"],
    btn_print: ["Print / Save PDF", "Imprimer / PDF"],
    kb_meta_local: ["Browser-local interactive tools (zero uploads)", "Outils interactifs locaux au navigateur (aucun envoi)"],
    footer_updated: ["Knowledgebase snapshot:", "Version de la base :"],
    footer_local_only: [
      "Interactive checklists stay strictly inside your browser \u2014 zero server uploads or cookies.",
      "Les listes interactives restent dans votre navigateur \u2014 aucun envoi serveur ni témoin."
    ],
    kb_disclaimer: [
      "Informational context only \u2014 not legal, medical, financial, or regulatory advice. EyeEh does not certify compliance and is not affiliated with any monitored vendor, regulator, or funding agency. Always verify current statutes, proclamations, policies, and program deadlines at official primary sources.",
      "À titre informatif seulement \u2014 ne constitue pas un avis juridique, médical, financier ou réglementaire. EyeEh ne certifie pas la conformité et n'est affilié à aucun fournisseur, organisme de réglementation ou bailleur de fonds. Vérifiez toujours les lois, politiques et échéances auprès des sources officielles."
    ]
  };

  function isBlockedHost(hostname) {
    var h = String(hostname || "").toLowerCase();
    if (!h || h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".localdomain") || h.endsWith(".arpa") || h.endsWith(".lan") || h.endsWith(".corp") || h.endsWith(".")) return true;
    if (h.indexOf(":") !== -1 || h.indexOf("[") !== -1) return true;
    if (h.indexOf(".") === -1) return true;
    if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return true;
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(h)) return true;
    return false;
  }

  function safeHttpsUrl(raw, allowedHosts) {
    if (typeof raw !== "string") return null;
    var trimmed = raw.trim();
    if (!trimmed || /[\u0000-\u001f\u007f\\]/.test(trimmed)) return null;
    var parsed;
    try {
      parsed = new URL(trimmed);
    } catch (_e) {
      return null;
    }
    if (parsed.protocol !== "https:") return null;
    if (parsed.username || parsed.password) return null;
    if (parsed.port && parsed.port !== "443") return null;
    var host = parsed.hostname.toLowerCase();
    if (isBlockedHost(host)) return null;
    if (Array.isArray(allowedHosts)) {
      var match = allowedHosts.some(function (h) {
        return typeof h === "string" && h.toLowerCase() === host;
      });
      if (!match) return null;
    }
    return parsed.toString();
  }

  function safeHref(raw) {
    if (typeof raw !== "string") return null;
    var trimmed = raw.trim();
    if (!trimmed || /[\u0000-\u001f\u007f\\]/.test(trimmed)) return null;
    if (trimmed.startsWith("#") || (trimmed.startsWith("/") && !trimmed.startsWith("//"))) {
      return trimmed;
    }
    return safeHttpsUrl(trimmed);
  }

  function el(tag, attrs, children) {
    var lower = String(tag || "").toLowerCase();
    if (!ALLOWED_TAGS[lower]) {
      throw new Error("Disallowed tag: " + lower);
    }
    var node = document.createElement(lower);
    if (attrs && typeof attrs === "object") {
      Object.keys(attrs).forEach(function (k) {
        var v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (FORBIDDEN_ATTR_RE.test(k)) {
          throw new Error("Disallowed attribute: " + k);
        }
        if (k === "href") {
          var checked = safeHref(String(v));
          if (!checked) throw new Error("Unsafe href: " + String(v));
          node.setAttribute("href", checked);
          return;
        }
        if (k === "src") {
          var safeSrc = safeHttpsUrl(String(v));
          if (!safeSrc) throw new Error("Unsafe src: " + String(v));
          node.setAttribute("src", safeSrc);
          return;
        }
        if (k === "checked" || k === "disabled" || k === "hidden" || k === "selected") {
          node[k] = Boolean(v);
          return;
        }
        if (k === "value") {
          node.value = String(v);
          return;
        }
        node.setAttribute(k, v === true ? "" : String(v));
      });
    }
    appendChildren(node, children);
    return node;
  }

  function appendChildren(parent, children) {
    if (children === null || children === undefined || children === false) return;
    if (Array.isArray(children)) {
      children.forEach(function (c) { appendChildren(parent, c); });
      return;
    }
    if (typeof children === "string" || typeof children === "number") {
      parent.appendChild(document.createTextNode(String(children)));
      return;
    }
    parent.appendChild(children);
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function formatCad(amount) {
    var num = Number(amount);
    var fr = typeof state !== "undefined" && state && state.lang === "fr";
    if (!Number.isFinite(num)) return fr ? "0 $ CAD" : "$0 CAD";
    if (fr) return Math.round(num).toLocaleString("fr-CA") + " $ CAD";
    return "$" + Math.round(num).toLocaleString("en-CA") + " CAD";
  }

  function formatCadShort(amount) {
    var num = Number(amount);
    if (!Number.isFinite(num)) return "$0";
    if (num >= 1e9) return "$" + (num / 1e9).toFixed(2).replace(/(\.[0-9]*[1-9])0+$/, "$1").replace(/\.0+$/, "") + "B";
    if (num >= 1e6) return "$" + (num / 1e6).toFixed(1).replace(/\.0$/, "") + "M";
    if (num >= 1e3) return "$" + Math.round(num / 1e3) + "K";
    return "$" + Math.round(num);
  }

  function parseTabHash(hashStr) {
    var raw = String(hashStr || "").replace(/^#/, "");
    if (!raw) return "overview";
    var params = new URLSearchParams(raw);
    var tab = (params.get("tab") || raw).toLowerCase();
    return VALID_TABS.indexOf(tab) !== -1 ? tab : "overview";
  }

  function filterIndustries(industries, statusFilter, query) {
    var st = statusFilter === "active" || statusFilter === "planned" ? statusFilter : "all";
    var q = String(query || "").trim().toLowerCase();
    return (Array.isArray(industries) ? industries : []).filter(function (ind) {
      if (st !== "all" && ind.status !== st) return false;
      if (!q) return true;
      var hay = [
        ind.title_en, ind.title_fr, ind.tagline_en, ind.jurisdiction_en,
        ind.code, ind.slug, (ind.frameworks || []).join(" ")
      ].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  function computeTriage(questions, answers) {
    var safeQs = Array.isArray(questions) ? questions : [];
    var ans = answers && typeof answers === "object" ? answers : {};
    var answered = 0;
    var yesCount = 0;
    var tierGaps = { 1: [], 2: [], 3: [] };
    safeQs.forEach(function (q) {
      var val = ans[q.id];
      if (val === "yes") {
        answered += 1;
        yesCount += 1;
      } else if (val === "no") {
        answered += 1;
        if (tierGaps[q.tier]) tierGaps[q.tier].push(q);
      }
    });
    return {
      total: safeQs.length,
      answered: answered,
      yesCount: yesCount,
      gapCount: tierGaps[1].length + tierGaps[2].length + tierGaps[3].length,
      tierGaps: tierGaps
    };
  }

  var DEFAULT_LABELS_MEDICAL = {
    tab_overview: "Overview & 8 Modules",
    tab_assessment: "5-Min Self-Assessment",
    tab_vendor: "IT Sign-Off & Vendors",
    tab_breach: "Breach Playbook & Templates",
    tab_funding: "AI Funding Tracker",
    tab_legal: "Legal & Sources",
    exec_heading: "Executive Summary: Why Clinic IT Carries Direct Legal Risk",
    myth_label: "The 'Cloud EMR' Misconception",
    modules_heading: "8 Plain-English Clinic IT & PHIPA Modules",
    translator_heading: "Doctor-to-IT Translator & Red-Flag Checklist",
    col_term: "IT Term",
    col_ask: "Question to Ask Your IT Provider",
    col_red_flag: "Red-Flag Answer",
    assessment_heading: "5-Minute Ontario Clinic IT & PHIPA Self-Assessment",
    vendor_a_heading: "Part A: Mandatory Clinic Infrastructure Verification (PHIPA s. 10 & s. 12(1))",
    vendor_b_heading: "Part B: Statutory Vendor Roles & Mandatory PHIPA Contract Terms",
    vendor_c_heading: "Part C: Active Vendor Register & Printable Sign-Off",
    role_heading: "Mandatory Written Addendum Clauses",
    signoff_left_label: "IT Provider Representative & Firm",
    signoff_right_label: "Clinic HIC / Privacy Contact (PHIPA s. 15)",
    breach_heading: "First-Hour Cyber & Privacy Breach Playbook",
    log_heading: "Printable Blank March 1 Internal Breach Log (No PHI Allowed)",
    templates_heading: "Plug-and-Play Governance Templates & EMR Macros",
    funding_heading: "Canadian AI Healthcare Funding & Policy Tracker",
    funding_policies_heading: "Federal Policy Commitments & Headline Envelopes",
    funding_opportunities_heading: "Open & Monitored Funding Opportunities",
    funding_programs_heading: "Support Programs, Grants & Incentives",
    legal_matrix_heading: "Rule-to-Statute Quick Cross-Reference",
    legal_col_rule: "Clinic Rule",
    legal_search_placeholder: "Filter rules or statutes (e.g., s. 12, Decision 249, AI, lock-box)...",
    decisions_heading: "Leading IPC PHIPA Decisions & Court Precedents",
    sources_heading: "First-Hand Authoritative Sources Directory"
  };

  var DEFAULT_LABELS_GENERIC = {
    tab_overview: "Overview & 8 Modules",
    tab_assessment: "5-Min Self-Assessment",
    tab_vendor: "Vendor Audit & Contracts",
    tab_breach: "Breach Playbook & Templates",
    tab_funding: "Funding & Policy",
    tab_legal: "Legal & Sources",
    exec_heading: "Executive Summary: Accountability & Cyber Risk",
    myth_label: "Common Cloud Misconception",
    modules_heading: "8 Plain-English Operational IT Modules",
    translator_heading: "Operator-to-IT Translator & Red-Flag Checklist",
    col_term: "IT Term",
    col_ask: "Question to Ask Your IT Provider",
    col_red_flag: "Red-Flag Answer",
    assessment_heading: "5-Minute Operational IT Self-Assessment",
    vendor_a_heading: "Part A: Mandatory Infrastructure Verification",
    vendor_b_heading: "Part B: Vendor Roles & Mandatory Contract Terms",
    vendor_c_heading: "Part C: Active Vendor Register & Printable Sign-Off",
    role_heading: "Mandatory Written Addendum Clauses",
    signoff_left_label: "IT Provider Representative & Firm",
    signoff_right_label: "Organization Privacy / Security Officer",
    breach_heading: "First-Hour Cyber & Privacy Incident Playbook",
    log_heading: "Printable Blank Internal Incident Log",
    templates_heading: "Copy-Ready Governance Templates & Notices",
    funding_heading: "Canadian Funding & Policy Programs",
    funding_policies_heading: "Policy Commitments & Regulatory Envelopes",
    funding_opportunities_heading: "Open & Monitored Funding Pathways",
    funding_programs_heading: "Support Programs, Grants & Incentives",
    legal_matrix_heading: "Rule-to-Authority Quick Cross-Reference",
    legal_col_rule: "Operational Rule",
    legal_search_placeholder: "Filter rules, statutes, or regulatory guidance...",
    decisions_heading: "Notable Regulatory Actions & Bulletins",
    sources_heading: "First-Hand Authoritative Sources Directory"
  };

  function resolveLabels(data) {
    var slug = data && data.slug ? String(data.slug) : "medical-it";
    var defaults = slug === "medical-it" ? DEFAULT_LABELS_MEDICAL : DEFAULT_LABELS_GENERIC;
    var custom = data && data.labels && typeof data.labels === "object" ? data.labels : {};
    var merged = {};
    Object.keys(defaults).forEach(function (k) {
      merged[k] = typeof custom[k] === "string" && custom[k].trim() ? custom[k].trim() : defaults[k];
    });
    Object.keys(custom).forEach(function (k) {
      if (typeof custom[k] === "string" && custom[k].trim()) {
        merged[k] = custom[k].trim();
      } else if (Array.isArray(custom[k])) {
        merged[k] = custom[k];
      }
    });
    return merged;
  }

  function isProgramsMode(funding) {
    if (!funding || typeof funding !== "object") return true;
    if (funding.mode === "programs") return true;
    return !Array.isArray(funding.awards) || funding.awards.length === 0;
  }

  function getStorageKeys(slug) {
    var clean = String(slug || "medical-it").toLowerCase().replace(/[^a-z0-9-]/g, "");
    if (!clean || clean === "medical-it") {
      return {
        assessment: ASSESSMENT_STORAGE_KEY,
        vendor: VENDOR_STORAGE_KEY
      };
    }
    return {
      assessment: "eyeeh-kb-" + clean + "-assessment-v1",
      vendor: "eyeeh-kb-" + clean + "-vendor-v1"
    };
  }

  function filterPrograms(programs, query) {
    var list = Array.isArray(programs) ? programs : [];
    var q = String(query || "").trim().toLowerCase();
    if (!q) return list;
    return list.filter(function (p) {
      var hay = [p.name, p.agency, p.focus, p.terms].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  function filterAwards(awards, opts) {
    var list = Array.isArray(awards) ? awards : [];
    var o = opts && typeof opts === "object" ? opts : {};
    var pt = String(o.pt || "all");
    var prog = String(o.program || "all");
    var cls = String(o.cls || "all");
    var itOnly = Boolean(o.healthItOnly);
    var q = String(o.query || "").trim().toLowerCase();
    return list.filter(function (a) {
      if (pt !== "all" && a.pt !== pt) return false;
      if (prog !== "all" && a.program_id !== prog) return false;
      if (cls !== "all" && a.cls !== cls) return false;
      if (itOnly && !a.health_it_relevant) return false;
      if (!q) return true;
      var hay = [a.recipient, a.city, a.pt, a.program_name, a.agency, a.project, a.date].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  function parseContextHash(hashStr, validTabs, defaultTab) {
    var fallback = defaultTab || (Array.isArray(validTabs) && validTabs[0]) || "overview";
    var raw = String(hashStr || "").replace(/^#/, "");
    if (!raw) return { tab: fallback, sector: "all", pt: "all" };
    if (raw.indexOf("=") === -1) {
      var direct = raw.toLowerCase();
      return {
        tab: Array.isArray(validTabs) && validTabs.indexOf(direct) !== -1 ? direct : fallback,
        sector: "all",
        pt: "all"
      };
    }
    var params = new URLSearchParams(raw);
    var t = (params.get("tab") || "").toLowerCase();
    var sec = (params.get("sector") || "all").toLowerCase();
    var pt = (params.get("pt") || "all").toUpperCase();
    return {
      tab: Array.isArray(validTabs) && validTabs.indexOf(t) !== -1 ? t : fallback,
      sector: sec === "all" || Object.prototype.hasOwnProperty.call(SECTOR_LABELS, sec) ? sec : "all",
      pt: pt === "ALL" ? "all" : (/^(CA|BC|AB|SK|MB|ON|QC|NB|NS|PE|NL|YT|NT|NU)$/.test(pt) ? pt : "all")
    };
  }

  function filterCorporateRegistries(list, opts) {
    var arr = Array.isArray(list) ? list : [];
    var o = opts && typeof opts === "object" ? opts : {};
    var pt = String(o.pt || "all");
    var access = String(o.access || "all");
    var q = String(o.query || "").trim().toLowerCase();
    return arr.filter(function (r) {
      if (pt !== "all" && r.jurisdiction_code !== pt) return false;
      if (access !== "all" && r.access_model !== access) return false;
      if (!q) return true;
      var hay = [r.jurisdiction_code, r.jurisdiction_name, r.registry_name, r.authority, r.verifies, r.notes].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  function filterSectorRegisters(list, opts) {
    var arr = Array.isArray(list) ? list : [];
    var o = opts && typeof opts === "object" ? opts : {};
    var sector = String(o.sector || "all");
    var pt = String(o.pt || "all");
    var q = String(o.query || "").trim().toLowerCase();
    return arr.filter(function (r) {
      if (sector !== "all" && r.sector_slug !== sector) return false;
      if (pt !== "all" && r.jurisdiction !== pt) return false;
      if (!q) return true;
      var hay = [r.register_name, r.regulator, r.sector_slug, r.jurisdiction, r.scope, r.verification_tip].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  function filterApprovedOperators(list, opts) {
    var arr = Array.isArray(list) ? list : [];
    var o = opts && typeof opts === "object" ? opts : {};
    var sector = String(o.sector || "all");
    var pt = String(o.pt || "all");
    var q = String(o.query || "").trim().toLowerCase();
    return arr.filter(function (r) {
      if (sector !== "all" && r.sector_slug !== sector) return false;
      if (pt !== "all") {
        var jList = Array.isArray(r.jurisdictions) ? r.jurisdictions : [];
        if (jList.indexOf(pt) === -1 && jList.indexOf("CA") === -1) return false;
      }
      if (!q) return true;
      var hay = [r.name, r.parent_or_operator, r.sector_slug, r.approval_program, r.regulator, r.entity_type, r.approval_scope].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  function filterFundingPrograms(list, opts) {
    var arr = Array.isArray(list) ? list : [];
    var o = opts && typeof opts === "object" ? opts : {};
    var level = String(o.level || "all");
    var pt = String(o.pt || "all");
    var sector = String(o.sector || "all");
    var instrument = String(o.instrument || "all");
    var q = String(o.query || "").trim().toLowerCase();
    return arr.filter(function (p) {
      if (level !== "all" && p.level !== level) return false;
      if (pt !== "all") {
        var jList = Array.isArray(p.jurisdictions) ? p.jurisdictions : [];
        if (jList.indexOf(pt) === -1 && !(pt !== "CA" && jList.indexOf("CA") !== -1 && level === "all")) return false;
      }
      if (sector !== "all") {
        var sList = Array.isArray(p.sectors) ? p.sectors : [];
        if (sList.indexOf("all") === -1 && sList.indexOf(sector) === -1) return false;
      }
      if (instrument !== "all" && p.instrument !== instrument) return false;
      if (!q) return true;
      var hay = [p.name, p.agency, p.level, p.instrument_label, p.funding_range, p.eligibility, p.summary, (p.jurisdictions || []).join(" ")].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  /* Export pure functions for deterministic Node testing */
  globalThis.__EYEEH_KB_PURE__ = {
    VALID_TABS: VALID_TABS,
    VALID_REG_TABS: VALID_REG_TABS,
    VALID_FUND_TABS: VALID_FUND_TABS,
    safeHttpsUrl: safeHttpsUrl,
    safeHref: safeHref,
    el: el,
    formatCad: formatCad,
    formatCadShort: formatCadShort,
    parseTabHash: parseTabHash,
    parseContextHash: parseContextHash,
    filterIndustries: filterIndustries,
    computeTriage: computeTriage,
    filterAwards: filterAwards,
    filterPrograms: filterPrograms,
    filterCorporateRegistries: filterCorporateRegistries,
    filterSectorRegisters: filterSectorRegisters,
    filterApprovedOperators: filterApprovedOperators,
    filterFundingPrograms: filterFundingPrograms,
    resolveLabels: resolveLabels,
    isProgramsMode: isProgramsMode,
    getStorageKeys: getStorageKeys
  };

  if (typeof window === "undefined" || typeof document === "undefined" || typeof fetch !== "function") {
    return;
  }

  function readStorageJson(key, fallback) {
    try {
      var raw = localStorage.getItem(key);
      if (!raw) return fallback;
      var parsed = JSON.parse(raw);
      return parsed && typeof parsed === "object" ? parsed : fallback;
    } catch (_e) {
      return fallback;
    }
  }

  function writeStorageJson(key, val) {
    try {
      localStorage.setItem(key, JSON.stringify(val));
    } catch (_e) {
      /* Storage unavailable */
    }
  }

  function announce(msg) {
    var box = document.getElementById("announcer");
    if (!box) return;
    box.textContent = "";
    window.setTimeout(function () { box.textContent = String(msg || ""); }, 25);
  }

  function copyText(text, btn, label) {
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      announce(t("Clipboard unavailable. Select text manually.", "Presse-papiers inaccessible. Sélectionnez le texte manuellement."));
      return;
    }
    var orig = btn.textContent;
    navigator.clipboard.writeText(String(text)).then(function () {
      btn.textContent = t("Copied", "Copié");
      announce((label || t("Text", "Texte")) + t(" copied to clipboard.", " copié dans le presse-papiers."));
      window.setTimeout(function () { btn.textContent = orig; }, COPY_FEEDBACK_MS);
    }).catch(function () {
      announce(t("Copy failed. Select text manually.", "Échec de copie. Sélectionnez le texte manuellement."));
    });
  }

  function t(enStr, frStr) {
    return state.lang === "fr" ? frStr : enStr;
  }

  function sectorLabel(slug) {
    if (state.lang === "fr" && SECTOR_LABELS_FR[slug]) return SECTOR_LABELS_FR[slug];
    return SECTOR_LABELS[slug] || slug;
  }

  function accessLabel(key) {
    if (state.lang === "fr" && ACCESS_LABELS_FR[key]) return ACCESS_LABELS_FR[key];
    return ACCESS_LABELS[key] || key;
  }

  function instrumentLabel(key) {
    if (state.lang === "fr" && INSTRUMENT_LABELS_FR[key]) return INSTRUMENT_LABELS_FR[key];
    return INSTRUMENT_LABELS[key] || key;
  }

  var GUIDE_FR_OVERRIDES = {
    tab_overview: "Aperçu et 8 modules",
    tab_assessment: "Auto-évaluation 5 min",
    tab_vendor: "Audit fournisseurs et contrats",
    tab_breach: "Plan d'incident et modèles",
    tab_funding: "Financement et politiques",
    tab_legal: "Cadre juridique et sources",
    exec_heading: "Résumé exécutif : responsabilité et risque cyber",
    myth_label: "Idée reçue sur l'infonuagique",
    modules_heading: "8 modules TI opérationnels en langage clair",
    translator_heading: "Traducteur gestionnaire-TI et signaux d'alerte",
    col_term: "Terme TI",
    col_ask: "Question à poser au fournisseur TI",
    col_red_flag: "Réponse signal d'alerte",
    assessment_heading: "Auto-évaluation TI opérationnelle (5 minutes)",
    vendor_a_heading: "Partie A : Vérification obligatoire de l'infrastructure",
    vendor_b_heading: "Partie B : Rôles des fournisseurs et clauses contractuelles",
    vendor_c_heading: "Partie C : Registre des fournisseurs et approbation",
    role_heading: "Clauses d'avenant écrites obligatoires",
    signoff_left_label: "Représentant et firme du fournisseur TI",
    signoff_right_label: "Responsable confidentialité / sécurité de l'organisation",
    breach_heading: "Plan d'intervention de première heure (cyber et confidentialité)",
    log_heading: "Registre interne vierge des incidents imprimable",
    templates_heading: "Modèles de gouvernance et avis prêts à copier",
    funding_heading: "Programmes de financement et politiques canadiens",
    funding_policies_heading: "Engagements politiques et enveloppes réglementaires",
    funding_opportunities_heading: "Appels ouverts et voies de financement suivies",
    funding_programs_heading: "Programmes de soutien, subventions et incitatifs",
    legal_matrix_heading: "Renvoi rapide règle-à-autorité",
    legal_col_rule: "Règle opérationnelle",
    legal_search_placeholder: "Filtrer règles, lois ou directives réglementaires...",
    decisions_heading: "Décisions et bulletins réglementaires notables",
    sources_heading: "Répertoire des sources officielles primaires"
  };

  function resolveLocalizedLabels(data) {
    var base = resolveLabels(data);
    if (state.lang !== "fr") return base;
    var out = Object.assign({}, base);
    Object.keys(GUIDE_FR_OVERRIDES).forEach(function (k) {
      out[k] = GUIDE_FR_OVERRIDES[k];
    });
    return out;
  }

  function applyPageHero(data) {
    if (!data || typeof data !== "object") return;
    var pageTitleEl = document.getElementById("page-title");
    var titleText = state.lang === "fr" ? (data.title_fr || data.title_en) : (data.title_en || data.title_fr);
    if (pageTitleEl && titleText) {
      pageTitleEl.textContent = String(titleText);
    }
    if (titleText && typeof document.title === "string") {
      document.title = "EyeEh — " + String(titleText);
    }
    if (typeof document.querySelector === "function") {
      var taglineEl = document.querySelector(".sector-tagline");
      var subText = state.lang === "fr" ? (data.subtitle_fr || data.subtitle_en) : (data.subtitle_en || data.subtitle_fr);
      if (taglineEl && subText) {
        taglineEl.textContent = String(subText);
      }
    }
  }

  var state = {
    lang: "en",
    theme: "system",
    hubStatus: "all",
    hubQuery: "",
    activeTab: "overview",
    assessmentKey: ASSESSMENT_STORAGE_KEY,
    vendorKey: VENDOR_STORAGE_KEY,
    assessmentAnswers: {},
    vendorChecks: {},
    awardsPt: "all",
    awardsProg: "all",
    awardsCls: "all",
    awardsItOnly: false,
    awardsQuery: "",
    awardsPage: 1,
    programsQuery: "",
    legalQuery: ""
  };

  function applyTheme(choice) {
    var valid = choice === "light" || choice === "dark" ? choice : "system";
    state.theme = valid;
    if (valid === "system") {
      document.documentElement.removeAttribute("data-theme");
    } else {
      document.documentElement.setAttribute("data-theme", valid);
    }
    document.querySelectorAll("[data-theme-choice]").forEach(function (btn) {
      btn.setAttribute("aria-pressed", btn.getAttribute("data-theme-choice") === valid ? "true" : "false");
    });
    try { localStorage.setItem(THEME_STORAGE_KEY, valid); } catch (_e) {}
  }

  var langListeners = [];

  function applyLang(choice) {
    var valid = choice === "fr" ? "fr" : "en";
    state.lang = valid;
    document.documentElement.setAttribute("lang", valid === "fr" ? "fr-CA" : "en");
    var idx = valid === "fr" ? 1 : 0;
    document.querySelectorAll("[data-i18n]").forEach(function (node) {
      var key = node.getAttribute("data-i18n");
      if (I18N[key]) node.textContent = I18N[key][idx];
    });
    document.querySelectorAll("[data-i18n-aria]").forEach(function (node) {
      var key = node.getAttribute("data-i18n-aria");
      if (I18N[key]) node.setAttribute("aria-label", I18N[key][idx]);
    });
    document.querySelectorAll("[data-label-en][data-label-fr]").forEach(function (node) {
      var lbl = node.getAttribute(valid === "fr" ? "data-label-fr" : "data-label-en");
      if (lbl) node.textContent = lbl;
    });
    document.querySelectorAll("[data-lang-choice]").forEach(function (btn) {
      btn.setAttribute("aria-pressed", btn.getAttribute("data-lang-choice") === valid ? "true" : "false");
    });
    var liveBtn = document.getElementById("kb-live-sector-btn");
    if (liveBtn) {
      var liveAttr = liveBtn.getAttribute(valid === "fr" ? "data-label-fr" : "data-label-en");
      if (liveAttr) liveBtn.textContent = liveAttr;
    }
    var hubSearch = document.getElementById("kb-hub-search");
    if (hubSearch && hubSearch.setAttribute) {
      hubSearch.setAttribute("placeholder", valid === "fr"
        ? "Rechercher p. ex. LPRPS, BSIF, Loi 25, santé..."
        : "Search e.g. PHIPA, OSFI, Law 25, healthcare...");
    }
    var mainEl = document.getElementById("main-content");
    if (mainEl && mainEl.getAttribute && mainEl.getAttribute("data-kb-mode") === "hub" && typeof document.title === "string") {
      document.title = valid === "fr"
        ? "EyeEh — Base de connaissances TI pour secteurs réglementés"
        : "EyeEh — Regulated-Industry IT Knowledgebase";
    }
    langListeners.forEach(function (fn) { fn(valid); });
    try { localStorage.setItem(LANG_STORAGE_KEY, valid); } catch (_e) {}
  }

  function initChrome() {
    var savedTheme = "system";
    var savedLang = "en";
    try {
      savedTheme = localStorage.getItem(THEME_STORAGE_KEY) || "system";
      savedLang = localStorage.getItem(LANG_STORAGE_KEY) || "en";
    } catch (_e) {}
    applyTheme(savedTheme);
    applyLang(savedLang);

    document.querySelectorAll("[data-theme-choice]").forEach(function (btn) {
      btn.addEventListener("click", function () { applyTheme(btn.getAttribute("data-theme-choice")); });
    });
    document.querySelectorAll("[data-lang-choice]").forEach(function (btn) {
      btn.addEventListener("click", function () { applyLang(btn.getAttribute("data-lang-choice")); });
    });
    var printBtn = document.getElementById("kb-print-btn");
    if (printBtn) {
      printBtn.addEventListener("click", function () { window.print(); });
    }
  }

  function renderHub(cfg) {
    var grid = document.getElementById("kb-industries-grid");
    var bpGrid = document.getElementById("kb-blueprint-grid");
    var updated = document.getElementById("kb-updated");
    if (updated && cfg.updated_at) updated.textContent = String(cfg.updated_at);

    function drawIndustries() {
      if (!grid) return;
      clearNode(grid);
      var rows = filterIndustries(cfg.industries, state.hubStatus, state.hubQuery);
      if (!rows.length) {
        grid.appendChild(el("p", { class: "section-note" }, t("No matching regulated-industry playbooks found.", "Aucun guide sectoriel correspondant.")));
        return;
      }
      rows.forEach(function (ind) {
        var isActive = ind.status === "active";
        var card = el("article", {
          id: isActive ? "active-" + ind.slug : "planned-" + ind.slug,
          class: isActive ? "kb-card kb-card--active" : "kb-card"
        });
        card.appendChild(el("div", { class: "kb-card-head" }, [
          el("div", { class: "kb-card-title-row" }, [
            el("span", { class: "sector-code", "aria-hidden": "true" }, ind.code),
            el("h3", { class: "kb-card-title" }, state.lang === "fr" ? ind.title_fr : ind.title_en)
          ]),
          el("span", {
            class: isActive ? "kb-chip-status kb-chip-status--active" : "kb-chip-status kb-chip-status--planned"
          }, isActive ? t("Published", "Publié") : t("Planned", "Prévu"))
        ]));
        card.appendChild(el("p", { class: "kb-card-jurisdiction" }, state.lang === "fr" ? ind.jurisdiction_fr : ind.jurisdiction_en));
        card.appendChild(el("p", { class: "kb-card-body" }, state.lang === "fr" ? ind.tagline_fr : ind.tagline_en));
        var tags = el("ul", { class: "kb-tag-list", role: "list" });
        (ind.frameworks || []).forEach(function (fw) {
          tags.appendChild(el("li", { class: "kb-tag" }, fw));
        });
        card.appendChild(tags);
        var actions = el("div", { class: "kb-card-actions" });
        if (isActive) {
          actions.appendChild(el("a", {
            class: "btn btn-small btn-primary",
            href: "/knowledge/" + ind.slug + "/"
          }, t("Open Playbook \u2192", "Ouvrir le guide \u2192")));
        }
        if (ind.sector_url) {
          actions.appendChild(el("a", {
            class: "btn btn-small btn-secondary",
            href: ind.sector_url
          }, t("Sector Status Edition", "Édition d'état sectorielle")));
        }
        card.appendChild(actions);
        grid.appendChild(card);
      });
    }

    function drawBlueprint() {
      if (!bpGrid || !Array.isArray(cfg.module_blueprint)) return;
      clearNode(bpGrid);
      cfg.module_blueprint.forEach(function (m, i) {
        bpGrid.appendChild(el("article", { class: "kb-blueprint-card" }, [
          el("h3", null, (i + 1) + ". " + (state.lang === "fr" ? m.title_fr : m.title_en)),
          el("p", null, (state.lang === "fr" && m.summary_fr) ? m.summary_fr : m.summary_en)
        ]));
      });
    }

    var plannedCount = (Array.isArray(cfg.industries) ? cfg.industries : []).filter(function (ind) {
      return ind.status === "planned";
    }).length;
    var plannedBtn = document.querySelector('.kb-status-btn[data-kb-filter="planned"]');
    if (plannedBtn) plannedBtn.hidden = plannedCount === 0;

    drawBlueprint();
    langListeners.push(function () {
      drawIndustries();
      drawBlueprint();
    });

    document.querySelectorAll(".kb-status-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        state.hubStatus = btn.getAttribute("data-kb-filter") || "all";
        document.querySelectorAll(".kb-status-btn").forEach(function (b) {
          b.setAttribute("aria-pressed", b === btn ? "true" : "false");
        });
        drawIndustries();
      });
    });

    var search = document.getElementById("kb-hub-search");
    if (search) {
      search.addEventListener("input", function () {
        state.hubQuery = search.value || "";
        drawIndustries();
      });
    }

    drawIndustries();
  }

  function renderOverview(panel, data, labels) {
    clearNode(panel);
    var eb = data.executive_brief;
    var mythLabel = String(labels.myth_label || "").replace(/[\s:]+$/, "") + ": ";
    var mythBody = eb.cloud_emr_myth || eb.myth || "";

    var execSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-exec-h" });
    execSec.appendChild(el("h2", { id: "kb-exec-h" }, labels.exec_heading));
    execSec.appendChild(el("div", { class: "kb-lead-box" }, eb.lead));

    var kpiGrid = el("div", { class: "kb-kpi-grid" });
    eb.highlights.forEach(function (h) {
      kpiGrid.appendChild(el("article", { class: "kb-stat-card" }, [
        el("p", { class: "kb-stat-value" }, h.stat),
        el("p", { class: "kb-stat-label" }, h.label),
        el("p", { class: "kb-stat-detail" }, h.detail)
      ]));
    });
    execSec.appendChild(kpiGrid);
    if (mythBody) {
      execSec.appendChild(el("div", { class: "kb-myth-box" }, [
        el("strong", null, mythLabel),
        mythBody
      ]));
    }
    panel.appendChild(execSec);

    var modSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-mods-h" });
    modSec.appendChild(el("h2", { id: "kb-mods-h" }, labels.modules_heading));
    var modGrid = el("div", { class: "kb-modules-grid" });
    data.core_modules.forEach(function (m) {
      var list = el("ul", { class: "kb-point-list" });
      m.points.forEach(function (pt) { list.appendChild(el("li", null, pt)); });
      modGrid.appendChild(el("article", { class: "kb-module-card" }, [
        el("div", { class: "kb-module-head" }, [
          el("h3", { class: "kb-module-title" }, m.number + ". " + m.title),
          el("span", { class: "kb-module-auth" }, m.authority)
        ]),
        el("p", { class: "kb-module-summary" }, m.summary),
        list
      ]));
    });
    modSec.appendChild(modGrid);
    panel.appendChild(modSec);

    var trSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-tr-h" });
    trSec.appendChild(el("h2", { id: "kb-tr-h" }, labels.translator_heading));
    var wrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "kb-tr-h" });
    var tbl = el("table", { class: "kb-table" });
    tbl.appendChild(el("thead", null, el("tr", null, [
      el("th", { scope: "col" }, labels.col_term),
      el("th", { scope: "col" }, t("Plain-English Meaning", "Signification en langage clair")),
      el("th", { scope: "col" }, labels.col_ask),
      el("th", { scope: "col" }, labels.col_red_flag)
    ])));
    var tbody = el("tbody");
    data.translator.forEach(function (row) {
      tbody.appendChild(el("tr", null, [
        el("td", null, el("strong", null, row.jargon)),
        el("td", null, row.plain_english),
        el("td", null, "\u201C" + row.ask_it + "\u201D"),
        el("td", { class: "kb-red-flag" }, "\u201C" + row.red_flag + "\u201D")
      ]));
    });
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    trSec.appendChild(wrap);
    panel.appendChild(trSec);
  }

  function renderAssessment(panel, data, labels) {
    var sa = data.self_assessment;
    var isMedical = data.slug === "medical-it";
    var copyTitle = isMedical
      ? "EyeEh / SecMed Ontario Clinic IT & PHIPA Self-Assessment"
      : ("EyeEh \u2014 " + (data.title_en || labels.assessment_heading));
    var allYesNote = isMedical
      ? "All 10 safeguards marked Yes. Retain verification screenshots and vendor contracts in your PHIPA governance binder."
      : ("All " + sa.questions.length + " safeguards marked Yes. Retain verification screenshots and vendor contracts in your governance binder.");

    function draw(focusTarget) {
      clearNode(panel);
      var sec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-sa-h" });
      sec.appendChild(el("h2", { id: "kb-sa-h" }, labels.assessment_heading));
      sec.appendChild(el("p", { class: "section-note" }, sa.intro));

      var triage = computeTriage(sa.questions, state.assessmentAnswers);
      var prog = el("div", { class: "kb-progress-panel" });
      var copyBtn = el("button", { type: "button", class: "btn btn-small btn-primary" }, t("Copy Remediation Plan", "Copier le plan de remédiation"));
      copyBtn.addEventListener("click", function () {
        var lines = [
          copyTitle,
          "Answered: " + triage.answered + "/" + triage.total + " | Verified Yes: " + triage.yesCount + " | Gaps (No/Unsure): " + triage.gapCount
        ];
        sa.tiers.forEach(function (tierObj) {
          var gaps = triage.tierGaps[tierObj.tier] || [];
          if (!gaps.length) return;
          lines.push("", tierObj.label + " (" + tierObj.timeline + ")");
          gaps.forEach(function (g) {
            lines.push("- [Q" + g.number + "] " + g.title + ": " + g.action);
          });
        });
        if (triage.gapCount === 0 && triage.answered === triage.total) {
          lines.push("", allYesNote);
        }
        copyText(lines.join("\n"), copyBtn, t("Remediation plan", "Plan de remédiation"));
      });

      var resetBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, t("Reset Answers", "Réinitialiser les réponses"));
      resetBtn.addEventListener("click", function () {
        state.assessmentAnswers = {};
        writeStorageJson(state.assessmentKey, state.assessmentAnswers);
        draw({ kind: "reset" });
        announce(t("Self-assessment answers cleared.", "Réponses d'auto-évaluation effacées."));
      });

      prog.appendChild(el("div", { class: "kb-progress-top" }, [
        el("strong", null, t(
          "Progress: " + triage.answered + " / " + triage.total + " answered (" + triage.yesCount + " Yes, " + triage.gapCount + " No / Unsure)",
          "Progression : " + triage.answered + " / " + triage.total + " répondu(s) (" + triage.yesCount + " Oui, " + triage.gapCount + " Non / Incertain)"
        )),
        el("div", { class: "kb-hero-actions" }, [copyBtn, resetBtn])
      ]));
      prog.appendChild(el("meter", {
        class: "kb-progress-meter",
        min: "0",
        max: String(triage.total),
        value: String(triage.answered),
        "aria-label": t("Self-assessment completion", "Progression de l'auto-évaluation")
      }));

      var tg = el("div", { class: "kb-triage-grid" });
      sa.tiers.forEach(function (tierObj) {
        var gaps = triage.tierGaps[tierObj.tier] || [];
        var card = el("article", { class: "kb-triage-card", "data-tier": String(tierObj.tier) }, [
          el("strong", null, tierObj.label),
          el("p", { class: "kb-triage-count" }, gaps.length + (gaps.length === 1 ? t(" gap", " écart") : t(" gaps", " écarts"))),
          el("p", { class: "kb-q-note" }, el("strong", null, tierObj.timeline + ": "), tierObj.exposure)
        ]);
        tg.appendChild(card);
      });
      prog.appendChild(tg);
      sec.appendChild(prog);

      var btnToFocus = focusTarget && focusTarget.kind === "reset" ? resetBtn : null;
      var qList = el("div", { class: "kb-q-list" });
      sa.questions.forEach(function (q) {
        var ans = state.assessmentAnswers[q.id] || "";
        var card = el("article", { class: "kb-q-card", "data-answer": ans });
        card.appendChild(el("div", { class: "kb-q-head" }, [
          el("h3", { class: "kb-q-title" }, "Q" + q.number + ". " + q.title),
          el("span", { class: "kb-tier-pill" }, t("Tier ", "Niveau ") + q.tier)
        ]));
        card.appendChild(el("p", { class: "kb-q-prompt" }, q.question));

        var yesBtn = el("button", {
          type: "button",
          class: "kb-ans-btn",
          "data-q-id": q.id,
          "data-choice": "yes",
          "aria-pressed": ans === "yes" ? "true" : "false"
        }, t("Yes (Verified)", "Oui (Vérifié)"));
        var noBtn = el("button", {
          type: "button",
          class: "kb-ans-btn",
          "data-q-id": q.id,
          "data-choice": "no",
          "aria-pressed": ans === "no" ? "true" : "false"
        }, t("No / Unsure", "Non / Incertain"));

        yesBtn.addEventListener("click", function () {
          state.assessmentAnswers[q.id] = "yes";
          writeStorageJson(state.assessmentKey, state.assessmentAnswers);
          draw({ kind: "ans", qid: q.id, choice: "yes" });
          announce(t("Question " + q.number + " marked Yes.", "Question " + q.number + " marquée Oui."));
        });
        noBtn.addEventListener("click", function () {
          state.assessmentAnswers[q.id] = "no";
          writeStorageJson(state.assessmentKey, state.assessmentAnswers);
          draw({ kind: "ans", qid: q.id, choice: "no" });
          announce(t("Question " + q.number + " marked No or Unsure.", "Question " + q.number + " marquée Non ou Incertain."));
        });

        if (focusTarget && focusTarget.kind === "ans" && focusTarget.qid === q.id) {
          btnToFocus = focusTarget.choice === "no" ? noBtn : yesBtn;
        }

        card.appendChild(el("div", { class: "kb-q-actions", role: "group", "aria-label": t("Answer for question ", "Réponse pour la question ") + q.number }, [yesBtn, noBtn]));
        card.appendChild(el("p", { class: "kb-q-note" }, [el("strong", null, t("Why it matters: ", "Importance : ")), q.why]));
        if (ans === "no") {
          card.appendChild(el("p", { class: "kb-q-note" }, [el("strong", null, t("Recommended action: ", "Mesure recommandée : ")), q.action]));
        }
        qList.appendChild(card);
      });
      sec.appendChild(qList);
      panel.appendChild(sec);
      if (btnToFocus && typeof btnToFocus.focus === "function") {
        btnToFocus.focus();
      }
    }

    draw();
  }

  function renderVendorAudit(panel, data, labels) {
    clearNode(panel);
    var va = data.vendor_audit;

    var secA = el("section", { class: "kb-section-block", "aria-labelledby": "kb-va-h" });
    secA.appendChild(el("h2", { id: "kb-va-h" }, labels.vendor_a_heading));
    secA.appendChild(el("p", { class: "section-note" }, va.intro));

    var wrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "kb-va-h" });
    var tbl = el("table", { class: "kb-table" });
    tbl.appendChild(el("thead", null, el("tr", null, [
      el("th", { scope: "col" }, t("Safeguard Area", "Domaine de protection")),
      el("th", { scope: "col" }, t("Plain-English Requirement", "Exigence en langage clair")),
      el("th", { scope: "col" }, t("Evidence Required", "Preuve requise")),
      el("th", { scope: "col" }, t("Red Flag", "Signal d'alerte")),
      el("th", { scope: "col" }, t("Verified / Date", "Vérifié / Date"))
    ])));
    var tbody = el("tbody");
    va.infrastructure_items.forEach(function (item) {
      var saved = state.vendorChecks[item.id] || { checked: false, date: "" };
      var chk = el("input", { type: "checkbox", checked: Boolean(saved.checked), "aria-label": t("Verified: ", "Vérifié : ") + item.area });
      var dt = el("input", { type: "date", class: "kb-date-input", value: saved.date || "", "aria-label": t("Verification date: ", "Date de vérification : ") + item.area });
      function saveRow() {
        state.vendorChecks[item.id] = { checked: chk.checked, date: dt.value || "" };
        writeStorageJson(state.vendorKey, state.vendorChecks);
      }
      chk.addEventListener("change", saveRow);
      dt.addEventListener("change", saveRow);

      tbody.appendChild(el("tr", null, [
        el("td", null, el("strong", null, item.area)),
        el("td", null, item.requirement),
        el("td", null, item.evidence),
        el("td", { class: "kb-red-flag" }, "\u201C" + item.red_flag + "\u201D"),
        el("td", null, [el("label", { class: "kb-check-label" }, [chk, t("Verified", "Vérifié")]), dt])
      ]));
    });
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    secA.appendChild(wrap);
    panel.appendChild(secA);

    var secB = el("section", { class: "kb-section-block", "aria-labelledby": "kb-vb-h" });
    secB.appendChild(el("h2", { id: "kb-vb-h" }, labels.vendor_b_heading));
    var rGrid = el("div", { class: "kb-triage-grid" });
    va.roles.forEach(function (r) {
      rGrid.appendChild(el("article", { class: "kb-card" }, [
        el("h3", { class: "kb-card-title" }, r.role),
        el("p", { class: "kb-card-jurisdiction" }, r.cite),
        el("p", { class: "kb-card-body" }, r.desc)
      ]));
    });
    secB.appendChild(rGrid);
    var clauseList = el("ul", { class: "kb-point-list" });
    va.contract_clauses.forEach(function (c) { clauseList.appendChild(el("li", null, c)); });
    secB.appendChild(el("h3", null, labels.role_heading));
    secB.appendChild(clauseList);
    panel.appendChild(secB);

    var secC = el("section", { class: "kb-section-block", "aria-labelledby": "kb-vc-h" });
    secC.appendChild(el("h2", { id: "kb-vc-h" }, labels.vendor_c_heading));
    var regList = el("ul", { class: "kb-check-list", role: "list" });
    va.vendor_register.forEach(function (v, idx) {
      var key = "reg-" + idx;
      var chk = el("input", { type: "checkbox", checked: Boolean((state.vendorChecks[key] || {}).checked) });
      chk.addEventListener("change", function () {
        state.vendorChecks[key] = { checked: chk.checked };
        writeStorageJson(state.vendorKey, state.vendorChecks);
      });
      regList.appendChild(el("li", null, el("label", { class: "kb-check-label" }, [chk, v])));
    });
    secC.appendChild(regList);
    secC.appendChild(el("div", { class: "kb-signoff-grid" }, [
      el("div", null, [el("strong", null, labels.signoff_left_label), el("div", { class: "kb-blank-line" }), el("strong", null, t("Signature & Date", "Signature et date")), el("div", { class: "kb-blank-line" })]),
      el("div", null, [el("strong", null, labels.signoff_right_label), el("div", { class: "kb-blank-line" }), el("strong", null, t("Signature & Date", "Signature et date")), el("div", { class: "kb-blank-line" })])
    ]));
    panel.appendChild(secC);

    if (data.approved_health_vendors) {
      var hv = data.approved_health_vendors;
      var secD = el("section", { class: "kb-section-block", "aria-labelledby": "kb-vd-h" });
      secD.appendChild(el("h2", { id: "kb-vd-h" }, t(
        "Part D: Snapshot of Certified EMRs, AI Scribe Programs & Health Canada Registers",
        "Partie D : Aperçu des DME certifiés, scribes IA et registres Santé Canada"
      )));
      secD.appendChild(el("p", { class: "section-note" }, [
        hv.note + " ",
        el("a", { href: "/knowledge/registries/#sector=healthcare" }, t(
          "Open full Canadian Registries Directory \u2192",
          "Ouvrir le répertoire complet des registres canadiens \u2192"
        ))
      ]));
      var eWrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "kb-vd-h" });
      var eTbl = el("table", { class: "kb-table" });
      eTbl.appendChild(el("thead", null, el("tr", null, [
        el("th", { scope: "col" }, t("OntarioMD Certified EMR", "DME certifié OntarioMD")),
        el("th", { scope: "col" }, t("Vendor", "Fournisseur")),
        el("th", { scope: "col" }, t("Verify", "Vérifier"))
      ])));
      var eTb = el("tbody");
      (hv.ontariomd_emrs || []).forEach(function (emr) {
        eTb.appendChild(el("tr", null, [
          el("td", null, el("strong", null, emr.product)),
          el("td", null, emr.vendor),
          el("td", null, safeHttpsUrl(emr.url) ? el("a", { href: emr.url, rel: "noopener noreferrer" }, "OntarioMD \u2197") : "\u2014")
        ]));
      });
      eTbl.appendChild(eTb);
      eWrap.appendChild(eTbl);
      secD.appendChild(eWrap);

      var sGrid = el("div", { class: "kb-modules-grid" });
      (hv.ai_scribe_programs || []).forEach(function (sp) {
        var kids = [
          el("h3", { class: "kb-card-title" }, sp.program),
          el("p", { class: "kb-card-body" }, sp.vendors),
          el("p", { class: "kb-q-note" }, sp.note)
        ];
        if (safeHttpsUrl(sp.url)) kids.push(el("a", { class: "btn btn-small btn-secondary", href: sp.url, rel: "noopener noreferrer" }, t("Program Portal \u2197", "Portail du programme \u2197")));
        sGrid.appendChild(el("article", { class: "kb-card" }, kids));
      });
      (hv.health_canada_registries || []).forEach(function (hr) {
        var kids = [
          el("h3", { class: "kb-card-title" }, hr.name),
          el("p", { class: "kb-card-body" }, hr.scope)
        ];
        if (safeHttpsUrl(hr.url)) kids.push(el("a", { class: "btn btn-small btn-secondary", href: hr.url, rel: "noopener noreferrer" }, t("Search Official Registry \u2197", "Rechercher le registre officiel \u2197")));
        sGrid.appendChild(el("article", { class: "kb-card" }, kids));
      });
      secD.appendChild(sGrid);
      panel.appendChild(secD);
    }
  }

  function renderBreachAndTemplates(panel, data, labels) {
    clearNode(panel);
    var bp = data.breach_playbook;
    var logNote = bp.march1_note || labels.log_note || "";
    var defaultLogCols = state.lang === "fr"
      ? ["Date", "Type d'incident", "Systèmes touchés", "Confinement", "Avis externe", "Fermé par"]
      : ["Date", "Incident Type", "Systems Affected", "Containment", "External Notice", "Closed By"];
    var logCols = Array.isArray(bp.march1_columns) && bp.march1_columns.length
      ? bp.march1_columns
      : (state.lang !== "fr" && Array.isArray(labels.log_columns) && labels.log_columns.length
        ? labels.log_columns
        : defaultLogCols);

    var escSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-bp-h" });
    escSec.appendChild(el("h2", { id: "kb-bp-h" }, labels.breach_heading));
    escSec.appendChild(el("p", { class: "section-note" }, bp.posting_note));
    var eGrid = el("div", { class: "kb-escalation-grid" });
    bp.escalation_fields.forEach(function (lbl) {
      eGrid.appendChild(el("div", { class: "kb-escalation-card" }, [
        el("strong", null, lbl),
        el("div", { class: "kb-blank-line" })
      ]));
    });
    escSec.appendChild(eGrid);

    var sGrid = el("div", { class: "kb-modules-grid" });
    bp.steps.forEach(function (st) {
      var ul = el("ul", { class: "kb-point-list" });
      st.actions.forEach(function (a) { ul.appendChild(el("li", null, a)); });
      sGrid.appendChild(el("article", { class: "kb-module-card" }, [
        el("h3", { class: "kb-module-title" }, t("Step ", "Étape ") + st.number + t(": ", " : ") + st.title),
        ul
      ]));
    });
    escSec.appendChild(sGrid);
    panel.appendChild(escSec);

    var logSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-log-h" });
    logSec.appendChild(el("h2", { id: "kb-log-h" }, labels.log_heading));
    if (logNote) logSec.appendChild(el("div", { class: "kb-myth-box" }, logNote));
    var wrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "kb-log-h" });
    var tbl = el("table", { class: "kb-table" });
    tbl.appendChild(el("thead", null, el("tr", null, logCols.map(function (c) { return el("th", { scope: "col" }, c); }))));
    var tb = el("tbody");
    for (var i = 0; i < 4; i += 1) {
      tb.appendChild(el("tr", null, logCols.map(function () { return el("td", null, "\u00A0"); })));
    }
    tbl.appendChild(tb);
    wrap.appendChild(tbl);
    logSec.appendChild(wrap);
    panel.appendChild(logSec);

    var tplSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-tpl-h" });
    tplSec.appendChild(el("h2", { id: "kb-tpl-h" }, labels.templates_heading));
    data.templates.forEach(function (tpl) {
      var btn = el("button", { type: "button", class: "btn btn-small btn-secondary copy-btn" }, t("Copy Text", "Copier le texte"));
      btn.addEventListener("click", function () { copyText(tpl.text, btn, tpl.code); });
      tplSec.appendChild(el("article", { class: "kb-template-card" }, [
        el("div", { class: "kb-template-head" }, [
          el("h3", { class: "kb-card-title" }, tpl.code + " \u2014 " + tpl.title),
          btn
        ]),
        el("p", { class: "kb-card-jurisdiction" }, tpl.usage),
        el("pre", { class: "kb-template-pre" }, tpl.text)
      ]));
    });
    panel.appendChild(tplSec);
  }

  function appendAttributionPara(parent, attr) {
    if (!attr || typeof attr !== "object") return;
    var kids = [];
    if (attr.title) {
      kids.push(t("Compiled from ", "Compilé à partir de "), el("strong", null, attr.title));
      if (attr.author) {
        kids.push(t(" by ", " par "));
        var safeAuthorUrl = safeHttpsUrl(attr.author_url);
        if (safeAuthorUrl) {
          kids.push(el("a", { href: safeAuthorUrl, rel: "noopener noreferrer" }, attr.author));
        } else {
          kids.push(String(attr.author));
        }
      }
      kids.push(". ");
    }
    if (attr.note) kids.push(String(attr.note));
    if (kids.length) parent.appendChild(el("p", { class: "section-note" }, kids));
  }

  function renderFunding(panel, data, labels) {
    clearNode(panel);
    var f = data.funding || {};
    var s = f.summary || {};
    var programsMode = isProgramsMode(f);
    var policies = Array.isArray(f.policies) ? f.policies : [];
    var opportunities = Array.isArray(f.opportunities) ? f.opportunities : [];
    var programs = Array.isArray(f.programs) ? f.programs : [];
    var asOfSuffix = f.as_of && String(labels.funding_heading).indexOf(String(f.as_of)) === -1
      ? t(" (as of " + f.as_of + ")", " (au " + f.as_of + ")")
      : "";

    var headSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-f-h" });
    headSec.appendChild(el("h2", { id: "kb-f-h" }, labels.funding_heading + asOfSuffix));
    if (programsMode) {
      appendAttributionPara(headSec, f.attribution);
    } else if (f.attribution) {
      var safeFundAuthorUrl = safeHttpsUrl(f.attribution.author_url);
      headSec.appendChild(el("p", { class: "section-note" }, [
        t("Adapted from ", "Adapté de "),
        el("strong", null, f.attribution.title || ""),
        f.attribution.author ? t(" by ", " par ") : null,
        f.attribution.author
          ? (safeFundAuthorUrl
              ? el("a", { href: safeFundAuthorUrl, rel: "noopener noreferrer" }, f.attribution.author)
              : String(f.attribution.author))
          : null,
        ". ",
        f.attribution.note || ""
      ]));
    }

    var kpis = el("div", { class: "kb-kpi-grid" });
    var kpiItems;
    if (programsMode) {
      var progCount = s.programs_total !== undefined ? s.programs_total : programs.length;
      var polCount = s.policies_count !== undefined ? s.policies_count : policies.length;
      var oppCount = s.opportunities_count !== undefined ? s.opportunities_count : opportunities.length;
      var srcCount = s.sources_count !== undefined ? s.sources_count : (Array.isArray(data.sources) ? data.sources.length : 0);
      kpiItems = [
        [String(progCount), t("Support Programs & Portals", "Programmes et portails de soutien"), t("Curated federal, provincial, and agency programs supporting cybersecurity, resilience, and modernization.", "Programmes fédéraux, provinciaux et d'agences soutenant la cybersécurité, la résilience et la modernisation.")],
        [String(polCount), t("Policy Commitments", "Engagements politiques"), t("Published statutory frameworks, regulatory envelopes, and national strategies linked to primary sources.", "Cadres législatifs, enveloppes réglementaires et stratégies nationales liés aux sources officielles.")],
        [String(oppCount), t("Open / Monitored Pathways", "Voies ouvertes / suivies"), t("Verify intake windows, eligibility criteria, and advisor referrals directly at each official portal.", "Vérifiez les périodes de dépôt, l'admissibilité et l'accompagnement sur chaque portail officiel.")],
        [String(srcCount), t("Official Source Links", "Liens de sources officielles"), t("No unverified or fabricated award dollar totals are published in program-directory mode.", "Aucun total financier non vérifié n'est publié en mode répertoire des programmes.")]
      ];
    } else {
      kpiItems = [
        [formatCadShort(s.verified_cad_total) + " CAD", t("Verified Awards Total", "Total des octrois vérifiés"), s.verified_awards + t(" verified awards across ", " octrois vérifiés pour ") + s.unique_verified_recipients + t(" unique recipients (", " bénéficiaires uniques (") + s.class_a_awards + t(" direct Class A, ", " directs classe A, ") + s.class_b_awards + t(" mixed Class B).", " mixtes classe B).")],
        [String(s.unresolved_records) + " / " + String(s.excluded_records), t("Unresolved / Excluded", "Non résolus / Exclus"), s.total_records + t(" total records tracked; ", " dossiers suivis au total ; ") + s.screened_items + t(" additional items screened; ", " éléments supplémentaires examinés ; ") + s.sources_count + t(" official source links.", " liens officiels.")],
        [String(s.health_it_relevant_awards), t("Clinical IT / Data / Workflow Awards", "Octrois TI clinique / données / flux"), t("Verified awards matching clinical AI, health data infrastructure, imaging, triage, mental health, or workflow keywords.", "Octrois vérifiés liés à l'IA clinique, l'infrastructure de données de santé, l'imagerie, le triage ou les flux de travail.")],
        [String(opportunities.length), t("Active / Monitored Pathways", "Voies actives / suivies"), t("Verify closing dates, eligibility, and advisor intake directly at each official federal or agency portal.", "Vérifiez les échéances et l'admissibilité directement sur chaque portail fédéral ou d'agence.")]
      ];
    }
    kpiItems.forEach(function (k) {
      kpis.appendChild(el("article", { class: "kb-stat-card" }, [
        el("p", { class: "kb-stat-value" }, k[0]),
        el("p", { class: "kb-stat-label" }, k[1]),
        el("p", { class: "kb-stat-detail" }, k[2])
      ]));
    });
    headSec.appendChild(kpis);
    panel.appendChild(headSec);

    if (policies.length) {
      var polSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-fp-h" });
      polSec.appendChild(el("h2", { id: "kb-fp-h" }, labels.funding_policies_heading));
      var pGrid = el("div", { class: "kb-modules-grid" });
      policies.forEach(function (p) {
        var kids = [
          el("div", { class: "kb-module-head" }, [
            el("h3", { class: "kb-module-title" }, p.name),
            p.date ? el("span", { class: "kb-module-auth" }, p.date) : null
          ]),
          el("p", { class: "kb-card-body" }, p.description)
        ];
        if (p.note) kids.push(el("p", { class: "kb-q-note" }, p.note));
        if (p.url && safeHttpsUrl(p.url)) {
          kids.push(el("a", { class: "btn btn-small btn-secondary", href: p.url, rel: "noopener noreferrer" }, t("Official Source \u2197", "Source officielle \u2197")));
        }
        pGrid.appendChild(el("article", { class: "kb-module-card" }, kids));
      });
      polSec.appendChild(pGrid);
      panel.appendChild(polSec);
    }

    if (opportunities.length) {
      var oppSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-fo-h" });
      oppSec.appendChild(el("h2", { id: "kb-fo-h" }, labels.funding_opportunities_heading));
      var oWrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "kb-fo-h" });
      var oTbl = el("table", { class: "kb-table" });
      oTbl.appendChild(el("thead", null, el("tr", null, [
        el("th", { scope: "col" }, t("Program & Call", "Programme et appel")),
        el("th", { scope: "col" }, t("Status", "Statut")),
        el("th", { scope: "col" }, t("Deadline", "Échéance")),
        el("th", { scope: "col" }, t("Terms / Range", "Conditions / Fourchette")),
        el("th", { scope: "col" }, t("Official Link", "Lien officiel"))
      ])));
      var oBody = el("tbody");
      opportunities.forEach(function (o) {
        var oppUrl = (o.source && o.source.url) || o.url || "";
        var linkCell = oppUrl && safeHttpsUrl(oppUrl)
          ? el("a", { href: oppUrl, rel: "noopener noreferrer" }, t("Guide \u2197", "Guide \u2197"))
          : "\u2014";
        oBody.appendChild(el("tr", null, [
          el("td", null, [el("strong", null, o.name || ""), o.program_name ? el("div", { class: "kb-q-note" }, o.program_name) : null]),
          el("td", null, o.status || "\u2014"),
          el("td", null, o.deadline || "\u2014"),
          el("td", null, (o.amount_range ? o.amount_range + " \u2014 " : "") + (o.terms || "\u2014")),
          el("td", null, linkCell)
        ]));
      });
      oTbl.appendChild(oBody);
      oWrap.appendChild(oTbl);
      oppSec.appendChild(oWrap);
      panel.appendChild(oppSec);
    }

    if (programsMode) {
      if (programs.length) {
        var prSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-fprog-h" });
        prSec.appendChild(el("h2", { id: "kb-fprog-h" }, labels.funding_programs_heading + " (" + programs.length + ")"));
        var prSearch = el("input", { id: "kb-prog-search", type: "search", placeholder: t("Filter programs, agencies, or focus areas...", "Filtrer programmes, agences ou axes..."), value: state.programsQuery });
        prSec.appendChild(el("div", { class: "kb-search-wrap" }, [el("label", { for: "kb-prog-search", class: "visually-hidden" }, t("Filter support programs", "Filtrer les programmes de soutien")), prSearch]));
        var prWrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "kb-fprog-h" });
        prSec.appendChild(prWrap);
        panel.appendChild(prSec);

        function drawPrograms() {
          clearNode(prWrap);
          var rows = filterPrograms(programs, state.programsQuery);
          if (!rows.length) {
            prWrap.appendChild(el("p", { class: "section-note" }, t("No support programs match your filter.", "Aucun programme de soutien ne correspond à votre filtre.")));
            return;
          }
          var ptbl = el("table", { class: "kb-table" });
          ptbl.appendChild(el("thead", null, el("tr", null, [
            el("th", { scope: "col" }, t("Program", "Programme")),
            el("th", { scope: "col" }, t("Agency", "Agence")),
            el("th", { scope: "col" }, t("Focus", "Domaine")),
            el("th", { scope: "col" }, t("Terms / Eligibility", "Conditions / Admissibilité")),
            el("th", { scope: "col" }, t("Official Portal", "Portail officiel"))
          ])));
          var ptb = el("tbody");
          rows.forEach(function (pr) {
            var pUrl = pr.url || (pr.source && pr.source.url) || "";
            var pLink = pUrl && safeHttpsUrl(pUrl)
              ? el("a", { href: pUrl, rel: "noopener noreferrer" }, t("Portal \u2197", "Portail \u2197"))
              : "\u2014";
            ptb.appendChild(el("tr", null, [
              el("td", null, el("strong", null, pr.name || "")),
              el("td", null, pr.agency || "\u2014"),
              el("td", null, pr.focus || "\u2014"),
              el("td", null, pr.terms || "\u2014"),
              el("td", null, pLink)
            ]));
          });
          ptbl.appendChild(ptb);
          prWrap.appendChild(ptbl);
        }
        prSearch.addEventListener("input", function () { state.programsQuery = prSearch.value || ""; drawPrograms(); });
        drawPrograms();
      }
      return;
    }

    var ptSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-fpt-h" });
    ptSec.appendChild(el("h2", { id: "kb-fpt-h" }, t("Verified Funding by Province & Territory (10 + 3)", "Financement vérifié par province et territoire (10 + 3)")));
    var maxPt = f.provinces.reduce(function (m, p) { return Math.max(m, p.total_cad || 0); }, 1);
    var bList = el("div", { class: "kb-bar-list" });
    f.provinces.forEach(function (p) {
      bList.appendChild(el("div", { class: "kb-bar-row" }, [
        el("span", null, el("strong", null, p.name + " (" + p.code + ")")),
        el("meter", { class: "kb-bar-meter", min: "0", max: String(maxPt), value: String(p.total_cad), "aria-label": p.name + t(" verified funding", " financement vérifié") }),
        el("span", { class: "kb-num" }, p.total_cad > 0 ? formatCadShort(p.total_cad) + " (" + p.awards_count + ")" : t("0 verified", "0 vérifié"))
      ]));
    });
    ptSec.appendChild(bList);
    panel.appendChild(ptSec);

    if (Array.isArray(f.provincial_pathways) && f.provincial_pathways.length) {
      var ppSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-fpp-h" });
      ppSec.appendChild(el("h2", { id: "kb-fpp-h" }, t("Provincial & Territorial Health / AI Funding Agencies (All 13 Jurisdictions)", "Agences provinciales et territoriales santé / IA (13 juridictions)")));
      ppSec.appendChild(el("p", { class: "section-note" }, [
        t(
          "Complement federal AI programs with provincial innovation agencies, grants, and refundable R&D tax credits. ",
          "Complétez les programmes fédéraux d'IA avec les agences provinciales d'innovation, subventions et crédits d'impôt R-D remboursables. "
        ),
        el("a", { href: "/knowledge/funding/#sector=healthcare" }, t(
          "Open Full Federal & Provincial Funding Explorer \u2192",
          "Ouvrir l'explorateur complet du financement fédéral et provincial \u2192"
        ))
      ]));
      var ppWrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "kb-fpp-h" });
      var ppTbl = el("table", { class: "kb-table" });
      ppTbl.appendChild(el("thead", null, el("tr", null, [
        el("th", { scope: "col" }, t("Province / Territory", "Province / Territoire")),
        el("th", { scope: "col" }, t("Lead Agencies", "Agences responsables")),
        el("th", { scope: "col" }, t("Healthcare / AI Funding Focus", "Axe financement santé / IA")),
        el("th", { scope: "col" }, t("Portal", "Portail"))
      ])));
      var ppTb = el("tbody");
      f.provincial_pathways.forEach(function (pw) {
        ppTb.appendChild(el("tr", null, [
          el("td", null, el("strong", null, pw.province + " (" + pw.code + ")")),
          el("td", null, pw.agency),
          el("td", null, pw.focus),
          el("td", null, safeHttpsUrl(pw.url) ? el("a", { href: pw.url, rel: "noopener noreferrer" }, t("Agency \u2197", "Agence \u2197")) : "\u2014")
        ]));
      });
      ppTbl.appendChild(ppTb);
      ppWrap.appendChild(ppTbl);
      ppSec.appendChild(ppWrap);
      panel.appendChild(ppSec);
    }

    var awSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-faw-h" });
    var awHeading = el("h2", { id: "kb-faw-h", tabindex: "-1" }, t("Search Verified Awards (", "Rechercher les octrois vérifiés (") + s.verified_awards + t(" Total)", " au total)"));
    awSec.appendChild(awHeading);

    var controls = el("div", { class: "kb-inline-controls" });
    var qInput = el("input", { id: "kb-aw-search", type: "search", placeholder: t("Recipient, city, project...", "Bénéficiaire, ville, projet..."), value: state.awardsQuery });
    var ptSel = el("select", { id: "kb-aw-pt" }, [el("option", { value: "all" }, t("All provinces / territories", "Toutes les provinces et territoires"))].concat(
      f.provinces.map(function (p) { return el("option", { value: p.code }, p.name + " (" + p.awards_count + ")"); })
    ));
    ptSel.value = state.awardsPt;
    var prSel = el("select", { id: "kb-aw-prog" }, [el("option", { value: "all" }, t("All programs", "Tous les programmes"))].concat(
      programs.map(function (p) { return el("option", { value: p.id }, p.name + " (" + p.awards_count + ")"); })
    ));
    prSel.value = state.awardsProg;
    var clsSel = el("select", { id: "kb-aw-cls" }, [
      el("option", { value: "all" }, t("All classes (A & B)", "Toutes les classes (A et B)")),
      el("option", { value: "A" }, t("Class A (AI-specific)", "Classe A (spécifique IA)")),
      el("option", { value: "B" }, t("Class B (Mixed project)", "Classe B (projet mixte)"))
    ]);
    clsSel.value = state.awardsCls;
    var itChk = el("input", { id: "kb-aw-it", type: "checkbox", checked: state.awardsItOnly });

    controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "kb-aw-search" }, t("Search", "Rechercher")), qInput]));
    controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "kb-aw-pt" }, t("Province / Territory", "Province / Territoire")), ptSel]));
    controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "kb-aw-prog" }, t("Program", "Programme")), prSel]));
    controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "kb-aw-cls" }, t("Classification", "Classification")), clsSel]));
    controls.appendChild(el("div", { class: "kb-control-field" }, el("label", { class: "kb-check-label" }, [itChk, t("Clinical IT / Data focus", "TI clinique / Données")])));
    awSec.appendChild(controls);

    var awMeta = el("p", { class: "results-count", "aria-live": "polite" });
    var awWrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "kb-faw-h" });
    var awPager = el("nav", { class: "kb-pagination", "aria-label": t("Verified awards pagination", "Pagination des octrois vérifiés") });
    awSec.appendChild(awMeta);
    awSec.appendChild(awWrap);
    awSec.appendChild(awPager);
    panel.appendChild(awSec);

    function drawAwards(focusDir) {
      var filtered = filterAwards(f.awards, {
        pt: state.awardsPt,
        program: state.awardsProg,
        cls: state.awardsCls,
        healthItOnly: state.awardsItOnly,
        query: state.awardsQuery
      });
      var sumCad = filtered.reduce(function (acc, r) { return acc + r.amount_cad; }, 0);
      var pages = Math.max(1, Math.ceil(filtered.length / AWARDS_PAGE_SIZE));
      if (state.awardsPage > pages) state.awardsPage = pages;
      var start = (state.awardsPage - 1) * AWARDS_PAGE_SIZE;
      var slice = filtered.slice(start, start + AWARDS_PAGE_SIZE);

      awMeta.textContent = filtered.length + t(" matching award(s) totaling ", " octroi(s) correspondant(s) totalisant ") + formatCad(sumCad);
      clearNode(awWrap);
      if (!slice.length) {
        awWrap.appendChild(el("p", { class: "section-note" }, t("No verified awards match the active filters.", "Aucun octroi vérifié ne correspond aux filtres actifs.")));
      } else {
        var tblAw = el("table", { class: "kb-table" });
        tblAw.appendChild(el("thead", null, el("tr", null, [
          el("th", { scope: "col" }, t("Recipient", "Bénéficiaire")),
          el("th", { scope: "col" }, "PT"),
          el("th", { scope: "col" }, t("Program & Agency", "Programme et agence")),
          el("th", { scope: "col" }, t("Amount (CAD)", "Montant (CAD)")),
          el("th", { scope: "col" }, t("Date", "Date")),
          el("th", { scope: "col" }, t("Project Summary & Sources", "Résumé et sources"))
        ])));
        var tb = el("tbody");
        slice.forEach(function (a) {
          var srcLinks = el("div", { class: "kb-source-links" });
          (a.sources || []).forEach(function (src) {
            if (safeHttpsUrl(src.url)) {
              srcLinks.appendChild(el("a", { href: src.url, rel: "noopener noreferrer" }, src.label + " \u2197"));
            }
          });
          tb.appendChild(el("tr", null, [
            el("td", null, [el("strong", null, a.recipient), a.city ? el("div", { class: "kb-q-note" }, a.city) : null]),
            el("td", null, a.pt),
            el("td", null, [a.program_name, el("div", { class: "kb-q-note" }, a.agency + t(" \u00b7 Class ", " \u00b7 Classe ") + a.cls)]),
            el("td", { class: "kb-num" }, formatCad(a.amount_cad)),
            el("td", null, a.date),
            el("td", null, [a.project, srcLinks])
          ]));
        });
        tblAw.appendChild(tb);
        awWrap.appendChild(tblAw);
      }

      clearNode(awPager);
      var prev = el("button", { type: "button", class: "btn btn-small btn-secondary", "data-aw-dir": "prev", disabled: state.awardsPage <= 1 }, t("Previous", "Précédent"));
      var next = el("button", { type: "button", class: "btn btn-small btn-secondary", "data-aw-dir": "next", disabled: state.awardsPage >= pages }, t("Next", "Suivant"));
      prev.addEventListener("click", function () { state.awardsPage -= 1; drawAwards("prev"); });
      next.addEventListener("click", function () { state.awardsPage += 1; drawAwards("next"); });
      awPager.appendChild(el("span", null, t("Page " + state.awardsPage + " of " + pages, "Page " + state.awardsPage + " sur " + pages)));
      awPager.appendChild(el("div", { class: "kb-hero-actions" }, [prev, next]));

      if (focusDir === "prev" || focusDir === "next") {
        var focusTarget = focusDir === "prev" ? (!prev.disabled ? prev : next) : (!next.disabled ? next : prev);
        if (focusTarget && !focusTarget.disabled && typeof focusTarget.focus === "function") {
          focusTarget.focus();
        } else if (awHeading && typeof awHeading.focus === "function") {
          awHeading.focus();
        }
      }
    }

    qInput.addEventListener("input", function () { state.awardsQuery = qInput.value || ""; state.awardsPage = 1; drawAwards(); });
    ptSel.addEventListener("change", function () { state.awardsPt = ptSel.value; state.awardsPage = 1; drawAwards(); });
    prSel.addEventListener("change", function () { state.awardsProg = prSel.value; state.awardsPage = 1; drawAwards(); });
    clsSel.addEventListener("change", function () { state.awardsCls = clsSel.value; state.awardsPage = 1; drawAwards(); });
    itChk.addEventListener("change", function () { state.awardsItOnly = itChk.checked; state.awardsPage = 1; drawAwards(); });

    drawAwards();
  }

  function renderLegal(panel, data, labels) {
    clearNode(panel);

    var mSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-lm-h" });
    mSec.appendChild(el("h2", { id: "kb-lm-h" }, labels.legal_matrix_heading));
    var search = el("input", { id: "kb-legal-search", type: "search", placeholder: labels.legal_search_placeholder, value: state.legalQuery });
    mSec.appendChild(el("div", { class: "kb-search-wrap" }, [el("label", { for: "kb-legal-search", class: "visually-hidden" }, t("Filter legal cross-reference", "Filtrer le renvoi juridique")), search]));
    var wrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "kb-lm-h" });
    mSec.appendChild(wrap);
    panel.appendChild(mSec);

    function drawMatrix() {
      clearNode(wrap);
      var q = state.legalQuery.trim().toLowerCase();
      var rows = data.legal_matrix.filter(function (r) {
        if (!q) return true;
        return (r.rule + " " + r.authorities + " " + r.status).toLowerCase().indexOf(q) !== -1;
      });
      var tbl = el("table", { class: "kb-table" });
      tbl.appendChild(el("thead", null, el("tr", null, [
        el("th", { scope: "col" }, labels.legal_col_rule),
        el("th", { scope: "col" }, t("Primary Legal Authorities", "Autorités juridiques principales")),
        el("th", { scope: "col" }, t("Mandate / Standard", "Mandat / Norme"))
      ])));
      var tb = el("tbody");
      rows.forEach(function (r) {
        tb.appendChild(el("tr", null, [
          el("td", null, r.rule),
          el("td", null, el("strong", null, r.authorities)),
          el("td", null, r.status)
        ]));
      });
      tbl.appendChild(tb);
      wrap.appendChild(tbl);
    }
    search.addEventListener("input", function () { state.legalQuery = search.value || ""; drawMatrix(); });
    drawMatrix();

    var dSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-dec-h" });
    dSec.appendChild(el("h2", { id: "kb-dec-h" }, labels.decisions_heading));
    var dGrid = el("div", { class: "kb-triage-grid" });
    data.decisions.forEach(function (d) {
      var kids = [
        el("div", { class: "kb-module-head" }, [
          el("h3", { class: "kb-card-title" }, d.name),
          el("span", { class: "kb-module-auth" }, d.date)
        ]),
        el("p", { class: "kb-card-jurisdiction" }, d.topic),
        el("p", { class: "kb-card-body" }, d.summary)
      ];
      if (d.url && safeHttpsUrl(d.url)) {
        kids.push(el("div", { class: "kb-card-actions" }, el("a", { class: "btn btn-small btn-secondary", href: d.url, rel: "noopener noreferrer" }, [
          t("Official Source \u2197", "Source officielle \u2197"),
          el("span", { class: "visually-hidden" }, " \u2014 " + d.name)
        ])));
      }
      dGrid.appendChild(el("article", { class: "kb-card" }, kids));
    });
    dSec.appendChild(dGrid);
    panel.appendChild(dSec);

    var sSec = el("section", { class: "kb-section-block", "aria-labelledby": "kb-src-h" });
    sSec.appendChild(el("h2", { id: "kb-src-h" }, labels.sources_heading));
    var sGrid = el("div", { class: "kb-grid" });
    data.sources.forEach(function (s) {
      var kids = [
        el("span", { class: "kb-tag" }, s.category),
        el("h3", { class: "kb-card-title" }, s.title),
        el("p", { class: "kb-card-jurisdiction" }, s.authority),
        el("p", { class: "kb-card-body" }, s.note)
      ];
      if (safeHttpsUrl(s.url)) {
        kids.push(el("div", { class: "kb-card-actions" }, el("a", { class: "btn btn-small btn-secondary", href: s.url, rel: "noopener noreferrer" }, [
          t("Open Official Source \u2197", "Ouvrir la source officielle \u2197"),
          el("span", { class: "visually-hidden" }, " \u2014 " + s.title)
        ])));
      }
      sGrid.appendChild(el("article", { class: "kb-card" }, kids));
    });
    sSec.appendChild(sGrid);
    panel.appendChild(sSec);
  }

  function initGuide(data) {
    var main = document.getElementById("main-content");
    var slug = (main && main.getAttribute("data-kb-slug")) || data.slug || "medical-it";
    var kbTitle = (main && main.getAttribute("data-kb-title")) || data.title_en || slug;
    var storageKeys = getStorageKeys(slug);
    state.assessmentKey = storageKeys.assessment;
    state.vendorKey = storageKeys.vendor;
    state.assessmentAnswers = readStorageJson(state.assessmentKey, {});
    state.vendorChecks = readStorageJson(state.vendorKey, {});

    var updated = document.getElementById("kb-updated");
    if (updated && data.updated_at) updated.textContent = String(data.updated_at);
    var bcCurrent = document.getElementById("bc-kb-current");
    if (bcCurrent && kbTitle) bcCurrent.textContent = String(kbTitle);
    var tablist = document.getElementById("kb-tablist");

    var tabs = Array.prototype.slice.call(document.querySelectorAll(".kb-tab"));
    var panels = {
      overview: document.getElementById("panel-overview"),
      assessment: document.getElementById("panel-assessment"),
      vendor: document.getElementById("panel-vendor"),
      breach: document.getElementById("panel-breach"),
      funding: document.getElementById("panel-funding"),
      legal: document.getElementById("panel-legal")
    };

    function drawGuidePanels() {
      applyPageHero(data);
      var labels = resolveLocalizedLabels(data);
      if (tablist && kbTitle) {
        var activeTitle = (state.lang === "fr" ? data.title_fr : data.title_en) || kbTitle;
        tablist.setAttribute("aria-label", t(String(activeTitle) + " sections", "Sections : " + String(activeTitle)));
      }
      tabs.forEach(function (tabEl) {
        var tabKey = "tab_" + tabEl.getAttribute("data-tab");
        if (labels[tabKey]) tabEl.textContent = labels[tabKey];
      });
      renderOverview(panels.overview, data, labels);
      renderAssessment(panels.assessment, data, labels);
      renderVendorAudit(panels.vendor, data, labels);
      renderBreachAndTemplates(panels.breach, data, labels);
      renderFunding(panels.funding, data, labels);
      renderLegal(panels.legal, data, labels);
    }

    drawGuidePanels();
    langListeners.push(drawGuidePanels);

    function activateTab(slug, updateHash) {
      var chosen = VALID_TABS.indexOf(slug) !== -1 ? slug : "overview";
      state.activeTab = chosen;
      tabs.forEach(function (t) {
        var isSel = t.getAttribute("data-tab") === chosen;
        t.setAttribute("aria-selected", isSel ? "true" : "false");
        t.setAttribute("tabindex", isSel ? "0" : "-1");
      });
      VALID_TABS.forEach(function (key) {
        if (panels[key]) panels[key].hidden = key !== chosen;
      });
      if (updateHash) {
        try { window.history.replaceState(null, "", "#tab=" + chosen); } catch (_e) {}
      }
    }

    tabs.forEach(function (tab, idx) {
      tab.addEventListener("click", function () {
        activateTab(tab.getAttribute("data-tab"), true);
      });
      tab.addEventListener("keydown", function (ev) {
        var targetIdx = -1;
        if (ev.key === "ArrowRight") targetIdx = (idx + 1) % tabs.length;
        else if (ev.key === "ArrowLeft") targetIdx = (idx - 1 + tabs.length) % tabs.length;
        else if (ev.key === "Home") targetIdx = 0;
        else if (ev.key === "End") targetIdx = tabs.length - 1;
        if (targetIdx !== -1) {
          ev.preventDefault();
          tabs[targetIdx].focus();
          activateTab(tabs[targetIdx].getAttribute("data-tab"), true);
        }
      });
    });

    activateTab(parseTabHash(window.location.hash), false);
    window.addEventListener("hashchange", function () {
      activateTab(parseTabHash(window.location.hash), false);
    });
  }

  function bindTabBar(validTabs, panels, defaultTab, getExtraParams) {
    var tabs = Array.prototype.slice.call(document.querySelectorAll(".kb-tab"));
    function activate(slug, updateHash) {
      var chosen = validTabs.indexOf(slug) !== -1 ? slug : defaultTab;
      tabs.forEach(function (t) {
        var isSel = t.getAttribute("data-tab") === chosen;
        t.setAttribute("aria-selected", isSel ? "true" : "false");
        t.setAttribute("tabindex", isSel ? "0" : "-1");
      });
      validTabs.forEach(function (key) {
        if (panels[key]) panels[key].hidden = key !== chosen;
      });
      if (updateHash) {
        try {
          var params = new URLSearchParams();
          params.set("tab", chosen);
          if (typeof getExtraParams === "function") {
            var extra = getExtraParams() || {};
            Object.keys(extra).forEach(function (k) {
              var val = extra[k];
              if (val && val !== "all") params.set(k, val);
            });
          }
          window.history.replaceState(null, "", "#" + params.toString());
        } catch (_e) {}
      }
    }
    tabs.forEach(function (tab, idx) {
      tab.addEventListener("click", function () { activate(tab.getAttribute("data-tab"), true); });
      tab.addEventListener("keydown", function (ev) {
        var targetIdx = -1;
        if (ev.key === "ArrowRight") targetIdx = (idx + 1) % tabs.length;
        else if (ev.key === "ArrowLeft") targetIdx = (idx - 1 + tabs.length) % tabs.length;
        else if (ev.key === "Home") targetIdx = 0;
        else if (ev.key === "End") targetIdx = tabs.length - 1;
        if (targetIdx !== -1) {
          ev.preventDefault();
          tabs[targetIdx].focus();
          activate(tabs[targetIdx].getAttribute("data-tab"), true);
        }
      });
    });
    return activate;
  }

  function sectorOptions() {
    return [el("option", { value: "all" }, t("All 10 EyeEh sectors", "Les 10 secteurs EyeEh"))].concat(
      Object.keys(SECTOR_LABELS).map(function (k) { return el("option", { value: k }, sectorLabel(k)); })
    );
  }

  function ptOptions(includeCa) {
    var list = includeCa ? [["CA", t("Federal / Pan-Canadian (CA)", "Fédéral / Pancanadien (CA)")]] : [];
    list = list.concat([
      ["BC", "British Columbia (BC)"], ["AB", "Alberta (AB)"], ["SK", "Saskatchewan (SK)"],
      ["MB", "Manitoba (MB)"], ["ON", "Ontario (ON)"], ["QC", "Qu\u00e9bec (QC)"],
      ["NB", "New Brunswick (NB)"], ["NS", "Nova Scotia (NS)"], ["PE", "Prince Edward Island (PE)"],
      ["NL", "Newfoundland and Labrador (NL)"], ["YT", "Yukon (YT)"],
      ["NT", "Northwest Territories (NT)"], ["NU", "Nunavut (NU)"]
    ]);
    return [el("option", { value: "all" }, t("All jurisdictions", "Toutes les juridictions"))].concat(
      list.map(function (pair) { return el("option", { value: pair[0] }, pair[1]); })
    );
  }

  function initRegistries(data) {
    var updated = document.getElementById("kb-updated");
    if (updated && data.updated_at) updated.textContent = String(data.updated_at);
    var ctx = parseContextHash(window.location.hash, VALID_REG_TABS, "overview");
    var regState = {
      corpPt: ctx.pt, corpAccess: "all", corpQuery: "",
      secSector: ctx.sector, secPt: ctx.pt, secQuery: "",
      opSector: ctx.sector, opPt: ctx.pt, opQuery: "",
      checks: readStorageJson(REG_CHECKLIST_STORAGE_KEY, {})
    };
    if (ctx.sector !== "all" && window.location.hash.indexOf("tab=") === -1) ctx.tab = "sectors";

    var panels = {
      overview: document.getElementById("panel-overview"),
      sectors: document.getElementById("panel-sectors"),
      operators: document.getElementById("panel-operators"),
      checklist: document.getElementById("panel-checklist")
    };

    var regRefreshers = {};
    var regTablist = document.getElementById("kb-tablist");
    var regTabs = Array.prototype.slice.call(document.querySelectorAll(".kb-tab"));
    function drawAllRegistries() {
      applyPageHero(data);
      if (regTablist) {
        regTablist.setAttribute("aria-label", t("Canadian registries directory sections", "Sections du répertoire des registres canadiens"));
      }
      var regTabLabels = {
        overview: t("Corporate Registries (CA + 13)", "Registres corporatifs (CA + 13)"),
        sectors: t("Sector Licensing Registers", "Registres de permis sectoriels"),
        operators: t("Approved Operators Snapshot", "Exploitants approuvés (aperçu)"),
        checklist: t("Verification Checklist", "Liste de vérification")
      };
      regTabs.forEach(function (tabEl) {
        var key = tabEl.getAttribute("data-tab");
        if (key && regTabLabels[key]) tabEl.textContent = regTabLabels[key];
      });
      (function drawCorpPanel() {
        var p = panels.overview;
        clearNode(p);
        var eb = data.executive_brief;
        var execSec = el("section", { class: "kb-section-block", "aria-labelledby": "rg-exec-h" });
        execSec.appendChild(el("h2", { id: "rg-exec-h" }, t("Two-Layer Canadian Entity Verification", "Vérification canadienne en deux volets")));
        execSec.appendChild(el("div", { class: "kb-lead-box" }, eb.lead));
        var kpis = el("div", { class: "kb-kpi-grid" });
        eb.highlights.forEach(function (h) {
          kpis.appendChild(el("article", { class: "kb-stat-card" }, [
            el("p", { class: "kb-stat-value" }, h.stat),
            el("p", { class: "kb-stat-label" }, h.label),
            el("p", { class: "kb-stat-detail" }, h.detail)
          ]));
        });
        execSec.appendChild(kpis);
        execSec.appendChild(el("div", { class: "kb-myth-box" }, eb.verification_warning));
        p.appendChild(execSec);

        var listSec = el("section", { class: "kb-section-block", "aria-labelledby": "rg-corp-h" });
        listSec.appendChild(el("h2", { id: "rg-corp-h" }, t("Federal & Provincial/Territorial Corporate Registries", "Registres corporatifs fédéraux, provinciaux et territoriaux")));
        var controls = el("div", { class: "kb-inline-controls" });
        var qInput = el("input", { id: "rg-corp-q", type: "search", placeholder: t("Search registry, province, NEQ, OCN...", "Rechercher registre, province, NEQ, OCN..."), value: regState.corpQuery });
        var ptSel = el("select", { id: "rg-corp-pt" }, ptOptions(true));
        ptSel.value = regState.corpPt;
        var acSel = el("select", { id: "rg-corp-acc" }, [
          el("option", { value: "all" }, t("All access models", "Tous les modèles d'accès")),
          el("option", { value: "free_online" }, accessLabel("free_online")),
          el("option", { value: "paid_online" }, accessLabel("paid_online")),
          el("option", { value: "registry_agent" }, accessLabel("registry_agent")),
          el("option", { value: "direct_request" }, accessLabel("direct_request"))
        ]);
        acSel.value = regState.corpAccess;
        controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "rg-corp-q" }, t("Search", "Rechercher")), qInput]));
        controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "rg-corp-pt" }, t("Jurisdiction", "Juridiction")), ptSel]));
        controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "rg-corp-acc" }, t("Access Model", "Modèle d'accès")), acSel]));
        listSec.appendChild(controls);

        var meta = el("p", { class: "results-count", "aria-live": "polite" });
        var wrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "rg-corp-h" });
        listSec.appendChild(meta);
        listSec.appendChild(wrap);
        p.appendChild(listSec);

        function renderRows() {
          var rows = filterCorporateRegistries(data.corporate_registries, { pt: regState.corpPt, access: regState.corpAccess, query: regState.corpQuery });
          meta.textContent = rows.length + t(" corporate registry portal(s)", " portail(s) de registre corporatif");
          clearNode(wrap);
          if (!rows.length) { wrap.appendChild(el("p", { class: "section-note" }, t("No corporate registries match the active filters.", "Aucun registre corporatif ne correspond aux filtres actifs."))); return; }
          var tbl = el("table", { class: "kb-table" });
          tbl.appendChild(el("thead", null, el("tr", null, [
            el("th", { scope: "col" }, t("Jurisdiction", "Juridiction")), el("th", { scope: "col" }, t("Official Registry", "Registre officiel")),
            el("th", { scope: "col" }, t("Access", "Accès")), el("th", { scope: "col" }, t("What It Verifies", "Ce qu'il vérifie")), el("th", { scope: "col" }, t("Portal", "Portail"))
          ])));
          var tb = el("tbody");
          rows.forEach(function (r) {
            tb.appendChild(el("tr", null, [
              el("td", null, el("strong", null, r.jurisdiction_name + " (" + r.jurisdiction_code + ")")),
              el("td", null, [el("strong", null, r.registry_name), el("div", { class: "kb-q-note" }, r.authority)]),
              el("td", null, el("span", { class: "kb-badge-level" }, accessLabel(r.access_model))),
              el("td", null, [r.verifies, r.notes ? el("div", { class: "kb-q-note" }, r.notes) : null]),
              el("td", null, safeHttpsUrl(r.url) ? el("a", { href: r.url, rel: "noopener noreferrer" }, [
                t("Open \u2197", "Ouvrir \u2197"),
                el("span", { class: "visually-hidden" }, " \u2014 " + r.registry_name)
              ]) : "\u2014")
            ]));
          });
          tbl.appendChild(tb);
          wrap.appendChild(tbl);
        }
        qInput.addEventListener("input", function () { regState.corpQuery = qInput.value || ""; renderRows(); });
        ptSel.addEventListener("change", function () { regState.corpPt = ptSel.value; renderRows(); });
        acSel.addEventListener("change", function () { regState.corpAccess = acSel.value; renderRows(); });
        regRefreshers.corp = function () { ptSel.value = regState.corpPt; renderRows(); };
        renderRows();
      })();

      (function drawSectorsPanel() {
        var p = panels.sectors;
        clearNode(p);
        var sec = el("section", { class: "kb-section-block", "aria-labelledby": "rg-sec-h" });
        sec.appendChild(el("h2", { id: "rg-sec-h" }, t("Sector-Specific Licensing & Registration Portals (All 10 Sectors)", "Portails sectoriels d'inscription et de permis (10 secteurs)")));
        var controls = el("div", { class: "kb-inline-controls" });
        var qInput = el("input", { id: "rg-sec-q", type: "search", placeholder: t("Search OSFI, RPAA, MDALL, CRTC, Law...", "Rechercher BSIF, LPAD, MDALL, CRTC..."), value: regState.secQuery });
        var secSel = el("select", { id: "rg-sec-sector" }, sectorOptions());
        secSel.value = regState.secSector;
        var ptSel = el("select", { id: "rg-sec-pt" }, ptOptions(true));
        ptSel.value = regState.secPt;
        controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "rg-sec-q" }, t("Search", "Rechercher")), qInput]));
        controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "rg-sec-sector" }, t("Sector", "Secteur")), secSel]));
        controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "rg-sec-pt" }, t("Jurisdiction", "Juridiction")), ptSel]));
        sec.appendChild(controls);

        var meta = el("p", { class: "results-count", "aria-live": "polite" });
        var grid = el("div", { class: "kb-grid" });
        sec.appendChild(meta);
        sec.appendChild(grid);
        p.appendChild(sec);

        function renderCards() {
          var rows = filterSectorRegisters(data.sector_registers, { sector: regState.secSector, pt: regState.secPt, query: regState.secQuery });
          meta.textContent = rows.length + t(" sector licensing register(s)", " registre(s) sectoriel(s)");
          clearNode(grid);
          if (!rows.length) { grid.appendChild(el("p", { class: "section-note" }, t("No sector registers match the active filters.", "Aucun registre sectoriel ne correspond aux filtres actifs."))); return; }
          rows.forEach(function (r) {
            var kids = [
              el("div", { class: "kb-module-head" }, [
                el("span", { class: "kb-tag" }, sectorLabel(r.sector_slug)),
                el("span", { class: "kb-badge-level" }, r.jurisdiction)
              ]),
              el("h3", { class: "kb-card-title" }, r.register_name),
              el("p", { class: "kb-card-jurisdiction" }, r.regulator),
              el("p", { class: "kb-card-body" }, r.scope),
              el("p", { class: "kb-q-note" }, [el("strong", null, t("Verification tip: ", "Conseil de vérification : ")), r.verification_tip])
            ];
            if (safeHttpsUrl(r.url)) {
              kids.push(el("div", { class: "kb-card-actions" }, [
                el("a", { class: "btn btn-small btn-primary", href: r.url, rel: "noopener noreferrer" }, [
                  t("Official Register \u2197", "Registre officiel \u2197"),
                  el("span", { class: "visually-hidden" }, " \u2014 " + r.register_name)
                ]),
                el("a", { class: "btn btn-small btn-secondary", href: "/sectors/" + r.sector_slug + "/" }, t("Sector Status", "État sectoriel"))
              ]));
            }
            grid.appendChild(el("article", { class: "kb-card" }, kids));
          });
        }
        qInput.addEventListener("input", function () { regState.secQuery = qInput.value || ""; renderCards(); });
        secSel.addEventListener("change", function () { regState.secSector = secSel.value; renderCards(); });
        ptSel.addEventListener("change", function () { regState.secPt = ptSel.value; renderCards(); });
        regRefreshers.sec = function () { secSel.value = regState.secSector; ptSel.value = regState.secPt; renderCards(); };
        renderCards();
      })();

      (function drawOperatorsPanel() {
        var p = panels.operators;
        clearNode(p);
        var sec = el("section", { class: "kb-section-block", "aria-labelledby": "rg-op-h" });
        sec.appendChild(el("h2", { id: "rg-op-h" }, t("Curated Snapshot of Regulated & Approved Operators", "Aperçu des opérateurs réglementés et approuvés")));
        sec.appendChild(el("p", { class: "section-note" }, t(
          "Snapshot only \u2014 verify live standing, licence scope, and RPAA/OSFI/OntarioMD/CRTC status directly at each linked official regulator portal.",
          "Aperçu seulement \u2014 vérifiez le statut en direct et la portée du permis sur chaque portail officiel lié."
        )));
        var controls = el("div", { class: "kb-inline-controls" });
        var qInput = el("input", { id: "rg-op-q", type: "search", placeholder: t("Search RBC, Accuro, Scribeberry, Bell, CN...", "Rechercher RBC, Accuro, Scribeberry, Bell, CN..."), value: regState.opQuery });
        var secSel = el("select", { id: "rg-op-sector" }, sectorOptions());
        secSel.value = regState.opSector;
        var ptSel = el("select", { id: "rg-op-pt" }, ptOptions(true));
        ptSel.value = regState.opPt;
        controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "rg-op-q" }, t("Search", "Rechercher")), qInput]));
        controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "rg-op-sector" }, t("Sector", "Secteur")), secSel]));
        controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "rg-op-pt" }, t("Jurisdiction", "Juridiction")), ptSel]));
        sec.appendChild(controls);

        var meta = el("p", { class: "results-count", "aria-live": "polite" });
        var wrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "rg-op-h" });
        sec.appendChild(meta);
        sec.appendChild(wrap);
        p.appendChild(sec);

        function renderOps() {
          var rows = filterApprovedOperators(data.approved_operators, { sector: regState.opSector, pt: regState.opPt, query: regState.opQuery });
          meta.textContent = rows.length + t(" operator snapshot record(s)", " fiche(s) d'opérateur");
          clearNode(wrap);
          if (!rows.length) { wrap.appendChild(el("p", { class: "section-note" }, t("No operator snapshots match the active filters.", "Aucun opérateur ne correspond aux filtres actifs."))); return; }
          var tbl = el("table", { class: "kb-table" });
          tbl.appendChild(el("thead", null, el("tr", null, [
            el("th", { scope: "col" }, t("Entity / Product", "Entité / Produit")), el("th", { scope: "col" }, t("Sector", "Secteur")),
            el("th", { scope: "col" }, t("Program & Regulator", "Programme et régulateur")), el("th", { scope: "col" }, t("Jurisdictions", "Juridictions")), el("th", { scope: "col" }, t("Scope & Verify", "Portée et vérification"))
          ])));
          var tb = el("tbody");
          rows.forEach(function (op) {
            tb.appendChild(el("tr", null, [
              el("td", null, [el("strong", null, op.name), el("div", { class: "kb-q-note" }, op.parent_or_operator)]),
              el("td", null, sectorLabel(op.sector_slug)),
              el("td", null, [el("strong", null, op.approval_program), el("div", { class: "kb-q-note" }, op.regulator + " \u00b7 " + op.entity_type)]),
              el("td", null, (op.jurisdictions || []).join(", ")),
              el("td", null, [op.approval_scope, safeHttpsUrl(op.verification_url) ? el("div", null, el("a", { href: op.verification_url, rel: "noopener noreferrer" }, [
                t("Verify Live \u2197", "Vérifier en direct \u2197"),
                el("span", { class: "visually-hidden" }, " \u2014 " + op.name)
              ])) : null])
            ]));
          });
          tbl.appendChild(tb);
          wrap.appendChild(tbl);
        }
        qInput.addEventListener("input", function () { regState.opQuery = qInput.value || ""; renderOps(); });
        secSel.addEventListener("change", function () { regState.opSector = secSel.value; renderOps(); });
        ptSel.addEventListener("change", function () { regState.opPt = ptSel.value; renderOps(); });
        regRefreshers.op = function () { secSel.value = regState.opSector; ptSel.value = regState.opPt; renderOps(); };
        renderOps();
      })();

      (function drawChecklistPanel() {
        var p = panels.checklist;
        clearNode(p);
        var dd = data.due_diligence_checklist;
        var sec = el("section", { class: "kb-section-block", "aria-labelledby": "rg-chk-h" });
        sec.appendChild(el("h2", { id: "rg-chk-h" }, t("8-Step Vendor & Entity Due-Diligence Checklist", "Liste de vérification diligente des fournisseurs (8 étapes)")));
        sec.appendChild(el("p", { class: "section-note" }, dd.intro));
        var ul = el("div", { class: "kb-q-list" });
        dd.steps.forEach(function (st) {
          var chk = el("input", { type: "checkbox", checked: Boolean(regState.checks[st.id]) });
          chk.addEventListener("change", function () {
            regState.checks[st.id] = chk.checked;
            writeStorageJson(REG_CHECKLIST_STORAGE_KEY, regState.checks);
          });
          ul.appendChild(el("article", { class: "kb-q-card" }, [
            el("label", { class: "kb-check-label" }, [chk, t("Step ", "Étape ") + st.number + ". " + st.title]),
            el("p", { class: "kb-q-note" }, st.detail)
          ]));
        });
        sec.appendChild(ul);
        p.appendChild(sec);
      })();
    }

    drawAllRegistries();
    langListeners.push(drawAllRegistries);

    var activate = bindTabBar(VALID_REG_TABS, panels, "overview", function () {
      var curSec = regState.secSector !== "all" ? regState.secSector : regState.opSector;
      var curPt = regState.secPt !== "all" ? regState.secPt : (regState.corpPt !== "all" ? regState.corpPt : regState.opPt);
      return { sector: curSec, pt: curPt };
    });
    activate(ctx.tab, false);
    window.addEventListener("hashchange", function () {
      var next = parseContextHash(window.location.hash, VALID_REG_TABS, "overview");
      regState.secSector = next.sector;
      regState.opSector = next.sector;
      regState.corpPt = next.pt;
      regState.secPt = next.pt;
      regState.opPt = next.pt;
      if (regRefreshers.corp) regRefreshers.corp();
      if (regRefreshers.sec) regRefreshers.sec();
      if (regRefreshers.op) regRefreshers.op();
      activate(next.tab, false);
    });
  }

  function initFunding(data) {
    var updated = document.getElementById("kb-updated");
    if (updated && data.updated_at) updated.textContent = String(data.updated_at);
    var ctx = parseContextHash(window.location.hash, VALID_FUND_TABS, "programs");
    var fState = {
      level: "all", pt: ctx.pt, sector: ctx.sector, instrument: "all", query: "",
      checks: readStorageJson(FUND_CHECKLIST_STORAGE_KEY, {})
    };
    var panels = {
      programs: document.getElementById("panel-programs"),
      tax: document.getElementById("panel-tax"),
      readiness: document.getElementById("panel-readiness")
    };

    var fundRefresher = null;
    var fundTablist = document.getElementById("kb-tablist");
    var fundTabs = Array.prototype.slice.call(document.querySelectorAll(".kb-tab"));
    function drawAllFunding() {
      applyPageHero(data);
      if (fundTablist) {
        fundTablist.setAttribute("aria-label", t("Public funding explorer sections", "Sections de l'explorateur de financement"));
      }
      var fundTabLabels = {
        programs: t("Programs Explorer (CA + 13)", "Explorateur de programmes (CA + 13)"),
        tax: t("R&D Tax Credits Matrix", "Matrice des crédits d'impôt R-D"),
        readiness: t("Stacking & Readiness", "Cumul et préparation")
      };
      fundTabs.forEach(function (tabEl) {
        var key = tabEl.getAttribute("data-tab");
        if (key && fundTabLabels[key]) tabEl.textContent = fundTabLabels[key];
      });
      (function drawProgramsPanel() {
        var p = panels.programs;
        clearNode(p);
        var eb = data.executive_brief;
        var execSec = el("section", { class: "kb-section-block", "aria-labelledby": "fn-exec-h" });
        execSec.appendChild(el("h2", { id: "fn-exec-h" }, t("Federal & Provincial Funding Landscape", "Paysage du financement fédéral et provincial")));
        execSec.appendChild(el("div", { class: "kb-lead-box" }, eb.lead));
        var kpis = el("div", { class: "kb-kpi-grid" });
        eb.highlights.forEach(function (h) {
          kpis.appendChild(el("article", { class: "kb-stat-card" }, [
            el("p", { class: "kb-stat-value" }, h.stat),
            el("p", { class: "kb-stat-label" }, h.label),
            el("p", { class: "kb-stat-detail" }, h.detail)
          ]));
        });
        execSec.appendChild(kpis);
        execSec.appendChild(el("div", { class: "kb-myth-box" }, eb.stacking_note));
        p.appendChild(execSec);

        var listSec = el("section", { class: "kb-section-block", "aria-labelledby": "fn-prog-h" });
        listSec.appendChild(el("h2", { id: "fn-prog-h" }, t("Searchable Federal & Provincial Programs Directory", "Répertoire des programmes fédéraux et provinciaux")));
        var controls = el("div", { class: "kb-inline-controls" });
        var qInput = el("input", { id: "fn-q", type: "search", placeholder: t("Search SR&ED, IRAP, OCI, Innovate BC...", "Rechercher RS&DE, PARI, OCI, Innovate BC..."), value: fState.query });
        var lvlSel = el("select", { id: "fn-lvl" }, [
          el("option", { value: "all" }, t("Federal & Provincial", "Fédéral et provincial")),
          el("option", { value: "federal" }, t("Federal only", "Fédéral seulement")),
          el("option", { value: "provincial" }, t("Provincial / Territorial only", "Provincial / Territorial seulement"))
        ]);
        lvlSel.value = fState.level;
        var ptSel = el("select", { id: "fn-pt" }, ptOptions(true));
        ptSel.value = fState.pt;
        var secSel = el("select", { id: "fn-sec" }, sectorOptions());
        secSel.value = fState.sector;
        var insSel = el("select", { id: "fn-ins" }, [el("option", { value: "all" }, t("All instruments", "Tous les instruments"))].concat(
          Object.keys(INSTRUMENT_LABELS).map(function (k) { return el("option", { value: k }, instrumentLabel(k)); })
        ));
        insSel.value = fState.instrument;
        controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "fn-q" }, t("Search", "Rechercher")), qInput]));
        controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "fn-lvl" }, t("Level", "Niveau")), lvlSel]));
        controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "fn-pt" }, t("Jurisdiction", "Juridiction")), ptSel]));
        controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "fn-sec" }, t("Sector", "Secteur")), secSel]));
        controls.appendChild(el("div", { class: "kb-control-field" }, [el("label", { for: "fn-ins" }, t("Instrument", "Instrument")), insSel]));
        listSec.appendChild(controls);

        var meta = el("p", { class: "results-count", "aria-live": "polite" });
        var grid = el("div", { class: "kb-grid" });
        listSec.appendChild(meta);
        listSec.appendChild(grid);
        p.appendChild(listSec);

        function renderCards() {
          var rows = filterFundingPrograms(data.programs, {
            level: fState.level, pt: fState.pt, sector: fState.sector, instrument: fState.instrument, query: fState.query
          });
          meta.textContent = rows.length + t(" matching funding program(s)", " programme(s) de financement correspondant(s)");
          clearNode(grid);
          if (!rows.length) { grid.appendChild(el("p", { class: "section-note" }, t("No funding programs match the active filters.", "Aucun programme de financement ne correspond aux filtres actifs."))); return; }
          rows.forEach(function (pr) {
            var badgeCls = pr.level === "federal" ? "kb-badge-level kb-badge-level--federal" : "kb-badge-level kb-badge-level--provincial";
            var kids = [
              el("div", { class: "kb-module-head" }, [
                el("span", { class: badgeCls }, pr.level === "federal" ? t("Federal", "Fédéral") : t("Provincial / Territorial", "Provincial / Territorial")),
                el("span", { class: "kb-tag" }, (pr.jurisdictions || []).join(", "))
              ]),
              el("h3", { class: "kb-card-title" }, pr.name),
              el("p", { class: "kb-card-jurisdiction" }, pr.agency + " \u00b7 " + pr.instrument_label),
              el("p", { class: "kb-card-body" }, pr.summary),
              el("p", { class: "kb-q-note" }, [el("strong", null, t("Range: ", "Fourchette : ")), pr.funding_range]),
              el("p", { class: "kb-q-note" }, [el("strong", null, t("Eligibility: ", "Admissibilité : ")), pr.eligibility]),
              el("p", { class: "kb-q-note" }, [el("strong", null, t("Intake: ", "Période : ")), pr.intake_cadence]),
              el("p", { class: "kb-q-note" }, [el("strong", null, t("Stacking / Tax: ", "Cumul / Impôt : ")), pr.stacking_note])
            ];
            if (safeHttpsUrl(pr.url)) {
              kids.push(el("div", { class: "kb-card-actions" }, el("a", { class: "btn btn-small btn-primary", href: pr.url, rel: "noopener noreferrer" }, [
                t("Official Portal \u2197", "Portail officiel \u2197"),
                el("span", { class: "visually-hidden" }, " \u2014 " + pr.name)
              ])));
            }
            grid.appendChild(el("article", { class: "kb-card" }, kids));
          });
        }
        qInput.addEventListener("input", function () { fState.query = qInput.value || ""; renderCards(); });
        lvlSel.addEventListener("change", function () { fState.level = lvlSel.value; renderCards(); });
        ptSel.addEventListener("change", function () { fState.pt = ptSel.value; renderCards(); });
        secSel.addEventListener("change", function () { fState.sector = secSel.value; renderCards(); });
        insSel.addEventListener("change", function () { fState.instrument = insSel.value; renderCards(); });
        fundRefresher = function () { ptSel.value = fState.pt; secSel.value = fState.sector; renderCards(); };
        renderCards();
      })();

      (function drawTaxPanel() {
        var p = panels.tax;
        clearNode(p);
        var sec = el("section", { class: "kb-section-block", "aria-labelledby": "fn-tax-h" });
        sec.appendChild(el("h2", { id: "fn-tax-h" }, t("Federal & Provincial R&D Tax Credit Matrix (14 Jurisdictions)", "Matrice des crédits d'impôt R-D fédéraux et provinciaux (14 juridictions)")));
        sec.appendChild(el("p", { class: "section-note" }, t("Confirm current rates, threshold rules, and CCPC refundability with your CPA or tax counsel before filing.", "Confirmez les taux en vigueur, seuils et modalités de remboursement SPCC avec votre CPA ou conseiller fiscal.")));
        var wrap = el("div", { class: "kb-table-wrap", tabindex: "0", role: "region", "aria-labelledby": "fn-tax-h" });
        var tbl = el("table", { class: "kb-table" });
        tbl.appendChild(el("thead", null, el("tr", null, [
          el("th", { scope: "col" }, t("Jurisdiction", "Juridiction")), el("th", { scope: "col" }, t("Program", "Programme")),
          el("th", { scope: "col" }, t("Headline Rate", "Taux affiché")), el("th", { scope: "col" }, t("Refundability", "Remboursabilité")), el("th", { scope: "col" }, t("Official Link", "Lien officiel"))
        ])));
        var tb = el("tbody");
        (data.tax_credits_comparison || []).forEach(function (taxRow) {
          tb.appendChild(el("tr", null, [
            el("td", null, el("strong", null, taxRow.jurisdiction + " (" + taxRow.code + ")")),
            el("td", null, taxRow.program), el("td", null, taxRow.rate), el("td", null, taxRow.refundable),
            el("td", null, safeHttpsUrl(taxRow.url) ? el("a", { href: taxRow.url, rel: "noopener noreferrer" }, [
              t("Guide \u2197", "Guide \u2197"),
              el("span", { class: "visually-hidden" }, " \u2014 " + taxRow.jurisdiction + " " + taxRow.program)
            ]) : "\u2014")
          ]));
        });
        tbl.appendChild(tb);
        wrap.appendChild(tbl);
        sec.appendChild(wrap);
        p.appendChild(sec);
      })();

      (function drawReadinessPanel() {
        var p = panels.readiness;
        clearNode(p);
        var rc = data.readiness_checklist;
        var sec = el("section", { class: "kb-section-block", "aria-labelledby": "fn-rd-h" });
        sec.appendChild(el("h2", { id: "fn-rd-h" }, t("8-Point Public Funding Readiness Checklist", "Liste de préparation au financement public (8 points)")));
        sec.appendChild(el("p", { class: "section-note" }, rc.intro));
        var ul = el("div", { class: "kb-q-list" });
        rc.items.forEach(function (it) {
          var chk = el("input", { type: "checkbox", checked: Boolean(fState.checks[it.id]) });
          chk.addEventListener("change", function () {
            fState.checks[it.id] = chk.checked;
            writeStorageJson(FUND_CHECKLIST_STORAGE_KEY, fState.checks);
          });
          ul.appendChild(el("article", { class: "kb-q-card" }, [
            el("label", { class: "kb-check-label" }, [chk, it.number + ". " + it.title]),
            el("p", { class: "kb-q-note" }, it.detail)
          ]));
        });
        sec.appendChild(ul);
        p.appendChild(sec);
      })();
    }

    drawAllFunding();
    langListeners.push(drawAllFunding);

    var activate = bindTabBar(VALID_FUND_TABS, panels, "programs", function () {
      return { sector: fState.sector, pt: fState.pt };
    });
    activate(ctx.tab, false);
    window.addEventListener("hashchange", function () {
      var next = parseContextHash(window.location.hash, VALID_FUND_TABS, "programs");
      fState.sector = next.sector;
      fState.pt = next.pt;
      if (fundRefresher) fundRefresher();
      activate(next.tab, false);
    });
  }

  function createTimeoutSignal(ms) {
    return typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
      ? AbortSignal.timeout(ms)
      : undefined;
  }

  function boot() {
    initChrome();
    var main = document.getElementById("main-content");
    if (!main) return;
    var mode = main.getAttribute("data-kb-mode");
    var dataUrl = (mode === "guide" || mode === "registries" || mode === "funding")
      ? (main.getAttribute("data-kb-data") || "/assets/data/kb-medical-it.json")
      : "/assets/data/knowledgebase.json";

    if (!dataUrl.startsWith("/") || dataUrl.startsWith("//") || dataUrl.indexOf("..") !== -1) {
      return;
    }

    var fetchOpts = { credentials: "omit" };
    var timeoutSig = createTimeoutSignal(10000);
    if (timeoutSig) {
      fetchOpts.signal = timeoutSig;
    }
    fetch(dataUrl, fetchOpts)
      .then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status);
        return res.json();
      })
      .then(function (payload) {
        if (mode === "hub") renderHub(payload);
        else if (mode === "guide") initGuide(payload);
        else if (mode === "registries") initRegistries(payload);
        else if (mode === "funding") initFunding(payload);
      })
      .catch(function () {
        var errBox = document.getElementById("kb-error");
        if (errBox) errBox.hidden = false;
      });
  }

  globalThis.__EYEEH_KB_APP__ = {
    applyLang: applyLang,
    initGuide: initGuide,
    initRegistries: initRegistries,
    initFunding: initFunding,
    boot: boot
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
