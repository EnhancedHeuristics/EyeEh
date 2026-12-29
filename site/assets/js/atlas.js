(function () {
  "use strict";

  var THEME_STORAGE_KEY = "eyeeh-theme";
  var LANG_STORAGE_KEY = "eyeeh-lang";
  var SHORTCUTS_STORAGE_KEY = "eyeeh.shortcuts.disabled";
  var ATLAS_DATA_URL = "/assets/data/atlas.json?v=2";
  var ATLAS_DATA_URL_RE = /^\/assets\/data\/atlas\.json(?:\?v=[a-z0-9_-]{1,16})?$/i;
  var SATELLITES_TLE_URL = "/assets/data/satellites-tle.json?v=1";
  var SATELLITES_TLE_URL_RE = /^\/assets\/data\/satellites-tle\.json(?:\?v=[a-z0-9_-]{1,16})?$/i;
  var SAFE_TLE_BUNDLE_RE = /^\/assets\/data\/tle\/[a-z0-9-]+\.tle$/;
  var TLE_PAGE_SIZE = 50;

  function resolveAtlasDataUrl(candidate) {
    var raw = typeof candidate === "string" ? candidate.trim() : "";
    if (!raw && typeof document !== "undefined" && document.getElementById) {
      var main = document.getElementById("main-content");
      if (main && main.getAttribute) {
        raw = String(main.getAttribute("data-atlas-data") || "").trim();
      }
    }
    return ATLAS_DATA_URL_RE.test(raw) ? raw : ATLAS_DATA_URL;
  }

  function resolveSatellitesTleUrl(candidate) {
    var raw = typeof candidate === "string" ? candidate.trim() : "";
    if (!raw && typeof document !== "undefined" && document.getElementById) {
      var main = document.getElementById("main-content");
      if (main && main.getAttribute) {
        raw = String(main.getAttribute("data-satellites-tle") || "").trim();
      }
    }
    return SATELLITES_TLE_URL_RE.test(raw) ? raw : SATELLITES_TLE_URL;
  }
  var VALID_TABS = ["facilities", "networks", "satellites", "energy_grid", "corridors", "resources"];
  var VALID_PTS = ["YT", "NT", "NU", "BC", "AB", "SK", "MB", "ON", "QC", "NL", "NB", "PE", "NS"];

  var PT_NAMES = {
    BC: ["British Columbia", "Colombie-Britannique"],
    AB: ["Alberta", "Alberta"],
    SK: ["Saskatchewan", "Saskatchewan"],
    MB: ["Manitoba", "Manitoba"],
    ON: ["Ontario", "Ontario"],
    QC: ["Québec", "Québec"],
    NB: ["New Brunswick", "Nouveau-Brunswick"],
    NS: ["Nova Scotia", "Nouvelle-Écosse"],
    PE: ["PEI", "Î.-P.-É."],
    NL: ["Newfoundland & Lab.", "T.-N.-L."],
    YT: ["Yukon", "Yukon"],
    NT: ["NWT", "T.N.-O."],
    NU: ["Nunavut", "Nunavut"]
  };

  var FAC_CATEGORY_LABELS = {
    carrier_hotel: ["Carrier Hotel", "Hôtel de télécoms"],
    colocation: ["Colocation", "Colocation"],
    wholesale_hyperscale: ["Wholesale / Hyperscale", "Gros / Hyperscale"],
    ai_hpc: ["AI / HPC Campus", "Campus IA / CHP"],
    cloud_region: ["Public Cloud Region", "Région infonuagique"],
    enterprise_carrier: ["Carrier / Enterprise", "Opérateur / Entreprise"]
  };

  var NET_CATEGORY_LABELS = {
    submarine_cable: ["Submarine Cable", "Câble sous-marin"],
    terrestrial_backbone: ["Terrestrial / Arctic Fibre", "Fibre terrestre / arctique"],
    research_education: ["NREN Optical Network", "Réseau RNRE optique"],
    satellite_gateway: ["Satellite Gateway", "Passerelle satellite"],
    carrier_hotel_ixp: ["Carrier Hotel / IXP", "Hôtel de télécoms / IXP"]
  };

  var RES_CATEGORY_LABELS = {
    subsea_fibre_maps: ["Subsea & Fibre Maps", "Cartes sous-marines et fibre"],
    peering_routing_telemetry: ["Peering & BGP Telemetry", "Appairage et télémétrie BGP"],
    datacentre_directories: ["Data Centre Directories & Operators", "Répertoires et opérateurs"],
    grid_satellite_policy: ["Power Grids, Satellite & Policy", "Réseaux électriques, satellite et politiques"]
  };

  var SAT_OWNERSHIP_LABELS = {
    canadian_sovereign: ["Canadian Sovereign", "Souverain canadien"],
    foreign_ised_approved: ["Foreign (ISED / CA Use)", "Étranger (ISDE / Usage CA)"],
    shared_public_utility: ["Shared Public Utility", "Service public partagé"]
  };

  var SAT_MISSION_LABELS = {
    broadband_backhaul: ["Broadband & Backhaul", "Large bande et liaison"],
    broadcast_dth: ["Broadcast / DTH TV", "Diffusion / SRD"],
    mobile_iot_d2d: ["Mobile, IoT & D2D", "Mobile, IdO et D2D"],
    earth_observation: ["Earth Observation / SAR", "Observation / SAR"],
    pnt_weather_ssa: ["PNT, Weather & SSA", "PNT, météo et SSA"]
  };

  var SAT_ISED_LABELS = {
    canadian_licensed: ["Canadian-Licensed", "Licence canadienne"],
    ised_approved_foreign: ["ISED-Approved Foreign", "Étranger approuvé ISDE"],
    regulatory_pipeline: ["Regulatory Pipeline", "En cours d'autorisation"],
    open_global_signal: ["Open Global Signal", "Signal mondial ouvert"]
  };

  var STATUS_LABELS = {
    operating: ["Operating", "En exploitation"],
    expanding: ["Expanding", "En expansion"],
    available_lease: ["Available for Lease", "Disponible à louer"],
    development: ["Development / Planned", "Développement / Prévu"],
    planned: ["Planned", "Prévu"]
  };

  var ALLOWED_TAGS = {
    a: true, article: true, button: true, code: true, dd: true, div: true, dl: true,
    dt: true, caption: true, h2: true, h3: true, input: true, kbd: true, label: true,
    li: true, nav: true, option: true, p: true, pre: true, section: true, select: true, span: true,
    strong: true, table: true, tbody: true, td: true, th: true, thead: true, tr: true,
    ul: true
  };
  var FORBIDDEN_ATTR_RE = /^(on|style$|srcdoc$|formaction$)/i;
  var CSV_FORMULA_RE = /^[=+\-@\t\r]/;

  var I18N = {
    skip_to_main: ["Skip to main content", "Aller au contenu principal"],
    tagline: ["Canadian Infrastructure Atlas", "Atlas de l'infrastructure canadienne"],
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
    bc_nav: ["Breadcrumb", "Fil d'Ariane"],
    page_heading: ["Canadian Physical Digital Infrastructure Atlas", "Atlas canadien de l'infrastructure numérique physique"],
    btn_live_network: ["Live BGP & DNS Health", "Santé BGP et DNS en direct"],
    btn_telecom_kb: ["Telecom & MSP Guide", "Guide télécoms et FGS"],
    page_tagline: [
      "Structured inventory of Canadian data centres, carrier hotels, hyperscale campuses, submarine cables, terrestrial and Arctic fibre backbones, NREN optical networks, Canadian and ISED-approved satellites, satellite ground stations, provincial power grids, and open mapping sources.",
      "Inventaire structuré des centres de données, hôtels de télécoms, campus hyperscale, câbles sous-marins, dorsales optiques terrestres et arctiques, réseaux RNRE, satellites canadiens et approuvés par ISDE, stations satellites, réseaux électriques provinciaux et sources cartographiques ouvertes au Canada."
    ],
    atlas_disclaimer: [
      "Informational reference only. Capacities reflect disclosed operator specs, archived public sites, and official mapping portals; critical IT/UPS load is distinguished from raw utility feeds wherever disclosed. Verify live availability directly with operators and utilities.",
      "Référence informative uniquement. Les capacités reflètent les fiches publiques des opérateurs et portails officiels; la charge critique TI/onduleur est distinguée de l'alimentation brute lorsqu'indiquée. Vérifiez directement auprès des opérateurs."
    ],
    kpi_aria: ["Atlas summary", "Résumé de l'atlas"],
    kpi_facilities: ["Facilities & Cloud Regions", "Installations et régions nuage"],
    kpi_facilities_note: ["Carrier hotels, colocation, AI/HPC campuses & public cloud regions across Canada", "Hôtels de télécoms, colocation, campus IA/CHP et régions infonuagiques"],
    kpi_networks: ["Physical Networks & Cables", "Réseaux physiques et câbles"],
    kpi_networks_note: ["Subsea trunks, long-haul/Arctic fibre, NREN optical rings, satellite gateways & IXPs", "Câbles sous-marins, fibre longue distance/arctique, RNRE, satellite et IXP"],
    kpi_satellites: ["Satellites & Constellations", "Satellites et constellations"],
    kpi_satellites_note: ["Canadian sovereign, ISED-approved foreign & PNT/weather systems", "Souverains canadiens, étrangers approuvés ISDE et systèmes PNT/météo"],
    kpi_grids: ["Jurisdictions & Power Grids", "Provinces et réseaux électriques"],
    kpi_grids_note: ["All 13 provinces & territories with clean-energy share, cooling & 2026 policy context", "Les 13 provinces et territoires avec part propre, refroidissement et contexte 2026"],
    kpi_resources: ["External Data Sources", "Sources externes"],
    kpi_resources_note: ["Open cable maps, PeeringDB, ISED/CRTC GIS portals, grid dashboards & operators", "Cartes ouvertes, PeeringDB, portails SIG ISDE/CRTC, tableaux électriques et opérateurs"],
    cartogram_heading: ["Filter by Province or Territory", "Filtrer par province ou territoire"],
    pt_all_selected: ["All Canada selected", "Tout le Canada sélectionné"],
    btn_all_canada: ["All Canada", "Tout le Canada"],
    cartogram_aria: ["Canadian provinces and territories filter", "Filtre des provinces et territoires canadiens"],
    tabs_aria: ["Atlas sections", "Sections de l'atlas"],
    tab_facilities: ["Facilities Directory", "Répertoire des installations"],
    tab_networks: ["Physical Networks", "Réseaux physiques"],
    tab_satellites: ["Satellites", "Satellites"],
    tab_energy_grid: ["Power Grids & Policy", "Réseaux électriques et politiques"],
    tab_corridors: ["Regional Corridors", "Corridors régionaux"],
    tab_resources: ["External Resources", "Ressources externes"],
    err_load: [
      "Unable to load the static infrastructure atlas dataset right now. Try refreshing or inspect atlas.json directly below.",
      "Impossible de charger le jeu de données statique de l'atlas pour le moment. Réessayez ou consultez atlas.json ci-dessous."
    ],
    dialog_default_title: ["Infrastructure Details", "Détails de l'infrastructure"],
    btn_close: ["Close", "Fermer"],
    footer_updated: ["Atlas snapshot:", "Instantané de l'atlas :"],
    footer_privacy_label: ["Privacy:", "Confidentialité :"],
    footer_privacy: [
      "This dashboard uses cookieless Cloudflare Web Analytics. Static atlas data runs with zero Worker invocations; external mapping portals are linked directly and attributed.",
      "Ce tableau utilise Cloudflare Web Analytics sans témoins. L'atlas statique n'invoque aucun Worker; les portails externes sont liés directement."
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

  function csvCell(raw) {
    var s = String(raw === null || raw === undefined ? "" : raw);
    if (CSV_FORMULA_RE.test(s)) s = "'" + s;
    return '"' + s.replace(/"/g, '""') + '"';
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
          var sv = String(v).trim();
          if (/[\u0000-\u001f\u007f\\]/.test(sv)) throw new Error("Unsafe href: " + sv);
          if (sv.startsWith("#") || (sv.startsWith("/") && !sv.startsWith("//"))) {
            node.setAttribute("href", sv);
            return;
          }
          var checked = safeHttpsUrl(sv);
          if (!checked) throw new Error("Unsafe href: " + sv);
          node.setAttribute("href", checked);
          return;
        }
        if (k === "hidden" || k === "disabled" || k === "checked" || k === "selected") {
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

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function parseHash(hashStr) {
    var raw = String(hashStr || "").replace(/^#/, "");
    var params = new URLSearchParams(raw.indexOf("=") !== -1 ? raw : ("tab=" + raw));
    var tab = String(params.get("tab") || "facilities").toLowerCase();
    var pt = String(params.get("pt") || "ALL").toUpperCase();
    var view = String(params.get("view") || "table").toLowerCase();
    var orbit = String(params.get("orbit") || "all").toUpperCase();
    var mode = String(params.get("mode") || "spacecraft").toLowerCase();
    return {
      tab: VALID_TABS.indexOf(tab) !== -1 ? tab : "facilities",
      pt: VALID_PTS.indexOf(pt) !== -1 ? pt : "ALL",
      cat: String(params.get("cat") || "all").toLowerCase(),
      status: String(params.get("status") || "all").toLowerCase(),
      caOnly: params.get("ca") === "1",
      own: String(params.get("own") || "all").toLowerCase(),
      orbit: (orbit === "LEO" || orbit === "MEO" || orbit === "GEO" || orbit === "HEO") ? orbit : "all",
      arctic: params.get("arctic") === "1",
      mode: mode === "programs" ? "programs" : "spacecraft",
      prog: String(params.get("prog") || "all").toLowerCase().slice(0, 80),
      nosl: params.get("nosl") === "1",
      view: view === "cards" ? "cards" : "table",
      q: String(params.get("q") || "").slice(0, 120)
    };
  }

  function buildHash(st) {
    var params = new URLSearchParams();
    var tab = VALID_TABS.indexOf(st.tab) !== -1 ? st.tab : "facilities";
    params.set("tab", tab);
    if (st.pt && VALID_PTS.indexOf(st.pt) !== -1) params.set("pt", st.pt);
    if (st.cat && st.cat !== "all") params.set("cat", st.cat);
    if (st.status && st.status !== "all") params.set("status", st.status);
    if (st.caOnly) params.set("ca", "1");
    if (st.own && st.own !== "all") params.set("own", st.own);
    if (st.orbit && (st.orbit === "LEO" || st.orbit === "MEO" || st.orbit === "GEO" || st.orbit === "HEO")) params.set("orbit", st.orbit);
    if (st.arctic) params.set("arctic", "1");
    if (st.mode === "programs") params.set("mode", "programs");
    if (st.prog && st.prog !== "all") params.set("prog", String(st.prog).slice(0, 80));
    if (st.nosl) params.set("nosl", "1");
    if (st.view === "cards") params.set("view", "cards");
    if (st.q && String(st.q).trim()) params.set("q", String(st.q).trim().slice(0, 120));
    return "#" + params.toString();
  }

  function filterFacilities(list, opts) {
    var arr = Array.isArray(list) ? list : [];
    var o = opts || {};
    var pt = o.pt || "ALL";
    var cat = o.cat || "all";
    var status = o.status || "all";
    var caOnly = Boolean(o.caOnly);
    var q = String(o.q || "").trim().toLowerCase();
    return arr.filter(function (f) {
      if (pt !== "ALL" && f.province !== pt) return false;
      if (cat !== "all" && f.category !== cat) return false;
      if (status !== "all" && f.status !== status) return false;
      if (caOnly && !f.canadian_owned) return false;
      if (!q) return true;
      var hay = [
        f.operator, f.name, f.city, f.metro, f.address, f.province, f.power_note,
        f.cooling_energy, f.highlights_en, f.highlights_fr,
        (f.ixps || []).join(" "), (f.certifications || []).join(" ")
      ].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  function filterNetworks(list, opts) {
    var arr = Array.isArray(list) ? list : [];
    var o = opts || {};
    var pt = o.pt || "ALL";
    var cat = o.cat || "all";
    var status = o.status || "all";
    var q = String(o.q || "").trim().toLowerCase();
    return arr.filter(function (n) {
      if (pt !== "ALL" && (!Array.isArray(n.provinces) || n.provinces.indexOf(pt) === -1)) return false;
      if (cat !== "all" && n.category !== cat) return false;
      if (status !== "all" && n.status !== status) return false;
      if (!q) return true;
      var hay = [
        n.name, n.operator, n.category, n.capacity_or_scale,
        n.route_or_endpoints_en, n.route_or_endpoints_fr,
        n.resilience_role_en, n.resilience_role_fr,
        (n.provinces || []).join(" "),
        (n.asns || []).map(function (a) { return "AS" + a; }).join(" ")
      ].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  function filterResources(list, opts) {
    var arr = Array.isArray(list) ? list : [];
    var o = opts || {};
    var cat = o.cat || "all";
    var q = String(o.q || "").trim().toLowerCase();
    return arr.filter(function (r) {
      if (cat !== "all" && r.category !== cat) return false;
      if (!q) return true;
      var hay = [r.name, r.organization, r.description_en, r.description_fr, r.data_format].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  function filterSatellites(list, opts) {
    var arr = Array.isArray(list) ? list : [];
    var o = opts || {};
    var pt = o.pt || "ALL";
    var own = o.ownership || "all";
    var orbit = o.orbit || "all";
    var mission = o.mission || "all";
    var arcticOnly = Boolean(o.arcticOnly);
    var q = String(o.q || "").trim().toLowerCase();
    return arr.filter(function (s) {
      if (pt !== "ALL" && (!Array.isArray(s.coverage_regions) || s.coverage_regions.indexOf(pt) === -1)) return false;
      if (own !== "all" && s.ownership !== own) return false;
      if (orbit !== "all" && s.orbit !== orbit) return false;
      if (mission !== "all" && s.mission_category !== mission) return false;
      if (arcticOnly && !s.arctic_capable) return false;
      if (!q) return true;
      var hay = [
        s.name, s.operator, s.orbit, s.orbit_detail, s.mission_category, s.ised_status,
        s.business_use_en, s.business_use_fr,
        (s.frequency_bands || []).join(" "),
        (s.canadian_sectors || []).join(" "),
        (s.canadian_partners || []).join(" ")
      ].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  function expandSpacecraftRow(row) {
    if (!Array.isArray(row) || row.length < 14) return null;
    return {
      norad_id: Number(row[0]),
      intl_des: String(row[1] || ""),
      name: String(row[2] || ""),
      program_id: String(row[3] || ""),
      owner: String(row[4] || ""),
      ownership: String(row[5] || ""),
      orbit: String(row[6] || ""),
      epoch: String(row[7] || ""),
      inc_deg: Number(row[8]),
      period_min: Number(row[9]),
      apogee_km: Number(row[10]),
      perigee_km: Number(row[11]),
      tle1: String(row[12] || ""),
      tle2: String(row[13] || "")
    };
  }

  function filterSpacecraft(list, opts) {
    var arr = Array.isArray(list) ? list : [];
    var o = opts || {};
    var program = o.program || "all";
    var own = o.ownership || "all";
    var orbit = o.orbit || "all";
    var hideStarlink = Boolean(o.hideStarlink);
    var q = String(o.q || "").trim().toLowerCase();
    var programLabels = o.programLabels || {};
    return arr.filter(function (s) {
      if (!s) return false;
      if (hideStarlink && s.program_id === "sat-starlink") return false;
      if (program !== "all" && s.program_id !== program) return false;
      if (own !== "all" && s.ownership !== own) return false;
      if (orbit !== "all" && s.orbit !== orbit) return false;
      if (!q) return true;
      var progName = programLabels[s.program_id] || "";
      var hay = [s.name, String(s.norad_id), s.intl_des, s.program_id, progName, s.owner, s.orbit].join(" ").toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  function formatTleBlock(sat) {
    if (!sat) return "";
    return String(sat.name || "") + "\n" + String(sat.tle1 || "") + "\n" + String(sat.tle2 || "") + "\n";
  }

  function summarizeByProvince(facilities, networks, satellites) {
    var map = {};
    VALID_PTS.forEach(function (pt) {
      map[pt] = { facilities: 0, networks: 0, satellites: 0 };
    });
    (Array.isArray(facilities) ? facilities : []).forEach(function (f) {
      if (map[f.province]) map[f.province].facilities += 1;
    });
    (Array.isArray(networks) ? networks : []).forEach(function (n) {
      (Array.isArray(n.provinces) ? n.provinces : []).forEach(function (pt) {
        if (map[pt]) map[pt].networks += 1;
      });
    });
    (Array.isArray(satellites) ? satellites : []).forEach(function (s) {
      (Array.isArray(s.coverage_regions) ? s.coverage_regions : []).forEach(function (pt) {
        if (map[pt]) map[pt].satellites += 1;
      });
    });
    return map;
  }

  function createTimeoutSignal(ms) {
    return typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
      ? AbortSignal.timeout(ms)
      : undefined;
  }

  function makeFetchOptions(timeoutMs) {
    var opts = { credentials: "omit" };
    var signal = createTimeoutSignal(timeoutMs);
    if (signal) opts.signal = signal;
    return opts;
  }

  globalThis.__EYEEH_ATLAS_PURE__ = {
    safeHttpsUrl: safeHttpsUrl,
    createTimeoutSignal: createTimeoutSignal,
    makeFetchOptions: makeFetchOptions,
    resolveAtlasDataUrl: resolveAtlasDataUrl,
    resolveSatellitesTleUrl: resolveSatellitesTleUrl,
    expandSpacecraftRow: expandSpacecraftRow,
    filterSpacecraft: filterSpacecraft,
    formatTleBlock: formatTleBlock,
    csvCell: csvCell,
    el: el,
    parseHash: parseHash,
    buildHash: buildHash,
    filterFacilities: filterFacilities,
    filterNetworks: filterNetworks,
    filterSatellites: filterSatellites,
    filterResources: filterResources,
    summarizeByProvince: summarizeByProvince,
    I18N: I18N
  };

  if (typeof window === "undefined" || typeof document === "undefined" || !document.getElementById) {
    return;
  }

  var state = {
    lang: "en",
    theme: "system",
    tab: "facilities",
    pt: "ALL",
    facCat: "all",
    facStatus: "all",
    facCaOnly: false,
    facView: "table",
    facQuery: "",
    netCat: "all",
    netStatus: "all",
    netQuery: "",
    satOwn: "all",
    satOrbit: "all",
    satMission: "all",
    satArctic: false,
    satView: "table",
    satQuery: "",
    satMode: "spacecraft",
    tleData: null,
    tleRows: [],
    tleLoading: false,
    tleError: false,
    tleProgram: "all",
    tleHideStarlink: false,
    tlePage: 1,
    resCat: "all",
    resQuery: "",
    data: null
  };

  function isFr() {
    return state.lang === "fr";
  }

  function t(en, fr) {
    return isFr() ? fr : en;
  }

  function labelPair(map, key) {
    var entry = map[key];
    if (!entry) return key || "";
    return isFr() ? entry[1] : entry[0];
  }

  function announce(msg) {
    var live = document.getElementById("announcer");
    if (live) {
      live.textContent = "";
      setTimeout(function () { live.textContent = msg; }, 20);
    }
  }

  function extLink(url, label, className, srContext) {
    var attrs = { href: url, target: "_blank", rel: "noopener noreferrer" };
    if (className) attrs.class = className;
    var hint = (srContext ? " — " + srContext : "") + t(" (opens in new tab)", " (s'ouvre dans un nouvel onglet)");
    return el("a", attrs, [
      label,
      el("span", { class: "visually-hidden" }, hint)
    ]);
  }

  function showDetailDialog(dialog) {
    var closeBtn = document.getElementById("atlas-dialog-close");
    if (closeBtn && typeof closeBtn.setAttribute === "function") {
      closeBtn.setAttribute("autofocus", "");
    }
    if (typeof dialog.showModal === "function") {
      if (!dialog.open) {
        dialog.showModal();
      }
    } else {
      dialog.setAttribute("open", "");
    }
    if (closeBtn && typeof closeBtn.focus === "function") {
      closeBtn.focus();
    }
  }

  function closeDetailDialog(dialog) {
    if (!dialog) return;
    if (typeof dialog.close === "function") {
      if (dialog.open) {
        dialog.close();
      }
    } else if (typeof dialog.removeAttribute === "function") {
      dialog.removeAttribute("open");
    }
  }

  function isShortcutsDisabled() {
    try { return localStorage.getItem(SHORTCUTS_STORAGE_KEY) === "1"; } catch (_e) { return false; }
  }

  function setShortcutsDisabled(disabled) {
    try { localStorage.setItem(SHORTCUTS_STORAGE_KEY, disabled ? "1" : "0"); } catch (_e) {}
  }

  function updateShortcutsToggleBtn() {
    var btn = document.getElementById("shortcuts-toggle-btn");
    if (!btn) return;
    var off = isShortcutsDisabled();
    btn.setAttribute("aria-pressed", off ? "false" : "true");
    btn.textContent = off
      ? t("Keyboard shortcuts: Off", "Raccourcis clavier : désactivés")
      : t("Keyboard shortcuts: On", "Raccourcis clavier : activés");
  }

  function mountShortcutsToggle() {
    if (document.getElementById("shortcuts-toggle-btn")) {
      updateShortcutsToggleBtn();
      return;
    }
    var host = (document.querySelector && (document.querySelector(".footer-meta") || document.querySelector(".footer-disclosures"))) || null;
    if (!host) return;
    var btn = el("button", {
      type: "button",
      id: "shortcuts-toggle-btn",
      class: "btn btn-small btn-secondary",
      "aria-pressed": isShortcutsDisabled() ? "false" : "true"
    }, "");
    btn.addEventListener("click", function () {
      var nextDisabled = !isShortcutsDisabled();
      setShortcutsDisabled(nextDisabled);
      updateShortcutsToggleBtn();
      announce(nextDisabled
        ? t("Single-key keyboard shortcuts disabled.", "Raccourcis clavier à touche unique désactivés.")
        : t("Single-key keyboard shortcuts enabled.", "Raccourcis clavier à touche unique activés."));
    });
    host.appendChild(el("p", { class: "footer-note" }, btn));
    updateShortcutsToggleBtn();
  }

  function downloadFile(filename, content, mime) {
    var blob = new Blob([content], { type: mime });
    var url = URL.createObjectURL(blob);
    if (typeof url !== "string" || !url.startsWith("blob:")) {
      if (typeof URL.revokeObjectURL === "function") URL.revokeObjectURL(url);
      throw new Error("Refused non-blob download URL");
    }
    var a = el("a", { download: filename });
    a.href = url;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function applyTheme(choice) {
    state.theme = choice === "light" || choice === "dark" ? choice : "system";
    if (state.theme === "system") {
      document.documentElement.removeAttribute("data-theme");
    } else {
      document.documentElement.setAttribute("data-theme", state.theme);
    }
    try { localStorage.setItem(THEME_STORAGE_KEY, state.theme); } catch (_e) {}
    var btns = document.querySelectorAll("[data-theme-choice]");
    for (var i = 0; i < btns.length; i += 1) {
      btns[i].setAttribute("aria-pressed", btns[i].getAttribute("data-theme-choice") === state.theme ? "true" : "false");
    }
  }

  function applyI18n() {
    document.documentElement.lang = isFr() ? "fr-CA" : "en";
    if (typeof document.title === "string") {
      document.title = t(
        "EyeEh — Canadian Physical Digital Infrastructure Atlas",
        "EyeEh — Atlas canadien de l'infrastructure numérique physique"
      );
    }
    var nodes = document.querySelectorAll("[data-i18n]");
    for (var i = 0; i < nodes.length; i += 1) {
      var k = nodes[i].getAttribute("data-i18n");
      if (I18N[k]) nodes[i].textContent = isFr() ? I18N[k][1] : I18N[k][0];
    }
    var ariaNodes = document.querySelectorAll("[data-i18n-aria]");
    for (var j = 0; j < ariaNodes.length; j += 1) {
      var ak = ariaNodes[j].getAttribute("data-i18n-aria");
      if (I18N[ak]) ariaNodes[j].setAttribute("aria-label", isFr() ? I18N[ak][1] : I18N[ak][0]);
    }
    var lbtns = document.querySelectorAll("[data-lang-choice]");
    for (var l = 0; l < lbtns.length; l += 1) {
      lbtns[l].setAttribute("aria-pressed", lbtns[l].getAttribute("data-lang-choice") === state.lang ? "true" : "false");
    }
    updateShortcutsToggleBtn();
    if (state.data) {
      renderAll();
    }
  }

  function syncHash() {
    var cat = state.tab === "facilities" ? state.facCat : (state.tab === "networks" ? state.netCat : (state.tab === "satellites" ? state.satMission : (state.tab === "resources" ? state.resCat : "all")));
    var status = state.tab === "facilities" ? state.facStatus : (state.tab === "networks" ? state.netStatus : "all");
    var q = state.tab === "facilities" ? state.facQuery : (state.tab === "networks" ? state.netQuery : (state.tab === "satellites" ? state.satQuery : (state.tab === "resources" ? state.resQuery : "")));
    var view = state.tab === "facilities" ? state.facView : (state.tab === "satellites" ? state.satView : "table");
    var next = buildHash({
      tab: state.tab,
      pt: state.pt,
      cat: cat,
      status: status,
      caOnly: state.tab === "facilities" && state.facCaOnly,
      own: state.tab === "satellites" ? state.satOwn : "all",
      orbit: state.tab === "satellites" ? state.satOrbit : "all",
      arctic: state.tab === "satellites" && state.satArctic,
      mode: state.tab === "satellites" ? state.satMode : "spacecraft",
      prog: state.tab === "satellites" && state.satMode === "spacecraft" ? state.tleProgram : "all",
      nosl: state.tab === "satellites" && state.satMode === "spacecraft" && state.tleHideStarlink,
      view: view,
      q: q
    });
    if (window.location.hash !== next) {
      try { window.history.replaceState(null, "", next); } catch (_e) {}
    }
  }

  function selectTab(tabName, opts) {
    if (VALID_TABS.indexOf(tabName) === -1) return;
    state.tab = tabName;
    var tabs = document.querySelectorAll("#atlas-tablist [role='tab']");
    for (var i = 0; i < tabs.length; i += 1) {
      var tb = tabs[i];
      var match = tb.getAttribute("data-tab") === tabName;
      tb.setAttribute("aria-selected", match ? "true" : "false");
      tb.setAttribute("tabindex", match ? "0" : "-1");
      if (match && opts && opts.scrollTab) {
        try { tb.scrollIntoView({ block: "nearest", inline: "nearest" }); } catch (_e) {}
      }
      if (match && opts && opts.focusTab) {
        tb.focus();
      }
    }
    for (var j = 0; j < VALID_TABS.length; j += 1) {
      var id = VALID_TABS[j];
      var panel = document.getElementById("panel-" + id);
      if (!panel) continue;
      if (id === tabName) {
        panel.removeAttribute("hidden");
        panel.setAttribute("tabindex", "0");
      } else {
        panel.setAttribute("hidden", "until-found");
        panel.removeAttribute("tabindex");
      }
    }
    if (!opts || opts.updateHash !== false) {
      syncHash();
    }
    if (tabName === "satellites") {
      ensureTleLoaded();
    }
  }

  function ensureTleLoaded() {
    if (state.tleData || state.tleLoading) return;
    state.tleLoading = true;
    state.tleError = false;
    fetch(resolveSatellitesTleUrl(), makeFetchOptions(15000))
      .then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status);
        return res.json();
      })
      .then(function (doc) {
        state.tleData = doc;
        var expanded = [];
        var rawRows = doc && Array.isArray(doc.spacecraft) ? doc.spacecraft : [];
        for (var i = 0; i < rawRows.length; i += 1) {
          var item = expandSpacecraftRow(rawRows[i]);
          if (item) expanded.push(item);
        }
        state.tleRows = expanded;
        state.tleLoading = false;
        if (state.data) renderSatellites();
      })
      .catch(function () {
        state.tleLoading = false;
        state.tleError = true;
        if (state.data) renderSatellites();
      });
  }

  function openDetailDialog(title, rows, extUrl, extLabel) {
    var dialog = document.getElementById("atlas-detail-dialog");
    var titleEl = document.getElementById("atlas-dialog-title");
    var bodyEl = document.getElementById("atlas-dialog-body");
    if (!dialog || !titleEl || !bodyEl) return;
    titleEl.textContent = title;
    clearNode(bodyEl);
    var dl = el("dl", { class: "atlas-dl" });
    rows.forEach(function (pair) {
      if (!pair[1]) return;
      dl.appendChild(el("dt", null, pair[0]));
      dl.appendChild(el("dd", null, String(pair[1])));
    });
    bodyEl.appendChild(dl);
    var safe = safeHttpsUrl(extUrl);
    if (safe) {
      bodyEl.appendChild(el("p", null, extLink(
        safe,
        extLabel || t("Visit official source", "Ouvrir la source officielle"),
        "btn btn-small btn-primary"
      )));
    }
    showDetailDialog(dialog);
  }

  function renderCartogram(focusPt) {
    var wrap = document.getElementById("atlas-cartogram");
    var labelEl = document.getElementById("atlas-active-pt-label");
    var clearBtn = document.getElementById("atlas-clear-pt-btn");
    if (!wrap || !state.data) return;
    var activePt = focusPt || null;
    if (!activePt && document.activeElement && document.activeElement.getAttribute) {
      var curPt = document.activeElement.getAttribute("data-pt");
      if (curPt && VALID_PTS.indexOf(curPt) !== -1) activePt = curPt;
    }
    clearNode(wrap);
    var counts = summarizeByProvince(state.data.facilities, state.data.physical_networks, state.data.satellites);
    var btnToFocus = null;
    VALID_PTS.forEach(function (pt) {
      var c = counts[pt] || { facilities: 0, networks: 0, satellites: 0 };
      var ptName = labelPair(PT_NAMES, pt);
      var btn = el("button", {
        type: "button",
        class: "atlas-pt-tile atlas-pt--" + pt,
        "data-pt": pt,
        "aria-pressed": state.pt === pt ? "true" : "false",
        "aria-label": ptName + ": " + c.facilities + " " + t("facilities", "installations") + ", " + c.networks + " " + t("networks", "réseaux") + ", " + c.satellites + " " + t("satellites", "satellites")
      }, [
        el("span", { class: "atlas-pt-code" }, pt),
        el("span", { class: "atlas-pt-name" }, ptName),
        el("span", { class: "atlas-pt-counts" }, c.facilities + "F · " + c.networks + "N · " + c.satellites + "S")
      ]);
      btn.addEventListener("click", function () {
        state.pt = state.pt === pt ? "ALL" : pt;
        syncHash();
        renderAll(pt);
        announce(state.pt === "ALL" ? t("Showing all Canada", "Affichage : tout le Canada") : t("Filtered to " + ptName, "Filtré : " + ptName));
      });
      if (activePt && pt === activePt) btnToFocus = btn;
      wrap.appendChild(btn);
    });
    if (btnToFocus && typeof btnToFocus.focus === "function") {
      btnToFocus.focus();
    }
    if (labelEl) {
      labelEl.textContent = state.pt === "ALL"
        ? t("All Canada selected", "Tout le Canada sélectionné")
        : t("Province/Territory filter: ", "Filtre province/territoire : ") + labelPair(PT_NAMES, state.pt) + " (" + state.pt + ")";
    }
    if (clearBtn) {
      clearBtn.hidden = state.pt === "ALL";
    }
  }

  function formatArea(area) {
    if (typeof area !== "number" || !isFinite(area)) return "—";
    return area.toLocaleString(isFr() ? "fr-CA" : "en-CA") + " " + t("sq ft", "pi²");
  }

  function openFacility(f) {
    openDetailDialog(f.operator + " — " + f.name, [
      [t("Province / Metro", "Province / Métro"), labelPair(PT_NAMES, f.province) + " · " + f.metro],
      [t("City / Address", "Ville / Adresse"), f.city + " — " + f.address],
      [t("Category", "Catégorie"), labelPair(FAC_CATEGORY_LABELS, f.category)],
      [t("Status", "Statut"), labelPair(STATUS_LABELS, f.status)],
      [t("Capacity", "Capacité"), f.power_note],
      [t("Floor Area", "Superficie"), formatArea(f.area_sqft)],
      [t("Ownership", "Propriété"), f.canadian_owned ? t("Canadian-owned", "Propriété canadienne") : t("International / Multinational", "International / Multinational")],
      [t("IXPs", "Points d'échange (IXP)"), (f.ixps || []).join(", ") || "—"],
      [t("Certifications", "Certifications"), (f.certifications || []).join(", ") || "—"],
      [t("Cooling & Energy", "Refroidissement et énergie"), f.cooling_energy],
      [t("Highlights", "Points clés"), isFr() ? f.highlights_fr : f.highlights_en]
    ], f.official_url, t("Official Operator Page", "Page officielle de l'opérateur"));
  }

  function renderFacilities() {
    var inner = document.getElementById("panel-facilities-inner");
    if (!inner || !state.data) return;
    clearNode(inner);

    var filtered = filterFacilities(state.data.facilities, {
      pt: state.pt,
      cat: state.facCat,
      status: state.facStatus,
      caOnly: state.facCaOnly,
      q: state.facQuery
    });

    // Controls
    var searchId = "atlas-fac-search";
    var searchInput = el("input", {
      id: searchId,
      type: "search",
      value: state.facQuery,
      placeholder: t("Operator, city, 151 Front, TorIX, MW...", "Opérateur, ville, 151 Front, TorIX, MW...")
    });
    searchInput.addEventListener("input", function () {
      state.facQuery = searchInput.value;
      syncHash();
      renderFacilitiesList(listHost);
    });

    var catSel = el("select", { id: "atlas-fac-cat" }, [
      el("option", { value: "all", selected: state.facCat === "all" }, t("All categories", "Toutes les catégories"))
    ].concat(Object.keys(FAC_CATEGORY_LABELS).map(function (k) {
      return el("option", { value: k, selected: state.facCat === k }, labelPair(FAC_CATEGORY_LABELS, k));
    })));
    catSel.addEventListener("change", function () {
      state.facCat = catSel.value;
      syncHash();
      renderFacilitiesList(listHost);
    });

    var statusSel = el("select", { id: "atlas-fac-status" }, [
      el("option", { value: "all", selected: state.facStatus === "all" }, t("All statuses", "Tous les statuts")),
      el("option", { value: "operating", selected: state.facStatus === "operating" }, labelPair(STATUS_LABELS, "operating")),
      el("option", { value: "expanding", selected: state.facStatus === "expanding" }, labelPair(STATUS_LABELS, "expanding")),
      el("option", { value: "available_lease", selected: state.facStatus === "available_lease" }, labelPair(STATUS_LABELS, "available_lease")),
      el("option", { value: "development", selected: state.facStatus === "development" }, labelPair(STATUS_LABELS, "development"))
    ]);
    statusSel.addEventListener("change", function () {
      state.facStatus = statusSel.value;
      syncHash();
      renderFacilitiesList(listHost);
    });

    var caCheck = el("input", { id: "atlas-fac-ca", type: "checkbox", checked: state.facCaOnly });
    caCheck.addEventListener("change", function () {
      state.facCaOnly = caCheck.checked;
      syncHash();
      renderFacilitiesList(listHost);
    });

    var controls = el("div", { class: "atlas-controls" }, [
      el("div", { class: "atlas-field atlas-field--search" }, [
        el("label", { for: searchId }, t("Search facilities", "Rechercher des installations")),
        searchInput
      ]),
      el("div", { class: "atlas-field" }, [
        el("label", { for: "atlas-fac-cat" }, t("Category", "Catégorie")),
        catSel
      ]),
      el("div", { class: "atlas-field" }, [
        el("label", { for: "atlas-fac-status" }, t("Status", "Statut")),
        statusSel
      ]),
      el("label", { class: "atlas-check", for: "atlas-fac-ca" }, [
        caCheck,
        el("span", null, t("Canadian-owned only", "Propriété canadienne"))
      ])
    ]);
    inner.appendChild(controls);

    var countEl = el("p", { class: "results-count", id: "atlas-fac-count", "aria-live": "polite" });
    var tableBtn = el("button", { type: "button", class: "view-btn", "aria-pressed": state.facView === "table" ? "true" : "false" }, t("Table", "Tableau"));
    var cardsBtn = el("button", { type: "button", class: "view-btn", "aria-pressed": state.facView === "cards" ? "true" : "false" }, t("Cards", "Cartes"));
    tableBtn.addEventListener("click", function () {
      state.facView = "table";
      tableBtn.setAttribute("aria-pressed", "true");
      cardsBtn.setAttribute("aria-pressed", "false");
      syncHash();
      renderFacilitiesList(listHost);
    });
    cardsBtn.addEventListener("click", function () {
      state.facView = "cards";
      cardsBtn.setAttribute("aria-pressed", "true");
      tableBtn.setAttribute("aria-pressed", "false");
      syncHash();
      renderFacilitiesList(listHost);
    });

    var csvBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, t("Export CSV", "Exporter CSV"));
    csvBtn.addEventListener("click", function () {
      var rows = filterFacilities(state.data.facilities, {
        pt: state.pt, cat: state.facCat, status: state.facStatus, caOnly: state.facCaOnly, q: state.facQuery
      });
      var hdr = ["id", "province", "metro", "city", "operator", "name", "address", "category", "status", "power_mw", "power_note", "area_sqft", "canadian_owned", "ixps", "certifications", "official_url"];
      var lines = [hdr.map(csvCell).join(",")];
      rows.forEach(function (r) {
        lines.push([
          r.id, r.province, r.metro, r.city, r.operator, r.name, r.address, r.category, r.status,
          r.power_mw === null ? "" : r.power_mw, r.power_note, r.area_sqft === null ? "" : r.area_sqft,
          r.canadian_owned ? "true" : "false", (r.ixps || []).join("; "), (r.certifications || []).join("; "),
          safeHttpsUrl(r.official_url) || ""
        ].map(csvCell).join(","));
      });
      downloadFile("eyeeh-ca-facilities.csv", lines.join("\n") + "\n", "text/csv;charset=utf-8");
    });

    var jsonBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, t("Export JSON", "Exporter JSON"));
    jsonBtn.addEventListener("click", function () {
      var rows = filterFacilities(state.data.facilities, {
        pt: state.pt, cat: state.facCat, status: state.facStatus, caOnly: state.facCaOnly, q: state.facQuery
      });
      downloadFile("eyeeh-ca-facilities.json", JSON.stringify(rows, null, 2) + "\n", "application/json;charset=utf-8");
    });

    inner.appendChild(el("div", { class: "atlas-results-bar" }, [
      countEl,
      el("div", { class: "atlas-actions" }, [
        el("div", { class: "segmented", role: "group", "aria-label": t("View mode", "Mode d'affichage") }, [tableBtn, cardsBtn]),
        csvBtn,
        jsonBtn
      ])
    ]));

    var listHost = el("div", { id: "atlas-fac-list" });
    inner.appendChild(listHost);
    renderFacilitiesList(listHost, filtered);
  }

  function renderFacilitiesList(host, prefiltered) {
    if (!host || !state.data) return;
    clearNode(host);
    var rows = prefiltered || filterFacilities(state.data.facilities, {
      pt: state.pt, cat: state.facCat, status: state.facStatus, caOnly: state.facCaOnly, q: state.facQuery
    });
    var countEl = document.getElementById("atlas-fac-count");
    if (countEl) {
      countEl.textContent = t(
        "Showing " + rows.length + " of " + state.data.facilities.length + " facilities",
        "Affichage de " + rows.length + " sur " + state.data.facilities.length + " installations"
      );
    }
    if (!rows.length) {
      host.appendChild(el("p", { class: "atlas-empty" }, t("No facilities match the active filters.", "Aucune installation ne correspond aux filtres actifs.")));
      return;
    }

    if (state.facView === "cards") {
      var grid = el("div", { class: "atlas-card-grid" });
      rows.forEach(function (f) {
        var badges = [
          el("li", { class: "atlas-pill atlas-pill--" + f.status }, labelPair(STATUS_LABELS, f.status)),
          el("li", { class: "atlas-pill" }, f.province)
        ];
        if (f.canadian_owned) {
          badges.push(el("li", { class: "atlas-pill atlas-pill--ca" }, t("CA-Owned", "Canadien")));
        }
        var detBtn = el("button", { type: "button", class: "btn btn-small btn-secondary", "aria-label": t("Details for ", "Détails pour ") + f.name }, t("Details", "Détails"));
        detBtn.addEventListener("click", function () { openFacility(f); });
        var safeUrl = safeHttpsUrl(f.official_url);
        var foot = el("div", { class: "atlas-card-foot" }, [
          detBtn,
          safeUrl ? extLink(safeUrl, t("Operator", "Opérateur"), "btn-link", f.name) : null
        ]);
        grid.appendChild(el("article", { class: "atlas-card" }, [
          el("div", { class: "atlas-card-head" }, [
            el("h3", { class: "atlas-card-title" }, f.operator + " — " + f.name)
          ]),
          el("p", { class: "atlas-card-meta" }, f.city + ", " + f.province + " · " + labelPair(FAC_CATEGORY_LABELS, f.category)),
          el("p", { class: "atlas-card-body" }, f.power_note + (f.area_sqft ? " · " + formatArea(f.area_sqft) : "")),
          el("p", { class: "atlas-card-meta" }, isFr() ? f.highlights_fr : f.highlights_en),
          el("ul", { class: "atlas-badges" }, badges),
          foot
        ]));
      });
      host.appendChild(grid);
      return;
    }

    var captionId = "atlas-fac-caption";
    var tbody = el("tbody");
    rows.forEach(function (f) {
      var btn = el("button", { type: "button", class: "atlas-row-btn" }, f.name);
      btn.addEventListener("click", function () { openFacility(f); });
      var safeUrl = safeHttpsUrl(f.official_url);
      tbody.appendChild(el("tr", null, [
        el("th", { scope: "row" }, [
          btn,
          el("span", { class: "atlas-subtext" }, f.operator + (f.canadian_owned ? " · CA" : ""))
        ]),
        el("td", { "data-label": t("Location", "Lieu") }, [
          f.city + ", " + f.province,
          el("span", { class: "atlas-subtext" }, f.address)
        ]),
        el("td", { "data-label": t("Category", "Catégorie") }, labelPair(FAC_CATEGORY_LABELS, f.category)),
        el("td", { "data-label": t("Power / Area", "Puissance / Surface") }, [
          f.power_note,
          f.area_sqft ? el("span", { class: "atlas-subtext" }, formatArea(f.area_sqft)) : null
        ]),
        el("td", { "data-label": t("IXPs", "IXP") }, (f.ixps || []).join(", ") || "—"),
        el("td", { "data-label": t("Status", "Statut") }, el("span", { class: "atlas-pill atlas-pill--" + f.status }, labelPair(STATUS_LABELS, f.status))),
        el("td", { "data-label": t("Source", "Source") }, safeUrl ? extLink(safeUrl, t("Official", "Officiel"), "", f.name) : "—")
      ]));
    });

    var tableWrap = el("div", {
      class: "atlas-table-wrap",
      tabindex: "0",
      role: "region",
      "aria-labelledby": captionId
    }, el("table", { class: "atlas-table" }, [
      el("caption", { id: captionId }, t("Canadian Data Centres, Carrier Hotels & Public Cloud Regions", "Centres de données, hôtels de télécoms et régions infonuagiques du Canada")),
      el("thead", null, el("tr", null, [
        el("th", { scope: "col" }, t("Facility / Operator", "Installation / Opérateur")),
        el("th", { scope: "col" }, t("Location", "Lieu")),
        el("th", { scope: "col" }, t("Category", "Catégorie")),
        el("th", { scope: "col" }, t("Power / Area", "Puissance / Surface")),
        el("th", { scope: "col" }, t("IXPs", "IXP")),
        el("th", { scope: "col" }, t("Status", "Statut")),
        el("th", { scope: "col" }, t("Source", "Source"))
      ])),
      tbody
    ]));
    host.appendChild(tableWrap);
  }

  function renderNetworks() {
    var inner = document.getElementById("panel-networks-inner");
    if (!inner || !state.data) return;
    clearNode(inner);

    var searchId = "atlas-net-search";
    var searchInput = el("input", {
      id: searchId,
      type: "search",
      value: state.netQuery,
      placeholder: t("EXA, MVFL, Dempster, CANARIE, AS812, Inuvik...", "EXA, MVFL, Dempster, CANARIE, AS812, Inuvik...")
    });
    searchInput.addEventListener("input", function () {
      state.netQuery = searchInput.value;
      syncHash();
      renderNetworksList(listHost);
    });

    var catSel = el("select", { id: "atlas-net-cat" }, [
      el("option", { value: "all", selected: state.netCat === "all" }, t("All network layers", "Toutes les couches réseau"))
    ].concat(Object.keys(NET_CATEGORY_LABELS).map(function (k) {
      return el("option", { value: k, selected: state.netCat === k }, labelPair(NET_CATEGORY_LABELS, k));
    })));
    catSel.addEventListener("change", function () {
      state.netCat = catSel.value;
      syncHash();
      renderNetworksList(listHost);
    });

    var statusSel = el("select", { id: "atlas-net-status" }, [
      el("option", { value: "all", selected: state.netStatus === "all" }, t("All statuses", "Tous les statuts")),
      el("option", { value: "operating", selected: state.netStatus === "operating" }, labelPair(STATUS_LABELS, "operating")),
      el("option", { value: "expanding", selected: state.netStatus === "expanding" }, labelPair(STATUS_LABELS, "expanding")),
      el("option", { value: "planned", selected: state.netStatus === "planned" }, labelPair(STATUS_LABELS, "planned"))
    ]);
    statusSel.addEventListener("change", function () {
      state.netStatus = statusSel.value;
      syncHash();
      renderNetworksList(listHost);
    });

    inner.appendChild(el("div", { class: "atlas-controls" }, [
      el("div", { class: "atlas-field atlas-field--search" }, [
        el("label", { for: searchId }, t("Search physical networks", "Rechercher des réseaux physiques")),
        searchInput
      ]),
      el("div", { class: "atlas-field" }, [
        el("label", { for: "atlas-net-cat" }, t("Network layer", "Couche réseau")),
        catSel
      ]),
      el("div", { class: "atlas-field" }, [
        el("label", { for: "atlas-net-status" }, t("Status", "Statut")),
        statusSel
      ])
    ]));

    var countEl = el("p", { class: "results-count", id: "atlas-net-count", "aria-live": "polite" });
    var csvBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, t("Export CSV", "Exporter CSV"));
    csvBtn.addEventListener("click", function () {
      var rows = filterNetworks(state.data.physical_networks, {
        pt: state.pt, cat: state.netCat, status: state.netStatus, q: state.netQuery
      });
      var hdr = ["id", "name", "category", "operator", "provinces", "asns", "capacity_or_scale", "status", "route_or_endpoints_en", "official_url"];
      var lines = [hdr.map(csvCell).join(",")];
      rows.forEach(function (n) {
        lines.push([
          n.id, n.name, n.category, n.operator, (n.provinces || []).join("; "),
          (n.asns || []).map(function (a) { return "AS" + a; }).join("; "),
          n.capacity_or_scale, n.status, n.route_or_endpoints_en, safeHttpsUrl(n.official_url) || ""
        ].map(csvCell).join(","));
      });
      downloadFile("eyeeh-ca-physical-networks.csv", lines.join("\n") + "\n", "text/csv;charset=utf-8");
    });

    inner.appendChild(el("div", { class: "atlas-results-bar" }, [
      countEl,
      el("div", { class: "atlas-actions" }, [
        el("a", { href: "/network/", class: "btn btn-small btn-secondary" }, t("Live BGP Health ->", "Santé BGP en direct ->")),
        csvBtn
      ])
    ]));

    var listHost = el("div", { id: "atlas-net-list" });
    inner.appendChild(listHost);
    renderNetworksList(listHost);
  }

  function renderNetworksList(host) {
    if (!host || !state.data) return;
    clearNode(host);
    var rows = filterNetworks(state.data.physical_networks, {
      pt: state.pt, cat: state.netCat, status: state.netStatus, q: state.netQuery
    });
    var countEl = document.getElementById("atlas-net-count");
    if (countEl) {
      countEl.textContent = t(
        "Showing " + rows.length + " of " + state.data.physical_networks.length + " physical networks",
        "Affichage de " + rows.length + " sur " + state.data.physical_networks.length + " réseaux physiques"
      );
    }
    if (!rows.length) {
      host.appendChild(el("p", { class: "atlas-empty" }, t("No physical networks match the active filters.", "Aucun réseau physique ne correspond aux filtres actifs.")));
      return;
    }

    var captionId = "atlas-net-caption";
    var tbody = el("tbody");
    rows.forEach(function (n) {
      var btn = el("button", { type: "button", class: "atlas-row-btn" }, n.name);
      btn.addEventListener("click", function () {
        openDetailDialog(n.name, [
          [t("Layer", "Couche"), labelPair(NET_CATEGORY_LABELS, n.category)],
          [t("Operator", "Opérateur"), n.operator],
          [t("Provinces / Territories", "Provinces / Territoires"), (n.provinces || []).join(", ")],
          [t("ASNs", "ASN"), (n.asns || []).map(function (a) { return "AS" + a; }).join(", ") || "—"],
          [t("Route / Endpoints", "Tracé / Points"), isFr() ? n.route_or_endpoints_fr : n.route_or_endpoints_en],
          [t("Scale / Capacity", "Échelle / Capacité"), n.capacity_or_scale],
          [t("Status", "Statut"), labelPair(STATUS_LABELS, n.status)],
          [t("Resilience Role", "Rôle de résilience"), isFr() ? n.resilience_role_fr : n.resilience_role_en]
        ], n.official_url, t("Official Network Source", "Source réseau officielle"));
      });
      var safeUrl = safeHttpsUrl(n.official_url);
      tbody.appendChild(el("tr", null, [
        el("th", { scope: "row" }, [
          btn,
          el("span", { class: "atlas-subtext" }, n.operator)
        ]),
        el("td", { "data-label": t("Layer", "Couche") }, labelPair(NET_CATEGORY_LABELS, n.category)),
        el("td", { "data-label": t("Route / Endpoints", "Tracé / Points") }, isFr() ? n.route_or_endpoints_fr : n.route_or_endpoints_en),
        el("td", { "data-label": t("Jurisdictions", "Provinces") }, [
          (n.provinces || []).join(", "),
          (n.asns || []).length ? el("span", { class: "atlas-subtext" }, n.asns.map(function (a) { return "AS" + a; }).join(" · ")) : null
        ]),
        el("td", { "data-label": t("Scale", "Échelle") }, n.capacity_or_scale),
        el("td", { "data-label": t("Status", "Statut") }, el("span", { class: "atlas-pill atlas-pill--" + n.status }, labelPair(STATUS_LABELS, n.status))),
        el("td", { "data-label": t("Source", "Source") }, safeUrl ? extLink(safeUrl, t("Official", "Officiel"), "", n.name) : "—")
      ]));
    });

    host.appendChild(el("div", {
      class: "atlas-table-wrap",
      tabindex: "0",
      role: "region",
      "aria-labelledby": captionId
    }, el("table", { class: "atlas-table" }, [
      el("caption", { id: captionId }, t("Submarine Cables, Long-Haul/Arctic Fibre, NREN Optical Networks, Satellite Gateways & IXPs", "Câbles sous-marins, fibre longue distance/arctique, RNRE, passerelles satellites et IXP")),
      el("thead", null, el("tr", null, [
        el("th", { scope: "col" }, t("Network / Operator", "Réseau / Opérateur")),
        el("th", { scope: "col" }, t("Layer", "Couche")),
        el("th", { scope: "col" }, t("Route / Endpoints", "Tracé / Points")),
        el("th", { scope: "col" }, t("Jurisdictions / ASNs", "Provinces / ASN")),
        el("th", { scope: "col" }, t("Scale", "Échelle")),
        el("th", { scope: "col" }, t("Status", "Statut")),
        el("th", { scope: "col" }, t("Source", "Source"))
      ])),
      tbody
    ])));
  }

  function renderGrids() {
    var inner = document.getElementById("panel-energy_grid-inner");
    if (!inner || !state.data) return;
    clearNode(inner);
    var grids = state.data.grid_profiles.filter(function (g) {
      return state.pt === "ALL" || g.province === state.pt;
    });
    var gridEl = el("div", { class: "atlas-card-grid atlas-card-grid--wide" });
    grids.forEach(function (g) {
      var safeUrl = safeHttpsUrl(g.grid_url);
      gridEl.appendChild(el("article", { class: "atlas-card" }, [
        el("div", { class: "atlas-card-head" }, [
          el("h3", { class: "atlas-card-title" }, (isFr() ? g.name_fr : g.name_en) + " (" + g.province + ")"),
          el("span", { class: "atlas-pill atlas-pill--operating" }, g.clean_share_label)
        ]),
        el("p", { class: "atlas-card-meta" }, t("Grid operator: ", "Exploitant : ") + g.grid_operator),
        el("p", { class: "atlas-card-body" }, [el("strong", null, t("Generation: ", "Production : ")), isFr() ? g.generation_mix_fr : g.generation_mix_en]),
        el("p", { class: "atlas-card-body" }, [el("strong", null, t("Cooling: ", "Refroidissement : ")), isFr() ? g.cooling_advantage_fr : g.cooling_advantage_en]),
        el("p", { class: "atlas-card-meta" }, [el("strong", null, t("Policy & Queue: ", "Politique et file : ")), isFr() ? g.policy_notes_fr : g.policy_notes_en]),
        safeUrl ? el("div", { class: "atlas-card-foot" }, extLink(safeUrl, g.grid_operator, "btn btn-small btn-secondary")) : null
      ]));
    });
    inner.appendChild(gridEl);
  }

  function renderCorridors() {
    var inner = document.getElementById("panel-corridors-inner");
    if (!inner || !state.data) return;
    clearNode(inner);
    var list = state.data.corridors.filter(function (c) {
      return state.pt === "ALL" || (c.provinces || []).indexOf(state.pt) !== -1;
    });
    if (!list.length) {
      inner.appendChild(el("p", { class: "atlas-empty" }, t("No corridor spotlight specifically matches this province. Click All Canada above.", "Aucun corridor spécifique pour cette province. Cliquez sur Tout le Canada.")));
      return;
    }
    var grid = el("div", { class: "atlas-card-grid atlas-card-grid--wide" });
    list.forEach(function (c) {
      var metrics = el("div", { class: "atlas-corridor-metrics" }, (c.metrics || []).map(function (m) {
        return el("div", { class: "atlas-metric-box" }, [
          el("span", { class: "atlas-metric-val" }, m.value),
          el("span", { class: "atlas-metric-label" }, isFr() ? m.label_fr : m.label_en)
        ]);
      }));
      var filterBtn = el("button", { type: "button", class: "btn btn-small btn-primary" }, t("View Facilities", "Voir les installations"));
      filterBtn.addEventListener("click", function () {
        if ((c.provinces || []).length === 1) {
          state.pt = c.provinces[0];
        } else {
          state.pt = "ALL";
        }
        selectTab("facilities", { scrollTab: true });
        renderAll();
      });
      var linkNodes = [filterBtn];
      (c.key_links || []).forEach(function (lk) {
        if (lk.internal) {
          linkNodes.push(el("a", { href: lk.url, class: "btn btn-small btn-secondary" }, isFr() ? lk.label_fr : lk.label_en));
        } else {
          var safe = safeHttpsUrl(lk.url);
          if (safe) {
            linkNodes.push(extLink(safe, isFr() ? lk.label_fr : lk.label_en, "btn btn-small btn-secondary"));
          }
        }
      });
      grid.appendChild(el("article", { class: "atlas-card" }, [
        el("div", { class: "atlas-card-head" }, [
          el("h3", { class: "atlas-card-title" }, isFr() ? c.title_fr : c.title_en),
          el("span", { class: "atlas-pill" }, (c.provinces || []).join(", "))
        ]),
        metrics,
        el("p", { class: "atlas-card-body" }, isFr() ? c.summary_fr : c.summary_en),
        el("div", { class: "atlas-card-foot" }, el("div", { class: "atlas-actions" }, linkNodes))
      ]));
    });
    inner.appendChild(grid);
  }

  function renderResources() {
    var inner = document.getElementById("panel-resources-inner");
    if (!inner || !state.data) return;
    clearNode(inner);

    var searchId = "atlas-res-search";
    var searchInput = el("input", {
      id: searchId,
      type: "search",
      value: state.resQuery,
      placeholder: t("TeleGeography, PeeringDB, ISED, UDCS, IESO...", "TeleGeography, PeeringDB, ISDE, UDCS, SIERE...")
    });
    searchInput.addEventListener("input", function () {
      state.resQuery = searchInput.value;
      syncHash();
      renderResourcesList(listHost);
    });

    var catSel = el("select", { id: "atlas-res-cat" }, [
      el("option", { value: "all", selected: state.resCat === "all" }, t("All resource categories", "Toutes les catégories"))
    ].concat(Object.keys(RES_CATEGORY_LABELS).map(function (k) {
      return el("option", { value: k, selected: state.resCat === k }, labelPair(RES_CATEGORY_LABELS, k));
    })));
    catSel.addEventListener("change", function () {
      state.resCat = catSel.value;
      syncHash();
      renderResourcesList(listHost);
    });

    inner.appendChild(el("div", { class: "atlas-controls" }, [
      el("div", { class: "atlas-field atlas-field--search" }, [
        el("label", { for: searchId }, t("Search external resources", "Rechercher des ressources externes")),
        searchInput
      ]),
      el("div", { class: "atlas-field" }, [
        el("label", { for: "atlas-res-cat" }, t("Category", "Catégorie")),
        catSel
      ])
    ]));

    var listHost = el("div", { id: "atlas-res-list" });
    inner.appendChild(listHost);
    renderResourcesList(listHost);
  }

  function renderResourcesList(host) {
    if (!host || !state.data) return;
    clearNode(host);
    var rows = filterResources(state.data.external_resources, { cat: state.resCat, q: state.resQuery });
    if (!rows.length) {
      host.appendChild(el("p", { class: "atlas-empty" }, t("No external resources match the active filters.", "Aucune ressource ne correspond aux filtres actifs.")));
      return;
    }
    var grid = el("div", { class: "atlas-card-grid" });
    rows.forEach(function (r) {
      var safe = safeHttpsUrl(r.url);
      grid.appendChild(el("article", { class: "atlas-card" }, [
        el("div", { class: "atlas-card-head" }, [
          el("h3", { class: "atlas-card-title" }, r.name),
          el("span", { class: "atlas-pill" }, r.data_format)
        ]),
        el("p", { class: "atlas-card-meta" }, r.organization + " · " + labelPair(RES_CATEGORY_LABELS, r.category)),
        el("p", { class: "atlas-card-body" }, isFr() ? r.description_fr : r.description_en),
        safe ? el("div", { class: "atlas-card-foot" }, extLink(safe, t("Open Resource", "Ouvrir la ressource"), "btn btn-small btn-secondary", r.name)) : null
      ]));
    });
    host.appendChild(grid);
  }

  function ownershipPillClass(own) {
    if (own === "canadian_sovereign") return "atlas-pill atlas-pill--sovereign";
    if (own === "shared_public_utility") return "atlas-pill atlas-pill--utility";
    return "atlas-pill atlas-pill--foreign";
  }

  function openSatellite(s) {
    openDetailDialog(s.name, [
      [t("Operator", "Opérateur"), s.operator],
      [t("Ownership", "Propriété"), labelPair(SAT_OWNERSHIP_LABELS, s.ownership)],
      [t("ISED / Regulatory Status", "Statut ISDE / réglementaire"), labelPair(SAT_ISED_LABELS, s.ised_status)],
      [t("Orbit & Slot", "Orbite et position"), s.orbit + " — " + s.orbit_detail],
      [t("Mission Category", "Mission"), labelPair(SAT_MISSION_LABELS, s.mission_category)],
      [t("Frequency Bands", "Bandes de fréquences"), (s.frequency_bands || []).join(", ")],
      [t("Arctic Coverage (65°N+)", "Couverture arctique (65°N+)"), s.arctic_capable ? t("Yes — reliable Arctic coverage", "Oui — couverture arctique fiable") : t("No / southern-focused", "Non / axé au sud")],
      [t("Canadian Coverage", "Couverture canadienne"), (s.coverage_regions || []).join(", ")],
      [t("Status", "Statut"), labelPair(STATUS_LABELS, s.status)],
      [t("Canadian Sectors", "Secteurs canadiens"), (s.canadian_sectors || []).join(", ")],
      [t("Canadian Partners / Users", "Partenaires / utilisateurs CA"), (s.canadian_partners || []).join(", ") || "—"],
      [t("Business Use Case", "Usage commercial"), isFr() ? s.business_use_fr : s.business_use_en]
    ], s.official_url, t("Official Satellite / Operator Source", "Source officielle du satellite / opérateur"));
  }

  function openSpacecraft(sat) {
    var dialog = document.getElementById("atlas-detail-dialog");
    var titleEl = document.getElementById("atlas-dialog-title");
    var bodyEl = document.getElementById("atlas-dialog-body");
    if (!dialog || !titleEl || !bodyEl) return;
    titleEl.textContent = sat.name + " (NORAD " + sat.norad_id + ")";
    clearNode(bodyEl);

    var progLabels = (state.tleData && state.tleData.programs) || {};
    var dl = el("dl", { class: "atlas-dl" });
    [
      [t("NORAD Catalog ID", "ID catalogue NORAD"), String(sat.norad_id)],
      [t("COSPAR Intl. Designator", "Désignateur intl. COSPAR"), sat.intl_des || "—"],
      [t("Fleet / Program", "Flotte / Programme"), progLabels[sat.program_id] || sat.program_id],
      [t("Owner / State", "Propriétaire / État"), sat.owner || "—"],
      [t("Ownership Class", "Catégorie"), labelPair(SAT_OWNERSHIP_LABELS, sat.ownership)],
      [t("Orbit Regime", "Régime orbital"), sat.orbit],
      [t("Inclination", "Inclinaison"), sat.inc_deg.toFixed(2) + "°"],
      [t("Orbital Period", "Période orbitale"), sat.period_min.toFixed(1) + " min"],
      [t("Apogee / Perigee", "Apogée / Périgée"), Math.round(sat.apogee_km).toLocaleString() + " km / " + Math.round(sat.perigee_km).toLocaleString() + " km"],
      [t("TLE Epoch (UTC)", "Époque TLE (UTC)"), sat.epoch]
    ].forEach(function (pair) {
      dl.appendChild(el("dt", null, pair[0]));
      dl.appendChild(el("dd", null, pair[1]));
    });
    bodyEl.appendChild(dl);

    var tleText = formatTleBlock(sat);
    bodyEl.appendChild(el("pre", { class: "atlas-tle-pre" }, el("code", null, tleText)));

    var copyBtn = el("button", { type: "button", class: "btn btn-small btn-primary" }, t("Copy 3-Line TLE", "Copier le TLE (3 lignes)"));
    copyBtn.addEventListener("click", function () {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
        navigator.clipboard.writeText(tleText).then(function () {
          copyBtn.textContent = t("Copied!", "Copié !");
          announce(t("Copied 3-line TLE for " + sat.name + ".", "TLE 3 lignes copié pour " + sat.name + "."));
          setTimeout(function () { copyBtn.textContent = t("Copy 3-Line TLE", "Copier le TLE (3 lignes)"); }, 1500);
        }).catch(function () {
          announce(t("Could not copy TLE. Select and copy manually.", "Impossible de copier le TLE. Copiez manuellement."));
        });
      } else {
        announce(t("Clipboard unavailable. Select and copy the TLE manually.", "Presse-papiers indisponible. Copiez le TLE manuellement."));
      }
    });
    var dlBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, t("Download .tle", "Télécharger .tle"));
    dlBtn.addEventListener("click", function () {
      downloadFile("norad-" + sat.norad_id + ".tle", tleText, "text/plain;charset=utf-8");
    });
    var celestrakUrl = safeHttpsUrl("https://celestrak.org/NORAD/elements/gp.php?CATNR=" + encodeURIComponent(String(sat.norad_id)) + "&FORMAT=tle");
    var actions = [copyBtn, dlBtn];
    if (celestrakUrl) {
      actions.push(extLink(celestrakUrl, t("CelesTrak Live GP", "CelesTrak GP en direct"), "btn btn-small btn-secondary"));
    }
    var progList = (state.data && state.data.satellites) || [];
    for (var i = 0; i < progList.length; i += 1) {
      if (progList[i].id === sat.program_id) {
        var progBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, t("Program Regulatory Info", "Infos réglementaires"));
        (function (progObj) {
          progBtn.addEventListener("click", function () { openSatellite(progObj); });
        })(progList[i]);
        actions.push(progBtn);
        break;
      }
    }
    bodyEl.appendChild(el("div", { class: "atlas-actions" }, actions));

    showDetailDialog(dialog);
  }

  function renderSatellites() {
    var inner = document.getElementById("panel-satellites-inner");
    if (!inner || !state.data) return;
    clearNode(inner);

    var progCount = (state.data.satellites || []).length;
    var scCount = state.tleRows.length;
    var scLabel = scCount > 0
      ? t("Individual Spacecraft & Live TLEs (" + scCount.toLocaleString() + ")", "Satellites individuels et TLE (" + scCount.toLocaleString() + ")")
      : t("Individual Spacecraft & Live TLEs", "Satellites individuels et TLE");
    var progLabel = t("Programs & Regulatory Index (" + progCount + ")", "Programmes et registre ISDE (" + progCount + ")");

    var scModeBtn = el("button", { type: "button", class: "view-btn", "aria-pressed": state.satMode === "spacecraft" ? "true" : "false" }, scLabel);
    var progModeBtn = el("button", { type: "button", class: "view-btn", "aria-pressed": state.satMode === "programs" ? "true" : "false" }, progLabel);
    scModeBtn.addEventListener("click", function () {
      state.satMode = "spacecraft";
      syncHash();
      ensureTleLoaded();
      renderSatellites();
    });
    progModeBtn.addEventListener("click", function () {
      state.satMode = "programs";
      syncHash();
      renderSatellites();
    });

    inner.appendChild(el("div", { class: "atlas-sat-mode-bar" }, el("div", { class: "segmented", role: "group", "aria-label": t("Satellites view mode", "Mode de vue satellites") }, [scModeBtn, progModeBtn])));

    if (state.satMode === "spacecraft") {
      renderSpacecraftView(inner);
      return;
    }
    if (state.satOrbit === "HEO") {
      state.satOrbit = "all";
    }

    var searchId = "atlas-sat-search";
    var searchInput = el("input", {
      id: searchId,
      type: "search",
      value: state.satQuery,
      placeholder: t("Telesat, Anik, Starlink, OneWeb, Ka-band, SAR, Bell...", "Telesat, Anik, Starlink, OneWeb, bande Ka, SAR, Bell...")
    });
    searchInput.addEventListener("input", function () {
      state.satQuery = searchInput.value;
      syncHash();
      renderSatellitesList(listHost);
    });

    var ownSel = el("select", { id: "atlas-sat-own" }, [
      el("option", { value: "all", selected: state.satOwn === "all" }, t("All ownership types", "Tous les types de propriété"))
    ].concat(Object.keys(SAT_OWNERSHIP_LABELS).map(function (k) {
      return el("option", { value: k, selected: state.satOwn === k }, labelPair(SAT_OWNERSHIP_LABELS, k));
    })));
    ownSel.addEventListener("change", function () {
      state.satOwn = ownSel.value;
      syncHash();
      renderSatellitesList(listHost);
    });

    var orbitSel = el("select", { id: "atlas-sat-orbit" }, [
      el("option", { value: "all", selected: state.satOrbit === "all" }, t("All orbits", "Toutes les orbites")),
      el("option", { value: "LEO", selected: state.satOrbit === "LEO" }, "LEO"),
      el("option", { value: "MEO", selected: state.satOrbit === "MEO" }, "MEO"),
      el("option", { value: "GEO", selected: state.satOrbit === "GEO" }, "GEO")
    ]);
    orbitSel.addEventListener("change", function () {
      state.satOrbit = orbitSel.value;
      syncHash();
      renderSatellitesList(listHost);
    });

    var missionSel = el("select", { id: "atlas-sat-mission" }, [
      el("option", { value: "all", selected: state.satMission === "all" }, t("All missions", "Toutes les missions"))
    ].concat(Object.keys(SAT_MISSION_LABELS).map(function (k) {
      return el("option", { value: k, selected: state.satMission === k }, labelPair(SAT_MISSION_LABELS, k));
    })));
    missionSel.addEventListener("change", function () {
      state.satMission = missionSel.value;
      syncHash();
      renderSatellitesList(listHost);
    });

    var arcticCheck = el("input", { id: "atlas-sat-arctic", type: "checkbox", checked: state.satArctic });
    arcticCheck.addEventListener("change", function () {
      state.satArctic = arcticCheck.checked;
      syncHash();
      renderSatellitesList(listHost);
    });

    inner.appendChild(el("div", { class: "atlas-controls" }, [
      el("div", { class: "atlas-field atlas-field--search" }, [
        el("label", { for: searchId }, t("Search satellites", "Rechercher des satellites")),
        searchInput
      ]),
      el("div", { class: "atlas-field" }, [
        el("label", { for: "atlas-sat-own" }, t("Ownership", "Propriété")),
        ownSel
      ]),
      el("div", { class: "atlas-field" }, [
        el("label", { for: "atlas-sat-orbit" }, t("Orbit", "Orbite")),
        orbitSel
      ]),
      el("div", { class: "atlas-field" }, [
        el("label", { for: "atlas-sat-mission" }, t("Mission", "Mission")),
        missionSel
      ]),
      el("label", { class: "atlas-check", for: "atlas-sat-arctic" }, [
        arcticCheck,
        el("span", null, t("Arctic 65°N+ capable", "Arctique 65°N+"))
      ])
    ]));

    var countEl = el("p", { class: "results-count", id: "atlas-sat-count", "aria-live": "polite" });
    var tableBtn = el("button", { type: "button", class: "view-btn", "aria-pressed": state.satView === "table" ? "true" : "false" }, t("Table", "Tableau"));
    var cardsBtn = el("button", { type: "button", class: "view-btn", "aria-pressed": state.satView === "cards" ? "true" : "false" }, t("Cards", "Cartes"));
    tableBtn.addEventListener("click", function () {
      state.satView = "table";
      tableBtn.setAttribute("aria-pressed", "true");
      cardsBtn.setAttribute("aria-pressed", "false");
      syncHash();
      renderSatellitesList(listHost);
    });
    cardsBtn.addEventListener("click", function () {
      state.satView = "cards";
      cardsBtn.setAttribute("aria-pressed", "true");
      tableBtn.setAttribute("aria-pressed", "false");
      syncHash();
      renderSatellitesList(listHost);
    });

    var csvBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, t("Export CSV", "Exporter CSV"));
    csvBtn.addEventListener("click", function () {
      var rows = filterSatellites(state.data.satellites, {
        pt: state.pt, ownership: state.satOwn, orbit: state.satOrbit, mission: state.satMission, arcticOnly: state.satArctic, q: state.satQuery
      });
      var hdr = ["id", "name", "operator", "ownership", "orbit", "orbit_detail", "mission_category", "frequency_bands", "ised_status", "status", "arctic_capable", "coverage_regions", "canadian_partners", "official_url"];
      var lines = [hdr.map(csvCell).join(",")];
      rows.forEach(function (s) {
        lines.push([
          s.id, s.name, s.operator, s.ownership, s.orbit, s.orbit_detail, s.mission_category,
          (s.frequency_bands || []).join("; "), s.ised_status, s.status, s.arctic_capable ? "true" : "false",
          (s.coverage_regions || []).join("; "), (s.canadian_partners || []).join("; "),
          safeHttpsUrl(s.official_url) || ""
        ].map(csvCell).join(","));
      });
      downloadFile("eyeeh-ca-satellites.csv", lines.join("\n") + "\n", "text/csv;charset=utf-8");
    });

    var jsonBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, t("Export JSON", "Exporter JSON"));
    jsonBtn.addEventListener("click", function () {
      var rows = filterSatellites(state.data.satellites, {
        pt: state.pt, ownership: state.satOwn, orbit: state.satOrbit, mission: state.satMission, arcticOnly: state.satArctic, q: state.satQuery
      });
      downloadFile("eyeeh-ca-satellites.json", JSON.stringify(rows, null, 2) + "\n", "application/json;charset=utf-8");
    });

    inner.appendChild(el("div", { class: "atlas-results-bar" }, [
      countEl,
      el("div", { class: "atlas-actions" }, [
        el("div", { class: "segmented", role: "group", "aria-label": t("View mode", "Mode d'affichage") }, [tableBtn, cardsBtn]),
        csvBtn,
        jsonBtn
      ])
    ]));

    var listHost = el("div", { id: "atlas-sat-list" });
    inner.appendChild(listHost);
    renderSatellitesList(listHost);
  }

  function renderSatellitesList(host) {
    if (!host || !state.data) return;
    clearNode(host);
    var all = state.data.satellites || [];
    var rows = filterSatellites(all, {
      pt: state.pt, ownership: state.satOwn, orbit: state.satOrbit, mission: state.satMission, arcticOnly: state.satArctic, q: state.satQuery
    });
    var countEl = document.getElementById("atlas-sat-count");
    if (countEl) {
      countEl.textContent = t(
        "Showing " + rows.length + " of " + all.length + " satellites & constellations",
        "Affichage de " + rows.length + " sur " + all.length + " satellites et constellations"
      );
    }
    if (!rows.length) {
      host.appendChild(el("p", { class: "atlas-empty" }, t("No satellites match the active filters.", "Aucun satellite ne correspond aux filtres actifs.")));
      return;
    }

    if (state.satView === "cards") {
      var grid = el("div", { class: "atlas-card-grid" });
      rows.forEach(function (s) {
        var badges = [
          el("li", { class: ownershipPillClass(s.ownership) }, labelPair(SAT_OWNERSHIP_LABELS, s.ownership)),
          el("li", { class: "atlas-pill" }, s.orbit),
          el("li", { class: "atlas-pill atlas-pill--" + s.status }, labelPair(STATUS_LABELS, s.status))
        ];
        if (s.arctic_capable) {
          badges.push(el("li", { class: "atlas-pill atlas-pill--arctic" }, t("Arctic 65°N+", "Arctique 65°N+")));
        }
        var detBtn = el("button", { type: "button", class: "btn btn-small btn-secondary", "aria-label": t("Details for ", "Détails pour ") + s.name }, t("Details", "Détails"));
        detBtn.addEventListener("click", function () { openSatellite(s); });
        var safe = safeHttpsUrl(s.official_url);
        grid.appendChild(el("article", { class: "atlas-card" }, [
          el("div", { class: "atlas-card-head" }, el("h3", { class: "atlas-card-title" }, s.name)),
          el("p", { class: "atlas-card-meta" }, s.operator + " · " + s.orbit_detail),
          el("p", { class: "atlas-card-body" }, isFr() ? s.business_use_fr : s.business_use_en),
          el("p", { class: "atlas-card-meta" }, labelPair(SAT_MISSION_LABELS, s.mission_category) + " · " + (s.frequency_bands || []).join(", ")),
          el("ul", { class: "atlas-badges" }, badges),
          el("div", { class: "atlas-card-foot" }, [
            detBtn,
            safe ? extLink(safe, t("Official", "Officiel"), "btn-link", s.name) : null
          ])
        ]));
      });
      host.appendChild(grid);
      return;
    }

    var captionId = "atlas-sat-caption";
    var tbody = el("tbody");
    rows.forEach(function (s) {
      var btn = el("button", { type: "button", class: "atlas-row-btn" }, s.name);
      btn.addEventListener("click", function () { openSatellite(s); });
      var safe = safeHttpsUrl(s.official_url);
      tbody.appendChild(el("tr", null, [
        el("th", { scope: "row" }, [
          btn,
          el("span", { class: "atlas-subtext" }, s.operator)
        ]),
        el("td", { "data-label": t("Ownership / ISED", "Propriété / ISDE") }, [
          el("span", { class: ownershipPillClass(s.ownership) }, labelPair(SAT_OWNERSHIP_LABELS, s.ownership)),
          el("span", { class: "atlas-subtext" }, labelPair(SAT_ISED_LABELS, s.ised_status))
        ]),
        el("td", { "data-label": t("Orbit & Slot", "Orbite et position") }, [
          s.orbit,
          el("span", { class: "atlas-subtext" }, s.orbit_detail)
        ]),
        el("td", { "data-label": t("Mission & Bands", "Mission et bandes") }, [
          labelPair(SAT_MISSION_LABELS, s.mission_category),
          el("span", { class: "atlas-subtext" }, (s.frequency_bands || []).join(", "))
        ]),
        el("td", { "data-label": t("Arctic", "Arctique") }, s.arctic_capable ? el("span", { class: "atlas-pill atlas-pill--arctic" }, t("65°N+ Yes", "65°N+ Oui")) : "—"),
        el("td", { "data-label": t("Status", "Statut") }, el("span", { class: "atlas-pill atlas-pill--" + s.status }, labelPair(STATUS_LABELS, s.status))),
        el("td", { "data-label": t("Source", "Source") }, safe ? extLink(safe, t("Official", "Officiel"), "", s.name) : "—")
      ]));
    });

    host.appendChild(el("div", {
      class: "atlas-table-wrap",
      tabindex: "0",
      role: "region",
      "aria-labelledby": captionId
    }, el("table", { class: "atlas-table" }, [
      el("caption", { id: captionId }, t("Canadian Sovereign, ISED-Approved Foreign & Shared Public Utility Satellites", "Satellites souverains canadiens, étrangers approuvés ISDE et services publics partagés")),
      el("thead", null, el("tr", null, [
        el("th", { scope: "col" }, t("Satellite / Operator", "Satellite / Opérateur")),
        el("th", { scope: "col" }, t("Ownership / ISED", "Propriété / ISDE")),
        el("th", { scope: "col" }, t("Orbit & Slot", "Orbite et position")),
        el("th", { scope: "col" }, t("Mission & Bands", "Mission et bandes")),
        el("th", { scope: "col" }, t("Arctic", "Arctique")),
        el("th", { scope: "col" }, t("Status", "Statut")),
        el("th", { scope: "col" }, t("Source", "Source"))
      ])),
      tbody
    ])));
  }

  function renderSpacecraftView(inner) {
    if (state.tleLoading) {
      inner.appendChild(el("p", { class: "atlas-empty" }, t("Loading live NORAD TLE orbital elements catalog...", "Chargement du catalogue orbital NORAD TLE...")));
      return;
    }
    if (state.tleError || !state.tleData) {
      inner.appendChild(el("p", { class: "atlas-empty" }, t("Unable to load satellites-tle.json right now. Try refreshing or switch to Programs & Regulatory Index.", "Impossible de charger satellites-tle.json pour le moment.")));
      return;
    }

    var bundles = Array.isArray(state.tleData.bundles) ? state.tleData.bundles : [];
    var bundleLinks = bundles.map(function (b) {
      var p = typeof b.path === "string" && SAFE_TLE_BUNDLE_RE.test(b.path) ? b.path : null;
      if (!p) return null;
      return el("a", { href: p, download: b.filename || "", class: "btn btn-small btn-secondary" }, b.label + " (" + Number(b.count || 0).toLocaleString() + " .tle)");
    });

    inner.appendChild(el("section", { class: "atlas-tle-strip", "aria-label": t("Live TLE Downloads", "Téléchargements TLE en direct") }, [
      el("div", { class: "atlas-card-head" }, [
        el("h3", { class: "atlas-card-title" }, t("Live NORAD TLE Downloads & Orbital Catalog", "Téléchargements NORAD TLE et catalogue orbital")),
        el("span", { class: "atlas-pill atlas-pill--operating" }, String(state.tleData.generated_at || ""))
      ]),
      el("p", { class: "atlas-card-meta" }, t("Source: ", "Source : ") + String(state.tleData.source || "CelesTrak NORAD GP") + " · " + t("Standard 3-line TLE bundles for SGP4/Skyfield/satellite.js tracking, refreshed automatically twice daily.", "Fichiers TLE standard à 3 lignes pour le suivi SGP4, actualisés deux fois par jour.")),
      el("div", { class: "atlas-tle-links" }, bundleLinks)
    ]));

    var progLabels = state.tleData.programs || {};
    var progKeys = Object.keys(progLabels).sort(function (a, b) {
      return String(progLabels[a]).localeCompare(String(progLabels[b]));
    });

    var searchId = "atlas-tle-search";
    var searchInput = el("input", {
      id: searchId,
      type: "search",
      value: state.satQuery,
      placeholder: t("ANIK, RCM-1, 44323, GHGSAT, STARLINK...", "ANIK, RCM-1, 44323, GHGSAT, STARLINK...")
    });
    searchInput.addEventListener("input", function () {
      state.satQuery = searchInput.value;
      state.tlePage = 1;
      syncHash();
      renderSpacecraftList(listHost);
    });

    var progSel = el("select", { id: "atlas-tle-prog" }, [
      el("option", { value: "all", selected: state.tleProgram === "all" }, t("All fleets & programs", "Toutes les flottes"))
    ].concat(progKeys.map(function (k) {
      return el("option", { value: k, selected: state.tleProgram === k }, String(progLabels[k]));
    })));
    progSel.addEventListener("change", function () {
      state.tleProgram = progSel.value;
      state.tlePage = 1;
      syncHash();
      renderSpacecraftList(listHost);
    });

    var ownSel = el("select", { id: "atlas-tle-own" }, [
      el("option", { value: "all", selected: state.satOwn === "all" }, t("All ownership types", "Tous les types"))
    ].concat(Object.keys(SAT_OWNERSHIP_LABELS).map(function (k) {
      return el("option", { value: k, selected: state.satOwn === k }, labelPair(SAT_OWNERSHIP_LABELS, k));
    })));
    ownSel.addEventListener("change", function () {
      state.satOwn = ownSel.value;
      state.tlePage = 1;
      syncHash();
      renderSpacecraftList(listHost);
    });

    var orbitSel = el("select", { id: "atlas-tle-orbit" }, [
      el("option", { value: "all", selected: state.satOrbit === "all" }, t("All orbits", "Toutes les orbites")),
      el("option", { value: "LEO", selected: state.satOrbit === "LEO" }, "LEO"),
      el("option", { value: "MEO", selected: state.satOrbit === "MEO" }, "MEO"),
      el("option", { value: "GEO", selected: state.satOrbit === "GEO" }, "GEO"),
      el("option", { value: "HEO", selected: state.satOrbit === "HEO" }, "HEO")
    ]);
    orbitSel.addEventListener("change", function () {
      state.satOrbit = orbitSel.value;
      state.tlePage = 1;
      syncHash();
      renderSpacecraftList(listHost);
    });

    var hideSlCheck = el("input", { id: "atlas-tle-hide-starlink", type: "checkbox", checked: state.tleHideStarlink });
    hideSlCheck.addEventListener("change", function () {
      state.tleHideStarlink = hideSlCheck.checked;
      state.tlePage = 1;
      syncHash();
      renderSpacecraftList(listHost);
    });

    inner.appendChild(el("div", { class: "atlas-controls" }, [
      el("div", { class: "atlas-field atlas-field--search" }, [
        el("label", { for: searchId }, t("Search spacecraft or NORAD ID", "Rechercher un satellite ou ID NORAD")),
        searchInput
      ]),
      el("div", { class: "atlas-field" }, [
        el("label", { for: "atlas-tle-prog" }, t("Fleet / Program", "Flotte / Programme")),
        progSel
      ]),
      el("div", { class: "atlas-field" }, [
        el("label", { for: "atlas-tle-own" }, t("Ownership", "Propriété")),
        ownSel
      ]),
      el("div", { class: "atlas-field" }, [
        el("label", { for: "atlas-tle-orbit" }, t("Orbit", "Orbite")),
        orbitSel
      ]),
      el("label", { class: "atlas-check", for: "atlas-tle-hide-starlink" }, [
        hideSlCheck,
        el("span", null, t("Hide Starlink", "Masquer Starlink"))
      ])
    ]));

    var countEl = el("p", { class: "results-count", id: "atlas-tle-count", "aria-live": "polite" });
    var dlTleBtn = el("button", { type: "button", class: "btn btn-small btn-primary" }, t("Download Filtered .TLE", "Télécharger .TLE filtré"));
    dlTleBtn.addEventListener("click", function () {
      var rows = filterSpacecraft(state.tleRows, {
        q: state.satQuery, program: state.tleProgram, ownership: state.satOwn, orbit: state.satOrbit, hideStarlink: state.tleHideStarlink, programLabels: progLabels
      });
      downloadFile("eyeeh-filtered-satellites.tle", rows.map(formatTleBlock).join(""), "text/plain;charset=utf-8");
    });
    var csvBtn = el("button", { type: "button", class: "btn btn-small btn-secondary" }, t("Export CSV", "Exporter CSV"));
    csvBtn.addEventListener("click", function () {
      var rows = filterSpacecraft(state.tleRows, {
        q: state.satQuery, program: state.tleProgram, ownership: state.satOwn, orbit: state.satOrbit, hideStarlink: state.tleHideStarlink, programLabels: progLabels
      });
      var hdr = ["norad_id", "intl_des", "name", "program_id", "owner", "ownership", "orbit", "epoch", "inc_deg", "period_min", "apogee_km", "perigee_km", "tle1", "tle2"];
      var lines = [hdr.map(csvCell).join(",")];
      rows.forEach(function (s) {
        lines.push([s.norad_id, s.intl_des, s.name, s.program_id, s.owner, s.ownership, s.orbit, s.epoch, s.inc_deg, s.period_min, s.apogee_km, s.perigee_km, s.tle1, s.tle2].map(csvCell).join(","));
      });
      downloadFile("eyeeh-spacecraft-tle.csv", lines.join("\n") + "\n", "text/csv;charset=utf-8");
    });

    inner.appendChild(el("div", { class: "atlas-results-bar" }, [
      countEl,
      el("div", { class: "atlas-actions" }, [dlTleBtn, csvBtn])
    ]));

    var listHost = el("div", { id: "atlas-tle-list" });
    inner.appendChild(listHost);
    renderSpacecraftList(listHost);
  }

  function renderSpacecraftList(host, focusDir) {
    if (!host || !state.tleData) return;
    clearNode(host);
    var progLabels = state.tleData.programs || {};
    var filtered = filterSpacecraft(state.tleRows, {
      q: state.satQuery, program: state.tleProgram, ownership: state.satOwn, orbit: state.satOrbit, hideStarlink: state.tleHideStarlink, programLabels: progLabels
    });
    var totalPages = Math.max(1, Math.ceil(filtered.length / TLE_PAGE_SIZE));
    if (state.tlePage > totalPages) state.tlePage = totalPages;
    if (state.tlePage < 1) state.tlePage = 1;
    var start = (state.tlePage - 1) * TLE_PAGE_SIZE;
    var pageRows = filtered.slice(start, start + TLE_PAGE_SIZE);

    var countEl = document.getElementById("atlas-tle-count");
    if (countEl) {
      countEl.textContent = filtered.length
        ? t("Showing " + (start + 1) + "–" + (start + pageRows.length) + " of " + filtered.length.toLocaleString() + " spacecraft (" + state.tleRows.length.toLocaleString() + " total)", "Affichage " + (start + 1) + "–" + (start + pageRows.length) + " sur " + filtered.length.toLocaleString() + " satellites")
        : t("0 of " + state.tleRows.length.toLocaleString() + " spacecraft match", "0 satellite correspondant");
    }
    if (!pageRows.length) {
      host.appendChild(el("p", { class: "atlas-empty" }, t("No spacecraft match the active filters.", "Aucun satellite ne correspond aux filtres actifs.")));
      return;
    }

    var tbody = el("tbody");
    pageRows.forEach(function (s) {
      var nameBtn = el("button", { type: "button", class: "atlas-row-btn" }, s.name);
      nameBtn.addEventListener("click", function () { openSpacecraft(s); });
      var inspBtn = el("button", { type: "button", class: "btn btn-small btn-secondary", "aria-label": t("Inspect TLE for ", "Inspecter le TLE de ") + s.name }, t("Inspect", "Détails"));
      inspBtn.addEventListener("click", function () { openSpacecraft(s); });
      var dlOneBtn = el("button", { type: "button", class: "btn btn-small btn-secondary", "aria-label": t("Download .tle for ", "Télécharger .tle pour ") + s.name }, ".tle");
      dlOneBtn.addEventListener("click", function () {
        downloadFile("norad-" + s.norad_id + ".tle", formatTleBlock(s), "text/plain;charset=utf-8");
      });
      tbody.appendChild(el("tr", null, [
        el("th", { scope: "row" }, [
          nameBtn,
          el("span", { class: "atlas-subtext" }, String(progLabels[s.program_id] || s.program_id))
        ]),
        el("td", { "data-label": t("NORAD / COSPAR", "NORAD / COSPAR") }, [
          el("span", { class: "atlas-mono" }, String(s.norad_id)),
          el("span", { class: "atlas-subtext atlas-mono" }, s.intl_des || "—")
        ]),
        el("td", { "data-label": t("Ownership", "Propriété") }, el("span", { class: ownershipPillClass(s.ownership) }, labelPair(SAT_OWNERSHIP_LABELS, s.ownership))),
        el("td", { "data-label": t("Orbit & Altitude", "Orbite et altitude") }, [
          s.orbit + " · " + s.inc_deg.toFixed(1) + "°",
          el("span", { class: "atlas-subtext" }, Math.round(s.perigee_km).toLocaleString() + "–" + Math.round(s.apogee_km).toLocaleString() + " km")
        ]),
        el("td", { "data-label": t("Period & Epoch", "Période et époque") }, [
          s.period_min.toFixed(1) + " min",
          el("span", { class: "atlas-subtext atlas-mono" }, s.epoch)
        ]),
        el("td", { "data-label": "TLE" }, el("div", { class: "atlas-actions" }, [inspBtn, dlOneBtn]))
      ]));
    });

    var captionId = "atlas-tle-caption";
    host.appendChild(el("div", {
      class: "atlas-table-wrap",
      tabindex: "0",
      role: "region",
      "aria-labelledby": captionId
    }, el("table", { class: "atlas-table" }, [
      el("caption", { id: captionId }, t("Individual Canadian & Business-Utilized Spacecraft with NORAD TLE Orbital Elements", "Satellites individuels avec éléments orbitaux NORAD TLE")),
      el("thead", null, el("tr", null, [
        el("th", { scope: "col" }, t("Spacecraft / Program", "Satellite / Programme")),
        el("th", { scope: "col" }, t("NORAD / COSPAR", "NORAD / COSPAR")),
        el("th", { scope: "col" }, t("Ownership", "Propriété")),
        el("th", { scope: "col" }, t("Orbit & Altitude", "Orbite et altitude")),
        el("th", { scope: "col" }, t("Period & Epoch", "Période et époque")),
        el("th", { scope: "col" }, "TLE")
      ])),
      tbody
    ])));

    if (totalPages > 1) {
      var prevBtn = el("button", { type: "button", class: "btn btn-small btn-secondary", "data-tle-dir": "prev", disabled: state.tlePage <= 1 }, t("Previous", "Précédent"));
      var nextBtn = el("button", { type: "button", class: "btn btn-small btn-secondary", "data-tle-dir": "next", disabled: state.tlePage >= totalPages }, t("Next", "Suivant"));
      prevBtn.addEventListener("click", function () { state.tlePage -= 1; renderSpacecraftList(host, "prev"); });
      nextBtn.addEventListener("click", function () { state.tlePage += 1; renderSpacecraftList(host, "next"); });
      host.appendChild(el("nav", { class: "atlas-pager", "aria-label": t("Spacecraft pagination", "Pagination des satellites") }, [
        prevBtn,
        el("span", { class: "results-count" }, t("Page " + state.tlePage + " of " + totalPages, "Page " + state.tlePage + " sur " + totalPages)),
        nextBtn
      ]));
      if (focusDir) {
        var pref = focusDir === "next" ? nextBtn : prevBtn;
        var alt = focusDir === "next" ? prevBtn : nextBtn;
        var tgt = !pref.disabled ? pref : (!alt.disabled ? alt : null);
        if (tgt && typeof tgt.focus === "function") tgt.focus();
      }
    }
  }

  function renderAll(focusPt) {
    renderCartogram(focusPt);
    renderFacilities();
    renderNetworks();
    renderSatellites();
    renderGrids();
    renderCorridors();
    renderResources();
  }

  function wireControls() {
    var lbtns = document.querySelectorAll("[data-lang-choice]");
    for (var i = 0; i < lbtns.length; i += 1) {
      lbtns[i].addEventListener("click", function (ev) {
        var next = ev.currentTarget.getAttribute("data-lang-choice");
        state.lang = next === "fr" ? "fr" : "en";
        try { localStorage.setItem(LANG_STORAGE_KEY, state.lang); } catch (_e) {}
        applyI18n();
      });
    }
    var tbtns = document.querySelectorAll("[data-theme-choice]");
    for (var j = 0; j < tbtns.length; j += 1) {
      tbtns[j].addEventListener("click", function (ev) {
        applyTheme(ev.currentTarget.getAttribute("data-theme-choice"));
      });
    }
    var clearPtBtn = document.getElementById("atlas-clear-pt-btn");
    if (clearPtBtn) {
      clearPtBtn.addEventListener("click", function () {
        state.pt = "ALL";
        syncHash();
        renderAll();
        announce(t("Showing all Canada", "Affichage : tout le Canada"));
      });
    }

    var tabList = document.getElementById("atlas-tablist");
    var tabs = document.querySelectorAll("#atlas-tablist [role='tab']");
    for (var k = 0; k < tabs.length; k += 1) {
      tabs[k].addEventListener("click", function (ev) {
        selectTab(ev.currentTarget.getAttribute("data-tab"), { scrollTab: true });
      });
    }
    if (tabList) {
      tabList.addEventListener("keydown", function (ev) {
        var idx = VALID_TABS.indexOf(state.tab);
        if (idx === -1) return;
        if (ev.key === "ArrowRight") {
          ev.preventDefault();
          selectTab(VALID_TABS[(idx + 1) % VALID_TABS.length], { focusTab: true, scrollTab: true });
        } else if (ev.key === "ArrowLeft") {
          ev.preventDefault();
          selectTab(VALID_TABS[(idx - 1 + VALID_TABS.length) % VALID_TABS.length], { focusTab: true, scrollTab: true });
        } else if (ev.key === "Home") {
          ev.preventDefault();
          selectTab(VALID_TABS[0], { focusTab: true, scrollTab: true });
        } else if (ev.key === "End") {
          ev.preventDefault();
          selectTab(VALID_TABS[VALID_TABS.length - 1], { focusTab: true, scrollTab: true });
        }
      });
    }

    // Sync hidden="until-found" find-in-page activation
    VALID_TABS.forEach(function (tabName) {
      var panel = document.getElementById("panel-" + tabName);
      if (panel) {
        panel.addEventListener("beforematch", function () {
          selectTab(tabName, { scrollTab: true });
        });
      }
    });

    // Native <dialog> close + light-dismiss backdrop click
    var dialog = document.getElementById("atlas-detail-dialog");
    var closeBtn = document.getElementById("atlas-dialog-close");
    if (closeBtn && dialog) {
      closeBtn.addEventListener("click", function () { closeDetailDialog(dialog); });
    }
    if (dialog) {
      dialog.addEventListener("click", function (ev) {
        if (ev.target === dialog) closeDetailDialog(dialog);
      });
    }

    // '/' keyboard shortcut focuses the active tab's search input (respects WCAG 2.1.4 disable toggle)
    document.addEventListener("keydown", function (ev) {
      if (isShortcutsDisabled()) return;
      if (ev.key !== "/" || ev.ctrlKey || ev.metaKey || ev.altKey) return;
      var tag = (ev.target && ev.target.tagName) ? ev.target.tagName.toLowerCase() : "";
      if (tag === "input" || tag === "textarea" || tag === "select") return;
      var targetId = state.tab === "facilities" ? "atlas-fac-search" : (state.tab === "networks" ? "atlas-net-search" : (state.tab === "satellites" ? (state.satMode === "spacecraft" ? "atlas-tle-search" : "atlas-sat-search") : (state.tab === "resources" ? "atlas-res-search" : "")));
      if (!targetId) return;
      var inp = document.getElementById(targetId);
      if (inp) {
        ev.preventDefault();
        inp.focus();
      }
    });

    if (typeof window.addEventListener === "function") {
      window.addEventListener("hashchange", function () {
        applyParsedHash(parseHash(window.location.hash));
        selectTab(state.tab, { updateHash: false });
        if (state.data) renderAll();
      });
    }
  }

  function applyParsedHash(parsed) {
    state.tab = parsed.tab;
    state.pt = parsed.pt;
    if (parsed.tab === "facilities") {
      state.facCat = parsed.cat;
      state.facStatus = parsed.status;
      state.facCaOnly = parsed.caOnly;
      state.facView = parsed.view;
      state.facQuery = parsed.q;
    } else if (parsed.tab === "networks") {
      state.netCat = parsed.cat;
      state.netStatus = parsed.status;
      state.netQuery = parsed.q;
    } else if (parsed.tab === "satellites") {
      state.satMission = parsed.cat;
      state.satOwn = parsed.own;
      state.satOrbit = parsed.orbit;
      state.satArctic = parsed.arctic;
      state.satMode = parsed.mode;
      state.tleProgram = parsed.prog || "all";
      state.tleHideStarlink = Boolean(parsed.nosl);
      state.satView = parsed.view;
      state.satQuery = parsed.q;
    } else if (parsed.tab === "resources") {
      state.resCat = parsed.cat;
      state.resQuery = parsed.q;
    }
  }

  function updateKpiCounters(doc) {
    var kpiIds = {
      "atlas-kpi-facilities": doc && Array.isArray(doc.facilities) ? String(doc.facilities.length) : "\u2014",
      "atlas-kpi-networks": doc && Array.isArray(doc.physical_networks) ? String(doc.physical_networks.length) : "\u2014",
      "atlas-kpi-satellites": doc && Array.isArray(doc.satellites) ? String(doc.satellites.length) : "\u2014",
      "atlas-kpi-grids": doc && Array.isArray(doc.grid_profiles) ? String(doc.grid_profiles.length) : "\u2014",
      "atlas-kpi-resources": doc && Array.isArray(doc.external_resources) ? String(doc.external_resources.length) : "\u2014"
    };
    Object.keys(kpiIds).forEach(function (id) {
      var elNode = document.getElementById(id);
      if (elNode) elNode.textContent = kpiIds[id];
    });
  }

  function init() {
    try {
      var savedLang = localStorage.getItem(LANG_STORAGE_KEY);
      if (savedLang === "fr" || savedLang === "en") state.lang = savedLang;
      var savedTheme = localStorage.getItem(THEME_STORAGE_KEY);
      if (savedTheme === "light" || savedTheme === "dark" || savedTheme === "system") state.theme = savedTheme;
    } catch (_e) {}

    applyParsedHash(parseHash(window.location.hash));

    applyTheme(state.theme);
    mountShortcutsToggle();
    applyI18n();
    selectTab(state.tab, { updateHash: false });
    wireControls();

    fetch(resolveAtlasDataUrl(), makeFetchOptions(15000))
      .then(function (res) {
        if (!res.ok) throw new Error("HTTP " + res.status);
        return res.json();
      })
      .then(function (doc) {
        state.data = doc;
        var upd = document.getElementById("atlas-updated");
        if (upd && doc.snapshot_date) upd.textContent = String(doc.snapshot_date);
        updateKpiCounters(doc);
        renderAll();
      })
      .catch(function () {
        updateKpiCounters(null);
        var errEl = document.getElementById("atlas-error");
        if (errEl) errEl.hidden = false;
      });
  }

  globalThis.__EYEEH_ATLAS_APP__ = {
    downloadFile: downloadFile,
    openDetailDialog: openDetailDialog,
    openSpacecraft: openSpacecraft,
    ensureTleLoaded: ensureTleLoaded,
    init: init,
    setLang: function (lang) { state.lang = lang === "fr" ? "fr" : "en"; }
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
