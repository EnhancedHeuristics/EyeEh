import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import vm from "node:vm";

type IntelPure = {
  safeHttpsUrl: (raw: unknown) => string | null;
  safeHref: (raw: unknown) => string | null;
  csvCell: (raw: unknown) => string;
  el: (tag: string, attrs?: Record<string, unknown> | null, children?: unknown) => {
    tagName: string;
    attrs: Record<string, string>;
  };
  parseHash: (h: string) => { tab: string; sector: string; pt: string; topic: string; q: string };
  filterEntities: (list: Array<Record<string, unknown>>, opts?: Record<string, unknown>) => Array<Record<string, unknown>>;
  filterCases: (list: Array<Record<string, unknown>>, opts?: Record<string, unknown>) => Array<Record<string, unknown>>;
  resolveEntitiesUrl: (candidate?: string) => string;
  resolveLitigationUrl: (candidate?: string) => string;
};

type DomEl = {
  tagName: string;
  attrs: Record<string, string>;
  children: DomEl[];
  textContent: string;
  value: string;
  checked: boolean;
  disabled: boolean;
  hidden: boolean;
  selected: boolean;
  firstChild: DomEl | null;
  listeners: Record<string, Array<(ev?: unknown) => void>>;
  setAttribute: (k: string, v: string) => void;
  getAttribute: (k: string) => string | null;
  removeAttribute: (k: string) => void;
  addEventListener: (ev: string, fn: (ev?: unknown) => void) => void;
  removeChild: (c: DomEl) => void;
  appendChild: (c: DomEl) => DomEl;
  focus: () => void;
};

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");
const JS_PATH = join(REPO_ROOT, "site", "assets", "js", "intelligence.js");

function loadPure(): IntelPure {
  const code = readFileSync(JS_PATH, "utf8");
  const sandbox: Record<string, unknown> = {
    URL,
    URLSearchParams,
    Date,
    Number,
    Math,
    String,
    Array,
    Object,
    Promise,
    document: {
      createElement(tag: string) {
        return {
          tagName: tag.toUpperCase(),
          attrs: {} as Record<string, string>,
          children: [] as unknown[],
          setAttribute(k: string, v: string) {
            this.attrs[k] = v;
          },
          appendChild(c: unknown) {
            this.children.push(c);
            return c;
          },
        };
      },
      createTextNode(text: string) {
        return { tagName: "#TEXT", textContent: text };
      },
    },
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox, { filename: "intelligence.js" });
  const api = sandbox.__EYEEH_INTEL_PURE__ as IntelPure | undefined;
  assert.ok(api, "Expected globalThis.__EYEEH_INTEL_PURE__");
  return api;
}

function createIntelAppSandbox(
  fetchImpl: (url: string, init: Record<string, unknown>) => Promise<unknown>,
  opts?: { mainAttrs?: Record<string, string>; withAbortTimeout?: boolean },
) {
  const code = readFileSync(JS_PATH, "utf8");
  const elementsById = new Map<string, DomEl>();
  let focusedEl: DomEl | null = null;

  const makeEl = (tag: string, id?: string): DomEl => {
    const node: DomEl = {
      tagName: tag.toUpperCase(),
      attrs: id ? { id } : {},
      children: [],
      textContent: "",
      value: "",
      checked: false,
      disabled: false,
      hidden: false,
      selected: false,
      get firstChild() {
        return this.children[0] ?? null;
      },
      listeners: {},
      setAttribute(k: string, v: string) {
        this.attrs[k] = v;
        if (k === "id" && v) elementsById.set(v, this);
      },
      getAttribute(k: string) {
        return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null;
      },
      removeAttribute(k: string) {
        delete this.attrs[k];
      },
      addEventListener(ev: string, fn: (ev?: unknown) => void) {
        this.listeners[ev] = this.listeners[ev] || [];
        this.listeners[ev].push(fn);
      },
      removeChild(c: DomEl) {
        const idx = this.children.indexOf(c);
        if (idx !== -1) this.children.splice(idx, 1);
      },
      appendChild(c: DomEl) {
        this.children.push(c);
        return c;
      },
      focus() {
        focusedEl = this;
      },
    };
    if (id) elementsById.set(id, node);
    return node;
  };

  const collectAll = (root: DomEl): DomEl[] => {
    const out: DomEl[] = [root];
    for (const ch of root.children) out.push(...collectAll(ch));
    return out;
  };
  const allText = (root: DomEl): string => collectAll(root).map((n) => n.textContent || "").join(" ");

  const rootEl = makeEl("html");
  const mainEl = makeEl("main", "main-content");
  if (opts?.mainAttrs) {
    for (const [k, v] of Object.entries(opts.mainAttrs)) {
      mainEl.setAttribute(k, v);
    }
  }
  const kpiGrid = makeEl("div");
  kpiGrid.setAttribute("class", "kb-kpi-grid");
  makeEl("div", "intel-tablist");

  const kpiDefaults: Record<string, string> = {
    "intel-kpi-entities": "3,280",
    "intel-kpi-impacted": "1",
    "intel-kpi-cases": "216",
    "intel-kpi-sources": "26 / 30",
    "intel-updated": "2026-12-25",
  };
  for (const [id, text] of Object.entries(kpiDefaults)) {
    const elNode = makeEl("p", id);
    elNode.textContent = text;
  }

  const errEl = makeEl("div", "intel-error");
  errEl.hidden = true;
  makeEl("section", "panel-entities");
  const litPanel = makeEl("section", "panel-litigation");
  litPanel.hidden = true;
  const srcPanel = makeEl("section", "panel-sources");
  srcPanel.hidden = true;

  const tabButtons = ["entities", "litigation", "sources"].map((tab) => {
    const btn = makeEl("button", `tab-${tab}`);
    btn.setAttribute("class", "kb-tab");
    btn.setAttribute("data-tab", tab);
    btn.setAttribute("data-i18n", `tab_${tab}`);
    return btn;
  });

  const langButtons = ["en", "fr"].map((lc) => {
    const btn = makeEl("button");
    btn.setAttribute("data-lang-choice", lc);
    return btn;
  });

  const doc = {
    readyState: "loading",
    documentElement: rootEl,
    createElement: (tag: string) => makeEl(tag),
    createTextNode: (txt: string): DomEl => ({
      tagName: "#TEXT",
      attrs: {},
      children: [],
      textContent: txt,
      value: "",
      checked: false,
      disabled: false,
      hidden: false,
      selected: false,
      firstChild: null,
      listeners: {},
      setAttribute() {},
      getAttribute() { return null; },
      removeAttribute() {},
      addEventListener() {},
      removeChild() {},
      appendChild(c: DomEl) { return c; },
      focus() {},
    }),
    getElementById: (id: string) => elementsById.get(id) ?? null,
    querySelector: (sel: string) => (sel === ".kb-kpi-grid" ? kpiGrid : null),
    querySelectorAll: (sel: string) => {
      if (sel === ".kb-tab") return tabButtons;
      if (sel === "[data-lang-choice]") return langButtons;
      if (sel === "[data-i18n]") return tabButtons;
      return [];
    },
    addEventListener: () => {},
  };

  const winListeners: Record<string, Array<() => void>> = {};
  const winObj = {
    location: { hash: "" },
    history: { replaceState: () => {} },
    addEventListener: (ev: string, fn: () => void) => {
      winListeners[ev] = winListeners[ev] || [];
      winListeners[ev].push(fn);
    },
    setTimeout,
  };

  const sandbox: Record<string, unknown> = {
    URL,
    URLSearchParams,
    AbortSignal: opts?.withAbortTimeout === false ? {} : AbortSignal,
    Date,
    Number,
    Math,
    String,
    Array,
    Object,
    Boolean,
    RegExp,
    Error,
    Promise,
    JSON,
    setTimeout,
    clearTimeout,
    fetch: fetchImpl,
    localStorage: { getItem: () => null, setItem: () => {} },
    window: winObj,
    document: doc,
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox, { filename: "intelligence.js" });

  return {
    app: sandbox.__EYEEH_INTEL_APP__ as {
      applyLang: (choice: string) => void;
      boot: () => Promise<void>;
    },
    elementsById,
    tabButtons,
    collectAll,
    allText,
    getFocused: () => focusedEl,
    triggerHashChange: (nextHash: string) => {
      winObj.location.hash = nextHash;
      for (const fn of winListeners.hashchange || []) fn();
    },
  };
}

describe("EyeEh /intelligence/ frontend", () => {
  it("enforces Zero-XSS helpers, safeHref control/backslash rejection, CSV neutralization, filters, hash parsing, and i18n parity", () => {
    const api = loadPure();
    assert.equal(api.safeHttpsUrl("https://www.canlii.org/en/"), "https://www.canlii.org/en/");
    assert.equal(api.safeHttpsUrl("javascript:alert(1)"), null);
    assert.equal(api.safeHttpsUrl("https://127.0.0.1/"), null);
    assert.equal(api.safeHttpsUrl("https://1.2.3.4/"), null);
    assert.equal(api.safeHttpsUrl("https://100.64.0.1/"), null);
    assert.equal(api.safeHttpsUrl("https://intranet/"), null);
    assert.equal(api.safeHttpsUrl("https://foo.localhost/"), null);
    assert.equal(api.safeHttpsUrl("https://foo.internal/"), null);

    // safeHref & el() href hardening against ASCII control chars and backslashes
    assert.equal(api.safeHref(" #tab=litigation "), "#tab=litigation");
    assert.equal(api.safeHref("/knowledge/registries/"), "/knowledge/registries/");
    assert.equal(api.safeHref("https://www.canlii.org/en/"), "https://www.canlii.org/en/");
    assert.equal(api.safeHref("#tab\nlitigation"), null);
    assert.equal(api.safeHref("#tab\rlitigation"), null);
    assert.equal(api.safeHref("#tab\x00litigation"), null);
    assert.equal(api.safeHref("#tab\x7flitigation"), null);
    assert.equal(api.safeHref("#tab\\litigation"), null);
    assert.equal(api.safeHref("/intelligence\\evil"), null);
    assert.equal(api.safeHref("/\\evil.example/"), null);
    assert.equal(api.safeHref("//evil.example/"), null);
    assert.equal(api.safeHref("javascript:alert(1)"), null);

    assert.equal(api.csvCell("=SUM(A1)"), "\"'=SUM(A1)\"");
    assert.throws(() => api.el("script", null, "x"));
    assert.throws(() => api.el("div", { onclick: "x()" }));
    assert.throws(() => api.el("a", { href: "/\\evil.example/" }));
    assert.throws(() => api.el("a", { href: "#tab\nfoo" }));
    assert.throws(() => api.el("a", { href: "#tab\\foo" }));

    assert.equal(api.resolveEntitiesUrl("/assets/data/entities-index.json?v=1a2b3c4d"), "/assets/data/entities-index.json?v=1a2b3c4d");
    assert.equal(api.resolveEntitiesUrl("https://evil.example/entities.json"), "/assets/data/entities-index.json");
    assert.equal(api.resolveLitigationUrl("/assets/data/litigation-feed.json?v=deadbeef"), "/assets/data/litigation-feed.json?v=deadbeef");
    assert.equal(api.resolveLitigationUrl("//evil.example/lit.json"), "/assets/data/litigation-feed.json");

    const h = api.parseHash("#tab=litigation&topic=data_breach&pt=on&q=bank");
    assert.equal(h.tab, "litigation");
    assert.equal(h.topic, "data_breach");
    assert.equal(h.pt, "ON");
    assert.equal(h.q, "bank");

    const ents = [
      { name: "Example Bank", sector: "financial-services", jurisdiction: "CA", jurisdictions: ["CA"], impact_score: 22, registry_source: "osfi_frfi", asns: [], lei: "549300HGQ43STJLLP808", sec_cik: "0001000275", tickers: ["RY"] },
      { name: "Quiet ISP", sector: "telecom-msp", jurisdiction: "BC", jurisdictions: ["BC"], impact_score: 0, registry_source: "eyeeh_networks", asns: [12345] },
    ];
    assert.equal(api.filterEntities(ents, { impactedOnly: true }).length, 1);
    assert.equal(api.filterEntities(ents, { q: "12345" }).length, 1);
    assert.equal(api.filterEntities(ents, { q: "549300HGQ43STJLLP808" }).length, 1);
    assert.equal(api.filterEntities(ents, { q: "0001000275" }).length, 1);
    assert.equal(api.filterEntities(ents, { q: "RY" }).length, 1);

    const cases = [
      { title: "Bank breach case", summary: "PIPEDA", citation: "2026 ONCA 1", court_name: "ONCA", jurisdiction: "ON", topic_tags: ["data_breach"], matched_entities: [{ id: "e1", name: "Example Bank" }] },
      { title: "C-8: Cyber security bill", summary: "Telecommunications Act", citation: "Bill C-8 (45-1)", court_name: "LEGISinfo", jurisdiction: "CA", topic_tags: ["legislation"], matched_entities: [] },
    ];
    assert.equal(api.filterCases(cases, { topic: "data_breach", matchedOnly: true }).length, 1);
    assert.equal(api.filterCases(cases, { topic: "legislation" }).length, 1);
    assert.equal(api.filterCases(cases, { pt: "QC" }).length, 0);

    const html = readFileSync(join(REPO_ROOT, "site", "intelligence", "index.html"), "utf8");
    const js = readFileSync(JS_PATH, "utf8");
    const missing = [...html.matchAll(/data-i18n(?:-aria)?="([^"]+)"/g)]
      .map((m) => m[1])
      .filter((k) => !js.includes(`${k}:`));
    assert.deepEqual([...new Set(missing)], []);
  });

  it("clears hardcoded KPIs to em-dash on load failure and passes AbortSignal.timeout(10000) to fetches", async () => {
    const fetchCalls: Array<{ url: string; hasSignal: boolean }> = [];
    const env = createIntelAppSandbox(
      async (url, init) => {
        fetchCalls.push({ url, hasSignal: init?.signal instanceof AbortSignal });
        return { ok: false, status: 503 };
      },
      {
        mainAttrs: {
          "data-entities-data": "/assets/data/entities-index.json?v=abcd1234",
          "data-litigation-data": "/assets/data/litigation-feed.json?v=ef567890",
        },
      },
    );

    await env.app.boot();
    assert.equal(fetchCalls.length, 2);
    assert.equal(fetchCalls[0].url, "/assets/data/entities-index.json?v=abcd1234");
    assert.equal(fetchCalls[1].url, "/assets/data/litigation-feed.json?v=ef567890");
    assert.equal(fetchCalls[0].hasSignal, true);
    assert.equal(fetchCalls[1].hasSignal, true);

    assert.equal(env.elementsById.get("intel-error")!.hidden, false);
    for (const kpiId of [
      "intel-kpi-entities",
      "intel-kpi-impacted",
      "intel-kpi-cases",
      "intel-kpi-sources",
      "intel-updated",
    ]) {
      assert.equal(env.elementsById.get(kpiId)!.textContent, "\u2014", `${kpiId} must reset to em-dash on load error`);
    }

    // Switching language after load error keeps KPIs at em-dash
    env.app.applyLang("fr");
    assert.equal(env.elementsById.get("intel-kpi-entities")!.textContent, "\u2014");
  });

  it("translates Entities, Litigation, and Sources panels EN <-> FR and restores pagination keyboard focus", async () => {
    const entities = Array.from({ length: 65 }, (_, i) => ({
      name: `Entity ${i + 1}`,
      legal_name: `Entity ${i + 1} Inc.`,
      sector: "financial-services",
      jurisdiction: "ON",
      jurisdictions: ["ON"],
      domain: `entity${i + 1}.ca`,
      registry_source: "osfi_frfi",
      standing: "active",
      registry_id: `OSFI-${i + 1}`,
      impact_score: i === 0 ? 35 : 0,
      breach_count: i === 0 ? 2 : 0,
      advisory_count: i === 0 ? 1 : 0,
      litigation_count: i === 0 ? 1 : 0,
      dnssec_signed: false,
      federal_contracts_count: i === 0 ? 4 : 0,
      verification_url: "https://www.osfi-bsif.gc.ca/en",
      impacts: i === 0 ? [{ title: "Sample breach notice" }] : [],
    }));

    const cases = Array.from({ length: 40 }, (_, i) => ({
      title: `Privacy Decision ${i + 1}`,
      summary: "Metadata-only privacy summary",
      citation: `2026 ONSC ${i + 1}`,
      published_at: "2026-12-20",
      court_name: "Ontario Superior Court",
      jurisdiction: "ON",
      topic_tags: ["data_breach"],
      source_url: "https://www.ipc.on.ca/en",
      canlii_url: "https://www.canlii.org/en/on/onsc/",
      matched_entities: [{ id: "e1", name: "Entity 1" }],
    }));

    const entitiesPayload = {
      snapshot_date: "2026-12-27",
      summary: { total_entities: 65, impacted_entities: 1, total_impacts: 4 },
      entities,
    };
    const litigationPayload = {
      compliance_note: "Metadata-only feed compliant with CanLII Terms of Use.",
      canlii_api_enabled: false,
      summary: { total_cases: 40, sources_active: 16, sources_total: 17 },
      cases,
      sources: [
        { name: "OPC Announcements", kind: "rss", last_status: 200, item_count: 20, matched_count: 5, attribution: "OPC" },
        { name: "CanLII REST v1", kind: "canlii_api", last_status: 0, item_count: 0, matched_count: 0, attribution: "CanLII" },
      ],
      cve_epss: [
        { cve: "CVE-2026-1234", epss: 0.4321, percentile: 0.974, date: "2026-12-26", nvd_url: "https://nvd.nist.gov/vuln/detail/CVE-2026-1234" },
      ],
    };

    const env = createIntelAppSandbox(async (url) => ({
      ok: true,
      json: async () => (url.includes("entities-index") ? entitiesPayload : litigationPayload),
    }));

    await env.app.boot();

    const entPanel = env.elementsById.get("panel-entities")!;
    const litPanel = env.elementsById.get("panel-litigation")!;
    const srcPanel = env.elementsById.get("panel-sources")!;

    assert.equal(env.elementsById.get("ent-h")!.attrs.tabindex, "-1");
    assert.equal(env.elementsById.get("lit-h")!.attrs.tabindex, "-1");
    assert.ok(env.allText(entPanel).includes("Centralized Canadian Entity Impact Directory"));
    assert.ok(env.allText(entPanel).includes("Page 1 of 3"));

    // Entities pagination focus restoration: Page 1 -> Page 2 keeps focus on new active Next button; Page 2 -> Page 3 falls back to active Previous button
    const findPagerBtn = (panel: DomEl, dir: "prev" | "next") =>
      env.collectAll(panel).find((n) => n.attrs["data-page-dir"] === dir);

    const entNext1 = findPagerBtn(entPanel, "next");
    assert.ok(entNext1 && !entNext1.disabled);
    for (const fn of entNext1.listeners.click || []) fn();
    const focusedEnt2 = env.getFocused();
    assert.ok(focusedEnt2 && focusedEnt2 !== entNext1 && focusedEnt2.attrs["data-page-dir"] === "next" && !focusedEnt2.disabled);
    assert.ok(env.allText(entPanel).includes("Page 2 of 3"));

    for (const fn of focusedEnt2.listeners.click || []) fn();
    const focusedEnt3 = env.getFocused();
    assert.ok(focusedEnt3 && focusedEnt3.attrs["data-page-dir"] === "prev" && !focusedEnt3.disabled);
    assert.ok(env.allText(entPanel).includes("Page 3 of 3"));

    // Litigation pagination focus restoration: Page 1 -> Page 2 (last page) focuses active Previous button
    const litNext1 = findPagerBtn(litPanel, "next");
    assert.ok(litNext1 && !litNext1.disabled);
    for (const fn of litNext1.listeners.click || []) fn();
    const focusedLit2 = env.getFocused();
    assert.ok(focusedLit2 && focusedLit2.attrs["data-page-dir"] === "prev" && !focusedLit2.disabled);
    assert.ok(env.allText(litPanel).includes("Page 2 of 2"));

    // Switch EN -> FR: all 3 dynamic panels re-render in French while preserving page state
    env.app.applyLang("fr");
    const entFr = env.allText(entPanel);
    const litFr = env.allText(litPanel);
    const srcFr = env.allText(srcPanel);

    assert.ok(entFr.includes("Répertoire centralisé des entités canadiennes et impacts"));
    assert.ok(entFr.includes("Touchées seulement"));
    assert.ok(entFr.includes("Exporter CSV"));
    assert.ok(entFr.includes("Secteur et prov./terr."));
    assert.ok(entFr.includes("Services financiers et bancaires"));
    assert.ok(entFr.includes("Officiel \u2197"));
    assert.ok(entFr.includes("Précédent"));
    assert.ok(entFr.includes("Page 3 sur 3"));

    assert.ok(litFr.includes("Veille juridique : CanLII, tribunaux et commissaires à la vie privée"));
    assert.ok(litFr.includes("Fuite de données"));
    assert.ok(litFr.includes("Entités liées seulement"));
    assert.ok(litFr.includes("Source officielle \u2197"));
    assert.ok(litFr.includes("Voir sur CanLII \u2197"));
    assert.ok(litFr.includes("Entités liées : "));
    assert.ok(litFr.includes("Page 2 sur 2"));

    assert.ok(srcFr.includes("État des sources, attribution et conformité CanLII"));
    assert.ok(srcFr.includes("En veille / Ignoré"));
    assert.ok(srcFr.includes("Risque d'exploitation des CVE actives (FIRST EPSS)"));
    assert.ok(srcFr.includes("Prob. EPSS 30 j"));
    assert.ok(srcFr.includes("Centile"));

    // Switch FR -> EN cleanly
    env.app.applyLang("en");
    assert.ok(env.allText(entPanel).includes("Page 3 of 3"));
    assert.ok(env.allText(litPanel).includes("Page 2 of 2"));
    assert.ok(env.allText(srcPanel).includes("Standby / Skipped"));
  });

  it("Wave 2: degrades gracefully on partial snapshot failure (Promise.allSettled), sets fr-CA + document.title, uses <nav> paginators, and supports footer_privacy_label", async () => {
    const partialEnv = createIntelAppSandbox(async (url) => {
      if (url.includes("entities-index")) {
        return {
          ok: true,
          json: async () => ({
            snapshot_date: "2026-12-28",
            summary: { total_entities: 10, impacted_entities: 2, total_impacts: 3 },
            entities: [
              {
                name: "Test Bank",
                sector: "financial-services",
                jurisdiction: "ON",
                jurisdictions: ["ON"],
                registry_source: "osfi_frfi",
                standing: "active",
                impact_score: 20,
                breach_count: 1,
                advisory_count: 0,
                litigation_count: 0,
                verification_url: "https://www.osfi-bsif.gc.ca/en",
              },
            ],
          }),
        };
      }
      return { ok: false, status: 503 };
    });

    await partialEnv.app.boot();
    assert.equal(partialEnv.elementsById.get("intel-error")!.hidden, false);
    assert.equal(partialEnv.elementsById.get("intel-kpi-entities")!.textContent, "10");
    assert.equal(partialEnv.elementsById.get("intel-kpi-cases")!.textContent, "\u2014");
    const entPanel = partialEnv.elementsById.get("panel-entities")!;
    assert.ok(partialEnv.allText(entPanel).includes("Test Bank"));
    const navPager = partialEnv.collectAll(entPanel).find((n) => n.tagName === "NAV");
    assert.ok(navPager, "Entities pagination must use <nav>");

    partialEnv.app.applyLang("fr");
    partialEnv.triggerHashChange("#tab=litigation&pt=ON&topic=data_breach");
    assert.equal(partialEnv.elementsById.get("panel-litigation")!.hidden, false);
    assert.equal(partialEnv.elementsById.get("panel-entities")!.hidden, true);

    const code = readFileSync(JS_PATH, "utf8");
    assert.equal(code.includes("footer_privacy_label"), true);
    assert.equal(code.includes('window.addEventListener("hashchange"'), true);
    assert.equal(code.includes('state.lang === "fr" ? "fr-CA" : "en"'), true);
  });
});
