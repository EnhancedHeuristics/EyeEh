import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import vm from "node:vm";

type MockNode = {
  tagName: string;
  attrs: Record<string, string>;
  children: MockNode[];
  textContent?: string;
  value?: string;
  checked?: boolean;
  disabled?: boolean;
  hidden?: boolean;
  selected?: boolean;
  setAttribute: (k: string, v: string) => void;
  appendChild: (c: MockNode) => MockNode;
};

type KbPureApi = {
  VALID_TABS: string[];
  safeHttpsUrl: (raw: unknown, allowedHosts?: string[]) => string | null;
  safeHref: (raw: unknown) => string | null;
  el: (tag: string, attrs?: Record<string, unknown> | null, children?: unknown) => MockNode;
  formatCad: (amount: unknown) => string;
  formatCadShort: (amount: unknown) => string;
  parseTabHash: (hash: string) => string;
  parseContextHash: (hash: string, validTabs: string[], defaultTab: string) => { tab: string; sector: string; pt: string };
  filterIndustries: (list: Array<Record<string, unknown>>, status: string, q: string) => Array<Record<string, unknown>>;
  filterCorporateRegistries: (list: Array<Record<string, unknown>>, opts: Record<string, unknown>) => Array<Record<string, unknown>>;
  filterSectorRegisters: (list: Array<Record<string, unknown>>, opts: Record<string, unknown>) => Array<Record<string, unknown>>;
  filterApprovedOperators: (list: Array<Record<string, unknown>>, opts: Record<string, unknown>) => Array<Record<string, unknown>>;
  filterFundingPrograms: (list: Array<Record<string, unknown>>, opts: Record<string, unknown>) => Array<Record<string, unknown>>;
  computeTriage: (
    questions: Array<{ id: string; tier: number }>,
    answers: Record<string, string>,
  ) => {
    total: number;
    answered: number;
    yesCount: number;
    gapCount: number;
    tierGaps: Record<number, Array<{ id: string; tier: number }>>;
  };
  filterAwards: (
    awards: Array<Record<string, unknown>>,
    opts: Record<string, unknown>,
  ) => Array<Record<string, unknown>>;
  filterPrograms: (
    programs: Array<Record<string, unknown>>,
    query: string,
  ) => Array<Record<string, unknown>>;
  resolveLabels: (data: Record<string, unknown>) => Record<string, string>;
  isProgramsMode: (funding: Record<string, unknown>) => boolean;
  getStorageKeys: (slug: string) => { assessment: string; vendor: string };
};

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");
const JS_PATH = join(REPO_ROOT, "site", "assets", "js", "knowledge.js");
const REGISTRY_PATH = join(REPO_ROOT, "site", "assets", "data", "knowledgebase.json");
const MEDICAL_IT_PATH = join(REPO_ROOT, "site", "assets", "data", "kb-medical-it.json");

function loadKbPure(): KbPureApi {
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
    document: {
      createElement(tag: string): MockNode {
        return {
          tagName: tag.toUpperCase(),
          attrs: {},
          children: [],
          setAttribute(k: string, v: string) {
            this.attrs[k] = v;
          },
          appendChild(c: MockNode) {
            this.children.push(c);
            return c;
          },
        };
      },
      createTextNode(text: string): MockNode {
        return {
          tagName: "#TEXT",
          attrs: {},
          children: [],
          textContent: text,
          setAttribute() {
            throw new Error("Text node has no attrs");
          },
          appendChild() {
            throw new Error("Text node cannot append");
          },
        };
      },
    },
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox, { filename: "knowledge.js" });
  const api = sandbox.__EYEEH_KB_PURE__ as KbPureApi | undefined;
  assert.ok(api, "Expected globalThis.__EYEEH_KB_PURE__");
  return api;
}

describe("EyeEh regulated-industry knowledgebase frontend", () => {
  it("enforces safeHttpsUrl, safeHref, and el() hardening", () => {
    const api = loadKbPure();

    assert.equal(api.safeHttpsUrl("https://www.ontario.ca/laws/statute/04p03"), "https://www.ontario.ca/laws/statute/04p03");
    assert.equal(api.safeHttpsUrl("http://www.ontario.ca/"), null);
    assert.equal(api.safeHttpsUrl("javascript:alert(1)"), null);
    assert.equal(api.safeHttpsUrl("https://127.0.0.1/"), null);
    assert.equal(api.safeHttpsUrl("https://192.168.1.1/"), null);
    assert.equal(api.safeHttpsUrl("https://1.2.3.4/"), null);
    assert.equal(api.safeHttpsUrl("https://100.64.0.1/"), null);
    assert.equal(api.safeHttpsUrl("https://sub.localhost/"), null);
    assert.equal(api.safeHttpsUrl("https://intranet/"), null);
    assert.equal(api.safeHttpsUrl("https://user:pass@example.com/"), null);
    assert.equal(api.safeHttpsUrl("https://example.com:8443/"), null);
    assert.equal(api.safeHttpsUrl("https://evil.example/", ["www.ontario.ca"]), null);

    assert.equal(api.safeHref("/knowledge/medical-it/"), "/knowledge/medical-it/");
    assert.equal(api.safeHref("#tab=funding"), "#tab=funding");
    assert.equal(api.safeHref("//evil.example/"), null);
    assert.equal(api.safeHref("javascript:void(0)"), null);

    const link = api.el("a", { href: "https://www.ipc.on.ca/", rel: "noopener noreferrer" }, "IPC <safe>");
    assert.equal(link.tagName, "A");
    assert.equal(link.children[0].textContent, "IPC <safe>");

    assert.throws(() => api.el("script", null, "alert(1)"));
    assert.throws(() => api.el("style", null, "body{}"));
    assert.throws(() => api.el("div", { onclick: "x()" }));
    assert.throws(() => api.el("div", { style: "color:red" }));
    assert.throws(() => api.el("a", { href: "javascript:alert(1)" }));
  });

  it("parses tab hashes, filters industries, and computes self-assessment triage accurately", () => {
    const api = loadKbPure();
    assert.equal(api.parseTabHash("#tab=funding"), "funding");
    assert.equal(api.parseTabHash("#assessment"), "assessment");
    assert.equal(api.parseTabHash("#tab=invalid"), "overview");
    assert.equal(api.parseTabHash(""), "overview");

    const registry = JSON.parse(readFileSync(REGISTRY_PATH, "utf8")) as {
      industries: Array<Record<string, unknown>>;
    };
    assert.equal(api.filterIndustries(registry.industries, "active", "").length, 9);
    assert.equal(api.filterIndustries(registry.industries, "planned", "OSFI").length, 0);
    assert.equal(api.filterIndustries(registry.industries, "active", "PHIPA")[0]?.slug, "medical-it");

    const ctx = api.parseContextHash("#tab=operators&sector=healthcare&pt=ON", ["overview", "sectors", "operators"], "overview");
    assert.deepEqual({ ...ctx }, { tab: "operators", sector: "healthcare", pt: "ON" });

    const regData = JSON.parse(readFileSync(join(REPO_ROOT, "site", "assets", "data", "kb-registries.json"), "utf8")) as {
      corporate_registries: Array<Record<string, unknown>>;
      sector_registers: Array<Record<string, unknown>>;
      approved_operators: Array<Record<string, unknown>>;
    };
    assert.equal(api.filterCorporateRegistries(regData.corporate_registries, { pt: "ON", access: "all", query: "" }).length, 1);
    assert.ok(api.filterSectorRegisters(regData.sector_registers, { sector: "financial-services", pt: "CA", query: "RPAA" }).length >= 1);
    assert.equal(api.filterApprovedOperators(regData.approved_operators, { sector: "healthcare", pt: "ON", query: "Accuro" }).length, 1);

    const fundData = JSON.parse(readFileSync(join(REPO_ROOT, "site", "assets", "data", "kb-funding.json"), "utf8")) as {
      programs: Array<Record<string, unknown>>;
    };
    assert.equal(api.filterFundingPrograms(fundData.programs, { level: "federal", pt: "all", sector: "all", instrument: "all", query: "" }).length, 23);
    assert.equal(api.filterFundingPrograms(fundData.programs, { level: "provincial", pt: "ON", sector: "all", instrument: "all", query: "" }).length, 5);
    assert.ok(api.filterFundingPrograms(fundData.programs, { level: "all", pt: "QC", sector: "healthcare", instrument: "all", query: "" }).length >= 3);

    const medical = JSON.parse(readFileSync(MEDICAL_IT_PATH, "utf8")) as {
      self_assessment: { questions: Array<{ id: string; tier: number }> };
      funding: { awards: Array<Record<string, unknown>>; summary: { verified_awards: number; verified_cad_total: number } };
    };
    assert.equal(api.isProgramsMode(medical.funding as unknown as Record<string, unknown>), false);
    assert.deepEqual({ ...api.getStorageKeys("medical-it") }, {
      assessment: "eyeeh-kb-med-assessment-v1",
      vendor: "eyeeh-kb-med-vendor-v1",
    });
    assert.deepEqual({ ...api.getStorageKeys("financial-services") }, {
      assessment: "eyeeh-kb-financial-services-assessment-v1",
      vendor: "eyeeh-kb-financial-services-vendor-v1",
    });

    const newSlugs = [
      "financial-services",
      "public-sector",
      "legal-accounting",
      "energy-utilities",
      "telecom-msp",
      "education-research",
    ];
    for (const slug of newSlugs) {
      const bundle = JSON.parse(
        readFileSync(join(REPO_ROOT, "site", "assets", "data", `kb-${slug}.json`), "utf8"),
      ) as Record<string, unknown>;
      const funding = bundle.funding as Record<string, unknown>;
      assert.equal(api.isProgramsMode(funding), true, `${slug} must use programs mode`);
      const resolved = api.resolveLabels(bundle);
      assert.equal(resolved.translator_heading.includes("Doctor"), false, `${slug} leaked Doctor heading`);
      assert.equal(resolved.myth_label.includes("Cloud EMR"), false, `${slug} leaked Cloud EMR label`);
      assert.equal(resolved.signoff_right_label.includes("Clinic HIC"), false, `${slug} leaked Clinic HIC label`);
      const programs = funding.programs as Array<Record<string, unknown>>;
      assert.ok(api.filterPrograms(programs, "").length >= 5);
    }
    const triage = api.computeTriage(medical.self_assessment.questions, {
      q1: "no",
      q2: "yes",
      q3: "no",
      q6: "no",
      q9: "no",
    });
    assert.equal(triage.total, 10);
    assert.equal(triage.answered, 5);
    assert.equal(triage.yesCount, 1);
    assert.equal(triage.gapCount, 4);
    assert.equal(triage.tierGaps[1].length, 2);
    assert.equal(triage.tierGaps[2].length, 1);
    assert.equal(triage.tierGaps[3].length, 1);

    assert.equal(api.formatCad(307935281), "$307,935,281 CAD");
    assert.equal(api.formatCadShort(307935281), "$307.9M");
    assert.equal(api.formatCadShort(2700000000), "$2.7B");

    const onAwards = api.filterAwards(medical.funding.awards, { pt: "ON", program: "all", cls: "all", healthItOnly: false, query: "" });
    assert.equal(onAwards.length, 65);
    const vitalAwards = api.filterAwards(medical.funding.awards, { pt: "ON", program: "all", cls: "all", healthItOnly: true, query: "vital" });
    assert.ok(vitalAwards.length >= 2);
  });

  it("enforces Cycle 9 safeHref control/backslash rejection, AbortSignal.timeout, FR langListeners across Guide/Registries/Funding, and awards pagination focus restoration", async () => {
    const api = loadKbPure();
    assert.equal(api.safeHref("#tab\nfoo"), null);
    assert.equal(api.safeHref("#tab\rfoo"), null);
    assert.equal(api.safeHref("#tab\\foo"), null);
    assert.equal(api.safeHref("/knowledge\\medical-it/"), null);
    assert.equal(api.safeHref("/knowledge/\x00test"), null);
    assert.equal(api.safeHref("/\\evil.example/"), null);
    assert.equal(api.safeHref(" #tab=funding "), "#tab=funding");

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

    const createKbSandbox = (mode: string, fetchImpl: (url: string, init: Record<string, unknown>) => Promise<unknown>) => {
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
            const i = this.children.indexOf(c);
            if (i !== -1) this.children.splice(i, 1);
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

      const mainEl = makeEl("main", "main-content");
      mainEl.setAttribute("data-kb-mode", mode);
      mainEl.setAttribute("data-kb-data", "/assets/data/kb-medical-it.json");
      const rootEl = makeEl("html");
      const titleEl = makeEl("h1", "page-title");
      const taglineEl = makeEl("p");
      taglineEl.setAttribute("class", "sector-tagline");
      const containerIds = [
        "kb-updated",
        "bc-kb-current",
        "kb-tablist",
        "kb-error",
        "announcer",
        "panel-overview",
        "panel-assessment",
        "panel-vendor",
        "panel-breach",
        "panel-funding",
        "panel-legal",
        "panel-sectors",
        "panel-operators",
        "panel-checklist",
        "panel-programs",
        "panel-tax",
        "panel-readiness",
      ];
      for (const cid of containerIds) makeEl("div", cid);

      const defaultTabs =
        mode === "registries"
          ? ["overview", "sectors", "operators", "checklist"]
          : mode === "funding"
            ? ["programs", "tax", "readiness"]
            : ["overview", "assessment", "vendor", "breach", "funding", "legal"];
      const tabButtons: DomEl[] = defaultTabs.map((t) => {
        const b = makeEl("button");
        b.setAttribute("class", "kb-tab");
        b.setAttribute("data-tab", t);
        return b;
      });

      const doc = {
        readyState: "loading",
        documentElement: rootEl,
        createElement: (tag: string) => makeEl(tag),
        createTextNode: (txt: string) => ({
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
        querySelector: (sel: string) => (sel === ".sector-tagline" ? taglineEl : null),
        querySelectorAll: (sel: string) => {
          if (sel === ".kb-tab") return tabButtons;
          return [];
        },
        addEventListener: () => {},
      };

      const sandbox: Record<string, unknown> = {
        URL,
        URLSearchParams,
        AbortSignal,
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
        window: {
          location: { hash: "" },
          history: { replaceState: () => {} },
          addEventListener: () => {},
          setTimeout,
        },
        document: doc,
        navigator: {},
      };
      sandbox.globalThis = sandbox;
      vm.runInNewContext(code, sandbox, { filename: "knowledge.js" });
      return {
        app: sandbox.__EYEEH_KB_APP__ as {
          applyLang: (lang: string) => void;
          initGuide: (data: unknown) => void;
          initRegistries: (data: unknown) => void;
          initFunding: (data: unknown) => void;
          boot: () => void;
        },
        elementsById,
        tabButtons,
        titleEl,
        taglineEl,
        collectAll,
        allText,
        getFocused: () => focusedEl,
      };
    };

    // 1. boot() passes AbortSignal.timeout(10000) and initGuide re-renders EN <-> FR + restores pagination focus
    const medical = JSON.parse(readFileSync(MEDICAL_IT_PATH, "utf8")) as Record<string, unknown>;
    const fetchCalls: Array<{ url: string; hasSignal: boolean }> = [];
    const guideEnv = createKbSandbox("guide", async (url, init) => {
      fetchCalls.push({ url, hasSignal: init?.signal instanceof AbortSignal });
      return { ok: true, json: async () => medical };
    });
    guideEnv.app.boot();
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(fetchCalls.length, 1);
    assert.equal(fetchCalls[0].url, "/assets/data/kb-medical-it.json");
    assert.equal(fetchCalls[0].hasSignal, true);
    assert.equal(guideEnv.tabButtons[0].textContent, "Overview & 8 Modules");

    // Click "Next" in awards pagination -> focus moves to newly rendered Next/Prev button
    const fundingPanel = guideEnv.elementsById.get("panel-funding")!;
    const findAwBtn = (dir: "prev" | "next") =>
      guideEnv.collectAll(fundingPanel).find((n) => n.attrs["data-aw-dir"] === dir);
    const nextBtn1 = findAwBtn("next");
    assert.ok(nextBtn1 && !nextBtn1.disabled);
    for (const fn of nextBtn1.listeners.click || []) fn();
    const focusedAfterNext = guideEnv.getFocused();
    assert.ok(focusedAfterNext && focusedAfterNext !== nextBtn1 && focusedAfterNext.attrs["data-aw-dir"] === "next");
    assert.ok(guideEnv.allText(fundingPanel).includes("Page 2 of"));

    // Switch language to FR -> hero, tabs, assessment chrome, vendor Part D, breach playbook, and funding panels/pager switch cleanly
    guideEnv.app.applyLang("fr");
    assert.equal(guideEnv.tabButtons[0].textContent, "Aper\u00e7u et 8 modules");
    assert.equal(guideEnv.titleEl.textContent, String(medical.title_fr));
    assert.equal(guideEnv.taglineEl.textContent, String(medical.subtitle_fr));
    assert.ok(guideEnv.allText(guideEnv.elementsById.get("panel-assessment")!).includes("Oui (V\u00e9rifi\u00e9)"));
    assert.ok(guideEnv.allText(guideEnv.elementsById.get("panel-vendor")!).includes("Partie D : Aper\u00e7u des DME certifi\u00e9s"));
    assert.ok(guideEnv.allText(guideEnv.elementsById.get("panel-breach")!).includes("\u00c9tape 1 :"));
    assert.ok(guideEnv.allText(fundingPanel).includes("Source officielle \u2197"));
    assert.ok(guideEnv.allText(fundingPanel).includes("Agences provinciales et territoriales sant\u00e9 / IA"));
    assert.ok(guideEnv.allText(fundingPanel).includes("Pr\u00e9c\u00e9dent"));
    assert.ok(guideEnv.allText(fundingPanel).includes("Page 2 sur"));

    // 2. initRegistries EN -> FR re-render (including hero & tabs)
    const regJson = JSON.parse(readFileSync(join(REPO_ROOT, "site", "assets", "data", "kb-registries.json"), "utf8"));
    const regEnv = createKbSandbox("registries", async () => ({ ok: true, json: async () => regJson }));
    regEnv.app.initRegistries(regJson);
    assert.ok(regEnv.allText(regEnv.elementsById.get("panel-overview")!).includes("Two-Layer Canadian Entity Verification"));
    regEnv.app.applyLang("fr");
    assert.equal(regEnv.titleEl.textContent, String(regJson.title_fr));
    assert.equal(regEnv.taglineEl.textContent, String(regJson.subtitle_fr));
    assert.equal(regEnv.tabButtons[0].textContent, "Registres corporatifs (CA + 13)");
    assert.equal(regEnv.tabButtons[3].textContent, "Liste de v\u00e9rification");
    assert.ok(regEnv.allText(regEnv.elementsById.get("panel-overview")!).includes("V\u00e9rification canadienne en deux volets"));
    assert.ok(regEnv.allText(regEnv.elementsById.get("panel-checklist")!).includes("\u00c9tape 1."));

    // 3. initFunding EN -> FR re-render (including hero & tabs)
    const fundJson = JSON.parse(readFileSync(join(REPO_ROOT, "site", "assets", "data", "kb-funding.json"), "utf8"));
    const fundEnv = createKbSandbox("funding", async () => ({ ok: true, json: async () => fundJson }));
    fundEnv.app.initFunding(fundJson);
    assert.ok(fundEnv.allText(fundEnv.elementsById.get("panel-programs")!).includes("Federal & Provincial Funding Landscape"));
    fundEnv.app.applyLang("fr");
    assert.equal(fundEnv.titleEl.textContent, String(fundJson.title_fr));
    assert.equal(fundEnv.taglineEl.textContent, String(fundJson.subtitle_fr));
    assert.equal(fundEnv.tabButtons[0].textContent, "Explorateur de programmes (CA + 13)");
    assert.equal(fundEnv.tabButtons[1].textContent, "Matrice des cr\u00e9dits d'imp\u00f4t R-D");
    assert.ok(fundEnv.allText(fundEnv.elementsById.get("panel-programs")!).includes("Paysage du financement f\u00e9d\u00e9ral et provincial"));
    assert.ok(fundEnv.allText(fundEnv.elementsById.get("panel-tax")!).includes("Remboursabilit\u00e9"));

    // Wave 2/3: self-assessment restores keyboard focus on Yes, No, and Reset button clicks; malformed author_url doesn't crash; nav pager; fr-CA lang
    const assessPanel = guideEnv.elementsById.get("panel-assessment")!;
    const firstYes = guideEnv.collectAll(assessPanel).find((n) => n.attrs["data-choice"] === "yes");
    assert.ok(firstYes);
    for (const fn of firstYes.listeners.click || []) fn();
    const focusedYes = guideEnv.getFocused();
    assert.ok(focusedYes && focusedYes !== firstYes && focusedYes.attrs["data-choice"] === "yes" && focusedYes.attrs["data-q-id"] === firstYes.attrs["data-q-id"]);
    assert.equal(focusedYes.attrs["aria-pressed"], "true");

    const matchingNo = guideEnv.collectAll(assessPanel).find(
      (n) => n.attrs["data-choice"] === "no" && n.attrs["data-q-id"] === firstYes.attrs["data-q-id"],
    );
    assert.ok(matchingNo);
    for (const fn of matchingNo.listeners.click || []) fn();
    const focusedNo = guideEnv.getFocused();
    assert.ok(focusedNo && focusedNo !== matchingNo && focusedNo.attrs["data-choice"] === "no" && focusedNo.attrs["data-q-id"] === firstYes.attrs["data-q-id"]);
    assert.equal(focusedNo.attrs["aria-pressed"], "true");

    const resetBtn = guideEnv.collectAll(assessPanel).find(
      (n) => n.tagName === "BUTTON" && (guideEnv.allText(n).includes("Reset Answers") || guideEnv.allText(n).includes("Réinitialiser les réponses")),
    );
    assert.ok(resetBtn, "Expected Reset button in assessment panel");
    for (const fn of resetBtn.listeners.click || []) fn();
    const focusedReset = guideEnv.getFocused();
    assert.ok(focusedReset && focusedReset !== resetBtn && focusedReset.tagName === "BUTTON");
    assert.ok(guideEnv.allText(focusedReset).includes("Reset Answers") || guideEnv.allText(focusedReset).includes("Réinitialiser les réponses"));
    assert.ok(guideEnv.allText(assessPanel).includes("0 / 10"));

    const malformedMedical = JSON.parse(JSON.stringify(medical)) as Record<string, unknown>;
    ((malformedMedical.funding as Record<string, unknown>).attribution as Record<string, unknown>).author_url = "javascript:alert(1)";
    assert.doesNotThrow(() => guideEnv.app.initGuide(malformedMedical));

    const navAwardPager = guideEnv.collectAll(fundingPanel).find((n) => n.tagName === "NAV");
    assert.ok(navAwardPager, "Awards pagination must use <nav>");

    const kbCode = readFileSync(JS_PATH, "utf8");
    assert.equal(kbCode.includes('valid === "fr" ? "fr-CA" : "en"'), true);
  });
});
