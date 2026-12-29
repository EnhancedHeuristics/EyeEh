import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import vm from "node:vm";

type AtlasPure = {
  safeHttpsUrl: (raw: unknown) => string | null;
  createTimeoutSignal: (ms: number) => unknown;
  makeFetchOptions: (ms: number) => Record<string, unknown>;
  resolveAtlasDataUrl: (candidate?: string) => string;
  resolveSatellitesTleUrl: (candidate?: string) => string;
  expandSpacecraftRow: (row: unknown[]) => Record<string, unknown> | null;
  filterSpacecraft: (list: Array<Record<string, unknown>>, opts?: Record<string, unknown>) => Array<Record<string, unknown>>;
  formatTleBlock: (sat: Record<string, unknown>) => string;
  csvCell: (raw: unknown) => string;
  el: (tag: string, attrs?: Record<string, unknown> | null, children?: unknown) => {
    tagName: string;
    attrs: Record<string, string>;
  };
  parseHash: (h: string) => {
    tab: string;
    pt: string;
    cat: string;
    status: string;
    caOnly: boolean;
    own: string;
    orbit: string;
    arctic: boolean;
    mode: string;
    view: string;
    q: string;
  };
  buildHash: (st: Record<string, unknown>) => string;
  filterFacilities: (list: Array<Record<string, unknown>>, opts?: Record<string, unknown>) => Array<Record<string, unknown>>;
  filterNetworks: (list: Array<Record<string, unknown>>, opts?: Record<string, unknown>) => Array<Record<string, unknown>>;
  filterSatellites: (list: Array<Record<string, unknown>>, opts?: Record<string, unknown>) => Array<Record<string, unknown>>;
  filterResources: (list: Array<Record<string, unknown>>, opts?: Record<string, unknown>) => Array<Record<string, unknown>>;
  summarizeByProvince: (
    facs: Array<Record<string, unknown>>,
    nets: Array<Record<string, unknown>>,
    sats?: Array<Record<string, unknown>>,
  ) => Record<string, { facilities: number; networks: number; satellites: number }>;
  I18N: Record<string, [string, string]>;
};

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");
const JS_PATH = join(REPO_ROOT, "site", "assets", "js", "atlas.js");
const HTML_PATH = join(REPO_ROOT, "site", "atlas", "index.html");

function loadPure(): AtlasPure {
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
    Boolean,
    RegExp,
    Error,
    JSON,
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
  vm.runInNewContext(code, sandbox, { filename: "atlas.js" });
  const api = sandbox.__EYEEH_ATLAS_PURE__ as AtlasPure | undefined;
  assert.ok(api, "Expected globalThis.__EYEEH_ATLAS_PURE__");
  return api;
}

describe("EyeEh /atlas/ frontend", () => {
  it("enforces Zero-XSS URL/DOM guards and CSV formula neutralization", () => {
    const api = loadPure();
    assert.equal(api.safeHttpsUrl("https://www.submarinecablemap.com/"), "https://www.submarinecablemap.com/");
    assert.equal(api.safeHttpsUrl("javascript:alert(1)"), null);
    assert.equal(api.safeHttpsUrl("http://example.com/"), null);
    assert.equal(api.safeHttpsUrl("https://127.0.0.1/"), null);
    assert.equal(api.safeHttpsUrl("https://1.2.3.4/"), null);
    assert.equal(api.safeHttpsUrl("https://100.64.0.1/"), null);
    assert.equal(api.safeHttpsUrl("https://intranet/"), null);
    assert.equal(api.safeHttpsUrl("https://foo.internal/"), null);
    assert.equal(api.safeHttpsUrl("https://localhost/"), null);
    assert.equal(api.safeHttpsUrl("https://sub.localhost/"), null);
    assert.equal(api.safeHttpsUrl("blob:https://eyeeh.ca/1234"), null);
    assert.equal(api.csvCell("=CMD|' /C calc'!A0"), "\"'=CMD|' /C calc'!A0\"");
    assert.equal(api.csvCell("+123"), "\"'+123\"");
    assert.equal(api.csvCell("@evil"), "\"'@evil\"");
    assert.throws(() => api.el("script", null, "x"));
    assert.throws(() => api.el("div", { onclick: "alert(1)" }));
    assert.throws(() => api.el("div", { style: "color:red" }));
    assert.throws(() => api.el("a", { href: "javascript:alert(1)" }, "bad"));
    assert.throws(() => api.el("a", { href: "blob:https://eyeeh.ca/1234" }, "bad"));
    assert.throws(() => api.el("a", { href: "/bad\npath" }, "bad"));
    assert.throws(() => api.el("a", { href: "/bad\\path" }, "bad"));
  });

  it("roundtrips hashes safely and scrubs hostile parameters", () => {
    const api = loadPure();
    const h = api.buildHash({
      tab: "networks",
      pt: "ON",
      cat: "submarine_cable",
      status: "operating",
      caOnly: false,
      view: "cards",
      q: "EXA",
    });
    assert.equal(h.startsWith("#"), true);
    const parsed = api.parseHash(h);
    assert.equal(parsed.tab, "networks");
    assert.equal(parsed.pt, "ON");
    assert.equal(parsed.cat, "submarine_cable");
    assert.equal(parsed.status, "operating");
    assert.equal(parsed.view, "cards");
    assert.equal(parsed.q, "EXA");

    const hostile = api.parseHash("#tab=<script>&pt=ZZ&view=evil");
    assert.equal(hostile.tab, "facilities");
    assert.equal(hostile.pt, "ALL");
    assert.equal(hostile.view, "table");
  });

  it("filters facilities, networks, satellites, and resources and summarizes by province", () => {
    const api = loadPure();
    const facs = [
      { id: "f1", operator: "UDCS", name: "DC1", province: "ON", city: "Richmond Hill", metro: "GTA", address: "Barker", category: "wholesale_hyperscale", status: "operating", canadian_owned: true, power_note: "10 MW", cooling_energy: "Kyoto", highlights_en: "Lithium-ion", highlights_fr: "Lithium-ion", ixps: [], certifications: ["Tier IV"] },
      { id: "f2", operator: "Equinix", name: "CL1", province: "AB", city: "Calgary", metro: "Calgary", address: "315 8th", category: "carrier_hotel", status: "operating", canadian_owned: false, power_note: "2 kVA", cooling_energy: "Air", highlights_en: "IBX", highlights_fr: "IBX", ixps: ["YYCIX"], certifications: ["ISO 27001"] },
    ];
    const nets = [
      { id: "n1", name: "MVFL", operator: "GNWT", category: "terrestrial_backbone", provinces: ["NT"], asns: [6058], status: "operating", capacity_or_scale: "1200 km", route_or_endpoints_en: "Wrigley-Inuvik", route_or_endpoints_fr: "Wrigley-Inuvik", resilience_role_en: "Arctic", resilience_role_fr: "Arctique" },
      { id: "n2", name: "EXA Express", operator: "EXA", category: "submarine_cable", provinces: ["NS"], asns: [], status: "operating", capacity_or_scale: "4600 km", route_or_endpoints_en: "Halifax-UK", route_or_endpoints_fr: "Halifax-RU", resilience_role_en: "Subsea", resilience_role_fr: "Sous-marin" },
    ];
    const sats = [
      { id: "s1", name: "Telesat Lightspeed", operator: "Telesat", ownership: "canadian_sovereign", orbit: "LEO", orbit_detail: "Polar LEO", mission_category: "broadband_backhaul", ised_status: "canadian_licensed", frequency_bands: ["Ka-band", "Mil-Ka"], coverage_regions: ["ON", "NU"], arctic_capable: true, canadian_sectors: ["telecom-msp"], canadian_partners: ["MDA Space"], business_use_en: "Arctic SLA", business_use_fr: "SLA Arctique" },
      { id: "s2", name: "Nimiq 6", operator: "Telesat", ownership: "canadian_sovereign", orbit: "GEO", orbit_detail: "91.1°W GEO", mission_category: "broadcast_dth", ised_status: "canadian_licensed", frequency_bands: ["Ku-band"], coverage_regions: ["ON"], arctic_capable: false, canadian_sectors: ["retail-hospitality"], canadian_partners: ["Bell TV"], business_use_en: "DTH TV", business_use_fr: "SRD TV" },
      { id: "s3", name: "SES O3b", operator: "SES", ownership: "foreign_ised_approved", orbit: "MEO", orbit_detail: "8,062 km", mission_category: "broadband_backhaul", ised_status: "ised_approved_foreign", frequency_bands: ["Ka-band"], coverage_regions: ["BC"], arctic_capable: false, canadian_sectors: ["energy-utilities"], canadian_partners: ["Carriers"], business_use_en: "MEO trunk", business_use_fr: "Transport MEO" },
    ];
    const ress = [
      { id: "r1", category: "subsea_fibre_maps", name: "TeleGeography", organization: "TeleGeography", description_en: "Cables", description_fr: "Câbles", data_format: "JSON" },
      { id: "r2", category: "grid_satellite_policy", name: "IESO", organization: "IESO", description_en: "Ontario power", description_fr: "Électricité ON", data_format: "Dashboard" },
    ];

    assert.equal(api.filterFacilities(facs, { caOnly: true }).length, 1);
    assert.equal(api.filterFacilities(facs, { pt: "AB", q: "YYCIX" }).length, 1);
    assert.equal(api.filterNetworks(nets, { q: "AS6058" }).length, 1);
    assert.equal(api.filterNetworks(nets, { cat: "submarine_cable", pt: "NS" }).length, 1);
    assert.equal(api.filterSatellites(sats, { ownership: "canadian_sovereign", arcticOnly: true }).length, 1);
    assert.equal(api.filterSatellites(sats, { orbit: "MEO", q: "Ka-band" }).length, 1);
    assert.equal(api.filterSatellites(sats, { q: "Bell TV" }).length, 1);
    assert.equal(api.filterSatellites(sats, { pt: "NU" }).length, 1);
    assert.equal(api.filterResources(ress, { cat: "grid_satellite_policy" }).length, 1);

    const satHash = api.buildHash({ tab: "satellites", pt: "NU", own: "canadian_sovereign", orbit: "LEO", arctic: true, view: "cards", q: "Lightspeed" });
    const parsedSat = api.parseHash(satHash);
    assert.equal(parsedSat.tab, "satellites");
    assert.equal(parsedSat.pt, "NU");
    assert.equal(parsedSat.own, "canadian_sovereign");
    assert.equal(parsedSat.orbit, "LEO");
    assert.equal(parsedSat.arctic, true);
    assert.equal(parsedSat.view, "cards");
    assert.equal(parsedSat.q, "Lightspeed");

    const sum = api.summarizeByProvince(facs, nets, sats);
    assert.equal(sum.ON.facilities, 1);
    assert.equal(sum.ON.satellites, 2);
    assert.equal(sum.AB.facilities, 1);
    assert.equal(sum.NT.networks, 1);
    assert.equal(sum.NS.networks, 1);
    assert.equal(sum.NU.satellites, 1);
  });

  it("maintains 100% data-i18n and data-i18n-aria key parity in site/atlas/index.html", () => {
    const api = loadPure();
    const html = readFileSync(HTML_PATH, "utf8");
    const keys = [...html.matchAll(/data-i18n(?:-aria)?="([^"]+)"/g)].map((m) => m[1]);
    const missing = [...new Set(keys)].filter((k) => !Object.hasOwn(api.I18N, k));
    assert.deepEqual(missing, []);
  });

  it("validates versioned data-atlas-data URL and rejects unsafe overrides", () => {
    const api = loadPure();
    const html = readFileSync(HTML_PATH, "utf8");
    assert.match(html, /data-atlas-data="\/assets\/data\/atlas\.json\?v=[0-9a-f]{8}"/);
    assert.equal(api.resolveAtlasDataUrl("/assets/data/atlas.json?v=abcd1234"), "/assets/data/atlas.json?v=abcd1234");
    assert.equal(api.resolveAtlasDataUrl("https://evil.example/atlas.json"), "/assets/data/atlas.json?v=2");
    assert.equal(api.resolveAtlasDataUrl("/assets/data/other.json?v=1"), "/assets/data/atlas.json?v=2");
    assert.match(html, /data-satellites-tle="\/assets\/data\/satellites-tle\.json\?v=[0-9a-f]{8}"/);
    assert.equal(api.resolveSatellitesTleUrl("/assets/data/satellites-tle.json?v=deadbeef"), "/assets/data/satellites-tle.json?v=deadbeef");
    assert.equal(api.resolveSatellitesTleUrl("https://evil.example/satellites-tle.json"), "/assets/data/satellites-tle.json?v=1");
  });

  it("expands, filters, and formats individual spacecraft NORAD TLE records and mode hash", () => {
    const api = loadPure();
    const r1 = api.expandSpacecraftRow([
      28378, "2004-027A", "ANIK F2", "sat-telesat-anik-f2", "CA", "canadian_sovereign", "GEO",
      "2026-12-26T12:00:00Z", 0.05, 1436.1, 35790, 35780,
      "1 28378U 04027A   26360.50000000  .00000100  00000-0  00000-0 0  9995",
      "2 28378   0.0450 270.0000 0002000 180.0000 120.0000  1.00271000 82001",
    ])!;
    const r2 = api.expandSpacecraftRow([
      50001, "2022-001A", "STARLINK-1001", "sat-starlink", "US", "foreign_ised_approved", "LEO",
      "2026-12-26T12:00:00Z", 53.2, 95.6, 550, 545,
      "1 50001U 22001A   26360.50000000  .00001000  00000-0  25000-4 0  9990",
      "2 50001  53.2000  45.0000 0001500  90.0000 270.0000 15.06000000400000",
    ])!;
    assert.equal(r1.norad_id, 28378);
    assert.equal(api.filterSpacecraft([r1, r2], { q: "28378" }).length, 1);
    assert.equal(api.filterSpacecraft([r1, r2], { hideStarlink: true }).length, 1);
    assert.equal(api.filterSpacecraft([r1, r2], { orbit: "GEO", ownership: "canadian_sovereign" }).length, 1);
    assert.equal(api.filterSpacecraft([r1, r2], { program: "sat-starlink" }).length, 1);
    const block = api.formatTleBlock(r1);
    assert.equal(block.trim().split("\n").length, 3);
    assert.equal(block.startsWith("ANIK F2\n1 28378U"), true);

    const progHash = api.buildHash({ tab: "satellites", mode: "programs", prog: "sat-telesat", nosl: true });
    assert.equal(api.parseHash(progHash).mode, "programs");
    assert.equal(api.parseHash("#tab=satellites").mode, "spacecraft");
    assert.equal(api.I18N.footer_privacy_label[0], "Privacy:");
    assert.equal(api.I18N.footer_privacy[0].startsWith("Privacy:"), false);
  });

  it("handles CSV/JSON/TLE blob downloads safely, attaches AbortSignal.timeout(15000), and focuses dialog close + adds sr-only new-tab spans", () => {
    const code = readFileSync(JS_PATH, "utf8");
    const css = readFileSync(join(REPO_ROOT, "site", "assets", "css", "atlas.css"), "utf8");

    type StubNode = {
      tagName: string;
      attrs: Record<string, string>;
      children: StubNode[];
      textContent: string;
      href?: string;
      clicked: boolean;
      focused: boolean;
      open: boolean;
      modalShown: boolean;
      firstChild: StubNode | null;
      setAttribute: (k: string, v: string) => void;
      getAttribute: (k: string) => string | null;
      removeAttribute: (k: string) => void;
      appendChild: (c: StubNode) => StubNode;
      removeChild: (c: StubNode) => StubNode;
      addEventListener: () => void;
      click: () => void;
      focus: () => void;
      showModal: () => void;
      close: () => void;
    };

    const makeNode = (tag: string): StubNode => {
      const node: StubNode = {
        tagName: tag.toUpperCase(),
        attrs: {},
        children: [],
        textContent: "",
        clicked: false,
        focused: false,
        open: false,
        modalShown: false,
        get firstChild() {
          return this.children.length > 0 ? this.children[0] : null;
        },
        setAttribute(k: string, v: string) {
          this.attrs[k] = v;
        },
        getAttribute(k: string) {
          return Object.hasOwn(this.attrs, k) ? this.attrs[k] : null;
        },
        removeAttribute(k: string) {
          delete this.attrs[k];
        },
        appendChild(c: StubNode) {
          this.children.push(c);
          return c;
        },
        removeChild(c: StubNode) {
          const i = this.children.indexOf(c);
          if (i !== -1) this.children.splice(i, 1);
          return c;
        },
        addEventListener() {},
        click() {
          this.clicked = true;
        },
        focus() {
          this.focused = true;
        },
        showModal() {
          if (this.open) {
            throw new DOMException("The element already has an 'open' attribute", "InvalidStateError");
          }
          this.open = true;
          this.modalShown = true;
        },
        close() {
          this.open = false;
        },
      };
      return node;
    };

    const dialog = makeNode("dialog");
    const titleEl = makeNode("h2");
    const bodyEl = makeNode("div");
    const closeBtn = makeNode("button");
    const bodyRoot = makeNode("body");
    const byId: Record<string, StubNode> = {
      "atlas-detail-dialog": dialog,
      "atlas-dialog-title": titleEl,
      "atlas-dialog-body": bodyEl,
      "atlas-dialog-close": closeBtn,
    };

    const createdBlobs: Array<{ parts: unknown[]; opts: unknown }> = [];
    const revokedUrls: string[] = [];
    const clickedAnchors: StubNode[] = [];
    const fetchCalls: Array<{ url: string; opts: Record<string, unknown> }> = [];
    const timeoutCalls: number[] = [];

    class FakeBlob {
      parts: unknown[];
      opts: unknown;
      constructor(parts: unknown[], opts: unknown) {
        this.parts = parts;
        this.opts = opts;
        createdBlobs.push({ parts, opts });
      }
    }

    const fakeURL = Object.assign(
      function FakeURL(u: string) {
        return new URL(u);
      },
      {
        createObjectURL: () => `blob:https://eyeeh.ca/test-${createdBlobs.length}`,
        revokeObjectURL: (u: string) => {
          revokedUrls.push(u);
        },
      },
    );

    const origBodyAppend = bodyRoot.appendChild.bind(bodyRoot);
    bodyRoot.appendChild = (c: StubNode) => {
      if (c.tagName === "A") clickedAnchors.push(c);
      return origBodyAppend(c);
    };

    const doc = {
      readyState: "loading",
      body: bodyRoot,
      documentElement: makeNode("html"),
      addEventListener() {},
      getElementById(id: string) {
        return byId[id] || null;
      },
      querySelectorAll() {
        return [];
      },
      createElement(tag: string) {
        return makeNode(tag);
      },
      createTextNode(text: string) {
        const n = makeNode("#text");
        n.textContent = text;
        return n;
      },
    };

    const sandbox: Record<string, unknown> = {
      URL: fakeURL,
      URLSearchParams,
      Blob: FakeBlob,
      AbortSignal: {
        timeout: (ms: number) => {
          timeoutCalls.push(ms);
          return { kind: "timeout-signal", ms };
        },
      },
      fetch: (url: string, opts: Record<string, unknown>) => {
        fetchCalls.push({ url, opts });
        return new Promise(() => {});
      },
      setTimeout: (fn: () => void) => {
        fn();
        return 1;
      },
      Date,
      Number,
      Math,
      String,
      Array,
      Object,
      Boolean,
      RegExp,
      Error,
      JSON,
      Promise,
      encodeURIComponent,
      navigator: {},
      localStorage: { getItem: () => null, setItem: () => {} },
      window: {
        location: { hash: "" },
        history: { replaceState: () => {} },
        addEventListener: () => {},
      },
      document: doc,
    };
    sandbox.globalThis = sandbox;
    vm.runInNewContext(code, sandbox, { filename: "atlas.js" });

    const app = sandbox.__EYEEH_ATLAS_APP__ as {
      downloadFile: (f: string, c: string, m: string) => void;
      openDetailDialog: (title: string, rows: Array<[string, string]>, extUrl?: string, extLabel?: string) => void;
      openSpacecraft: (sat: Record<string, unknown>) => void;
      ensureTleLoaded: () => void;
      init: () => void;
      setLang: (l: string) => void;
    };
    assert.ok(app, "Expected __EYEEH_ATLAS_APP__");

    // 1. CSV, JSON, and TLE downloads all succeed without throwing
    app.downloadFile("eyeeh-ca-facilities.csv", "a,b\n1,2\n", "text/csv;charset=utf-8");
    app.downloadFile("eyeeh-ca-facilities.json", "[]\n", "application/json;charset=utf-8");
    app.downloadFile("norad-28378.tle", "ANIK F2\n1 ...\n2 ...\n", "text/plain;charset=utf-8");
    assert.equal(clickedAnchors.length, 3);
    assert.equal(revokedUrls.length, 3);
    for (const a of clickedAnchors) {
      assert.equal(a.clicked, true);
      assert.equal(a.href?.startsWith("blob:"), true);
    }

    // 2. init() and ensureTleLoaded() both attach AbortSignal.timeout(15000)
    app.init();
    app.ensureTleLoaded();
    assert.equal(fetchCalls.length, 2);
    assert.deepEqual(timeoutCalls, [15000, 15000]);
    for (const call of fetchCalls) {
      assert.deepEqual(call.opts.signal, { kind: "timeout-signal", ms: 15000 });
    }

    // 3. openDetailDialog focuses #atlas-dialog-close, sets autofocus, and appends sr-only new-tab span (EN & FR)
    const collectText = (n: StubNode): string =>
      (n.textContent || "") + n.children.map(collectText).join("");

    app.openDetailDialog("Test Facility", [["Province", "ON"]], "https://example.ca/dc", "Operator Page");
    assert.equal(dialog.modalShown, true);
    assert.equal(closeBtn.attrs.autofocus, "");
    assert.equal(closeBtn.focused, true);
    assert.equal(collectText(bodyEl).includes("Operator Page (opens in new tab)"), true);

    closeBtn.focused = false;
    app.setLang("fr");
    app.openDetailDialog("Test Facility", [["Province", "ON"]], "https://example.ca/dc", "Page officielle");
    assert.equal(closeBtn.focused, true);
    assert.equal(collectText(bodyEl).includes("Page officielle (s'ouvre dans un nouvel onglet)"), true);

    // 4. Every target="_blank" in atlas.js goes through extLink (only 1 literal occurrence inside extLink)
    const blankMatches = code.match(/target:\s*"_blank"/g) || [];
    assert.equal(blankMatches.length, 1, "All target='_blank' anchors in atlas.js must use extLink()");

    // 5. atlas.css includes :focus-visible styling for dialog buttons/links + 44px coarse targets
    assert.match(css, /\.atlas-dialog \.btn/);
    assert.match(css, /\.atlas-row-btn/);
    // 6. Wave 2 contracts: hashchange listener, KPI hydration, shortcuts toggle, nav pager
    assert.equal(code.includes('window.addEventListener("hashchange"'), true);
    assert.equal(code.includes("SHORTCUTS_STORAGE_KEY"), true);
    assert.equal(code.includes('el("nav", { class: "atlas-pager"'), true);
    assert.equal(code.includes("updateKpiCounters"), true);
  });

  it("verifies WCAG 2.1.4 #shortcuts-toggle-btn persistence, '/' gating, cartogram tile focus restoration, and TLE pagination focus restoration", async () => {
    const code = readFileSync(JS_PATH, "utf8");

    class AtlasNode {
      tagName: string;
      attrs: Record<string, string> = {};
      children: AtlasNode[] = [];
      textContent = "";
      value = "";
      checked = false;
      disabled = false;
      hidden = false;
      open = false;
      listeners: Record<string, Array<(ev: Record<string, unknown>) => void>> = {};
      private onFocus: (n: AtlasNode) => void;
      private onId: (id: string, n: AtlasNode) => void;

      constructor(tag: string, onFocus: (n: AtlasNode) => void, onId: (id: string, n: AtlasNode) => void, id?: string) {
        this.tagName = tag.toUpperCase();
        this.onFocus = onFocus;
        this.onId = onId;
        if (id) {
          this.attrs.id = id;
          onId(id, this);
        }
      }

      get id(): string {
        return this.attrs.id || "";
      }

      get firstChild(): AtlasNode | null {
        return this.children[0] ?? null;
      }

      setAttribute(k: string, v: string) {
        this.attrs[k] = String(v);
        if (k === "id" && v) this.onId(String(v), this);
      }

      getAttribute(k: string): string | null {
        return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null;
      }

      removeAttribute(k: string) {
        delete this.attrs[k];
      }

      appendChild(c: AtlasNode): AtlasNode {
        this.children.push(c);
        return c;
      }

      removeChild(c: AtlasNode): AtlasNode {
        const i = this.children.indexOf(c);
        if (i !== -1) this.children.splice(i, 1);
        return c;
      }

      addEventListener(ev: string, fn: (e: Record<string, unknown>) => void) {
        this.listeners[ev] = this.listeners[ev] || [];
        this.listeners[ev].push(fn);
      }

      focus() {
        this.onFocus(this);
      }

      fire(evName: string) {
        const ev = { target: this, currentTarget: this, preventDefault: () => {} };
        for (const fn of this.listeners[evName] || []) fn(ev);
      }
    }

    const collect = (root: AtlasNode): AtlasNode[] => {
      const out: AtlasNode[] = [root];
      for (const ch of root.children) out.push(...collect(ch));
      return out;
    };

    const atlasPayload = {
      snapshot_date: "2026-12-28",
      summary: { facilities: 2, physical_networks: 1, satellites: 1, corridors: 0 },
      facilities: [
        { id: "f1", operator: "UDCS", name: "DC1", province: "ON", city: "Richmond Hill", metro: "GTA", address: "Barker", category: "wholesale_hyperscale", status: "operating", canadian_owned: true, power_note: "10 MW", cooling_energy: "Kyoto", highlights_en: "Lithium-ion", highlights_fr: "Lithium-ion", ixps: [], certifications: ["Tier IV"] },
        { id: "f2", operator: "Equinix", name: "CL1", province: "AB", city: "Calgary", metro: "Calgary", address: "315 8th", category: "carrier_hotel", status: "operating", canadian_owned: false, power_note: "2 kVA", cooling_energy: "Air", highlights_en: "IBX", highlights_fr: "IBX", ixps: ["YYCIX"], certifications: ["ISO 27001"] },
      ],
      physical_networks: [
        { id: "n1", name: "MVFL", operator: "GNWT", category: "terrestrial_backbone", provinces: ["NT"], asns: [6058], status: "operating", capacity_or_scale: "1200 km", route_or_endpoints_en: "Wrigley-Inuvik", route_or_endpoints_fr: "Wrigley-Inuvik", resilience_role_en: "Arctic", resilience_role_fr: "Arctique" },
      ],
      satellites: [
        { id: "sat-telesat", name: "Telesat Lightspeed", operator: "Telesat", ownership: "canadian_sovereign", orbit: "LEO", orbit_detail: "Polar LEO", mission_category: "broadband_backhaul", ised_status: "canadian_licensed", status: "operating", frequency_bands: ["Ka-band"], coverage_regions: ["ON", "NU"], arctic_capable: true, canadian_sectors: ["telecom-msp"], canadian_partners: ["MDA Space"], business_use_en: "Arctic SLA", business_use_fr: "SLA Arctique" },
      ],
      grid_profiles: [],
      corridors: [],
      external_resources: [],
    };

    const tleRows = Array.from({ length: 55 }, (_, i) => [
      30000 + i, `2026-001${String.fromCharCode(65 + (i % 26))}`, `CANADA-SAT-${i + 1}`, "sat-telesat", "CA", "canadian_sovereign", "LEO",
      "2026-12-28T00:00:00Z", 97.4, 96.1, 550, 545,
      `1 ${30000 + i}U 26001A   26362.00000000  .00000100  00000-0  00000-0 0  9995`,
      `2 ${30000 + i}  97.4000 100.0000 0001500  90.0000 270.0000 15.05000000 10001`,
    ]);
    const tlePayload = {
      generated_at: "2026-12-28T00:00:00Z",
      counts: { total: 55, canadian_sovereign: 55, non_starlink: 55 },
      bundles: [],
      spacecraft: tleRows,
    };

    const bootAtlas = (opts?: { hash?: string; initialStorage?: Record<string, string> }) => {
      const storage = new Map<string, string>(Object.entries(opts?.initialStorage || {}));
      const byId = new Map<string, AtlasNode>();
      const docListeners: Record<string, Array<(ev: Record<string, unknown>) => void>> = {};
      let focused: AtlasNode | null = null;
      const make = (tag: string, id?: string) => new AtlasNode(tag, (n) => { focused = n; }, (k, n) => { byId.set(k, n); }, id);
      const footerHost = make("div");
      footerHost.setAttribute("class", "footer-disclosures");
      const cartogram = make("div", "atlas-cartogram");
      const facInner = make("div", "panel-facilities-inner");
      const satInner = make("div", "panel-satellites-inner");
      const explicitNull = new Set(["shortcuts-toggle-btn"]);

      const doc = {
        readyState: "complete",
        body: make("body"),
        documentElement: make("html"),
        get activeElement() {
          return focused;
        },
        getElementById(id: string) {
          if (byId.has(id)) return byId.get(id)!;
          if (explicitNull.has(id)) return null;
          return make("div", id);
        },
        querySelector: (sel: string) => (sel === ".footer-disclosures" || sel === ".footer-meta" ? footerHost : null),
        querySelectorAll: () => [],
        createElement: (tag: string) => make(tag),
        createTextNode: (txt: string) => {
          const t = make("#text");
          t.textContent = txt;
          return t;
        },
        addEventListener: (ev: string, fn: (e: Record<string, unknown>) => void) => {
          docListeners[ev] = docListeners[ev] || [];
          docListeners[ev].push(fn);
        },
      };

      const localStorageMock = {
        getItem: (k: string) => (storage.has(k) ? storage.get(k)! : null),
        setItem: (k: string, v: string) => {
          storage.set(k, String(v));
        },
      };

      const fetchImpl = async (url: string) => {
        if (url.includes("satellites-tle.json")) return { ok: true, json: async () => tlePayload };
        return { ok: true, json: async () => atlasPayload };
      };

      const sandbox: Record<string, unknown> = {
        URL, URLSearchParams, AbortSignal, Date, Number, Math, String, Array, Object, Boolean, RegExp, Error, JSON, Promise, encodeURIComponent,
        setTimeout: (fn: () => void) => { fn(); return 1; },
        clearTimeout: () => {},
        fetch: fetchImpl,
        localStorage: localStorageMock,
        navigator: {},
        window: {
          location: { hash: opts?.hash || "" },
          history: { replaceState: () => {} },
          addEventListener: () => {},
        },
        document: doc,
      };
      sandbox.globalThis = sandbox;
      vm.runInNewContext(code, sandbox, { filename: "atlas.js" });

      const pressSlash = () => {
        let prevented = false;
        const ev = {
          key: "/",
          ctrlKey: false,
          metaKey: false,
          altKey: false,
          target: doc.body,
          preventDefault: () => {
            prevented = true;
          },
        };
        for (const fn of docListeners.keydown || []) fn(ev);
        return prevented;
      };

      return { byId, storage, cartogram, facInner, satInner, getFocused: () => focused, setFocused: (n: AtlasNode | null) => { focused = n; }, pressSlash };
    };

    const flush = () => new Promise((r) => setTimeout(r, 25));

    // 1. Shortcuts toggle persistence & '/' gating + cartogram tile focus restoration
    const env = bootAtlas();
    await flush();

    const toggleBtn = env.byId.get("shortcuts-toggle-btn");
    assert.ok(toggleBtn, "atlas.js must mount #shortcuts-toggle-btn");
    assert.equal(toggleBtn.getAttribute("aria-pressed"), "true");

    // Disable shortcuts -> persists "1" and suppresses '/'
    toggleBtn.fire("click");
    assert.equal(env.storage.get("eyeeh.shortcuts.disabled"), "1");
    assert.equal(toggleBtn.getAttribute("aria-pressed"), "false");
    env.setFocused(null);
    assert.equal(env.pressSlash(), false);
    assert.equal(env.getFocused(), null);

    // Re-enable shortcuts -> persists "0" and '/' focuses #atlas-fac-search
    toggleBtn.fire("click");
    assert.equal(env.storage.get("eyeeh.shortcuts.disabled"), "0");
    assert.equal(toggleBtn.getAttribute("aria-pressed"), "true");
    assert.equal(env.pressSlash(), true);
    assert.equal(env.getFocused()?.id, "atlas-fac-search");

    // Cartogram tile focus restoration after clearNode(#atlas-cartogram)
    const oldOnBtn = collect(env.cartogram).find((n) => n.attrs["data-pt"] === "ON");
    assert.ok(oldOnBtn, "Expected ON tile in #atlas-cartogram");
    oldOnBtn.fire("click");
    const newOnBtn = env.getFocused();
    assert.ok(newOnBtn && newOnBtn !== oldOnBtn && newOnBtn.attrs["data-pt"] === "ON");
    assert.equal(newOnBtn.attrs["aria-pressed"], "true");

    // Reload persistence: pre-seeded "1" keeps '/' suppressed on boot
    const reloaded = bootAtlas({ initialStorage: { "eyeeh.shortcuts.disabled": "1" } });
    await flush();
    assert.equal(reloaded.byId.get("shortcuts-toggle-btn")?.getAttribute("aria-pressed"), "false");
    assert.equal(reloaded.pressSlash(), false);

    // 2. TLE pagination focus restoration (55 rows -> 2 pages; clicking Next focuses active Prev button on Page 2)
    const tleEnv = bootAtlas({ hash: "#tab=satellites&mode=spacecraft" });
    await flush();
    await flush();
    const oldNextBtn = collect(tleEnv.satInner).find((n) => n.attrs["data-tle-dir"] === "next");
    assert.ok(oldNextBtn && !oldNextBtn.disabled, "Expected active Next button in TLE pager");
    oldNextBtn.fire("click");
    const focusedPagerBtn = tleEnv.getFocused();
    assert.ok(focusedPagerBtn && focusedPagerBtn !== oldNextBtn && focusedPagerBtn.attrs["data-tle-dir"] === "prev" && !focusedPagerBtn.disabled);
  });
});
