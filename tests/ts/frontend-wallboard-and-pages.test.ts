import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import vm from "node:vm";

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");

function createStubDocument() {
  return {
    readyState: "loading",
    addEventListener: () => {},
    documentElement: { setAttribute: () => {}, removeAttribute: () => {} },
    createTextNode: (text: string) => ({ nodeType: 3, textContent: text }),
    createElement: (tag: string) => {
      const attrs: Record<string, string> = {};
      const children: unknown[] = [];
      return {
        tagName: tag.toUpperCase(),
        attrs,
        children,
        setAttribute: (k: string, v: string) => {
          attrs[k] = v;
        },
        appendChild: (c: unknown) => {
          children.push(c);
          return c;
        },
      };
    },
  };
}

function loadPureScript(relPath: string, exportKey: string): Record<string, unknown> {
  const code = readFileSync(join(REPO_ROOT, relPath), "utf8");
  const document = createStubDocument();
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
    Intl,
    JSON,
    encodeURIComponent,
    decodeURIComponent,
    parseInt,
    parseFloat,
    isFinite,
    window: {
      location: { hash: "", search: "", pathname: "/", origin: "https://eyeeh.ca" },
      matchMedia: () => ({ matches: false }),
    },
    document,
    navigator: {},
  };
  (sandbox.window as Record<string, unknown>).window = sandbox.window;
  (sandbox.window as Record<string, unknown>).document = document;
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox, { filename: relPath });
  const exported = sandbox[exportKey];
  assert.ok(exported && typeof exported === "object", `Expected ${exportKey} export from ${relPath}`);
  return exported as Record<string, unknown>;
}

describe("Wallboard pure engine (eyeeh.js __EYEEH_PURE__)", () => {
  const pure = loadPureScript("site/assets/js/eyeeh.js", "__EYEEH_PURE__") as {
    CATEGORY_ORDER: string[];
    WALLBOARD_STORAGE_KEY: string;
    WALLBOARD_BUILTINS: Array<{ id: string; config: { categories: string[] } }>;
    defaultWallboardConfig: () => Record<string, unknown>;
    normalizeWallboardConfig: (raw: unknown) => {
      id: string;
      name: string;
      noc: boolean;
      kiosk: boolean;
      density: string;
      cols: string;
      scale: string;
      sort: string;
      scope: string;
      categories: string[];
      slugs: string[];
      rotateSec: number;
      pageSize: number;
      refreshSec: number;
      widgets: Record<string, boolean>;
    };
    parseWallboardHash: (hash: string, search?: string) => { active: boolean; config: Record<string, unknown> | null };
    buildWallboardHash: (cfg: unknown) => string;
    sortWallboardServices: (list: unknown[], sortKey: string, histFn?: (s: unknown) => unknown) => Array<Record<string, unknown>>;
  };

  const toHost = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

  it("validates built-in wallboard presets against canonical CATEGORY_ORDER names", () => {
    assert.equal(pure.WALLBOARD_STORAGE_KEY, "eyeeh-wallboards");
    const ids = pure.WALLBOARD_BUILTINS.map((b) => b.id);
    assert.deepEqual(toHost(ids), ["all", "impacted_noc", "ca_stack", "cloud_sec"]);
    for (const preset of pure.WALLBOARD_BUILTINS) {
      for (const cat of preset.config.categories) {
        assert.equal(
          pure.CATEGORY_ORDER.includes(cat),
          true,
          `Preset ${preset.id} has unknown category ${cat}`,
        );
      }
    }
  });

  it("enforces E9 >= 60s refresh floor, sanitizes XSS/enum inputs, and guarantees at least one widget", () => {
    const clean = toHost(pure.normalizeWallboardConfig({
      id: "bad!id<script>",
      name: "  NOC\r\n<script>Wallboard</script>  ",
      noc: 1,
      kiosk: "yes",
      density: "huge",
      cols: "99",
      scale: "giant",
      sort: "drop_table",
      scope: "evil",
      categories: ["productivity, cloud & identity", "not-a-category", "Canadian Telecom & ISP Backbones"],
      slugs: ["github", "javascript:alert(1)", "aws"],
      rotateSec: 3,
      pageSize: 2,
      refreshSec: 10,
      widgets: { banner: false, kpis: false, network: false, services: false, incidents: false, breaches: false },
    }));

    assert.equal(clean.id, "all");
    assert.equal(clean.name.includes("<"), false);
    assert.equal(clean.name.includes("\n"), false);
    assert.equal(clean.density, "compact");
    assert.equal(clean.cols, "auto");
    assert.equal(clean.scale, "normal");
    assert.equal(clean.sort, "severity");
    assert.equal(clean.scope, "all");
    assert.deepEqual(clean.categories, ["Productivity, Cloud & Identity", "Canadian Telecom & ISP Backbones"]);
    assert.deepEqual(clean.slugs, ["github", "aws"]);
    assert.equal(clean.rotateSec, 10);
    assert.equal(clean.pageSize, 4);
    assert.equal(clean.refreshSec, 60);
    assert.equal(clean.widgets.services, true);
  });

  it("roundtrips shareable #wb= hashes with pipe-delimited comma categories and ignores non-wallboard hashes", () => {
    assert.deepEqual(toHost(pure.parseWallboardHash("", "")), { active: false, config: null });
    assert.deepEqual(toHost(pure.parseWallboardHash("#cat=all", "")), { active: false, config: null });
    assert.equal(pure.parseWallboardHash("", "?wallboard=1").active, true);
    assert.equal(pure.parseWallboardHash("#wb", "").active, true);

    const custom = toHost(pure.normalizeWallboardConfig({
      id: "custom-noc",
      name: "Core Toronto NOC",
      noc: true,
      kiosk: true,
      density: "micro",
      cols: "4",
      scale: "large",
      sort: "latency",
      scope: "categories",
      categories: ["Productivity, Cloud & Identity", "Canadian Telecom & ISP Backbones"],
      slugs: ["rogers", "github"],
      rotateSec: 30,
      pageSize: 12,
      refreshSec: 120,
      widgets: { banner: true, kpis: false, network: true, services: true, incidents: true, breaches: true },
    }));

    const hash = pure.buildWallboardHash(custom);
    assert.equal(hash.startsWith("#wb="), true);
    const parsed = toHost(pure.parseWallboardHash(hash, ""));
    assert.equal(parsed.active, true);
    assert.deepEqual(parsed.config, custom);

    // Hostile URL tampering stays safely scrubbed and clamped
    const hostile = toHost(pure.parseWallboardHash(
      "#wb=name=%3Cscript%3E&ref=5&cats=fake|Canadian%20Telecom%20%26%20ISP%20Backbones",
      "",
    ));
    const hCfg = hostile.config as ReturnType<typeof pure.normalizeWallboardConfig>;
    assert.equal(hCfg.refreshSec, 60);
    assert.equal(hCfg.name.includes("<"), false);
    assert.deepEqual(hCfg.categories, ["Canadian Telecom & ISP Backbones"]);
  });

  it("sorts services accurately by severity, latency, uptime, category, and name", () => {
    const sample = [
      { slug: "z-op", display_name: "Zebra Op", category: "Canadian Telecom & ISP Backbones", status: "operational", latency_ms: 40, uptime_24h_pct: 100, active_incidents: [] },
      { slug: "m-deg", display_name: "Maple Deg", category: "Productivity, Cloud & Identity", status: "degraded", latency_ms: 1450, uptime_24h_pct: 96.5, active_incidents: [{ id: "1" }] },
      { slug: "a-out", display_name: "Alpha Outage", category: "Canadian POS, Payments & E-Commerce", status: "major_outage", latency_ms: 90, uptime_24h_pct: 82.0, active_incidents: [{ id: "2" }] },
      { slug: "n-unk", display_name: "North Unknown", category: "Productivity, Cloud & Identity", status: "unknown", latency_ms: null, uptime_24h_pct: null, active_incidents: [] },
    ];

    assert.deepEqual(
      pure.sortWallboardServices(sample, "severity").map((s) => s.slug),
      ["a-out", "m-deg", "n-unk", "z-op"],
    );
    assert.deepEqual(
      pure.sortWallboardServices(sample, "latency").map((s) => s.slug),
      ["m-deg", "a-out", "z-op", "n-unk"],
    );
    assert.deepEqual(
      pure.sortWallboardServices(sample, "uptime").map((s) => s.slug),
      ["a-out", "m-deg", "z-op", "n-unk"],
    );
    assert.deepEqual(
      pure.sortWallboardServices(sample, "name").map((s) => s.slug),
      ["a-out", "m-deg", "n-unk", "z-op"],
    );
    assert.equal(pure.sortWallboardServices(sample, "category")[0].category, "Productivity, Cloud & Identity");
  });
});

describe("Network & Breaches pure helpers plus mobile/wallboard HTML & CSS contracts", () => {
  it("computes Vendor DNS health rollups cleanly in __EYEEH_NET_PURE__.summarizeVendorDns", () => {
    const netPure = loadPureScript("site/assets/js/network.js", "__EYEEH_NET_PURE__") as {
      summarizeVendorDns: (entries: unknown[]) => {
        total: number;
        operational: number;
        dnssec: number;
      };
    };

    const summary = JSON.parse(JSON.stringify(netPure.summarizeVendorDns([
      { status: "operational", dnssec_ad: true, resolver: "cf_1111" },
      { status: "degraded", dnssec_ad: false, resolver: "google_8888" },
      { status: "major_outage", dnssec_ad: false, resolver: "cf_1111" },
      { status: "unknown", dnssec_ad: null, resolver: "google_8888" },
    ]))) as Record<string, number>;
    assert.deepEqual(summary, {
      total: 4,
      operational: 1,
      dnssec: 1,
    });
  });

  it("enforces __EYEEH_BREACHES_PURE__ filter counts, CSV formula escaping, staleness, and sink safety", () => {
    const breachesPure = loadPureScript("site/assets/js/breaches.js", "__EYEEH_BREACHES_PURE__") as {
      defaultFilters: () => Record<string, unknown>;
      parseHashString: (h: string) => Record<string, unknown>;
      countActiveSecondaryFilters: (f: Record<string, unknown>) => number;
      csvCell: (v: unknown) => string;
      resolveEffectiveGeneratedAt: (iso: string | null, fh: Array<{ last_synced_at?: string | null }> | null) => string | null;
      computeStale: (iso: string, nowMs: number) => { stale: boolean };
      safeHttpsUrl: (u: unknown) => string | null;
      el: (tag: string, attrs?: Record<string, unknown> | null, children?: unknown) => unknown;
    };

    const def = breachesPure.defaultFilters();
    assert.equal(breachesPure.countActiveSecondaryFilters(def), 0);

    const parsed = breachesPure.parseHashString("#src=hibp&sev=critical&sort=severity&corrob=1&q=acme");
    assert.equal(parsed.src, "hibp");
    assert.equal(parsed.sev, "critical");
    assert.equal(parsed.sort, "severity");
    assert.equal(parsed.corrob, true);
    assert.equal(parsed.q, "acme");
    assert.ok(breachesPure.countActiveSecondaryFilters(parsed) >= 3);

    assert.equal(breachesPure.csvCell("=SUM(A1)"), "'=SUM(A1)");
    assert.equal(breachesPure.csvCell("=SUM(A1),B2"), `"'=SUM(A1),B2"`);
    assert.equal(breachesPure.csvCell("+cmd"), "'+cmd");
    assert.equal(breachesPure.csvCell("@evil"), "'@evil");
    assert.equal(breachesPure.safeHttpsUrl("javascript:alert(1)"), null);
    assert.equal(breachesPure.safeHttpsUrl("https://cyber.gc.ca/en/alerts"), "https://cyber.gc.ca/en/alerts");
    assert.equal(breachesPure.computeStale("2026-12-22T12:00:00Z", Date.parse("2026-12-22T12:15:00Z")).stale, false);
    assert.equal(breachesPure.computeStale("2026-12-22T05:00:00Z", Date.parse("2026-12-22T12:15:00Z")).stale, true);
    const effective = breachesPure.resolveEffectiveGeneratedAt("2026-12-26T18:44:19.755Z", [
      { last_synced_at: "2026-12-27T00:00:33.000Z" },
      { last_synced_at: "2026-12-27T03:04:33.000Z" },
      { last_synced_at: "not-a-date" },
    ]);
    assert.equal(effective, "2026-12-27T03:04:33.000Z");
    assert.equal(breachesPure.computeStale(effective!, Date.parse("2026-12-27T03:23:00.000Z")).stale, false);
    assert.equal(breachesPure.resolveEffectiveGeneratedAt("2026-12-27T04:00:00.000Z", [{ last_synced_at: "2026-12-27T03:00:00.000Z" }]), "2026-12-27T04:00:00.000Z");

    assert.throws(() => breachesPure.el("script", null, "x"), /Forbidden tag/);
    assert.throws(() => breachesPure.el("div", { style: "color:red" }, "x"), /Disallowed attribute/);
    assert.throws(() => breachesPure.el("div", { onclick: "x()" }, "x"), /Disallowed event handler/);
    assert.throws(() => breachesPure.el("a", { href: "javascript:alert(1)" }, "x"), /Unsafe URL/);
  });

  it("verifies mobile drawers, responsive tables, and Wallboard HTML/CSS hooks across pages", () => {
    const indexHtml = readFileSync(join(REPO_ROOT, "site", "index.html"), "utf8");
    const networkHtml = readFileSync(join(REPO_ROOT, "site", "network", "index.html"), "utf8");
    const breachesHtml = readFileSync(join(REPO_ROOT, "site", "breaches", "index.html"), "utf8");
    const css = readFileSync(join(REPO_ROOT, "site", "assets", "css", "eyeeh.css"), "utf8");
    const eyeehJs = readFileSync(join(REPO_ROOT, "site", "assets", "js", "eyeeh.js"), "utf8");

    for (const reqId of [
      'id="open-wallboard-btn"',
      'id="wallboard-hud"',
      'id="wallboard-studio"',
      'id="wallboard-breaches-section"',
      'id="wallboard-kiosk-bar"',
      'id="mobile-filters-toggle"',
      'id="filter-drawer-body"',
    ]) {
      assert.equal(indexHtml.includes(reqId), true, `site/index.html missing ${reqId}`);
    }
    assert.equal(networkHtml.includes('id="net-filters-toggle"'), true);
    assert.equal(networkHtml.includes('id="vendor-dns-section"'), true);
    assert.equal(breachesHtml.includes('id="breach-filters-toggle"'), true);

    for (const cssRule of [
      "overflow-x: clip",
      "service-table--responsive",
      "filter-drawer-body",
      "pointer: coarse",
      'data-wallboard="true"',
      'data-wb-noc="true"',
      'data-wb-kiosk="true"',
      'data-wb-density="micro"',
      ".service-tile-micro",
    ]) {
      assert.equal(css.includes(cssRule), true, `eyeeh.css missing ${cssRule}`);
    }
    assert.equal(eyeehJs.includes("service-table--responsive"), true);
    assert.equal(eyeehJs.includes("service-tile-micro"), true);

    // Mobile header controls wrap cleanly (zero right-edge clipping / overflow-x: auto at 320px-820px)
    const mq820Start = css.indexOf("@media (max-width: 820px)");
    const mq780Start = css.indexOf("@media (max-width: 780px)", mq820Start);
    const mq640Start = css.indexOf("@media (max-width: 640px)", mq780Start);
    const mq640End = css.indexOf("@media (prefers-reduced-motion: reduce)", mq640Start);
    assert.ok(mq820Start > 0 && mq780Start > mq820Start && mq640Start > mq780Start && mq640End > mq640Start);
    const mq820Block = css.slice(mq820Start, mq780Start);
    const mq640Block = css.slice(mq640Start, mq640End);
    for (const block of [mq820Block, mq640Block]) {
      assert.match(block, /\.header-actions\s*\{[^}]*flex-wrap:\s*wrap/s);
      assert.match(block, /\.header-actions\s*\{[^}]*max-width:\s*100%/s);
      assert.match(block, /\.header-actions\s*\{[^}]*overflow-x:\s*visible/s);
      assert.equal(/\.header-actions\s*\{[^}]*flex-wrap:\s*nowrap/s.test(block), false);
      assert.equal(/\.header-actions\s*\{[^}]*overflow-x:\s*auto/s.test(block), false);
    }
    assert.match(mq820Block, /\.header-inner\s*\{[^}]*flex-wrap:\s*wrap/s);
    assert.match(mq820Block, /\.header-actions \.segmented,\s*\.header-actions \.theme-switch\s*\{[^}]*flex-wrap:\s*wrap/s);
    assert.match(mq640Block, /\.header-actions \.btn\s*\{[^}]*max-width:\s*100%[^}]*white-space:\s*normal/s);
  });

  it("enforces Cycle 7 polling backoff, keyboard roving/tabs, heading hierarchy, and export/focus contracts", () => {
    const netPure = loadPureScript("site/assets/js/network.js", "__EYEEH_NET_PURE__") as {
      parseAsnHash: (hash: string) => string;
      computeNextBackoffMs: (n: number) => number;
    };
    assert.equal(netPure.parseAsnHash("#asn=812"), "AS812");
    assert.equal(netPure.parseAsnHash("#asn=as13335"), "AS13335");
    assert.equal(netPure.parseAsnHash("#asn=AS577&foo=bar"), "AS577");
    assert.equal(netPure.parseAsnHash("#asn=invalid"), "");
    assert.equal(netPure.parseAsnHash("#asn=0"), "");
    assert.equal(netPure.parseAsnHash("#asn=4294967296"), "");
    assert.equal(netPure.parseAsnHash(""), "");
    assert.deepEqual(
      [1, 2, 3, 4, 7].map((n) => netPure.computeNextBackoffMs(n)),
      [60_000, 120_000, 240_000, 300_000, 300_000],
    );

    const eyeehJs = readFileSync(join(REPO_ROOT, "site", "assets", "js", "eyeeh.js"), "utf8");
    const breachesJs = readFileSync(join(REPO_ROOT, "site", "assets", "js", "breaches.js"), "utf8");
    const networkJs = readFileSync(join(REPO_ROOT, "site", "assets", "js", "network.js"), "utf8");

    // eyeeh.js: >=60s wallboard polling, timeout AbortSignal, visibility backoff gate, roving sparkline & embed tabs, h3/h4 cards
    assert.equal(eyeehJs.includes("var ERROR_BACKOFF_MS = [60000, 120000, 240000, 300000];"), true);
    assert.equal(eyeehJs.includes("function getActivePollWaitMs()"), true);
    assert.equal(eyeehJs.includes("Math.max(60 * 1000, wbSec * 1000)"), true);
    assert.equal(eyeehJs.includes("createPollTimeoutSignal(10000)"), true);
    assert.equal(eyeehJs.includes("state.consecutiveErrors > 0 && state.nextAllowedPollAtMs > Date.now()"), true);
    assert.equal(eyeehJs.includes("ageSinceFetch >= 60 * 1000 && state.consecutiveErrors === 0 && (staleInfo.stale || state.fallbackActive)"), true);
    assert.equal(eyeehJs.includes("40 Canadian ISP & backbone ASNs"), true);
    assert.equal(eyeehJs.includes("26 Canadian ISP & backbone ASNs"), false);
    const indexHtmlCheck = readFileSync(join(REPO_ROOT, "site", "index.html"), "utf8");
    assert.equal(indexHtmlCheck.includes("40 Canadian ISP &amp; backbone ASNs"), true);
    assert.equal(indexHtmlCheck.includes("26 Canadian ISP"), false);
    const netHtmlCheck = readFileSync(join(REPO_ROOT, "site", "network", "index.html"), "utf8");
    assert.equal(netHtmlCheck.includes("Quad9 9.9.9.9"), true);
    assert.equal(netHtmlCheck.includes('id="vendor-dns-wrap" class="table-wrap" tabindex="0" role="region"'), true);
    assert.equal(netHtmlCheck.includes('id="isp-table-wrap" class="table-wrap" tabindex="0" role="region"'), true);
    assert.equal(netHtmlCheck.includes('id="ixp-table-wrap" class="table-wrap" tabindex="0" role="region"'), true);
    assert.equal(networkJs.includes("Quad9 9.9.9.9"), true);
    assert.equal(eyeehJs.includes("SHORTCUTS_STORAGE_KEY"), true);
    assert.equal(networkJs.includes("SHORTCUTS_STORAGE_KEY"), true);
    assert.equal(breachesJs.includes("SHORTCUTS_STORAGE_KEY"), true);
    assert.equal(eyeehJs.includes('origBtns[ob].removeAttribute("data-orig-label")'), true);
    assert.equal(eyeehJs.includes('setText("footer-govdata-link"'), true);
    assert.equal(eyeehJs.includes('setText("footer-atlas-link"'), true);
    assert.equal(eyeehJs.includes('tabindex: idx === total - 1 ? "0" : "-1"'), true);
    assert.equal(eyeehJs.includes("function buildServiceCard(svc, headingTag)"), true);
    assert.equal(eyeehJs.includes("function buildMicroTile(svc, headingTag)"), true);
    assert.equal(eyeehJs.includes('buildMicroTile(svc, "h3")'), true);
    assert.equal(eyeehJs.includes('buildServiceCard(svc, "h3")'), true);
    assert.equal(eyeehJs.includes('activateEmbedTab(nextBtn.getAttribute("data-embed-tab") || "feeds")'), true);
    assert.equal(eyeehJs.includes('setText("footer-intelligence-link", "Intelligence", "Renseignements")'), true);
    assert.ok(eyeehJs.indexOf("state.nextAllowedPollAtMs = Date.now() + wait;") < eyeehJs.indexOf('refs.pollStatus.textContent = t("Auto-refresh paused while this tab is hidden."'));

    // breaches.js: pagination heading focus, export URL sanitization, fetch timeout + stale feedHealth clear
    assert.equal(breachesJs.includes("function scrollToFeedTop(focusHeading)"), true);
    assert.equal(breachesJs.includes("scrollToFeedTop(true);"), true);
    assert.equal(breachesJs.includes("function sanitizeExportEntry(entry)"), true);
    assert.equal(breachesJs.includes("copy.reference_url = safeHttpsUrl(copy.reference_url) || null;"), true);
    assert.equal(breachesJs.includes("copy.url = safeHttpsUrl(copy.url) || null;"), true);
    assert.equal(breachesJs.includes("createTimeoutSignal(10000)"), true);
    assert.match(breachesJs, /if \(state\.items\.length === 0\)\s*\{\s*state\.counts = \{\};\s*state\.feedHealth = null;/);

    // network.js: timeout signal, visibility backoff gate, ASN hash listener, bottom row menu flip-up & Escape close
    assert.equal(networkJs.includes("createTimeoutSignal(10000)"), true);
    assert.equal(networkJs.includes("state.consecutiveErrors > 0 && state.nextAllowedPollAtMs > 0"), true);
    assert.equal(networkJs.includes('window.addEventListener("hashchange"'), true);
    assert.equal(networkJs.includes("net-more-details net-more-details--up"), true);
    assert.equal(networkJs.includes('ev.key === "Escape"'), true);
    assert.equal(networkJs.includes("function renderIspTable()"), true);
  });

  it("verifies WCAG 2.1.4 #shortcuts-toggle-btn persistence, single-key shortcut gating, and sort-button focus restoration across eyeeh.js, network.js, and breaches.js", async () => {
    class MockEl {
      tagName: string;
      attrs: Record<string, string> = {};
      children: MockEl[] = [];
      parentNode: MockEl | null = null;
      textContent = "";
      value = "";
      checked = false;
      disabled = false;
      hidden = false;
      open = false;
      isContentEditable = false;
      options: MockEl[] = [];
      listeners: Record<string, Array<(ev: Record<string, unknown>) => void>> = {};
      private onFocus: (el: MockEl) => void;
      private onIdSet: (id: string, el: MockEl) => void;

      constructor(
        tag: string,
        onFocus: (el: MockEl) => void,
        onIdSet: (id: string, el: MockEl) => void,
        id?: string,
      ) {
        this.tagName = tag.toUpperCase();
        this.onFocus = onFocus;
        this.onIdSet = onIdSet;
        if (id) {
          this.attrs.id = id;
          onIdSet(id, this);
        }
      }

      get id(): string {
        return this.attrs.id || "";
      }

      set id(v: string) {
        this.attrs.id = v;
        if (v) this.onIdSet(v, this);
      }

      get firstChild(): MockEl | null {
        return this.children[0] ?? null;
      }

      get classList() {
        const el = this;
        const list = () => (el.attrs.class || "").split(/\s+/).filter(Boolean);
        return {
          add: (...cls: string[]) => {
            const set = new Set([...list(), ...cls]);
            el.attrs.class = [...set].join(" ");
          },
          remove: (...cls: string[]) => {
            el.attrs.class = list().filter((c) => !cls.includes(c)).join(" ");
          },
          contains: (c: string) => list().includes(c),
        };
      }

      setAttribute(k: string, v: string) {
        this.attrs[k] = String(v);
        if (k === "id" && v) this.onIdSet(String(v), this);
      }

      getAttribute(k: string): string | null {
        return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null;
      }

      removeAttribute(k: string) {
        delete this.attrs[k];
      }

      appendChild(c: MockEl): MockEl {
        c.parentNode = this;
        this.children.push(c);
        return c;
      }

      removeChild(c: MockEl): MockEl {
        const i = this.children.indexOf(c);
        if (i !== -1) this.children.splice(i, 1);
        c.parentNode = null;
        return c;
      }

      addEventListener(ev: string, fn: (e: Record<string, unknown>) => void) {
        this.listeners[ev] = this.listeners[ev] || [];
        this.listeners[ev].push(fn);
      }

      focus() {
        this.onFocus(this);
      }

      matches(sel: string): boolean {
        const attrVal = sel.match(/^\[([a-z0-9_-]+)="([^"]*)"\]$/i);
        if (attrVal) return this.getAttribute(attrVal[1]) === attrVal[2];
        const attrOnly = sel.match(/^\[([a-z0-9_-]+)\]$/i);
        if (attrOnly) return this.getAttribute(attrOnly[1]) !== null;
        if (sel.startsWith(".")) return this.classList.contains(sel.slice(1));
        if (sel.startsWith("#")) return this.id === sel.slice(1);
        return this.tagName.toLowerCase() === sel.toLowerCase();
      }

      closest(sel: string): MockEl | null {
        let cur: MockEl | null = this;
        while (cur) {
          if (cur.matches(sel)) return cur;
          cur = cur.parentNode;
        }
        return null;
      }

      querySelectorAll(sel: string): MockEl[] {
        const out: MockEl[] = [];
        const walk = (n: MockEl) => {
          for (const ch of n.children) {
            if (ch.matches(sel)) out.push(ch);
            walk(ch);
          }
        };
        walk(this);
        return out;
      }

      querySelector(sel: string): MockEl | null {
        return this.querySelectorAll(sel)[0] ?? null;
      }

      click() {
        let cur: MockEl | null = this;
        const ev: { target: MockEl; currentTarget: MockEl; preventDefault: () => void } = {
          target: this,
          currentTarget: this,
          preventDefault: () => {},
        };
        while (cur) {
          ev.currentTarget = cur;
          for (const fn of cur.listeners.click || []) fn(ev);
          cur = cur.parentNode;
        }
      }
    }

    function createInteractiveEnv(
      relPath: string,
      opts: {
        initialStorage?: Record<string, string>;
        fetchImpl: (url: string, init?: Record<string, unknown>) => Promise<unknown>;
        selectorOverrides?: (make: (tag: string, id?: string) => MockEl) => Record<string, MockEl[]>;
      },
    ) {
      const code = readFileSync(join(REPO_ROOT, relPath), "utf8");
      const storage = new Map<string, string>(Object.entries(opts.initialStorage || {}));
      const byId = new Map<string, MockEl>();
      const docListeners: Record<string, Array<(ev: Record<string, unknown>) => void>> = {};
      let focused: MockEl | null = null;
      let fullscreenRequests = 0;

      const onFocus = (el: MockEl) => {
        focused = el;
      };
      const onIdSet = (id: string, el: MockEl) => {
        byId.set(id, el);
      };
      const make = (tag: string, id?: string) => new MockEl(tag, onFocus, onIdSet, id);
      const explicitNullIds = new Set(["shortcuts-toggle-btn"]);
      const footerHost = make("div");
      footerHost.setAttribute("class", "footer-disclosures");
      const rootEl = make("html");
      (rootEl as unknown as { requestFullscreen: () => Promise<void> }).requestFullscreen = () => {
        fullscreenRequests += 1;
        return Promise.resolve();
      };
      const extraSelectors = opts.selectorOverrides ? opts.selectorOverrides(make) : {};

      const doc = {
        readyState: "complete",
        hidden: false,
        documentElement: rootEl,
        body: make("body"),
        fullscreenElement: null as MockEl | null,
        get activeElement() {
          return focused;
        },
        getElementById(id: string): MockEl | null {
          if (byId.has(id)) return byId.get(id)!;
          if (explicitNullIds.has(id)) return null;
          return make("div", id);
        },
        querySelector(sel: string): MockEl | null {
          if (sel === ".footer-disclosures" || sel === ".footer-meta") return footerHost;
          return extraSelectors[sel]?.[0] ?? null;
        },
        querySelectorAll(sel: string): MockEl[] {
          return extraSelectors[sel] || [];
        },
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
        exitFullscreen: () => Promise.resolve(),
      };

      const localStorageMock = {
        getItem: (k: string) => (storage.has(k) ? storage.get(k)! : null),
        setItem: (k: string, v: string) => {
          storage.set(k, String(v));
        },
        removeItem: (k: string) => {
          storage.delete(k);
        },
      };

      const win: Record<string, unknown> = {
        location: { hash: "", search: "", pathname: "/", origin: "https://eyeeh.ca" },
        history: { replaceState: () => {} },
        matchMedia: () => ({ matches: false }),
        localStorage: localStorageMock,
        fetch: opts.fetchImpl,
        setTimeout: () => 1,
        clearTimeout: () => {},
        setInterval: () => 1,
        clearInterval: () => {},
        addEventListener: () => {},
        document: doc,
      };
      win.window = win;

      const sandbox: Record<string, unknown> = {
        URL,
        URLSearchParams,
        AbortSignal,
        Element: MockEl,
        Date,
        Number,
        Math,
        String,
        Array,
        Object,
        Boolean,
        RegExp,
        Error,
        Intl,
        JSON,
        Promise,
        encodeURIComponent,
        decodeURIComponent,
        parseInt,
        parseFloat,
        isFinite,
        setTimeout: win.setTimeout,
        clearTimeout: win.clearTimeout,
        setInterval: win.setInterval,
        clearInterval: win.clearInterval,
        fetch: opts.fetchImpl,
        localStorage: localStorageMock,
        window: win,
        document: doc,
        navigator: {},
      };
      sandbox.globalThis = sandbox;
      vm.runInNewContext(code, sandbox, { filename: relPath });

      const pressKey = (key: string) => {
        let prevented = false;
        const ev = {
          key,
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

      return {
        byId,
        storage,
        rootEl,
        extraSelectors,
        getFocused: () => focused,
        setFocused: (el: MockEl | null) => {
          focused = el;
        },
        getFullscreenRequests: () => fullscreenRequests,
        pressKey,
      };
    }

    const flush = () => new Promise((r) => setTimeout(r, 25));

    // 1. eyeeh.js: #shortcuts-toggle-btn + '/', 'r', 'w', 'k', 'f' suppression/activation + table sort focus restoration
    let eyeehStatusFetches = 0;
    const statusPayload = {
      generated_at: new Date().toISOString(),
      services: [
        { slug: "aws", display_name: "AWS", category: "Productivity, Cloud & Identity", official_status_url: "https://health.aws.amazon.com/health/status", status: "operational", latency_ms: 80, uptime_24h_pct: 100, active_incidents: [], bars_24h: [] },
        { slug: "cloudflare", display_name: "Cloudflare", category: "Productivity, Cloud & Identity", official_status_url: "https://www.cloudflarestatus.com/", status: "operational", latency_ms: 40, uptime_24h_pct: 99.9, active_incidents: [], bars_24h: [] },
      ],
      incidents: [],
    };
    const eyeehEnv = createInteractiveEnv("site/assets/js/eyeeh.js", {
      fetchImpl: async (url) => {
        if (url.includes("status.json")) {
          eyeehStatusFetches += 1;
          return { ok: true, json: async () => statusPayload };
        }
        return { ok: false, status: 404 };
      },
      selectorOverrides: (make) => {
        const tableBtn = make("button");
        tableBtn.setAttribute("data-view-choice", "table");
        return { ".view-btn[data-view-choice]": [tableBtn] };
      },
    });
    await flush();

    const eyeehToggle = eyeehEnv.byId.get("shortcuts-toggle-btn");
    assert.ok(eyeehToggle, "eyeeh.js must mount #shortcuts-toggle-btn");
    assert.equal(eyeehToggle.getAttribute("aria-pressed"), "true");

    // Disable shortcuts -> persist "1", suppress '/', 'r', 'w', 'k', 'f'
    eyeehToggle.click();
    assert.equal(eyeehEnv.storage.get("eyeeh.shortcuts.disabled"), "1");
    assert.equal(eyeehToggle.getAttribute("aria-pressed"), "false");
    const fetchesBeforeDisabled = eyeehStatusFetches;
    eyeehEnv.setFocused(null);
    assert.equal(eyeehEnv.pressKey("/"), false);
    assert.equal(eyeehEnv.getFocused(), null);
    assert.equal(eyeehEnv.pressKey("r"), false);
    assert.equal(eyeehStatusFetches, fetchesBeforeDisabled);
    assert.equal(eyeehEnv.pressKey("w"), false);
    assert.notEqual(eyeehEnv.rootEl.getAttribute("data-wallboard"), "true");
    assert.equal(eyeehEnv.pressKey("k"), false);
    assert.equal(eyeehEnv.pressKey("f"), false);
    assert.equal(eyeehEnv.getFullscreenRequests(), 0);

    // Re-enable shortcuts -> persist "0", '/', 'r', 'w', 'k', 'f' all work
    eyeehToggle.click();
    assert.equal(eyeehEnv.storage.get("eyeeh.shortcuts.disabled"), "0");
    assert.equal(eyeehToggle.getAttribute("aria-pressed"), "true");
    assert.equal(eyeehEnv.pressKey("/"), true);
    assert.equal(eyeehEnv.getFocused()?.id, "search-filter");
    assert.equal(eyeehEnv.pressKey("r"), true);
    await flush();
    assert.ok(eyeehStatusFetches > fetchesBeforeDisabled);
    assert.equal(eyeehEnv.pressKey("w"), true);
    assert.equal(eyeehEnv.rootEl.getAttribute("data-wallboard"), "true");
    assert.equal(eyeehEnv.pressKey("k"), true);
    assert.equal(eyeehEnv.rootEl.getAttribute("data-wb-kiosk"), "true");
    assert.equal(eyeehEnv.pressKey("f"), true);
    assert.equal(eyeehEnv.getFullscreenRequests(), 1);
    eyeehEnv.pressKey("w"); // exit wallboard

    // Reload persistence: pre-seeded eyeeh.shortcuts.disabled = "1" stays off on boot
    const eyeehReloaded = createInteractiveEnv("site/assets/js/eyeeh.js", {
      initialStorage: { "eyeeh.shortcuts.disabled": "1" },
      fetchImpl: async () => ({ ok: true, json: async () => statusPayload }),
    });
    await flush();
    assert.equal(eyeehReloaded.byId.get("shortcuts-toggle-btn")?.getAttribute("aria-pressed"), "false");
    assert.equal(eyeehReloaded.pressKey("/"), false);

    // Table sort focus restoration after clearNode(refs.serviceGrid)
    eyeehEnv.extraSelectors[".view-btn[data-view-choice]"][0].click();
    const svcGrid = eyeehEnv.byId.get("service-grid")!;
    const oldSvcSort = svcGrid.querySelector('[data-sort-col="name"]');
    assert.ok(oldSvcSort, "Expected table sort button in #service-grid");
    oldSvcSort.click();
    const newSvcSort = eyeehEnv.getFocused();
    assert.ok(newSvcSort && newSvcSort !== oldSvcSort && newSvcSort.getAttribute("data-sort-col") === "name");

    // 2. network.js: #shortcuts-toggle-btn + '/', 'r' suppression/activation + ISP table sort focus restoration
    let netFetches = 0;
    const netPayload = {
      generated_at: new Date().toISOString(),
      summary: { total_asns: 2, operational: 2, degraded: 0, outage: 0 },
      networks: [
        { asn: 577, name: "Bell Canada", tier: "tier1", region: "National", status: "operational", ioda_bgp_latest: 100, atlas_ca_connected: 12 },
        { asn: 812, name: "Rogers", tier: "tier1", region: "National", status: "operational", ioda_bgp_latest: 95, atlas_ca_connected: 9 },
      ],
      dns: [],
      vendor_dns: [],
      ixps: [],
      events: [],
    };
    const netEnv = createInteractiveEnv("site/assets/js/network.js", {
      fetchImpl: async () => {
        netFetches += 1;
        return { ok: true, json: async () => netPayload };
      },
    });
    await flush();
    const netToggle = netEnv.byId.get("shortcuts-toggle-btn");
    assert.ok(netToggle, "network.js must mount #shortcuts-toggle-btn");
    netToggle.click();
    assert.equal(netEnv.storage.get("eyeeh.shortcuts.disabled"), "1");
    const netFetchesDisabled = netFetches;
    assert.equal(netEnv.pressKey("/"), false);
    assert.equal(netEnv.pressKey("r"), false);
    assert.equal(netFetches, netFetchesDisabled);
    netToggle.click();
    assert.equal(netEnv.storage.get("eyeeh.shortcuts.disabled"), "0");
    assert.equal(netEnv.pressKey("/"), true);
    assert.equal(netEnv.getFocused()?.id, "isp-search");
    assert.equal(netEnv.pressKey("r"), true);
    await flush();
    assert.ok(netFetches > netFetchesDisabled);

    const ispWrap = netEnv.byId.get("isp-table-wrap")!;
    const oldNetSort = ispWrap.querySelector('[data-sort-col="name"]');
    assert.ok(oldNetSort, "Expected sort button in #isp-table-wrap");
    oldNetSort.click();
    const newNetSort = netEnv.getFocused();
    assert.ok(newNetSort && newNetSort !== oldNetSort && newNetSort.getAttribute("data-sort-col") === "name");

    // 3. breaches.js: #shortcuts-toggle-btn + '/', 'r' suppression/activation
    let breachFetches = 0;
    const breachPayload = {
      generated_at: new Date().toISOString(),
      counts: {},
      breaches: [],
      feed_health: [],
    };
    const breachEnv = createInteractiveEnv("site/assets/js/breaches.js", {
      fetchImpl: async () => {
        breachFetches += 1;
        return { ok: true, json: async () => breachPayload };
      },
    });
    await flush();
    const breachToggle = breachEnv.byId.get("shortcuts-toggle-btn");
    assert.ok(breachToggle, "breaches.js must mount #shortcuts-toggle-btn");
    breachToggle.click();
    assert.equal(breachEnv.storage.get("eyeeh.shortcuts.disabled"), "1");
    const breachFetchesDisabled = breachFetches;
    assert.equal(breachEnv.pressKey("/"), false);
    breachEnv.pressKey("r");
    assert.equal(breachFetches, breachFetchesDisabled);
    breachToggle.click();
    assert.equal(breachEnv.storage.get("eyeeh.shortcuts.disabled"), "0");
    assert.equal(breachEnv.pressKey("/"), true);
    assert.equal(breachEnv.getFocused()?.id, "breach-search");
    breachEnv.pressKey("r");
    await flush();
    assert.ok(breachFetches > breachFetchesDisabled);
  });
});
