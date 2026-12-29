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
  });
});
