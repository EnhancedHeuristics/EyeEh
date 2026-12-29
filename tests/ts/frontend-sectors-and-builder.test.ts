import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import vm from "node:vm";

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");
const SITE_DIR = join(REPO_ROOT, "site");
const BUILDER_HTML_PATH = join(SITE_DIR, "builder", "index.html");
const BUILDER_JS_PATH = join(SITE_DIR, "assets", "js", "builder.js");
const SECTOR_JS_PATH = join(SITE_DIR, "assets", "js", "sector.js");
const EDITIONS_CSS_PATH = join(SITE_DIR, "assets", "css", "editions.css");
const SERVICES_PATH = join(REPO_ROOT, "config", "services.json");
const SECTORS_PATH = join(REPO_ROOT, "config", "sectors.json");
const REGIONS_PATH = join(REPO_ROOT, "config", "regions-ca.json");
const NETWORKS_PATH = join(REPO_ROOT, "config", "canadian-networks.json");

function extractScriptBlocks(html: string): string[] {
  const lower = html.toLowerCase();
  const blocks: string[] = [];
  let pos = 0;
  while (pos < lower.length) {
    const start = lower.indexOf("<script", pos);
    if (start === -1) break;
    const afterName = lower[start + 7];
    if (afterName !== undefined && !/[\s/>]/.test(afterName)) {
      pos = start + 7;
      continue;
    }
    const openEnd = lower.indexOf(">", start + 7);
    if (openEnd === -1) {
      blocks.push(html.slice(start));
      break;
    }
    const closeStart = lower.indexOf("</script", openEnd + 1);
    if (closeStart === -1) {
      blocks.push(html.slice(start));
      break;
    }
    const closeEnd = lower.indexOf(">", closeStart + 8);
    if (closeEnd === -1) {
      blocks.push(html.slice(start));
      break;
    }
    blocks.push(html.slice(start, closeEnd + 1));
    pos = closeEnd + 1;
  }
  return blocks;
}

function assertSingleDeferredScript(html: string, scriptFile: string, label: string): void {
  const lower = html.toLowerCase();
  assert.equal(lower.split("<script").length - 1, 1, `${label} must include exactly one <script open tag`);
  assert.equal(lower.split("</script").length - 1, 1, `${label} must include exactly one </script close tag`);
  const blocks = extractScriptBlocks(html);
  assert.equal(blocks.length, 1, `${label} must include exactly one script tag`);
  const block = blocks[0];
  const prefix = `<script src="/assets/js/${scriptFile}`;
  const suffix = '" defer></script>';
  assert.equal(block.startsWith(prefix), true, `${label} script tag must load ${scriptFile}`);
  assert.equal(block.endsWith(suffix), true, `${label} script tag must be external deferred`);
  const query = block.slice(prefix.length, block.length - suffix.length);
  assert.equal(
    query === "" || /^\?v=\d+$/.test(query),
    true,
    `${label} script tag query must be empty or ?v=<digits>`,
  );
}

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

function loadPureFromFile(absPath: string, exportKey: string): Record<string, unknown> {
  const code = readFileSync(absPath, "utf8");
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
    TextEncoder,
    TextDecoder,
    Uint8Array,
    Uint32Array,
    DataView,
    encodeURIComponent,
    decodeURIComponent,
    parseInt,
    parseFloat,
    isFinite,
    window: {
      location: { hash: "", search: "", pathname: "/builder/", origin: "https://eyeeh.ca" },
      matchMedia: () => ({ matches: false }),
    },
    document,
    navigator: {},
  };
  (sandbox.window as Record<string, unknown>).window = sandbox.window;
  (sandbox.window as Record<string, unknown>).document = document;
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox, { filename: absPath });
  const exported = sandbox[exportKey];
  assert.ok(exported && typeof exported === "object", `Expected ${exportKey} in ${absPath}`);
  return exported as Record<string, unknown>;
}

function extractCoreBlock(code: string): string {
  const startMarker = "/* === EYEEH-SHELL-CORE:START === */";
  const endMarker = "/* === EYEEH-SHELL-CORE:END === */";
  const s = code.indexOf(startMarker);
  const e = code.indexOf(endMarker);
  assert.notEqual(s, -1, "Missing EYEEH-SHELL-CORE:START marker");
  assert.notEqual(e, -1, "Missing EYEEH-SHELL-CORE:END marker");
  assert.ok(e > s, "Invalid EYEEH-SHELL-CORE marker order");
  return code.slice(s, e + endMarker.length);
}

function parseZipEntries(zipBytes: Uint8Array): Map<string, { crc: number; text: string }> {
  const view = new DataView(zipBytes.buffer, zipBytes.byteOffset, zipBytes.byteLength);
  const decoder = new TextDecoder("utf-8");
  const out = new Map<string, { crc: number; text: string }>();
  let offset = 0;
  while (offset + 4 <= zipBytes.length) {
    const sig = view.getUint32(offset, true);
    if (sig !== 0x04034b50) break;
    const method = view.getUint16(offset + 8, true);
    assert.equal(method, 0, "Expected STORE compression (0)");
    const crc = view.getUint32(offset + 14, true);
    const compSize = view.getUint32(offset + 18, true);
    const uncompSize = view.getUint32(offset + 22, true);
    assert.equal(compSize, uncompSize);
    const nameLen = view.getUint16(offset + 26, true);
    const extraLen = view.getUint16(offset + 28, true);
    const nameStart = offset + 30;
    const dataStart = nameStart + nameLen + extraLen;
    const name = decoder.decode(zipBytes.subarray(nameStart, nameStart + nameLen));
    const text = decoder.decode(zipBytes.subarray(dataStart, dataStart + compSize));
    out.set(name, { crc, text });
    offset = dataStart + compSize;
  }
  return out;
}

describe("Custom Builder Pure Engine & Studio Contracts (builder.js)", () => {
  const pure = loadPureFromFile(BUILDER_JS_PATH, "__EYEEH_BUILDER_PURE__") as {
    el: (tag: string, attrs?: Record<string, unknown> | null, children?: unknown) => unknown;
    safeHttpsUrl: (raw: unknown, allowedHosts?: string[]) => string | null;
    csvCell: (raw: unknown) => string;
    computeReadiness: (services: unknown[], tierBySlug: Record<string, string>) => {
      score: number | null;
      band: string;
      coveragePct: number;
      measuredCount: number;
      totalServices: number;
    };
    parseEditionHash: (hash: string) => Record<string, unknown> | null;
    buildEditionHash: (cfg: unknown) => string;
    buildWallboardHref: (cfg: unknown, forceKiosk?: boolean) => string;
    validateCustomEndpoint: (raw: unknown) => {
      ok: boolean;
      errors: string[];
      normalized: Record<string, unknown> | null;
      curlCommand: string | null;
    };
    normalizeBuilderConfig: (raw: unknown, allowed?: string[]) => Record<string, unknown>;
    buildCustomShareUrl: (cfg: unknown, origin?: string) => {
      url: string;
      hash: string;
      length: number;
      tooLong: boolean;
    };
    buildByosBundleFiles: (
      cfg: unknown,
      catalogServices: unknown[],
      networksConfig: unknown,
    ) => {
      editionSlug: string;
      shardStats: { counts: number[]; fetches: number[] };
      serviceCount: number;
      wafExpr: string;
      wafTooLong: boolean;
      files: Record<string, string>;
    };
    crc32: (bytes: Uint8Array) => number;
    buildStoreZip: (filesMap: Record<string, string>) => Uint8Array;
  };

  it("enforces Zero-XSS markup, 1-script rule, zero <form> elements, and full EN/FR i18n parity on builder", () => {
    const html = readFileSync(BUILDER_HTML_PATH, "utf8");
    const js = readFileSync(BUILDER_JS_PATH, "utf8");

    assert.equal(html.includes("\uFEFF"), false);
    assert.equal(html.includes("\r"), false);
    assert.equal(js.includes("\uFEFF"), false);
    assert.equal(js.includes("\r"), false);

    // Zero <form> navigation submissions (CSP form-action 'none')
    assert.equal(/<form\b/i.test(html), false);
    assert.equal(/\sstyle\s*=/i.test(html), false);
    assert.equal(/\son[a-z]+\s*=/i.test(html), false);
    assert.equal(/\.style\./.test(js), false);

    assertSingleDeferredScript(html, "builder.js", "builder/index.html");

    // Verify EN and FR dictionaries cover every static data-i18n / data-i18n-aria key in builder HTML
    const i18nMatch = js.match(/var I18N = (\{[\s\S]*?\n  \});/);
    assert.ok(i18nMatch, "Expected I18N object in builder.js");
    const dict = vm.runInNewContext(`(${i18nMatch[1]})`) as {
      en: Record<string, string>;
      fr: Record<string, string>;
    };
    assert.deepEqual(Object.keys(dict.en).sort(), Object.keys(dict.fr).sort());

    const htmlKeys = new Set<string>();
    for (const m of html.matchAll(/data-i18n(?:-aria)?="([^"]+)"/g)) {
      htmlKeys.add(m[1]);
    }
    for (const key of htmlKeys) {
      assert.ok(Object.prototype.hasOwnProperty.call(dict.en, key), `Missing EN key ${key}`);
      assert.ok(Object.prototype.hasOwnProperty.call(dict.fr, key), `Missing FR key ${key}`);
    }

    // Hardens el() against forbidden tags, events, style, and unsafe URLs
    assert.throws(() => pure.el("script", null, "x"));
    assert.throws(() => pure.el("div", { style: "color:red" }, "x"));
    assert.throws(() => pure.el("button", { onclick: "x()" }, "x"));
    assert.throws(() => pure.el("a", { href: "javascript:alert(1)" }, "x"));
    assert.equal(pure.csvCell("=SUM(A1)"), `"'=SUM(A1)"`);
  });

  it("computes unified sector readiness with coverage <60% insufficient_data and critical outage gates", () => {
    const tierMap = {
      interac: "critical",
      moneris: "critical",
      aws: "high",
      slack: "supporting",
    };

    // 100% operational -> 100 ready
    const fullOk = pure.computeReadiness(
      [
        { slug: "interac", status: "operational" },
        { slug: "moneris", status: "operational" },
        { slug: "aws", status: "operational" },
        { slug: "slack", status: "operational" },
      ],
      tierMap,
    );
    assert.equal(fullOk.score, 100);
    assert.equal(fullOk.band, "ready");
    assert.equal(fullOk.coveragePct, 100);

    // < 60% coverage -> insufficient_data (never false green)
    const sparse = pure.computeReadiness(
      [
        { slug: "interac", status: "unknown" },
        { slug: "moneris", status: "unknown" },
        { slug: "aws", status: "operational" },
        { slug: "slack", status: "operational" },
      ],
      tierMap,
    );
    assert.equal(sparse.band, "insufficient_data");
    assert.ok(sparse.coveragePct < 60);

    // Critical major_outage caps score <= 49 and forces impaired even if others are green
    const critMajor = pure.computeReadiness(
      [
        { slug: "interac", status: "major_outage" },
        { slug: "moneris", status: "operational" },
        { slug: "aws", status: "operational" },
        { slug: "slack", status: "operational" },
      ],
      tierMap,
    );
    assert.equal(critMajor.band, "impaired");
    assert.ok((critMajor.score ?? 100) <= 49);

    // Critical partial_outage caps band at at_risk and score <= 89
    const critPartial = pure.computeReadiness(
      [
        { slug: "interac", status: "partial_outage" },
        { slug: "moneris", status: "operational" },
        { slug: "aws", status: "operational" },
        { slug: "slack", status: "operational" },
      ],
      tierMap,
    );
    assert.equal(critPartial.band, "at_risk");
    assert.ok((critPartial.score ?? 100) <= 89);

    // Held probe phase excluded from coverage
    const heldCheck = pure.computeReadiness(
      [
        { slug: "interac", status: "major_outage", assessment: { probe: { phase: "held" } } },
        { slug: "moneris", status: "operational" },
        { slug: "aws", status: "operational" },
        { slug: "slack", status: "operational" },
      ],
      tierMap,
    );
    assert.equal(heldCheck.measuredCount, 3);
    assert.equal(heldCheck.band, "ready");
  });

  it("sanitizes #custom= hashes against XSS/prototype pollution, clamps E9 refresh >= 60s, and strips custom endpoints", () => {
    const rawHash =
      "#custom=v=1&base=financial-services&t=%3Cscript%3EBank%20Ops&sla=105&lat=50&c=__proto__,interac,moneris&h=aws&s=slack&prov=ON,ZZ,QC&asn=577,-1,812&ref=5&noc=1&kiosk=1";
    const parsed = pure.parseEditionHash(rawHash) as {
      base: string;
      title: string;
      slaTargetPct: number;
      latencyBudgetMs: number;
      serviceTiers: { critical: string[]; high: string[]; supporting: string[] };
      provinces: string[];
      asns: number[];
      display: { refreshSec: number; noc: boolean; kiosk: boolean };
    };
    assert.ok(parsed);
    assert.equal(parsed.base, "financial-services");
    assert.equal(parsed.title.includes("<"), false);
    assert.equal(parsed.slaTargetPct, 99.9);
    assert.equal(parsed.latencyBudgetMs, 100);
    assert.deepEqual([...parsed.serviceTiers.critical], ["interac", "moneris"]);
    assert.deepEqual([...parsed.provinces], ["ON", "QC"]);
    assert.deepEqual([...parsed.asns], [577, 812]);
    assert.equal(parsed.display.refreshSec, 60);

    // Share URL strictly excludes custom endpoints (phishing guard)
    const cfg = pure.normalizeBuilderConfig(
      {
        title: "Bank Ops",
        base: "financial-services",
        serviceTiers: { critical: ["interac"], high: ["aws"], supporting: [] },
        provinces: ["ON", "QC"],
        customEndpoints: [
          {
            slug: "secret-internal",
            display_name: "Secret Portal",
            probe_endpoint: "https://internal.bank.example.ca/health",
            tier: "critical",
          },
        ],
      },
      ["interac", "aws"],
    );
    const share = pure.buildCustomShareUrl(cfg, "https://eyeeh.ca");
    assert.equal(share.tooLong, false);
    assert.equal(share.url.includes("internal.bank.example.ca"), false);
    assert.equal(share.url.includes("secret-internal"), false);

    // Roundtrip buildWallboardHref -> eyeeh.js parseWallboardHash (including scale=large)
    const eyeehPure = loadPureFromFile(
      join(SITE_DIR, "assets", "js", "eyeeh.js"),
      "__EYEEH_PURE__",
    ) as {
      parseWallboardHash: (hash: string) => {
        active: boolean;
        config: { scope: string; slugs: string[]; scale: string; refreshSec: number };
      };
    };
    const cfgLarge = pure.normalizeBuilderConfig(
      {
        title: "Large NOC",
        base: "financial-services",
        serviceTiers: { critical: ["interac"], high: ["aws"], supporting: [] },
        display: {
          scale: "large",
          rotateSec: 30,
          widgets: { banner: true, kpis: false, network: true, services: true, incidents: true, breaches: true },
        },
      },
      ["interac", "aws"],
    );
    const wbHref = pure.buildWallboardHref(cfgLarge, true);
    const wbParsed = eyeehPure.parseWallboardHash(wbHref.slice(1));
    assert.equal(wbParsed.active, true);
    assert.equal(wbParsed.config.scope, "custom");
    assert.equal(wbParsed.config.scale, "large");
    assert.deepEqual([...wbParsed.config.slugs], ["interac", "aws"]);
    assert.ok(wbParsed.config.refreshSec >= 60);

    // Roundtrip #custom= preserves sc, rot, w
    const largeShare = pure.buildCustomShareUrl(cfgLarge, "https://eyeeh.ca");
    const largeParsed = pure.parseEditionHash(largeShare.hash) as {
      display: { scale: string; rotateSec: number; widgets: { kpis: boolean; breaches: boolean } };
    };
    assert.equal(largeParsed.display.scale, "large");
    assert.equal(largeParsed.display.rotateSec, 30);
    assert.equal(largeParsed.display.widgets.kpis, false);
    assert.equal(largeParsed.display.widgets.breaches, true);
  });

  it("enforces E6/E10/E11/E12 custom endpoint validation and emits safe curl test snippets", () => {
    const invalidCases: Array<[string, Record<string, unknown>]> = [
      ["http", { label: "API", probe_endpoint: "http://api.example.ca/health" }],
      ["port8443", { label: "API", probe_endpoint: "https://api.example.ca:8443/health" }],
      ["creds", { label: "API", probe_endpoint: "https://u:p@api.example.ca/health" }],
      ["ipv4", { label: "API", probe_endpoint: "https://127.0.0.1/health" }],
      ["ipv6", { label: "API", probe_endpoint: "https://[::1]/health" }],
      ["local", { label: "API", probe_endpoint: "https://svc.local/health" }],
      ["secret-token", { label: "API", probe_endpoint: "https://api.example.ca/health?token=abc" }],
      ["secret-key", { label: "API", probe_endpoint: "https://api.example.ca/health?api_key=abc" }],
      ["status-host", { label: "API", probe_endpoint: "https://status.example.ca/api/v2/status.json" }],
      ["statuspage", { label: "API", probe_endpoint: "https://acme.statuspage.io/api/v2/status.json" }],
      ["bare-www", { label: "API", probe_endpoint: "https://www.example.ca/" }],
      ["same-official", { label: "API", probe_endpoint: "https://api.example.ca/health", official_status_url: "https://api.example.ca/health" }],
      ["naked-403", { label: "API", probe_endpoint: "https://api.example.ca/health", expect_status: "403" }],
      ["head-body", { label: "API", probe_type: "http_head", method: "HEAD", probe_endpoint: "https://api.example.ca/health", expect_body_contains: "ok" }],
      ["e12-en", { label: "Eng" + "ineering API", probe_endpoint: "https://api.example.ca/health" }],
      ["e12-fr", { label: "G\u00e9nie ing" + "\u00e9nierie", probe_endpoint: "https://api.example.ca/health" }],
    ];

    for (const [name, payload] of invalidCases) {
      const res = pure.validateCustomEndpoint(payload);
      assert.equal(res.ok, false, `Expected failure for ${name}`);
      assert.ok(res.errors.length > 0);
    }

    const validAuth = pure.validateCustomEndpoint({
      label: "Acme Auth Gateway",
      probe_type: "api_auth_gateway",
      probe_endpoint: "https://auth.acme.example.ca/v1/session?api-version=2026-01-01",
      expect_status: "401",
      expect_content_type: "application/json",
    });
    assert.equal(validAuth.ok, true);
    assert.ok(validAuth.normalized);
    assert.equal(validAuth.normalized.official_status_url, "https://auth.acme.example.ca/");
    assert.ok(validAuth.curlCommand?.startsWith("curl --proto '=https'"));
  });

  it("builds balanced BYOS bundle files and valid STORE PKZIP archives", () => {
    const servicesCfg = JSON.parse(readFileSync(SERVICES_PATH, "utf8")) as { services: unknown[] };
    const networksCfg = JSON.parse(readFileSync(NETWORKS_PATH, "utf8")) as { networks: unknown[] };

    const cfg = pure.normalizeBuilderConfig({
      title: "Toronto Banking Ops",
      base: "financial-services",
      slaTargetPct: 99.95,
      latencyBudgetMs: 1500,
      siteOrigin: "https://status.bank.example.ca",
      dataOrigin: "https://data.bank.example.ca",
      serviceTiers: {
        critical: ["interac", "moneris", "cloudflare"],
        high: ["aws", "microsoft-365"],
        supporting: ["slack"],
      },
      provinces: ["ON", "QC"],
      asns: [577, 812],
      customEndpoints: [
        {
          slug: "bank-fx-api",
          label: "=CMD|Bank FX API",
          probe_endpoint: "https://fx.bank.example.ca/v1/rates",
          expect_status: [200],
          tier: "critical",
        },
      ],
    });

    const bundle = pure.buildByosBundleFiles(cfg, servicesCfg.services, networksCfg);
    assert.equal(bundle.serviceCount, 7);
    assert.equal(bundle.wafTooLong, false);
    assert.ok(bundle.wafExpr.includes('http.host eq "data.bank.example.ca"'));
    assert.ok(bundle.files["wrangler.jsonc"].includes('"<D1_DATABASE_ID>"'));
    assert.ok(bundle.files["wrangler.jsonc"].includes('"workers_dev": false'));
    assert.ok(bundle.files["cloudflare.config.ts"].includes("workersDev: false"));
    assert.ok(bundle.files["exports/services.csv"].includes(`"'=CMD|Bank FX API"`));
    assert.ok(bundle.files["README-DEPLOY.md"].includes("\\$0/month"));
    assert.equal(/s-maxage/i.test(bundle.files["site/_headers"]), false);
    assert.equal(bundle.files["site/_headers"].includes("Strict-Transport-Security:"), true);
    assert.equal(bundle.files["site/_headers"].includes("Content-Security-Policy-Report-Only:"), true);
    assert.equal(bundle.files["site/_headers"].includes("/assets/css/*"), true);

    const parsedServicesCustom = JSON.parse(bundle.files["services.custom.json"]) as {
      edition_profile: { sla_target_pct: number; latency_budget_ms: number };
    };
    assert.equal(parsedServicesCustom.edition_profile.sla_target_pct, 99.95);
    assert.equal(parsedServicesCustom.edition_profile.latency_budget_ms, 1500);

    // Non-sector blueprints emit based_on: null for CLI roundtrip compatibility
    const blankBundle = pure.buildByosBundleFiles(
      pure.normalizeBuilderConfig({
        title: "Blank Test",
        base: "blank",
        serviceTiers: { critical: ["interac"], high: [], supporting: [] },
      }),
      servicesCfg.services,
      networksCfg,
    );
    const blankProfile = JSON.parse(blankBundle.files["eyeeh-profile.json"]) as { based_on: unknown };
    assert.equal(blankProfile.based_on, null);

    const zipBytes = pure.buildStoreZip(bundle.files);
    const parsedZip = parseZipEntries(zipBytes);
    assert.equal(parsedZip.size, Object.keys(bundle.files).length);
    for (const [name, content] of Object.entries(bundle.files)) {
      const entry = parsedZip.get(name);
      assert.ok(entry, `Missing ${name} in generated ZIP`);
      assert.equal(entry.text, content);
      assert.equal(entry.crc, pure.crc32(new TextEncoder().encode(content)));
    }
  });
});

describe("Sector Editions & EYEEH-SHELL-CORE Parity (sector.js)", () => {
  it("enforces byte-identical EYEEH-SHELL-CORE between sector.js and builder.js plus storage roundtrip", () => {
    assert.equal(existsSync(SECTOR_JS_PATH), true);
    assert.equal(existsSync(EDITIONS_CSS_PATH), true);

    const sectorCode = readFileSync(SECTOR_JS_PATH, "utf8");
    const builderCode = readFileSync(BUILDER_JS_PATH, "utf8");
    assert.equal(
      extractCoreBlock(sectorCode),
      extractCoreBlock(builderCode),
      "EYEEH-SHELL-CORE drifted between sector.js and builder.js",
    );

    const sectorsCfg = JSON.parse(readFileSync(SECTORS_PATH, "utf8")) as { sectors: Array<{ slug: string }> };
    const regionsCfg = JSON.parse(readFileSync(REGIONS_PATH, "utf8")) as { regions: Array<{ code: string }> };
    assert.equal(sectorsCfg.sectors.length, 10);
    assert.equal(regionsCfg.regions.length, 13);

    const builderPure = loadPureFromFile(BUILDER_JS_PATH, "__EYEEH_BUILDER_PURE__") as {
      normalizeBuilderConfig: (raw: unknown) => Record<string, unknown>;
      toStorageEditionRecord: (cfg: unknown) => Record<string, unknown>;
    };
    const rec = builderPure.toStorageEditionRecord(
      builderPure.normalizeBuilderConfig({
        title: "Saved Bank Ops",
        base: "financial-services",
        serviceTiers: { critical: ["interac"], high: ["aws"], supporting: [] },
        customEndpoints: [
          {
            slug: "fx-api",
            label: "FX API",
            probe_endpoint: "https://fx.bank.example.ca/v1/rates",
            tier: "critical",
          },
        ],
      }),
    );
    assert.equal(Array.isArray(rec.custom_endpoints), true);
    assert.equal((rec.custom_endpoints as Array<{ kind: string }>)[0].kind, "probe_candidate");
  });

  it("validates __EYEEH_SECTOR_PURE__ readiness, confidence mapping, 13-region no_data rule, and #custom= security", () => {
    const sectorPure = loadPureFromFile(SECTOR_JS_PATH, "__EYEEH_SECTOR_PURE__") as {
      CARTOGRAM_ORDER: string[];
      computeSectorReadiness: (sector: unknown, services: unknown[]) => {
        score: number | null;
        band: string;
        coveragePct: number;
      };
      mapServiceConfidence: (svc: unknown, netSnap?: unknown, nowMs?: number) => {
        level: string;
        derived: boolean;
        independent: number;
      };
      parseCustomHash: (rawHash: string, catalog?: string[]) => {
        active: boolean;
        strippedUnsafeParams: boolean;
        ignoredSlugs: string[];
        config: {
          title: string;
          refreshSec: number;
          service_tiers: { critical: string[]; high: string[]; supporting: string[] };
        };
      };
      computeAllRegionsHealth: (
        regions: unknown[],
        netSnap: unknown,
        statusSnap: unknown,
        ctx?: unknown,
      ) => Array<{ code: string; state: string; measured: number }>;
      buildSectorCsv: (sectorName: string, rows: unknown[], lang?: string) => string;
    };

    const regionsCfg = JSON.parse(readFileSync(REGIONS_PATH, "utf8")) as { regions: unknown[] };

    // 13-region cartogram ordering & measured === 0 -> no_data rule (never false green)
    const emptyRegions = sectorPure.computeAllRegionsHealth(regionsCfg.regions, null, null);
    assert.equal(emptyRegions.length, 13);
    assert.deepEqual(
      Array.from(emptyRegions, (r) => r.code),
      [...sectorPure.CARTOGRAM_ORDER],
    );
    for (const reg of emptyRegions) {
      assert.equal(reg.measured, 0);
      assert.equal(reg.state, "no_data");
    }

    // Confidence mapper handles backend signals + browser fallback + disagreement
    const confBackend = sectorPure.mapServiceConfidence({
      slug: "interac",
      status: "operational",
      assessment: {
        confidence: {
          level: "high",
          score: 92,
          independent: 2,
          of: 3,
          signals: [
            { family: "probe", state: "ok", agrees: true, age_s: 30 },
            { family: "dns", state: "ok", agrees: true, age_s: 60 },
          ],
        },
      },
    });
    assert.equal(confBackend.level, "confirmed");
    assert.equal(confBackend.derived, false);

    const confDisagree = sectorPure.mapServiceConfidence({
      slug: "aws",
      status: "operational",
      last_checked_at: new Date().toISOString(),
      active_incidents: [{ id: "inc-1" }],
    });
    assert.equal(confDisagree.level, "conflicting");
    assert.equal(confDisagree.derived, true);

    // #custom= strips unknown/unsafe params & unknown slugs
    const customParsed = sectorPure.parseCustomHash(
      "#custom=v=1&t=Test&c=interac,unknown-slug&url=https://evil.example/&ref=1",
      ["interac", "aws"],
    );
    assert.equal(customParsed.active, true);
    assert.equal(customParsed.strippedUnsafeParams, true);
    assert.deepEqual([...customParsed.ignoredSlugs], ["unknown-slug"]);
    assert.deepEqual([...customParsed.config.service_tiers.critical], ["interac"]);
    assert.equal(customParsed.config.refreshSec, 60);

    // CSV formula neutralization
    const csv = sectorPure.buildSectorCsv("financial-services", [
      {
        slug: "x",
        display_name: "@CMD|calc",
        tier: "critical",
        status: "operational",
        latency_ms: 42,
        uptime_24h_pct: 99.9,
      },
    ]);
    assert.equal(csv.includes(`"'@CMD|calc"`), true);

    // Generated custom edition carries noindex & strictly 1 script tag
    const customHtml = readFileSync(join(SITE_DIR, "sectors", "custom", "index.html"), "utf8");
    assert.equal(customHtml.includes('<meta name="robots" content="noindex">'), true);
    assertSingleDeferredScript(customHtml, "sector.js", "sectors/custom/index.html");
  });

  it("enforces Cycle 8 /v1/breaches.json schema matching, poller hidden-backoff & AbortSignal.timeout, editions dark border contrast, and builder form reset", async () => {
    const sectorPure = loadPureFromFile(SECTOR_JS_PATH, "__EYEEH_SECTOR_PURE__") as {
      matchBreachesForSector: (
        breachesList: unknown[],
        breachProfile: Record<string, unknown>,
        serviceSlugs?: string[],
      ) => {
        items: Array<{ entry: Record<string, unknown>; matchKind: string }>;
        taggedCount: number;
        heuristicCount: number;
        total: number;
      };
    };

    const profile = {
      sector_tags: ["financial-services", "banking"],
      keywords: ["desjardins", "credit union"],
    };
    const matched = sectorPure.matchBreachesForSector(
      [
        {
          breach_id: "b-tagged",
          source: "cccs",
          entity_name: "Acme Clearing Corp",
          sector: "Financial Services",
          verification: "confirmed_breach",
          reference_url: "https://cyber.gc.ca/en/alerts/1",
          reported_at: "2026-12-26T10:00:00Z",
        },
        {
          breach_id: "b-kw",
          source: "hibp",
          entity_name: "Desjardins Partner Portal",
          domain: "partner.example.ca",
          sector: "Indexed Data Leak (Canada)",
          verification: "data_leak",
          reference_url: "https://haveibeenpwned.com/",
          reported_at: "2026-12-25T10:00:00Z",
        },
        {
          breach_id: "b-svc",
          source: "ransomlook_leaks",
          title: "Interac gateway credential exposure",
          sector: "Ransomware Leak Claim (Canada)",
          verification: "ransomware_claim",
          reference_url: "https://www.ransomlook.io/",
          reported_at: "2026-12-24T10:00:00Z",
        },
        {
          breach_id: "b-unrelated",
          source: "globalnews_ca",
          title: "Privacy laws update in Europe",
          summary: "Overview of new privacy laws",
          sector: "Regulatory",
          verification: "news_report",
          reference_url: "https://globalnews.ca/",
          reported_at: "2026-12-27T10:00:00Z",
        },
      ],
      profile,
      ["interac", "aws"],
    );

    assert.equal(matched.total, 3);
    assert.equal(matched.taggedCount, 1);
    assert.equal(matched.heuristicCount, 2);
    assert.deepEqual(
      Array.from(matched.items, (x) => x.entry.breach_id),
      ["b-tagged", "b-kw", "b-svc"],
    );

    // Behavioral poller test (with AbortSignal.timeout + hidden-tab backoff preservation)
    const runPollerBehavior = async (absPath: string, exportKey: string) => {
      const code = readFileSync(absPath, "utf8");
      const listeners: Record<string, Array<() => void>> = {};
      const timers: Array<{ id: number; delay: number }> = [];
      let nextTimerId = 1;
      const doc = {
        ...createStubDocument(),
        hidden: false,
        addEventListener: (ev: string, fn: () => void) => {
          listeners[ev] = listeners[ev] || [];
          listeners[ev].push(fn);
        },
        removeEventListener: () => {},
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
        Intl,
        JSON,
        Promise,
        TextEncoder,
        TextDecoder,
        Uint8Array,
        Uint32Array,
        DataView,
        encodeURIComponent,
        decodeURIComponent,
        parseInt,
        parseFloat,
        isFinite,
        setTimeout: (_fn: () => void, delay: number) => {
          const id = nextTimerId++;
          timers.push({ id, delay });
          return id;
        },
        clearTimeout: () => {},
        window: {
          location: { hash: "", search: "", pathname: "/builder/", origin: "https://eyeeh.ca" },
          matchMedia: () => ({ matches: false }),
        },
        document: doc,
        navigator: {},
      };
      (sandbox.window as Record<string, unknown>).window = sandbox.window;
      (sandbox.window as Record<string, unknown>).document = doc;
      sandbox.globalThis = sandbox;
      vm.runInNewContext(code, sandbox, { filename: absPath });
      const api = sandbox[exportKey] as {
        createPoller: (opts: Record<string, unknown>) => {
          start: () => Promise<unknown>;
          getState: () => { consecutiveErrors: number; nextAllowedPollAtMs: number };
          stop: () => void;
        };
      };

      const fetchCalls: Array<{ url: string; hasAbortSignal: boolean }> = [];
      const poller = api.createPoller({
        url: "https://data.eyeeh.ca/v1/status.json",
        baseMs: 60000,
        jitterMs: 5000,
        fetchFn: (url: string, init: { signal?: unknown }) => {
          fetchCalls.push({ url, hasAbortSignal: init?.signal instanceof AbortSignal });
          // Switch tab hidden while fetch is in flight, then reject
          doc.hidden = true;
          return Promise.reject(new Error("network down"));
        },
      });

      const startedAt = Date.now();
      await poller.start();
      const st = poller.getState();
      assert.equal(fetchCalls.length, 1);
      assert.equal(fetchCalls[0].hasAbortSignal, true);
      assert.equal(st.consecutiveErrors, 1);
      assert.ok(st.nextAllowedPollAtMs >= startedAt + 60_000, "backoff deadline preserved while hidden");

      // Unhiding while inside backoff window must NOT fire an immediate fetch
      doc.hidden = false;
      for (const fn of listeners.visibilitychange || []) fn();
      assert.equal(fetchCalls.length, 1);
      assert.ok(timers.length >= 1 && timers[timers.length - 1].delay >= 55_000);
      poller.stop();
    };

    await runPollerBehavior(SECTOR_JS_PATH, "__EYEEH_SECTOR_PURE__");
    await runPollerBehavior(BUILDER_JS_PATH, "__EYEEH_BUILDER_PURE__");

    // Source contracts across sector.js, builder.js, editions.css
    const sectorJs = readFileSync(SECTOR_JS_PATH, "utf8");
    const builderJs = readFileSync(BUILDER_JS_PATH, "utf8");
    const editionsCss = readFileSync(EDITIONS_CSS_PATH, "utf8");

    assert.equal(sectorJs.includes("app.breachesSnap.breaches"), true);
    assert.equal(sectorJs.includes("b.verification || b.verification_status"), true);
    assert.equal(sectorJs.includes("b.reference_url || b.source_url || b.url"), true);
    assert.equal(sectorJs.includes("createTimeoutSignal(10000)"), true);

    assert.equal(editionsCss.includes("--ed-band-ready-border: #10b981;"), true);
    assert.equal(editionsCss.includes("--ed-band-watch-border: #fbbf24;"), true);
    assert.equal(editionsCss.includes("--ed-band-atrisk-border: #fb923c;"), true);
    assert.equal(editionsCss.includes("--ed-band-impaired-border: #f87171;"), true);

    // Wave 2: Prometheus export keeps metric families strictly contiguous with # HELP/# TYPE for latency
    const sectorPureProm = loadPureFromFile(SECTOR_JS_PATH, "__EYEEH_SECTOR_PURE__") as {
      buildSectorPrometheus: (slug: string, readiness: unknown, rows: unknown[]) => string;
    };
    const promText = sectorPureProm.buildSectorPrometheus(
      "financial-services",
      { band: "ready", score: 100, coveragePct: 100 },
      [
        { slug: "interac", tier: "critical", status: "operational", latency_ms: 82 },
        { slug: "moneris", tier: "critical", status: "operational", latency_ms: 115 },
      ],
    );
    const upIdxLast = promText.lastIndexOf("eyeeh_service_up{");
    const latHelpIdx = promText.indexOf("# HELP eyeeh_service_latency_ms");
    const latTypeIdx = promText.indexOf("# TYPE eyeeh_service_latency_ms gauge");
    const latFirstIdx = promText.indexOf("eyeeh_service_latency_ms{");
    assert.ok(upIdxLast > 0 && latHelpIdx > upIdxLast && latTypeIdx > latHelpIdx && latFirstIdx > latTypeIdx);

    assert.equal(sectorJs.includes("kb_cta_registries"), true);
    assert.equal(sectorJs.includes("kb_cta_funding"), true);
    assert.equal(sectorJs.includes('box.setAttribute("aria-labelledby", "callout-heading")'), true);
    assert.equal(sectorJs.includes('detailEl.setAttribute("aria-labelledby", "region-detail-title")'), true);
    assert.equal(sectorJs.includes('safe === "fr" ? "fr-CA" : "en"'), true);
    assert.equal(builderJs.includes("if (slugEl) slugEl.value = \"\";"), true);
    assert.equal(builderJs.includes("if (catEl) catEl.value = \"\";"), true);
    assert.equal(builderJs.includes("if (offUrlEl) offUrlEl.value = \"\";"), true);
    assert.equal(builderJs.includes("if (ctEl) ctEl.value = \"\";"), true);
    assert.equal(builderJs.includes("if (bodyEl) bodyEl.value = \"\";"), true);
    assert.equal(builderJs.includes("if (statusEl) statusEl.value = \"200\";"), true);
    assert.equal(builderJs.includes('t(" (opens in new tab)", " (s\'ouvre dans un nouvel onglet)")'), true);
    assert.equal(builderJs.includes("createTimeoutSignal(10000)"), true);
  });

  it("restores keyboard focus across clearNode() re-renders on sector cartogram tiles and builder controls", async () => {
    class MockDomNode {
      tagName: string;
      attrs: Record<string, string> = {};
      children: MockDomNode[] = [];
      parentNode: MockDomNode | null = null;
      textContent = "";
      value = "";
      checked = false;
      disabled = false;
      hidden = false;
      selected = false;
      options: MockDomNode[] = [];
      listeners: Record<string, Array<(ev: Record<string, unknown>) => void>> = {};
      private onFocus: (n: MockDomNode) => void;
      private onId: (id: string, n: MockDomNode) => void;

      constructor(tag: string, onFocus: (n: MockDomNode) => void, onId: (id: string, n: MockDomNode) => void, id?: string) {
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

      set id(v: string) {
        this.attrs.id = v;
        if (v) this.onId(v, this);
      }

      get firstChild(): MockDomNode | null {
        return this.children[0] ?? null;
      }

      setAttribute(k: string, v: string) {
        this.attrs[k] = String(v);
        if (k === "id" && v) this.onId(String(v), this);
        if (k === "value") this.value = String(v);
      }

      getAttribute(k: string): string | null {
        if (k === "value" && !Object.prototype.hasOwnProperty.call(this.attrs, "value")) return this.value;
        return Object.prototype.hasOwnProperty.call(this.attrs, k) ? this.attrs[k] : null;
      }

      removeAttribute(k: string) {
        delete this.attrs[k];
      }

      appendChild(c: MockDomNode): MockDomNode {
        c.parentNode = this;
        this.children.push(c);
        return c;
      }

      removeChild(c: MockDomNode): MockDomNode {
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

      querySelectorAll(): MockDomNode[] {
        return [];
      }

      querySelector(): MockDomNode | null {
        return null;
      }

      fire(evName: string) {
        const ev = { target: this, currentTarget: this, preventDefault: () => {} };
        for (const fn of this.listeners[evName] || []) fn(ev);
      }
    }

    const collect = (root: MockDomNode): MockDomNode[] => {
      const out: MockDomNode[] = [root];
      for (const ch of root.children) out.push(...collect(ch));
      return out;
    };

    const sectorsData = JSON.parse(readFileSync(SECTORS_PATH, "utf8"));
    const regionsData = JSON.parse(readFileSync(REGIONS_PATH, "utf8"));
    const fallbackData = JSON.parse(readFileSync(join(SITE_DIR, "assets", "data", "catalog-fallback.json"), "utf8"));
    const flush = () => new Promise((r) => setTimeout(r, 30));

    // 1. sector.js: cartogram tile focus restoration & #region-detail dynamic aria-labelledby
    {
      const code = readFileSync(SECTOR_JS_PATH, "utf8");
      const byId = new Map<string, MockDomNode>();
      let focused: MockDomNode | null = null;
      const getFocused = (): MockDomNode | null => focused;
      const make = (tag: string, id?: string) => new MockDomNode(tag, (n) => { focused = n; }, (k, n) => { byId.set(k, n); }, id);
      const body = make("body");
      body.setAttribute("data-page-mode", "edition");
      body.setAttribute("data-sector", "financial-services");
      const main = make("main", "main-content");
      main.setAttribute("data-sector-slug", "financial-services");
      const matrix = make("ul", "region-matrix");
      const detail = make("div", "region-detail");
      detail.setAttribute("hidden", "");

      const doc = {
        readyState: "complete",
        hidden: false,
        body,
        documentElement: make("html"),
        getElementById: (id: string) => byId.get(id) ?? make("div", id),
        querySelector: () => null,
        querySelectorAll: () => [],
        createElement: (tag: string) => make(tag),
        createTextNode: (txt: string) => {
          const n = make("#text");
          n.textContent = txt;
          return n;
        },
        addEventListener: () => {},
        removeEventListener: () => {},
      };

      const mockFetch = async (url: string) => {
        if (url.includes("sectors.json")) return { ok: true, json: async () => sectorsData };
        if (url.includes("regions-ca.json")) return { ok: true, json: async () => regionsData };
        if (url.includes("status.json")) {
          return {
            ok: true,
            json: async () => ({
              generated_at: new Date().toISOString(),
              services: [
                { slug: "interac", display_name: "Interac", status: "operational", latency_ms: 45, uptime_24h_pct: 100 },
                { slug: "moneris", display_name: "Moneris", status: "operational", latency_ms: 60, uptime_24h_pct: 100 },
              ],
              incidents: [],
            }),
          };
        }
        if (url.includes("network-ca.json")) {
          return { ok: true, json: async () => ({ generated_at: new Date().toISOString(), networks: [], ixps: [], events: [] }) };
        }
        return { ok: false, status: 404 };
      };

      const win: Record<string, unknown> = {
        location: { hash: "", search: "", pathname: "/sectors/financial-services/", origin: "https://eyeeh.ca" },
        history: { replaceState: () => {} },
        matchMedia: () => ({ matches: false }),
        localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
        fetch: mockFetch,
        setTimeout: () => 1,
        clearTimeout: () => {},
        addEventListener: () => {},
        document: doc,
      };
      win.window = win;

      const sandbox: Record<string, unknown> = {
        URL, URLSearchParams, AbortSignal, Date, Number, Math, String, Array, Object, Boolean, RegExp, Error, Intl, JSON, Promise,
        encodeURIComponent, decodeURIComponent, parseInt, parseFloat, isFinite,
        setTimeout: win.setTimeout, clearTimeout: win.clearTimeout, fetch: mockFetch,
        localStorage: win.localStorage, window: win, document: doc, navigator: {},
      };
      sandbox.globalThis = sandbox;
      vm.runInNewContext(code, sandbox, { filename: "sector.js" });
      await flush();

      const oldOnTile = collect(matrix).find((n) => n.attrs["data-region-code"] === "ON");
      assert.ok(oldOnTile, "Expected ON cartogram tile in #region-matrix");
      oldOnTile.fire("click");
      const focusedAfterSelect = getFocused();
      assert.ok(focusedAfterSelect && focusedAfterSelect !== oldOnTile && focusedAfterSelect.attrs["data-region-code"] === "ON", "Focus must restore to newly rendered ON tile");
      assert.equal(focusedAfterSelect.attrs["aria-pressed"], "true");
      assert.equal(detail.attrs["aria-labelledby"], "region-detail-title");

      // Second click deselects ON, keeps focus on rebuilt ON tile, and removes aria-labelledby
      focusedAfterSelect.fire("click");
      const focusedAfterDeselect = getFocused();
      assert.ok(focusedAfterDeselect && focusedAfterDeselect !== focusedAfterSelect && focusedAfterDeselect.attrs["data-region-code"] === "ON");
      assert.equal(focusedAfterDeselect.attrs["aria-pressed"], "false");
      assert.equal(detail.getAttribute("aria-labelledby"), null);
    }

    // 2. builder.js: focus restoration across blueprint radio, category button, service checkbox, tier select, and region tile
    {
      const code = readFileSync(BUILDER_JS_PATH, "utf8");
      const byId = new Map<string, MockDomNode>();
      let focused: MockDomNode | null = null;
      const getFocused = (): MockDomNode | null => focused;
      const make = (tag: string, id?: string) => new MockDomNode(tag, (n) => { focused = n; }, (k, n) => { byId.set(k, n); }, id);
      const presetGrid = make("div", "preset-grid");
      const catBar = make("div", "svc-cat-bar");
      const svcList = make("ul", "svc-picker-list");
      const regMatrix = make("ul", "builder-region-matrix");

      const doc = {
        readyState: "complete",
        hidden: false,
        body: make("body"),
        documentElement: make("html"),
        getElementById: (id: string) => byId.get(id) ?? make("div", id),
        querySelector: (sel: string) => {
          const bpMatch = sel.match(/#preset-grid input\[name="blueprint"\]\[value="([^"]+)"\]/);
          if (bpMatch) {
            return collect(presetGrid).find((n) => n.tagName === "INPUT" && n.attrs.name === "blueprint" && n.value === bpMatch[1]) ?? null;
          }
          return null;
        },
        querySelectorAll: () => [],
        createElement: (tag: string) => make(tag),
        createTextNode: (txt: string) => {
          const n = make("#text");
          n.textContent = txt;
          return n;
        },
        addEventListener: () => {},
        removeEventListener: () => {},
      };

      const mockFetch = async (url: string) => {
        if (url.includes("sectors.json")) return { ok: true, json: async () => sectorsData };
        if (url.includes("regions-ca.json")) return { ok: true, json: async () => regionsData };
        if (url.includes("catalog-fallback.json")) return { ok: true, json: async () => fallbackData };
        return { ok: false, status: 404 };
      };

      const win: Record<string, unknown> = {
        location: { hash: "", search: "", pathname: "/builder/", origin: "https://eyeeh.ca" },
        history: { replaceState: () => {} },
        matchMedia: () => ({ matches: false }),
        localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
        fetch: mockFetch,
        setTimeout: () => 1,
        clearTimeout: () => {},
        addEventListener: () => {},
        document: doc,
      };
      win.window = win;

      const sandbox: Record<string, unknown> = {
        URL, URLSearchParams, AbortSignal, Date, Number, Math, String, Array, Object, Boolean, RegExp, Error, Intl, JSON, Promise,
        TextEncoder, TextDecoder, Uint8Array, Uint32Array, DataView,
        encodeURIComponent, decodeURIComponent, parseInt, parseFloat, isFinite,
        setTimeout: win.setTimeout, clearTimeout: win.clearTimeout, fetch: mockFetch,
        localStorage: win.localStorage, window: win, document: doc, navigator: {},
      };
      sandbox.globalThis = sandbox;
      vm.runInNewContext(code, sandbox, { filename: "builder.js" });
      await flush();

      // (a) Blueprint radio selection restores focus onto newly rendered matching radio
      const oldRadio = collect(presetGrid).find((n) => n.tagName === "INPUT" && n.attrs.name === "blueprint" && n.value === "healthcare");
      assert.ok(oldRadio, "Expected healthcare blueprint radio in #preset-grid");
      oldRadio.checked = true;
      oldRadio.fire("change");
      const fRadio = getFocused();
      assert.ok(fRadio && fRadio !== oldRadio && fRadio.tagName === "INPUT" && fRadio.value === "healthcare");

      // (b) Category filter button click restores focus onto newly rendered category button
      const catBtns = collect(catBar).filter((n) => Boolean(n.attrs["data-svc-cat"]) && n.attrs["data-svc-cat"] !== "all");
      assert.ok(catBtns.length > 0, "Expected category buttons in #svc-cat-bar");
      const oldCat = catBtns[0];
      const catName = oldCat.attrs["data-svc-cat"];
      oldCat.fire("click");
      const fCat = getFocused();
      assert.ok(fCat && fCat !== oldCat && fCat.attrs["data-svc-cat"] === catName);

      // Reset category back to "all"
      const allCat = collect(catBar).find((n) => n.attrs["data-svc-cat"] === "all")!;
      allCat.fire("click");

      // (c) Service checkbox toggle restores focus onto newly rendered checkbox for that slug
      const oldCb = collect(svcList).find((n) => n.tagName === "INPUT" && n.attrs.type === "checkbox");
      assert.ok(oldCb, "Expected service checkbox in #svc-picker-list");
      const cbId = oldCb.id;
      oldCb.checked = !oldCb.checked;
      oldCb.fire("change");
      const fCb = getFocused();
      assert.ok(fCb && fCb !== oldCb && fCb.id === cbId);

      // Ensure service is checked so its tier <select> is enabled, then test tier select focus restoration
      let enabledSel = collect(svcList).find((n) => n.tagName === "SELECT" && !n.disabled);
      if (!enabledSel) {
        const cbNow = collect(svcList).find((n) => n.id === cbId)!;
        cbNow.checked = true;
        cbNow.fire("change");
        enabledSel = collect(svcList).find((n) => n.tagName === "SELECT" && !n.disabled);
      }
      assert.ok(enabledSel, "Expected enabled tier <select> in #svc-picker-list");
      const tierSlug = enabledSel.attrs["data-tier-slug"];
      enabledSel.value = "high";
      enabledSel.fire("change");
      const fSel = getFocused();
      assert.ok(fSel && fSel !== enabledSel && fSel.tagName === "SELECT" && fSel.attrs["data-tier-slug"] === tierSlug);

      // (d) Province cartogram button click restores focus onto newly rendered province button
      const oldRegBtn = collect(regMatrix).find((n) => n.attrs["data-region-btn"] === "ON");
      assert.ok(oldRegBtn, "Expected ON button in #builder-region-matrix");
      oldRegBtn.fire("click");
      const fReg = getFocused();
      assert.ok(fReg && fReg !== oldRegBtn && fReg.attrs["data-region-btn"] === "ON");
    }
  });
});

