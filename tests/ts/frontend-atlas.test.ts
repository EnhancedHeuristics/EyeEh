import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import vm from "node:vm";

type AtlasPure = {
  safeHttpsUrl: (raw: unknown) => string | null;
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
    view: string;
    q: string;
  };
  buildHash: (st: Record<string, unknown>) => string;
  filterFacilities: (list: Array<Record<string, unknown>>, opts?: Record<string, unknown>) => Array<Record<string, unknown>>;
  filterNetworks: (list: Array<Record<string, unknown>>, opts?: Record<string, unknown>) => Array<Record<string, unknown>>;
  filterResources: (list: Array<Record<string, unknown>>, opts?: Record<string, unknown>) => Array<Record<string, unknown>>;
  summarizeByProvince: (
    facs: Array<Record<string, unknown>>,
    nets: Array<Record<string, unknown>>,
  ) => Record<string, { facilities: number; networks: number }>;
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
    assert.equal(api.safeHttpsUrl("https://localhost/"), null);
    assert.equal(api.csvCell("=CMD|' /C calc'!A0"), "\"'=CMD|' /C calc'!A0\"");
    assert.equal(api.csvCell("+123"), "\"'+123\"");
    assert.equal(api.csvCell("@evil"), "\"'@evil\"");
    assert.throws(() => api.el("script", null, "x"));
    assert.throws(() => api.el("div", { onclick: "alert(1)" }));
    assert.throws(() => api.el("div", { style: "color:red" }));
    assert.throws(() => api.el("a", { href: "javascript:alert(1)" }, "bad"));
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

  it("filters facilities, networks, and resources and summarizes by province", () => {
    const api = loadPure();
    const facs = [
      { id: "f1", operator: "UDCS", name: "DC1", province: "ON", city: "Richmond Hill", metro: "GTA", address: "Barker", category: "wholesale_hyperscale", status: "operating", canadian_owned: true, power_note: "10 MW", cooling_energy: "Kyoto", highlights_en: "Lithium-ion", highlights_fr: "Lithium-ion", ixps: [], certifications: ["Tier IV"] },
      { id: "f2", operator: "Equinix", name: "CL1", province: "AB", city: "Calgary", metro: "Calgary", address: "315 8th", category: "carrier_hotel", status: "operating", canadian_owned: false, power_note: "2 kVA", cooling_energy: "Air", highlights_en: "IBX", highlights_fr: "IBX", ixps: ["YYCIX"], certifications: ["ISO 27001"] },
    ];
    const nets = [
      { id: "n1", name: "MVFL", operator: "GNWT", category: "terrestrial_backbone", provinces: ["NT"], asns: [6058], status: "operating", capacity_or_scale: "1200 km", route_or_endpoints_en: "Wrigley-Inuvik", route_or_endpoints_fr: "Wrigley-Inuvik", resilience_role_en: "Arctic", resilience_role_fr: "Arctique" },
      { id: "n2", name: "EXA Express", operator: "EXA", category: "submarine_cable", provinces: ["NS"], asns: [], status: "operating", capacity_or_scale: "4600 km", route_or_endpoints_en: "Halifax-UK", route_or_endpoints_fr: "Halifax-RU", resilience_role_en: "Subsea", resilience_role_fr: "Sous-marin" },
    ];
    const ress = [
      { id: "r1", category: "subsea_fibre_maps", name: "TeleGeography", organization: "TeleGeography", description_en: "Cables", description_fr: "Câbles", data_format: "JSON" },
      { id: "r2", category: "grid_satellite_policy", name: "IESO", organization: "IESO", description_en: "Ontario power", description_fr: "Électricité ON", data_format: "Dashboard" },
    ];

    assert.equal(api.filterFacilities(facs, { caOnly: true }).length, 1);
    assert.equal(api.filterFacilities(facs, { pt: "AB", q: "YYCIX" }).length, 1);
    assert.equal(api.filterNetworks(nets, { q: "AS6058" }).length, 1);
    assert.equal(api.filterNetworks(nets, { cat: "submarine_cable", pt: "NS" }).length, 1);
    assert.equal(api.filterResources(ress, { cat: "grid_satellite_policy" }).length, 1);

    const sum = api.summarizeByProvince(facs, nets);
    assert.equal(sum.ON.facilities, 1);
    assert.equal(sum.AB.facilities, 1);
    assert.equal(sum.NT.networks, 1);
    assert.equal(sum.NS.networks, 1);
  });

  it("maintains 100% data-i18n and data-i18n-aria key parity in site/atlas/index.html", () => {
    const api = loadPure();
    const html = readFileSync(HTML_PATH, "utf8");
    const keys = [...html.matchAll(/data-i18n(?:-aria)?="([^"]+)"/g)].map((m) => m[1]);
    const missing = [...new Set(keys)].filter((k) => !Object.hasOwn(api.I18N, k));
    assert.deepEqual(missing, []);
  });
});
