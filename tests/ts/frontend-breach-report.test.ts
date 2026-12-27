import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import vm from "node:vm";

type BreachReportPure = {
  INTAKE_ORIGIN: string;
  safeHttpsUrl: (raw: unknown) => string | null;
  isBlockedHost: (hostname: unknown) => boolean;
  detectClientPiiOrSecrets: (draft: Record<string, unknown>) => string[];
  validateDraft: (draft: Record<string, unknown>) => {
    ok: boolean;
    errors: string[];
    piiReasons: string[];
    fieldErrors: {
      entity: boolean;
      domain: boolean;
      summary: boolean;
      urls: boolean;
      contact: boolean;
    };
  };
  solvePowChallenge: (token: string, bits: number) => Promise<string>;
  countLeadingZeroBits: (bytes: Uint8Array) => number;
  buildFallbackReportText: (draft: Record<string, unknown>) => string;
  el: (tag: string, attrs?: Record<string, unknown> | null, children?: unknown) => {
    tagName: string;
    attrs: Record<string, string>;
  };
};

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");
const JS_PATH = join(REPO_ROOT, "site", "assets", "js", "breach-report.js");

function loadPure(): BreachReportPure {
  const code = readFileSync(JS_PATH, "utf8");
  const sandbox: Record<string, unknown> = {
    URL,
    TextEncoder,
    Uint8Array,
    Date,
    Number,
    Math,
    String,
    Array,
    Object,
    Promise,
    setTimeout,
    crypto: globalThis.crypto,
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
  vm.runInNewContext(code, sandbox, { filename: "breach-report.js" });
  const api = sandbox.__EYEEH_BREACH_REPORT_PURE__ as BreachReportPure | undefined;
  assert.ok(api, "Expected globalThis.__EYEEH_BREACH_REPORT_PURE__");
  return api;
}

describe("EyeEh public breach report frontend (site/breaches/report/)", () => {
  it("enforces safeHttpsUrl, el() hardening, PII blocking, validation, PoW solving, and fallback export", async () => {
    const api = loadPure();
    assert.equal(api.INTAKE_ORIGIN, "https://intake.eyeeh.ca");

    assert.equal(api.safeHttpsUrl("https://example.ca/notice"), "https://example.ca/notice");
    assert.equal(api.safeHttpsUrl("http://example.ca/notice"), null);
    assert.equal(api.safeHttpsUrl("https://127.0.0.1/notice"), null);
    assert.equal(api.safeHttpsUrl("javascript:alert(1)"), null);

    assert.throws(() => api.el("script", null, "x"));
    assert.throws(() => api.el("div", { onclick: "x()" }));
    assert.throws(() => api.el("a", { href: "javascript:alert(1)" }));

    const cleanDraft = {
      entity_name: "Sample Co.",
      entity_domain: "sample.ca",
      sector_slug: "saas-digital-commerce",
      jurisdiction: "ON",
      incident_category: "suspected_exposure",
      severity: "high",
      summary: "Observed official vendor notice describing unauthorized access to non-payment metadata.",
      affected_data_types: ["email_addresses"],
      evidence_urls: ["https://sample.ca/security-notice"],
      reporter_role: "public_observer",
    };
    const okCheck = api.validateDraft(cleanDraft);
    assert.equal(okCheck.ok, true);
    assert.equal(okCheck.piiReasons.length, 0);

    const sinCheck = api.validateDraft({
      ...cleanDraft,
      summary: "Do not paste real SINs like 130-692-544 into this public breach report form.",
    });
    assert.equal(sinCheck.ok, false);
    assert.ok(sinCheck.piiReasons.length >= 1);

    const keyCheck = api.detectClientPiiOrSecrets({
      summary: "-----BEGIN" + " PRIVATE KEY-----",
    });
    assert.ok(keyCheck.length >= 1);

    const nonce = await api.solvePowChallenge("v1.test.8.9999999999.sig", 8);
    const digest = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(`v1.test.8.9999999999.sig:${nonce}`),
    );
    assert.ok(api.countLeadingZeroBits(new Uint8Array(digest)) >= 8);

    const fallback = api.buildFallbackReportText(cleanDraft);
    assert.ok(fallback.includes("Sample Co."));
    assert.ok(
      fallback.split("\n").includes("Evidence URLs: https://sample.ca/security-notice"),
    );

    // CRA Business Number must not trigger false-positive SIN warning
    assert.equal(
      api.detectClientPiiOrSecrets({
        summary: "Public filing cited BN 130692544RC0001 with zero personal records.",
      }).length,
      0,
    );
    // RAMQ / PHN health card identifiers must be blocked client-side too
    assert.ok(
      api.detectClientPiiOrSecrets({ summary: "Exposed RAMQ: ABCD 1234 5678 in log." }).length >= 1,
    );

    // Every data-i18n, data-i18n-aria, and data-i18n-placeholder key in site/breaches/report/index.html must exist in breach-report.js
    const html = readFileSync(join(REPO_ROOT, "site", "breaches", "report", "index.html"), "utf8");
    const js = readFileSync(JS_PATH, "utf8");
    const missing = [...html.matchAll(/data-i18n(?:-(?:aria|placeholder))?="([^"]+)"/g)]
      .map((m) => m[1])
      .filter((k) => !js.includes(`${k}:`));
    assert.deepEqual([...new Set(missing)], []);
  });

  it("Cycle 5: blocks *.localhost, tracks all fieldErrors, handles non-JSON 502s with timeout, guards lookup re-entry, and translates FR", async () => {
    const api = loadPure();
    assert.equal(api.isBlockedHost("sub.localhost"), true);
    assert.equal(api.safeHttpsUrl("https://api.localhost/notice"), null);

    const overLenCheck = api.validateDraft({
      entity_name: "A".repeat(161),
      entity_domain: "valid.ca",
      summary: "S".repeat(2001),
      evidence_urls: [
        "https://a.ca/1",
        "https://a.ca/2",
        "https://a.ca/3",
        "https://a.ca/4",
        "https://a.ca/5",
        "https://a.ca/6",
      ],
      reporter_contact: "130-692-544",
    });
    assert.equal(overLenCheck.ok, false);
    assert.deepEqual({ ...overLenCheck.fieldErrors }, {
      entity: true,
      domain: false,
      summary: true,
      urls: true,
      contact: true,
    });

    // Simulate full DOM lifecycle to test ARIA updates, AbortSignal.timeout, 502 HTML handling, lookup lock, and FR switch.
    const code = readFileSync(JS_PATH, "utf8");
    type FakeNode = {
      id: string;
      tagName: string;
      value: string;
      textContent: string;
      hidden: boolean;
      disabled: boolean;
      attrs: Record<string, string>;
      children: FakeNode[];
      listeners: Record<string, Array<(ev?: unknown) => unknown>>;
      setAttribute: (k: string, v: string) => void;
      getAttribute: (k: string) => string | null;
      removeAttribute: (k: string) => void;
      addEventListener: (t: string, fn: (ev?: unknown) => unknown) => void;
      dispatch: (t: string, ev?: unknown) => Promise<void>;
      appendChild: (c: FakeNode) => FakeNode;
      removeChild: (c: FakeNode) => void;
      querySelectorAll: (sel: string) => FakeNode[];
      focus: () => void;
      get firstChild(): FakeNode | null;
    };
    const byId = new Map<string, FakeNode>();
    const allNodes: FakeNode[] = [];
    const makeNode = (tag: string, id = "", attrs: Record<string, string> = {}): FakeNode => {
      const node: FakeNode = {
        id,
        tagName: tag.toUpperCase(),
        value: "",
        textContent: "",
        hidden: false,
        disabled: false,
        attrs: { ...attrs },
        children: [],
        listeners: {},
        setAttribute(k, v) {
          this.attrs[k] = v;
        },
        getAttribute(k) {
          return Object.hasOwn(this.attrs, k) ? this.attrs[k] : null;
        },
        removeAttribute(k) {
          delete this.attrs[k];
        },
        addEventListener(t, fn) {
          if (!this.listeners[t]) this.listeners[t] = [];
          this.listeners[t].push(fn);
        },
        async dispatch(t, ev = { preventDefault() {} }) {
          for (const fn of this.listeners[t] ?? []) {
            await fn(ev);
          }
        },
        appendChild(c) {
          this.children.push(c);
          return c;
        },
        removeChild(c) {
          const idx = this.children.indexOf(c);
          if (idx !== -1) this.children.splice(idx, 1);
        },
        querySelectorAll(sel) {
          if (sel === "[aria-invalid]") return allNodes.filter((n) => "aria-invalid" in n.attrs);
          return [];
        },
        focus() {},
        get firstChild() {
          return this.children[0] ?? null;
        },
      };
      if (id) byId.set(id, node);
      allNodes.push(node);
      return node;
    };

    const form = makeNode("form", "breach-report-form");
    const entityIn = makeNode("input", "br-entity");
    const domainIn = makeNode("input", "br-domain", { "data-i18n-placeholder": "ph_domain" });
    const sectorIn = makeNode("select", "br-sector");
    sectorIn.value = "healthcare";
    const ptIn = makeNode("select", "br-pt");
    ptIn.value = "ON";
    const catIn = makeNode("select", "br-category");
    catIn.value = "suspected_exposure";
    const sevIn = makeNode("select", "br-severity");
    sevIn.value = "high";
    const dateIn = makeNode("input", "br-date");
    const roleIn = makeNode("select", "br-role");
    roleIn.value = "public_observer";
    const summaryIn = makeNode("textarea", "br-summary", { "data-i18n-placeholder": "ph_summary" });
    const summaryCount = makeNode("p", "br-summary-count");
    const urlsIn = makeNode("textarea", "br-urls", { "data-i18n-placeholder": "ph_urls" });
    const contactIn = makeNode("input", "br-contact");
    const statusBox = makeNode("div", "br-status");
    const submitBtn = makeNode("button", "br-submit-btn");
    const exportBtn = makeNode("button", "br-export-btn");
    const lookupForm = makeNode("form", "br-lookup-form");
    const receiptIn = makeNode("input", "br-receipt-id");
    const lookupBtn = makeNode("button", "br-lookup-btn");
    const lookupBox = makeNode("div", "br-lookup-status");
    const frBtn = makeNode("button", "lang-fr", { "data-lang-choice": "fr" });

    const fetchCalls: Array<{ url: string; hasSignal: boolean }> = [];
    const lookupGate: { release?: () => void } = {};
    const mockFetch = async (url: string, init?: { signal?: unknown }) => {
      fetchCalls.push({ url, hasSignal: Boolean(init && init.signal) });
      if (url.endsWith("/v1/challenge")) {
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify({ challenge_token: "v1.tok.8.9999999999.sig", difficulty_bits: 8 }),
        };
      }
      if (url.endsWith("/v1/tips")) {
        return {
          ok: false,
          status: 502,
          text: async () => "<html><body>502 Bad Gateway</body></html>",
        };
      }
      if (url.includes("/v1/tips/tip_")) {
        await new Promise<void>((res) => {
          lookupGate.release = res;
        });
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify({ id: "tip_0123456789abcdef", status: "staged", updated_at: "2026-12-27T00:00:00Z" }),
        };
      }
      throw new Error("Unexpected URL: " + url);
    };

    const docObj = {
      readyState: "complete",
      title: "",
      documentElement: makeNode("html"),
      getElementById: (id: string) => byId.get(id) ?? null,
      querySelectorAll: (sel: string) => {
        if (sel === "[data-i18n]") return allNodes.filter((n) => "data-i18n" in n.attrs);
        if (sel === "[data-i18n-aria]") return allNodes.filter((n) => "data-i18n-aria" in n.attrs);
        if (sel === "[data-i18n-placeholder]") return allNodes.filter((n) => "data-i18n-placeholder" in n.attrs);
        if (sel === "[data-lang-choice]") return [frBtn];
        if (sel === "[data-theme-choice]") return [];
        return [];
      },
      createElement: (t: string) => makeNode(t),
      createTextNode: (txt: string) => {
        const tn = makeNode("#text");
        tn.textContent = txt;
        return tn;
      },
    };
    const sandbox: Record<string, unknown> = {
      URL,
      TextEncoder,
      Uint8Array,
      Int32Array,
      AbortSignal,
      Date,
      Number,
      Boolean,
      Math,
      String,
      Array,
      Object,
      Promise,
      setTimeout,
      crypto: globalThis.crypto,
      fetch: mockFetch,
      window: { setTimeout },
      document: docObj,
      localStorage: { getItem: () => null, setItem: () => {} },
    };
    sandbox.globalThis = sandbox;
    vm.runInNewContext(code, sandbox, { filename: "breach-report.js" });

    // Switch to French and verify title + placeholder localization
    await frBtn.dispatch("click");
    assert.equal(docObj.documentElement.getAttribute("lang"), "fr");
    assert.match(docObj.title, /Signaler une fuite canadienne potentielle/);
    assert.equal(domainIn.getAttribute("placeholder"), "exemple.ca");

    // PII in br-contact sets aria-invalid + aria-describedby="br-status" and clears on input
    entityIn.value = "Acme Canada";
    summaryIn.value = "Detailed sanitized summary describing unauthorized access without secrets.";
    contactIn.value = "130-692-544";
    await form.dispatch("submit");
    assert.equal(contactIn.getAttribute("aria-invalid"), "true");
    assert.equal(contactIn.getAttribute("aria-describedby"), "br-status");
    await contactIn.dispatch("input");
    assert.equal(contactIn.getAttribute("aria-invalid"), null);
    assert.equal(contactIn.getAttribute("aria-describedby"), null);

    // Valid submit hitting HTML 502 from /v1/tips handles non-JSON cleanly in FR without throwing
    contactIn.value = "security@acme.ca";
    await form.dispatch("submit");
    assert.equal(submitBtn.disabled, false);
    assert.equal(statusBox.getAttribute("data-tone"), "error");
    assert.ok(fetchCalls.every((c) => c.hasSignal));

    // Concurrent lookup submit is blocked while in-flight, and missing channel never renders "undefined"
    receiptIn.value = "tip_0123456789abcdef";
    const p1 = lookupForm.dispatch("submit");
    await Promise.resolve();
    assert.equal(lookupBtn.disabled, true);
    await lookupForm.dispatch("submit");
    const tipGets = fetchCalls.filter((c) => c.url.includes("/v1/tips/tip_"));
    assert.equal(tipGets.length, 1);
    lookupGate.release?.();
    await p1;
    assert.equal(lookupBtn.disabled, false);
    assert.equal(lookupBox.getAttribute("data-tone"), "ok");
    const lookupText = lookupBox.children.map((c) => c.textContent).join("");
    assert.equal(lookupText.includes("undefined"), false);
    assert.match(lookupText, /Statut : staged/);
    assert.match(lookupText, /Mis à jour : 2026-12-27T00:00:00Z/);
  });
});
