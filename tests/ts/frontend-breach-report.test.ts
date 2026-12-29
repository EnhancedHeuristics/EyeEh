import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import vm from "node:vm";

type BreachReportPure = {
  INTAKE_ORIGIN: string;
  TIP_ID_RE: RegExp;
  safeHttpsUrl: (raw: unknown) => string | null;
  isBlockedHost: (hostname: unknown) => boolean;
  detectClientPiiOrSecrets: (draft: Record<string, unknown>) => string[];
  validateDraft: (draft: Record<string, unknown>, nowMs?: number) => {
    ok: boolean;
    errors: string[];
    piiReasons: string[];
    fieldErrors: {
      entity: boolean;
      domain: boolean;
      date: boolean;
      summary: boolean;
      urls: boolean;
      contact: boolean;
    };
  };
  computePowMaxIterations: (bits: number) => number;
  solvePowChallenge: (
    token: string,
    bits: number,
    onProgress?: (tries: number) => void,
    expiresAtSec?: number,
  ) => Promise<string>;
  countLeadingZeroBits: (bytes: Uint8Array) => number;
  buildFallbackReportText: (draft: Record<string, unknown>) => string;
  el: (tag: string, attrs?: Record<string, unknown> | null, children?: unknown) => {
    tagName: string;
    attrs: Record<string, string>;
  };
};

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");
const JS_PATH = join(REPO_ROOT, "site", "assets", "js", "breach-report.js");
const HTML_PATH = join(REPO_ROOT, "site", "breaches", "report", "index.html");

function loadPure(): BreachReportPure {
  const code = readFileSync(JS_PATH, "utf8");
  const sandbox: Record<string, unknown> = {
    URL,
    TextEncoder,
    Uint8Array,
    Int32Array,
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
  it("enforces safeHttpsUrl, el() hardening, PII blocking, validation, PoW solving, HTML parity, and fallback export", async () => {
    const api = loadPure();
    assert.equal(api.INTAKE_ORIGIN, "https://intake.eyeeh.ca");

    assert.equal(api.safeHttpsUrl("https://example.ca/notice"), "https://example.ca/notice");
    assert.equal(api.safeHttpsUrl("http://example.ca/notice"), null);
    assert.equal(api.safeHttpsUrl("https://127.0.0.1/notice"), null);
    assert.equal(api.safeHttpsUrl("https://100.64.0.1/admin"), null);
    assert.equal(api.safeHttpsUrl("https://8.8.8.8/leak"), null);
    assert.equal(api.safeHttpsUrl("https://intranet/secret"), null);
    assert.equal(api.safeHttpsUrl("https://metadata.google.internal/computeMetadata/v1/"), null);
    assert.equal(api.safeHttpsUrl("javascript:alert(1)"), null);

    assert.throws(() => api.el("script", null, "x"));
    assert.throws(() => api.el("toString", null, "x"));
    assert.throws(() => api.el("div", { onclick: "x()" }));
    assert.throws(() => api.el("a", { href: "javascript:alert(1)" }));

    const cleanDraft = {
      entity_name: "Sample Co.",
      entity_domain: "sample.ca",
      sector_slug: "saas-digital-commerce",
      jurisdiction: "ON",
      incident_category: "suspected_exposure",
      severity: "high",
      incident_date: "2026-12-20",
      summary: "Observed official vendor notice describing unauthorized access to non-payment metadata.",
      affected_data_types: ["email_addresses"],
      evidence_urls: ["https://sample.ca/security-notice"],
      reporter_role: "public_observer",
    };
    const okCheck = api.validateDraft(cleanDraft, Date.parse("2026-12-27T00:00:00Z"));
    assert.equal(okCheck.ok, true);
    assert.equal(okCheck.piiReasons.length, 0);

    // Evasion checks: standard SIN, en-dash SIN, CGJ SIN, entity_domain SIN, PGP key, Bearer, AWS ASIA, GCP AIza, DB URI, CSV creds
    for (const badDraft of [
      { ...cleanDraft, summary: "Do not paste real SINs like 130-692-544 into this public form." },
      { ...cleanDraft, summary: "En-dash SIN 130\u2013692\u2013544 pasted from PDF export." },
      { ...cleanDraft, summary: "CGJ SIN 130\u034F-692-544 pasted from document." },
      { ...cleanDraft, entity_domain: "130-692-544.example.ca" },
      { ...cleanDraft, summary: "-----BEGIN" + " PRIVATE KEY-----" },
      { ...cleanDraft, summary: "-----BEGIN" + " PGP PRIVATE KEY BLOCK-----" },
      { ...cleanDraft, summary: "Leaked Authorization: Bearer tok_example_secret_value_1234567890 in trace." },
      { ...cleanDraft, summary: "Leaked ASIAIOSFODNN7EXAMPLE in public bucket." },
      { ...cleanDraft, summary: "Leaked AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe in JS file." },
      { ...cleanDraft, summary: "Leaked postgres://admin:Sup3rS3cret!@db.example.ca/prod in config." },
      { ...cleanDraft, summary: "a@example.ca,Passw0rd1!\nb@example.ca,Passw0rd2!" },
      { ...cleanDraft, summary: "Exposed RAMQ: ABCD 1234 5678 in log." },
    ]) {
      assert.ok(api.detectClientPiiOrSecrets(badDraft).length >= 1, `Expected block for ${JSON.stringify(badDraft.summary || badDraft.entity_domain)}`);
    }

    // False-positive elimination parity with server privacy.ts
    for (const fpDraft of [
      { ...cleanDraft, reporter_contact: "4373321211 on Signal" },
      { ...cleanDraft, summary: "Incident lasted from 2024 2025 affecting port 8080 8443 logs." },
      {
        ...cleanDraft,
        evidence_urls: ["https://web.archive.org/web/20261229065838/https://example.ca/notice"],
      },
      { ...cleanDraft, summary: "Observed egress traffic to 198.168.106.1 in firewall logs." },
      { ...cleanDraft, evidence_urls: ["https://example.ca/news/130692544/breach-story"] },
      { ...cleanDraft, summary: "Public filing cited BN 130692544RC0001 and BN 130692544 RR0001." },
    ]) {
      assert.deepEqual([...api.detectClientPiiOrSecrets(fpDraft)], []);
    }

    // 32 KB ReDoS timing assertions (<50ms each) across all client privacy regexes
    const clientRedosVectors: Array<[string, string]> = [
      ["ohip 32KB spaces", "ohip" + " ".repeat(32_000) + "!"],
      ["ramq 32KB spaces", "ramq" + " ".repeat(32_000) + "!"],
      ["phn 32KB spaces", "phn" + " ".repeat(32_000) + "!"],
      ["bearer 32KB spaces", "Authorization" + " ".repeat(32_000) + "!"],
      ["pem 32KB spaces", "-----BEGIN " + " ".repeat(32_000) + "X"],
      ["pem 32KB alternating", "-----BEGIN " + "A ".repeat(16_000) + "NOT A KEY"],
      ["sin-like 32KB non-Luhn", "130-692-543 ".repeat(2_600)],
      ["card-like 32KB non-Luhn", "4111-1111-1111-1112 ".repeat(1_600)],
      ["url 32KB repeated scheme", "https://".repeat(4_000)],
      ["cred 32KB dotted domain", "a@" + "a.".repeat(15_000) + "!"],
    ];
    for (const [label, payload] of clientRedosVectors) {
      const t0 = performance.now();
      assert.deepEqual([...api.detectClientPiiOrSecrets({ summary: payload })], []);
      const elapsed = performance.now() - t0;
      assert.ok(elapsed < 50, `Client ReDoS regression on "${label}": ${elapsed.toFixed(2)}ms`);
    }

    // Unicode dash/space/\p{Mn}/full-width evasion parity on client
    for (const tricky of [
      "SIN 130\u2011692\u2011544 leaked",
      "SIN 130\u00A0692\u3000544 leaked",
      "SIN 130\uFE0F-692\u034F-544 leaked",
      "SIN \uFF11\uFF13\uFF10-\uFF16\uFF19\uFF12-\uFF15\uFF14\uFF14 leaked",
    ]) {
      assert.ok(api.detectClientPiiOrSecrets({ summary: tricky }).length >= 1);
    }

    // PoW solver works with pre-allocated scratch buffers and scales max iterations up to 28 bits
    assert.ok(api.computePowMaxIterations(22) > 5_000_000);
    assert.ok(api.computePowMaxIterations(28) >= 1_000_000_000);
    const nonce = await api.solvePowChallenge("v1.test.8.9999999999.sig", 8);
    const digest = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(`v1.test.8.9999999999.sig:${nonce}`),
    );
    assert.ok(api.countLeadingZeroBits(new Uint8Array(digest)) >= 8);

    // Receipt ID regex supports both legacy 16-hex and 128-bit 32-hex IDs
    const sampleTip32 = "tip_" + "0123456789abcdef".repeat(2);
    assert.equal(api.TIP_ID_RE.test("tip_0123456789abcdef"), true);
    assert.equal(api.TIP_ID_RE.test(sampleTip32), true);
    assert.equal(api.TIP_ID_RE.test("tip_short"), false);

    const fallback = api.buildFallbackReportText(cleanDraft);
    assert.ok(fallback.includes("Sample Co."));
    assert.ok(
      fallback.split("\n").includes("Evidence URLs: https://sample.ca/security-notice"),
    );

    // Verify HTML markup invariants & complete data-i18n coverage
    const html = readFileSync(HTML_PATH, "utf8");
    const js = readFileSync(JS_PATH, "utf8");
    assert.ok(html.includes('href="/assets/css/eyeeh.css?v=16"'));
    assert.ok(html.includes('href="/assets/css/knowledge.css?v=4"'));
    assert.ok(html.includes('src="/assets/js/breach-report.js?v=5" defer'));
    assert.equal(html.includes('class="br-safety-banner" role="alert"'), false);
    assert.ok(html.includes('id="br-urls" name="evidence_urls" maxlength="3000"'));
    assert.ok(html.includes('id="br-receipt-id"') && html.includes('maxlength="40"'));
    assert.ok(html.includes('id="footer-intelligence-link" href="/intelligence/"'));
    assert.ok(html.includes('id="footer-govdata-link" href="https://govdata.eyeeh.ca"'));

    const missing = [...html.matchAll(/data-i18n(?:-(?:aria|placeholder))?="([^"]+)"/g)]
      .map((m) => m[1])
      .filter((k) => !js.includes(`${k}:`));
    assert.deepEqual([...new Set(missing)], []);
  });

  it("Wave 2 DOM lifecycle: validates date & contact length, focuses statusBox, renders body.errors/403/429, guards lookup re-entry, and translates fr-CA", async () => {
    const api = loadPure();
    assert.equal(api.isBlockedHost("sub.localhost"), true);
    assert.equal(api.safeHttpsUrl("https://api.localhost/notice"), null);

    const overLenCheck = api.validateDraft(
      {
        entity_name: "A".repeat(161),
        entity_domain: "valid.ca",
        incident_date: "2026-02-31",
        summary: "S".repeat(2001),
        evidence_urls: [
          "https://a.ca/1",
          "https://a.ca/2",
          "https://a.ca/3",
          "https://a.ca/4",
          "https://a.ca/5",
          "https://a.ca/6",
        ],
        reporter_contact: "x".repeat(161),
      },
      Date.parse("2026-12-27T00:00:00Z"),
    );
    assert.equal(overLenCheck.ok, false);
    assert.deepEqual({ ...overLenCheck.fieldErrors }, {
      entity: true,
      domain: false,
      date: true,
      summary: true,
      urls: true,
      contact: true,
    });

    // Simulate full DOM lifecycle
    const code = readFileSync(JS_PATH, "utf8");
    type FakeNode = {
      id: string;
      tagName: string;
      value: string;
      textContent: string;
      hidden: boolean;
      disabled: boolean;
      focusCount: number;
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
        focusCount: 0,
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
        focus() {
          this.focusCount += 1;
        },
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
    let postScenario: "502" | "400" | "429" = "502";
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
        if (postScenario === "400") {
          return {
            ok: false,
            status: 400,
            text: async () =>
              JSON.stringify({ error: "schema_validation_failed", errors: ["incident_date invalid"] }),
          };
        }
        if (postScenario === "429") {
          return { ok: false, status: 429, text: async () => "Rate limited" };
        }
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
        const sampleTip32 = "tip_" + "0123456789abcdef".repeat(2);
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              id: sampleTip32,
              status: "staged",
              updated_at: "2026-12-27T00:00:00Z",
            }),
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

    // Switch to French and verify lang="fr-CA", title, and placeholder localization (F-16)
    await frBtn.dispatch("click");
    assert.equal(docObj.documentElement.getAttribute("lang"), "fr-CA");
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

    // Valid submit hitting HTML 502 from /v1/tips handles non-JSON cleanly in FR and focuses statusBox
    contactIn.value = "4373321211 on Signal";
    const focusBefore = statusBox.focusCount;
    await form.dispatch("submit");
    assert.equal(submitBtn.disabled, false);
    assert.equal(statusBox.getAttribute("data-tone"), "error");
    assert.ok(statusBox.focusCount > focusBefore);
    assert.ok(fetchCalls.every((c) => c.hasSignal));

    // 400 schema_validation_failed surfaces body.errors list (P3-7)
    postScenario = "400";
    await form.dispatch("submit");
    const collectText = (n: FakeNode): string =>
      (n.textContent || "") + n.children.map(collectText).join("");
    assert.ok(collectText(statusBox).includes("incident_date invalid"));

    // 429 rate-limit renders distinct 429 message instead of unreachable
    postScenario = "429";
    await form.dispatch("submit");
    assert.ok(collectText(statusBox).includes("429"));

    // Concurrent lookup submit is blocked while in-flight, accepts 32-hex receipt ID, focuses lookupBox
    receiptIn.value = "tip_" + "0123456789abcdef".repeat(2);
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
    assert.ok(lookupBox.focusCount >= 1);
    const lookupText = collectText(lookupBox);
    assert.equal(lookupText.includes("undefined"), false);
    assert.equal(lookupText.includes("Channel="), false);
    assert.match(lookupText, /Statut : staged/);
    assert.match(lookupText, /Mis à jour : 2026-12-27T00:00:00Z/);
  });
});
