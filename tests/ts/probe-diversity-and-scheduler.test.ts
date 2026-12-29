import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { createSubrequestBudget } from "../../src/accuracy/correlation.ts";
import { pollPlatformProbe } from "../../src/adapters/platform-probe.ts";
import { fetchRadarCaSummary, parseRadarOutageEvents } from "../../src/adapters/radar-ca.ts";
import { pollVendorAdvisory } from "../../src/adapters/vendor-advisories.ts";
import {
  VENDOR_DNS_META_KEY,
  VENDOR_DOH_BATCH_SIZE,
  normalizeSafeHostname,
  parseVendorDnsSnapshot,
  parseVendorDohJson,
  probeDueVendorDnsBatch,
} from "../../src/adapters/vendor-doh.ts";
import { SERVICES, SERVICES_BY_SLUG } from "../../src/catalog.ts";
import { fetchQuarantined } from "../../src/quarantine-fetch.ts";
import type { FetchLike, ServiceConfig, ServiceStateRow } from "../../src/types.ts";

const NOW_MS = Date.parse("2026-12-22T12:00:00.000Z");

function cloneServiceWithProbe(
  slug: string,
  probeType: NonNullable<ServiceConfig["probe_type"]>,
  probeConfig: NonNullable<ServiceConfig["probe_config"]>,
): ServiceConfig {
  const base = SERVICES_BY_SLUG.get(slug);
  assert.ok(base, `Missing catalog fixture ${slug}`);
  return {
    ...base,
    adapter: "platform_probe",
    probe_endpoint: probeConfig.url,
    probe_type: probeType,
    probe_config: probeConfig,
  };
}

describe("Diverse HTTP probe protocols & contract assertions", () => {
  it("supports HEAD and OPTIONS in fetchQuarantined, captures safe headers, and strips sensitive headers", async () => {
    const seenMethods: string[] = [];
    const mockFetch: FetchLike = async (_url, init) => {
      const method = (init?.method ?? "GET").toUpperCase();
      seenMethods.push(method);
      return new Response(null, {
        status: method === "OPTIONS" ? 204 : 200,
        headers: {
          "content-type": "application/json",
          "strict-transport-security": "max-age=31536000; includeSubDomains",
          "access-control-allow-origin": "*",
          "set-cookie": "session=secret-do-not-leak; HttpOnly",
          authorization: "Bearer leaked-header",
        },
      });
    };

    const headRes = await fetchQuarantined(
      "https://api.github.com/zen",
      ["api.github.com"],
      { method: "HEAD", fetchImpl: mockFetch },
    );
    assert.equal(headRes.status, 200);
    assert.equal(headRes.body, "");
    assert.equal(headRes.headers["strict-transport-security"], "max-age=31536000; includeSubDomains");
    assert.equal(headRes.headers["set-cookie"], undefined);
    assert.equal(headRes.headers.authorization, undefined);

    const optRes = await fetchQuarantined(
      "https://api.github.com/zen",
      ["api.github.com"],
      { method: "OPTIONS", acceptedStatuses: [200, 204], fetchImpl: mockFetch },
    );
    assert.equal(optRes.status, 204);
    assert.equal(optRes.body, "");
    assert.equal(optRes.headers["access-control-allow-origin"], "*");
    assert.deepEqual(seenMethods, ["HEAD", "OPTIONS"]);
  });

  it("evaluates http_head and cors_preflight probes with expect_headers enforcement", async () => {
    const headSvc = cloneServiceWithProbe("github", "http_head", {
      url: "https://api.github.com/",
      method: "HEAD",
      expect_status: [200, 204],
      degraded_latency_ms: 2500,
      expect_headers: {
        "strict-transport-security": "max-age=",
      },
    });

    const headOk = await pollPlatformProbe(headSvc, {
      nowMs: NOW_MS,
      fetchImpl: async (_url, init) => {
        assert.equal(init?.method, "HEAD");
        return new Response(null, {
          status: 200,
          headers: { "strict-transport-security": "max-age=31536000" },
        });
      },
    });
    assert.equal(headOk.status, "operational");

    const headMissingHdr = await pollPlatformProbe(headSvc, {
      nowMs: NOW_MS,
      fetchImpl: async () => new Response(null, { status: 200 }),
    });
    assert.equal(headMissingHdr.status, "degraded");

    const corsSvc = cloneServiceWithProbe("github", "cors_preflight", {
      url: "https://api.github.com/",
      method: "OPTIONS",
      expect_status: [200, 204],
      degraded_latency_ms: 2500,
      expect_headers: {
        "access-control-allow-origin": "*",
      },
    });

    const corsOk = await pollPlatformProbe(corsSvc, {
      nowMs: NOW_MS,
      fetchImpl: async (_url, init) => {
        assert.equal(init?.method, "OPTIONS");
        return new Response(null, {
          status: 204,
          headers: { "access-control-allow-origin": "*" },
        });
      },
    });
    assert.equal(corsOk.status, "operational");

    const corsBad = await pollPlatformProbe(corsSvc, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(null, {
          status: 204,
          headers: { "access-control-allow-origin": "https://other.example" },
        }),
    });
    assert.equal(corsBad.status, "degraded");
  });

  it("validates jwks_keys and deep expect_json_keys / expect_json_nonempty / expect_json_equals contracts", async () => {
    const jwksSvc = cloneServiceWithProbe("microsoft-365", "jwks_keys", {
      url: "https://login.microsoftonline.com/common/discovery/v2.0/keys",
      method: "GET",
      expect_status: [200],
      expect_content_type: "json",
      degraded_latency_ms: 2500,
      expect_json_keys: ["keys"],
      expect_json_nonempty: ["keys"],
    });

    const jwksOk = await pollPlatformProbe(jwksSvc, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(JSON.stringify({ keys: [{ kty: "RSA", kid: "k1" }] }), {
          status: 200,
          headers: { "content-type": "application/json; charset=utf-8" },
        }),
    });
    assert.equal(jwksOk.status, "operational");

    for (const badBody of [
      JSON.stringify({ keys: [] }),
      JSON.stringify({ keys: [{ kid: "missing-kty" }] }),
      JSON.stringify({ issuer: "no-keys" }),
      "{not-json",
    ]) {
      const badRes = await pollPlatformProbe(jwksSvc, {
        nowMs: NOW_MS,
        fetchImpl: async () =>
          new Response(badBody, {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      });
      assert.equal(badRes.status, "degraded");
    }

    const eqSvc = cloneServiceWithProbe("github", "api_health", {
      url: "https://api.github.com/",
      method: "GET",
      expect_status: [200],
      expect_content_type: "json",
      degraded_latency_ms: 2500,
      expect_json_keys: ["meta.region"],
      expect_json_equals: { "meta.healthy": true, "meta.code": 200 },
    });

    const eqOk = await pollPlatformProbe(eqSvc, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(JSON.stringify({ meta: { region: "ca", healthy: true, code: 200 } }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    });
    assert.equal(eqOk.status, "operational");

    const eqMismatch = await pollPlatformProbe(eqSvc, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(JSON.stringify({ meta: { region: "ca", healthy: false, code: 200 } }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    });
    assert.equal(eqMismatch.status, "degraded");
  });

  it("blocks generic HTML 403 WAF responses on api_auth_gateway while accepting verified vendor JSON 403 responses", async () => {
    const gatewaySvc = cloneServiceWithProbe("purolator", "api_auth_gateway", {
      url: "https://api.purolator.com/",
      method: "GET",
      expect_status: [403],
      expect_content_type: "json",
      expect_body_contains: "Missing Authentication Token",
      expect_headers: { "x-amzn-errortype": "MissingAuthenticationTokenException" },
      degraded_latency_ms: 2500,
    });

    const cloudfrontHtml403 = await pollPlatformProbe(gatewaySvc, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response("<!DOCTYPE html><html><body>403 ERROR The request could not be satisfied.</body></html>", {
          status: 403,
          headers: { "content-type": "text/html" },
        }),
    });
    assert.notEqual(cloudfrontHtml403.status, "operational");

    const apiGatewayJson403 = await pollPlatformProbe(gatewaySvc, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(JSON.stringify({ message: "Missing Authentication Token" }), {
          status: 403,
          headers: {
            "content-type": "application/json",
            "x-amzn-errortype": "MissingAuthenticationTokenException",
          },
        }),
    });
    assert.equal(apiGatewayJson403.status, "operational");
  });

  it("enforces diversified probe_type coverage across the 33-service catalog", () => {
    assert.equal(SERVICES.length, 33);
    const probeTypes = new Set<string>(
      SERVICES.map((s) => s.probe_type).filter((t): t is NonNullable<ServiceConfig["probe_type"]> => t !== null),
    );
    assert.ok(probeTypes.size >= 8, `Expected >= 8 probe_type variants, saw ${probeTypes.size}`);
    for (const expectedType of [
      "oidc_discovery",
      "jwks_keys",
      "api_health",
      "api_auth_gateway",
      "cors_preflight",
      "http_head",
      "bgp_as_overview",
    ]) {
      assert.equal(probeTypes.has(expectedType), true, `Missing catalog probe_type ${expectedType}`);
    }
    for (const svc of SERVICES) {
      if (svc.probe_config?.method === "HEAD") {
        assert.equal(svc.probe_config.expect_body_contains, undefined);
        assert.equal(svc.probe_config.expect_json_keys, undefined);
        assert.equal(svc.probe_config.expect_json_nonempty, undefined);
        assert.equal(svc.probe_config.expect_json_equals, undefined);
      }
    }
  });
});

describe("Vendor DoH DNS/DNSSEC batch collector & Cloudflare Radar CA adapter", () => {
  it("normalizes safe DNS hostnames and parses DoH JSON with DNSSEC AD and RRSIG filtering", () => {
    assert.equal(normalizeSafeHostname("API.GitHub.COM "), "api.github.com");
    assert.equal(normalizeSafeHostname(""), null);
    assert.equal(normalizeSafeHostname("not a host!"), null);
    assert.equal(normalizeSafeHostname("192.0.2.1/bad"), null);

    const healthy = parseVendorDohJson(
      "github",
      "api.github.com",
      "cf_1111",
      JSON.stringify({
        Status: 0,
        AD: true,
        Answer: [
          { name: "api.github.com.", type: 1, TTL: 60, data: "140.82.113.6" },
          { name: "api.github.com.", type: 46, TTL: 60, data: "RRSIG ..." },
        ],
      }),
      42,
      NOW_MS,
    );
    assert.equal(healthy.status, "operational");
    assert.equal(healthy.dns_status, 0);
    assert.equal(healthy.dnssec_ad, true);
    assert.equal(healthy.answer_count, 1);
    assert.equal(healthy.ttl_min, 60);

    const servfail = parseVendorDohJson(
      "github",
      "api.github.com",
      "google_8888",
      JSON.stringify({ Status: 2, AD: false, Answer: [] }),
      50,
      NOW_MS,
    );
    assert.equal(servfail.status, "major_outage");

    const slow = parseVendorDohJson(
      "github",
      "api.github.com",
      "cf_1111",
      JSON.stringify({ Status: 0, AD: false, Answer: [{ type: 1, TTL: 120, data: "1.2.3.4" }] }),
      1800,
      NOW_MS,
    );
    assert.equal(slow.status, "degraded");

    const invalid = parseVendorDohJson("github", "api.github.com", "cf_1111", "not-json", 20, NOW_MS);
    assert.equal(invalid.status, "degraded");
    assert.equal(invalid.dns_status, null);

    // RRSIG-only answers (type 46 without A/CNAME records) must not falsely mark operational.
    const rrsigOnly = parseVendorDohJson(
      "github",
      "api.github.com",
      "cf_1111",
      JSON.stringify({
        Status: 0,
        AD: true,
        Answer: [{ name: "api.github.com.", type: 46, TTL: 60, data: "RRSIG A ..." }],
      }),
      35,
      NOW_MS,
    );
    assert.equal(rrsigOnly.answer_count, 0);
    assert.equal(rrsigOnly.status, "major_outage");
  });

  it("rotates vendor DoH batches across services, alternates resolvers, and respects cadence", async () => {
    const requestedUrls: string[] = [];
    const mockFetch: FetchLike = async (url) => {
      const u = String(url);
      const parsed = new URL(u);
      requestedUrls.push(u);
      if (u.includes("error")) {
        throw new Error("simulated doh error");
      }
      return new Response(
        JSON.stringify({
          Status: 0,
          AD: parsed.hostname === "cloudflare-dns.com",
          Answer: [{ type: 1, TTL: 180, data: "198.51.100.10" }],
        }),
        { status: 200, headers: { "content-type": "application/dns-json" } },
      );
    };

    const subset = SERVICES.slice(0, 6);
    const tick1 = await probeDueVendorDnsBatch(undefined, NOW_MS, mockFetch, subset);
    assert.equal(tick1.fetchedCount, VENDOR_DOH_BATCH_SIZE);
    assert.ok(tick1.updatedMeta);
    assert.equal(tick1.updatedMeta.meta_key, VENDOR_DNS_META_KEY);
    assert.equal(tick1.snapshot.cursor, 4);
    assert.equal(Object.keys(tick1.snapshot.entries).length, 4);
    assert.equal(
      requestedUrls.some((u) => u.startsWith("https://cloudflare-dns.com/dns-query")),
      true,
    );
    assert.equal(
      requestedUrls.some((u) => u.startsWith("https://dns.google/resolve")),
      true,
    );

    const parsed = parseVendorDnsSnapshot(tick1.updatedMeta.payload_json);
    assert.equal(parsed.cursor, 4);
    assert.equal(Object.keys(parsed.entries).length, 4);

    // Next batch picks the remaining 2 overdue services and wraps cursor cleanly
    const tick2 = await probeDueVendorDnsBatch(
      tick1.updatedMeta,
      NOW_MS + 60_000,
      mockFetch,
      subset,
    );
    assert.equal(tick2.fetchedCount, 2);
    assert.equal(Object.keys(tick2.snapshot.entries).length, 6);

    // Within 2h cadence, no overdue services remain -> 0 fetches, null updatedMeta
    const tick3 = await probeDueVendorDnsBatch(
      tick2.updatedMeta ?? undefined,
      NOW_MS + 120_000,
      mockFetch,
      subset,
    );
    assert.equal(tick3.fetchedCount, 0);
    assert.equal(tick3.updatedMeta, null);
  });

  it("handles missing Radar tokens, outage parsing, and partial HTTP 500 endpoint failures", async () => {
    const noToken = await fetchRadarCaSummary("", NOW_MS, async () => {
      throw new Error("must not fetch without token");
    });
    assert.equal(noToken.summary.status, "token_required");
    assert.equal(noToken.events.length, 0);

    const partialOk = await fetchRadarCaSummary("token-demo-value", NOW_MS, async (url) => {
      const u = String(url);
      if (u.includes("/annotations/outages")) {
        return new Response(
          JSON.stringify({
            success: true,
            result: {
              annotations: [
                {
                  id: "ann-1",
                  startDate: "2026-12-22T10:00:00Z",
                  endDate: null,
                  asns: [812],
                  description: "<b>Fiber cut</b> in Ontario",
                  outage: { outageCause: "CABLE_CUT", outageType: "REGIONAL" },
                },
              ],
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (u.includes("/dns/summary/dnssec")) {
        return new Response(
          JSON.stringify({ success: true, result: { summary_0: { SECURE: 31.4 } } }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (u.includes("/dns/summary/response_code")) {
        return new Response("upstream failure", { status: 500 });
      }
      return new Response(
        JSON.stringify({ success: true, result: { events: [] } }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    });

    assert.equal(partialOk.events.length, 1);
    assert.equal(partialOk.events[0].entity_code, "812");
    assert.equal(partialOk.events[0].summary, "Fiber cut in Ontario");
    assert.equal(partialOk.summary.outage_count_7d, 1);
    assert.equal(partialOk.summary.dnssec_pct, 31.4);
    assert.equal(partialOk.summary.dns_noerror_pct, null);
    assert.notEqual(partialOk.summary.status, "error");

    const parsedOutages = parseRadarOutageEvents(
      {
        annotations: [
          {
            id: "nat-1",
            startDate: "2026-12-22T09:00:00Z",
            asns: [],
            outage: { outageCause: "POWER", outageType: "NATIONWIDE" },
          },
          {
            id: "ended-1",
            startDate: "2026-12-22T07:00:00Z",
            endDate: "2026-12-22T08:30:00Z",
            asns: [577],
            outage: { outageCause: "CABLE_CUT", outageType: "REGIONAL" },
          },
        ],
      },
      NOW_MS,
    );
    assert.equal(parsedOutages[0].severity, "critical");
    assert.equal(parsedOutages[0].entity_type, "country");
    assert.equal(parsedOutages[0].updated_at_ms, Date.parse("2026-12-22T09:00:00Z"));
    assert.equal(parsedOutages[1].updated_at_ms, Date.parse("2026-12-22T08:30:00Z"));

    // Enforce E3 MAX_CONCURRENCY <= 4 across all 5 Radar endpoints.
    let activeRadar = 0;
    let maxActiveRadar = 0;
    const boundedRadar = await fetchRadarCaSummary("token-concurrency", NOW_MS, async () => {
      activeRadar += 1;
      maxActiveRadar = Math.max(maxActiveRadar, activeRadar);
      await new Promise((resolve) => setTimeout(resolve, 10));
      activeRadar -= 1;
      return new Response(JSON.stringify({ success: true, result: {} }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });
    assert.equal(boundedRadar.summary.status, "active");
    assert.ok(maxActiveRadar <= 4, `Expected <= 4 concurrent Radar requests, saw ${maxActiveRadar}`);
  });
});

describe("Cycle 3 platform-probe & vendor-advisories regressions", () => {
  it("separates 429 backoff from outage consecutive_failures on direct and BGP probes", async () => {
    const gh = SERVICES_BY_SLUG.get("github")!;
    const baseState: ServiceStateRow = {
      slug: gh.slug,
      shard: gh.shard,
      status: "operational",
      status_detail: "OK",
      region_summary_json: "{}",
      etag: null,
      last_modified: null,
      content_sha256: null,
      last_checked_at_ms: NOW_MS - 360_000,
      last_changed_at_ms: NOW_MS - 3_600_000,
      consecutive_failures: 0,
      backoff_until_ms: 0,
      last_latency_ms: 20,
      last_http_status: 200,
    };

    const rl1 = await pollPlatformProbe(gh, {
      prevState: baseState,
      nowMs: NOW_MS,
      fetchImpl: async () => new Response("rate limit", { status: 429 }),
    });
    assert.equal(rl1.status, "operational");
    assert.equal(rl1.failure_class, "rate_limited");
    assert.equal(rl1.consecutive_failures, 1);

    // 1st real failure after a 429 must start at consecutive_failures = 1 (degraded, 0 incidents), not major_outage.
    const transientAfter429 = await pollPlatformProbe(gh, {
      prevState: {
        ...baseState,
        consecutive_failures: rl1.consecutive_failures,
        backoff_until_ms: rl1.backoff_until_ms,
        failure_class: rl1.failure_class,
        probe_phase: rl1.probe_phase,
      },
      nowMs: NOW_MS + 600_000,
      fetchImpl: async () => new Response("bad gateway", { status: 502 }),
    });
    assert.equal(transientAfter429.consecutive_failures, 1);
    assert.equal(transientAfter429.status, "degraded");
    assert.equal(transientAfter429.incidents.length, 0);

    // Rogers BGP probe: RIPEstat 429 followed by single unannounced check (with IODA down) also starts at 1 (degraded).
    const rogers = SERVICES_BY_SLUG.get("rogers")!;
    const rogers429 = await pollPlatformProbe(rogers, {
      prevState: { ...baseState, slug: rogers.slug, shard: rogers.shard },
      nowMs: NOW_MS,
      fetchImpl: async () => new Response("Too Many Requests", { status: 429 }),
    });
    assert.equal(rogers429.status, "unknown");
    assert.equal(rogers429.failure_class, "rate_limited");

    const rogersAfter429 = await pollPlatformProbe(rogers, {
      prevState: {
        ...baseState,
        slug: rogers.slug,
        shard: rogers.shard,
        status: rogers429.status,
        consecutive_failures: rogers429.consecutive_failures,
        failure_class: rogers429.failure_class,
        probe_phase: rogers429.probe_phase,
      },
      nowMs: NOW_MS + 600_000,
      fetchImpl: async (url) => {
        if (String(url).includes("ioda")) {
          return new Response("down", { status: 503 });
        }
        return new Response('{"status":"ok","data":{"announced":false}}', {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    });
    assert.equal(rogersAfter429.consecutive_failures, 1);
    assert.equal(rogersAfter429.status, "degraded");
    assert.equal(rogersAfter429.incidents.length, 0);
  });

  it("picks non-429 failure and sets backoff_until_ms on mixed 429 + 5xx multi-target probes", async () => {
    const aws = SERVICES_BY_SLUG.get("aws")!;
    const mixed = await pollPlatformProbe(aws, {
      nowMs: NOW_MS,
      fetchImpl: async (url) =>
        String(url).includes("ca-central-1")
          ? new Response("Too Many Requests", { status: 429, headers: { "retry-after": "600" } })
          : new Response("Service Unavailable", { status: 503 }),
    });
    assert.equal(mixed.failure_class, "http_5xx");
    assert.equal(mixed.http_status, 503);
    assert.equal(mixed.backoff_until_ms, NOW_MS + 600_000);
    assert.equal(mixed.status, "degraded");
  });

  it("preserves monitoring recovery hysteresis when recovering from outage with a slow HTTP 200", async () => {
    const slowSvc = cloneServiceWithProbe("github", "api_health", {
      url: "https://api.github.com/",
      method: "GET",
      expect_status: [200],
      degraded_latency_ms: 100,
    });
    const prevOutage: ServiceStateRow = {
      slug: "github",
      shard: 0,
      status: "major_outage",
      status_detail: "Direct probe failing",
      region_summary_json: "{}",
      etag: null,
      last_modified: null,
      content_sha256: null,
      last_checked_at_ms: NOW_MS - 120_000,
      last_changed_at_ms: NOW_MS - 600_000,
      consecutive_failures: 3,
      backoff_until_ms: 0,
      last_latency_ms: null,
      last_http_status: 503,
      probe_phase: "outage",
      first_failure_at_ms: NOW_MS - 600_000,
    };

    const slowRec = await pollPlatformProbe(slowSvc, {
      prevState: prevOutage,
      openProbeIncident: {
        incident_id: "github:probe-existing",
        vendor_incident_id: "probe-existing",
        started_at_ms: NOW_MS - 600_000,
      },
      nowMs: NOW_MS,
      fetchImpl: async () => {
        await new Promise((resolve) => setTimeout(resolve, 130));
        return new Response('{"ok":true}', {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    });
    assert.equal(slowRec.probe_phase, "recovering");
    assert.equal(slowRec.status, "degraded");
    assert.equal(slowRec.incidents_authoritative, false);
    assert.equal(slowRec.incidents.length, 1);
    assert.equal(slowRec.incidents[0].incident_id, "github:probe-existing");
    assert.equal(slowRec.incidents[0].status, "monitoring");
  });

  it("falls back updated_at_ms to nowMs in statuspage_status when page.updated_at is missing", async () => {
    const square = SERVICES_BY_SLUG.get("square")!;
    assert.equal(square.advisory_config?.adapter, "statuspage_status");
    const adv = await pollVendorAdvisory(square, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            page: { id: "sq" },
            status: { indicator: "minor", description: "Degraded card processing" },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
    });
    assert.equal(adv.failed, false);
    assert.equal(adv.incidents.length, 1);
    assert.equal(adv.incidents[0].started_at_ms, NOW_MS);
    assert.equal(adv.incidents[0].updated_at_ms, NOW_MS);
  });

  it("Cycle 6 P2-1: preserves outage ladder, timestamps, and recovery hysteresis across 429 ticks while escalating RL backoff", async () => {
    const gh = SERVICES_BY_SLUG.get("github")!;
    const outageStart = NOW_MS - 600_000;
    const outageState: ServiceStateRow = {
      slug: gh.slug,
      shard: gh.shard,
      status: "partial_outage",
      status_detail: "Primary failing",
      region_summary_json: "{}",
      etag: null,
      last_modified: null,
      content_sha256: null,
      last_checked_at_ms: NOW_MS - 120_000,
      last_changed_at_ms: outageStart,
      consecutive_failures: 2,
      backoff_until_ms: 0,
      last_latency_ms: 250,
      last_http_status: 503,
      probe_phase: "outage",
      failure_class: "http_5xx",
      first_failure_at_ms: outageStart,
    };
    const openInc = {
      incident_id: "github:probe-out",
      vendor_incident_id: "probe-out",
      started_at_ms: outageStart,
    };

    // Tick 1: 429 during outage preserves consecutive_failures=2, probe_phase="outage", first_failure_at_ms, and sets 6m RL backoff.
    const rl1 = await pollPlatformProbe(gh, {
      prevState: outageState,
      openProbeIncident: openInc,
      nowMs: NOW_MS,
      fetchImpl: async () => new Response("rate limit", { status: 429 }),
    });
    assert.equal(rl1.status, "partial_outage");
    assert.equal(rl1.probe_phase, "outage");
    assert.equal(rl1.consecutive_failures, 2);
    assert.equal(rl1.first_failure_at_ms, outageStart);
    assert.equal(rl1.backoff_until_ms, NOW_MS + 6 * 60_000);

    // Tick 2: consecutive 429 escalates backoff from 6m -> 18m even though consecutive_failures stayed 2.
    const rl2 = await pollPlatformProbe(gh, {
      prevState: {
        ...outageState,
        last_checked_at_ms: rl1.checked_at_ms,
        backoff_until_ms: rl1.backoff_until_ms,
        failure_class: rl1.failure_class,
        probe_phase: rl1.probe_phase,
        consecutive_failures: rl1.consecutive_failures,
        first_failure_at_ms: rl1.first_failure_at_ms,
      },
      openProbeIncident: openInc,
      nowMs: NOW_MS + 6 * 60_000,
      fetchImpl: async () => new Response("rate limit", { status: 429 }),
    });
    assert.equal(rl2.backoff_until_ms, NOW_MS + 6 * 60_000 + 18 * 60_000);
    assert.equal(rl2.consecutive_failures, 2);
    assert.equal(rl2.probe_phase, "outage");

    // Scenario A: outage -> 429 -> primary 503 with confirm OK stays partial_outage (consecutiveFailures=3) & preserves first_failure_at_ms.
    const failAfter429 = await pollPlatformProbe(gh, {
      prevState: {
        ...outageState,
        last_checked_at_ms: rl1.checked_at_ms,
        backoff_until_ms: rl1.backoff_until_ms,
        failure_class: rl1.failure_class,
        probe_phase: rl1.probe_phase,
        consecutive_failures: rl1.consecutive_failures,
        first_failure_at_ms: rl1.first_failure_at_ms,
      },
      openProbeIncident: openInc,
      budget: createSubrequestBudget(34),
      retryDelayMs: 0,
      nowMs: NOW_MS + 6 * 60_000,
      fetchImpl: async (url) =>
        new URL(url).hostname === "api.github.com"
          ? new Response(null, {
              status: 200,
              headers: {
                "content-type": "text/plain;charset=utf-8",
                "strict-transport-security": "max-age=31536000",
              },
            })
          : new Response("down", { status: 503 }),
    });
    assert.equal(failAfter429.status, "partial_outage");
    assert.equal(failAfter429.consecutive_failures, 3);
    assert.equal(failAfter429.first_failure_at_ms, outageStart);

    // Scenario B: outage -> 429 -> 200 success (and legacy prevPhase="held" with openInc) keeps monitoring recovery hysteresis.
    for (const testPhase of [rl1.probe_phase, "held" as const]) {
      const rec = await pollPlatformProbe(gh, {
        prevState: {
          ...outageState,
          probe_phase: testPhase,
          failure_class: "rate_limited",
        },
        openProbeIncident: openInc,
        nowMs: NOW_MS + 6 * 60_000,
        fetchImpl: async () =>
          new Response('{"keys":[{"kty":"RSA","kid":"1"}]}', {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      });
      assert.equal(rec.probe_phase, "recovering");
      assert.equal(rec.incidents_authoritative, false);
      assert.equal(rec.incidents.length, 1);
      assert.equal(rec.incidents[0].status, "monitoring");
    }
  });

  it("Wave 3: covers vendor-doh.ts hostname/snapshot/DoH/batch edge branches", async () => {
    assert.equal(normalizeSafeHostname(undefined), null);
    assert.equal(normalizeSafeHostname(""), null);
    assert.equal(normalizeSafeHostname("a".repeat(254) + ".ca"), null);
    assert.equal(normalizeSafeHostname("singlelabel"), null);
    assert.equal(normalizeSafeHostname(" API.Example.CA "), "api.example.ca");

    // parseVendorDnsSnapshot malformed & partial inputs
    assert.deepEqual(parseVendorDnsSnapshot(null), { updated_at_ms: 0, cursor: 0, entries: {} });
    assert.deepEqual(parseVendorDnsSnapshot("{bad"), { updated_at_ms: 0, cursor: 0, entries: {} });
    assert.deepEqual(parseVendorDnsSnapshot("[]"), { updated_at_ms: 0, cursor: 0, entries: {} });
    const parsedSnap = parseVendorDnsSnapshot(
      JSON.stringify({
        updated_at_ms: "bad",
        cursor: -5,
        entries: {
          skipNull: null,
          skipBadHost: { host: "invalidhost" },
          validGoogle: {
            host: "api.github.com",
            resolver: "google_8888",
            status: "bogus_status",
            dns_status: "nan",
            dnssec_ad: "nope",
            answer_count: null,
            ttl_min: null,
            latency_ms: -10,
            checked_at_ms: NOW_MS,
          },
        },
      }),
    );
    assert.equal(parsedSnap.entries.skipNull, undefined);
    assert.equal(parsedSnap.entries.skipBadHost, undefined);
    assert.equal(parsedSnap.entries.validGoogle.resolver, "google_8888");
    assert.equal(parsedSnap.entries.validGoogle.status, "unknown");
    assert.equal(parsedSnap.entries.validGoogle.dns_status, null);

    // parseVendorDohJson RRSIG filtering, ttl_min, slow degraded, NXDOMAIN major_outage, malformed JSON
    const dohOk = parseVendorDohJson(
      "github",
      "api.github.com",
      "cf_1111",
      JSON.stringify({
        Status: 0,
        AD: true,
        Answer: [
          { type: 46, TTL: 10 },
          { type: 1, TTL: 300 },
          { type: 1, TTL: 60 },
        ],
      }),
      1800,
      NOW_MS,
    );
    assert.equal(dohOk.status, "degraded");
    assert.equal(dohOk.answer_count, 2);
    assert.equal(dohOk.ttl_min, 60);

    const dohFail = parseVendorDohJson("github", "api.github.com", "google_8888", JSON.stringify({ Status: 3, Answer: [] }), 40, NOW_MS);
    assert.equal(dohFail.status, "major_outage");
    const dohBad = parseVendorDohJson("github", "api.github.com", "cf_1111", "{bad", 40, NOW_MS);
    assert.equal(dohBad.status, "degraded");

    // probeDueVendorDnsBatch: all-fresh no-op, fetch error -> unknown, invalid dns_cert_targets skipped
    const gh = SERVICES_BY_SLUG.get("github")!;
    const badHostSvc: ServiceConfig = {
      ...gh,
      slug: "bad-dns-svc",
      network: { ...gh.network, dns_cert_targets: ["not_a_host"] },
    };
    const freshMeta = {
      meta_key: VENDOR_DNS_META_KEY,
      payload_json: JSON.stringify({
        updated_at_ms: NOW_MS,
        cursor: 0,
        entries: {
          github: {
            slug: "github",
            host: "api.github.com",
            resolver: "cf_1111",
            status: "operational",
            dns_status: 0,
            dnssec_ad: true,
            answer_count: 1,
            ttl_min: 60,
            latency_ms: 20,
            checked_at_ms: NOW_MS,
          },
        },
      }),
      updated_at_ms: NOW_MS,
    };
    const noneDue = await probeDueVendorDnsBatch(freshMeta, NOW_MS + 60_000, undefined, [gh, badHostSvc], VENDOR_DOH_BATCH_SIZE);
    assert.equal(noneDue.fetchedCount, 0);
    assert.equal(noneDue.updatedMeta, null);

    const errBatch = await probeDueVendorDnsBatch(
      undefined,
      NOW_MS,
      async () => {
        throw new Error("DoH timeout");
      },
      [gh],
      1,
    );
    assert.equal(errBatch.fetchedCount, 1);
    assert.equal(errBatch.snapshot.entries.github.status, "unknown");
  });
});
