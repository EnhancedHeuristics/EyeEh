import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import vm from "node:vm";

import {
  fetchDueCanadianBreachFeeds,
  parseGlobalNewsCaRss,
  parseRansomLookLeaksList,
  parseRansomwareLiveApiJson,
  parseRansomwareLiveRss,
  unenrichedRansomLookReportedMs,
} from "../../src/adapters/breach-feeds.ts";
import {
  IODA_BASELINE_FREEZE_MAX_MS,
  MAX_NETWORK_FETCHES_PER_TICK,
  classifyDnssecAlgorithm,
  classifyDnssecPosture,
  deriveIspStatus,
  fetchDueCanadianNetworkHealth,
  parseDnsWireHeader,
  parseDnssecPostureMetaSnapshot,
  parseDohJsonDnssecAlgorithms,
  parseDohJsonResponse,
  parseDohWireDnssecAlgorithms,
  parseDohWireResponse,
  parseIodaEventsJson,
  parseIodaSignalsJson,
  parsePeeringDbIxpsJson,
  parseRipeAtlasProbesJson,
  parseRipestatAnnouncedPrefixesJson,
  parseRipestatAsOverviewJson,
  parseRipestatCountryStatsJson,
  parseRipestatRoutingStatusJson,
  skipDnsWireName,
} from "../../src/adapters/network-health.ts";
import { fetchRadarCaSummary, parseRadarOutageEvents } from "../../src/adapters/radar-ca.ts";
import { DNS_DNSSEC_POSTURE_META_KEY, reconcileVanishedRadarEvents } from "../../src/d1-ledger.ts";
import { buildNetworkCaJson } from "../../src/artifacts/json.ts";
import {
  buildBreachesRssXml,
  buildNetworkRssXml,
  buildStatusRssXml,
} from "../../src/artifacts/rss.ts";
import { CATALOG } from "../../src/catalog.ts";
import {
  CANADIAN_NETWORKS,
  CANADIAN_NETWORKS_CONFIG,
  DNS_RESOLVER_PROBES,
  buildAsnExternalLinks,
  validateRegistry,
} from "../../src/network-registry.ts";
import type {
  BreachRow,
  FeedSyncStateRow,
  IncidentRow,
  NetworkEventRow,
  NetworkIspStateRow,
  NetworkMetaRow,
} from "../../src/types.ts";

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");

describe("Canadian ISP registry & external deep links", () => {
  it("loads >= 20 verified Canadian ASNs and builds safe HTTPS links without scraping bgp.he.net", () => {
    assert.ok(CANADIAN_NETWORKS.length >= 25);
    const asns = new Set(CANADIAN_NETWORKS.map((n) => n.asn));
    for (const required of [812, 6327, 577, 852, 5769, 7992, 11260, 803, 5645, 21949, 6058, 2675, 40568]) {
      assert.equal(asns.has(required), true, `Missing AS${required}`);
    }
    const links = buildAsnExternalLinks(5769);
    assert.equal(links.bgp_he, "https://bgp.he.net/AS5769");
    assert.equal(links.radar, "https://radar.cloudflare.com/as5769");
    assert.equal(links.ripestat, "https://stat.ripe.net/app/launchpad/AS5769");
    assert.equal(links.bgp_tools, "https://bgp.tools/as/5769");
  });
});

describe("Open network health parsers (DoH, IODA, RIPE Atlas, RIPEstat, PeeringDB, Radar)", () => {
  it("parses DoH JSON and RFC 8484 wireformat headers accurately", () => {
    const now = Date.parse("2026-12-20T12:00:00.000Z");
    const jsonRow = parseDohJsonResponse(
      DNS_RESOLVER_PROBES[0],
      JSON.stringify({ Status: 0, AD: true, Answer: [{ data: "257" }, { data: "256" }] }),
      200,
      45,
      now,
    );
    assert.equal(jsonRow.status, "operational");
    assert.equal(jsonRow.dnssec_ad, 1);
    assert.equal(jsonRow.answer_count, 2);

    // DNS wire response header: ID=0, flags=0x81a0 (QR=1, RD=1, AD=1, RCODE=0), QD=1, AN=4
    const wire = new Uint8Array([0, 0, 0x81, 0xa0, 0, 1, 0, 4, 0, 0, 0, 0]);
    const hdr = parseDnsWireHeader(wire);
    assert.deepEqual(hdr, { rcode: 0, ad: true, truncated: false, answerCount: 4 });
    const wireRow = parseDohWireResponse(DNS_RESOLVER_PROBES[2], wire, 200, 62, now);
    assert.equal(wireRow.status, "operational");
    assert.equal(wireRow.dnssec_ad, 1);
    assert.equal(wireRow.answer_count, 4);
    const truncWire = new Uint8Array([0, 0, 0x83, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]);
    assert.equal(parseDnsWireHeader(truncWire)?.truncated, true);
    assert.equal(parseDohWireResponse(DNS_RESOLVER_PROBES[2], truncWire, 200, 50, now).status, "degraded");
    assert.equal(parseDnsWireHeader(new Uint8Array([0, 1, 2])), null);
  });

  it("ignores trailing nulls in IODA signals and derives conservative BGP statuses", () => {
    const sigMap = parseIodaSignalsJson(
      JSON.stringify({
        data: [
          [{ entityCode: "812", values: [100, 100, 100, 98, null, null] }],
          [{ entityCode: "577", values: [200, 200, 200, 60, null] }],
        ],
      }),
    );
    // Latest uses average of last 2 non-null buckets to damp single-bucket blips.
    assert.deepEqual(sigMap.get(812), { latest: 99, baseline: 100 });
    assert.deepEqual(sigMap.get(577), { latest: 130, baseline: 200 });
    assert.equal(
      deriveIspStatus({ announced: 1, ioda_bgp_latest: 98, ioda_bgp_baseline: 100, ris_peers_v4_seeing: 320, ris_peers_v4_total: 323 }).status,
      "operational",
    );
    assert.equal(
      deriveIspStatus({ announced: 1, ioda_bgp_latest: 60, ioda_bgp_baseline: 200, ris_peers_v4_seeing: null, ris_peers_v4_total: null }).status,
      "major_outage",
    );
    assert.equal(
      deriveIspStatus({ announced: 0, ioda_bgp_latest: null, ioda_bgp_baseline: null, ris_peers_v4_seeing: null, ris_peers_v4_total: null }).status,
      "major_outage",
    );
  });

  it("parses IODA events, RIPE Atlas probes, RIPEstat country/routing-status, and PeeringDB IXPs", () => {
    const now = Date.parse("2026-12-20T12:00:00.000Z");
    const events = parseIodaEventsJson(
      JSON.stringify({
        data: [
          {
            location: "asn/6058",
            location_name: "AS6058 (NORTHWESTEL-INC)",
            datasource: "ping-slash24",
            method: "median",
            start: 1796013600,
            duration: 3600,
            status: 0,
            score: 120000,
          },
        ],
      }),
      now,
    );
    assert.equal(events.length, 1);
    assert.equal(events[0].severity, "critical");
    assert.equal(events[0].reference_url, "https://ioda.inetintel.cc.gatech.edu/asn/6058");

    const atlas = parseRipeAtlasProbesJson(
      JSON.stringify({
        count: 2,
        results: [
          { id: 1, asn_v4: 577, is_anchor: false },
          { id: 2, asn_v4: 852, is_anchor: true },
        ],
      }),
    );
    assert.equal(atlas.total, 2);
    assert.equal(atlas.anchors, 1);
    assert.deepEqual(atlas.byAsn.get(852), { count: 1, anchors: 1 });

    const country = parseRipestatCountryStatsJson(
      JSON.stringify({
        data: {
          stats: [
            {
              timeline: [{ starttime: "2026-12-20T00:00:00" }],
              asns_ris: 1559,
              asns_stats: 2535,
              v4_prefixes_ris: 24389,
              v6_prefixes_ris: 3067,
              stats_date: "2026-12-20T00:00:00",
            },
          ],
        },
      }),
    );
    assert.equal(country?.asns_ris, 1559);
    assert.equal(country?.v4_prefixes_ris, 24389);

    const rs = parseRipestatRoutingStatusJson(
      JSON.stringify({
        data: {
          visibility: {
            v4: { ris_peers_seeing: 323, total_ris_peers: 323 },
            v6: { ris_peers_seeing: 313, total_ris_peers: 313 },
          },
          announced_space: { v4: { prefixes: 262, ips: 2859264 }, v6: { prefixes: 11, "48s": 524288 } },
          observed_neighbours: 39,
        },
      }),
    );
    assert.equal(rs.v4_prefixes_ris, 262);
    assert.equal(rs.observed_neighbours, 39);

    const ixps = parsePeeringDbIxpsJson(
      JSON.stringify({
        data: [
          { id: 1, name: "TorIX", city: "Toronto", net_count: 234, website: "https://www.torix.ca/" },
          { id: 2, name: "HttpOnly", city: "X", net_count: 10, website: "http://legacy.example/" },
          { id: 3, name: "Bad", city: "X", net_count: 5, website: "javascript:alert(1)" },
        ],
      }),
    );
    assert.equal(ixps[0].website, "https://www.torix.ca/");
    assert.equal(ixps[1].website, null);
    assert.equal(ixps[2].website, null);
  });

  it("handles optional Cloudflare Radar token_required gracefully and parses outage annotations", async () => {
    const now = Date.parse("2026-12-20T12:00:00.000Z");
    let called = false;
    const res = await fetchRadarCaSummary(undefined, now, async () => {
      called = true;
      return new Response("{}");
    });
    assert.equal(called, false);
    assert.equal(res.summary.status, "token_required");
    assert.equal(res.summary.license, "CC BY-NC 4.0");

    const outages = parseRadarOutageEvents(
      {
        annotations: [
          {
            id: "o1",
            asns: [812],
            startDate: "2026-12-19T10:00:00Z",
            endDate: null,
            description: "Regional disruption",
            outage: { outageCause: "WEATHER", outageType: "REGIONAL" },
          },
        ],
      },
      now,
    );
    assert.equal(outages.length, 1);
    assert.equal(outages[0].entity_code, "812");
    assert.equal(outages[0].ended_at_ms, null);
  });
});

describe("RSS 2.0 feeds & /v1/network-ca.json (E4, E7)", () => {
  it("generates zero-CDATA escaped RSS 2.0 for status, breaches, and network events", () => {
    const now = Date.parse("2026-12-20T12:00:00.000Z");
    const inc: IncidentRow = {
      incident_id: "github:inc-1",
      slug: "github",
      vendor_incident_id: "inc-1",
      title: '<script>alert(1)</script>API & "Auth"',
      summary: '<img src=x onerror=alert(1)>Degraded > 5%',
      impact: "degraded",
      status: "investigating",
      vendor_url: "https://evil.example/phish",
      regions_json: "[]",
      started_at_ms: now - 60_000,
      updated_at_ms: now,
      resolved_at_ms: null,
      source: "platform_probe",
      ai_analysis_json: null,
      ai_analyzed_at_ms: null,
    };
    const statusRss = buildStatusRssXml({ catalog: CATALOG, incidents: [inc] });
    assert.equal(statusRss.includes('<rss version="2.0"'), true);
    assert.equal(statusRss.includes("CDATA"), false);
    assert.equal(statusRss.includes("<script>"), false);
    assert.equal(statusRss.includes("evil.example"), false);
    const statusRssLinks = [...statusRss.matchAll(/<link>([^<]+)<\/link>/g)].map((m) => m[1]);
    assert.equal(
      statusRssLinks.some((href) => new URL(href).href === "https://www.githubstatus.com/"),
      true,
    );

    const breach: BreachRow = {
      breach_id: "hibp:testca",
      source: "hibp",
      entity_name: "Acme Corp",
      domain: "acme.ca",
      title: "Acme Corp claimed",
      summary: "A".repeat(420),
      breach_date: "2026-12-19",
      reported_at_ms: now,
      pwn_count: null,
      data_classes_json: "[]",
      sector: "Retail",
      severity: "high",
      verification: "ransomware_claim",
      is_canadian: 1,
      reference_url: "https://haveibeenpwned.com/PwnedWebsites#Acme",
      attribution: "Have I Been Pwned (CC BY 4.0)",
      ai_summary: null,
      updated_at_ms: now,
    };
    const breachRss = buildBreachesRssXml({ breaches: [breach] });
    assert.equal(breachRss.includes("[Unverified Claim]"), true);
    assert.equal(breachRss.includes("Source: Have I Been Pwned (CC BY 4.0)"), true);
    assert.equal(breachRss.includes("CDATA"), false);

    const ev: NetworkEventRow = {
      event_id: "ioda:abc",
      source: "ioda",
      entity_type: "asn",
      entity_code: "6058",
      entity_name: "AS6058",
      datasource: "bgp",
      title: "AS6058 BGP anomaly",
      summary: "Observed drop",
      severity: "high",
      score: 50000,
      started_at_ms: now,
      ended_at_ms: null,
      reference_url: "https://ioda.inetintel.cc.gatech.edu/asn/6058",
      updated_at_ms: now,
    };
    const netRss = buildNetworkRssXml({ events: [ev] });
    assert.equal(netRss.includes("https://data.eyeeh.ca/network.xml"), true);
    assert.equal(netRss.includes("CDATA"), false);

    const netJson = buildNetworkCaJson({ isps: [], dns: [], events: [ev], meta: [] }) as {
      schema_version: number;
      attribution_notice: string;
      networks: unknown[];
    };
    assert.equal(netJson.schema_version, 1);
    assert.ok(netJson.attribution_notice.includes("Georgia Tech"));
    assert.ok(netJson.attribution_notice.includes("CC BY-NC 4.0"));
    assert.equal(netJson.networks.length, CANADIAN_NETWORKS.length);
  });

  it("validates network.js pure CSV neutralization & safeHttpsUrl helpers", () => {
    const code = readFileSync(join(REPO_ROOT, "site", "assets", "js", "network.js"), "utf8");
    const sandbox: Record<string, unknown> = { URL, Date, Number, Math, String, Array, Object };
    sandbox.globalThis = sandbox;
    vm.runInNewContext(code, sandbox, { filename: "network.js" });
    const api = sandbox.__EYEEH_NET_PURE__ as {
      csvCell: (v: unknown) => string;
      safeHttpsUrl: (v: unknown) => string | null;
      buildNetworksCsv: (rows: unknown[]) => string;
    };
    assert.equal(api.csvCell("=CMD|' /C calc'!A0"), `"'=CMD|' /C calc'!A0"`);
    assert.equal(api.safeHttpsUrl("javascript:alert(1)"), null);
    assert.equal(api.safeHttpsUrl("https://bgp.he.net/AS812"), "https://bgp.he.net/AS812");
    const csv = api.buildNetworksCsv([{ asn: 812, name: "Rogers", tier: "national", region: "CA", status: "operational", links: { bgp_he: "https://bgp.he.net/AS812" } }]);
    assert.ok(csv.includes('"AS812"'));
  });

  it("enforces RFC 9111 Cache-Control without s-maxage or must-revalidate in site/_headers", () => {
    const headers = readFileSync(join(REPO_ROOT, "site", "_headers"), "utf8");
    assert.equal(/s-maxage/i.test(headers), false);
    assert.equal(/must-revalidate/i.test(headers), false);
    assert.ok(headers.includes("! Cache-Control"));
    assert.ok(headers.includes("stale-while-revalidate="));
    assert.ok(headers.includes("stale-if-error=86400"));
  });
});

describe("Cycle 3 network-health & breach-feeds regressions", () => {
  it("keeps IODA BGP baseline frozen across >3h and >6h ISP outages and tie-breaks Atlas top_asns", async () => {
    const now = Date.parse("2026-12-22T12:00:00.000Z");
    // 4.5h of a 6h window depressed to 20 (9 of 12 samples = 20, 3 samples = 200): P90 stays 200.
    const fourHourOutageBody = JSON.stringify({
      data: [[{ entityCode: "812", values: [200, 200, 200, 20, 20, 20, 20, 20, 20, 20, 20, 20] }]],
    });
    const sig4h = parseIodaSignalsJson(fourHourOutageBody).get(812);
    assert.deepEqual(sig4h, { latest: 20, baseline: 200 });

    // >6h outage (100% of 6h window depressed to 20): existing major_outage ISP freezes pre-outage baseline (200).
    const syncOnlyIodaDue = new Map<string, FeedSyncStateRow>([
      ["net_doh_ca", { feed_key: "net_doh_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: now, last_status: 200 }],
    ]);
    const existingIsps = new Map<number, NetworkIspStateRow>([
      [
        812,
        {
          asn: 812,
          slug: "rogers-core",
          name: "Rogers Communications",
          tier: "national",
          region: "National",
          announced: 1,
          holder: "ROGERS",
          v4_prefixes_ris: 200,
          v6_prefixes_ris: 10,
          v4_ips: 1000,
          v6_48s: 100,
          ris_peers_v4_seeing: 300,
          ris_peers_v4_total: 320,
          ris_peers_v6_seeing: 300,
          ris_peers_v6_total: 320,
          observed_neighbours: 20,
          ioda_bgp_latest: 20,
          ioda_bgp_baseline: 200,
          ioda_ping_latest: 10,
          atlas_probes_connected: 10,
          atlas_probes_disconnected: 2,
          atlas_anchors: 1,
          last_ripestat_at_ms: now - 60_000,
          last_ioda_at_ms: now - 3_600_000,
          last_atlas_at_ms: now - 60_000,
          status: "major_outage",
          status_detail: "IODA BGP visibility drop",
          updated_at_ms: now - 3_600_000,
        },
      ],
    ]);

    const iodaRes = await fetchDueCanadianNetworkHealth(syncOnlyIodaDue, existingIsps, now, async (url) => {
      if (String(url).includes("datasource=bgp")) {
        return new Response(
          JSON.stringify({ data: [[{ entityCode: "812", values: [20, 20, 20, 20, 20, 20] }]] }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ data: [] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });
    const rogersRow = iodaRes.ispUpdates.find((r) => r.asn === 812);
    assert.ok(rogersRow);
    assert.equal(rogersRow.ioda_bgp_baseline, 200);
    assert.equal(rogersRow.status, "major_outage");
    const freezeMeta = iodaRes.metaUpdates.find((m) => m.meta_key === "ioda_baseline_freeze_ts");
    assert.ok(freezeMeta);
    assert.deepEqual(JSON.parse(freezeMeta.payload_json), { "812": now });

    // Before 48h (at +24h), a permanently lower prefix count (120 vs 200) stays frozen at 200.
    const metaAtFreeze = new Map<string, NetworkMetaRow>([["ioda_baseline_freeze_ts", freezeMeta]]);
    const at24h = now + 24 * 3_600_000;
    const syncAt24h = new Map<string, FeedSyncStateRow>([
      ["net_doh_ca", { feed_key: "net_doh_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: at24h, last_status: 200 }],
    ]);
    const res24h = await fetchDueCanadianNetworkHealth(
      syncAt24h,
      new Map([[812, rogersRow]]),
      at24h,
      async (url) => {
        if (String(url).includes("datasource=bgp")) {
          return new Response(
            JSON.stringify({ data: [[{ entityCode: "812", values: [120, 120, 120, 120, 120, 120] }]] }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ data: [] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
      metaAtFreeze,
    );
    const rogers24h = res24h.ispUpdates.find((r) => r.asn === 812);
    assert.ok(rogers24h);
    assert.equal(rogers24h.ioda_bgp_baseline, 200);
    assert.equal(rogers24h.status, "partial_outage");
    assert.equal(res24h.metaUpdates.length, 0);

    // At >= 48h, if ASN is unannounced (announced === 0), actively dropping (latest < baseline * 0.9), or 0-visibility blackout, keep frozen.
    const at48h = now + IODA_BASELINE_FREEZE_MAX_MS;
    const syncAt48h = new Map<string, FeedSyncStateRow>([
      ["net_doh_ca", { feed_key: "net_doh_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: at48h, last_status: 200 }],
    ]);
    const res48hUnannounced = await fetchDueCanadianNetworkHealth(
      syncAt48h,
      new Map([[812, { ...rogers24h, announced: 0 }]]),
      at48h,
      async (url) => {
        if (String(url).includes("datasource=bgp")) {
          return new Response(
            JSON.stringify({ data: [[{ entityCode: "812", values: [120, 120, 120, 120, 120, 120] }]] }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ data: [] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
      metaAtFreeze,
    );
    assert.equal(res48hUnannounced.ispUpdates.find((r) => r.asn === 812)?.ioda_bgp_baseline, 200);

    const res48hUnstable = await fetchDueCanadianNetworkHealth(
      syncAt48h,
      new Map([[812, rogers24h]]),
      at48h,
      async (url) => {
        if (String(url).includes("datasource=bgp")) {
          return new Response(
            JSON.stringify({ data: [[{ entityCode: "812", values: [120, 120, 120, 120, 40, 40] }]] }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ data: [] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
      metaAtFreeze,
    );
    assert.equal(res48hUnstable.ispUpdates.find((r) => r.asn === 812)?.ioda_bgp_baseline, 200);

    const res48hZero = await fetchDueCanadianNetworkHealth(
      syncAt48h,
      new Map([[812, rogers24h]]),
      at48h,
      async (url) => {
        if (String(url).includes("datasource=bgp")) {
          return new Response(
            JSON.stringify({ data: [[{ entityCode: "812", values: [0, 0, 0, 0, 0, 0] }]] }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ data: [] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
      metaAtFreeze,
    );
    assert.equal(res48hZero.ispUpdates.find((r) => r.asn === 812)?.ioda_bgp_baseline, 200);
    assert.equal(res48hZero.ispUpdates.find((r) => r.asn === 812)?.status, "major_outage");

    // At >= 48h, degraded RIS peer visibility (< 85% seeing) or unknown announced status blocks baseline thaw so partial outages cannot re-learn.
    const res48hDegradedPeers = await fetchDueCanadianNetworkHealth(
      syncAt48h,
      new Map([[812, { ...rogers24h, ris_peers_v4_seeing: 180, ris_peers_v4_total: 320 }]]),
      at48h,
      async (url) => {
        if (String(url).includes("datasource=bgp")) {
          return new Response(
            JSON.stringify({ data: [[{ entityCode: "812", values: [120, 120, 120, 120, 120, 120] }]] }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ data: [] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
      metaAtFreeze,
    );
    assert.equal(res48hDegradedPeers.ispUpdates.find((r) => r.asn === 812)?.ioda_bgp_baseline, 200);
    assert.equal(res48hDegradedPeers.ispUpdates.find((r) => r.asn === 812)?.status, "partial_outage");

    // At >= 48h, while announced !== 0 and stable at consolidated prefix level (latest 120 >= baseline 120 * 0.9), thaw & clear freeze entry.
    const res48hThaw = await fetchDueCanadianNetworkHealth(
      syncAt48h,
      new Map([[812, rogers24h]]),
      at48h,
      async (url) => {
        if (String(url).includes("datasource=bgp")) {
          return new Response(
            JSON.stringify({ data: [[{ entityCode: "812", values: [120, 120, 120, 120, 120, 120] }]] }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ data: [] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
      metaAtFreeze,
    );
    const rogersThawed = res48hThaw.ispUpdates.find((r) => r.asn === 812);
    assert.ok(rogersThawed);
    assert.equal(rogersThawed.ioda_bgp_baseline, 120);
    assert.equal(rogersThawed.status, "operational");
    const clearedOnThaw = res48hThaw.metaUpdates.find((m) => m.meta_key === "ioda_baseline_freeze_ts");
    assert.ok(clearedOnThaw);
    assert.deepEqual(JSON.parse(clearedOnThaw.payload_json), {});

    // Natural recovery before 48h (baseline >= 85% of frozen 200) also clears freeze entry immediately.
    const res24hRecovered = await fetchDueCanadianNetworkHealth(
      syncAt24h,
      new Map([[812, rogersRow]]),
      at24h,
      async (url) => {
        if (String(url).includes("datasource=bgp")) {
          return new Response(
            JSON.stringify({ data: [[{ entityCode: "812", values: [195, 195, 195, 195, 195, 195] }]] }),
            { status: 200, headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ data: [] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
      metaAtFreeze,
    );
    assert.equal(res24hRecovered.ispUpdates.find((r) => r.asn === 812)?.ioda_bgp_baseline, 195);
    assert.equal(res24hRecovered.ispUpdates.find((r) => r.asn === 812)?.status, "operational");
    const clearedOnRecover = res24hRecovered.metaUpdates.find((m) => m.meta_key === "ioda_baseline_freeze_ts");
    assert.ok(clearedOnRecover);
    assert.deepEqual(JSON.parse(clearedOnRecover.payload_json), {});

    // RIPE Atlas top_asns tie-breaks equal connected counts by ascending ASN.
    const syncOnlyAtlasDue = new Map<string, FeedSyncStateRow>([
      ["net_doh_ca", { feed_key: "net_doh_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: now, last_status: 200 }],
      ["net_ioda_ca", { feed_key: "net_ioda_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: now, last_status: 200 }],
    ]);
    const atlasRes = await fetchDueCanadianNetworkHealth(syncOnlyAtlasDue, new Map(), now, async (url) => {
      if (String(url).includes("status=1")) {
        return new Response(
          JSON.stringify({
            count: 4,
            next: null,
            results: [
              { id: 1, asn_v4: 852, is_anchor: false },
              { id: 2, asn_v4: 852, is_anchor: false },
              { id: 3, asn_v4: 577, is_anchor: false },
              { id: 4, asn_v4: 577, is_anchor: false },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ count: 0, next: null, results: [] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });
    const atlasMeta = atlasRes.metaUpdates.find((m) => m.meta_key === "atlas_ca_summary");
    assert.ok(atlasMeta);
    const parsedAtlas = JSON.parse(atlasMeta.payload_json) as { top_asns: Array<{ asn: number }> };
    assert.deepEqual(
      parsedAtlas.top_asns.map((x) => x.asn),
      [577, 852],
    );
  });

  it("caps bulk breach catalogs to <=1 per tick, filters non-CA collisions, caps RSS to 20, and keeps unenriched RansomLook stable", async () => {
    const now = Date.parse("2026-12-22T12:00:00.000Z");
    const largeSet = new Set(["hibp_ca", "xposedornot_ca", "cisa_kev"]);
    // Mark all non-large feeds fresh so only the 3 large catalogs + 1 small feed are due.
    const syncState = new Map<string, FeedSyncStateRow>(
      [
        "cccs_alerts",
        "opc_ca",
        "oipc_ab",
        "ransomfeed_ca",
        "ransomware_live",
        "ransomlook_leaks",
        "databreaches",
        "therecord",
        "ctvnews_ca",
        "mobilesyrup",
      ].map((k) => [
        k,
        {
          feed_key: k,
          etag: null,
          last_modified: null,
          content_sha256: null,
          last_synced_at_ms: now,
          last_status: 200,
        },
      ]),
    );

    const batchRes = await fetchDueCanadianBreachFeeds(
      syncState,
      now,
      async () => new Response("Not Modified", { status: 304 }),
      4,
    );
    const largeFetched = batchRes.fetchedFeeds.filter((k) => largeSet.has(k));
    assert.equal(largeFetched.length, 1);
    assert.equal(batchRes.fetchedFeeds.includes("globalnews_ca"), true);

    // Explicit non-CA country + US geo/name collisions must be rejected unless .ca domain.
    const rliveApi = parseRansomwareLiveApiJson(
      JSON.stringify([
        { victim: "Ontario Municipal Utilities", country: "US", domain: "ontarioca.gov", group: "lockbit", description: "Ontario, CA utility" },
        { victim: "Clark Clinic", country: "", domain: "clarkclinic.org", group: "play", description: "Clinic in Vancouver, WA" },
        { victim: "Aldo Martinez Studio", country: "", domain: "aldomartinez.example", group: "akira", description: "Magna cum laude design firm, GMC Yukon fleet" },
        { victim: "Misclassified CA Corp", country: "US", domain: "maplecorp.ca", group: "play", description: "Canadian domain" },
        { victim: "Yukon Energy Corp", country: "CA", domain: "yukonenergy.ca", group: "akira", description: "Whitehorse, Yukon utility" },
      ]),
      now,
    );
    assert.deepEqual(
      rliveApi.map((r) => r.entity_name),
      ["Misclassified CA Corp", "Yukon Energy Corp"],
    );

    // Bare "hacked" sports/lifestyle headlines must not match CANADIAN_NEWS_BREACH_RE, while real hacks match.
    const gn = parseGlobalNewsCaRss(
      `<?xml version="1.0"?><rss><channel>
        <item><title>Toronto forward hacked the puck loose in overtime</title><description>Maple Leafs win in Ontario.</description><link>https://globalnews.ca/news/1/hockey/</link><pubDate>Mon, 22 Dec 2026 10:00:00 +0000</pubDate></item>
        <item><title>Toronto clinic servers were hacked, patient records exposed</title><description>Investigation underway in Ontario.</description><link>https://globalnews.ca/news/2/clinic/</link><pubDate>Mon, 22 Dec 2026 11:00:00 +0000</pubDate></item>
      </channel></rss>`,
      now,
    );
    assert.equal(gn.length, 1);
    assert.match(gn[0].title, /clinic servers were hacked/);

    // E6 20-entry cap on parseRansomwareLiveRss.
    const items25 = Array.from({ length: 25 }, (_, i) =>
      `<item><title>grp has just published a new victim : Toronto Victim ${i}</title><description>Toronto, Canada</description><link>https://www.ransomware.live/id/${i}</link><pubDate>Mon, 22 Dec 2026 10:00:00 GMT</pubDate></item>`,
    ).join("");
    const rliveRss = parseRansomwareLiveRss(`<?xml version="1.0"?><rss><channel>${items25}</channel></rss>`, now);
    assert.equal(rliveRss.length, 20);

    // Unenriched RansomLook leaks use deterministic monthly-quantized sentinel inside 365d retention window.
    const rlook = parseRansomLookLeaksList(JSON.stringify([{ id: 7777, name: "example.ca" }]), now);
    assert.equal(rlook.length, 1);
    const expectedSentinel = unenrichedRansomLookReportedMs(now);
    assert.equal(expectedSentinel, Date.UTC(2026, 5, 1));
    assert.equal(rlook[0].row.reported_at_ms, expectedSentinel);
    assert.ok(rlook[0].row.reported_at_ms > now - 365 * 86_400_000);
    assert.ok(rlook[0].row.reported_at_ms <= now - 180 * 86_400_000);
    assert.equal(
      unenrichedRansomLookReportedMs(Date.parse("2026-12-01T00:00:00.000Z")),
      unenrichedRansomLookReportedMs(Date.parse("2026-12-31T23:59:59.999Z")),
    );
  });

  it("Wave 2: falls back from RIPEstat routing-status to announced-prefixes within <=4 fetches (Live P2-2)", async () => {
    const parsedAp = parseRipestatAnnouncedPrefixesJson(
      JSON.stringify({
        data: {
          prefixes: [
            { prefix: "198.51.100.0/24" },
            { prefix: "198.51.100.0/24" }, // duplicate ignored
            { prefix: "203.0.113.0/25" },
            { prefix: "2001:db8::/32" },
          ],
        },
      }),
    );
    assert.deepEqual(parsedAp, { v4_prefixes_ris: 2, v6_prefixes_ris: 1, v4_ips: 384 });

    const now = Date.parse("2026-12-22T12:22:00.000Z");
    const freshSync = new Map<string, FeedSyncStateRow>(
      ["net_doh_ca", "net_ioda_ca", "net_atlas_ca", "net_ripestat_ca", "net_peeringdb_ixps"].map((k) => [
        k,
        { feed_key: k, etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: now, last_status: 200 },
      ]),
    );
    // All ASNs already fresh except AS852 (TELUS, missing v4_prefixes_ris) and AS577/AS812.
    const existingIsps = new Map<number, NetworkIspStateRow>(
      CANADIAN_NETWORKS.map((n) => [
        n.asn,
        {
          asn: n.asn,
          slug: n.slug,
          name: n.name,
          tier: n.tier,
          region: n.region,
          announced: 1,
          holder: n.name,
          v4_prefixes_ris: n.asn === 852 ? null : 100,
          v6_prefixes_ris: n.asn === 852 ? null : 10,
          v4_ips: n.asn === 852 ? null : 10000,
          v6_48s: null,
          ris_peers_v4_seeing: 100,
          ris_peers_v4_total: 100,
          ris_peers_v6_seeing: 80,
          ris_peers_v6_total: 80,
          observed_neighbours: 10,
          ioda_bgp_latest: 100,
          ioda_bgp_baseline: 100,
          ioda_ping_latest: 500,
          atlas_probes_connected: 10,
          atlas_probes_disconnected: 0,
          atlas_anchors: 1,
          last_ripestat_at_ms: n.asn === 852 || n.asn === 577 || n.asn === 812 ? 0 : now,
          last_ioda_at_ms: now,
          last_atlas_at_ms: now,
          status: "operational",
          status_detail: "ok",
          updated_at_ms: now,
        },
      ]),
    );

    const calledUrls: string[] = [];
    const res = await fetchDueCanadianNetworkHealth(freshSync, existingIsps, now, async (url) => {
      calledUrls.push(url);
      if (url.includes("/routing-status/")) {
        throw new DOMException("Timed out", "TimeoutError");
      }
      if (url.includes("/announced-prefixes/")) {
        return new Response(
          JSON.stringify({
            data: {
              prefixes: [
                { prefix: "142.35.0.0/16" },
                { prefix: "207.194.224.0/22" },
                { prefix: "2001:568::/32" },
              ],
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(
        JSON.stringify({ data: { announced: true, holder: "TELUS Communications Inc." } }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    });

    assert.ok(res.fetchCount <= MAX_NETWORK_FETCHES_PER_TICK);
    assert.ok(calledUrls.some((u) => u.includes("/announced-prefixes/data.json?resource=AS852")));
    const telusRow = res.ispUpdates.find((r) => r.asn === 852)!;
    assert.equal(telusRow.v4_prefixes_ris, 2);
    assert.equal(telusRow.v6_prefixes_ris, 1);
    assert.equal(telusRow.v4_ips, 66560);
  });

  it("Wave 2: Radar ends stale/finished hijacks, parses route leaks, reports error status, and reconciles vanished events (Live P2-3)", async () => {
    const now = Date.parse("2026-12-22T18:00:00.000Z");
    const radarOk = await fetchRadarCaSummary("test-token", now, async (url) => {
      if (url.includes("/annotations/outages")) {
        return new Response(JSON.stringify({ success: true, result: { annotations: [] } }), { status: 200 });
      }
      if (url.includes("/dns/summary/dnssec")) {
        return new Response(JSON.stringify({ success: true, result: { summary_0: { SECURE: "42.5" } } }), { status: 200 });
      }
      if (url.includes("/dns/summary/response_code")) {
        return new Response(JSON.stringify({ success: true, result: { summary_0: { NOERROR: "91.2", NXDOMAIN: "6.4" } } }), { status: 200 });
      }
      if (url.includes("/bgp/hijacks/events")) {
        return new Response(
          JSON.stringify({
            success: true,
            result: {
              result_info: { total_count: 3 },
              events: [
                {
                  id: "h-stale",
                  hijacker_asn: 64512,
                  confidence_score: 7,
                  min_hijack_ts: "2026-12-20T10:00:00Z",
                  max_hijack_ts: "2026-12-20T10:15:00Z",
                  is_stale: true,
                },
                {
                  id: "h-aged",
                  hijacker_asn: 64513,
                  confidence_score: 6,
                  min_hijack_ts: "2026-12-21T08:00:00Z",
                  max_hijack_ts: "2026-12-21T08:30:00Z",
                  is_stale: false,
                },
                {
                  id: "h-active",
                  hijacker_asn: 64514,
                  confidence_score: 8,
                  min_hijack_ts: "2026-12-22T17:30:00Z",
                  max_hijack_ts: "2026-12-22T17:55:00Z",
                  is_stale: false,
                },
              ],
            },
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          success: true,
          result: {
            result_info: { total_count: 1 },
            events: [
              {
                id: "lk-1",
                leak_asn: 64515,
                detected_ts: "2026-12-22T16:00:00Z",
                max_ts: "2026-12-22T16:10:00Z",
                finished: true,
              },
            ],
          },
        }),
        { status: 200 },
      );
    });

    assert.equal(radarOk.summary.status, "active");
    assert.deepEqual(radarOk.succeededDatasources, ["radar_outage", "radar_bgp_hijack", "radar_bgp_leak"]);
    const staleHijack = radarOk.events.find((e) => e.entity_code === "64512")!;
    const agedHijack = radarOk.events.find((e) => e.entity_code === "64513")!;
    const activeHijack = radarOk.events.find((e) => e.entity_code === "64514")!;
    const finishedLeak = radarOk.events.find((e) => e.datasource === "radar_bgp_leak")!;
    assert.equal(staleHijack.ended_at_ms, Date.parse("2026-12-20T10:15:00Z"));
    assert.equal(agedHijack.ended_at_ms, Date.parse("2026-12-21T08:30:00Z"));
    assert.equal(activeHijack.ended_at_ms, null);
    assert.equal(finishedLeak.ended_at_ms, Date.parse("2026-12-22T16:10:00Z"));

    // All 5 endpoints failing returns status="error" and empty succeededDatasources.
    const radarErr = await fetchRadarCaSummary("test-token", now, async () => new Response("err", { status: 503 }));
    assert.equal(radarErr.summary.status, "error");
    assert.deepEqual(radarErr.succeededDatasources, []);

    // reconcileVanishedRadarEvents builds scoped UPDATE statements for succeeded datasources.
    const executedSql: Array<{ sql: string; params: unknown[] }> = [];
    const fakeDb = {
      prepare(sql: string) {
        let bound: unknown[] = [];
        const stmt = {
          bind(...vals: unknown[]) {
            bound = vals;
            return stmt;
          },
          async first() { return null; },
          async all() { return { results: [], success: true, meta: { rows_read: 0, rows_written: 0 } }; },
          async run() {
            executedSql.push({ sql: sql.replace(/\s+/g, " ").trim(), params: bound });
            return { results: [], success: true, meta: { rows_read: 1, rows_written: 1, changes: 1 } };
          },
        };
        return stmt;
      },
      async batch(stmts: Array<{ run: () => Promise<unknown> }>) {
        return Promise.all(stmts.map((s) => s.run()));
      },
    };
    await reconcileVanishedRadarEvents(
      fakeDb as never,
      ["radar_outage", "radar_bgp_hijack"],
      new Map([["radar_bgp_hijack", [activeHijack.event_id]]]),
      now,
    );
    assert.equal(executedSql.length, 2);
    assert.match(executedSql[0].sql, /source = 'radar' AND datasource = \?2 AND ended_at_ms IS NULL$/);
    assert.match(executedSql[1].sql, /event_id NOT IN \(\?3\)/);
  });

  it("Wave 3: covers validateRegistry branches, RIPEstat timelines/starttime, network-health & Radar error paths", async () => {
    const now = Date.parse("2026-12-22T18:00:00.000Z");

    // 1. src/network-registry.ts validateRegistry exhaustive error branches
    const cloneCfg = () => structuredClone(CANADIAN_NETWORKS_CONFIG) as unknown as Record<string, unknown>;
    assert.throws(() => validateRegistry(null), /must be an object/);
    assert.throws(() => validateRegistry({ ...cloneCfg(), schema_version: 2 }), /schema_version=1/);
    assert.throws(() => validateRegistry({ ...cloneCfg(), networks: [] }), />= 15/);
    assert.throws(() => {
      const c = cloneCfg();
      (c.networks as unknown[])[0] = null;
      validateRegistry(c);
    }, /Invalid network entry/);
    assert.throws(() => {
      const c = cloneCfg();
      ((c.networks as Record<string, unknown>[])[0]).asn = -1;
      validateRegistry(c);
    }, /Invalid ASN/);
    assert.throws(() => {
      const c = cloneCfg();
      const nets = c.networks as Record<string, unknown>[];
      nets[1].asn = nets[0].asn;
      validateRegistry(c);
    }, /Duplicate ASN/);
    assert.throws(() => {
      const c = cloneCfg();
      const nets = c.networks as Record<string, unknown>[];
      nets[1].slug = nets[0].slug;
      validateRegistry(c);
    }, /Invalid or duplicate slug/);
    assert.throws(() => {
      const c = cloneCfg();
      ((c.networks as Record<string, unknown>[])[0]).tier = "bad_tier";
      validateRegistry(c);
    }, /Invalid tier/);
    assert.throws(() => {
      const c = cloneCfg();
      ((c.networks as Record<string, unknown>[])[0]).provinces = [];
      validateRegistry(c);
    }, /non-empty provinces/);
    assert.throws(() => {
      const c = cloneCfg();
      ((c.networks as Record<string, unknown>[])[0]).provinces = ["XX"];
      validateRegistry(c);
    }, /Invalid or duplicate province/);
    assert.throws(() => {
      const c = cloneCfg();
      ((c.networks as Record<string, unknown>[])[0]).provinces = ["ON", "ON"];
      validateRegistry(c);
    }, /Invalid or duplicate province/);
    assert.throws(() => validateRegistry({ ...cloneCfg(), dns_resolvers: [] }), /must define dns_resolvers/);
    assert.throws(() => {
      const c = cloneCfg();
      const r0 = (c.dns_resolvers as Record<string, unknown>[])[0];
      c.dns_resolvers = [r0, { ...r0, key: "k2" }, { ...r0, key: "k3" }, { ...r0, key: "k4" }, { ...r0, key: "k5" }];
      validateRegistry(c);
    }, /<= 4 dns_resolvers/);
    assert.throws(() => {
      const c = cloneCfg();
      (c.dns_resolvers as unknown[])[0] = null;
      validateRegistry(c);
    }, /Invalid dns_resolvers entry/);
    assert.throws(() => {
      const c = cloneCfg();
      const rs = c.dns_resolvers as Record<string, unknown>[];
      rs[1].key = rs[0].key;
      validateRegistry(c);
    }, /Invalid or duplicate resolver key/);
    assert.throws(() => {
      const c = cloneCfg();
      ((c.dns_resolvers as Record<string, unknown>[])[0]).protocol = "tcp";
      validateRegistry(c);
    }, /Invalid resolver protocol/);
    assert.throws(() => {
      const c = cloneCfg();
      ((c.dns_resolvers as Record<string, unknown>[])[0]).allowed_hosts = [];
      validateRegistry(c);
    }, /non-empty allowed_hosts/);
    assert.throws(() => {
      const c = cloneCfg();
      ((c.dns_resolvers as Record<string, unknown>[])[0]).allowed_hosts = [""];
      validateRegistry(c);
    }, /invalid allowed_hosts entry/);
    assert.throws(() => {
      const c = cloneCfg();
      ((c.dns_resolvers as Record<string, unknown>[])[0]).endpoint_url = "https://evil.example/dns";
      validateRegistry(c);
    }, /rejected by HTTPS allowlist/);

    // 2. RIPEstat announced-prefixes timelines filtering (excludes withdrawn prefixes before query_endtime) & malformed payloads
    const apWithdrawn = parseRipestatAnnouncedPrefixesJson(
      JSON.stringify({
        data: {
          query_endtime: "2026-12-29T00:00:00",
          prefixes: [
            null,
            { prefix: 123 },
            { prefix: "" },
            { prefix: "198.51.100.0/24", timelines: [{ starttime: "2026-12-15T00:00:00", endtime: "2026-12-29T00:00:00" }] },
            { prefix: "203.0.113.0/24", timelines: [{ starttime: "2026-12-15T00:00:00", endtime: "2026-12-21T00:00:00" }] },
            { prefix: "2001:db8::/32", timelines: [{ starttime: "2026-12-15T00:00:00", endtime: "2026-12-29T00:00:00" }] },
            { prefix: "198.51.100.0/99" },
          ],
        },
      }),
    );
    assert.deepEqual(apWithdrawn, { v4_prefixes_ris: 1, v6_prefixes_ris: 1, v4_ips: 256 });
    assert.deepEqual(parseRipestatAnnouncedPrefixesJson(JSON.stringify({ data: {} })), {
      v4_prefixes_ris: null,
      v6_prefixes_ris: null,
      v4_ips: null,
    });
    assert.deepEqual(parseRipestatAsOverviewJson(JSON.stringify({})), { announced: null, holder: null });

    // 3. DoH JSON & wire error/slow/truncated/RCODE branches
    const jsonResolver = DNS_RESOLVER_PROBES.find((r) => r.protocol === "doh_json")!;
    const wireResolver = DNS_RESOLVER_PROBES.find((r) => r.protocol === "doh_wire")!;
    assert.equal(parseDohJsonResponse(jsonResolver, "{bad", 200, 50, now).status, "degraded");
    assert.equal(parseDohJsonResponse(jsonResolver, JSON.stringify({ Status: 2, Answer: [] }), 200, 50, now).status, "major_outage");
    assert.equal(parseDohJsonResponse(jsonResolver, JSON.stringify({ Status: 0, AD: true, Answer: [{ data: "1.1.1.1" }] }), 200, 1800, now).status, "degraded");
    assert.equal(parseDohWireResponse(wireResolver, new Uint8Array([1, 2, 3]), 200, 50, now).status, "degraded");
    const queryWire = new Uint8Array(12); // QR=0
    assert.equal(parseDnsWireHeader(queryWire), null);
    const tcWire = new Uint8Array(12);
    tcWire[2] = 0x82; // QR=1, TC=1
    tcWire[7] = 1;
    assert.equal(parseDohWireResponse(wireResolver, tcWire, 200, 50, now).status, "degraded");
    const rcode2Wire = new Uint8Array(12);
    rcode2Wire[2] = 0x80;
    rcode2Wire[3] = 0x02; // SERVFAIL
    assert.equal(parseDohWireResponse(wireResolver, rcode2Wire, 200, 50, now).status, "major_outage");
    const slowWire = new Uint8Array(12);
    slowWire[2] = 0x80;
    slowWire[3] = 0x20; // AD=1
    slowWire[7] = 1;
    assert.equal(parseDohWireResponse(wireResolver, slowWire, 200, 1800, now).status, "degraded");

    // 4. IODA signals/events & RIPE Atlas/Country/PeeringDB edge branches
    const sigMap = parseIodaSignalsJson(
      JSON.stringify({
        data: [
          null,
          { entityCode: "bad", values: [1] },
          { entityCode: "812", values: [] },
          { entityCode: "577", values: [42] },
        ],
      }),
    );
    assert.deepEqual(sigMap.get(812), { latest: null, baseline: null });
    assert.deepEqual(sigMap.get(577), { latest: 42, baseline: 42 });

    const evs = parseIodaEventsJson(
      JSON.stringify({
        data: [
          null,
          { location: "invalid", start: 100 },
          { location: "country/CA", start: 0 },
          { location: "country/CA", start: Math.floor(now / 1000) - 600, duration: 1200, status: 0, score: 150_000 },
          { location: "asn/812", start: Math.floor(now / 1000) - 7200, duration: 300, status: 0, score: 15_000 },
          { location: "asn/577", start: Math.floor(now / 1000) - 7200, duration: 300, status: 0, score: 2_000 },
          { location: "asn/852", start: Math.floor(now / 1000) - 7200, duration: 300, status: 0, score: 200 },
          { location: "asn/6327", start: Math.floor(now / 1000) - 7200, duration: 300, status: 0, score: null },
        ],
      }),
      now,
    );
    assert.deepEqual(
      evs.map((e) => e.severity),
      ["critical", "high", "medium", "low", "medium"],
    );
    assert.equal(evs[0].ended_at_ms, null); // future rawEndMs stays ongoing

    const atlasEdge = parseRipeAtlasProbesJson(
      JSON.stringify({
        count: 2,
        next: "https://evil.example/page2",
        results: [null, { asn_v4: null, asn_v6: 577, is_anchor: true }],
      }),
    );
    assert.equal(atlasEdge.nextUrl, null);
    assert.equal(atlasEdge.byAsn.get(577)?.anchors, 1);

    assert.equal(parseRipestatCountryStatsJson(JSON.stringify({ data: { stats: [] } })), null);
    const statsNoTl = parseRipestatCountryStatsJson(
      JSON.stringify({ data: { stats: [{ stats_date: "2026-12-22T00:00:00", asns_ris: 100 }] } }),
    );
    assert.equal(statsNoTl?.history[0].date, "2026-12-22");

    const ixpsEdge = parsePeeringDbIxpsJson(
      JSON.stringify({
        data: [
          null,
          { id: 0, name: "Bad" },
          { id: 1, name: "AlphaIX", city: "Toronto", net_count: 10, website: "http://insecure.example" },
          { id: 2, name: "BetaIX", city: "Montreal", net_count: 10, website: "https://betaix.ca/" },
        ],
      }),
    );
    assert.equal(ixpsEdge.length, 2);
    assert.equal(ixpsEdge[0].website, null);
    assert.equal(ixpsEdge[1].website, "https://betaix.ca/");

    // 5. fetchDueCanadianNetworkHealth error branches (DoH wrong CT + network err; RIPEstat country & PeeringDB err; announced-prefixes starttime param)
    const dohErrRes = await fetchDueCanadianNetworkHealth(new Map(), new Map(), now, async (url) => {
      if (url.includes("canadianshield")) {
        return new Response("not-dns", { status: 200, headers: { "content-type": "text/plain" } });
      }
      if (url.includes("quad9")) {
        throw new Error("socket reset");
      }
      return new Response(JSON.stringify({ Status: 0, AD: true, Answer: [{ data: "1.1.1.1" }] }), {
        status: 200,
        headers: { "content-type": "application/dns-json" },
      });
    });
    assert.equal(dohErrRes.failedSources.includes("net_doh_ca"), true);
    assert.equal(dohErrRes.dnsUpdates.some((d) => d.status === "degraded"), true);
    assert.equal(dohErrRes.dnsUpdates.some((d) => d.status === "unknown"), true);

    const freshNonCountry = new Map<string, FeedSyncStateRow>(
      ["net_doh_ca", "net_ioda_ca", "net_atlas_ca"].map((k) => [
        k,
        { feed_key: k, etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: now, last_status: 200 },
      ]),
    );
    const rsCountryFail = await fetchDueCanadianNetworkHealth(freshNonCountry, new Map(), now, async () => new Response("err", { status: 503 }));
    assert.equal(rsCountryFail.failedSources.includes("net_ripestat_ca"), true);

    freshNonCountry.set("net_ripestat_ca", { feed_key: "net_ripestat_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: now, last_status: 200 });
    const pdbFail = await fetchDueCanadianNetworkHealth(freshNonCountry, new Map(), now, async () => new Response("err", { status: 502 }));
    assert.equal(pdbFail.failedSources.includes("net_peeringdb_ixps"), true);

    // 6. Radar-CA error, oversized, success=false, mid-stream error, partial 3/5, and nationwide outage branches
    const oversizeRadar = await fetchRadarCaSummary("tok", now, async (url) => {
      if (url.includes("/annotations/outages")) {
        return new Response("x".repeat(10), { status: 200, headers: { "content-length": "999999" } });
      }
      if (url.includes("/dns/summary/dnssec")) {
        const bigStream = new ReadableStream<Uint8Array>({
          start(c) {
            c.enqueue(new Uint8Array(140_000));
            c.close();
          },
        });
        return new Response(bigStream, { status: 200 });
      }
      if (url.includes("/dns/summary/response_code")) {
        return new Response(JSON.stringify({ success: false }), { status: 200 });
      }
      if (url.includes("/bgp/hijacks/events")) {
        return new Response(
          JSON.stringify({
            success: true,
            result: {
              events: [{ id: 1, hijacker_asn: 0, confidence_score: 4, min_hijack_ts: "2026-12-22T17:00:00Z" }],
            },
          }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          success: true,
          result: {
            events: [{ id: 2, leak_asn: 0, detected_ts: "2026-12-22T17:00:00Z", is_stale: true }],
          },
        }),
        { status: 200 },
      );
    });
    assert.equal(oversizeRadar.summary.status, "active");
    assert.match(oversizeRadar.summary.note, /Partial.*2\/5/);
    assert.equal(oversizeRadar.events.find((e) => e.datasource === "radar_bgp_hijack")?.entity_type, "country");
    assert.equal(oversizeRadar.events.find((e) => e.datasource === "radar_bgp_leak")?.entity_type, "country");

    const parsedNationwide = parseRadarOutageEvents(
      {
        annotations: [
          null,
          { id: "bad", startDate: "not-a-date" },
          {
            id: "nw-1",
            startDate: "2026-12-22T10:00:00Z",
            endDate: "2026-12-22T12:00:00Z",
            asns: [],
            outage: { outageType: "NATIONWIDE", outageCause: "FIBER_CUT" },
          },
        ],
      },
      now,
    );
    assert.equal(parsedNationwide.length, 1);
    assert.equal(parsedNationwide[0].severity, "critical");
    assert.equal(parsedNationwide[0].entity_type, "country");
  });
});

function buildTestDnsWireResponse(
  answers: Array<{ nameBytes: number[]; rrType: number; rdata: number[] }>,
  options?: { qname?: number[]; flagsHi?: number; flagsLo?: number; qdCount?: number; anCount?: number },
): Uint8Array<ArrayBuffer> {
  const qname = options?.qname ?? [2, 0x63, 0x61, 0]; // "ca."
  const qdCount = options?.qdCount ?? 1;
  const anCount = options?.anCount ?? answers.length;
  const out: number[] = [
    0x12, 0x34,
    options?.flagsHi ?? 0x81,
    options?.flagsLo ?? 0xa0,
    (qdCount >> 8) & 0xff, qdCount & 0xff,
    (anCount >> 8) & 0xff, anCount & 0xff,
    0, 0,
    0, 0,
    ...qname,
    0x00, 0x30, // QTYPE = DNSKEY (48)
    0x00, 0x01, // QCLASS = IN
  ];
  for (const ans of answers) {
    out.push(
      ...ans.nameBytes,
      (ans.rrType >> 8) & 0xff, ans.rrType & 0xff,
      0x00, 0x01, // CLASS = IN
      0x00, 0x00, 0x01, 0x2c, // TTL = 300
      (ans.rdata.length >> 8) & 0xff, ans.rdata.length & 0xff,
      ...ans.rdata,
    );
  }
  return new Uint8Array(out);
}

describe("DNSSEC algorithm extraction & Dec 2026 PQC/P-384 posture classification (P6b)", () => {
  it("classifies individual and combined DNSSEC algorithms per Dec 30, 2026 USG/NIST guidance", () => {
    assert.equal(classifyDnssecAlgorithm(13), "pre_2028_deprecated");
    assert.equal(classifyDnssecAlgorithm(15), "pre_2028_deprecated");
    assert.equal(classifyDnssecAlgorithm(5), "pre_2028_deprecated");
    assert.equal(classifyDnssecAlgorithm(8), "transitional");
    assert.equal(classifyDnssecAlgorithm(10), "transitional");
    assert.equal(classifyDnssecAlgorithm(14), "cnsa_interim_compliant");
    assert.equal(classifyDnssecAlgorithm(16), "cnsa_interim_compliant");
    assert.equal(classifyDnssecAlgorithm(254), "unknown");

    assert.equal(classifyDnssecPosture([]), "unknown");
    assert.equal(classifyDnssecPosture([13]), "pre_2028_deprecated");
    assert.equal(classifyDnssecPosture([15]), "pre_2028_deprecated");
    assert.equal(classifyDnssecPosture([13, 14]), "pre_2028_deprecated");
    assert.equal(classifyDnssecPosture([8, 14]), "transitional");
    assert.equal(classifyDnssecPosture([14]), "cnsa_interim_compliant");
    assert.equal(classifyDnssecPosture([14, 16]), "cnsa_interim_compliant");
  });

  it("extracts DNSKEY (type 48 token [2]) and RRSIG (type 46 token [1]) from DoH JSON", () => {
    const posture = parseDohJsonDnssecAlgorithms(
      JSON.stringify({
        Status: 0,
        AD: true,
        Answer: [
          { name: "ca.", type: 48, data: "257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==" },
          { name: "ca.", type: 48, data: "256 3 14 oJMRESz5E4gYzS/q6XDrvU1qMPYIjCWzJaOau8XNEZeqCYKD5ar0IRd8KqXXFJkqmVfRvMGPmM1x8fGAa2XhSA==" },
          { name: "ca.", type: 46, data: "DNSKEY 13 1 86400 20261231000000 20261215000000 12345 ca. sig==" },
          { name: "ca.", type: 46, data: "DNSKEY 15 1 86400 20261231000000 20261215000000 12346 ca. sig==" },
          { name: "ca.", type: 48, data: "bad" },
          { name: "ca.", type: 46, data: "DNSKEY notanumber" },
        ],
      }),
    );
    assert.equal(posture.posture, "pre_2028_deprecated");
    assert.deepEqual(posture.algorithms, [
      { algorithm: 13, mnemonic: "ECDSAP256SHA256", posture: "pre_2028_deprecated", rr_types: ["DNSKEY", "RRSIG"] },
      { algorithm: 14, mnemonic: "ECDSAP384SHA384", posture: "cnsa_interim_compliant", rr_types: ["DNSKEY"] },
      { algorithm: 15, mnemonic: "ED25519", posture: "pre_2028_deprecated", rr_types: ["RRSIG"] },
    ]);

    const p384Only = parseDohJsonDnssecAlgorithms(
      JSON.stringify({
        Status: 0,
        AD: true,
        Answer: [
          { name: "ca.", type: 48, data: "257 3 14 base64key==" },
          { name: "ca.", type: 46, data: "DNSKEY 14 1 3600 20261231000000 20261215000000 9999 ca. sig==" },
          { name: "ca.", type: 48, data: "256 3 16 ed448key==" },
        ],
      }),
    );
    assert.equal(p384Only.posture, "cnsa_interim_compliant");
    assert.equal(p384Only.algorithms.length, 2);
    assert.deepEqual(parseDohJsonDnssecAlgorithms("{malformed"), { algorithms: [], posture: "unknown" });
  });

  it("extracts DNSKEY (RDATA[3]) and RRSIG (RDATA[2]) from DoH wireformat with pointer compression and rejects malformed bounds", () => {
    const dnskeyAlg13Rdata = [0x01, 0x01, 0x03, 13, 0xaa, 0xbb, 0xcc, 0xdd];
    const dnskeyAlg14Rdata = [0x01, 0x00, 0x03, 14, 0x11, 0x22, 0x33, 0x44];
    const rrsigAlg16Rdata = [
      0x00, 0x30, // type covered = DNSKEY
      16, // algorithm = 16 (ED448)
      1, // labels
      0x00, 0x00, 0x0e, 0x10, // orig ttl
      0x69, 0x54, 0x00, 0x00, // sig exp
      0x69, 0x40, 0x00, 0x00, // sig inc
      0x30, 0x39, // key tag
      0x02, 0x63, 0x61, 0x00, // signer name "ca."
      0xde, 0xad, 0xbe, 0xef, // sig
    ];
    // Answer 1 uses RFC 1035 compression pointer 0xC0 0x0C pointing back to QNAME at offset 12.
    const wire = buildTestDnsWireResponse([
      { nameBytes: [0xc0, 0x0c], rrType: 48, rdata: dnskeyAlg13Rdata },
      { nameBytes: [0xc0, 0x0c], rrType: 48, rdata: dnskeyAlg14Rdata },
      { nameBytes: [2, 0x63, 0x61, 0], rrType: 46, rdata: rrsigAlg16Rdata },
    ]);
    const parsedWire = parseDohWireDnssecAlgorithms(wire);
    assert.equal(parsedWire.posture, "pre_2028_deprecated");
    assert.deepEqual(parsedWire.algorithms, [
      { algorithm: 13, mnemonic: "ECDSAP256SHA256", posture: "pre_2028_deprecated", rr_types: ["DNSKEY"] },
      { algorithm: 14, mnemonic: "ECDSAP384SHA384", posture: "cnsa_interim_compliant", rr_types: ["DNSKEY"] },
      { algorithm: 16, mnemonic: "ED448", posture: "cnsa_interim_compliant", rr_types: ["RRSIG"] },
    ]);

    const wireP384 = buildTestDnsWireResponse([
      { nameBytes: [0xc0, 0x0c], rrType: 48, rdata: dnskeyAlg14Rdata },
    ]);
    assert.equal(parseDohWireDnssecAlgorithms(wireP384).posture, "cnsa_interim_compliant");

    // Malformed / boundary checks for skipDnsWireName & wire parser
    assert.equal(skipDnsWireName(new Uint8Array([0xc0]), 0), null); // truncated pointer
    assert.equal(skipDnsWireName(new Uint8Array([0xc0, 0xff]), 0), null); // out-of-bounds pointer
    assert.equal(skipDnsWireName(new Uint8Array([0xc0, 0x00]), 0), null); // self-referential pointer
    assert.equal(skipDnsWireName(new Uint8Array([0x40, 0x00]), 0), null); // reserved label type
    assert.equal(skipDnsWireName(new Uint8Array([10, 0x61, 0x62]), 0), null); // truncated label

    // Short RDLENGTH (< 4 for DNSKEY, < 18 for RRSIG) and overrun RDLENGTH do not throw
    const shortAndOverrun = buildTestDnsWireResponse([
      { nameBytes: [0xc0, 0x0c], rrType: 48, rdata: [0x01, 0x01, 0x03] },
      { nameBytes: [0xc0, 0x0c], rrType: 46, rdata: [0x00, 0x30, 14, 1] },
    ]);
    assert.deepEqual(parseDohWireDnssecAlgorithms(shortAndOverrun), { algorithms: [], posture: "unknown" });

    const truncatedWire = wire.slice(0, wire.length - 3);
    // First 2 RRs are intact before the truncated 3rd RR
    assert.equal(parseDohWireDnssecAlgorithms(truncatedWire).algorithms.length, 2);
  });

  it("persists dns_dnssec_posture in network_meta within <=4 fetches and projects it onto buildNetworkCaJson", async () => {
    const now = Date.parse("2026-12-31T12:00:00.000Z");
    const wire14 = buildTestDnsWireResponse([
      { nameBytes: [0xc0, 0x0c], rrType: 48, rdata: [0x01, 0x01, 0x03, 14, 0x01, 0x02] },
    ]);
    const wire13 = buildTestDnsWireResponse([
      { nameBytes: [0xc0, 0x0c], rrType: 48, rdata: [0x01, 0x01, 0x03, 13, 0x01, 0x02] },
    ]);

    const res = await fetchDueCanadianNetworkHealth(new Map(), new Map(), now, async (url) => {
      const hostname = new URL(url).hostname;
      if (hostname === "cloudflare-dns.com") {
        return new Response(
          JSON.stringify({
            Status: 0,
            AD: true,
            Answer: [{ name: "ca.", type: 48, data: "257 3 13 key==" }],
          }),
          { status: 200, headers: { "content-type": "application/dns-json" } },
        );
      }
      if (hostname === "dns.google") {
        return new Response(
          JSON.stringify({
            Status: 0,
            AD: true,
            Answer: [{ name: "ca.", type: 48, data: "257 3 14 key==" }],
          }),
          { status: 200, headers: { "content-type": "application/dns-json" } },
        );
      }
      if (hostname === "private.canadianshield.cira.ca") {
        return new Response(wire14, {
          status: 200,
          headers: { "content-type": "application/dns-message" },
        });
      }
      return new Response(wire13, {
        status: 200,
        headers: { "content-type": "application/dns-message" },
      });
    });

    assert.equal(res.fetchCount, MAX_NETWORK_FETCHES_PER_TICK);
    const postureMeta = res.metaUpdates.find((m) => m.meta_key === DNS_DNSSEC_POSTURE_META_KEY);
    assert.ok(postureMeta);
    const parsedMeta = parseDnssecPostureMetaSnapshot(postureMeta.payload_json);
    assert.equal(parsedMeta.resolvers.cf_1111?.posture, "pre_2028_deprecated");
    assert.equal(parsedMeta.resolvers.google_8888?.posture, "cnsa_interim_compliant");
    assert.equal(parsedMeta.resolvers.cira_shield?.posture, "cnsa_interim_compliant");
    assert.equal(parsedMeta.resolvers.quad9_9999?.posture, "pre_2028_deprecated");

    const netJson = buildNetworkCaJson({
      isps: [],
      dns: res.dnsUpdates,
      events: [],
      meta: [postureMeta],
      generatedAtMs: now,
    }) as {
      summary: {
        dns_pqc_ready: number;
        dns_cnsa_interim: number;
        dns_transitional: number;
        dns_pre_2028_deprecated: number;
      };
      dns_resolvers: Array<{
        key: string;
        dnssec_posture: string | null;
        dnssec_algorithms: Array<{ algorithm: number; mnemonic: string }> | null;
      }>;
    };

    assert.equal(netJson.summary.dns_pqc_ready, 0);
    assert.equal(netJson.summary.dns_cnsa_interim, 2);
    assert.equal(netJson.summary.dns_transitional, 0);
    assert.equal(netJson.summary.dns_pre_2028_deprecated, 2);
    const ciraOut = netJson.dns_resolvers.find((d) => d.key === "cira_shield");
    assert.equal(ciraOut?.dnssec_posture, "cnsa_interim_compliant");
    assert.equal(ciraOut?.dnssec_algorithms?.[0]?.algorithm, 14);
    assert.equal(ciraOut?.dnssec_algorithms?.[0]?.mnemonic, "ECDSAP384SHA384");

    // Backward-compatible null fields when posture metadata is absent
    const withoutPosture = buildNetworkCaJson({
      isps: [],
      dns: [],
      events: [],
      meta: [],
      generatedAtMs: now,
    }) as {
      dns_resolvers: Array<{ dnssec_posture: unknown; dnssec_algorithms: unknown }>;
    };
    assert.equal(withoutPosture.dns_resolvers[0].dnssec_posture, null);
    assert.equal(withoutPosture.dns_resolvers[0].dnssec_algorithms, null);
  });
});
