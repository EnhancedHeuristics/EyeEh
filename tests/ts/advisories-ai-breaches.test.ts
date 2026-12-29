import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  applyRansomLookLeakDetail,
  fetchDueCanadianBreachFeeds,
  parseCccsRss,
  parseCisaKevJson,
  parseCtvNewsCaRss,
  parseDataBreachesRss,
  parseGlobalNewsCaRss,
  parseHibpCanadianBreaches,
  parseMobileSyrupRss,
  parseOipcAbRss,
  parseOpcCaRss,
  parseRansomLookLeaksList,
  parseRansomfeedCanadaJson,
  parseRansomwareLiveRss,
  parseTheRecordRss,
  parseXposedOrNotCanadianBreaches,
  unenrichedRansomLookReportedMs,
} from "../../src/adapters/breach-feeds.ts";
import { pollPlatformProbe } from "../../src/adapters/platform-probe.ts";
import { pollVendorAdvisory } from "../../src/adapters/vendor-advisories.ts";
import {
  AI_MODEL,
  analyzeBreachWithAi,
  analyzeIncidentWithAi,
  sanitizeAiOutageAnalysis,
} from "../../src/ai-analyzer.ts";
import { buildBreachesJson } from "../../src/artifacts/json.ts";
import { SERVICES_BY_SLUG } from "../../src/catalog.ts";
import { pickBreachAiCandidate } from "../../src/index.ts";
import { QuarantineError } from "../../src/quarantine-fetch.ts";
import { deriveCaImpacted, sha256Hex, stripHtmlAndControl } from "../../src/sanitize.ts";
import type {
  FeedHealthEntry,
  FeedSyncStateRow,
  IncidentRow,
  ServiceConfig,
  ServiceStateRow,
} from "../../src/types.ts";

const NOW_MS = Date.parse("2026-12-20T05:00:00Z");

function mustService(slug: string): ServiceConfig {
  const svc = SERVICES_BY_SLUG.get(slug);
  assert.ok(svc, `Expected service ${slug}`);
  return svc;
}

describe("dual-signal vendor advisories (Schema v4)", () => {
  it("parses Statuspage v2 unresolved advisories tagged source=vendor_advisory", async () => {
    const cf = mustService("cloudflare");
    const res = await pollVendorAdvisory(cf, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            incidents: [
              {
                id: "cf-adv-1",
                name: "<script>x()</script>YYZ routing maintenance",
                impact: "minor",
                status: "investigating",
                shortlink: "javascript:alert(1)",
                created_at: "2026-12-20T04:00:00Z",
                updated_at: "2026-12-20T04:30:00Z",
                components: [{ name: "YYZ - Toronto" }],
                incident_updates: [{ body: "<b>Mitigating</b> latency" }],
              },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
    });
    assert.equal(res.fetched, true);
    assert.equal(res.failed, false);
    assert.equal(res.authoritative, true);
    assert.equal(res.incidents.length, 1);
    assert.equal(res.incidents[0].source, "vendor_advisory");
    assert.equal(res.incidents[0].title, "YYZ routing maintenance");
    assert.equal(res.incidents[0].summary, "Mitigating latency");
    assert.equal(res.incidents[0].vendor_url, cf.official_status_url);
    assert.equal(res.incidents[0].ca_impacted, true);
  });

  it("isolates upstream failures gracefully without throwing", async () => {
    const gh = mustService("github");
    const res = await pollVendorAdvisory(gh, {
      nowMs: NOW_MS,
      fetchImpl: async () => new Response("error", { status: 503 }),
    });
    assert.equal(res.failed, true);
    assert.equal(res.authoritative, false);
    assert.equal(res.incidents.length, 0);
  });

  it("drops RESOLVED, stale, and non-Canadian RSS/Atom advisories while keeping active ca-central-1", async () => {
    const aws = mustService("aws");
    const rssXml = `<?xml version="1.0"?><rss><channel>
      <item><guid>res-1</guid><title>RESOLVED: Storage issue in ca-central-1</title><description>Fixed</description><link>https://status.aws.amazon.com/1</link><pubDate>Sun, 20 Dec 2026 04:00:00 GMT</pubDate></item>
      <item><guid>uae-1</guid><title>Service disruption in me-central-1</title><description>UAE only</description><link>https://status.aws.amazon.com/2</link><pubDate>Sun, 20 Dec 2026 04:00:00 GMT</pubDate></item>
      <item><guid>old-1</guid><title>Service disruption in ca-central-1</title><description>Old</description><link>https://status.aws.amazon.com/3</link><pubDate>Mon, 01 Dec 2026 04:00:00 GMT</pubDate></item>
      <item><guid>ca-1</guid><title>Service disruption: elevated errors in ca-central-1</title><description>Montreal API errors</description><link>https://status.aws.amazon.com/4</link><pubDate>Sun, 20 Dec 2026 04:30:00 GMT</pubDate></item>
    </channel></rss>`;
    const res = await pollVendorAdvisory(aws, {
      nowMs: NOW_MS,
      fetchImpl: async () => new Response(rssXml, { status: 200, headers: { "content-type": "application/rss+xml" } }),
    });
    assert.equal(res.failed, false);
    assert.equal(res.incidents.length, 1);
    assert.match(res.incidents[0].title, /ca-central-1/);
    assert.equal(res.incidents[0].source, "vendor_advisory");
  });

  it("ignores Microsoft 365 healthy placeholder RSS item and parses Shopify Statuspage v2 unresolved incidents", async () => {
    const m365 = mustService("microsoft-365");
    const m365Xml = `<?xml version="1.0"?><rss><channel>
      <item><guid>55b5ed48</guid><title>Microsoft Admin Center</title><description>This site is updated when service issues are affecting Microsoft 365.</description><link>https://status.cloud.microsoft/</link><pubDate>Sun, 20 Dec 2026 04:45:00 GMT</pubDate></item>
    </channel></rss>`;
    const m365Res = await pollVendorAdvisory(m365, {
      nowMs: NOW_MS,
      fetchImpl: async () => new Response(m365Xml, { status: 200, headers: { "content-type": "application/rss+xml" } }),
    });
    assert.equal(m365Res.failed, false);
    assert.equal(m365Res.incidents.length, 0);

    const shopify = mustService("shopify");
    const shopifyJson = JSON.stringify({
      incidents: [
        {
          id: "shp-1",
          name: "POS checkout latency",
          impact: "minor",
          status: "investigating",
          shortlink: "https://www.shopifystatus.com/incidents/shp-1",
          created_at: "2026-12-20T04:00:00Z",
          updated_at: "2026-12-20T04:30:00Z",
          incident_updates: [{ body: "Investigating elevated latency." }],
        },
      ],
    });
    const shopRes = await pollVendorAdvisory(shopify, {
      nowMs: NOW_MS,
      fetchImpl: async () => new Response(shopifyJson, { status: 200, headers: { "content-type": "application/json" } }),
    });
    assert.equal(shopRes.failed, false);
    assert.equal(shopRes.incidents.length, 1);
    assert.equal(shopRes.incidents[0].source, "vendor_advisory");
  });
});

describe("Cloudflare Workers AI outage analyzer (Schema v4)", () => {
  it("strips HTML/XSS and clamps layer enum from Workers AI JSON output", async () => {
    const badOutput = {
      response: JSON.stringify({
        summary: "<script>alert(1)</script>Elevated API latency affecting <b>Toronto</b>.",
        likely_layer: "INVALID_LAYER",
        canadian_smb_impact: "Delayed webhooks & OAuth sign-ins.",
        mitigations: ["Retry with backoff", "<img src=x onerror=alert(1)>Check status page", "3", "4"],
      }),
    };
    const parsed = sanitizeAiOutageAnalysis(badOutput, "abc123", NOW_MS);
    assert.ok(parsed);
    assert.equal(parsed.model, AI_MODEL);
    assert.equal(parsed.likely_layer, "Unknown");
    assert.equal(parsed.summary.includes("<script>"), false);
    assert.equal(parsed.mitigations.length, 3);
    assert.equal(parsed.mitigations[1].includes("onerror"), false);

    const inc: IncidentRow = {
      incident_id: "github:adv:1",
      slug: "github",
      vendor_incident_id: "adv-1",
      title: "Actions delayed",
      summary: "Investigating queues",
      impact: "degraded",
      status: "investigating",
      vendor_url: "https://www.githubstatus.com/",
      regions_json: "[]",
      started_at_ms: NOW_MS,
      updated_at_ms: NOW_MS,
      resolved_at_ms: null,
      source: "vendor_advisory",
      ai_analysis_json: null,
      ai_analyzed_at_ms: null,
    };
    const aiRes = await analyzeIncidentWithAi(
      { run: async () => badOutput },
      mustService("github"),
      inc,
      "hash1",
      NOW_MS,
    );
    assert.ok(aiRes);
    assert.equal(aiRes.source_hash, "hash1");
  });
});

describe("Canadian entity breaches & cyber advisories (Schema v4)", () => {
  it("parses CCCS RSS, OIPC AB breach notices, and HIBP Canadian breaches with CC BY 4.0 attribution", () => {
    const cccsXml = `<?xml version="1.0"?><rss><channel><item>
      <guid>av26-1289</guid>
      <title><![CDATA[SonicWall critical security advisory (AV26-1289)]]></title>
      <description><![CDATA[<p>Patch firmware immediately.</p>]]></description>
      <link>https://www.cyber.gc.ca/en/alerts-advisories/av26-1289</link>
      <pubDate>Sun, 20 Dec 2026 02:00:00 GMT</pubDate>
    </item></channel></rss>`;
    const cccs = parseCccsRss(cccsXml, NOW_MS);
    assert.equal(cccs.length, 1);
    assert.equal(cccs[0].source, "cccs");
    assert.equal(cccs[0].severity, "high");

    const oipcXml = `<?xml version="1.0"?><rss><channel>
      <item><guid>1</guid><title>Statement on cyberattack and data breach</title><description>Investigation active</description><link>https://oipc.ab.ca/cyber-1</link><pubDate>Sun, 20 Dec 2026 01:00:00 GMT</pubDate></item>
      <item><guid>2</guid><title>Annual holiday office hours</title><description>Closed Dec 25</description><link>https://oipc.ab.ca/hours</link><pubDate>Sun, 20 Dec 2026 01:00:00 GMT</pubDate></item>
    </channel></rss>`;
    const oipc = parseOipcAbRss(oipcXml, NOW_MS);
    assert.equal(oipc.length, 1);
    assert.equal(oipc[0].source, "oipc_ab");

    const hibpJson = JSON.stringify([
      {
        Name: "ExampleCa",
        Title: "Example Canada",
        Domain: "example.ca",
        BreachDate: "2026-11-01",
        AddedDate: "2026-12-01T00:00:00Z",
        PwnCount: 250000,
        Description: '<script>x()</script>Impacted <a href="https://example.ca">Canadian</a> users.',
        DataClasses: ["Email addresses", "Passwords"],
        IsFabricated: false,
        IsSpamList: false,
      },
      {
        Name: "ForeignCo",
        Title: "Foreign Co",
        Domain: "foreign.example",
        BreachDate: "2026-11-01",
        AddedDate: "2026-12-02T00:00:00Z",
        PwnCount: 999999,
        Description: "Global retailer incident.",
        DataClasses: ["Emails"],
        IsFabricated: false,
        IsSpamList: false,
      },
    ]);
    const hibp = parseHibpCanadianBreaches(hibpJson, NOW_MS);
    assert.equal(hibp.length, 1);
    assert.equal(hibp[0].source, "hibp");
    assert.equal(hibp[0].severity, "critical");
    assert.equal(hibp[0].summary.includes("<script>"), false);
    assert.equal(hibp[0].attribution, "Have I Been Pwned (CC BY 4.0 — https://haveibeenpwned.com)");
    assert.equal(new URL(hibp[0].reference_url).hostname, "haveibeenpwned.com");

    const doc = buildBreachesJson({ breaches: [...cccs, ...oipc, ...hibp], generatedAtMs: NOW_MS }) as {
      schema_version: number;
      attribution_notice: string;
      counts: {
        total: number;
        canadian_total: number;
        confirmed_breaches: number;
        data_leaks: number;
        ransomware_claims: number;
        news_reports: number;
        cyber_advisories: number;
        exploited_cves: number;
      };
    };
    assert.equal(doc.schema_version, 4);
    const noticeHosts = new Set(
      (doc.attribution_notice.match(/https:\/\/[^\s),]+/g) ?? []).map((raw) => new URL(raw).hostname),
    );
    assert.equal(noticeHosts.has("haveibeenpwned.com"), true);
    assert.ok(doc.attribution_notice.includes("Have I Been Pwned"));
    assert.deepEqual(doc.counts, {
      total: 3,
      canadian_total: 3,
      confirmed_breaches: 1,
      data_leaks: 0,
      ransomware_claims: 0,
      news_reports: 0,
      cyber_advisories: 2,
      exploited_cves: 0,
    });
  });

  it("parses Ransomfeed, XposedOrNot, RansomLook leaks, deduplicates with corroborated_by, and records HTTP error status", async () => {
    const rliveXml = `<?xml version="1.0"?><rss><channel>
      <item><title>wallstreet has just published a new victim : Théâtre français de Toronto</title><description>[AI generated] Toronto, Ontario, Canada theatre.</description><link>https://www.ransomware.live/id/1</link><pubDate>Fri, 18 Dec 2026 11:05:28 GMT</pubDate></item>
      <item><title>LockTest has just published a new victim : NonTarget GmbH</title><description>Berlin Germany manufacturing firm.</description><link>https://www.ransomware.live/id/2</link><pubDate>Sun, 20 Dec 2026 02:00:00 GMT</pubDate></item>
    </channel></rss>`;
    const rlive = parseRansomwareLiveRss(rliveXml, NOW_MS);
    assert.equal(rlive.length, 1);
    assert.equal(rlive[0].verification, "ransomware_claim");
    assert.equal(rlive[0].is_canadian, 1);
    assert.equal(rlive[0].summary.startsWith("[AI generated]"), false);

    const rfeedJson = JSON.stringify([
      {
        id: 40910,
        date: "2026-12-18 22:18:32",
        victim: "Théâtre français de Toronto",
        gang: "wallstreet",
        country: "Canada",
        website: "https://www.theatrefrancais.com/fr",
        description: "Victim posted on leak site.",
        city: "Toronto",
        region: "Ontario",
        work_sector: "Culture",
        fortibleed_leak: true,
      },
      {
        id: 40911,
        date: "2026-12-16 19:15:26",
        victim: "Company #403",
        gang: "n0n",
        country: "Canada",
      },
    ]);
    const rfeed = parseRansomfeedCanadaJson(rfeedJson, NOW_MS);
    assert.equal(rfeed.length, 1);
    assert.equal(rfeed[0].verification, "ransomware_claim");
    assert.equal(rfeed[0].domain, "theatrefrancais.com");
    assert.equal(rfeed[0].is_canadian, 1);
    assert.equal(
      rfeed[0].reference_url,
      "https://www.ransomfeed.it/index.php?page=post_details&id_post=40910",
    );
    assert.deepEqual(JSON.parse(rfeed[0].data_classes_json), ["FortiBleed Leak"]);

    const xonJson = JSON.stringify({
      exposedBreaches: [
        {
          breachID: "GolfCanada",
          domain: "golfcanada.ca",
          breachedDate: "2026-05-01",
          addedDate: "2026-08-22",
          exposedRecords: 572068,
          exposedData: "Email addresses; Names; Passwords",
          industry: "Sports",
          exposureDescription: "Canadian golf association breach.",
        },
        {
          breachID: "ForeignCorp",
          domain: "foreign.example",
          breachedDate: "2026-05-01",
          exposureDescription: "Global unrelated incident.",
        },
      ],
    });
    const xon = parseXposedOrNotCanadianBreaches(xonJson, NOW_MS);
    assert.equal(xon.length, 1);
    assert.equal(xon[0].source, "xposedornot");
    assert.equal(xon[0].pwn_count, 572068);
    assert.equal(xon[0].reference_url, "https://xposedornot.com/xposed");

    const rlookListJson = JSON.stringify([
      { id: 3141, name: "verified.cash" },
      { id: 4559, name: "canadagoose.com" },
      { id: 4350, name: "realtor.ca" },
    ]);
    const rlookCandidates = parseRansomLookLeaksList(rlookListJson, NOW_MS);
    assert.equal(rlookCandidates.length, 2);
    assert.equal(rlookCandidates.some((c) => c.row.entity_name === "verified.cash"), false);
    const enriched = applyRansomLookLeakDetail(
      rlookCandidates[0].row,
      JSON.stringify({
        size: "329.74 M",
        records: "712,549",
        columns: ["email_address", "fullname"],
        indexed: "2026-03-23",
        meta: "Indexed leak archive.",
      }),
      NOW_MS,
    );
    assert.equal(enriched.pwn_count, 712549);
    assert.equal(enriched.breach_date, "2026-03-23");
    assert.equal(enriched.verification, "data_leak");

    // Cross-source deduplication + Bell 2014 vs 2017 preservation.
    const hibpDup = parseHibpCanadianBreaches(
      JSON.stringify([
        {
          Name: "GolfCanada",
          Title: "Golf Canada",
          Domain: "golfcanada.ca",
          BreachDate: "2026-05-14",
          AddedDate: "2026-08-22T00:00:00Z",
          PwnCount: 568972,
          Description: "Golf Canada breach.",
          DataClasses: ["Email addresses"],
        },
        {
          Name: "Bell2017",
          Title: "Bell (2017)",
          Domain: "bell.ca",
          BreachDate: "2017-05-15",
          AddedDate: "2017-05-16T00:00:00Z",
          PwnCount: 2231256,
          Description: "Bell Canada 2017.",
          DataClasses: ["Email addresses"],
        },
        {
          Name: "Bell",
          Title: "Bell (2014)",
          Domain: "bell.ca",
          BreachDate: "2014-02-01",
          AddedDate: "2014-02-01T00:00:00Z",
          PwnCount: 20902,
          Description: "Bell Canada 2014.",
          DataClasses: ["Email addresses"],
        },
      ]),
      NOW_MS,
    );
    const dedupDoc = buildBreachesJson({
      breaches: [...rfeed, ...rlive, ...hibpDup, ...xon, enriched],
      generatedAtMs: NOW_MS,
    }) as {
      counts: Record<string, number>;
      breaches: Array<{ source: string; entity_name: string; corroborated_by: string[] }>;
    };
    assert.equal(dedupDoc.counts.ransomware_claims, 1);
    assert.equal(dedupDoc.counts.confirmed_breaches, 3); // Golf Canada merged + Bell 2017 + Bell 2014
    assert.equal(dedupDoc.counts.data_leaks, 1); // Canada Goose
    const mergedGolf = dedupDoc.breaches.find((b) => b.entity_name === "Golf Canada");
    assert.ok(mergedGolf);
    assert.equal(mergedGolf.source, "hibp");
    assert.deepEqual(mergedGolf.corroborated_by, ["xposedornot"]);
    const mergedTheatre = dedupDoc.breaches.find((b) => b.entity_name === "Théâtre français de Toronto");
    assert.ok(mergedTheatre);
    assert.equal(mergedTheatre.source, "ransomfeed");
    assert.deepEqual(mergedTheatre.corroborated_by, ["ransomware_live"]);

    const dbXml = `<?xml version="1.0"?><rss><channel>
      <item><title>About 350,000 Albertans may be affected by cyberattack</title><description>Province says investigation ongoing.</description><link>https://databreaches.net/2026/12/19/ab/</link><pubDate>Sat, 19 Dec 2026 20:38:37 +0000</pubDate></item>
    </channel></rss>`;
    const dbs = parseDataBreachesRss(dbXml, NOW_MS);
    assert.equal(dbs.length, 1);
    assert.equal(dbs[0].is_canadian, 1);
    assert.equal(dbs[0].verification, "news_report");

    const trXml = `<?xml version="1.0"?><rss><channel>
      <item><title>Canadian firm reports cyberattack and data theft</title><description>Investigation active.</description><link>https://therecord.media/1</link><pubDate>Sun, 20 Dec 2026 03:00:00 GMT</pubDate></item>
    </channel></rss>`;
    const tr = parseTheRecordRss(trXml, NOW_MS);
    assert.equal(tr.length, 1);
    assert.equal(tr[0].is_canadian, 1);
    assert.equal(tr[0].verification, "news_report");

    const kevJson = JSON.stringify({
      vulnerabilities: [
        {
          cveID: "CVE-2026-152070",
          vendorProject: "Acronis",
          product: "Cyber Protect",
          vulnerabilityName: "Auth Bypass",
          dateAdded: "2026-12-18",
          shortDescription: "Actively exploited flaw.",
          requiredAction: "Patch immediately.",
          knownRansomwareCampaignUse: "Known",
        },
      ],
    });
    const kev = parseCisaKevJson(kevJson, NOW_MS);
    assert.equal(kev.length, 1);
    assert.equal(kev[0].verification, "exploited_cve");
    assert.equal(kev[0].severity, "critical");

    const syncRes = await fetchDueCanadianBreachFeeds(
      new Map(),
      NOW_MS,
      async () => new Response("Forbidden", { status: 403 }),
      4,
    );
    assert.equal(syncRes.fetchedFeeds.length, 4);
    assert.equal(syncRes.failedFeeds.length, 4);
    assert.equal(syncRes.syncUpdates[0].last_status, 403);
  });

  it("handles strict fortibleed_leak truthiness flags without tagging '0' or 'false'", () => {
    const cases: Array<{ value: unknown; expected: string[] }> = [
      { value: "0", expected: [] },
      { value: "false", expected: [] },
      { value: 0, expected: [] },
      { value: false, expected: [] },
      { value: null, expected: [] },
      { value: true, expected: ["FortiBleed Leak"] },
      { value: 1, expected: ["FortiBleed Leak"] },
      { value: "1", expected: ["FortiBleed Leak"] },
      { value: "true", expected: ["FortiBleed Leak"] },
      { value: "yes", expected: ["FortiBleed Leak"] },
    ];
    const rows = parseRansomfeedCanadaJson(
      JSON.stringify(
        cases.map((c, idx) => ({
          id: 50000 + idx,
          date: "2026-12-19 12:00:00",
          victim: `Test Org ${idx}`,
          gang: "testgang",
          country: "Canada",
          fortibleed_leak: c.value,
        })),
      ),
      NOW_MS,
    );
    assert.equal(rows.length, cases.length);
    for (let i = 0; i < cases.length; i += 1) {
      assert.deepEqual(
        JSON.parse(rows[i].data_classes_json),
        cases[i].expected,
        `Unexpected fortibleed result for ${JSON.stringify(cases[i].value)}`,
      );
    }
  });

  it("tracks news_reports count and feed_health per source with sync state", () => {
    const dbXml = `<?xml version="1.0"?><rss><channel>
      <item><title>Canadian firm data breach update</title><description>Details pending.</description><link>https://databreaches.net/2026/12/20/update/</link><pubDate>Sun, 20 Dec 2026 04:00:00 GMT</pubDate></item>
    </channel></rss>`;
    const trXml = `<?xml version="1.0"?><rss><channel>
      <item><title>Global retailer ransomware attack</title><description>Disrupted stores.</description><link>https://therecord.media/2</link><pubDate>Sun, 20 Dec 2026 03:30:00 GMT</pubDate></item>
    </channel></rss>`;
    const dbs = parseDataBreachesRss(dbXml, NOW_MS);
    const tr = parseTheRecordRss(trXml, NOW_MS);

    const syncStates: FeedSyncStateRow[] = [
      {
        feed_key: "databreaches",
        etag: '"etag-1"',
        last_modified: null,
        content_sha256: null,
        last_synced_at_ms: NOW_MS - 60_000,
        last_status: 200,
      },
      {
        feed_key: "therecord",
        etag: null,
        last_modified: null,
        content_sha256: null,
        last_synced_at_ms: NOW_MS - 120_000,
        last_status: 503,
      },
    ];

    const doc = buildBreachesJson({
      breaches: [...dbs, ...tr],
      generatedAtMs: NOW_MS,
      feedSyncStates: syncStates,
    }) as {
      counts: Record<string, number>;
      feed_health: FeedHealthEntry[];
    };
    assert.equal(doc.counts.news_reports, 2);
    assert.equal(doc.counts.confirmed_breaches, 0);
    assert.equal(doc.feed_health.length, 14);
    const dbHealth = doc.feed_health.find((h) => h.key === "databreaches");
    assert.ok(dbHealth);
    assert.equal(dbHealth.source, "databreaches");
    assert.equal(dbHealth.entry_count, 1);
    assert.equal(dbHealth.last_status, 200);
    assert.equal(dbHealth.last_synced_at, new Date(NOW_MS - 60_000).toISOString());
    const trHealth = doc.feed_health.find((h) => h.key === "therecord");
    assert.ok(trHealth);
    assert.equal(trHealth.entry_count, 1);
    assert.equal(trHealth.last_status, 503);
    const hibpHealth = doc.feed_health.find((h) => h.key === "hibp_ca");
    assert.ok(hibpHealth);
    assert.equal(hibpHealth.entry_count, 0);
    assert.equal(hibpHealth.last_status, null);
    assert.equal(hibpHealth.last_synced_at, null);
  });

  it("excludes known non-Canadian false-positive domains and incidental mentions in HIBP and XposedOrNot", () => {
    const hibpJson = JSON.stringify([
      { Name: "GooseCreek", Title: "Goose Creek", Domain: "goosecreek.com", Description: "Candle retailer selling to Canada.", DataClasses: ["Emails"], PwnCount: 1000 },
      { Name: "GiveSendGo", Title: "GiveSendGo", Domain: "www.givesendgo.com", Description: "Exposed Canadian donor records.", DataClasses: ["Emails"], PwnCount: 1000 },
      { Name: "EyeEm", Title: "EyeEm", Domain: "eyeem.com", Description: "Photo platform with Canada users.", DataClasses: ["Emails"], PwnCount: 1000 },
      { Name: "PipingRock", Title: "PipingRock", Domain: "pipingrock.com", Description: "Supplements shipped to Canada.", DataClasses: ["Emails"], PwnCount: 1000 },
      { Name: "BlackBerryFans", Title: "BlackBerry Fans", Domain: "blackberryfans.org", Description: "Forum for BlackBerry fans.", DataClasses: ["Emails"], PwnCount: 1000 },
      { Name: "ForeignDonorSite", Title: "Foreign Site", Domain: "foreign-charity.example", Description: "Included Canadian donors in export.", DataClasses: ["Emails"], PwnCount: 1000 },
      { Name: "ForeignRetail", Title: "Foreign Retail", Domain: "foreign-retail.example", Description: "Goods sold to Canada customers.", DataClasses: ["Emails"], PwnCount: 1000 },
      { Name: "CanadaLife", Title: "Canada Life", Domain: "canadalife.com", Description: "Insurance provider.", DataClasses: ["Emails"], PwnCount: 50000 },
      { Name: "Wattpad", Title: "Wattpad", Domain: "wattpad.com", Description: "Storytelling platform.", DataClasses: ["Emails"], PwnCount: 270000000 },
      { Name: "OCS", Title: "Ontario Cannabis Store", Domain: "ocs.ca", Description: "Provincial retailer.", DataClasses: ["Emails"], PwnCount: 5000 },
    ]);
    const hibp = parseHibpCanadianBreaches(hibpJson, NOW_MS);
    assert.deepEqual(
      hibp.map((b) => b.domain).sort(),
      ["canadalife.com", "ocs.ca", "wattpad.com"],
    );

    const xonJson = JSON.stringify({
      exposedBreaches: [
        { breachID: "GiveSendGo", domain: "givesendgo.com", exposureDescription: "Canadian donor records leaked." },
        { breachID: "GooseCreek", domain: "goosecreek.com", exposureDescription: "Sold to Canada shoppers." },
        { breachID: "CanadaGoose", domain: "canadagoose.com", exposureDescription: "Winter apparel retailer." },
      ],
    });
    const xon = parseXposedOrNotCanadianBreaches(xonJson, NOW_MS);
    assert.deepEqual(
      xon.map((b) => b.domain),
      ["canadagoose.com"],
    );
  });

  it("truncates cleanly on word boundary with ellipsis and trims dangling connector words", () => {
    const sample =
      "Exposed emails, phone numbers, addresses, and passwords or other sensitive customer details from the backup archive";
    const cutDangling = stripHtmlAndControl(sample, 58);
    assert.ok(cutDangling.endsWith("\u2026"));
    assert.ok(cutDangling.length <= 58);
    assert.equal(/\bor\u2026$/i.test(cutDangling), false);

    const cutMidWord = stripHtmlAndControl(
      "Attackers leaked customer records from database server yesterday",
      52,
    );
    assert.equal(cutMidWord, "Attackers leaked customer records from database\u2026");
    assert.ok(cutMidWord.length <= 52);

    const untouched = stripHtmlAndControl("Short clean summary", 100);
    assert.equal(untouched, "Short clean summary");
  });

  it("treats bgp_as_overview third-party RIPEstat fetch errors as unknown without opening major_outage incidents", async () => {
    const rogers = mustService("rogers");
    const prevDegraded: ServiceStateRow = {
      slug: "rogers",
      shard: 0,
      status: "degraded",
      status_detail: "Prior check",
      region_summary_json: "{}",
      etag: null,
      last_modified: null,
      content_sha256: null,
      last_checked_at_ms: NOW_MS - 360_000,
      last_changed_at_ms: NOW_MS - 360_000,
      consecutive_failures: 3,
      backoff_until_ms: 0,
      last_latency_ms: null,
      last_http_status: null,
    };

    const timeoutRes = await pollPlatformProbe(rogers, {
      prevState: prevDegraded,
      nowMs: NOW_MS,
      fetchImpl: async () => {
        throw new QuarantineError("TIMEOUT", "Request timed out after 4000ms", undefined, null, 4000);
      },
    });
    assert.equal(timeoutRes.status, "unknown");
    assert.equal(timeoutRes.failed, true);
    assert.equal(timeoutRes.incidents_authoritative, false);
    assert.equal(timeoutRes.incidents.length, 0);
    assert.match(timeoutRes.status_detail, /RIPEstat telemetry timeout \(AS812 route status unverified\)/);
    assert.equal(timeoutRes.status_detail.includes("direct platform probe failing"), false);

    const http503Res = await pollPlatformProbe(rogers, {
      prevState: prevDegraded,
      nowMs: NOW_MS,
      fetchImpl: async () => new Response("Service Unavailable", { status: 503 }),
    });
    assert.equal(http503Res.status, "unknown");
    assert.equal(http503Res.incidents.length, 0);
    assert.match(http503Res.status_detail, /RIPEstat telemetry HTTP 503/);

    const rlRes = await pollPlatformProbe(rogers, {
      prevState: {
        ...prevDegraded,
        failure_class: "rate_limited",
        backoff_until_ms: prevDegraded.last_checked_at_ms + 18 * 60_000,
      },
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response("Too Many Requests", { status: 429, headers: { "retry-after": "600" } }),
    });
    assert.equal(rlRes.status, "unknown");
    assert.equal(rlRes.incidents.length, 0);
    assert.equal(rlRes.backoff_until_ms, NOW_MS + 60 * 60_000);
    assert.match(rlRes.status_detail, /429/);

    const rlFreshRes = await pollPlatformProbe(rogers, {
      prevState: { ...prevDegraded, consecutive_failures: 0 },
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response("Too Many Requests", { status: 429, headers: { "retry-after": "600" } }),
    });
    assert.equal(rlFreshRes.status, "unknown");
    assert.equal(rlFreshRes.backoff_until_ms, NOW_MS + 600_000);

    const netRes = await pollPlatformProbe(rogers, {
      prevState: prevDegraded,
      nowMs: NOW_MS,
      fetchImpl: async () => {
        throw new Error("ECONNRESET");
      },
    });
    assert.equal(netRes.status, "unknown");
    assert.equal(netRes.incidents.length, 0);
    assert.match(netRes.status_detail, /unreachable/);
  });

  it("frames ransomware_claim AI prompts as unverified claims without generic password boilerplate", async () => {
    let capturedSystem = "";
    let capturedUser = "";
    const rfeed = parseRansomfeedCanadaJson(
      JSON.stringify([
        {
          id: 90001,
          date: "2026-12-19 10:00:00",
          victim: "Sample Corp",
          gang: "testlock",
          country: "Canada",
        },
      ]),
      NOW_MS,
    );
    const out = await analyzeBreachWithAi(
      {
        run: async (_model, inputs) => {
          const msgs = inputs.messages as Array<{ role: string; content: string }>;
          capturedSystem = msgs[0].content;
          capturedUser = msgs[1].content;
          return {
            response: "Monitor official notices as this threat-actor claim remains unverified.",
          };
        },
      },
      rfeed[0],
    );
    assert.ok(out);
    assert.match(capturedSystem, /unverified threat-actor claim/i);
    assert.match(capturedSystem, /change all passwords/i);
    assert.match(capturedUser, /Verification: ransomware_claim/);
  });

  it("backfills unenriched RansomLook details even when global list SHA is unchanged and prioritizes verified breaches for AI", async () => {
    const listBody = JSON.stringify([
      { id: 4577, name: "telus.com" },
      { id: 4273, name: "gestionkronos.ca" },
      { id: 4233, name: "gianttiger.com" },
    ]);
    const listSha = await sha256Hex(listBody);
    const syncMap = new Map<string, FeedSyncStateRow>([
      ["cccs_alerts", { feed_key: "cccs_alerts", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["opc_ca", { feed_key: "opc_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["oipc_ab", { feed_key: "oipc_ab", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["hibp_ca", { feed_key: "hibp_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["ransomfeed_ca", { feed_key: "ransomfeed_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["ransomware_live", { feed_key: "ransomware_live", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["xposedornot_ca", { feed_key: "xposedornot_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["databreaches", { feed_key: "databreaches", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["therecord", { feed_key: "therecord", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["globalnews_ca", { feed_key: "globalnews_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["ctvnews_ca", { feed_key: "ctvnews_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["mobilesyrup", { feed_key: "mobilesyrup", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["cisa_kev", { feed_key: "cisa_kev", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["ransomlook_leaks", { feed_key: "ransomlook_leaks", etag: null, last_modified: null, content_sha256: listSha, last_synced_at_ms: 0, last_status: 200 }],
    ]);
    const detailCalls: string[] = [];
    const res = await fetchDueCanadianBreachFeeds(
      syncMap,
      NOW_MS,
      async (url) => {
        const u = String(url);
        if (u.endsWith("/api/leaks/leaks")) {
          return new Response(listBody, { status: 200, headers: { "content-type": "application/json" } });
        }
        detailCalls.push(u);
        return new Response(
          JSON.stringify({ size: "74 M", records: "159,610", columns: ["email_address", "password"], indexed: "2024-06-17" }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      },
      1,
      new Set(["rlook:4577"]),
    );
    assert.deepEqual(detailCalls, [
      "https://www.ransomlook.io/api/leaks/leaks/4273",
      "https://www.ransomlook.io/api/leaks/leaks/4233",
    ]);
    assert.equal(res.breaches.length, 2);
    assert.deepEqual(res.breaches.map((b) => b.breach_id), ["rlook:4273", "rlook:4233"]);
    assert.equal(res.breaches[0].pwn_count, 159610);

    const claim = parseRansomfeedCanadaJson(
      JSON.stringify([{ id: 91000, date: "2026-12-22 10:00:00", victim: "Claim Co", gang: "x", country: "Canada" }]),
      NOW_MS,
    )[0];
    const verified = res.breaches[0];
    assert.equal(pickBreachAiCandidate([claim, verified])?.breach_id, "rlook:4273");
  });

  it("parses Canadian breach news feeds (Global News, CTV, MobileSyrup) strictly and resolves OPC Canada notices", () => {
    const gnXml = `<?xml version="1.0"?><rss><channel>
      <item><title>Rogers says customer data may have been accessed in cyberattack</title><description>Rogers says a third party gained unauthorized access to an internal system used by employees serving customers in Ontario, New Brunswick and Newfoundland and Labrador.</description><link>https://globalnews.ca/news/12207217/rogers-cyberattack-customer-data/</link><pubDate>Sat, 26 Dec 2026 14:44:14 +0000</pubDate></item>
      <item><title>Gretzky's first hockey boss dies at 88</title><description>Vancouver and Edmonton hockey history.</description><link>https://globalnews.ca/news/12207355/hockey/</link><pubDate>Sat, 26 Dec 2026 22:24:00 +0000</pubDate></item>
      <item><title>$460 million in EV rebates claimed this year</title><description>Transport Canada EV sales report.</description><link>https://globalnews.ca/news/12207231/ev/</link><pubDate>Sat, 26 Dec 2026 15:38:00 +0000</pubDate></item>
      <item><title>Christmas morning sees storms for parts of Canada</title><description>Environment Canada weather warning.</description><link>https://globalnews.ca/news/12206782/weather/</link><pubDate>Fri, 25 Dec 2026 13:18:00 +0000</pubDate></item>
    </channel></rss>`;
    const gn = parseGlobalNewsCaRss(gnXml, NOW_MS);
    assert.equal(gn.length, 1);
    assert.equal(gn[0].source, "globalnews_ca");
    assert.equal(gn[0].is_canadian, 1);
    assert.equal(gn[0].severity, "high");
    assert.equal(gn[0].verification, "news_report");
    assert.equal(gn[0].reference_url, "https://globalnews.ca/news/12207217/rogers-cyberattack-customer-data/");

    const ctvXml = `<?xml version="1.0"?><rss><channel>
      <item><title>What to know after Rogers reports recent cybersecurity incident</title><description>Rogers says it has identified a cybersecurity incident affecting internet and TV customers.</description><link>https://www.ctvnews.ca/canada/article/rogers-incident/</link><pubDate>Sun, 27 Dec 2026 01:01:48 -0400</pubDate></item>
      <item><title>HelloFresh says hackers used AI to access customer data across its brands</title><description>Unauthorized actors used artificial intelligence to gain access to customer information.</description><link>https://www.ctvnews.ca/canada/article/hellofresh/</link><pubDate>Fri, 25 Dec 2026 23:30:58 -0400</pubDate></item>
      <item><title>Canadians claimed $460 million in EV rebates through November</title><description>Electric vehicle rebates lag sales.</description><link>https://www.ctvnews.ca/canada/article/ev-rebates/</link><pubDate>Sat, 26 Dec 2026 15:00:00 -0400</pubDate></item>
    </channel></rss>`;
    const ctv = parseCtvNewsCaRss(ctvXml, NOW_MS);
    assert.equal(ctv.length, 2);
    assert.equal(ctv[0].source, "ctvnews_ca");
    assert.equal(ctv[0].is_canadian, 1);
    assert.equal(ctv[1].is_canadian, 0);

    const msXml = `<?xml version="1.0"?><rss><channel>
      <item><title>Rogers reports data breach, 'certain' customer details may be exposed</title><description>Toronto-based carrier Rogers has notified customers of a data breach.</description><link>https://mobilesyrup.com/2026/12/26/rogers-data-breach/</link><pubDate>Sat, 26 Dec 2026 16:38:37 +0000</pubDate></item>
      <item><title>McMaster University data breach exposes addresses, SINs, more</title><description>Hamilton, Ont.-based McMaster University is hit by a data breach.</description><link>https://mobilesyrup.com/2026/12/23/mcmaster-data-breach/</link><pubDate>Wed, 23 Dec 2026 21:20:45 +0000</pubDate></item>
      <item><title>Pixel 11 spec leak reveals larger battery and camera</title><description>New smartphone leak ahead of launch.</description><link>https://mobilesyrup.com/2026/12/26/pixel-11-leak/</link><pubDate>Sat, 26 Dec 2026 12:00:00 +0000</pubDate></item>
      <item><title>Walmart Boxing Day deals: save on AirPods and more</title><description>Canadian Boxing Week deal roundup.</description><link>https://mobilesyrup.com/2026/12/26/boxing-day/</link><pubDate>Sat, 26 Dec 2026 18:00:00 +0000</pubDate></item>
    </channel></rss>`;
    const ms = parseMobileSyrupRss(msXml, NOW_MS);
    assert.equal(ms.length, 2);
    assert.equal(ms[0].source, "mobilesyrup");
    assert.equal(ms[0].is_canadian, 1);
    assert.equal(ms[1].is_canadian, 1);
    assert.equal(ms[1].severity, "high");

    const opcXml = `<?xml version="1.0"?><rss><channel>
      <item><title>News release: Privacy Commissioner of Canada to investigate data breach at Bell Canada</title><description>News release</description><link>/en/opc-news/news-and-announcements/2026/nr-c_261217/</link><pubDate>Thu, 17 Dec 26 00:00:00 -0500</pubDate></item>
      <item><title>News release: Privacy Commissioner appears before Senate Committee on Bill S-8</title><description>News release</description><link>/en/opc-news/news-and-announcements/2026/nr-c_261209/</link><pubDate>Wed, 09 Dec 26 00:00:00 -0500</pubDate></item>
      <item><title>News release: OPC issues new policy on guidance consultations</title><description>News release</description><link>/en/opc-news/news-and-announcements/2026/nr-c_261204/</link><pubDate>Fri, 04 Dec 26 00:00:00 -0500</pubDate></item>
    </channel></rss>`;
    const opc = parseOpcCaRss(opcXml, NOW_MS);
    assert.equal(opc.length, 1);
    assert.equal(opc[0].source, "opc_ca");
    assert.equal(opc[0].verification, "regulator_notice");
    assert.equal(opc[0].is_canadian, 1);
    assert.equal(opc[0].severity, "high");
    assert.equal(opc[0].breach_date, "2026-12-17");
    assert.equal(
      opc[0].reference_url,
      "https://www.priv.gc.ca/en/opc-news/news-and-announcements/2026/nr-c_261217/",
    );

    const claim = parseRansomfeedCanadaJson(
      JSON.stringify([{ id: 91001, date: "2026-12-26 10:00:00", victim: "Claim Co", gang: "x", country: "Canada" }]),
      NOW_MS,
    )[0];
    assert.equal(pickBreachAiCandidate([claim, opc[0]])?.source, "opc_ca");
    assert.equal(pickBreachAiCandidate([claim, gn[0]])?.source, "globalnews_ca");
  });

  it("uses latest breach-feed sync timestamp for generated_at while ignoring adv:*/net_* sync rows", () => {
    const oldReportedMs = Date.parse("2026-12-26T18:44:19.755Z");
    const breachSyncMs = Date.parse("2026-12-27T03:04:33.000Z");
    const unrelatedSyncMs = Date.parse("2026-12-27T03:22:33.000Z");
    const row = parseRansomfeedCanadaJson(
      JSON.stringify([{ id: 92001, date: "2026-12-26 18:44:19", victim: "Quiet Co", gang: "x", country: "Canada" }]),
      oldReportedMs,
    )[0];
    row.reported_at_ms = oldReportedMs;

    const doc = buildBreachesJson({
      breaches: [row],
      feedSyncStates: [
        { feed_key: "oipc_ab", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: breachSyncMs, last_status: 200 },
        { feed_key: "adv:github", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: unrelatedSyncMs, last_status: 200 },
        { feed_key: "net_dns_cf", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: unrelatedSyncMs, last_status: 200 },
      ],
    }) as { generated_at: string };

    assert.equal(doc.generated_at, "2026-12-27T03:04:33.000Z");
  });

  it("excludes cooldown-skipped breach IDs in pickBreachAiCandidate", () => {
    const first = parseRansomfeedCanadaJson(
      JSON.stringify([{ id: 93001, date: "2026-12-26 10:00:00", victim: "Alpha CA", gang: "x", country: "Canada" }]),
      NOW_MS,
    )[0];
    const second = parseRansomfeedCanadaJson(
      JSON.stringify([{ id: 93002, date: "2026-12-25 10:00:00", victim: "Beta CA", gang: "x", country: "Canada" }]),
      NOW_MS,
    )[0];
    assert.equal(pickBreachAiCandidate([first, second])?.breach_id, first.breach_id);
    assert.equal(pickBreachAiCandidate([first, second], new Set([first.breach_id]))?.breach_id, second.breach_id);
    assert.equal(pickBreachAiCandidate([first], new Set([first.breach_id])), null);
  });

  it("keeps unenriched RansomLook reported_at_ms inside the 365d retention window and stable within each UTC month", () => {
    for (let month = 0; month < 12; month += 1) {
      const startOfMonth = Date.UTC(2026, month, 1, 0, 0, 0, 0);
      const endOfMonth = Date.UTC(2026, month + 1, 0, 23, 59, 59, 999);
      const s1 = unenrichedRansomLookReportedMs(startOfMonth);
      const s2 = unenrichedRansomLookReportedMs(endOfMonth);
      assert.equal(s1, s2);
      assert.ok(s1 > 0);
      assert.ok(s1 > endOfMonth - 365 * 86_400_000);
      assert.ok(s1 <= startOfMonth - 180 * 86_400_000);
    }

    const candidates = parseRansomLookLeaksList(
      JSON.stringify([
        { id: 8801, name: "mapleleak.ca" },
        { id: 8802, name: "datedleak.ca", indexed: "2026-12-15" },
      ]),
      NOW_MS,
    );
    const unenriched = candidates.find((c) => c.id === 8801);
    const dated = candidates.find((c) => c.id === 8802);
    assert.ok(unenriched && dated);
    assert.equal(unenriched.row.reported_at_ms, unenrichedRansomLookReportedMs(NOW_MS));
    assert.ok(unenriched.row.reported_at_ms < dated.row.reported_at_ms);

    const enriched = applyRansomLookLeakDetail(
      unenriched.row,
      JSON.stringify({ records: "1,200", columns: ["email"], indexed: "2026-11-10" }),
      NOW_MS,
    );
    assert.equal(enriched.breach_date, "2026-11-10");
    assert.equal(enriched.reported_at_ms, Date.parse("2026-11-10"));
  });

  it("Wave 2: covers Slack/Stripe advisory adapters, P1-4 global-component CA impact, and P1-1 allowLargeCatalogs", async () => {
    // Uncovered adapters: slack_json and stripe_json.
    const slack = SERVICES_BY_SLUG.get("slack")!;
    const slackRes = await pollVendorAdvisory(slack, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            status: "active",
            active_incidents: [
              {
                id: 901,
                title: "Messaging delays in North America",
                type: "incident",
                status: "active",
                url: "https://slack-status.com/2026-12/abc",
                services: ["Messaging", "Huddles"],
                date_created: "2026-12-20T04:10:00Z",
                date_updated: "2026-12-20T04:45:00Z",
                notes: [{ body: "Investigating elevated messaging errors." }],
              },
              {
                id: 902,
                title: "Resolved earlier",
                type: "incident",
                status: "resolved",
              },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
    });
    assert.equal(slackRes.incidents.length, 1);
    assert.equal(slackRes.incidents[0].impact, "degraded");
    assert.equal(slackRes.incidents[0].vendor_url, "https://slack-status.com/2026-12/abc");

    const stripe = SERVICES_BY_SLUG.get("stripe")!;
    const stripeDown = await pollVendorAdvisory(stripe, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            largestatus: "down",
            message: "Checkout API experiencing elevated 5xx errors",
            time: "2026-12-20T04:50:00Z",
            statuses: { api: "down", checkout: "degraded", dashboard: "up" },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
    });
    assert.equal(stripeDown.incidents.length, 1);
    assert.equal(stripeDown.incidents[0].impact, "major_outage");
    assert.deepEqual(stripeDown.incidents[0].regions, ["api", "checkout"]);

    const stripeUp = await pollVendorAdvisory(stripe, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({ largestatus: "up", message: "All systems operational" }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
    });
    assert.equal(stripeUp.incidents.length, 0);

    // P1-4: Cloudflare IATA PoP filter treats global service components as ca_impacted=true while filtering non-CA PoPs.
    const cfFilters = SERVICES_BY_SLUG.get("cloudflare")!.region_filters;
    assert.equal(deriveCaImpacted(cfFilters, ["API", "Cloudflare Sites and Services", "Workers"]), true);
    assert.equal(deriveCaImpacted(cfFilters, ["Toronto, Canada - (YYZ)"]), true);
    assert.equal(deriveCaImpacted(cfFilters, ["London, United Kingdom - (LHR)"]), false);
    assert.equal(deriveCaImpacted(cfFilters, ["FRA - Frankfurt"]), false);
    assert.equal(deriveCaImpacted(cfFilters, ["Dashboard", "Frankfurt - (FRA)"]), true);

    // P1-4: 1Password .ca shard filter treats global components as ca_impacted=true while filtering explicit non-CA shards.
    const opFilters = SERVICES_BY_SLUG.get("1password")!.region_filters;
    assert.equal(deriveCaImpacted(opFilters, ["Billing", "Watchtower"]), true);
    assert.equal(deriveCaImpacted(opFilters, ["1Password.ca"]), true);
    assert.equal(deriveCaImpacted(opFilters, ["1Password.com"]), false);
    assert.equal(deriveCaImpacted(opFilters, ["1Password.eu", "Europe"]), false);

    // P1-1: allowLargeCatalogs=false skips hibp_ca, xposedornot_ca, and cisa_kev on top-of-hour ticks.
    const nonLargeRes = await fetchDueCanadianBreachFeeds(
      new Map(),
      NOW_MS,
      async () => new Response("Not Modified", { status: 304 }),
      4,
      undefined,
      false,
    );
    assert.equal(nonLargeRes.fetchedFeeds.includes("hibp_ca"), false);
    assert.equal(nonLargeRes.fetchedFeeds.includes("xposedornot_ca"), false);
    assert.equal(nonLargeRes.fetchedFeeds.includes("cisa_kev"), false);

    // P1-1: fast HIBP matcher preserves exact Canadian vs US-geo disambiguation.
    const hibpFast = parseHibpCanadianBreaches(
      JSON.stringify([
        { Name: "OntarioCA", Title: "Ontario, CA City", Domain: "ontarioca.example", Description: "Municipal office in Ontario, California.", DataClasses: ["Emails"], PwnCount: 500 },
        { Name: "YukonSUV", Title: "GMC Yukon Forum", Domain: "yukonforum.example", Description: "Community for GMC Yukon owners.", DataClasses: ["Emails"], PwnCount: 500 },
        { Name: "WhitehorseGrid", Title: "Whitehorse Utility", Domain: "whitehorse-util.example", Description: "Energy provider in Whitehorse, Yukon.", DataClasses: ["Emails"], PwnCount: 500 },
        { Name: "TorontoShop", Title: "Toronto Shop", Domain: "tshop.example", Description: "Retailer based in Toronto, Ontario.", DataClasses: ["Emails"], PwnCount: 500 },
      ]),
      NOW_MS,
    );
    assert.deepEqual(
      hibpFast.map((r) => r.entity_name).sort(),
      ["Toronto Shop", "Whitehorse Utility"],
    );
  });

  it("Wave 3: rejects oag.ca.gov false positives, tests CISA KEV O(N) top-15, and covers vendor-advisories & breach-feeds branches", async () => {
    // Live-payload discovery: California Attorney General oag.ca.gov URLs must NOT trigger .ca Canadian matching.
    const hibpCalAg = parseHibpCanadianBreaches(
      JSON.stringify([
        { Name: "HelloCake", Title: "Hello Cake", Domain: "hellocake.com", Description: 'See <a href="https://oag.ca.gov/system/files/Hello%20Cake.pdf">filing</a>.', DataClasses: ["Emails"], PwnCount: 23000 },
        { Name: "Sonicbids", Title: "Sonicbids", Domain: "sonicbids.com", Description: 'See <a href="https://oag.ca.gov/files/Sonicbids.pdf">notice</a>.', DataClasses: ["Emails"], PwnCount: 752000 },
        { Name: "Netlog", Title: "Netlog", Domain: "netlog.com", Description: 'Belgian site <a href="https://oag.ca.gov/files/Netlog.pdf">PDF</a>.', DataClasses: ["Emails"], PwnCount: 49000000 },
        { Name: "RealDotCa", Title: "Maple Portal", Domain: "mapleportal.com", Description: "Disclosed on mapleportal.ca. Impacted emails.", DataClasses: ["Emails"], PwnCount: 500 },
        { Name: "FabricatedCa", Title: "Fake Canada", Domain: "fake.ca", IsFabricated: true, Description: "Canada", DataClasses: ["Emails"], PwnCount: 500 },
        { Name: "TinyCa", Title: "Tiny CA", Domain: "tiny.ca", Description: "Minor breach", DataClasses: ["Usernames"], PwnCount: 100 },
        { Name: "MedCa", Title: "Med CA", Domain: "med.ca", Description: "Medium breach", DataClasses: ["Usernames"], PwnCount: 15_000 },
        { Name: "HighCa", Title: "High CA", Domain: "high.ca", Description: "High breach", DataClasses: ["Usernames"], PwnCount: 150_000 },
        { Name: "CritCa", Title: "Crit CA", Domain: "crit.ca", Description: "Critical breach", DataClasses: ["Passwords"], PwnCount: 300_000 },
      ]),
      NOW_MS,
    );
    assert.deepEqual(
      hibpCalAg.map((r) => r.entity_name).sort(),
      ["Crit CA", "High CA", "Maple Portal", "Med CA", "Tiny CA"],
    );
    assert.equal(hibpCalAg.find((r) => r.entity_name === "Tiny CA")?.severity, "low");
    assert.equal(hibpCalAg.find((r) => r.entity_name === "Med CA")?.severity, "medium");
    assert.equal(hibpCalAg.find((r) => r.entity_name === "High CA")?.severity, "high");
    assert.equal(hibpCalAg.find((r) => r.entity_name === "Crit CA")?.severity, "critical");

    // CISA KEV O(N) top-15 replacement & non-CVE URL fallback
    const vulns = Array.from({ length: 22 }, (_, i) => ({
      cveID: i === 21 ? "NOT-A-CVE" : `CVE-2026-${10000 + i}`,
      vendorProject: "Vendor",
      product: `Prod${i}`,
      vulnerabilityName: `Vuln ${i}`,
      shortDescription: "Desc",
      requiredAction: i % 2 === 0 ? "Patch now" : "",
      dateAdded: `2026-12-${String((i % 28) + 1).padStart(2, "0")}`,
      knownRansomwareCampaignUse: i === 20 ? "Known" : "Unknown",
    }));
    const kevTop = parseCisaKevJson(JSON.stringify({ vulnerabilities: [null, ...vulns] }), NOW_MS);
    assert.equal(kevTop.length, 15);
    assert.equal(kevTop[0].breach_date, "2026-12-22");
    const kevFallbackUrl = new URL(kevTop[0].reference_url);
    assert.equal(kevFallbackUrl.protocol, "https:");
    assert.equal(kevFallbackUrl.hostname, "www.cisa.gov");
    assert.equal(kevFallbackUrl.pathname, "/known-exploited-vulnerabilities-catalog");
    assert.equal(kevTop[1].severity, "critical");

    // XposedOrNot semicolon-delimited exposedData + non-array guard
    assert.deepEqual(parseXposedOrNotCanadianBreaches("{}", NOW_MS), []);
    const xonSemi = parseXposedOrNotCanadianBreaches(
      JSON.stringify({
        exposedBreaches: [
          null,
          { breachID: "CanShop", domain: "canshop.ca", exposedData: "Emails;Passwords", exposedRecords: 20000, breachedDate: "2026-05-01" },
        ],
      }),
      NOW_MS,
    );
    assert.equal(xonSemi.length, 1);
    assert.deepEqual(JSON.parse(xonSemi[0].data_classes_json), ["Emails", "Passwords"]);

    // Ransomfeed placeholder + hash fallback + unknown work_sector; OPC 2-digit year; Ransomware.live RSS fallback
    const rfRows = parseRansomfeedCanadaJson(
      JSON.stringify([
        null,
        { id: 1, victim: "Company #42", gang: "x", date: "2026-12-01 00:00:00" },
        { hash: "abc-hash", victim: "Toronto Health Clinic", gang: "", work_sector: "Healthcare", city: "Toronto", region: "ON", date: "2026-12-10 00:00:00" },
      ]),
      NOW_MS,
    );
    assert.equal(rfRows.length, 1);
    assert.equal(rfRows[0].severity, "critical");
    assert.equal(rfRows[0].reference_url, "https://www.ransomfeed.it/");

    const opcRows = parseOpcCaRss(
      `<?xml version="1.0"?><rss><channel>
        <item><title>Privacy breach report</title><description>Canada investigation</description><link>/en/opc-news/1/</link><pubDate>Thu, 17 Dec 26 00:00:00 -0500</pubDate></item>
        <item><title>Annual report</title><description>General office update</description><link>/en/opc-news/2/</link><pubDate>Thu, 17 Dec 26 00:00:00 -0500</pubDate></item>
      </channel></rss>`,
      NOW_MS,
    );
    assert.equal(opcRows.length, 1);
    assert.equal(opcRows[0].reference_url, "https://www.priv.gc.ca/en/opc-news/1/");

    const rliveFallback = parseRansomwareLiveRss(
      `<?xml version="1.0"?><rss><channel>
        <item><title>Canada victim alert without colon format</title><description>[AI generated] Toronto impact.</description><link>https://www.ransomware.live/x</link><pubDate>Sun, 20 Dec 2026 04:00:00 GMT</pubDate></item>
      </channel></rss>`,
      NOW_MS,
    );
    assert.equal(rliveFallback.length, 1);
    assert.equal(rliveFallback[0].summary, "Toronto impact.");

    // vendor-advisories.ts full branch sweep: null config, 304, identical SHA skip, all mapImpact variants, statuspage_status, rss maintenance/outage/worldwide, slack outage, stripe partial
    const synology = SERVICES_BY_SLUG.get("synology")!;
    assert.equal((await pollVendorAdvisory(synology, { nowMs: NOW_MS })).fetched, false);

    const gh = SERVICES_BY_SLUG.get("github")!;
    const notMod = await pollVendorAdvisory(gh, {
      nowMs: NOW_MS,
      etag: '"v1"',
      fetchImpl: async () => new Response(null, { status: 304 }),
    });
    assert.equal(notMod.notModified, true);
    assert.equal(notMod.httpStatus, 304);

    const sameBody = JSON.stringify({ incidents: [] });
    const sameSha = await sha256Hex(sameBody);
    const shaSkip = await pollVendorAdvisory(gh, {
      nowMs: NOW_MS,
      contentSha256: sameSha,
      fetchImpl: async () => new Response(sameBody, { status: 200 }),
    });
    assert.equal(shaSkip.notModified, true);

    const spMulti = await pollVendorAdvisory(gh, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            incidents: [
              null,
              { id: "r1", status: "resolved", name: "Done" },
              { id: "i1", status: "investigating", impact: "critical", name: "Crit", incident_updates: [{ body: "Down" }], components: [] },
              { id: "i2", status: "monitoring", impact: "major", name: "Maj" },
              { id: "i3", status: "scheduled", impact: "maintenance", name: "Maint" },
              { id: "i4", status: "investigating", impact: "weird", name: "" },
            ],
          }),
          { status: 200 },
        ),
    });
    assert.deepEqual(
      spMulti.incidents.map((i) => i.impact),
      ["major_outage", "partial_outage", "maintenance", "degraded"],
    );

    const sq = SERVICES_BY_SLUG.get("square")!;
    const sqNone = await pollVendorAdvisory(sq, {
      nowMs: NOW_MS,
      fetchImpl: async () => new Response(JSON.stringify({ status: { indicator: "none" } }), { status: 200 }),
    });
    assert.equal(sqNone.incidents.length, 0);
    const sqMajor = await pollVendorAdvisory(sq, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(JSON.stringify({ status: { indicator: "major", description: "POS errors" }, page: {} }), { status: 200 }),
    });
    assert.equal(sqMajor.incidents.length, 1);
    assert.equal(sqMajor.incidents[0].impact, "partial_outage");

    const aws = SERVICES_BY_SLUG.get("aws")!;
    const awsRss = await pollVendorAdvisory(aws, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(
          `<?xml version="1.0"?><rss><channel>
            <item><title>Scheduled maintenance worldwide</title><description>Global window</description><pubDate>Sun, 20 Dec 2026 04:00:00 GMT</pubDate></item>
            <item><title>API unavailable in ca-central-1</title><description>Errors</description><pubDate>Sun, 20 Dec 2026 04:10:00 GMT</pubDate></item>
          </channel></rss>`,
          { status: 200 },
        ),
    });
    assert.deepEqual(awsRss.incidents.map((i) => i.impact), ["maintenance", "partial_outage"]);

    const slack = SERVICES_BY_SLUG.get("slack")!;
    const slackOutage = await pollVendorAdvisory(slack, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({ active_incidents: [null, { id: "s1", type: "outage", status: "active", title: "Outage" }] }),
          { status: 200 },
        ),
    });
    assert.equal(slackOutage.incidents[0].impact, "partial_outage");

    const stripe = SERVICES_BY_SLUG.get("stripe")!;
    const stripePartial = await pollVendorAdvisory(stripe, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({ largestatus: "up", statuses: { api: "degraded", checkout: "up" }, message: "Slow API" }),
          { status: 200 },
        ),
    });
    assert.equal(stripePartial.incidents[0].impact, "degraded");
    const stripeBad = await pollVendorAdvisory(stripe, {
      nowMs: NOW_MS,
      fetchImpl: async () => new Response("[]", { status: 200 }),
    });
    assert.equal(stripeBad.incidents.length, 0);

    // fetchDueCanadianBreachFeeds: listUnchanged non-RansomLook skip + RansomLook detail fetch error + all feed switches
    const allSync = new Map<string, FeedSyncStateRow>();
    const existingBody = "<rss><channel></channel></rss>";
    const existingSha = await sha256Hex(existingBody);
    allSync.set("cccs_alerts", {
      feed_key: "cccs_alerts",
      etag: null,
      last_modified: null,
      content_sha256: existingSha,
      last_synced_at_ms: 0,
      last_status: 200,
    });
    const unchangedRes = await fetchDueCanadianBreachFeeds(
      allSync,
      NOW_MS,
      async (url) => {
        const parsed = new URL(url);
        const host = parsed.hostname;
        if (host === "www.cyber.gc.ca" || host === "cyber.gc.ca") return new Response(existingBody, { status: 200 });
        if ((host === "www.ransomlook.io" || host === "ransomlook.io") && parsed.pathname.startsWith("/api/leaks/leaks/")) {
          return new Response("err", { status: 500 });
        }
        if (host === "www.ransomlook.io" || host === "ransomlook.io") {
          return new Response(JSON.stringify([{ id: 55, name: "faildetail.ca" }]), { status: 200 });
        }
        if (host === "api.ransomware.live" || host === "www.ransomware.live" || host === "ransomware.live") {
          return new Response("[]", { status: 200 });
        }
        if (host === "api.ransomfeed.it" || host === "www.ransomfeed.it" || host === "ransomfeed.it") {
          return new Response("[]", { status: 200 });
        }
        if (host === "haveibeenpwned.com") return new Response("[]", { status: 200 });
        if (host === "api.xposedornot.com" || host === "xposedornot.com") return new Response("[]", { status: 200 });
        if (host === "www.cisa.gov" || host === "cisa.gov") {
          return new Response(JSON.stringify({ vulnerabilities: [] }), { status: 200 });
        }
        return new Response(existingBody, { status: 200 });
      },
      14,
    );
    assert.ok(unchangedRes.fetchedFeeds.length >= 10);
  });
});
