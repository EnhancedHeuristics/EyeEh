/**
 * EyeEh Route-less Single-Cron Poller Worker entry point.
 *
 * Enforces:
 * - E2: route-less (workersDev: false, previewUrls: false, fetch() always returns 404)
 * - E3: deterministic 3-shard polling, max 4 concurrent fetches, zero Workflows
 * - E4: RFC 9111 Cache-Control headers on all 44 R2 artifacts
 * - E5: coalesced D1 writes, delta-gated R2 puts, shared-account quota_ledger circuit breaker
 */

import { fetchDueCanadianBreachFeeds } from "./adapters/breach-feeds.ts";
import { fetchDueCanadianNetworkHealth } from "./adapters/network-health.ts";
import { fetchRadarCaSummary } from "./adapters/radar-ca.ts";
import { pollPlatformProbe, reconcileTickLatencyModels } from "./adapters/platform-probe.ts";
import { pollVendorAdvisory } from "./adapters/vendor-advisories.ts";
import {
  VENDOR_DNS_META_KEY,
  parseVendorDnsSnapshot,
  probeDueVendorDnsBatch,
} from "./adapters/vendor-doh.ts";
import {
  computeExtraSubrequestBudget,
  createSubrequestBudget,
  detectAndApplyVantageHold,
  getPrimaryOriginAsn,
} from "./accuracy/correlation.ts";
import { selectTickColo } from "./accuracy/latency-model.ts";
import type { SubrequestBudget } from "./accuracy/types.ts";
import {
  MAX_AI_CALLS_PER_TICK,
  analyzeBreachWithAi,
  analyzeIncidentWithAi,
  computeIncidentSourceHash,
} from "./ai-analyzer.ts";
import { buildAtomFeedXml } from "./artifacts/atom.ts";
import {
  CACHE_CONTROL_FAST,
  CACHE_CONTROL_SLOW,
  buildBreachesJson,
  buildCatalogJson,
  buildHistory24hJson,
  buildHistory90dJson,
  buildIncidentsJson,
  buildNetworkCaJson,
  buildStatusJson,
  computeStatusAccuracySnapshot,
  deduplicateBreaches,
} from "./artifacts/json.ts";
import type { DeduplicatedBreach } from "./artifacts/json.ts";
import {
  buildBreachesRssXml,
  buildNetworkRssXml,
  buildStatusRssXml,
} from "./artifacts/rss.ts";
import { buildBadgeSvg } from "./artifacts/svg.ts";
import { CATALOG, SERVICES, SERVICES_BY_SLUG, STATUS_RANK, getShardServices } from "./catalog.ts";
import {
  adjustQuotaDelta,
  computeNextServiceStateRow,
  extractBufferedHourlyRows,
  loadAllServiceStates,
  loadArtifactDigests,
  loadDailyRollups90d,
  loadEnrichedRansomLookIds,
  loadFeedSyncStates,
  loadHourlyRollups24h,
  loadHourlyRollupsForBucket,
  loadNetworkDnsStates,
  loadNetworkIspStates,
  loadNetworkMeta,
  loadNetworkMetaByKey,
  loadPollCache,
  loadRecentBreaches,
  loadRecentIncidents,
  loadRecentNetworkEvents,
  loadTodayQuotaUsage,
  persistShardResults,
  persistVendorAdvisories,
  pruneRetentionTick,
  reconcileVanishedRadarEvents,
  refreshDailyRollups,
  reserveAiQuota,
  reserveQuota,
  seedMissingServices,
  toHourBucketMs,
  toUtcDay,
  updateBreachAiSummary,
  updateIncidentAiAnalysis,
  updateIncidentCorroboration,
  updateTransitionConfidenceScores,
  upsertArtifactDigests,
  upsertBreaches,
  upsertFeedSyncStates,
  upsertNetworkDnsStates,
  upsertNetworkEvents,
  upsertNetworkIspStates,
  upsertNetworkMeta,
  upsertPollCache,
} from "./d1-ledger.ts";
import type { IncidentCorroborationUpdate, TransitionConfidenceUpdate } from "./d1-ledger.ts";
import { MAX_CONCURRENCY, mapWithConcurrency } from "./quarantine-fetch.ts";
import { computeR2Key, publishArtifactsDelta } from "./r2-publisher.ts";
import type { PublishArtifactItem } from "./r2-publisher.ts";
import { sha256Hex } from "./sanitize.ts";
import type {
  ArtifactDigestRow,
  BreachRow,
  CanonicalStatus,
  Env,
  ExecutionContextLike,
  FeedSyncStateRow,
  FetchLike,
  HourlyRollupRow,
  IncidentRow,
  NetworkDnsStateRow,
  NetworkIspStateRow,
  NetworkMetaRow,
  PollResult,
  ScheduledEventController,
  ServiceConfig,
  ServiceStateRow,
  VendorDnsHealthEntry,
} from "./types.ts";

export { computeR2Key };

const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;
const SHARD_INTERVAL_MS = 120_000;
const EST_TICK_READS = 200;
const EST_TICK_WRITES = 26;
const EST_TICK_R2_A = 6;
const HOURLY_CACHE_KEY = "hourly_prev_23h";
const BREACH_AI_COOLDOWN_KEY = "breach_ai_cooldown";
const ARTIFACT_WATERMARK_CACHE_KEY = "artifact_checked_watermark";
const CONTENT_TYPE_JSON = "application/json; charset=utf-8";
const CONTENT_TYPE_ATOM = "application/atom+xml; charset=utf-8";
const CONTENT_TYPE_RSS = "application/rss+xml; charset=utf-8";
const CONTENT_TYPE_SVG = "image/svg+xml; charset=utf-8";

let cachedCatalogArtifactPromise: Promise<{ body: string; sha256: string }> | null = null;

function getCachedCatalogArtifact(): Promise<{ body: string; sha256: string }> {
  if (!cachedCatalogArtifactPromise) {
    const body = JSON.stringify(buildCatalogJson({ catalog: CATALOG }));
    cachedCatalogArtifactPromise = sha256Hex(body).then((sha256) => ({ body, sha256 }));
  }
  return cachedCatalogArtifactPromise;
}

type HourlyCacheTupleV3 = [
  string,
  number,
  number,
  number,
  number,
  number,
  number,
  number,
  CanonicalStatus,
  number | null,
  number | null,
  number,
];

export interface PollTickSummary {
  skipped: boolean;
  reason?: string;
  shard: number;
  utcDay: string;
  polled: number;
  failed: number;
  backoffSkipped: number;
  uploadedCount: number;
  skippedCount: number;
  r2ClassA: number;
  d1Reads: number;
  d1Writes: number;
  prunedRows: number;
}

function pollByAdapter(
  service: ServiceConfig,
  prevState: ServiceStateRow | undefined,
  nowMs: number,
  fetchImpl: FetchLike | undefined,
  budget: SubrequestBudget,
  activeAdvisoryImpaired: boolean,
  openProbeInc?: IncidentRow,
): Promise<PollResult> {
  const opts = {
    prevState: prevState ?? null,
    nowMs,
    fetchImpl,
    budget,
    activeAdvisoryImpaired,
    prevColo: prevState?.lat_last_colo ?? null,
    openProbeIncident: openProbeInc
      ? {
          incident_id: openProbeInc.incident_id,
          vendor_incident_id: openProbeInc.vendor_incident_id,
          started_at_ms: openProbeInc.started_at_ms,
        }
      : null,
  };
  switch (service.adapter) {
    case "platform_probe":
      return pollPlatformProbe(service, opts);
    case "official_link_only":
      return Promise.resolve({
        slug: service.slug,
        shard: service.shard,
        status: "link_only",
        status_detail: "See official vendor portal (BGP/network metadata tracked)",
        region_summary: {},
        incidents: [],
        etag: null,
        last_modified: null,
        content_sha256: null,
        checked_at_ms: 0,
        latency_ms: null,
        http_status: null,
        not_modified: false,
        failed: false,
        consecutive_failures: 0,
        backoff_until_ms: 0,
        incidents_authoritative: false,
      });
  }
}

const BREACH_AI_DAILY_BUDGET = 6;
const ADVISORY_QUIET_CADENCE_MS = 18 * 60_000;
const INCIDENT_AI_COOLDOWN_MS = 2 * HOUR_MS;

export function pickBreachAiCandidate(
  breaches: readonly BreachRow[],
  skipIds?: ReadonlySet<string>,
): BreachRow | null {
  const eligible = breaches.filter(
    (b) =>
      !b.ai_summary &&
      !(skipIds && skipIds.has(b.breach_id)) &&
      b.is_canadian === 1 &&
      (b.source === "hibp" ||
        b.source === "xposedornot" ||
        b.source === "opc_ca" ||
        b.source === "ransomfeed" ||
        b.source === "ransomware_live" ||
        b.source === "ransomlook_leaks" ||
        b.source === "databreaches" ||
        b.source === "globalnews_ca" ||
        b.source === "ctvnews_ca" ||
        b.source === "mobilesyrup"),
  );
  if (eligible.length === 0) return null;
  const sourceRank = (b: BreachRow): number => {
    if (b.source === "hibp" || b.source === "xposedornot") return 0;
    if (b.source === "opc_ca" || b.source === "ransomlook_leaks") return 1;
    if (
      b.source === "databreaches" ||
      b.source === "globalnews_ca" ||
      b.source === "ctvnews_ca" ||
      b.source === "mobilesyrup"
    ) return 2;
    return 3;
  };
  const sevRank = (s: BreachRow["severity"]): number => {
    if (s === "critical") return 0;
    if (s === "high") return 1;
    if (s === "medium") return 2;
    return 3;
  };
  eligible.sort((a, b) => {
    const sr = sourceRank(a) - sourceRank(b);
    if (sr !== 0) return sr;
    const sv = sevRank(a.severity) - sevRank(b.severity);
    if (sv !== 0) return sv;
    return b.reported_at_ms - a.reported_at_ms;
  });
  return eligible[0];
}

function toHourlyTupleV3(r: HourlyRollupRow): HourlyCacheTupleV3 {
  return [
    r.slug,
    r.hour_bucket_ms,
    r.checks_total,
    r.checks_operational,
    r.checks_degraded,
    r.checks_outage,
    r.checks_maintenance,
    r.checks_unknown,
    r.worst_status,
    r.avg_latency_ms ?? null,
    r.max_latency_ms ?? null,
    r.checks_flap ?? 0,
  ];
}

function fromHourlyTupleV3(t: HourlyCacheTupleV3): HourlyRollupRow {
  return {
    slug: t[0],
    hour_bucket_ms: t[1],
    checks_total: t[2],
    checks_operational: t[3],
    checks_degraded: t[4],
    checks_outage: t[5],
    checks_maintenance: t[6],
    checks_unknown: t[7],
    worst_status: t[8],
    avg_latency_ms: t[9] ?? null,
    max_latency_ms: t[10] ?? null,
    checks_flap: t[11] ?? 0,
  };
}

function mergeHourlyRowsAdditive(
  baseRows: readonly HourlyRollupRow[],
  extraRows: readonly HourlyRollupRow[],
): HourlyRollupRow[] {
  const byKey = new Map<string, HourlyRollupRow>();
  const addRow = (r: HourlyRollupRow) => {
    const key = `${r.slug}::${r.hour_bucket_ms}`;
    const prev = byKey.get(key);
    if (!prev) {
      byKey.set(key, { ...r });
      return;
    }
    const prevLatCnt =
      prev.latency_count ?? (prev.avg_latency_ms !== null && prev.avg_latency_ms !== undefined ? prev.checks_total : 0);
    const prevLatSum =
      prev.latency_sum_ms ??
      (prev.avg_latency_ms !== null && prev.avg_latency_ms !== undefined
        ? prev.avg_latency_ms * prev.checks_total
        : 0);
    const curLatCnt =
      r.latency_count ?? (r.avg_latency_ms !== null && r.avg_latency_ms !== undefined ? r.checks_total : 0);
    const curLatSum =
      r.latency_sum_ms ??
      (r.avg_latency_ms !== null && r.avg_latency_ms !== undefined ? r.avg_latency_ms * r.checks_total : 0);
    const totCnt = prevLatCnt + curLatCnt;
    const totSum = prevLatSum + curLatSum;
    const maxLat =
      prev.max_latency_ms === null || prev.max_latency_ms === undefined
        ? (r.max_latency_ms ?? null)
        : r.max_latency_ms === null || r.max_latency_ms === undefined
          ? prev.max_latency_ms
          : Math.max(prev.max_latency_ms, r.max_latency_ms);
    byKey.set(key, {
      slug: r.slug,
      hour_bucket_ms: r.hour_bucket_ms,
      checks_total: prev.checks_total + r.checks_total,
      checks_operational: prev.checks_operational + r.checks_operational,
      checks_degraded: prev.checks_degraded + r.checks_degraded,
      checks_outage: prev.checks_outage + r.checks_outage,
      checks_maintenance: prev.checks_maintenance + r.checks_maintenance,
      checks_unknown: prev.checks_unknown + r.checks_unknown,
      worst_status:
        STATUS_RANK[r.worst_status] > STATUS_RANK[prev.worst_status]
          ? r.worst_status
          : prev.worst_status,
      avg_latency_ms: totCnt > 0 ? Math.round(totSum / totCnt) : (r.avg_latency_ms ?? prev.avg_latency_ms ?? null),
      max_latency_ms: maxLat,
      checks_flap: (prev.checks_flap ?? 0) + (r.checks_flap ?? 0),
      latency_sum_ms: totSum,
      latency_count: totCnt,
    });
  };
  for (const r of baseRows) addRow(r);
  for (const r of extraRows) addRow(r);
  return [...byKey.values()];
}

/**
 * Runs a single deterministic cron poll tick: quota reservation, shard polling,
 * coalesced D1 persistence, delta-gated R2 publication, retention drain, and
 * quota reconciliation.
 */
export async function runPollTick(
  env: Env,
  scheduledTimeMs: number,
  fetchImpl?: FetchLike,
): Promise<PollTickSummary> {
  const nowMs = Math.trunc(scheduledTimeMs);
  const utcDay = toUtcDay(nowMs);
  const shardCount = Math.max(1, Number.parseInt(env.SHARD_COUNT || "3", 10) || 3);
  const shard = Math.floor(nowMs / SHARD_INTERVAL_MS) % shardCount;

  const reservation = await reserveQuota(
    env.EYEEH_DB,
    utcDay,
    EST_TICK_READS,
    EST_TICK_WRITES,
    EST_TICK_R2_A,
    nowMs,
  );
  if (!reservation.allowed) {
    const summary: PollTickSummary = {
      skipped: true,
      reason: "quota_exceeded",
      shard,
      utcDay,
      polled: 0,
      failed: 0,
      backoffSkipped: 0,
      uploadedCount: 0,
      skippedCount: 0,
      r2ClassA: 0,
      d1Reads: reservation.rowsRead,
      d1Writes: reservation.rowsWritten,
      prunedRows: 0,
    };
    console.log(JSON.stringify({ event: "poll_tick_skipped", ...summary }));
    return summary;
  }

  let actualReads = reservation.rowsRead;
  let actualWrites = reservation.rowsWritten;
  let r2ClassA = 0;
  const uploadedDigests: ArtifactDigestRow[] = [];
  let digestsPersisted = false;
  let reconciledQuota = false;

  try {
    const statesRes = await loadAllServiceStates(env.EYEEH_DB);
    actualReads += statesRes.rowsRead;
    actualWrites += statesRes.rowsWritten;
    const prevStatusesBySlug = new Map<string, CanonicalStatus>(
      statesRes.rows.map((row) => [row.slug, row.status]),
    );
    const statesMap = new Map<string, ServiceStateRow>(
      statesRes.rows.map((row) => [row.slug, row]),
    );
    const priorTickColo = selectTickColo(
      statesRes.rows.map((row) => row.lat_last_colo ?? null),
    );

    const digestsRes = await loadArtifactDigests(env.EYEEH_DB);
    actualReads += digestsRes.rowsRead;
    actualWrites += digestsRes.rowsWritten;
    const existingDigests = new Map<string, ArtifactDigestRow>(
      digestsRes.rows.map((row) => [row.artifact_key, row]),
    );

    const seedRes = await seedMissingServices(env.EYEEH_DB, SERVICES, statesMap, nowMs);
    actualReads += seedRes.rowsRead;
    actualWrites += seedRes.rowsWritten;
    for (const svc of SERVICES) {
      if (svc.adapter === "official_link_only" && !statesMap.has(svc.slug)) {
        statesMap.set(svc.slug, {
          slug: svc.slug,
          shard: svc.shard,
          status: "link_only",
          status_detail: "See official vendor portal",
          region_summary_json: "{}",
          etag: null,
          last_modified: null,
          content_sha256: null,
          last_checked_at_ms: 0,
          last_changed_at_ms: 0,
          consecutive_failures: 0,
          backoff_until_ms: 0,
          last_latency_ms: null,
          last_http_status: null,
        });
      }
    }

    // Load active/recent incidents before polling so openProbeBySlug preserves platform_probe incident IDs across severity shifts.
    let incidentsRes = await loadRecentIncidents(env.EYEEH_DB, nowMs - 90 * DAY_MS, 200);
    actualReads += incidentsRes.rowsRead;
    actualWrites += incidentsRes.rowsWritten;
    const openProbeBySlug = new Map<string, IncidentRow>();
    const openAdvisorySlugs = new Set<string>();
    for (const inc of incidentsRes.rows) {
      if (inc.resolved_at_ms !== null) continue;
      if (inc.source === "vendor_advisory") {
        openAdvisorySlugs.add(inc.slug);
      } else {
        const prev = openProbeBySlug.get(inc.slug);
        if (!prev || inc.started_at_ms < prev.started_at_ms) {
          openProbeBySlug.set(inc.slug, inc);
        }
      }
    }
    const openProbeSlugs = new Set<string>(openProbeBySlug.keys());

    const nowDate = new Date(nowMs);
    const minuteOfHour = nowDate.getUTCMinutes();
    const hourOfDay = nowDate.getUTCHours();
    const isQuarterHour = minuteOfHour % 15 <= 1;
    const isTopOfHour = minuteOfHour <= 1;

    const hasBreachDigests =
      existingDigests.has(computeR2Key("/v1/breaches.json")) &&
      existingDigests.has(computeR2Key("/breaches.xml"));
    const needBreaches =
      (minuteOfHour >= 2 && minuteOfHour <= 9) ||
      (minuteOfHour >= 32 && minuteOfHour <= 39) ||
      !hasBreachDigests;
    const isNetworkWindow = !needBreaches && minuteOfHour >= 12 && !isQuarterHour;
    const isBreachAiWindow = minuteOfHour >= 8 && minuteOfHour <= 9;

    const shardServices = getShardServices(shard);
    const dueServices: ServiceConfig[] = [];
    let backoffSkipped = 0;

    for (const svc of shardServices) {
      if (svc.adapter === "official_link_only") {
        continue;
      }
      const prev = statesMap.get(svc.slug);
      if (prev && prev.backoff_until_ms > nowMs) {
        backoffSkipped += 1;
        continue;
      }
      dueServices.push(svc);
    }

    // Load shared sync state before computing subrequest headroom so advisoryFeeds reflects due feeds only.
    const syncRes = await loadFeedSyncStates(env.EYEEH_DB);
    actualReads += syncRes.rowsRead;
    actualWrites += syncRes.rowsWritten;
    const syncMap = new Map(syncRes.rows.map((r) => [r.feed_key, r]));

    const advisoryServices = shardServices.filter((svc) => svc.advisory_config !== null);
    const dueAdvisoryServices = advisoryServices.filter((svc) => {
      if (openAdvisorySlugs.has(svc.slug) || openProbeSlugs.has(svc.slug)) return true;
      const prevAdv = syncMap.get(`adv:${svc.slug}`);
      if (!prevAdv) return true;
      return nowMs - prevAdv.last_synced_at_ms >= ADVISORY_QUIET_CADENCE_MS;
    });
    const probeTargets = dueServices.reduce(
      (sum, svc) => sum + (svc.probe_config?.secondary_url ? 2 : 1),
      0,
    );
    const iodaFallback = dueServices.some((svc) => svc.probe_type === "bgp_as_overview") ? 1 : 0;
    const breachSubrequests = needBreaches ? (minuteOfHour % 30 <= 1 ? 10 : 12) : 0;
    const networkSubrequests = isNetworkWindow ? 8 : 0;
    const { reserved: reservedSubrequests } = computeExtraSubrequestBudget({
      probeTargets,
      iodaFallback,
      advisoryFeeds: dueAdvisoryServices.length,
      breachSubrequests,
      networkSubrequests,
    });
    const subrequestBudget = createSubrequestBudget(reservedSubrequests);

    const pollResults = await mapWithConcurrency(
      dueServices,
      MAX_CONCURRENCY,
      (svc) => {
        const prev = statesMap.get(svc.slug);
        const effectivePrev =
          prev && !prev.lat_last_colo && priorTickColo
            ? { ...prev, lat_last_colo: priorTickColo }
            : prev;
        return pollByAdapter(
          svc,
          effectivePrev,
          nowMs,
          fetchImpl,
          subrequestBudget,
          openAdvisorySlugs.has(svc.slug),
          openProbeBySlug.get(svc.slug),
        );
      },
    );

    // Stamp modal Worker colo across polled services, reconcile non-CF colo-shift latency EWMA,
    // and apply 1-tick probe-vantage hold if triggered.
    const tickColo = selectTickColo(pollResults.map((r) => r.colo));
    reconcileTickLatencyModels(
      pollResults,
      statesMap,
      SERVICES_BY_SLUG,
      openAdvisorySlugs,
      tickColo,
    );

    const vantageEval = detectAndApplyVantageHold(
      (shard % 3) as 0 | 1 | 2,
      pollResults.map((r) => {
        const svc = SERVICES_BY_SLUG.get(r.slug);
        const prev = statesMap.get(r.slug);
        return {
          slug: r.slug,
          status: r.status,
          failure_class: r.failure_class ?? "none",
          consecutive_failures: r.consecutive_failures,
          primary_asn: svc ? (getPrimaryOriginAsn(svc.network.asns)?.asn ?? null) : null,
          prev_status: prev?.status ?? null,
          prev_consecutive_failures: prev?.consecutive_failures ?? 0,
          prev_vantage_holds: prev?.held_ticks ?? 0,
        };
      }),
    );

    for (const r of pollResults) {
      const dec = vantageEval.decisionsBySlug.get(r.slug);
      if (!dec) continue;
      if (dec.hold) {
        const prev = statesMap.get(r.slug);
        r.status = dec.status;
        r.consecutive_failures = dec.consecutive_failures;
        r.consecutive_successes = prev?.consecutive_successes ?? 0;
        r.first_failure_at_ms = prev?.first_failure_at_ms ?? null;
        r.recovery_started_at_ms = prev?.recovery_started_at_ms ?? null;
        r.latency_ms = null;
        r.failure_class = "vantage_hold";
        r.probe_phase = "held";
        r.held_ticks = dec.next_vantage_holds;
        r.incidents = [];
        r.incidents_authoritative = false;
        r.status_detail = "Probe vantage network anomaly held (1 tick max); awaiting confirmation";
      } else {
        r.held_ticks = dec.next_vantage_holds;
      }
    }

    const persistRes = await persistShardResults(
      env.EYEEH_DB,
      statesMap,
      pollResults,
      nowMs,
      openProbeSlugs,
    );
    actualReads += persistRes.rowsRead;
    actualWrites += persistRes.rowsWritten;

    // Dual-signal vendor status-page advisories (6m when active, 18m when quiet; conditional GET + SHA-256 skip).
    const advisoryResults = await mapWithConcurrency(
      dueAdvisoryServices,
      MAX_CONCURRENCY,
      (svc) => {
        const prevAdv = syncMap.get(`adv:${svc.slug}`);
        return pollVendorAdvisory(svc, {
          etag: prevAdv?.etag ?? null,
          lastModified: prevAdv?.last_modified ?? null,
          contentSha256: prevAdv?.content_sha256 ?? null,
          nowMs,
          fetchImpl,
        });
      },
    );
    const advSyncUpdates: FeedSyncStateRow[] = [];
    for (const advRes of advisoryResults) {
      if (!advRes.fetched || advRes.failed) continue;
      const feedKey = `adv:${advRes.slug}`;
      const prevAdv = syncMap.get(feedKey);
      const nextRow: FeedSyncStateRow = {
        feed_key: feedKey,
        etag: advRes.etag ?? prevAdv?.etag ?? null,
        last_modified: advRes.lastModified ?? prevAdv?.last_modified ?? null,
        content_sha256: advRes.contentSha256 ?? prevAdv?.content_sha256 ?? null,
        last_synced_at_ms: nowMs,
        last_status: advRes.httpStatus ?? prevAdv?.last_status ?? 200,
      };
    if (
        !prevAdv ||
        prevAdv.etag !== nextRow.etag ||
        prevAdv.last_modified !== nextRow.last_modified ||
        prevAdv.content_sha256 !== nextRow.content_sha256 ||
        prevAdv.last_status !== nextRow.last_status ||
        nowMs - prevAdv.last_synced_at_ms >= ADVISORY_QUIET_CADENCE_MS
      ) {
        advSyncUpdates.push(nextRow);
        syncMap.set(feedKey, nextRow);
      }
    }
    if (advSyncUpdates.length > 0) {
      const advSyncUp = await upsertFeedSyncStates(env.EYEEH_DB, advSyncUpdates);
      actualReads += advSyncUp.rowsRead;
      actualWrites += advSyncUp.rowsWritten;
    }

    const advPersistRes = await persistVendorAdvisories(
      env.EYEEH_DB,
      advisoryResults,
      nowMs,
      openAdvisorySlugs,
    );
    actualReads += advPersistRes.rowsRead;
    actualWrites += advPersistRes.rowsWritten;

    let failedCount = 0;
    for (const result of pollResults) {
      if (result.failed) {
        failedCount += 1;
      }
      const nextState =
        persistRes.updatedStates.get(result.slug) ??
        computeNextServiceStateRow(statesMap.get(result.slug), result, nowMs).row;
      statesMap.set(result.slug, nextState);
    }

    if (persistRes.incidentsMutated || advPersistRes.incidentsMutated) {
      incidentsRes = await loadRecentIncidents(env.EYEEH_DB, nowMs - 90 * DAY_MS, 200);
      actualReads += incidentsRes.rowsRead;
      actualWrites += incidentsRes.rowsWritten;
    }

    // Event-driven Cloudflare Workers AI outage analysis (0 neurons on quiet ticks, <=25/day).
    let aiUpdatedThisTick = false;
    if (env.AI) {
      let aiDoneThisTick = 0;
      for (const inc of incidentsRes.rows) {
        if (aiDoneThisTick >= MAX_AI_CALLS_PER_TICK) break;
        if (inc.resolved_at_ms !== null) continue;
        const sourceHash = await computeIncidentSourceHash(inc);
        let existingHash: string | null = null;
        if (inc.ai_analysis_json) {
          try {
            existingHash = (JSON.parse(inc.ai_analysis_json) as { source_hash?: string }).source_hash ?? null;
          } catch {
            existingHash = null;
          }
        }
        if (existingHash === sourceHash) continue;
        if (
          inc.ai_analyzed_at_ms !== null &&
          inc.ai_analyzed_at_ms !== undefined &&
          nowMs - inc.ai_analyzed_at_ms < INCIDENT_AI_COOLDOWN_MS
        ) {
          continue;
        }
        const aiQuota = await reserveAiQuota(env.EYEEH_DB, utcDay, 1, nowMs);
        actualReads += aiQuota.rowsRead;
        actualWrites += aiQuota.rowsWritten;
        if (!aiQuota.allowed) break;
        aiDoneThisTick += 1;
        let analysis: Awaited<ReturnType<typeof analyzeIncidentWithAi>> = null;
        try {
          analysis = await analyzeIncidentWithAi(
            env.AI,
            SERVICES_BY_SLUG.get(inc.slug),
            inc,
            sourceHash,
            nowMs,
          );
        } catch {
          analysis = null;
        }
        if (analysis) {
          const jsonStr = JSON.stringify(analysis);
          const upd = await updateIncidentAiAnalysis(env.EYEEH_DB, inc.incident_id, jsonStr, nowMs);
          actualReads += upd.rowsRead;
          actualWrites += upd.rowsWritten;
          inc.ai_analysis_json = jsonStr;
          inc.ai_analyzed_at_ms = nowMs;
          aiUpdatedThisTick = true;
        } else {
          // Stamp attempt timestamp without overwriting any prior valid ai_analysis_json so failures cool down 2h.
          const upd = await updateIncidentAiAnalysis(env.EYEEH_DB, inc.incident_id, null, nowMs);
          actualReads += upd.rowsRead;
          actualWrites += upd.rowsWritten;
          inc.ai_analyzed_at_ms = nowMs;
        }
      }
    }

    // Scheduled Canadian & global breach / cyber advisory sync (<=3 feeds/tick at :02-:09 & :32-:39 or cold start).
    let needBreachPublish = !hasBreachDigests;
    let breachRows = [] as Awaited<ReturnType<typeof loadRecentBreaches>>["rows"];
    let dedupedBreaches: DeduplicatedBreach[] = [];
    let feedSyncRows: FeedSyncStateRow[] = [...syncMap.values()];
    if (needBreaches) {
      // Keep worst-case external subrequests strictly <= 40/50 via hoisted SubrequestBudget
      // and avoid parsing multi-MiB bulk catalogs on :00 top-of-hour ticks.
      const maxBreachBatch = minuteOfHour % 30 <= 1 ? 2 : 3;
      const allowLargeCatalogs = !isTopOfHour;
      const prevRl = syncMap.get("ransomlook_leaks");
      let enrichedRlIds: Set<string> | undefined;
      if (!prevRl || nowMs - prevRl.last_synced_at_ms >= 6 * 60 * 60_000) {
        const enrichedRes = await loadEnrichedRansomLookIds(env.EYEEH_DB);
        actualReads += enrichedRes.rowsRead;
        actualWrites += enrichedRes.rowsWritten;
        enrichedRlIds = new Set(enrichedRes.rows.map((r) => r.breach_id));
      }
      const fetchedBreaches = await fetchDueCanadianBreachFeeds(
        syncMap,
        nowMs,
        fetchImpl,
        maxBreachBatch,
        enrichedRlIds,
        allowLargeCatalogs,
      );
      if (fetchedBreaches.breaches.length > 0) {
        const bUp = await upsertBreaches(env.EYEEH_DB, fetchedBreaches.breaches);
        actualReads += bUp.rowsRead;
        actualWrites += bUp.rowsWritten;
      }
      if (fetchedBreaches.syncUpdates.length > 0) {
        const sUp = await upsertFeedSyncStates(env.EYEEH_DB, fetchedBreaches.syncUpdates);
        actualReads += sUp.rowsRead;
        actualWrites += sUp.rowsWritten;
        for (const upd of fetchedBreaches.syncUpdates) {
          syncMap.set(upd.feed_key, upd);
        }
      }
      feedSyncRows = [...syncMap.values()];
      needBreachPublish =
        !hasBreachDigests ||
        fetchedBreaches.breaches.length > 0 ||
        fetchedBreaches.syncUpdates.length > 0;

      if (needBreachPublish) {
        const loadedBreaches = await loadRecentBreaches(env.EYEEH_DB, 250);
        actualReads += loadedBreaches.rowsRead;
        actualWrites += loadedBreaches.rowsWritten;
        breachRows = loadedBreaches.rows;
        dedupedBreaches = deduplicateBreaches(breachRows);

        if (env.AI && isBreachAiWindow && dedupedBreaches.length > 0) {
          const breachQuotaCheck = await loadTodayQuotaUsage(env.EYEEH_DB, utcDay);
          actualReads += breachQuotaCheck.rowsRead;
          actualWrites += breachQuotaCheck.rowsWritten;
          const breachCooldownCache = await loadPollCache(env.EYEEH_DB, BREACH_AI_COOLDOWN_KEY);
          actualReads += breachCooldownCache.rowsRead;
          actualWrites += breachCooldownCache.rowsWritten;
          const activeCooldowns: Record<string, number> = {};
          const cooldownIds = new Set<string>();
          if (breachCooldownCache.row) {
            try {
              const parsed = JSON.parse(breachCooldownCache.row.payload_json) as Record<string, unknown>;
              for (const [bid, exp] of Object.entries(parsed)) {
                if (typeof exp === "number" && exp > nowMs) {
                  activeCooldowns[bid] = exp;
                  cooldownIds.add(bid);
                }
              }
            } catch {
              // Ignore malformed cooldown cache.
            }
          }
          const candidate =
            breachQuotaCheck.aiCalls < BREACH_AI_DAILY_BUDGET
              ? pickBreachAiCandidate(
                  dedupedBreaches.map((entry) => entry.row),
                  cooldownIds,
                )
              : null;
          if (candidate) {
            const aiQuota = await reserveAiQuota(env.EYEEH_DB, utcDay, 1, nowMs);
            actualReads += aiQuota.rowsRead;
            actualWrites += aiQuota.rowsWritten;
            if (aiQuota.allowed) {
              let summary: string | null = null;
              try {
                summary = await analyzeBreachWithAi(env.AI, candidate);
              } catch {
                summary = null;
              }
              if (summary) {
                const upd = await updateBreachAiSummary(env.EYEEH_DB, candidate.breach_id, summary, nowMs);
                actualReads += upd.rowsRead;
                actualWrites += upd.rowsWritten;
                candidate.ai_summary = summary;
              } else if (breachCooldownCache.available) {
                activeCooldowns[candidate.breach_id] = nowMs + INCIDENT_AI_COOLDOWN_MS;
                const prunedCooldowns = Object.fromEntries(
                  Object.entries(activeCooldowns)
                    .sort((a, b) => b[1] - a[1])
                    .slice(0, 50),
                );
                const cdSave = await upsertPollCache(
                  env.EYEEH_DB,
                  BREACH_AI_COOLDOWN_KEY,
                  JSON.stringify(prunedCooldowns),
                  nowMs,
                );
                actualReads += cdSave.rowsRead;
                actualWrites += cdSave.rowsWritten;
              }
            }
          }
        }
      }
    }

    // Scheduled Canadian ISP BGP, DNS/DNSSEC, IXP & outage telemetry sync (staggered away from :00-:05 and quarter-hour ticks).
    const hasNetworkDigests =
      existingDigests.has(computeR2Key("/v1/network-ca.json")) &&
      existingDigests.has(computeR2Key("/network.xml"));
    let networkDidWork = !hasNetworkDigests;
    let needNetworkPublish = !hasNetworkDigests;
    let networkIsps: NetworkIspStateRow[] = [];
    let networkDns: NetworkDnsStateRow[] = [];
    let networkEvents = [] as Awaited<ReturnType<typeof loadRecentNetworkEvents>>["rows"];
    let networkMeta = [] as Awaited<ReturnType<typeof loadNetworkMeta>>["rows"];
    let networkSyncRows: FeedSyncStateRow[] = feedSyncRows;
    let statusNetworkIsps: NetworkIspStateRow[] = [];
    let statusNetworkDns: NetworkDnsStateRow[] = [];
    let vendorDnsMetaRow: NetworkMetaRow | null = null;

    if (isNetworkWindow || !hasNetworkDigests) {
      const ispLoad = await loadNetworkIspStates(env.EYEEH_DB);
      actualReads += ispLoad.rowsRead;
      actualWrites += ispLoad.rowsWritten;
      const ispMap = new Map(ispLoad.rows.map((r) => [r.asn, r]));

      let metaMap: Map<string, NetworkMetaRow> | null = null;
      if (isNetworkWindow) {
        const preMetaLoad = await loadNetworkMeta(env.EYEEH_DB);
        actualReads += preMetaLoad.rowsRead;
        actualWrites += preMetaLoad.rowsWritten;
        metaMap = new Map(preMetaLoad.rows.map((m) => [m.meta_key, m]));

        const fetchedNet = await fetchDueCanadianNetworkHealth(syncMap, ispMap, nowMs, fetchImpl, metaMap);
        if (fetchedNet.ispUpdates.length > 0) {
          const up = await upsertNetworkIspStates(env.EYEEH_DB, fetchedNet.ispUpdates);
          actualReads += up.rowsRead;
          actualWrites += up.rowsWritten;
          const changedSet = new Set(up.changedAsns);
          for (const r of fetchedNet.ispUpdates) {
            if (changedSet.has(r.asn)) {
              ispMap.set(r.asn, r);
            }
          }
          if (up.changedAsns.length > 0 || up.rowsWritten > 0) {
            networkDidWork = true;
          }
        }
        if (fetchedNet.dnsUpdates.length > 0) {
          const up = await upsertNetworkDnsStates(env.EYEEH_DB, fetchedNet.dnsUpdates);
          actualReads += up.rowsRead;
          actualWrites += up.rowsWritten;
          networkDidWork = true;
        }
        if (fetchedNet.eventUpdates.length > 0) {
          const up = await upsertNetworkEvents(env.EYEEH_DB, fetchedNet.eventUpdates);
          actualReads += up.rowsRead;
          actualWrites += up.rowsWritten;
          networkDidWork = true;
        }
        if (fetchedNet.metaUpdates.length > 0) {
          const up = await upsertNetworkMeta(env.EYEEH_DB, fetchedNet.metaUpdates);
          actualReads += up.rowsRead;
          actualWrites += up.rowsWritten;
          for (const m of fetchedNet.metaUpdates) metaMap.set(m.meta_key, m);
          networkDidWork = true;
        }
        if (fetchedNet.syncUpdates.length > 0) {
          const up = await upsertFeedSyncStates(env.EYEEH_DB, fetchedNet.syncUpdates);
          actualReads += up.rowsRead;
          actualWrites += up.rowsWritten;
          for (const s of fetchedNet.syncUpdates) {
            syncMap.set(s.feed_key, s);
          }
          networkDidWork = true;
        }

        // Optional Cloudflare Radar CA sync (runs hourly only when RADAR_API_TOKEN is provisioned and network batch was idle).
        const prevRadar = syncMap.get("net_radar_ca");
        const radarDue = !prevRadar || nowMs - prevRadar.last_synced_at_ms >= 60 * 60_000;
        if (env.RADAR_API_TOKEN && fetchedNet.fetchCount === 0 && radarDue) {
          const radarRes = await fetchRadarCaSummary(env.RADAR_API_TOKEN, nowMs, fetchImpl);
          const radarMetaRow: NetworkMetaRow = {
            meta_key: "radar_ca_summary",
            payload_json: JSON.stringify(radarRes.summary),
            updated_at_ms: nowMs,
          };
          const rmUp = await upsertNetworkMeta(env.EYEEH_DB, [radarMetaRow]);
          actualReads += rmUp.rowsRead;
          actualWrites += rmUp.rowsWritten;
          metaMap.set(radarMetaRow.meta_key, radarMetaRow);
          if (radarRes.events.length > 0) {
            const reUp = await upsertNetworkEvents(env.EYEEH_DB, radarRes.events);
            actualReads += reUp.rowsRead;
            actualWrites += reUp.rowsWritten;
          }
          if (radarRes.succeededDatasources.length > 0) {
            const activeByDs = new Map<string, string[]>();
            for (const ev of radarRes.events) {
              if (ev.ended_at_ms !== null) continue;
              let list = activeByDs.get(ev.datasource);
              if (!list) {
                list = [];
                activeByDs.set(ev.datasource, list);
              }
              list.push(ev.event_id);
            }
            const recUp = await reconcileVanishedRadarEvents(
              env.EYEEH_DB,
              radarRes.succeededDatasources,
              activeByDs,
              nowMs,
            );
            actualReads += recUp.rowsRead;
            actualWrites += recUp.rowsWritten;
          }
          const radarSyncRow: FeedSyncStateRow = {
            feed_key: "net_radar_ca",
            etag: null,
            last_modified: null,
            content_sha256: null,
            last_synced_at_ms: nowMs,
            last_status: radarRes.summary.status === "active" ? 200 : 0,
          };
          const rsUp = await upsertFeedSyncStates(env.EYEEH_DB, [radarSyncRow]);
          actualReads += rsUp.rowsRead;
          actualWrites += rsUp.rowsWritten;
          syncMap.set("net_radar_ca", radarSyncRow);
          networkDidWork = true;
        } else if (fetchedNet.fetchCount === 0) {
          // Staggered idle-slot DoH + DNSSEC validation across 4 vendor hostnames when core network batch is idle.
          const quotaCheck = await loadTodayQuotaUsage(env.EYEEH_DB, utcDay);
          actualReads += quotaCheck.rowsRead;
          actualWrites += quotaCheck.rowsWritten;
          if (quotaCheck.d1Writes < 23_000) {
            const dohRes = await probeDueVendorDnsBatch(metaMap.get(VENDOR_DNS_META_KEY), nowMs, fetchImpl);
            if (dohRes.updatedMeta !== null) {
              const vmUp = await upsertNetworkMeta(env.EYEEH_DB, [dohRes.updatedMeta]);
              actualReads += vmUp.rowsRead;
              actualWrites += vmUp.rowsWritten;
              metaMap.set(dohRes.updatedMeta.meta_key, dohRes.updatedMeta);
              networkDidWork = true;
            }
          }
        }
      }

      statusNetworkIsps = [...ispMap.values()].sort((a, b) => a.asn - b.asn);
      if (networkDidWork) {
        needNetworkPublish = true;
        networkSyncRows = [...syncMap.values()];
        networkIsps = statusNetworkIsps;
        const [freshDns, freshEvents] = await Promise.all([
          loadNetworkDnsStates(env.EYEEH_DB),
          loadRecentNetworkEvents(env.EYEEH_DB, 60),
        ]);
        for (const r of [freshDns, freshEvents]) {
          actualReads += r.rowsRead;
          actualWrites += r.rowsWritten;
        }
        networkDns = freshDns.rows;
        statusNetworkDns = freshDns.rows;
        networkEvents = freshEvents.rows;
        if (metaMap) {
          networkMeta = [...metaMap.values()];
          vendorDnsMetaRow = metaMap.get(VENDOR_DNS_META_KEY) ?? null;
        } else {
          const freshMeta = await loadNetworkMeta(env.EYEEH_DB);
          actualReads += freshMeta.rowsRead;
          actualWrites += freshMeta.rowsWritten;
          networkMeta = freshMeta.rows;
          vendorDnsMetaRow = freshMeta.rows.find((m) => m.meta_key === VENDOR_DNS_META_KEY) ?? null;
        }
      } else {
        const dnsOnly = await loadNetworkDnsStates(env.EYEEH_DB);
        actualReads += dnsOnly.rowsRead;
        actualWrites += dnsOnly.rowsWritten;
        statusNetworkDns = dnsOnly.rows;
        vendorDnsMetaRow = metaMap?.get(VENDOR_DNS_META_KEY) ?? null;
      }
    } else {
      // Lightweight read for publish-time accuracy corroboration (offset by Tier B eliminating current-hour rollup reads).
      const [ispLoad, dnsLoad, vendorMetaLoad] = await Promise.all([
        loadNetworkIspStates(env.EYEEH_DB),
        loadNetworkDnsStates(env.EYEEH_DB),
        loadNetworkMetaByKey(env.EYEEH_DB, VENDOR_DNS_META_KEY),
      ]);
      for (const r of [ispLoad, dnsLoad, vendorMetaLoad]) {
        actualReads += r.rowsRead;
        actualWrites += r.rowsWritten;
      }
      statusNetworkIsps = ispLoad.rows;
      statusNetworkDns = dnsLoad.rows;
      vendorDnsMetaRow = vendorMetaLoad.row;
    }

    const vendorDnsSnapshot = parseVendorDnsSnapshot(vendorDnsMetaRow?.payload_json);
    const vendorDnsBySlug = new Map<string, VendorDnsHealthEntry>(
      Object.entries(vendorDnsSnapshot.entries),
    );
    feedSyncRows = [...syncMap.values()];

  // Tier B: poll_cache v3 holds completed past 23 hours (patched in-memory on hour rollover);
  // live current-hour rollups come straight from service_state hr_* accumulators (0 extra D1 reads).
  const currentBucketMs = toHourBucketMs(nowMs);
  const minWindowBucketMs = currentBucketMs - 23 * HOUR_MS;
  const cacheLoad = await loadPollCache(env.EYEEH_DB, HOURLY_CACHE_KEY);
  actualReads += cacheLoad.rowsRead;
  actualWrites += cacheLoad.rowsWritten;

  let pastCompletedRows: HourlyRollupRow[] | null = null;
  let cacheDirty = false;
  if (cacheLoad.row) {
    try {
      const parsed = JSON.parse(cacheLoad.row.payload_json) as {
        v?: unknown;
        end_bucket_ms?: unknown;
        tuples?: unknown;
      };
      if (
        parsed.v === 3 &&
        Array.isArray(parsed.tuples) &&
        (parsed.end_bucket_ms === currentBucketMs || parsed.end_bucket_ms === currentBucketMs - HOUR_MS)
      ) {
        const decoded = (parsed.tuples as HourlyCacheTupleV3[])
          .map(fromHourlyTupleV3)
          .filter((row) => row.hour_bucket_ms >= minWindowBucketMs && row.hour_bucket_ms < currentBucketMs);
        if (parsed.end_bucket_ms === currentBucketMs - HOUR_MS) {
          cacheDirty = true;
        }
        const prevBucketMs = currentBucketMs - HOUR_MS;
        if (minuteOfHour <= 7 && prevBucketMs >= minWindowBucketMs) {
          // Self-heal the just-completed hour bucket from D1 during the :00-:07 rollover window
          // so any shard flush aborted before poll_cache upsert recovers within 2 minutes.
          const prevBucketDb = await loadHourlyRollupsForBucket(env.EYEEH_DB, prevBucketMs);
          actualReads += prevBucketDb.rowsRead;
          actualWrites += prevBucketDb.rowsWritten;
          const olderDecoded = decoded.filter((row) => row.hour_bucket_ms < prevBucketMs);
          const olderFlushed = persistRes.flushedHourlyRows.filter(
            (row) => row.hour_bucket_ms >= minWindowBucketMs && row.hour_bucket_ms < prevBucketMs,
          );
          const prevBucketCachedCount = decoded.filter((row) => row.hour_bucket_ms === prevBucketMs).length;
          pastCompletedRows = mergeHourlyRowsAdditive(
            mergeHourlyRowsAdditive(olderDecoded, olderFlushed),
            prevBucketDb.rows,
          );
          if (prevBucketDb.rows.length > 0 || prevBucketCachedCount > 0 || olderFlushed.length > 0) {
            cacheDirty = true;
          }
        } else {
          const flushedPast = persistRes.flushedHourlyRows.filter(
            (row) => row.hour_bucket_ms >= minWindowBucketMs && row.hour_bucket_ms < currentBucketMs,
          );
          if (flushedPast.length > 0) {
            pastCompletedRows = mergeHourlyRowsAdditive(decoded, flushedPast);
            cacheDirty = true;
          } else {
            pastCompletedRows = decoded;
          }
        }
      }
    } catch {
      pastCompletedRows = null;
    }
  }

  let hourlyRows: HourlyRollupRow[];
  const bufferedRows = extractBufferedHourlyRows(statesMap.values(), minWindowBucketMs);
  if (pastCompletedRows !== null) {
    if (cacheDirty && cacheLoad.available) {
      const sortedPast = [...pastCompletedRows].sort((a, b) =>
        a.hour_bucket_ms !== b.hour_bucket_ms
          ? a.hour_bucket_ms - b.hour_bucket_ms
          : a.slug.localeCompare(b.slug),
      );
      const tuples = sortedPast.map(toHourlyTupleV3);
      const cacheSave = await upsertPollCache(
        env.EYEEH_DB,
        HOURLY_CACHE_KEY,
        JSON.stringify({ v: 3, end_bucket_ms: currentBucketMs, tuples }),
        nowMs,
      );
      actualReads += cacheSave.rowsRead;
      actualWrites += cacheSave.rowsWritten;
    }
    hourlyRows = mergeHourlyRowsAdditive(pastCompletedRows, bufferedRows);
  } else {
    const hourlyResDb = await loadHourlyRollups24h(env.EYEEH_DB, minWindowBucketMs);
    actualReads += hourlyResDb.rowsRead;
    actualWrites += hourlyResDb.rowsWritten;
    const completedDbRows = hourlyResDb.rows
      .filter((row) => row.hour_bucket_ms < currentBucketMs)
      .sort((a, b) =>
        a.hour_bucket_ms !== b.hour_bucket_ms
          ? a.hour_bucket_ms - b.hour_bucket_ms
          : a.slug.localeCompare(b.slug),
      );
    hourlyRows = mergeHourlyRowsAdditive(hourlyResDb.rows, bufferedRows);
    if (cacheLoad.available) {
      const tuples = completedDbRows.map(toHourlyTupleV3);
      const cacheSave = await upsertPollCache(
        env.EYEEH_DB,
        HOURLY_CACHE_KEY,
        JSON.stringify({ v: 3, end_bucket_ms: currentBucketMs, tuples }),
        nowMs,
      );
      actualReads += cacheSave.rowsRead;
      actualWrites += cacheSave.rowsWritten;
    }
  }
  const hourlyRes = { rows: hourlyRows };

  const needHistory24h =
    isQuarterHour ||
    persistRes.statusChanged ||
    !existingDigests.has(computeR2Key("/v1/history-24h.json"));
  // Refresh daily rollups & 90d snapshot every 3 hours (00:00 UTC midnight fold + 03:46..21:46 on lightest Shard 2 + cold start).
  const needHistory90d =
    (hourOfDay === 0 && isTopOfHour) ||
    (hourOfDay > 0 && hourOfDay % 3 === 0 && (minuteOfHour === 46 || minuteOfHour === 47)) ||
    !existingDigests.has(computeR2Key("/v1/history-90d.json"));

  let dailyRows = [] as Awaited<ReturnType<typeof loadDailyRollups90d>>["rows"];
  if (needHistory90d) {
    // At 00:00-00:01 UTC, also fold the final 23:02-23:58 UTC checks into yesterday's rollup.
    if (hourOfDay === 0 && isTopOfHour) {
      const prevRefreshRes = await refreshDailyRollups(
        env.EYEEH_DB,
        toUtcDay(nowMs - DAY_MS),
        nowMs,
      );
      actualReads += prevRefreshRes.rowsRead;
      actualWrites += prevRefreshRes.rowsWritten;
    }

    const refreshRes = await refreshDailyRollups(env.EYEEH_DB, utcDay, nowMs);
    actualReads += refreshRes.rowsRead;
    actualWrites += refreshRes.rowsWritten;

    const dailyRes = await loadDailyRollups90d(env.EYEEH_DB, toUtcDay(nowMs - 90 * DAY_MS));
    actualReads += dailyRes.rowsRead;
    actualWrites += dailyRes.rowsWritten;
    dailyRows = dailyRes.rows;
  }

  // Compute publish-time AccuracySnapshot once and persist incident corroboration &
  // state_transitions confidence scores before serializing status.json / incidents.json.
  const accuracySnap = computeStatusAccuracySnapshot({
    catalog: CATALOG,
    states: statesMap,
    incidents: incidentsRes.rows,
    generatedAtMs: nowMs,
    feedSyncStates: feedSyncRows,
    vendorDnsBySlug,
    networkIsps: statusNetworkIsps,
    networkDns: statusNetworkDns,
    vantage: vantageEval.vantage,
  });

  const incidentCorrUpdates: IncidentCorroborationUpdate[] = [];
  let publicCorroborationChanged = false;
  for (const inc of incidentsRes.rows) {
    if (inc.resolved_at_ms !== null) continue;
    const assessment = accuracySnap.assessmentsBySlug.get(inc.slug);
    if (!assessment) continue;
    const nextLevel = assessment.confidence.level;
    const nextCause = assessment.suspected_cause?.label ?? null;
    const nextCorrJson = JSON.stringify({
      score: assessment.confidence.score,
      independent: assessment.confidence.independent,
      of: assessment.confidence.of,
      ca_reachability: assessment.ca_reachability,
      cause_type: assessment.suspected_cause?.type ?? null,
      cause_key: assessment.suspected_cause?.key ?? null,
      cluster_id: assessment.suspected_cause?.cluster_id ?? null,
    });
    const publicFieldChanged =
      (inc.confidence_level ?? null) !== nextLevel ||
      (inc.suspected_cause ?? null) !== nextCause;
    if (publicFieldChanged || (inc.corroboration_json ?? null) !== nextCorrJson) {
      if (publicFieldChanged) {
        publicCorroborationChanged = true;
      }
      incidentCorrUpdates.push({
        incident_id: inc.incident_id,
        confidence_level: nextLevel,
        suspected_cause: nextCause,
        corroboration_json: nextCorrJson,
      });
      inc.confidence_level = nextLevel;
      inc.suspected_cause = nextCause;
      inc.corroboration_json = nextCorrJson;
    }
  }
  if (incidentCorrUpdates.length > 0) {
    const corrUp = await updateIncidentCorroboration(env.EYEEH_DB, incidentCorrUpdates);
    actualReads += corrUp.rowsRead;
    actualWrites += corrUp.rowsWritten;
  }

  if (persistRes.changedSlugs.length > 0) {
    const transitionUpdates: TransitionConfidenceUpdate[] = [];
    for (const ch of persistRes.changedSlugs) {
      const assessment = accuracySnap.assessmentsBySlug.get(ch.slug);
      if (!assessment) continue;
      transitionUpdates.push({
        slug: ch.slug,
        observedAtMs: ch.observedAtMs,
        confidenceScore: assessment.confidence.score,
      });
    }
    if (transitionUpdates.length > 0) {
      const trUp = await updateTransitionConfidenceScores(env.EYEEH_DB, transitionUpdates);
      actualReads += trUp.rowsRead;
      actualWrites += trUp.rowsWritten;
    }
  }

  const incidentsChanged =
    persistRes.incidentsMutated || advPersistRes.incidentsMutated || aiUpdatedThisTick;
  let maxIncidentUpdatedMs = 0;
  for (const inc of incidentsRes.rows) {
    if (inc.updated_at_ms > maxIncidentUpdatedMs) {
      maxIncidentUpdatedMs = inc.updated_at_ms;
    }
    if (
      inc.ai_analysis_json &&
      inc.ai_analyzed_at_ms !== null &&
      inc.ai_analyzed_at_ms !== undefined &&
      inc.ai_analyzed_at_ms > maxIncidentUpdatedMs
    ) {
      maxIncidentUpdatedMs = inc.ai_analyzed_at_ms;
    }
  }

  const watermarkLoad = await loadPollCache(env.EYEEH_DB, ARTIFACT_WATERMARK_CACHE_KEY);
  actualReads += watermarkLoad.rowsRead;
  actualWrites += watermarkLoad.rowsWritten;
  let checkedIncMs = 0;
  const checkedBadgeMs: Record<string, number> = {};
  if (watermarkLoad.row) {
    try {
      const parsed = JSON.parse(watermarkLoad.row.payload_json) as {
        inc_ms?: unknown;
        badges?: unknown;
      };
      if (typeof parsed.inc_ms === "number" && Number.isFinite(parsed.inc_ms) && parsed.inc_ms > 0) {
        checkedIncMs = Math.trunc(parsed.inc_ms);
      }
      if (parsed.badges && typeof parsed.badges === "object" && !Array.isArray(parsed.badges)) {
        for (const [k, v] of Object.entries(parsed.badges as Record<string, unknown>)) {
          if (typeof v === "number" && Number.isFinite(v) && v > 0) {
            checkedBadgeMs[k] = Math.trunc(v);
          }
        }
      }
    } catch {
      // Ignore malformed watermark cache row.
    }
  }

  const needIncidentArtifact = (
    digest: ArtifactDigestRow | undefined,
    expectedContentType: string,
    expectedCacheControl: string,
    extraChanged = false,
  ): boolean => {
    const settledMs = digest ? Math.max(digest.published_at_ms, checkedIncMs) : 0;
    return (
      incidentsChanged ||
      extraChanged ||
      isTopOfHour ||
      !digest ||
      settledMs < maxIncidentUpdatedMs ||
      digest.cache_control !== expectedCacheControl ||
      digest.content_type !== expectedContentType
    );
  };

  const incidentsKey = computeR2Key("/v1/incidents.json");
  const atomKey = computeR2Key("/feed.xml");
  const rssKey = computeR2Key("/rss.xml");
  const catalogKey = computeR2Key("/v1/catalog.json");

  const artifacts: PublishArtifactItem[] = [
    {
      key: computeR2Key("/v1/status.json"),
      body: JSON.stringify(
        buildStatusJson({
          catalog: CATALOG,
          states: statesMap,
          incidents: incidentsRes.rows,
          hourly24h: hourlyRes.rows,
          generatedAtMs: nowMs,
          feedSyncStates: feedSyncRows,
          vendorDnsBySlug,
          networkIsps: statusNetworkIsps,
          networkDns: statusNetworkDns,
          vantage: vantageEval.vantage,
          accuracySnap,
        }),
      ),
      contentType: CONTENT_TYPE_JSON,
      cacheControl: CACHE_CONTROL_FAST,
    },
  ];

  if (
    needIncidentArtifact(
      existingDigests.get(incidentsKey),
      CONTENT_TYPE_JSON,
      CACHE_CONTROL_SLOW,
      publicCorroborationChanged,
    )
  ) {
    artifacts.push({
      key: incidentsKey,
      body: JSON.stringify(
        buildIncidentsJson({
          catalog: CATALOG,
          incidents: incidentsRes.rows,
        }),
      ),
      contentType: CONTENT_TYPE_JSON,
      cacheControl: CACHE_CONTROL_SLOW,
    });
  }

  if (needIncidentArtifact(existingDigests.get(atomKey), CONTENT_TYPE_ATOM, CACHE_CONTROL_FAST)) {
    artifacts.push({
      key: atomKey,
      body: buildAtomFeedXml({
        catalog: CATALOG,
        incidents: incidentsRes.rows,
        dataOrigin: env.PUBLIC_DATA_ORIGIN,
        siteOrigin: env.PUBLIC_SITE_ORIGIN,
      }),
      contentType: CONTENT_TYPE_ATOM,
      cacheControl: CACHE_CONTROL_FAST,
    });
  }

  if (needIncidentArtifact(existingDigests.get(rssKey), CONTENT_TYPE_RSS, CACHE_CONTROL_FAST)) {
    artifacts.push({
      key: rssKey,
      body: buildStatusRssXml({
        catalog: CATALOG,
        incidents: incidentsRes.rows,
        dataOrigin: env.PUBLIC_DATA_ORIGIN,
        siteOrigin: env.PUBLIC_SITE_ORIGIN,
      }),
      contentType: CONTENT_TYPE_RSS,
      cacheControl: CACHE_CONTROL_FAST,
    });
  }

  const prevCatalogDigest = existingDigests.get(catalogKey);
  const cachedCatalog = await getCachedCatalogArtifact();
  if (
    !prevCatalogDigest ||
    prevCatalogDigest.content_sha256 !== cachedCatalog.sha256 ||
    prevCatalogDigest.cache_control !== CACHE_CONTROL_SLOW ||
    prevCatalogDigest.content_type !== CONTENT_TYPE_JSON
  ) {
    artifacts.push({
      key: catalogKey,
      body: cachedCatalog.body,
      contentType: CONTENT_TYPE_JSON,
      cacheControl: CACHE_CONTROL_SLOW,
    });
  }

  if (needBreachPublish) {
    artifacts.push(
      {
        key: computeR2Key("/v1/breaches.json"),
        body: JSON.stringify(
          buildBreachesJson({
            breaches: breachRows,
            feedSyncStates: feedSyncRows,
            deduplicated: dedupedBreaches,
          }),
        ),
        contentType: CONTENT_TYPE_JSON,
        cacheControl: CACHE_CONTROL_SLOW,
      },
      {
        key: computeR2Key("/breaches.xml"),
        body: buildBreachesRssXml({
          breaches: breachRows,
          deduplicated: dedupedBreaches,
          dataOrigin: env.PUBLIC_DATA_ORIGIN,
          siteOrigin: env.PUBLIC_SITE_ORIGIN,
        }),
        contentType: CONTENT_TYPE_RSS,
        cacheControl: CACHE_CONTROL_SLOW,
      },
    );
  }

  if (needNetworkPublish) {
    artifacts.push(
      {
        key: computeR2Key("/v1/network-ca.json"),
        body: JSON.stringify(
          buildNetworkCaJson({
            isps: networkIsps,
            dns: networkDns,
            events: networkEvents,
            meta: networkMeta,
            feedSyncStates: networkSyncRows,
          }),
        ),
        contentType: CONTENT_TYPE_JSON,
        cacheControl: CACHE_CONTROL_SLOW,
      },
      {
        key: computeR2Key("/network.xml"),
        body: buildNetworkRssXml({
          events: networkEvents,
          dataOrigin: env.PUBLIC_DATA_ORIGIN,
          siteOrigin: env.PUBLIC_SITE_ORIGIN,
        }),
        contentType: CONTENT_TYPE_RSS,
        cacheControl: CACHE_CONTROL_SLOW,
      },
    );
  }

  if (needHistory24h) {
    artifacts.push({
      key: computeR2Key("/v1/history-24h.json"),
      body: JSON.stringify(
        buildHistory24hJson({
          catalog: CATALOG,
          hourly24h: hourlyRes.rows,
          generatedAtMs: nowMs,
        }),
      ),
      contentType: CONTENT_TYPE_JSON,
      cacheControl: CACHE_CONTROL_SLOW,
    });
  }

  if (needHistory90d) {
    artifacts.push({
      key: computeR2Key("/v1/history-90d.json"),
      body: JSON.stringify(
        buildHistory90dJson({
          catalog: CATALOG,
          daily90d: dailyRows,
          generatedAtMs: nowMs,
        }),
      ),
      contentType: CONTENT_TYPE_JSON,
      cacheControl: CACHE_CONTROL_SLOW,
    });
  }

  const checkedBadgeTargets = new Map<string, number>();
  for (const svc of SERVICES) {
    const svcState = statesMap.get(svc.slug);
    const status: CanonicalStatus =
      svc.adapter === "official_link_only"
        ? "link_only"
        : (svcState?.status ?? "unknown");
    const badgeKey = computeR2Key(`/badges/${svc.slug}.svg`);
    const prevBadgeDigest = existingDigests.get(badgeKey);
    const svcChangedMs = svcState?.last_changed_at_ms ?? 0;
    const settledBadgeMs = prevBadgeDigest
      ? Math.max(prevBadgeDigest.published_at_ms, checkedBadgeMs[badgeKey] ?? 0)
      : 0;
    if (
      !prevBadgeDigest ||
      (prevStatusesBySlug.get(svc.slug) ?? "unknown") !== status ||
      settledBadgeMs < svcChangedMs ||
      prevBadgeDigest.cache_control !== CACHE_CONTROL_SLOW ||
      prevBadgeDigest.content_type !== CONTENT_TYPE_SVG
    ) {
      checkedBadgeTargets.set(badgeKey, svcChangedMs);
      artifacts.push({
        key: badgeKey,
        body: buildBadgeSvg(svc, status),
        contentType: CONTENT_TYPE_SVG,
        cacheControl: CACHE_CONTROL_SLOW,
      });
    }
  }

    const pub = await publishArtifactsDelta(
      env.EYEEH_SNAPSHOTS,
      existingDigests,
      artifacts,
      nowMs,
      {
        onPut: (digest) => {
          r2ClassA += 1;
          uploadedDigests.push(digest);
        },
      },
    );
    r2ClassA = pub.r2ClassA;

    const digestUpsertRes = await upsertArtifactDigests(env.EYEEH_DB, pub.updatedDigests);
    digestsPersisted = true;
    actualReads += digestUpsertRes.rowsRead;
    actualWrites += digestUpsertRes.rowsWritten;

    // Settle checked watermarks for rebuilt-but-unchanged incident/badge artifacts so
    // non-content timestamp advances do not force repeated rebuilds on subsequent quiet ticks.
    if (watermarkLoad.available && pub.skipped.length > 0) {
      const skippedSet = new Set<string>(pub.skipped);
      let watermarkDirty = false;
      const incidentKeys = [incidentsKey, atomKey, rssKey];
      if (
        maxIncidentUpdatedMs > checkedIncMs &&
        incidentKeys.some((k) => skippedSet.has(k))
      ) {
        checkedIncMs = maxIncidentUpdatedMs;
        watermarkDirty = true;
      }
      for (const [badgeKey, targetMs] of checkedBadgeTargets.entries()) {
        if (skippedSet.has(badgeKey) && targetMs > (checkedBadgeMs[badgeKey] ?? 0)) {
          checkedBadgeMs[badgeKey] = targetMs;
          watermarkDirty = true;
        }
      }
      if (watermarkDirty) {
        const wmSave = await upsertPollCache(
          env.EYEEH_DB,
          ARTIFACT_WATERMARK_CACHE_KEY,
          JSON.stringify({ inc_ms: checkedIncMs, badges: checkedBadgeMs }),
          nowMs,
        );
        actualReads += wmSave.rowsRead;
        actualWrites += wmSave.rowsWritten;
      }
    }

    let prunedRows = 0;
    if (isTopOfHour) {
      const pruneRes = await pruneRetentionTick(env.EYEEH_DB, nowMs);
      actualReads += pruneRes.rowsRead;
      actualWrites += pruneRes.rowsWritten;
      prunedRows = pruneRes.deleted;
    }

    // Include Step B's own single-row self-write (+1 write, +1 read) when reconciling.
    reconciledQuota = true;
    const adjustRes = await adjustQuotaDelta(
      env.EYEEH_DB,
      utcDay,
      actualReads + 1 - EST_TICK_READS,
      actualWrites + 1 - EST_TICK_WRITES,
      pub.r2ClassA - EST_TICK_R2_A,
      nowMs,
    );
    actualReads += adjustRes.rowsRead;
    actualWrites += adjustRes.rowsWritten;

    const summary: PollTickSummary = {
      skipped: false,
      shard,
      utcDay,
      polled: pollResults.length,
      failed: failedCount,
      backoffSkipped,
      uploadedCount: pub.uploaded.length,
      skippedCount: pub.skipped.length,
      r2ClassA: pub.r2ClassA,
      d1Reads: actualReads,
      d1Writes: actualWrites,
      prunedRows,
    };
    console.log(JSON.stringify({ event: "poll_tick", ...summary }));
    return summary;
  } finally {
    if (!digestsPersisted && uploadedDigests.length > 0) {
      try {
        const partialUp = await upsertArtifactDigests(env.EYEEH_DB, uploadedDigests);
        actualReads += partialUp.rowsRead;
        actualWrites += partialUp.rowsWritten;
      } catch {
        // Best-effort digest persistence after partial R2 failure.
      }
    }
    if (!reconciledQuota) {
      try {
        await adjustQuotaDelta(
          env.EYEEH_DB,
          utcDay,
          actualReads + 1 - EST_TICK_READS,
          actualWrites + 1 - EST_TICK_WRITES,
          r2ClassA - EST_TICK_R2_A,
          nowMs,
        );
      } catch {
        // Best-effort quota reconciliation on aborted tick.
      }
    }
  }
}

export default {
  async fetch(_request: Request, _env: Env, _ctx: ExecutionContextLike): Promise<Response> {
    // Defense-in-depth: eyeeh-poller is route-less (workersDev: false, previewUrls: false).
    return new Response("Not Found", {
      status: 404,
      headers: {
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
        "Cache-Control": "no-store",
      },
    });
  },

  async scheduled(
    controller: ScheduledEventController,
    env: Env,
    _ctx: ExecutionContextLike,
  ): Promise<void> {
    await runPollTick(env, controller.scheduledTime);
  },
};
