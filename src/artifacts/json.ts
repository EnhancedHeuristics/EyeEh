/**
 * JSON snapshot builders for EyeEh's zero-Worker R2 static artifacts.
 * Enforces RFC 9111 Cache-Control headers (E4), 0-to-null link_only sentinels (E10),
 * and public-only catalog projection without internal polling metadata.
 */

import { BREACH_SOURCES } from "../adapters/breach-feeds.ts";
import { IODA_ATTRIBUTION, parseDnssecPostureMetaSnapshot } from "../adapters/network-health.ts";
import type { AtlasCaSummary, CaCountryStats, CaIxpEntry } from "../adapters/network-health.ts";
import { RADAR_ATTRIBUTION } from "../adapters/radar-ca.ts";
import type { RadarCaSummary } from "../adapters/radar-ca.ts";
import { parseVendorDnsSnapshot } from "../adapters/vendor-doh.ts";
import { buildAccuracySnapshot } from "../accuracy/correlation.ts";
import type { AdvisorySignalItem } from "../accuracy/confidence.ts";
import type { AccuracySnapshot, EnrichedServiceStateRow } from "../accuracy/correlation.ts";
import type { ConfidenceLevel, VantageHoldSummary } from "../accuracy/types.ts";
import { STATUS_RANK } from "../catalog.ts";
import { DNS_DNSSEC_POSTURE_META_KEY, toHourBucketMs } from "../d1-ledger.ts";
import type { ProvinceCode } from "../geo-ca.ts";
import { CANADIAN_NETWORKS, DNS_RESOLVER_PROBES, buildAsnExternalLinks } from "../network-registry.ts";
import { deriveCaImpacted, validateHttpsUrl, validatePublicHttpsUrl } from "../sanitize.ts";
import type {
  AiOutageAnalysis,
  BreachRow,
  CanonicalStatus,
  DailyRollupRow,
  FeedHealthEntry,
  FeedSyncStateRow,
  HourlyRollupRow,
  IncidentImpact,
  IncidentRow,
  IncidentSource,
  NetworkDnsStateRow,
  NetworkEventRow,
  NetworkIspStateRow,
  NetworkMetaRow,
  ServiceConfig,
  ServiceStateRow,
  ServicesCatalog,
  VendorDnsHealthEntry,
} from "../types.ts";

/** RFC 9111 Cache-Control for fast-changing artifacts (/v1/status.json, /feed.xml). */
export const CACHE_CONTROL_FAST =
  "public, max-age=60, stale-while-revalidate=300, stale-if-error=86400";

/** RFC 9111 Cache-Control for slower artifacts (history, incidents, catalog, badges). */
export const CACHE_CONTROL_SLOW =
  "public, max-age=300, stale-while-revalidate=900, stale-if-error=86400";

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;
const HOURS_24 = 24;
const MAX_INCIDENTS_ARTIFACT = 200;
const MAX_VALID_DATE_MS = 8_640_000_000_000_000;
const RANSOMWARE_DEDUP_WINDOW_MS = 7 * DAY_MS;
const UNENRICHED_DOMAIN_MERGE_MAX_AGE_MS = 2 * 365 * DAY_MS;
const STABLE_EMPTY_ISO = "2026-01-01T00:00:00.000Z";
const STABLE_EMPTY_MS = Date.parse(STABLE_EMPTY_ISO);
const STABLE_CATALOG_ISO = "2026-12-19T00:00:00.000Z";

export interface PublicIncident {
  incident_id: string;
  slug: string;
  vendor_incident_id: string;
  title: string;
  summary: string;
  impact: IncidentImpact;
  status: string;
  source: IncidentSource;
  vendor_url: string;
  regions: string[];
  ca_impacted: boolean;
  started_at: string;
  updated_at: string;
  resolved_at: string | null;
  ai_analysis: AiOutageAnalysis | null;
  confidence_level: ConfidenceLevel | null;
  suspected_cause: string | null;
}

export interface BreachesJsonInput {
  breaches: readonly BreachRow[];
  generatedAtMs?: number;
  feedSyncStates?: readonly FeedSyncStateRow[];
  deduplicated?: readonly DeduplicatedBreach[];
}

export interface HourlyBar {
  hour: string;
  status: CanonicalStatus | "no_data";
  checks_total: number;
  checks_operational: number;
  checks_degraded: number;
  checks_outage: number;
  checks_maintenance: number;
  checks_unknown: number;
  uptime_pct: number | null;
  avg_latency_ms: number | null;
  max_latency_ms: number | null;
  checks_flap: number;
}

export interface StatusJsonInput {
  catalog: ServicesCatalog;
  states: ReadonlyMap<string, ServiceStateRow>;
  incidents: readonly IncidentRow[];
  hourly24h: readonly HourlyRollupRow[];
  generatedAtMs: number;
  feedSyncStates?: readonly FeedSyncStateRow[];
  vendorDnsBySlug?: ReadonlyMap<string, VendorDnsHealthEntry>;
  networkIsps?: readonly NetworkIspStateRow[];
  networkDns?: readonly NetworkDnsStateRow[];
  vantage?: VantageHoldSummary | null;
  accuracySnap?: AccuracySnapshot;
}

export interface History24hJsonInput {
  catalog: ServicesCatalog;
  hourly24h: readonly HourlyRollupRow[];
  generatedAtMs: number;
}

export interface History90dJsonInput {
  catalog: ServicesCatalog;
  daily90d: readonly DailyRollupRow[];
  generatedAtMs: number;
}

export interface IncidentsJsonInput {
  catalog: ServicesCatalog;
  incidents: readonly IncidentRow[];
  generatedAtMs?: number;
}

export interface CatalogJsonInput {
  catalog: ServicesCatalog;
  generatedAtMs?: number;
}

function parseJsonStringArray(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed)) {
      return parsed.filter((item): item is string => typeof item === "string");
    }
  } catch {
    // Ignore malformed JSON.
  }
  return [];
}

function parseRegionSummary(raw: string): Record<string, string> {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
        if (typeof v === "string") {
          out[k] = v;
        }
      }
      return out;
    }
  } catch {
    // Ignore malformed JSON.
  }
  return {};
}

function computeUptimePct(
  checksTotal: number,
  checksOperational: number,
  checksMaintenance: number,
  checksUnknown = 0,
): number | null {
  const measured = Math.max(0, checksTotal - Math.max(0, checksUnknown));
  if (measured <= 0) {
    return null;
  }
  const healthy = Math.min(measured, Math.max(0, checksOperational + checksMaintenance));
  return Math.round((healthy / measured) * 10_000) / 100;
}

export function isPlausibleEpochMs(epochMs: number): boolean {
  return Number.isFinite(epochMs) && epochMs > 0 && epochMs <= MAX_VALID_DATE_MS;
}

export function toIsoOrNull(epochMs: number): string | null {
  if (!isPlausibleEpochMs(epochMs)) {
    return null;
  }
  return new Date(Math.trunc(epochMs)).toISOString();
}

export function toIsoStrict(epochMs: number, fallbackIso = STABLE_EMPTY_ISO): string {
  if (!isPlausibleEpochMs(epochMs)) {
    return fallbackIso;
  }
  return new Date(Math.trunc(epochMs)).toISOString();
}

function safeSortMs(epochMs: number): number {
  return Number.isFinite(epochMs) ? Math.trunc(epochMs) : -1;
}

function compareIdsAsc(a: string, b: string): number {
  if (a === b) return 0;
  const cmp = a.localeCompare(b);
  if (cmp !== 0) return cmp;
  return a < b ? -1 : 1;
}

function parseAiAnalysis(raw: string | null | undefined): AiOutageAnalysis | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return null;
    }
    const obj = parsed as Record<string, unknown>;
    if (typeof obj.summary !== "string" || obj.summary.trim().length === 0) {
      return null;
    }
    return {
      summary: obj.summary,
      likely_layer: (typeof obj.likely_layer === "string" ? obj.likely_layer : "Unknown") as AiOutageAnalysis["likely_layer"],
      canadian_smb_impact: typeof obj.canadian_smb_impact === "string" ? obj.canadian_smb_impact : "",
      mitigations: Array.isArray(obj.mitigations)
        ? obj.mitigations.filter((m): m is string => typeof m === "string")
        : [],
      model: typeof obj.model === "string" ? obj.model : "unknown",
      analyzed_at: typeof obj.analyzed_at === "string" ? obj.analyzed_at : STABLE_EMPTY_ISO,
      source_hash: typeof obj.source_hash === "string" ? obj.source_hash : "",
    };
  } catch {
    return null;
  }
}

function toPublicIncident(
  inc: IncidentRow,
  svc: ServiceConfig | undefined,
): PublicIncident {
  const regions = parseJsonStringArray(inc.regions_json);
  const caImpacted = svc ? deriveCaImpacted(svc.region_filters, regions) : true;
  const fallbackUrl = svc?.official_status_url ?? "https://eyeeh.ca/";
  const vendorUrl = svc
    ? (validateHttpsUrl(inc.vendor_url, svc.allowed_hosts) ?? fallbackUrl)
    : fallbackUrl;

  return {
    incident_id: inc.incident_id,
    slug: inc.slug,
    vendor_incident_id: inc.vendor_incident_id,
    title: inc.title,
    summary: inc.summary,
    impact: inc.impact,
    status: inc.status,
    source: inc.source === "vendor_advisory" ? "vendor_advisory" : "platform_probe",
    vendor_url: vendorUrl,
    regions,
    ca_impacted: caImpacted,
    started_at: toIsoStrict(inc.started_at_ms),
    updated_at: toIsoStrict(inc.updated_at_ms),
    resolved_at: inc.resolved_at_ms === null ? null : toIsoStrict(inc.resolved_at_ms),
    ai_analysis: parseAiAnalysis(inc.ai_analysis_json),
    confidence_level: inc.confidence_level ?? null,
    suspected_cause: inc.suspected_cause ?? null,
  };
}

function indexHourlyBySlug(
  hourly24h: readonly HourlyRollupRow[],
): Map<string, Map<number, HourlyRollupRow>> {
  const map = new Map<string, Map<number, HourlyRollupRow>>();
  for (const row of hourly24h) {
    let byHour = map.get(row.slug);
    if (!byHour) {
      byHour = new Map<number, HourlyRollupRow>();
      map.set(row.slug, byHour);
    }
    byHour.set(row.hour_bucket_ms, row);
  }
  return map;
}

function buildBars24h(
  isLinkOnly: boolean,
  byHour: ReadonlyMap<number, HourlyRollupRow> | undefined,
  endBucketMs: number,
): { bars: HourlyBar[]; uptime24hPct: number | null } {
  const bars: HourlyBar[] = [];
  let sumTotal = 0;
  let sumOp = 0;
  let sumMaint = 0;
  let sumUnknown = 0;

  for (let i = HOURS_24 - 1; i >= 0; i -= 1) {
    const bucketMs = endBucketMs - i * HOUR_MS;
    const row = byHour?.get(bucketMs);
    const hourIso = toIsoStrict(bucketMs);
    if (isLinkOnly) {
      bars.push({
        hour: hourIso,
        status: "link_only",
        checks_total: 0,
        checks_operational: 0,
        checks_degraded: 0,
        checks_outage: 0,
        checks_maintenance: 0,
        checks_unknown: 0,
        uptime_pct: null,
        avg_latency_ms: null,
        max_latency_ms: null,
        checks_flap: 0,
      });
      continue;
    }
    if (!row || row.checks_total <= 0) {
      bars.push({
        hour: hourIso,
        status: "no_data",
        checks_total: 0,
        checks_operational: 0,
        checks_degraded: 0,
        checks_outage: 0,
        checks_maintenance: 0,
        checks_unknown: 0,
        uptime_pct: null,
        avg_latency_ms: null,
        max_latency_ms: null,
        checks_flap: 0,
      });
      continue;
    }
    sumTotal += row.checks_total;
    sumOp += row.checks_operational;
    sumMaint += row.checks_maintenance;
    sumUnknown += row.checks_unknown;
    const avgLatencyMs =
      typeof row.avg_latency_ms === "number" && Number.isFinite(row.avg_latency_ms)
        ? Math.round(row.avg_latency_ms)
        : typeof row.latency_count === "number" &&
            row.latency_count > 0 &&
            typeof row.latency_sum_ms === "number"
          ? Math.round(row.latency_sum_ms / row.latency_count)
          : null;
    bars.push({
      hour: hourIso,
      status: row.worst_status,
      checks_total: row.checks_total,
      checks_operational: row.checks_operational,
      checks_degraded: row.checks_degraded,
      checks_outage: row.checks_outage,
      checks_maintenance: row.checks_maintenance,
      checks_unknown: row.checks_unknown,
      uptime_pct: computeUptimePct(
        row.checks_total,
        row.checks_operational,
        row.checks_maintenance,
        row.checks_unknown,
      ),
      avg_latency_ms: avgLatencyMs,
      max_latency_ms:
        typeof row.max_latency_ms === "number" && Number.isFinite(row.max_latency_ms)
          ? Math.round(row.max_latency_ms)
          : null,
      checks_flap: Math.max(0, Math.trunc(row.checks_flap ?? 0)),
    });
  }

  return {
    bars,
    uptime24hPct: isLinkOnly ? null : computeUptimePct(sumTotal, sumOp, sumMaint, sumUnknown),
  };
}

const ASN_PROVINCES_MAP: ReadonlyMap<number, readonly ProvinceCode[]> = new Map(
  CANADIAN_NETWORKS.map((n) => [n.asn, n.provinces]),
);

function toEnrichedStateRow(row: ServiceStateRow): EnrichedServiceStateRow {
  return {
    ...row,
    lat_ewma_ln: row.lat_ewma_mu ?? null,
    lat_ewmv_ln: row.lat_ewma_var ?? null,
    lat_fast_ln: row.lat_ewma_fast ?? null,
    last_colo: row.lat_last_colo ?? null,
    vantage_holds: row.held_ticks ?? 0,
  };
}

/**
 * Computes the publish-time AccuracySnapshot once from canonical D1 inputs so
 * callers (runPollTick) can persist incident corroboration and transition
 * confidence scores before passing the same snapshot into buildStatusJson().
 */
export function computeStatusAccuracySnapshot(input: {
  catalog: ServicesCatalog;
  states: ReadonlyMap<string, ServiceStateRow>;
  incidents: readonly IncidentRow[];
  generatedAtMs: number;
  feedSyncStates?: readonly FeedSyncStateRow[];
  vendorDnsBySlug?: ReadonlyMap<string, VendorDnsHealthEntry>;
  networkIsps?: readonly NetworkIspStateRow[];
  networkDns?: readonly NetworkDnsStateRow[];
  vantage?: VantageHoldSummary | null;
}): AccuracySnapshot {
  const serviceMap = new Map<string, ServiceConfig>(
    input.catalog.services.map((svc) => [svc.slug, svc]),
  );
  const safeGeneratedMs = isPlausibleEpochMs(input.generatedAtMs)
    ? Math.trunc(input.generatedAtMs)
    : STABLE_EMPTY_MS;
  const activeAdvisoriesBySlug = new Map<string, AdvisorySignalItem[]>();

  for (const inc of input.incidents) {
    if (inc.resolved_at_ms !== null || inc.source !== "vendor_advisory") {
      continue;
    }
    const svc = serviceMap.get(inc.slug);
    const regions = parseJsonStringArray(inc.regions_json);
    const caImpacted = svc ? deriveCaImpacted(svc.region_filters, regions) : true;
    let advList = activeAdvisoriesBySlug.get(inc.slug);
    if (!advList) {
      advList = [];
      activeAdvisoriesBySlug.set(inc.slug, advList);
    }
    advList.push({
      impact: inc.impact,
      ca_impacted: caImpacted,
      updated_at_ms: inc.updated_at_ms,
    });
  }

  const enrichedStates = new Map<string, EnrichedServiceStateRow>();
  for (const [slug, row] of input.states.entries()) {
    enrichedStates.set(slug, toEnrichedStateRow(row));
  }

  const feedSyncByKey = new Map<string, FeedSyncStateRow>(
    (input.feedSyncStates ?? []).map((s) => [s.feed_key, s]),
  );

  return buildAccuracySnapshot({
    nowMs: safeGeneratedMs,
    services: input.catalog.services.map((svc) => ({
      slug: svc.slug,
      display_name: svc.display_name,
      adapter: svc.adapter,
      has_advisory_feed: svc.advisory_config !== null,
      asns: svc.network.asns,
      region_filters: svc.region_filters,
      ca_cloud_regions: svc.ca_cloud_regions,
    })),
    states: enrichedStates,
    activeAdvisoriesBySlug,
    feedSyncByKey,
    vendorDnsBySlug: input.vendorDnsBySlug,
    networkIsps: (input.networkIsps ?? []).map((isp) => ({
      asn: isp.asn,
      name: isp.name,
      tier: isp.tier,
      status: isp.status,
      updated_at_ms: isp.updated_at_ms,
    })),
    networkDns: input.networkDns ?? [],
    asnProvinces: ASN_PROVINCES_MAP,
    vantage: input.vantage ?? null,
  });
}

/** Builds self-contained primary snapshot (/v1/status.json). */
export function buildStatusJson(input: StatusJsonInput): Record<string, unknown> {
  const {
    catalog,
    states,
    incidents,
    hourly24h,
    generatedAtMs,
    feedSyncStates,
    vendorDnsBySlug,
    networkIsps,
    networkDns,
    vantage,
    accuracySnap: precomputedAccuracy,
  } = input;
  const serviceMap = new Map<string, ServiceConfig>(
    catalog.services.map((svc) => [svc.slug, svc]),
  );
  const safeGeneratedMs = isPlausibleEpochMs(generatedAtMs)
    ? Math.trunc(generatedAtMs)
    : STABLE_EMPTY_MS;
  const hourlyIndex = indexHourlyBySlug(hourly24h);
  const endBucketMs = toHourBucketMs(safeGeneratedMs);

  const activeBySlug = new Map<string, PublicIncident[]>();
  let totalActiveIncidents = 0;
  let activeVendorAdvisories = 0;
  let caImpactedIncidents = 0;
  const caImpactedSlugs = new Set<string>();

  for (const inc of incidents) {
    if (inc.resolved_at_ms !== null) {
      continue;
    }
    const pub = toPublicIncident(inc, serviceMap.get(inc.slug));
    let list = activeBySlug.get(inc.slug);
    if (!list) {
      list = [];
      activeBySlug.set(inc.slug, list);
    }
    list.push(pub);
    totalActiveIncidents += 1;
    if (pub.source === "vendor_advisory") {
      activeVendorAdvisories += 1;
    }
    if (pub.ca_impacted) {
      caImpactedIncidents += 1;
      caImpactedSlugs.add(inc.slug);
    }
  }

  const accuracySnap =
    precomputedAccuracy ??
    computeStatusAccuracySnapshot({
      catalog,
      states,
      incidents,
      generatedAtMs: safeGeneratedMs,
      feedSyncStates,
      vendorDnsBySlug,
      networkIsps,
      networkDns,
      vantage,
    });

  const summary = {
    total: catalog.services.length,
    operational: 0,
    degraded: 0,
    partial_outage: 0,
    major_outage: 0,
    maintenance: 0,
    unknown: 0,
    link_only: 0,
    active_incidents: totalActiveIncidents,
    active_vendor_advisories: activeVendorAdvisories,
    ca_impacted_incidents: caImpactedIncidents,
    confidence: accuracySnap.confidenceSummary,
  };

  let globalStatus: CanonicalStatus = "operational";
  let polledCount = 0;

  const servicesOut = catalog.services.map((svc) => {
    const isLinkOnly = svc.adapter === "official_link_only";
    const row = states.get(svc.slug);
    const status: CanonicalStatus = isLinkOnly ? "link_only" : (row?.status ?? "unknown");
    const statusDetail = isLinkOnly
      ? "See official vendor portal (BGP/network metadata tracked)"
      : (row?.status_detail || "Awaiting first check");

    summary[status] += 1;
    if (!isLinkOnly) {
      polledCount += 1;
      if (STATUS_RANK[status] > STATUS_RANK[globalStatus]) {
        globalStatus = status;
      }
    }

    const lastCheckedAt = isLinkOnly ? null : toIsoOrNull(row?.last_checked_at_ms ?? 0);
    const lastChangedAt = isLinkOnly ? null : toIsoOrNull(row?.last_changed_at_ms ?? 0);
    const { bars, uptime24hPct } = buildBars24h(
      isLinkOnly,
      hourlyIndex.get(svc.slug),
      endBucketMs,
    );

    return {
      slug: svc.slug,
      display_name: svc.display_name,
      category: svc.category,
      status,
      status_detail: statusDetail,
      canadian_focus: svc.canadian_focus,
      official_status_url: svc.official_status_url,
      adapter: svc.adapter,
      probe_endpoint: svc.probe_endpoint,
      probe_type: svc.probe_type,
      probe_docs_url: svc.probe_docs_url,
      has_vendor_advisory_feed: svc.advisory_config !== null,
      active_advisories_count: (activeBySlug.get(svc.slug) ?? []).filter(
        (i) => i.source === "vendor_advisory",
      ).length,
      latency_ms: isLinkOnly ? null : (row?.last_latency_ms ?? null),
      http_status: isLinkOnly ? null : (row?.last_http_status ?? null),
      network: svc.network,
      region_filters: [...svc.region_filters],
      sector_tags: [...(svc.sector_tags ?? [])],
      ca_cloud_regions: [...(svc.ca_cloud_regions ?? [])],
      region_summary: isLinkOnly ? {} : parseRegionSummary(row?.region_summary_json ?? "{}"),
      last_checked_at: lastCheckedAt,
      last_changed_at: lastChangedAt,
      uptime_24h_pct: uptime24hPct,
      bars_24h: bars,
      active_incidents: activeBySlug.get(svc.slug) ?? [],
      assessment: accuracySnap.assessmentsBySlug.get(svc.slug) ?? null,
    };
  });

  if (polledCount === 0) {
    globalStatus = "unknown";
  }

  return {
    schema_version: 4,
    accuracy_model: accuracySnap.accuracy_model,
    generated_at: toIsoStrict(generatedAtMs),
    global_status: globalStatus,
    ca_impacted_count: caImpactedSlugs.size,
    summary,
    correlation: accuracySnap.correlation,
    ca_access: accuracySnap.ca_access,
    services: servicesOut,
  };
}

/** Builds rolling 24-hour per-service hourly rollup snapshot (/v1/history-24h.json). */
export function buildHistory24hJson(input: History24hJsonInput): Record<string, unknown> {
  const { catalog, hourly24h, generatedAtMs } = input;
  const safeGeneratedMs = isPlausibleEpochMs(generatedAtMs)
    ? Math.trunc(generatedAtMs)
    : STABLE_EMPTY_MS;
  const hourlyIndex = indexHourlyBySlug(hourly24h);
  const endBucketMs = toHourBucketMs(safeGeneratedMs);
  const services: Record<string, { uptime_24h_pct: number | null; bars_24h: HourlyBar[] }> = {};

  for (const svc of catalog.services) {
    const isLinkOnly = svc.adapter === "official_link_only";
    const { bars, uptime24hPct } = buildBars24h(
      isLinkOnly,
      hourlyIndex.get(svc.slug),
      endBucketMs,
    );
    services[svc.slug] = {
      uptime_24h_pct: uptime24hPct,
      bars_24h: bars,
    };
  }

  return {
    schema_version: 4,
    generated_at: toIsoStrict(generatedAtMs),
    window_hours: HOURS_24,
    services,
  };
}

/** Builds 90-day daily rollup snapshot (/v1/history-90d.json). */
export function buildHistory90dJson(input: History90dJsonInput): Record<string, unknown> {
  const { catalog, daily90d, generatedAtMs } = input;
  const bySlug = new Map<string, DailyRollupRow[]>();
  for (const row of daily90d) {
    let list = bySlug.get(row.slug);
    if (!list) {
      list = [];
      bySlug.set(row.slug, list);
    }
    list.push(row);
  }

  const services: Record<
    string,
    {
      uptime_90d_pct: number | null;
      days: Array<{
        utc_day: string;
        status: CanonicalStatus;
        checks_total: number;
        checks_operational: number;
        checks_degraded: number;
        checks_outage: number;
        checks_maintenance: number;
        checks_unknown: number;
        uptime_pct: number | null;
        avg_latency_ms: number | null;
        max_latency_ms: number | null;
        checks_flap: number;
      }>;
    }
  > = {};

  for (const svc of catalog.services) {
    const rows = bySlug.get(svc.slug) ?? [];
    rows.sort((a, b) => a.utc_day.localeCompare(b.utc_day));
    let sumTotal = 0;
    let sumOp = 0;
    let sumMaint = 0;
    let sumUnknown = 0;
    const days = rows.map((row) => {
      sumTotal += row.checks_total;
      sumOp += row.checks_operational;
      sumMaint += row.checks_maintenance;
      sumUnknown += row.checks_unknown;
      return {
        utc_day: row.utc_day,
        status: row.worst_status,
        checks_total: row.checks_total,
        checks_operational: row.checks_operational,
        checks_degraded: row.checks_degraded,
        checks_outage: row.checks_outage,
        checks_maintenance: row.checks_maintenance,
        checks_unknown: row.checks_unknown,
        uptime_pct: computeUptimePct(
          row.checks_total,
          row.checks_operational,
          row.checks_maintenance,
          row.checks_unknown,
        ),
        avg_latency_ms:
          typeof row.avg_latency_ms === "number" && Number.isFinite(row.avg_latency_ms)
            ? Math.round(row.avg_latency_ms)
            : null,
        max_latency_ms:
          typeof row.max_latency_ms === "number" && Number.isFinite(row.max_latency_ms)
            ? Math.round(row.max_latency_ms)
            : null,
        checks_flap: Math.max(0, Math.trunc(row.checks_flap ?? 0)),
      };
    });
    services[svc.slug] = {
      uptime_90d_pct:
        svc.adapter === "official_link_only"
          ? null
          : computeUptimePct(sumTotal, sumOp, sumMaint, sumUnknown),
      days,
    };
  }

  return {
    schema_version: 4,
    generated_at: toIsoStrict(generatedAtMs),
    window_days: 90,
    services,
  };
}

/**
 * Builds public incident archive (/v1/incidents.json), capped at 200 items.
 * Uses deterministic max(updated_at_ms) when generatedAtMs is omitted so unchanged
 * archives keep identical SHA-256 digests and skip R2 PUTs.
 */
export function buildIncidentsJson(input: IncidentsJsonInput): Record<string, unknown> {
  const { catalog, incidents, generatedAtMs } = input;
  const serviceMap = new Map<string, ServiceConfig>(
    catalog.services.map((svc) => [svc.slug, svc]),
  );

  const sorted = [...incidents]
    .sort((a, b) => {
      const ta = safeSortMs(a.updated_at_ms);
      const tb = safeSortMs(b.updated_at_ms);
      if (tb !== ta) {
        return tb - ta;
      }
      return compareIdsAsc(a.incident_id, b.incident_id);
    })
    .slice(0, MAX_INCIDENTS_ARTIFACT);

  const maxUpdatedMs = sorted.reduce(
    (max, inc) =>
      isPlausibleEpochMs(inc.updated_at_ms) && inc.updated_at_ms > max
        ? inc.updated_at_ms
        : max,
    0,
  );
  const generatedAt =
    generatedAtMs !== undefined
      ? toIsoStrict(generatedAtMs)
      : maxUpdatedMs > 0
        ? toIsoStrict(maxUpdatedMs)
        : STABLE_EMPTY_ISO;

  return {
    schema_version: 4,
    generated_at: generatedAt,
    count: sorted.length,
    incidents: sorted.map((inc) => toPublicIncident(inc, serviceMap.get(inc.slug))),
  };
}

const BREACH_DEDUP_PRIORITY: Readonly<Record<string, number>> = {
  hibp: 3,
  xposedornot: 2,
  ransomlook_leaks: 1,
  ransomfeed: 2,
  ransomware_live: 1,
};

const CORP_SUFFIX_RE =
  /\s+(?:inc|ltd|ltee|corp|corporation|llc|llp|sencrl|senc|enr|enrg|group|co|company)$/i;

function normalizeEntityKey(raw: string): string {
  let cleaned = raw
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/\([^)]*\)/g, " ")
    // Collapse dotted legal initialisms ("s.e.n.c.", "s.e.n.c.r.l.", "l.l.c.") into contiguous tokens before punctuation stripping.
    .replace(/\b(?:[a-z]\.){2,}[a-z]?\.?/g, (m) => m.replace(/\./g, ""))
    .replace(/[^a-z0-9]+/g, " ")
    .trim();
  while (CORP_SUFFIX_RE.test(cleaned)) {
    const next = cleaned.replace(CORP_SUFFIX_RE, "").trim();
    if (!next) break;
    cleaned = next;
  }
  return cleaned.replace(/\s+/g, "");
}

function normalizeDomainKey(raw: string | null | undefined): string {
  if (!raw) return "";
  return raw.trim().toLowerCase().replace(/^www\./, "").replace(/\/.*$/, "");
}

function resolveBreachDayMs(b: BreachRow): number | null {
  if (typeof b.breach_date === "string" && /^\d{4}-\d{2}-\d{2}$/.test(b.breach_date)) {
    const parsed = Date.parse(`${b.breach_date}T00:00:00.000Z`);
    if (isPlausibleEpochMs(parsed)) {
      return parsed;
    }
  }
  if (isPlausibleEpochMs(b.reported_at_ms)) {
    const isoDay = toIsoStrict(b.reported_at_ms).slice(0, 10);
    const parsed = Date.parse(`${isoDay}T00:00:00.000Z`);
    if (isPlausibleEpochMs(parsed)) {
      return parsed;
    }
  }
  return null;
}

function resolveBreachEventTimeMs(b: BreachRow): number | null {
  if (typeof b.breach_date === "string" && /^\d{4}-\d{2}-\d{2}$/.test(b.breach_date)) {
    const parsed = Date.parse(`${b.breach_date}T00:00:00.000Z`);
    if (isPlausibleEpochMs(parsed)) {
      return parsed;
    }
  }
  const rep = isPlausibleEpochMs(b.reported_at_ms) ? Math.trunc(b.reported_at_ms) : 0;
  const upd = isPlausibleEpochMs(b.updated_at_ms) ? Math.trunc(b.updated_at_ms) : 0;
  const best = Math.max(rep, upd);
  return best > 0 ? best : null;
}

export interface DeduplicatedBreach {
  row: BreachRow;
  corroboratedBy: string[];
}

/**
 * Deduplicates overlapping breach, leak, and ransomware claim entries across sources
 * while preserving the highest-priority record and sorted corroborated_by source keys.
 */
export function deduplicateBreaches(breaches: readonly BreachRow[]): DeduplicatedBreach[] {
  interface MergedBreach {
    row: BreachRow;
    corroboratedBy: Set<string>;
  }
  const mergedList: MergedBreach[] = [];
  const keyToMerged = new Map<string, MergedBreach>();
  const domainCandidates = new Map<string, MergedBreach[]>();
  const ransomClaimsByEntity = new Map<
    string,
    Array<{ merged: MergedBreach; dayMs: number | null }>
  >();

  const isBreachOrLeakSource = (s: string): boolean =>
    s === "hibp" || s === "xposedornot" || s === "ransomlook_leaks";

  const mergeIntoExisting = (existing: MergedBreach, incoming: BreachRow): void => {
    if (existing.row.source !== incoming.source) {
      existing.corroboratedBy.add(incoming.source);
    }
    if (!existing.row.ai_summary && incoming.ai_summary) {
      existing.row = { ...existing.row, ai_summary: incoming.ai_summary };
    }
  };

  const sortOrder = [...breaches].sort((a, b) => {
    const pa = BREACH_DEDUP_PRIORITY[a.source] ?? 0;
    const pb = BREACH_DEDUP_PRIORITY[b.source] ?? 0;
    if (pb !== pa) return pb - pa;
    const ta = safeSortMs(a.reported_at_ms);
    const tb = safeSortMs(b.reported_at_ms);
    if (tb !== ta) return tb - ta;
    return compareIdsAsc(a.breach_id, b.breach_id);
  });

  for (const b of sortOrder) {
    const isoDate = toIsoStrict(b.reported_at_ms);
    const dateStr = b.breach_date || isoDate.slice(0, 10);
    let dedupKey: string | null = null;
    const domKey = normalizeDomainKey(b.domain);

    if (b.verification === "ransomware_claim") {
      const entityKey = normalizeEntityKey(b.entity_name);
      const claimDayMs = resolveBreachDayMs(b);
      if (entityKey) {
        const candidates = ransomClaimsByEntity.get(entityKey);
        if (candidates) {
          let bestMatch: MergedBreach | null = null;
          let bestDiff = Number.POSITIVE_INFINITY;
          for (const cand of candidates) {
            if (claimDayMs !== null && cand.dayMs !== null) {
              const diff = Math.abs(claimDayMs - cand.dayMs);
              if (diff <= RANSOMWARE_DEDUP_WINDOW_MS && diff < bestDiff) {
                bestDiff = diff;
                bestMatch = cand.merged;
              }
            } else if (claimDayMs === null && cand.dayMs === null) {
              bestMatch = cand.merged;
              break;
            }
          }
          if (bestMatch) {
            mergeIntoExisting(bestMatch, b);
            continue;
          }
        }
        const entry: MergedBreach = { row: b, corroboratedBy: new Set<string>() };
        mergedList.push(entry);
        const list = candidates ?? [];
        list.push({ merged: entry, dayMs: claimDayMs });
        if (!candidates) {
          ransomClaimsByEntity.set(entityKey, list);
        }
        continue;
      }
    } else if (isBreachOrLeakSource(b.source) && domKey) {
      if (b.source === "ransomlook_leaks" && b.breach_date === null) {
        const leakRefMs = resolveBreachEventTimeMs(b);
        const sameDomainList = domainCandidates.get(domKey);
        if (sameDomainList) {
          let recentDomainMatch: MergedBreach | null = null;
          for (const cand of sameDomainList) {
            const candTimeMs = resolveBreachEventTimeMs(cand.row);
            if (
              leakRefMs !== null &&
              candTimeMs !== null &&
              Math.abs(leakRefMs - candTimeMs) > UNENRICHED_DOMAIN_MERGE_MAX_AGE_MS
            ) {
              continue;
            }
            recentDomainMatch = cand;
            break;
          }
          if (recentDomainMatch) {
            mergeIntoExisting(recentDomainMatch, b);
            continue;
          }
        }
      } else {
        dedupKey = `bd:${domKey}:${dateStr.slice(0, 4)}`;
      }
    }

    if (dedupKey && keyToMerged.has(dedupKey)) {
      mergeIntoExisting(keyToMerged.get(dedupKey)!, b);
      continue;
    }

    const entry: MergedBreach = { row: b, corroboratedBy: new Set<string>() };
    mergedList.push(entry);
    if (dedupKey) {
      keyToMerged.set(dedupKey, entry);
    }
    if (isBreachOrLeakSource(b.source) && domKey) {
      const list = domainCandidates.get(domKey);
      if (list) {
        list.push(entry);
      } else {
        domainCandidates.set(domKey, [entry]);
      }
    }
  }

  mergedList.sort((a, b) => {
    const ta = safeSortMs(a.row.reported_at_ms);
    const tb = safeSortMs(b.row.reported_at_ms);
    if (tb !== ta) return tb - ta;
    return compareIdsAsc(a.row.breach_id, b.row.breach_id);
  });
  return mergedList.map((entry) => ({
    row: entry.row,
    corroboratedBy: [...entry.corroboratedBy].sort(),
  }));
}

const BREACH_SOURCE_KEYS: ReadonlySet<string> = new Set<string>(
  BREACH_SOURCES.map((s) => s.key),
);

/**
 * Builds public Canadian entity breaches & cyber advisories feed (/v1/breaches.json).
 * Deduplicates overlapping incidents across sources while recording corroborated_by.
 * Includes mandatory CC BY 4.0 attribution for Have I Been Pwned.
 */
export function buildBreachesJson(input: BreachesJsonInput): Record<string, unknown> {
  const { breaches, generatedAtMs, feedSyncStates, deduplicated } = input;
  const maxReportedMs = breaches.reduce(
    (max, b) =>
      isPlausibleEpochMs(b.reported_at_ms) && b.reported_at_ms > max
        ? b.reported_at_ms
        : max,
    0,
  );
  // Consider breach-feed sync times only (ignore adv:* / net_*) so quiet hours stay fresh without spurious R2 PUTs.
  const maxSyncMs = (feedSyncStates ?? []).reduce((max, s) => {
    if (!BREACH_SOURCE_KEYS.has(s.feed_key)) return max;
    return isPlausibleEpochMs(s.last_synced_at_ms) && s.last_synced_at_ms > max
      ? s.last_synced_at_ms
      : max;
  }, 0);
  const maxUpdatedMs = Math.max(maxReportedMs, maxSyncMs);
  const generatedAt =
    generatedAtMs !== undefined
      ? toIsoStrict(generatedAtMs)
      : maxUpdatedMs > 0
        ? toIsoStrict(maxUpdatedMs)
        : STABLE_EMPTY_ISO;

  const mergedList = deduplicated ?? deduplicateBreaches(breaches);

  let canadianTotal = 0;
  let confirmedBreaches = 0;
  let dataLeaks = 0;
  let ransomwareClaims = 0;
  let newsReports = 0;
  let cyberAdvisories = 0;
  let exploitedCves = 0;
  const entryCountsBySource = new Map<string, number>();
  const out = mergedList.map(({ row: b, corroboratedBy }) => {
    const isCanadian = Boolean(b.is_canadian);
    if (isCanadian) canadianTotal += 1;
    if (b.verification === "confirmed_breach") confirmedBreaches += 1;
    else if (b.verification === "data_leak") dataLeaks += 1;
    else if (b.verification === "ransomware_claim") ransomwareClaims += 1;
    else if (b.verification === "news_report") newsReports += 1;
    else if (b.verification === "exploited_cve") exploitedCves += 1;
    else cyberAdvisories += 1;
    entryCountsBySource.set(b.source, (entryCountsBySource.get(b.source) ?? 0) + 1);
    return {
      breach_id: b.breach_id,
      source: b.source,
      corroborated_by: corroboratedBy,
      entity_name: b.entity_name,
      domain: b.domain,
      title: b.title,
      summary: b.summary,
      breach_date: b.breach_date,
      reported_at: toIsoStrict(b.reported_at_ms),
      pwn_count: b.pwn_count,
      data_classes: parseJsonStringArray(b.data_classes_json),
      sector: b.sector,
      severity: b.severity,
      verification: b.verification,
      is_canadian: isCanadian,
      reference_url: validatePublicHttpsUrl(b.reference_url) ?? "https://eyeeh.ca/breaches/",
      attribution: b.attribution,
      ai_summary: b.ai_summary,
    };
  });

  const syncByKey = new Map<string, FeedSyncStateRow>();
  if (feedSyncStates) {
    for (const s of feedSyncStates) {
      syncByKey.set(s.feed_key, s);
    }
  }
  const feedHealth: FeedHealthEntry[] = BREACH_SOURCES.map((s) => {
    const sync = syncByKey.get(s.key);
    return {
      key: s.key,
      source: s.source,
      name: s.name,
      last_synced_at: sync ? toIsoOrNull(sync.last_synced_at_ms) : null,
      last_status: sync ? sync.last_status : null,
      entry_count: entryCountsBySource.get(s.source) ?? 0,
    };
  });

  return {
    schema_version: 4,
    generated_at: generatedAt,
    attribution_notice:
      "Breach, leak, and advisory data includes Have I Been Pwned (https://haveibeenpwned.com, CC BY 4.0), XposedOrNot (xposedornot.com), Ransomfeed (ransomfeed.it, unverified threat-actor claims), Ransomware.live (unverified threat-actor claims), CIRCL RansomLook (ransomlook.io), DataBreaches.net, The Record, Global News, CTV News, MobileSyrup, Canadian Centre for Cyber Security (cyber.gc.ca), OPC Canada (priv.gc.ca), OIPC Alberta (oipc.ab.ca), and CISA KEV (cisa.gov).",
    sources: BREACH_SOURCES.map((s) => ({
      key: s.key,
      source: s.source,
      name: s.name,
      homepage: s.homepage,
      license: s.license,
    })),
    feed_health: feedHealth,
    counts: {
      total: out.length,
      canadian_total: canadianTotal,
      confirmed_breaches: confirmedBreaches,
      data_leaks: dataLeaks,
      ransomware_claims: ransomwareClaims,
      news_reports: newsReports,
      cyber_advisories: cyberAdvisories,
      exploited_cves: exploitedCves,
    },
    breaches: out,
  };
}

/**
 * Builds public catalog projection (/v1/catalog.json).
 * Strictly omits internal fields: shard, allowed_hosts, probe_config, advisory_config, notes.
 */
export function buildCatalogJson(input: CatalogJsonInput): Record<string, unknown> {
  const { catalog, generatedAtMs } = input;
  return {
    schema_version: catalog.schema_version,
    generated_at:
      generatedAtMs !== undefined
        ? toIsoStrict(generatedAtMs, STABLE_CATALOG_ISO)
        : STABLE_CATALOG_ISO,
    published_artifacts: [...catalog.published_artifacts],
    link_only_policy: catalog.link_only_policy,
    services: catalog.services.map((svc) => ({
      slug: svc.slug,
      display_name: svc.display_name,
      category: svc.category,
      canadian_focus: svc.canadian_focus,
      official_status_url: svc.official_status_url,
      adapter: svc.adapter,
      probe_endpoint: svc.probe_endpoint,
      probe_type: svc.probe_type,
      probe_docs_url: svc.probe_docs_url,
      has_vendor_advisory_feed: svc.advisory_config !== null,
      network: svc.network,
      region_filters: [...svc.region_filters],
      sector_tags: [...(svc.sector_tags ?? [])],
      ca_cloud_regions: [...(svc.ca_cloud_regions ?? [])],
    })),
  };
}

export interface NetworkCaJsonInput {
  isps: readonly NetworkIspStateRow[];
  dns: readonly NetworkDnsStateRow[];
  events: readonly NetworkEventRow[];
  meta: readonly NetworkMetaRow[];
  feedSyncStates?: readonly FeedSyncStateRow[];
  generatedAtMs?: number;
}

function parseMetaJson<T>(map: ReadonlyMap<string, NetworkMetaRow>, key: string): T | null {
  const row = map.get(key);
  if (!row?.payload_json) return null;
  try {
    return JSON.parse(row.payload_json) as T;
  } catch {
    return null;
  }
}

/**
 * Builds public Canadian network health overview artifact (/v1/network-ca.json).
 * Deterministic when generatedAtMs is omitted so unchanged snapshots skip R2 PUTs.
 */
export function buildNetworkCaJson(input: NetworkCaJsonInput): Record<string, unknown> {
  const { isps, dns, events, meta, feedSyncStates, generatedAtMs } = input;
  const ispByAsn = new Map<number, NetworkIspStateRow>(isps.map((r) => [r.asn, r]));
  const dnsByKey = new Map<string, NetworkDnsStateRow>(dns.map((r) => [r.resolver_key, r]));
  const metaByKey = new Map<string, NetworkMetaRow>(meta.map((r) => [r.meta_key, r]));

  let maxTs = 0;
  const considerTs = (ts: number | null | undefined): void => {
    if (typeof ts === "number" && isPlausibleEpochMs(ts) && ts > maxTs) {
      maxTs = ts;
    }
  };
  for (const r of isps) considerTs(r.updated_at_ms);
  for (const d of dns) considerTs(d.checked_at_ms);
  for (const e of events) considerTs(e.updated_at_ms);
  for (const m of meta) considerTs(m.updated_at_ms);

  const generatedAt =
    generatedAtMs !== undefined
      ? toIsoStrict(generatedAtMs)
      : maxTs > 0
        ? toIsoStrict(maxTs)
        : STABLE_EMPTY_ISO;

  const networksOut = CANADIAN_NETWORKS.map((entry) => {
    const row = ispByAsn.get(entry.asn);
    const iodaDeltaPct =
      row?.ioda_bgp_latest !== null &&
      row?.ioda_bgp_latest !== undefined &&
      row?.ioda_bgp_baseline !== null &&
      row?.ioda_bgp_baseline !== undefined &&
      row.ioda_bgp_baseline > 0
        ? Math.round(((row.ioda_bgp_latest - row.ioda_bgp_baseline) / row.ioda_bgp_baseline) * 1000) / 10
        : null;
    return {
      asn: entry.asn,
      slug: entry.slug,
      name: entry.name,
      tier: entry.tier,
      region: entry.region,
      provinces: [...entry.provinces],
      notes: entry.notes,
      status: row?.status ?? "unknown",
      status_detail: row?.status_detail ?? "Awaiting telemetry",
      announced: row?.announced === 1 ? true : row?.announced === 0 ? false : null,
      holder: row?.holder ?? null,
      v4_prefixes_ris: row?.v4_prefixes_ris ?? null,
      v6_prefixes_ris: row?.v6_prefixes_ris ?? null,
      v4_ips: row?.v4_ips ?? null,
      v6_48s: row?.v6_48s ?? null,
      ris_peers_v4_seeing: row?.ris_peers_v4_seeing ?? null,
      ris_peers_v4_total: row?.ris_peers_v4_total ?? null,
      ris_peers_v6_seeing: row?.ris_peers_v6_seeing ?? null,
      ris_peers_v6_total: row?.ris_peers_v6_total ?? null,
      observed_neighbours: row?.observed_neighbours ?? null,
      ioda_bgp_latest: row?.ioda_bgp_latest ?? null,
      ioda_bgp_baseline: row?.ioda_bgp_baseline ?? null,
      ioda_bgp_delta_pct: iodaDeltaPct,
      ioda_ping_latest: row?.ioda_ping_latest ?? null,
      atlas_probes_connected: row?.atlas_probes_connected ?? null,
      atlas_probes_disconnected: row?.atlas_probes_disconnected ?? null,
      atlas_anchors: row?.atlas_anchors ?? null,
      last_ripestat_at: row?.last_ripestat_at_ms ? toIsoOrNull(row.last_ripestat_at_ms) : null,
      last_ioda_at: row?.last_ioda_at_ms ? toIsoOrNull(row.last_ioda_at_ms) : null,
      last_atlas_at: row?.last_atlas_at_ms ? toIsoOrNull(row.last_atlas_at_ms) : null,
      links: buildAsnExternalLinks(entry.asn),
    };
  });

  const dnssecPostureSnap = parseDnssecPostureMetaSnapshot(
    metaByKey.get(DNS_DNSSEC_POSTURE_META_KEY)?.payload_json,
  );
  const dnsOut = DNS_RESOLVER_PROBES.map((cfg) => {
    const row = dnsByKey.get(cfg.key);
    const postureEntry = dnssecPostureSnap.resolvers[cfg.key] ?? null;
    return {
      key: cfg.key,
      label: cfg.label,
      provider: cfg.provider,
      protocol: cfg.protocol,
      target_qname: cfg.target_qname,
      target_qtype: cfg.target_qtype,
      status: row?.status ?? "unknown",
      latency_ms: row?.latency_ms ?? null,
      http_status: row?.http_status ?? null,
      dns_status: row?.dns_status ?? null,
      dnssec_ad: row?.dnssec_ad === 1 ? true : row?.dnssec_ad === 0 ? false : null,
      answer_count: row?.answer_count ?? null,
      dnssec_algorithms: postureEntry ? postureEntry.algorithms : null,
      dnssec_posture: postureEntry ? postureEntry.posture : null,
      status_detail: row?.status_detail ?? "Awaiting probe",
      checked_at: row?.checked_at_ms ? toIsoOrNull(row.checked_at_ms) : null,
    };
  });

  const eventsOut = [...events]
    .sort((a, b) => {
      const ta = safeSortMs(a.started_at_ms);
      const tb = safeSortMs(b.started_at_ms);
      if (tb !== ta) return tb - ta;
      return compareIdsAsc(a.event_id, b.event_id);
    })
    .slice(0, 50)
    .map((e) => ({
      event_id: e.event_id,
      source: e.source,
      entity_type: e.entity_type,
      entity_code: e.entity_code,
      entity_name: e.entity_name,
      datasource: e.datasource,
      title: e.title,
      summary: e.summary,
      severity: e.severity,
      score: e.score,
      started_at: toIsoStrict(e.started_at_ms),
      ended_at: e.ended_at_ms ? toIsoStrict(e.ended_at_ms) : null,
      reference_url: validatePublicHttpsUrl(e.reference_url) ?? "https://eyeeh.ca/network/",
    }));

  const countryStats = parseMetaJson<CaCountryStats>(metaByKey, "ca_country_stats");
  const rawIxps = parseMetaJson<CaIxpEntry[]>(metaByKey, "ca_ixps") ?? [];
  const ixps = rawIxps.map((ix) => ({
    ...ix,
    website: ix.website ? validatePublicHttpsUrl(ix.website) : null,
  }));
  const atlasSummary = parseMetaJson<AtlasCaSummary>(metaByKey, "atlas_ca_summary");
  const rawVendorDns = metaByKey.get("vendor_dns_health");
  const vendorDnsSnap = parseVendorDnsSnapshot(rawVendorDns?.payload_json);
  const vendorDnsEntries = Object.values(vendorDnsSnap.entries)
    .map((val) => ({
      slug: val.slug,
      host: val.host,
      resolver: val.resolver,
      status: val.status,
      dns_status: val.dns_status,
      dnssec_ad: val.dnssec_ad,
      answer_count: val.answer_count,
      ttl_min: val.ttl_min,
      latency_ms: val.latency_ms,
      checked_at: val.checked_at_ms > 0 ? toIsoOrNull(val.checked_at_ms) : null,
    }))
    .sort((a, b) => a.slug.localeCompare(b.slug));
  const radarSummary = parseMetaJson<RadarCaSummary>(metaByKey, "radar_ca_summary") ?? {
    status: "token_required",
    license: "CC BY-NC 4.0",
    dashboard_url: "https://radar.cloudflare.com/ca",
    checked_at: null,
    dnssec_pct: null,
    dns_noerror_pct: null,
    dns_nxdomain_pct: null,
    outage_count_7d: null,
    hijack_events_7d: null,
    leak_events_7d: null,
    note: "Live Radar API polling is not yet enabled; direct Radar dashboard links remain active.",
  };

  const syncByKey = new Map<string, FeedSyncStateRow>(
    (feedSyncStates ?? []).map((s) => [s.feed_key, s]),
  );
  const collectorKeys = [
    ["net_doh_ca", "DoH DNS & DNSSEC Probes"],
    ["net_ioda_ca", "IODA (Georgia Tech)"],
    ["net_atlas_ca", "RIPE Atlas CA Probes"],
    ["net_ripestat_ca", "RIPEstat Country Stats"],
    ["net_ripestat_asns", "RIPEstat ASN Overview"],
    ["net_peeringdb_ixps", "PeeringDB CA IXPs"],
    ["net_radar_ca", "Cloudflare Radar CA (optional)"],
  ] as const;

  const summary = {
    networks_total: networksOut.length,
    networks_operational: networksOut.filter((n) => n.status === "operational").length,
    networks_impacted: networksOut.filter(
      (n) => n.status === "degraded" || n.status === "partial_outage" || n.status === "major_outage",
    ).length,
    networks_unknown: networksOut.filter((n) => n.status === "unknown").length,
    dns_healthy: dnsOut.filter((d) => d.status === "operational").length,
    dns_total: dnsOut.length,
    dns_pqc_ready: dnsOut.filter((d) => d.dnssec_posture === "pqc_ready").length,
    dns_cnsa_interim: dnsOut.filter((d) => d.dnssec_posture === "cnsa_interim_compliant").length,
    dns_transitional: dnsOut.filter((d) => d.dnssec_posture === "transitional").length,
    dns_pre_2028_deprecated: dnsOut.filter((d) => d.dnssec_posture === "pre_2028_deprecated").length,
    vendor_dns_checked: vendorDnsEntries.length,
    vendor_dns_healthy: vendorDnsEntries.filter((v) => v.status === "operational").length,
    vendor_dns_dnssec: vendorDnsEntries.filter((v) => v.dnssec_ad === true).length,
    active_events: eventsOut.filter((e) => e.ended_at === null).length,
    recent_events: eventsOut.length,
    ixp_count: ixps.length,
  };

  return {
    schema_version: 1,
    country: "CA",
    generated_at: generatedAt,
    attribution_notice: `${IODA_ATTRIBUTION} RIPEstat & RIPE Atlas data provided by RIPE NCC (sourceapp=eyeeh-enhancedheuristics). IXP data from PeeringDB. ${RADAR_ATTRIBUTION}. External Hurricane Electric BGP Toolkit links (bgp.he.net) are link-only and never scraped.`,
    portal_links: {
      radar_ca: "https://radar.cloudflare.com/ca",
      bgp_he_ca: "https://bgp.he.net/country/CA",
      ioda_ca: "https://ioda.inetintel.cc.gatech.edu/country/CA",
      ripe_atlas_ca: "https://atlas.ripe.net/probes/?search=CA",
      peeringdb_ca: "https://www.peeringdb.com/search/v2?q=CA",
      bgp_tools: "https://bgp.tools/",
    },
    summary,
    country_stats: countryStats,
    atlas_summary: atlasSummary,
    radar: radarSummary,
    dns_resolvers: dnsOut,
    vendor_dns: vendorDnsEntries,
    networks: networksOut,
    ixps,
    events: eventsOut,
    collectors: collectorKeys.map(([key, name]) => {
      const s = syncByKey.get(key);
      return {
        key,
        name,
        last_synced_at: s ? toIsoOrNull(s.last_synced_at_ms) : null,
        last_status: s ? s.last_status : null,
      };
    }),
  };
}
