/**
 * RFC 4287 Atom 1.0 feed generator (/feed.xml) with zero CDATA, type="text" summaries,
 * strict XML escaping, and deterministic RFC 4151 tag URIs (E7).
 */

import { isPlausibleEpochMs, toIsoStrict } from "./json.ts";
import {
  MAX_SUMMARY_LEN,
  MAX_TITLE_LEN,
  escapeXml,
  safeRfc4151IdSync,
  stripHtmlAndControl,
  validateHttpsUrl,
} from "../sanitize.ts";
import type { IncidentRow, ServiceConfig, ServicesCatalog } from "../types.ts";

const MAX_FEED_ENTRIES = 50;
const DEFAULT_DATA_ORIGIN = "https://data.eyeeh.ca";
const DEFAULT_SITE_ORIGIN = "https://eyeeh.ca";
const STABLE_EMPTY_ISO = "2026-01-01T00:00:00.000Z";
const XML10_DISALLOWED_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\uFFFE\uFFFF]/g;

function escapeXml10(text: string): string {
  return escapeXml(text.replace(XML10_DISALLOWED_RE, ""));
}

function safeSortMs(epochMs: number): number {
  return Number.isFinite(epochMs) ? Math.trunc(epochMs) : -1;
}

export interface AtomFeedInput {
  catalog: ServicesCatalog;
  incidents: readonly IncidentRow[];
  generatedAtMs?: number;
  dataOrigin?: string;
  siteOrigin?: string;
}

function buildTagUri(slug: string, vendorIncidentId: string, status: string): string {
  const safeSlug = safeRfc4151IdSync(slug);
  const safeId = safeRfc4151IdSync(vendorIncidentId);
  const safeStatus = safeRfc4151IdSync((status || "updated").toLowerCase());
  return `tag:eyeeh.ca,2026:incident:${safeSlug}:${safeId}:${safeStatus}`;
}

function trimTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return end === value.length ? value : value.slice(0, end);
}

/**
 * Generates an RFC 4287 Atom 1.0 XML feed containing up to 50 recent incidents.
 * Uses deterministic max(updated_at_ms) when generatedAtMs is omitted so unchanged
 * feeds produce identical SHA-256 digests and avoid unnecessary R2 writes.
 */
export function buildAtomFeedXml(input: AtomFeedInput): string {
  const { catalog, incidents, generatedAtMs } = input;
  const dataOrigin = trimTrailingSlashes(input.dataOrigin ?? DEFAULT_DATA_ORIGIN);
  const siteOrigin = trimTrailingSlashes(input.siteOrigin ?? DEFAULT_SITE_ORIGIN);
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
      return a.incident_id.localeCompare(b.incident_id);
    })
    .slice(0, MAX_FEED_ENTRIES);

  const maxUpdatedMs = sorted.reduce(
    (max, inc) =>
      isPlausibleEpochMs(inc.updated_at_ms) && inc.updated_at_ms > max
        ? inc.updated_at_ms
        : max,
    0,
  );
  const feedUpdatedIso =
    generatedAtMs !== undefined
      ? toIsoStrict(generatedAtMs)
      : maxUpdatedMs > 0
        ? toIsoStrict(maxUpdatedMs)
        : STABLE_EMPTY_ISO;

  const lines: string[] = [
    '<?xml version="1.0" encoding="utf-8"?>',
    '<feed xmlns="http://www.w3.org/2005/Atom">',
    "  <id>tag:eyeeh.ca,2026:feed</id>",
    "  <title>EyeEh — Canadian Business Service Status</title>",
    "  <subtitle>Direct platform availability incidents affecting Canadian business operations.</subtitle>",
    `  <updated>${escapeXml10(feedUpdatedIso)}</updated>`,
    `  <link rel="self" type="application/atom+xml" href="${escapeXml10(`${dataOrigin}/feed.xml`)}"/>`,
    `  <link rel="alternate" type="text/html" href="${escapeXml10(`${siteOrigin}/`)}"/>`,
    "  <author>",
    "    <name>EyeEh (Enhanced Heuristics)</name>",
    "  </author>",
  ];

  for (const inc of sorted) {
    const svc = serviceMap.get(inc.slug);
    const serviceName = svc?.display_name ?? inc.slug;
    const cleanTitle = stripHtmlAndControl(`${serviceName}: ${inc.title}`, MAX_TITLE_LEN);
    const cleanStatus = stripHtmlAndControl(inc.status, 40) || "updated";
    const summaryRaw = inc.summary.length > 0 ? inc.summary : `${serviceName} (${cleanStatus})`;
    const cleanSummary = stripHtmlAndControl(summaryRaw, MAX_SUMMARY_LEN);
    const entryUrl = svc
      ? (validateHttpsUrl(inc.vendor_url, svc.allowed_hosts) ?? svc.official_status_url)
      : `${siteOrigin}/`;
    const tagUri = buildTagUri(inc.slug, inc.vendor_incident_id, cleanStatus);
    const updatedIso = toIsoStrict(inc.updated_at_ms);
    const publishedIso = toIsoStrict(inc.started_at_ms, updatedIso);

    lines.push("  <entry>");
    lines.push(`    <id>${escapeXml10(tagUri)}</id>`);
    lines.push(`    <title type="text">${escapeXml10(cleanTitle)}</title>`);
    lines.push(`    <updated>${escapeXml10(updatedIso)}</updated>`);
    lines.push(`    <published>${escapeXml10(publishedIso)}</published>`);
    lines.push(`    <link rel="alternate" type="text/html" href="${escapeXml10(entryUrl)}"/>`);
    lines.push(`    <category term="${escapeXml10(safeRfc4151IdSync(inc.slug))}"/>`);
    lines.push(`    <summary type="text">${escapeXml10(cleanSummary)}</summary>`);
    lines.push("  </entry>");
  }

  lines.push("</feed>");
  return `${lines.join("\n")}\n`;
}
