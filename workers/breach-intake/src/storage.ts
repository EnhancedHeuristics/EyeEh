import type {
  BreachTipSubmission,
  D1Database,
  D1Result,
  ObservedClientTelemetry,
  PublicTipReceipt,
  StoredTipOutcome,
  TipChannel,
  TipStatus,
} from "./types.ts";

const encoder = new TextEncoder();

export const VALID_TIP_STATUSES: ReadonlyArray<TipStatus> = [
  "staged",
  "reviewing",
  "verified",
  "duplicate",
  "rejected",
  "published",
];

export const MAX_DAILY_SUBMISSIONS = 250;
export const MAX_DAILY_D1_WRITES = 2500;
export const INITIAL_ESTIMATED_D1_WRITES = 10;
export const NONCE_CLEANUP_LIMIT = 50;

function extractD1WriteCount(res: D1Result<unknown> | undefined): {
  writes: number;
  hasRowsWrittenMeta: boolean;
} {
  const rawRowsWritten = res?.meta?.rows_written;
  const hasRowsWrittenMeta = typeof rawRowsWritten === "number" && Number.isFinite(rawRowsWritten);
  const rowsWritten = hasRowsWrittenMeta ? Math.max(0, Math.trunc(rawRowsWritten)) : 0;
  const changes =
    typeof res?.meta?.changes === "number" && Number.isFinite(res.meta.changes)
      ? Math.max(0, Math.trunc(res.meta.changes))
      : 0;
  return {
    writes: Math.max(rowsWritten, changes),
    hasRowsWrittenMeta,
  };
}

export async function isIntakeQuotaAvailable(
  db: D1Database,
  utcDay: string,
  estimatedWrites = INITIAL_ESTIMATED_D1_WRITES,
): Promise<boolean> {
  const safeWrites = Math.max(1, Math.trunc(estimatedWrites));
  const row = await db
    .prepare("SELECT submissions, d1_writes FROM intake_quota_ledger WHERE utc_day = ? LIMIT 1")
    .bind(utcDay)
    .first<{ submissions: number; d1_writes: number }>();
  if (!row) return true;
  return (
    row.submissions + 1 <= MAX_DAILY_SUBMISSIONS &&
    row.d1_writes + safeWrites <= MAX_DAILY_D1_WRITES
  );
}

export async function reserveIntakeWriteQuota(
  db: D1Database,
  utcDay: string,
  estimatedWrites: number,
  nowIso: string,
): Promise<{ allowed: boolean; writes: number; hasRowsWrittenMeta: boolean }> {
  const safeWrites = Math.max(1, Math.trunc(estimatedWrites));
  const res = await db
    .prepare(
      `INSERT INTO intake_quota_ledger (utc_day, submissions, d1_writes, updated_at)
       VALUES (?, 1, ?, ?)
       ON CONFLICT(utc_day) DO UPDATE SET
         submissions = intake_quota_ledger.submissions + 1,
         d1_writes = intake_quota_ledger.d1_writes + excluded.d1_writes,
         updated_at = excluded.updated_at
       WHERE intake_quota_ledger.submissions + 1 <= ?
         AND intake_quota_ledger.d1_writes + excluded.d1_writes <= ?`,
    )
    .bind(utcDay, safeWrites, nowIso, MAX_DAILY_SUBMISSIONS, MAX_DAILY_D1_WRITES)
    .run();
  const metric = extractD1WriteCount(res);
  return {
    allowed: (res.meta?.changes ?? 0) === 1,
    writes: metric.writes,
    hasRowsWrittenMeta: metric.hasRowsWrittenMeta,
  };
}

export async function reconcileIntakeWriteQuota(
  db: D1Database,
  utcDay: string,
  deltaWrites: number,
  nowIso: string,
): Promise<void> {
  const safeDelta = Math.trunc(deltaWrites);
  if (!Number.isFinite(safeDelta) || safeDelta === 0) return;
  await db
    .prepare(
      `UPDATE intake_quota_ledger
       SET d1_writes = MAX(0, d1_writes + ?),
           updated_at = ?
       WHERE utc_day = ?`,
    )
    .bind(safeDelta, nowIso, utcDay)
    .run();
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export async function isNonceUsed(db: D1Database, challengeId: string): Promise<boolean> {
  const row = await db
    .prepare("SELECT 1 AS used FROM used_nonces WHERE challenge_id = ? LIMIT 1")
    .bind(challengeId)
    .first<{ used: number }>();
  return row !== null;
}

async function cleanupExpiredNoncesBounded(
  db: D1Database,
  nowSec: number,
): Promise<{ writes: number; hasRowsWrittenMeta: boolean }> {
  const delRes = await db
    .prepare(
      `DELETE FROM used_nonces
       WHERE rowid IN (
         SELECT rowid FROM used_nonces WHERE expires_at < ? LIMIT ${NONCE_CLEANUP_LIMIT}
       )`,
    )
    .bind(nowSec)
    .run();
  return extractD1WriteCount(delRes);
}

export async function consumeNonce(
  db: D1Database,
  challengeId: string,
  expiresAt: number,
  nowSec: number,
): Promise<boolean> {
  // Insert first so replayed nonces trigger 0 extra DELETE writes.
  // Let D1 errors propagate (HTTP 500) rather than masking outages as 409 replays.
  const res = await db
    .prepare("INSERT OR IGNORE INTO used_nonces (challenge_id, expires_at) VALUES (?, ?)")
    .bind(challengeId, expiresAt)
    .run();
  const changes = res.meta?.changes ?? 0;
  if (changes !== 1) {
    return false;
  }
  // Opportunistic bounded cleanup of expired nonces only after accepting a fresh nonce.
  await cleanupExpiredNoncesBounded(db, nowSec);
  return true;
}

/**
 * Atomically inserts a fresh PoW nonce AND reserves the daily intake quota in a single
 * db.batch transaction so concurrent bursts at the cap boundary (e.g. submissions = 249)
 * cannot write extra used_nonces rows or run expired-nonce cleanup DELETEs.
 */
export async function consumeNonceAndReserveQuotaAtomic(
  db: D1Database,
  challengeId: string,
  expiresAt: number,
  nowSec: number,
  utcDay: string,
  nowIso: string,
  estimatedWrites = INITIAL_ESTIMATED_D1_WRITES,
): Promise<{
  status: "ok" | "replayed" | "quota_exceeded";
  writes: number;
  hasRowsWrittenMeta: boolean;
}> {
  const safeWrites = Math.max(1, Math.trunc(estimatedWrites));
  const [nonceRes, quotaRes] = await db.batch([
    db
      .prepare(
        `INSERT OR IGNORE INTO used_nonces (challenge_id, expires_at)
         SELECT ?1, ?2
         WHERE COALESCE((SELECT submissions FROM intake_quota_ledger WHERE utc_day = ?3), 0) + 1 <= ?4
           AND COALESCE((SELECT d1_writes FROM intake_quota_ledger WHERE utc_day = ?3), 0) + ?5 <= ?6`,
      )
      .bind(
        challengeId,
        expiresAt,
        utcDay,
        MAX_DAILY_SUBMISSIONS,
        safeWrites,
        MAX_DAILY_D1_WRITES,
      ),
    db
      .prepare(
        `INSERT INTO intake_quota_ledger (utc_day, submissions, d1_writes, updated_at)
         SELECT ?1, 1, ?2, ?3
         WHERE changes() = 1
           AND COALESCE((SELECT submissions FROM intake_quota_ledger WHERE utc_day = ?1), 0) + 1 <= ?4
           AND COALESCE((SELECT d1_writes FROM intake_quota_ledger WHERE utc_day = ?1), 0) + ?2 <= ?5
         ON CONFLICT(utc_day) DO UPDATE SET
           submissions = intake_quota_ledger.submissions + 1,
           d1_writes = intake_quota_ledger.d1_writes + excluded.d1_writes,
           updated_at = excluded.updated_at
         WHERE intake_quota_ledger.submissions + 1 <= ?4
           AND intake_quota_ledger.d1_writes + excluded.d1_writes <= ?5`,
      )
      .bind(utcDay, safeWrites, nowIso, MAX_DAILY_SUBMISSIONS, MAX_DAILY_D1_WRITES),
  ]);

  const nonceChanges = nonceRes?.meta?.changes ?? 0;
  const quotaChanges = quotaRes?.meta?.changes ?? 0;
  if (nonceChanges !== 1 || quotaChanges !== 1) {
    if (nonceChanges === 0 && (await isNonceUsed(db, challengeId))) {
      return { status: "replayed", writes: 0, hasRowsWrittenMeta: false };
    }
    return { status: "quota_exceeded", writes: 0, hasRowsWrittenMeta: false };
  }

  const nonceMetric = extractD1WriteCount(nonceRes);
  const quotaMetric = extractD1WriteCount(quotaRes);
  // Run bounded expired-nonce cleanup ONLY after both atomic nonce insert and quota reservation succeed.
  const cleanupMetric = await cleanupExpiredNoncesBounded(db, nowSec);
  return {
    status: "ok",
    writes: nonceMetric.writes + quotaMetric.writes + cleanupMetric.writes,
    hasRowsWrittenMeta:
      nonceMetric.hasRowsWrittenMeta ||
      quotaMetric.hasRowsWrittenMeta ||
      cleanupMetric.hasRowsWrittenMeta,
  };
}

export async function computeTipFingerprint(
  submission: BreachTipSubmission,
  nowMs: number,
): Promise<string> {
  const normEntity = submission.entity_name
    .normalize("NFKD")
    .replace(/\p{M}+/gu, "")
    .toLowerCase()
    .replace(/[^\p{L}\p{N}]+/gu, " ")
    .trim();
  const normDomain = submission.entity_domain ?? "";
  const bucket30d = Math.floor(nowMs / (30 * 24 * 3600 * 1000));
  const key = `${normEntity}|${normDomain}|${submission.incident_category}|${bucket30d}`;
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(key));
  return bytesToHex(new Uint8Array(digest));
}

function generateTipId(): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return `tip_${bytesToHex(bytes)}`;
}

async function corroborateExistingTip(
  db: D1Database,
  existing: {
    id: string;
    status: TipStatus;
    channel: TipChannel;
    corroborations: number;
    created_at: string;
    updated_at: string;
  },
  input: {
    submission: BreachTipSubmission;
    observedClient: ObservedClientTelemetry;
    channel: TipChannel;
  },
  nowIso: string,
): Promise<StoredTipOutcome> {
  const escalatedChannel: TipChannel =
    existing.channel === "private_sensitive" || input.channel === "private_sensitive"
      ? "private_sensitive"
      : "private_triage";
  const receiptId = generateTipId();
  const batchRes = await db.batch<{ corroborations: number }>([
    db
      .prepare(
        "UPDATE breach_tips SET corroborations = corroborations + 1, channel = ?, updated_at = ? WHERE id = ? RETURNING corroborations",
      )
      .bind(escalatedChannel, nowIso, existing.id),
    db
      .prepare(
        `INSERT INTO tip_corroborations
          (tip_id, receipt_id, reporter_role, reporter_contact, evidence_urls_json, summary_note, observed_client_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        existing.id,
        receiptId,
        input.submission.reporter_role,
        input.submission.reporter_contact,
        JSON.stringify(input.submission.evidence_urls),
        input.submission.summary.slice(0, 500),
        JSON.stringify(input.observedClient),
        nowIso,
      ),
  ]);
  const [updateRes, insertRes] = batchRes;
  const m1 = extractD1WriteCount(updateRes);
  const m2 = extractD1WriteCount(insertRes);

  const returnedCount = updateRes?.results?.[0]?.corroborations;

  return {
    id: existing.id,
    receipt_id: receiptId,
    status: existing.status,
    channel: escalatedChannel,
    deduplicated: true,
    corroborations:
      typeof returnedCount === "number" ? returnedCount : existing.corroborations + 1,
    created_at: existing.created_at,
    updated_at: nowIso,
    d1_writes: m1.writes + m2.writes,
    has_rows_written_meta: m1.hasRowsWrittenMeta || m2.hasRowsWrittenMeta,
  };
}

export async function storeOrCorroborateTip(
  db: D1Database,
  input: {
    submission: BreachTipSubmission;
    observedClient: ObservedClientTelemetry;
    channel: TipChannel;
    sensitivityReasons: string[];
  },
  nowMs: number,
): Promise<StoredTipOutcome> {
  const nowIso = new Date(nowMs).toISOString();
  const fingerprint = await computeTipFingerprint(input.submission, nowMs);

  const selectExisting = () =>
    db
      .prepare(
        "SELECT id, status, channel, corroborations, created_at, updated_at FROM breach_tips WHERE fingerprint = ?",
      )
      .bind(fingerprint)
      .first<{
        id: string;
        status: TipStatus;
        channel: TipChannel;
        corroborations: number;
        created_at: string;
        updated_at: string;
      }>();

  const existing = await selectExisting();
  if (existing) {
    return corroborateExistingTip(db, existing, input, nowIso);
  }

  const id = generateTipId();
  let insertWrites = 0;
  let hasRowsWrittenMeta = false;
  try {
    const insertRes = await db
      .prepare(
        `INSERT INTO breach_tips (
          id, fingerprint, entity_name, entity_domain, sector_slug, jurisdiction,
          incident_category, severity, incident_date, summary,
          affected_data_types_json, evidence_urls_json, reporter_role, reporter_contact,
          channel, sensitivity_reasons_json, observed_client_json,
          status, corroborations, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'staged', 1, ?, ?)`,
      )
      .bind(
        id,
        fingerprint,
        input.submission.entity_name,
        input.submission.entity_domain,
        input.submission.sector_slug,
        input.submission.jurisdiction,
        input.submission.incident_category,
        input.submission.severity,
        input.submission.incident_date,
        input.submission.summary,
        JSON.stringify(input.submission.affected_data_types),
        JSON.stringify(input.submission.evidence_urls),
        input.submission.reporter_role,
        input.submission.reporter_contact,
        input.channel,
        JSON.stringify(input.sensitivityReasons),
        JSON.stringify(input.observedClient),
        nowIso,
        nowIso,
      )
      .run();
    const metric = extractD1WriteCount(insertRes);
    insertWrites = metric.writes;
    hasRowsWrittenMeta = metric.hasRowsWrittenMeta;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/UNIQUE constraint|SQLITE_CONSTRAINT/i.test(msg)) {
      const raced = await selectExisting();
      if (raced) {
        return corroborateExistingTip(db, raced, input, nowIso);
      }
    }
    throw err;
  }

  return {
    id,
    receipt_id: id,
    status: "staged",
    channel: input.channel,
    deduplicated: false,
    corroborations: 1,
    created_at: nowIso,
    updated_at: nowIso,
    d1_writes: insertWrites,
    has_rows_written_meta: hasRowsWrittenMeta,
  };
}

export async function getPublicTipReceipt(
  db: D1Database,
  id: string,
): Promise<PublicTipReceipt | null> {
  if (!/^tip_[0-9a-f]{16}$/.test(id)) {
    return null;
  }
  const primary = await db
    .prepare("SELECT id, status, created_at, updated_at FROM breach_tips WHERE id = ?")
    .bind(id)
    .first<PublicTipReceipt>();
  if (primary) {
    return {
      id: primary.id,
      status: primary.status,
      created_at: primary.created_at,
      updated_at: primary.updated_at,
    };
  }
  const corroborated = await db
    .prepare(
      `SELECT receipt_id AS id, created_at
       FROM tip_corroborations
       WHERE receipt_id = ?
       LIMIT 1`,
    )
    .bind(id)
    .first<{ id: string; created_at: string }>();
  if (!corroborated) return null;
  // Never expose the original tip's triage status or updated_at on a corroboration receipt
  // so submitters cannot infer whether another reporter already filed a matching tip.
  return {
    id: corroborated.id,
    status: "staged",
    created_at: corroborated.created_at,
    updated_at: corroborated.created_at,
  };
}

export async function listAdminTips(
  db: D1Database,
  filters: {
    channel?: string;
    status?: string;
    sector?: string;
    jurisdiction?: string;
    limit?: number;
  },
): Promise<Array<Record<string, unknown>>> {
  const clauses: string[] = [];
  const params: unknown[] = [];

  if (filters.channel) {
    clauses.push("channel = ?");
    params.push(filters.channel);
  }
  if (filters.status) {
    clauses.push("status = ?");
    params.push(filters.status);
  }
  if (filters.sector) {
    clauses.push("sector_slug = ?");
    params.push(filters.sector);
  }
  if (filters.jurisdiction) {
    clauses.push("jurisdiction = ?");
    params.push(filters.jurisdiction.toUpperCase());
  }

  const limit = Math.max(1, Math.min(100, filters.limit ?? 25));
  const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const sql = `SELECT * FROM breach_tips ${where} ORDER BY created_at DESC LIMIT ?`;
  params.push(limit);

  const res = await db.prepare(sql).bind(...params).all<Record<string, unknown>>();
  return res.results ?? [];
}

export async function getAdminTipStats(db: D1Database): Promise<Record<string, unknown>> {
  const [byStatus, byChannel, bySector, byPt] = await Promise.all([
    db.prepare("SELECT status, COUNT(*) AS count FROM breach_tips GROUP BY status").all(),
    db.prepare("SELECT channel, COUNT(*) AS count FROM breach_tips GROUP BY channel").all(),
    db.prepare("SELECT sector_slug, COUNT(*) AS count FROM breach_tips GROUP BY sector_slug").all(),
    db.prepare("SELECT jurisdiction, COUNT(*) AS count FROM breach_tips GROUP BY jurisdiction").all(),
  ]);
  return {
    by_status: byStatus.results ?? [],
    by_channel: byChannel.results ?? [],
    by_sector: bySector.results ?? [],
    by_jurisdiction: byPt.results ?? [],
  };
}

export async function getAdminTipDetail(
  db: D1Database,
  id: string,
): Promise<Record<string, unknown> | null> {
  if (!/^tip_[0-9a-f]{16}$/.test(id)) return null;
  const tip = await db
    .prepare("SELECT * FROM breach_tips WHERE id = ?")
    .bind(id)
    .first<Record<string, unknown>>();
  if (!tip) return null;
  const corrs = await db
    .prepare(
      `SELECT id, receipt_id, reporter_role, reporter_contact, evidence_urls_json, summary_note, observed_client_json, created_at
       FROM tip_corroborations
       WHERE tip_id = ?
       ORDER BY created_at DESC
       LIMIT 50`,
    )
    .bind(id)
    .all<Record<string, unknown>>();
  return {
    ...tip,
    corroborations_list: corrs.results ?? [],
  };
}

export async function updateAdminTipStatus(
  db: D1Database,
  id: string,
  nextStatus: string,
  updatedAtIso: string,
): Promise<boolean> {
  if (!/^tip_[0-9a-f]{16}$/.test(id)) return false;
  if (!VALID_TIP_STATUSES.includes(nextStatus as TipStatus)) return false;
  const res = await db
    .prepare("UPDATE breach_tips SET status = ?, updated_at = ? WHERE id = ?")
    .bind(nextStatus, updatedAtIso, id)
    .run();
  return (res.meta?.changes ?? 0) === 1;
}
