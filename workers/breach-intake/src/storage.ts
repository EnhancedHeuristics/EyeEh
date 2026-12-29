import type {
  AdminDeleteOutcome,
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

// Accepts both legacy 16-hex (64-bit) and new 32-hex (128-bit) tip/receipt IDs.
export const TIP_ID_RE = /^tip_[0-9a-f]{16}(?:[0-9a-f]{16})?$/;

export const MAX_DAILY_SUBMISSIONS = 250;
export const MAX_DAILY_D1_WRITES = 2500;
export const INITIAL_ESTIMATED_D1_WRITES = 18;
export const NONCE_CLEANUP_LIMIT = 3;
export const MIN_HEADROOM_FOR_CLEANUP = 50;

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

export async function getDailySubmissionCount(
  db: D1Database,
  utcDay: string,
): Promise<number> {
  const row = await db
    .prepare("SELECT submissions FROM intake_quota_ledger WHERE utc_day = ? LIMIT 1")
    .bind(utcDay)
    .first<{ submissions: number }>();
  return typeof row?.submissions === "number" && Number.isFinite(row.submissions)
    ? Math.max(0, Math.trunc(row.submissions))
    : 0;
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

  // Headroom-aware bounded expired-nonce cleanup: skip when remaining daily D1 write
  // budget is below MIN_HEADROOM_FOR_CLEANUP so boundary bursts cannot overshoot 2,500/day.
  const ledgerRow = await db
    .prepare("SELECT d1_writes FROM intake_quota_ledger WHERE utc_day = ? LIMIT 1")
    .bind(utcDay)
    .first<{ d1_writes: number }>();
  const currentD1Writes = ledgerRow?.d1_writes ?? safeWrites;
  const remainingHeadroom = MAX_DAILY_D1_WRITES - currentD1Writes;
  const cleanupMetric =
    remainingHeadroom >= MIN_HEADROOM_FOR_CLEANUP
      ? await cleanupExpiredNoncesBounded(db, nowSec)
      : { writes: 0, hasRowsWrittenMeta: false };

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
  // 128-bit (16-byte) unguessable capability receipt ID: tip_<32-hex>
  const bytes = new Uint8Array(16);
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
    sensitivityReasons: string[];
  },
  nowIso: string,
): Promise<StoredTipOutcome> {
  const receiptId = generateTipId();
  // Atomic monotonic channel escalation in SQL (never downgrades private_sensitive -> private_triage).
  // Deliberately leaves status_updated_at untouched so primary submitters cannot observe
  // corroboration timestamps via public receipt polling (eliminates whistleblower oracle).
  const batchRes = await db.batch<{ corroborations: number; channel: TipChannel }>([
    db
      .prepare(
        `UPDATE breach_tips
         SET corroborations = corroborations + 1,
             channel = CASE
               WHEN channel = 'private_sensitive' OR ? = 'private_sensitive' THEN 'private_sensitive'
               ELSE 'private_triage'
             END,
             updated_at = ?
         WHERE id = ?
         RETURNING corroborations, channel`,
      )
      .bind(input.channel, nowIso, existing.id),
    db
      .prepare(
        `INSERT INTO tip_corroborations
          (tip_id, receipt_id, reporter_role, reporter_contact, evidence_urls_json,
           summary_note, severity, incident_date, affected_data_types_json,
           sensitivity_reasons_json, observed_client_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        existing.id,
        receiptId,
        input.submission.reporter_role,
        input.submission.reporter_contact,
        JSON.stringify(input.submission.evidence_urls),
        input.submission.summary.slice(0, 2000),
        input.submission.severity,
        input.submission.incident_date,
        JSON.stringify(input.submission.affected_data_types),
        JSON.stringify(input.sensitivityReasons),
        JSON.stringify(input.observedClient),
        nowIso,
      ),
  ]);
  const [updateRes, insertRes] = batchRes;
  const m1 = extractD1WriteCount(updateRes);
  const m2 = extractD1WriteCount(insertRes);

  const returnedRow = updateRes?.results?.[0];
  const resolvedChannel: TipChannel =
    returnedRow?.channel === "private_sensitive" ||
    existing.channel === "private_sensitive" ||
    input.channel === "private_sensitive"
      ? "private_sensitive"
      : "private_triage";

  return {
    id: existing.id,
    receipt_id: receiptId,
    status: existing.status,
    channel: resolvedChannel,
    deduplicated: true,
    corroborations:
      typeof returnedRow?.corroborations === "number"
        ? returnedRow.corroborations
        : existing.corroborations + 1,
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

  // Only corroborate against active tips ('staged', 'reviewing', 'verified') so terminal
  // rows ('rejected', 'duplicate', 'published') can never sinkhole new whistleblower reports.
  const selectExistingActive = () =>
    db
      .prepare(
        `SELECT id, status, channel, corroborations, created_at, updated_at
         FROM breach_tips
         WHERE fingerprint = ?
           AND status IN ('staged', 'reviewing', 'verified')
         LIMIT 1`,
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

  const existing = await selectExistingActive();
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
          status, corroborations, created_at, updated_at, status_updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'staged', 1, ?, ?, ?)`,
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
        nowIso,
      )
      .run();
    const metric = extractD1WriteCount(insertRes);
    insertWrites = metric.writes;
    hasRowsWrittenMeta = metric.hasRowsWrittenMeta;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/UNIQUE constraint|SQLITE_CONSTRAINT/i.test(msg)) {
      const raced = await selectExistingActive();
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

/**
 * Single-round-trip UNION ALL public receipt lookup:
 * - Eliminates the 1-query vs 2-query D1 latency side-channel oracle.
 * - Exposes only status_updated_at (mutated solely by maintainer status changes) so
 *   corroborations never leak timestamps to prior submitters.
 */
export async function getPublicTipReceipt(
  db: D1Database,
  id: string,
): Promise<PublicTipReceipt | null> {
  if (!TIP_ID_RE.test(id)) {
    return null;
  }
  const row = await db
    .prepare(
      `SELECT id, status, created_at, COALESCE(status_updated_at, created_at) AS updated_at
       FROM breach_tips
       WHERE id = ?1
       UNION ALL
       SELECT receipt_id AS id, 'staged' AS status, created_at, created_at AS updated_at
       FROM tip_corroborations
       WHERE receipt_id = ?1
       LIMIT 1`,
    )
    .bind(id)
    .first<PublicTipReceipt>();
  if (!row) return null;
  return {
    id: row.id,
    status: row.status,
    created_at: row.created_at,
    updated_at: row.updated_at,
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
  if (!TIP_ID_RE.test(id)) return null;
  let tipId = id;
  let matchedCorroborationReceiptId: string | null = null;

  let tip = await db
    .prepare("SELECT * FROM breach_tips WHERE id = ?")
    .bind(tipId)
    .first<Record<string, unknown>>();

  // Support looking up corroboration receipt IDs so maintainers can honor PIPEDA / Law 25
  // access, correction, and deletion requests for every issued receipt.
  if (!tip) {
    const corr = await db
      .prepare("SELECT tip_id FROM tip_corroborations WHERE receipt_id = ? LIMIT 1")
      .bind(id)
      .first<{ tip_id: string }>();
    if (!corr) return null;
    tipId = corr.tip_id;
    matchedCorroborationReceiptId = id;
    tip = await db
      .prepare("SELECT * FROM breach_tips WHERE id = ?")
      .bind(tipId)
      .first<Record<string, unknown>>();
    if (!tip) return null;
  }

  const [corrs, corrCountRow] = await Promise.all([
    db
      .prepare(
        `SELECT id, receipt_id, reporter_role, reporter_contact, evidence_urls_json,
                summary_note, severity, incident_date, affected_data_types_json,
                sensitivity_reasons_json, observed_client_json, created_at
         FROM tip_corroborations
         WHERE tip_id = ?
         ORDER BY created_at DESC
         LIMIT 50`,
      )
      .bind(tipId)
      .all<Record<string, unknown>>(),
    db
      .prepare("SELECT COUNT(*) AS total FROM tip_corroborations WHERE tip_id = ?")
      .bind(tipId)
      .first<{ total: number }>(),
  ]);

  return {
    ...tip,
    ...(matchedCorroborationReceiptId
      ? { matched_corroboration_receipt_id: matchedCorroborationReceiptId }
      : {}),
    corroborations_total: corrCountRow?.total ?? (corrs.results?.length ?? 0),
    corroborations_list: corrs.results ?? [],
  };
}

export async function updateAdminTipStatus(
  db: D1Database,
  id: string,
  nextStatus: string,
  updatedAtIso: string,
): Promise<boolean> {
  if (!TIP_ID_RE.test(id)) return false;
  if (!VALID_TIP_STATUSES.includes(nextStatus as TipStatus)) return false;
  const res = await db
    .prepare(
      "UPDATE breach_tips SET status = ?, updated_at = ?, status_updated_at = ? WHERE id = ?",
    )
    .bind(nextStatus, updatedAtIso, updatedAtIso, id)
    .run();
  return (res.meta?.changes ?? 0) === 1;
}

/**
 * Authenticated PIPEDA / Quebec Law 25 deletion handler:
 * - Deleting a primary tip ID cascades all child corroborations.
 * - Deleting a corroboration receipt ID removes only that reporter's record and
 *   decrements the parent tip's corroboration count atomically.
 */
export async function deleteAdminTipOrCorroboration(
  db: D1Database,
  id: string,
  nowIso: string,
): Promise<AdminDeleteOutcome> {
  if (!TIP_ID_RE.test(id)) {
    return { deleted: false };
  }

  const tipDel = await db
    .prepare("DELETE FROM breach_tips WHERE id = ?")
    .bind(id)
    .run();
  if ((tipDel.meta?.changes ?? 0) === 1) {
    return { deleted: true, scope: "tip", id };
  }

  const corr = await db
    .prepare("SELECT tip_id FROM tip_corroborations WHERE receipt_id = ? LIMIT 1")
    .bind(id)
    .first<{ tip_id: string }>();
  if (!corr) {
    return { deleted: false };
  }

  const [delCorrRes] = await db.batch([
    db.prepare("DELETE FROM tip_corroborations WHERE receipt_id = ?").bind(id),
    db
      .prepare(
        `UPDATE breach_tips
         SET corroborations = MAX(1, corroborations - 1),
             updated_at = ?
         WHERE id = ? AND changes() = 1`,
      )
      .bind(nowIso, corr.tip_id),
  ]);

  if ((delCorrRes?.meta?.changes ?? 0) !== 1) {
    return { deleted: false };
  }

  return {
    deleted: true,
    scope: "corroboration",
    id,
    parent_tip_id: corr.tip_id,
  };
}
