import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";

import { createWorkerHandler } from "../../workers/breach-intake/src/index.ts";
import {
  computeEffectiveDifficultyBits,
  countLeadingZeroBits,
  issueChallenge,
  verifyChallengeSolution,
} from "../../workers/breach-intake/src/pow.ts";
import { detectProhibitedPiiOrSecrets, passesLuhn } from "../../workers/breach-intake/src/privacy.ts";
import { sanitizeText, validateEvidenceUrl } from "../../workers/breach-intake/src/schema.ts";
import {
  INITIAL_ESTIMATED_D1_WRITES,
  NONCE_CLEANUP_LIMIT,
  computeTipFingerprint,
  consumeNonceAndReserveQuotaAtomic,
  getPublicTipReceipt,
} from "../../workers/breach-intake/src/storage.ts";
import type { D1Database, D1PreparedStatement, Env } from "../../workers/breach-intake/src/types.ts";

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");
const MIGRATION_PATH = join(REPO_ROOT, "workers", "breach-intake", "migrations", "0001_init.sql");
const MIGRATION_0002_PATH = join(
  REPO_ROOT,
  "workers",
  "breach-intake",
  "migrations",
  "0002_quota_ledger.sql",
);
const MIGRATION_0003_PATH = join(
  REPO_ROOT,
  "workers",
  "breach-intake",
  "migrations",
  "0003_receipt_privacy.sql",
);
const MIGRATION_0004_PATH = join(
  REPO_ROOT,
  "workers",
  "breach-intake",
  "migrations",
  "0004_receipt_oracle_and_triage_hardening.sql",
);
const TEST_POW_SECRET = "test-pow-secret-key-for-unit-tests-only-123456";
const TEST_ADMIN_TOKEN = "test-admin-token-for-unit-tests-only-1234567890";

function createTestD1(opts: { rowsWrittenPerChange?: number; onQuery?: (sql: string) => void } = {}): D1Database {
  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec("PRAGMA foreign_keys = ON;");
  sqlite.exec(readFileSync(MIGRATION_PATH, "utf8"));
  sqlite.exec(readFileSync(MIGRATION_0002_PATH, "utf8"));
  sqlite.exec(readFileSync(MIGRATION_0003_PATH, "utf8"));
  sqlite.exec(readFileSync(MIGRATION_0004_PATH, "utf8"));

  function makeStmt(query: string, values: unknown[] = []): D1PreparedStatement {
    return {
      bind(...next: unknown[]) {
        return makeStmt(query, next);
      },
      async first<T = Record<string, unknown>>() {
        opts.onQuery?.(query);
        const stmt = sqlite.prepare(query);
        const row = stmt.get(...(values as Array<string | number | null>));
        return (row ?? null) as T | null;
      },
      async run<T = Record<string, unknown>>() {
        opts.onQuery?.(query);
        const stmt = sqlite.prepare(query);
        const info = stmt.run(...(values as Array<string | number | null>));
        const changes = Number(info.changes ?? 0);
        const meta: { changes: number; rows_written?: number } = { changes };
        if (opts.rowsWrittenPerChange !== undefined) {
          meta.rows_written = changes * opts.rowsWrittenPerChange;
        }
        return {
          success: true,
          results: [] as T[],
          meta,
        };
      },
      async all<T = Record<string, unknown>>() {
        opts.onQuery?.(query);
        const stmt = sqlite.prepare(query);
        const rows = stmt.all(...(values as Array<string | number | null>));
        return { success: true, results: rows as T[], meta: {} };
      },
    };
  }

  return {
    prepare(query: string) {
      return makeStmt(query);
    },
    async batch<T = Record<string, unknown>>(statements: D1PreparedStatement[]) {
      sqlite.exec("BEGIN");
      try {
        const out = [];
        for (const s of statements) {
          out.push(await s.run<T>());
        }
        sqlite.exec("COMMIT");
        return out;
      } catch (err) {
        sqlite.exec("ROLLBACK");
        throw err;
      }
    },
  };
}

async function solvePow(challengeToken: string, bits: number): Promise<string> {
  const enc = new TextEncoder();
  for (let i = 0; i < 500_000; i += 1) {
    const nonce = String(i);
    const buf = await crypto.subtle.digest("SHA-256", enc.encode(`${challengeToken}:${nonce}`));
    if (countLeadingZeroBits(new Uint8Array(buf)) >= bits) return nonce;
  }
  throw new Error("Could not solve PoW within test iteration bound");
}

function makeEnv(
  opts: { rowsWrittenPerChange?: number; onQuery?: (sql: string) => void; powBits?: string } = {},
): Env {
  return {
    DB: createTestD1(opts),
    POW_SECRET: TEST_POW_SECRET,
    ADMIN_TOKEN: TEST_ADMIN_TOKEN,
    POW_DIFFICULTY_BITS: opts.powBits ?? "8",
    POW_TTL_SECONDS: "600",
    MAX_BODY_BYTES: "32768",
    ALLOWED_ORIGIN: "https://eyeeh.ca",
  };
}

function validTipBase(overrides: Record<string, unknown> = {}) {
  return {
    entity_name: "Example Health Clinic Inc.",
    entity_domain: "exampleclinic.ca",
    sector_slug: "healthcare",
    jurisdiction: "ON",
    incident_category: "suspected_exposure",
    severity: "high",
    incident_date: "2026-12-20",
    summary:
      "Observed public notice stating a vendor portal had unauthorized access impacting appointment scheduling metadata.",
    affected_data_types: ["names_contacts", "email_addresses"],
    evidence_urls: ["https://exampleclinic.ca/security-notice"],
    reporter_role: "public_observer",
    reporter_contact: "tipster@example.ca",
    ...overrides,
  };
}

describe("EyeEh Public Breach Intake Worker (intake.eyeeh.ca)", () => {
  it("handles service descriptor, HEAD/GET health & schema, submission, replay, dedup, receipt privacy, and admin triage", async () => {
    let nowMs = Date.parse("2026-12-23T12:00:00Z");
    const env = makeEnv();
    const worker = createWorkerHandler({ nowMs: () => nowMs });

    const rootRes = await worker.fetch(new Request("https://intake.eyeeh.ca/"), env);
    assert.equal(rootRes.status, 200);
    assert.equal(rootRes.headers.get("content-security-policy"), "default-src 'none'; frame-ancestors 'none'");
    assert.equal(rootRes.headers.get("cross-origin-resource-policy"), "cross-origin");
    assert.match(rootRes.headers.get("strict-transport-security") ?? "", /max-age=63072000/);
    const rootJson = (await rootRes.json()) as { service: string; status: string };
    assert.equal(rootJson.status, "private-staging-only");

    // HEAD routes return 200 with empty body (Live P3-1)
    for (const headPath of ["/", "/v1", "/health", "/v1/schema"]) {
      const headRes = await worker.fetch(
        new Request(`https://intake.eyeeh.ca${headPath}`, { method: "HEAD" }),
        env,
      );
      assert.equal(headRes.status, 200, `Expected 200 for HEAD ${headPath}`);
      assert.equal(await headRes.text(), "");
    }

    // OPTIONS preflight has Access-Control-Max-Age and no Content-Type on 204
    const optRes = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/tips", { method: "OPTIONS" }),
      env,
    );
    assert.equal(optRes.status, 204);
    assert.equal(optRes.headers.get("access-control-max-age"), "600");
    assert.equal(optRes.headers.get("content-type"), null);
    assert.equal(optRes.headers.get("cross-origin-resource-policy"), "cross-origin");

    const healthRes = await worker.fetch(new Request("https://intake.eyeeh.ca/health"), env);
    assert.equal(healthRes.status, 200);

    const schemaRes = await worker.fetch(new Request("https://intake.eyeeh.ca/v1/schema"), env);
    assert.equal(schemaRes.status, 200);

    // Issue PoW challenge #1
    const ch1Res = await worker.fetch(new Request("https://intake.eyeeh.ca/v1/challenge"), env);
    assert.equal(ch1Res.status, 200);
    const ch1 = (await ch1Res.json()) as { challenge_token: string; difficulty_bits: number };
    const nonce1 = await solvePow(ch1.challenge_token, ch1.difficulty_bits);

    // Submit valid tip (128-bit tip_<32-hex> receipt ID)
    const submit1 = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/tips", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Origin": "https://eyeeh.ca",
          "User-Agent": "TestBrowser/1.0",
        },
        body: JSON.stringify({
          ...validTipBase(),
          pow: { challenge_token: ch1.challenge_token, nonce: nonce1 },
        }),
      }),
      env,
    );
    assert.equal(submit1.status, 201);
    const s1 = (await submit1.json()) as Record<string, unknown>;
    assert.match(String(s1.id), /^tip_[0-9a-f]{32}$/);
    assert.equal(s1.status, "staged");
    assert.equal("channel" in s1, false);
    assert.equal("deduplicated" in s1, false);
    assert.equal("corroborations" in s1, false);

    // Replay same PoW challenge -> 409 and MUST NOT burn daily intake_quota_ledger slots
    const ledgerBeforeReplay = await env.DB.prepare(
      "SELECT submissions, d1_writes FROM intake_quota_ledger WHERE utc_day = ?",
    )
      .bind("2026-12-23")
      .first<{ submissions: number; d1_writes: number }>();
    assert.equal(ledgerBeforeReplay?.submissions, 1);
    assert.ok((ledgerBeforeReplay?.d1_writes ?? 0) >= INITIAL_ESTIMATED_D1_WRITES);

    for (let i = 0; i < 3; i += 1) {
      const replay = await worker.fetch(
        new Request("https://intake.eyeeh.ca/v1/tips", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ...validTipBase({ entity_name: "Another Org Ltd." }),
            pow: { challenge_token: ch1.challenge_token, nonce: nonce1 },
          }),
        }),
        env,
      );
      assert.equal(replay.status, 409);
    }

    const ledgerAfterReplay = await env.DB.prepare(
      "SELECT submissions, d1_writes FROM intake_quota_ledger WHERE utc_day = ?",
    )
      .bind("2026-12-23")
      .first<{ submissions: number; d1_writes: number }>();
    assert.deepEqual(ledgerAfterReplay, ledgerBeforeReplay);

    // Public receipt leaks zero entity, summary, contact, channel, or corroborations fields
    const receiptRes = await worker.fetch(
      new Request(`https://intake.eyeeh.ca/v1/tips/${String(s1.id)}`),
      env,
    );
    assert.equal(receiptRes.status, 200);
    const receipt = (await receiptRes.json()) as Record<string, unknown>;
    assert.deepEqual(Object.keys(receipt).sort(), [
      "created_at",
      "id",
      "status",
      "updated_at",
    ]);
    assert.equal("channel" in receipt, false);
    assert.equal("corroborations" in receipt, false);
    assert.equal("entity_name" in receipt, false);
    assert.equal("summary" in receipt, false);
    assert.equal("reporter_contact" in receipt, false);

    // Second submission for same entity within 30d corroborates internally & escalates to private_sensitive,
    // while returning a unique per-submission receipt ID and NEVER mutating primary receipt's visible updated_at.
    nowMs += 3600_000;
    const longCorrSummary =
      "Internal staff noticed unpatched portal access exposing appointment metadata and notified leadership. " +
      "Additional forensic context ".repeat(35);
    const ch2 = (await (
      await worker.fetch(new Request("https://intake.eyeeh.ca/v1/challenge"), env)
    ).json()) as { challenge_token: string; difficulty_bits: number };
    const nonce2 = await solvePow(ch2.challenge_token, ch2.difficulty_bits);
    const submit2 = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/tips", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...validTipBase({
            reporter_role: "employee_whistleblower",
            severity: "critical",
            incident_date: "2026-12-21",
            affected_data_types: ["health_records", "customer_records"],
            summary: longCorrSummary,
          }),
          pow: { challenge_token: ch2.challenge_token, nonce: nonce2 },
        }),
      }),
      env,
    );
    assert.equal(submit2.status, 201);
    const s2 = (await submit2.json()) as Record<string, unknown>;
    assert.match(String(s2.id), /^tip_[0-9a-f]{32}$/);
    assert.notEqual(s2.id, s1.id);
    assert.equal("deduplicated" in s2, false);
    assert.equal("corroborations" in s2, false);
    assert.equal("channel" in s2, false);

    // Primary receipt's visible updated_at MUST NOT jump after corroboration (P1-1 oracle closed!)
    const receipt1AfterCorr = (await (
      await worker.fetch(new Request(`https://intake.eyeeh.ca/v1/tips/${String(s1.id)}`), env)
    ).json()) as { status: string; created_at: string; updated_at: string };
    assert.equal(receipt1AfterCorr.status, "staged");
    assert.equal(receipt1AfterCorr.updated_at, receipt.created_at);

    // Second submitter can look up status using their own unique receipt ID
    const receipt2Res = await worker.fetch(
      new Request(`https://intake.eyeeh.ca/v1/tips/${String(s2.id)}`),
      env,
    );
    assert.equal(receipt2Res.status, 200);
    const receipt2 = (await receipt2Res.json()) as Record<string, unknown>;
    assert.equal(receipt2.id, s2.id);
    assert.equal(receipt2.status, "staged");
    assert.deepEqual(Object.keys(receipt2).sort(), ["created_at", "id", "status", "updated_at"]);

    // Admin auth checks
    const unauth = await worker.fetch(new Request("https://intake.eyeeh.ca/v1/admin/tips"), env);
    assert.equal(unauth.status, 401);

    const listRes = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/admin/tips?channel=private_sensitive", {
        headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
      }),
      env,
    );
    assert.equal(listRes.status, 200);
    const listed = (await listRes.json()) as {
      count: number;
      tips: Array<{ id: string; corroborations: number; channel: string }>;
    };
    assert.equal(listed.count, 1);
    assert.equal(listed.tips[0].id, s1.id);
    assert.equal(listed.tips[0].corroborations, 2);
    assert.equal(listed.tips[0].channel, "private_sensitive");

    const patchRes = await worker.fetch(
      new Request(`https://intake.eyeeh.ca/v1/admin/tips/${String(s1.id)}`, {
        method: "PATCH",
        headers: {
          Authorization: `Bearer ${TEST_ADMIN_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ status: "reviewing" }),
      }),
      env,
    );
    assert.equal(patchRes.status, 200);

    // Primary receipt now reflects updated review status AND new status_updated_at,
    // while corroboration receipt stays isolated at status="staged" with created_at === updated_at.
    const receipt1Updated = (await (
      await worker.fetch(new Request(`https://intake.eyeeh.ca/v1/tips/${String(s1.id)}`), env)
    ).json()) as { status: string; created_at: string; updated_at: string };
    assert.equal(receipt1Updated.status, "reviewing");
    assert.notEqual(receipt1Updated.updated_at, receipt1Updated.created_at);

    const receipt2Updated = (await (
      await worker.fetch(new Request(`https://intake.eyeeh.ca/v1/tips/${String(s2.id)}`), env)
    ).json()) as { status: string; created_at: string; updated_at: string };
    assert.equal(receipt2Updated.status, "staged");
    assert.equal(receipt2Updated.updated_at, receipt2Updated.created_at);

    const statsRes = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/admin/stats", {
        headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
      }),
      env,
    );
    assert.equal(statsRes.status, 200);
    const stats = (await statsRes.json()) as { by_status: Array<{ status: string; count: number }> };
    assert.equal(stats.by_status[0].status, "reviewing");

    // Admin detail endpoint returns full tip + corroborations_list with full summary (>500 chars) & metadata
    const detailRes = await worker.fetch(
      new Request(`https://intake.eyeeh.ca/v1/admin/tips/${String(s1.id)}`, {
        headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
      }),
      env,
    );
    assert.equal(detailRes.status, 200);
    const detail = (await detailRes.json()) as {
      id: string;
      corroborations_total: number;
      corroborations_list: Array<{
        reporter_role: string;
        receipt_id: string;
        summary_note: string;
        severity: string;
        incident_date: string;
        affected_data_types_json: string;
        sensitivity_reasons_json: string;
      }>;
    };
    assert.equal(detail.id, s1.id);
    assert.equal(detail.corroborations_total, 1);
    assert.equal(detail.corroborations_list.length, 1);
    assert.equal(detail.corroborations_list[0].reporter_role, "employee_whistleblower");
    assert.equal(detail.corroborations_list[0].receipt_id, s2.id);
    assert.ok(detail.corroborations_list[0].summary_note.length > 900);
    assert.equal(detail.corroborations_list[0].severity, "critical");
    assert.equal(detail.corroborations_list[0].incident_date, "2026-12-21");
    assert.ok(detail.corroborations_list[0].affected_data_types_json.includes("health_records"));
    assert.ok(detail.corroborations_list[0].sensitivity_reasons_json.includes("role:employee_whistleblower"));

    // Daily quota circuit breaker returns 503 AND performs ZERO nonce writes once cap is reached
    await env.DB.prepare(
      "INSERT OR REPLACE INTO intake_quota_ledger (utc_day, submissions, d1_writes, updated_at) VALUES (?, 250, 2498, ?)",
    )
      .bind("2026-12-23", new Date(nowMs).toISOString())
      .run();
    const noncesBeforeCap = await env.DB.prepare("SELECT COUNT(*) AS c FROM used_nonces").first<{
      c: number;
    }>();
    const chCap = (await (
      await worker.fetch(new Request("https://intake.eyeeh.ca/v1/challenge"), env)
    ).json()) as { challenge_token: string; difficulty_bits: number };
    const nonceCap = await solvePow(chCap.challenge_token, chCap.difficulty_bits);
    const capRes = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/tips", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...validTipBase({ entity_name: "Over Quota Corp" }),
          pow: { challenge_token: chCap.challenge_token, nonce: nonceCap },
        }),
      }),
      env,
    );
    assert.equal(capRes.status, 503);
    const capJson = (await capRes.json()) as { error: string };
    assert.equal(capJson.error, "intake_daily_cap_reached");
    const noncesAfterCap = await env.DB.prepare("SELECT COUNT(*) AS c FROM used_nonces").first<{
      c: number;
    }>();
    assert.equal(noncesAfterCap?.c, noncesBeforeCap?.c);
  });

  it("handles CRA BN exclusion, RAMQ/PHN detection, inequality text, and chunked body caps", async () => {
    const env = makeEnv();
    const worker = createWorkerHandler();

    // CRA Business Number with Luhn-valid 9-digit prefix must NOT trigger SIN false positive
    const ch = (await (
      await worker.fetch(new Request("https://intake.eyeeh.ca/v1/challenge"), env)
    ).json()) as { challenge_token: string; difficulty_bits: number };
    const nonce = await solvePow(ch.challenge_token, ch.difficulty_bits);
    const bnRes = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/tips", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...validTipBase({
            entity_name: "Inequality Test Org",
            summary:
              "Public filing referenced BN 130692544RC0001 with impact < 500 and > 100 customer records.",
          }),
          pow: { challenge_token: ch.challenge_token, nonce },
        }),
      }),
      env,
    );
    assert.equal(bnRes.status, 201);
    const bnJson = (await bnRes.json()) as { id: string };
    const saved = (await (
      await worker.fetch(new Request(`https://intake.eyeeh.ca/v1/admin/tips/${bnJson.id}`), {
        ...env,
      })
    ).json()) as { error: string };
    assert.equal(saved.error, "unauthorized");
    const savedAuth = (await (
      await worker.fetch(
        new Request(`https://intake.eyeeh.ca/v1/admin/tips/${bnJson.id}`, {
          headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
        }),
        env,
      )
    ).json()) as { summary: string };
    assert.ok(savedAuth.summary.includes("< 500 and > 100"));

    // RAMQ & PHN patterns trigger 422 health_card_identifier
    for (const bad of [
      "Leaked Quebec RAMQ: ABCD 1234 5678 in clinic export.",
      "Found unlabeled Quebec card TREM 8504 1912 in clinic export.",
      "Found BC PHN #9876 543 210 in misconfigured support ticket.",
    ]) {
      const r = await worker.fetch(
        new Request("https://intake.eyeeh.ca/v1/tips", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ...validTipBase({ summary: bad }),
            pow: { challenge_token: "v1.dummy.8.9999999999.sig", nonce: "0" },
          }),
        }),
        env,
      );
      assert.equal(r.status, 422);
      const j = (await r.json()) as { reasons: string[] };
      assert.ok(j.reasons.includes("health_card_identifier"));
    }

    // Streamed oversized body without Content-Length -> 413
    const bigStream = new ReadableStream({
      start(controller) {
        const chunk = new TextEncoder().encode("x".repeat(16_384));
        controller.enqueue(chunk);
        controller.enqueue(chunk);
        controller.enqueue(chunk);
        controller.close();
      },
    });
    const streamRes = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/tips", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: bigStream,
        // @ts-expect-error duplex required by Node undici for streaming request bodies
        duplex: "half",
      }),
      env,
    );
    assert.equal(streamRes.status, 413);

    // MCP ping and notifications/cancelled
    const pingRes = await worker.fetch(
      new Request("https://intake.eyeeh.ca/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "ping" }),
      }),
      env,
    );
    assert.equal(pingRes.status, 200);
    const pingJson = (await pingRes.json()) as { result: Record<string, unknown> };
    assert.deepEqual(pingJson.result, {});

    const cancelRes = await worker.fetch(
      new Request("https://intake.eyeeh.ca/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/cancelled", params: {} }),
      }),
      env,
    );
    assert.equal(cancelRes.status, 202);
  });

  it("rejects oversized payloads, unsafe URLs, and PII/secret dumps deterministically", async () => {
    const env = makeEnv();
    const worker = createWorkerHandler();

    // > 32 KB -> 413
    const huge = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/tips", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pad: "x".repeat(40_000) }),
      }),
      env,
    );
    assert.equal(huge.status, 413);

    // Invalid evidence URLs (including public IPs, CGNAT, single-label, *.internal, *.localhost) -> 400
    for (const unsafeUrl of [
      "https://127.0.0.1/secret",
      "https://sub.localhost/secret",
      "https://100.64.0.1/admin",
      "https://8.8.8.8/leak",
      "https://intranet/secret",
      "https://metadata.google.internal/computeMetadata/v1/",
    ]) {
      const badUrl = await worker.fetch(
        new Request("https://intake.eyeeh.ca/v1/tips", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ...validTipBase({ evidence_urls: [unsafeUrl] }),
            pow: { challenge_token: "v1.dummy.8.9999999999.sig", nonce: "0" },
          }),
        }),
        env,
      );
      assert.equal(badUrl.status, 400, `Expected 400 for unsafe URL ${unsafeUrl}`);
    }

    // Rolled-over impossible calendar dates & out-of-range dates -> 400
    for (const badDate of ["2026-02-31", "2026-04-31", "1980-01-01", "2099-01-01"]) {
      const badDateRes = await worker.fetch(
        new Request("https://intake.eyeeh.ca/v1/tips", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ...validTipBase({ incident_date: badDate }),
            pow: { challenge_token: "v1.dummy.8.9999999999.sig", nonce: "0" },
          }),
        }),
        env,
      );
      assert.equal(badDateRes.status, 400, `Expected 400 for invalid date ${badDate}`);
    }

    // Construct Luhn-valid synthetic SIN dynamically
    assert.equal(passesLuhn("130692544"), true);
    const cases: Array<[string, string]> = [
      ["canadian_sin_pattern", `Found exposed record with SIN 130-692-544 in summary text.`],
      ["health_card_identifier", `Exposed Ontario OHIP card 1234-567-890-AB in portal log.`],
      ["pem_private_key", `Leaked key -----BEGIN` + ` RSA PRIVATE KEY----- in repo dump.`],
      ["pem_private_key", `Leaked key -----BEGIN` + ` PGP PRIVATE KEY BLOCK----- in backup.`],
      ["secret_or_api_token", `Exposed token ` + `AKIA` + `IOSFODNN7EXAMPLE in public paste.`],
      ["secret_or_api_token", `Exposed temp token ` + `ASIA` + `IOSFODNN7EXAMPLE in log.`],
      ["secret_or_api_token", `Exposed key AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe in bundle.`],
      ["secret_or_api_token", `Leaked Authorization: Bearer tok_example_secret_value_1234567890 in trace.`],
      ["secret_or_api_token", `Leaked postgres://admin:Sup3rS3cret!@db.example.ca/prod in config.`],
    ];
    for (const [expectedReason, text] of cases) {
      const res = await worker.fetch(
        new Request("https://intake.eyeeh.ca/v1/tips", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ...validTipBase({ summary: text }),
            pow: { challenge_token: "v1.dummy.8.9999999999.sig", nonce: "0" },
          }),
        }),
        env,
      );
      assert.equal(res.status, 422, `Expected 422 for ${expectedReason}: ${text}`);
      const json = (await res.json()) as { error: string; reasons: string[] };
      assert.equal(json.error, "pii_or_secret_detected");
      assert.ok(json.reasons.includes(expectedReason), `Missing ${expectedReason} in ${json.reasons}`);
    }
  });

  it("supports stateless Streamable HTTP MCP (POST /mcp) and rejects GET /mcp", async () => {
    const env = makeEnv();
    const worker = createWorkerHandler();

    const getMcp = await worker.fetch(new Request("https://intake.eyeeh.ca/mcp"), env);
    assert.equal(getMcp.status, 405);

    const initRes = await worker.fetch(
      new Request("https://intake.eyeeh.ca/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
      }),
      env,
    );
    assert.equal(initRes.status, 200);
    const initJson = (await initRes.json()) as { result: { serverInfo: { name: string } } };
    assert.equal(initJson.result.serverInfo.name, "eyeeh-breach-intake");

    const toolsRes = await worker.fetch(
      new Request("https://intake.eyeeh.ca/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
      }),
      env,
    );
    const toolsJson = (await toolsRes.json()) as { result: { tools: Array<{ name: string }> } };
    assert.deepEqual(
      toolsJson.result.tools.map((t) => t.name),
      ["get_intake_schema", "get_pow_challenge", "submit_breach_tip", "get_tip_status"],
    );

    const chCall = await worker.fetch(
      new Request("https://intake.eyeeh.ca/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: { name: "get_pow_challenge", arguments: {} },
        }),
      }),
      env,
    );
    const chJson = (await chCall.json()) as { result: { content: Array<{ text: string }> } };
    const ch = JSON.parse(chJson.result.content[0].text) as {
      challenge_token: string;
      difficulty_bits: number;
    };
    const nonce = await solvePow(ch.challenge_token, ch.difficulty_bits);

    const subCall = await worker.fetch(
      new Request("https://intake.eyeeh.ca/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 4,
          method: "tools/call",
          params: {
            name: "submit_breach_tip",
            arguments: {
              ...validTipBase({
                entity_name: "MCP Reported Corp",
                incident_category: "vulnerability_disclosure",
              }),
              pow: { challenge_token: ch.challenge_token, nonce },
            },
          },
        }),
      }),
      env,
    );
    const subJson = (await subCall.json()) as {
      result: { isError: boolean; content: Array<{ text: string }> };
    };
    assert.equal(subJson.result.isError, false);
    const receipt = JSON.parse(subJson.result.content[0].text) as Record<string, unknown>;
    assert.match(String(receipt.id), /^tip_[0-9a-f]{32}$/);
    assert.equal("channel" in receipt, false);
    assert.equal("corroborations" in receipt, false);
    // Verify internally routed to private_sensitive via admin API
    const adminMcp = (await (
      await worker.fetch(
        new Request(`https://intake.eyeeh.ca/v1/admin/tips/${String(receipt.id)}`, {
          headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
        }),
        env,
      )
    ).json()) as { channel: string };
    assert.equal(adminMcp.channel, "private_sensitive");
  });

  it("consumes PoW nonce atomically, rejects malformed/non-canonical tokens, and propagates D1 errors", async () => {
    const env = makeEnv();
    const worker = createWorkerHandler();
    const ch = await issueChallenge(TEST_POW_SECRET, 8, 600);
    const nonce = await solvePow(ch.challenge_token, ch.difficulty_bits);

    // Non-canonical token (leading zero in difficulty bits) rejected
    const parts = ch.challenge_token.split(".");
    const nonCanonical = `${parts[0]}.${parts[1]}.0${parts[2]}.${parts[3]}.${parts[4]}`;
    const ncCheck = await verifyChallengeSolution(TEST_POW_SECRET, nonCanonical, nonce);
    assert.equal(ncCheck.ok, false);
    assert.equal(ncCheck.errorCode, "invalid_challenge_token");

    // Non-canonical base64url trailing 2-bit variant rejected (P3-1)
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const lastChar = parts[4].slice(-1);
    const idx = alphabet.indexOf(lastChar);
    const altChar = alphabet[(idx & ~3) | ((idx + 1) & 3)];
    const altSigToken = `${parts[0]}.${parts[1]}.${parts[2]}.${parts[3]}.${parts[4].slice(0, -1)}${altChar}`;
    const altNonce = await solvePow(altSigToken, 8);
    const altCheck = await verifyChallengeSolution(TEST_POW_SECRET, altSigToken, altNonce);
    assert.equal(altCheck.ok, false);
    assert.equal(altCheck.errorCode, "invalid_challenge_signature");

    // Minimum difficulty floor enforced (P3-1)
    const floorCheck = await verifyChallengeSolution(TEST_POW_SECRET, ch.challenge_token, nonce, Date.now(), {
      minDifficultyBits: 12,
    });
    assert.equal(floorCheck.ok, false);
    assert.equal(floorCheck.errorCode, "insufficient_difficulty");

    // Direct secret validation fail-closed (P3-1)
    const emptySecCheck = await verifyChallengeSolution("   ", ch.challenge_token, nonce);
    assert.equal(emptySecCheck.ok, false);
    assert.equal(emptySecCheck.errorCode, "server_misconfigured");

    // Trailing junk in expStr rejected
    const junkExp = `${parts[0]}.${parts[1]}.${parts[2]}.${parts[3]}_junk.${parts[4]}`;
    const junkCheck = await verifyChallengeSolution(TEST_POW_SECRET, junkExp, nonce);
    assert.equal(junkCheck.ok, false);
    assert.equal(junkCheck.errorCode, "invalid_challenge_token");

    // Concurrent replay of one solved PoW challenge reserves only 1 quota slot
    const makeReq = () =>
      new Request("https://intake.eyeeh.ca/v1/tips", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(
          validTipBase({
            entity_name: "Race Quota Corp",
            pow: { challenge_token: ch.challenge_token, nonce },
          }),
        ),
      });
    const [r1, r2, r3] = await Promise.all([
      worker.fetch(makeReq(), env),
      worker.fetch(makeReq(), env),
      worker.fetch(makeReq(), env),
    ]);
    assert.deepEqual([r1.status, r2.status, r3.status].sort(), [201, 409, 409]);

    const utcDay = new Date().toISOString().slice(0, 10);
    const ledger = await env.DB.prepare(
      "SELECT submissions FROM intake_quota_ledger WHERE utc_day = ?",
    )
      .bind(utcDay)
      .first<{ submissions: number }>();
    assert.equal(ledger?.submissions, 1);

    // consumeNonceAndReserveQuotaAtomic propagates D1 errors instead of returning replayed
    const brokenDb: D1Database = {
      prepare() {
        return {
          bind() {
            return this;
          },
          async first() {
            throw new Error("D1 outage");
          },
          async run() {
            throw new Error("D1 outage");
          },
          async all() {
            throw new Error("D1 outage");
          },
        };
      },
      async batch() {
        throw new Error("D1 outage");
      },
    };
    await assert.rejects(
      () =>
        consumeNonceAndReserveQuotaAtomic(
          brokenDb,
          "cid12345",
          2_000_000_000,
          1_900_000_000,
          "2026-12-23",
          "2026-12-23T12:00:00.000Z",
        ),
      /D1 outage/,
    );
  });

  it("Cycle 5: bounds expired nonce cleanup, reconciles actual D1 rows_written, hardens PII/ReDoS, NFKD fingerprints, and enforces strict MCP id types", async () => {
    const nowMs = Date.parse("2026-12-23T12:00:00Z");
    const nowSec = Math.floor(nowMs / 1000);
    // Simulate Cloudflare D1 reporting 4 rows_written per modified row (table + indexes)
    const env = makeEnv({ rowsWrittenPerChange: 4 });
    const worker = createWorkerHandler({ nowMs: () => nowMs });

    // 1. Seed 75 expired nonces; verify cleanup is strictly bounded to NONCE_CLEANUP_LIMIT (3)
    assert.equal(NONCE_CLEANUP_LIMIT, 3);
    for (let i = 0; i < 75; i += 1) {
      await env.DB.prepare("INSERT INTO used_nonces (challenge_id, expires_at) VALUES (?, ?)")
        .bind(`expired_${i}`, nowSec - 100 - i)
        .run();
    }
    const ch = (await (
      await worker.fetch(new Request("https://intake.eyeeh.ca/v1/challenge"), env)
    ).json()) as { challenge_token: string; difficulty_bits: number };
    const nonce = await solvePow(ch.challenge_token, ch.difficulty_bits);
    const subRes = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/tips", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...validTipBase({ entity_name: "Bounded Cleanup Corp" }),
          pow: { challenge_token: ch.challenge_token, nonce },
        }),
      }),
      env,
    );
    assert.equal(subRes.status, 201);

    const remainingExpired = await env.DB.prepare(
      "SELECT COUNT(*) AS c FROM used_nonces WHERE expires_at < ?",
    )
      .bind(nowSec)
      .first<{ c: number }>();
    assert.equal(remainingExpired?.c, 75 - NONCE_CLEANUP_LIMIT);

    // 2. Verify actual D1 rows_written reconciliation (1 nonce + 3 deletes + 1 quota + 1 tip = 6 changes * 4 + 1 reconcile = 25)
    const ledger = await env.DB.prepare(
      "SELECT submissions, d1_writes FROM intake_quota_ledger WHERE utc_day = ?",
    )
      .bind("2026-12-23")
      .first<{ submissions: number; d1_writes: number }>();
    assert.equal(ledger?.submissions, 1);
    assert.equal(ledger?.d1_writes, (1 + NONCE_CLEANUP_LIMIT + 1 + 1) * 4 + 1);

    // 3. Headroom-aware cleanup: when remaining write headroom < 50 (e.g. d1_writes = 2460),
    //    submission succeeds without deleting expired nonces so 2,500 cap is not overshot.
    await env.DB.prepare(
      "UPDATE intake_quota_ledger SET submissions = 10, d1_writes = 2460 WHERE utc_day = ?",
    )
      .bind("2026-12-23")
      .run();
    const expiredBeforeLowHeadroom = await env.DB.prepare(
      "SELECT COUNT(*) AS c FROM used_nonces WHERE expires_at < ?",
    )
      .bind(nowSec)
      .first<{ c: number }>();
    const chLow = (await (
      await worker.fetch(new Request("https://intake.eyeeh.ca/v1/challenge"), env)
    ).json()) as { challenge_token: string; difficulty_bits: number };
    const nonceLow = await solvePow(chLow.challenge_token, chLow.difficulty_bits);
    const lowRes = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/tips", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...validTipBase({ entity_name: "Low Headroom Corp" }),
          pow: { challenge_token: chLow.challenge_token, nonce: nonceLow },
        }),
      }),
      env,
    );
    assert.equal(lowRes.status, 201);
    const expiredAfterLowHeadroom = await env.DB.prepare(
      "SELECT COUNT(*) AS c FROM used_nonces WHERE expires_at < ?",
    )
      .bind(nowSec)
      .first<{ c: number }>();
    assert.equal(expiredAfterLowHeadroom?.c, expiredBeforeLowHeadroom?.c);

    // 4. Exhaust d1_writes quota (2495 + 18 > 2500) -> 503 with ZERO writes to used_nonces
    await env.DB.prepare(
      "UPDATE intake_quota_ledger SET submissions = 10, d1_writes = 2495 WHERE utc_day = ?",
    )
      .bind("2026-12-23")
      .run();
    const totalNoncesBefore = await env.DB.prepare("SELECT COUNT(*) AS c FROM used_nonces").first<{
      c: number;
    }>();
    const chOver = (await (
      await worker.fetch(new Request("https://intake.eyeeh.ca/v1/challenge"), env)
    ).json()) as { challenge_token: string; difficulty_bits: number };
    const nonceOver = await solvePow(chOver.challenge_token, chOver.difficulty_bits);
    const overRes = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/tips", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...validTipBase({ entity_name: "Write Cap Corp" }),
          pow: { challenge_token: chOver.challenge_token, nonce: nonceOver },
        }),
      }),
      env,
    );
    assert.equal(overRes.status, 503);
    const totalNoncesAfter = await env.DB.prepare("SELECT COUNT(*) AS c FROM used_nonces").first<{
      c: number;
    }>();
    assert.equal(totalNoncesAfter?.c, totalNoncesBefore?.c);

    // 5. NFKD + \p{L}\p{N} fingerprinting preserves non-Latin scripts and folds accents
    const baseSub = validTipBase() as Parameters<typeof computeTipFingerprint>[0];
    const fpJp1 = await computeTipFingerprint({ ...baseSub, entity_name: "株式会社テスト", entity_domain: null }, nowMs);
    const fpJp2 = await computeTipFingerprint({ ...baseSub, entity_name: "株式会社別の会社", entity_domain: null }, nowMs);
    assert.notEqual(fpJp1, fpJp2);
    const fpFr1 = await computeTipFingerprint({ ...baseSub, entity_name: "Québec Télécom" }, nowMs);
    const fpFr2 = await computeTipFingerprint({ ...baseSub, entity_name: "Quebec Telecom" }, nowMs);
    assert.equal(fpFr1, fpFr2);

    // 6. Privacy hardening: NFKC full-width digits, zero-width \p{Cf}, \p{Mn} CGJ/VS, Unicode dashes, dot/slash, entity_domain, linear PEM
    const zwSin = detectProhibitedPiiOrSecrets({
      ...baseSub,
      summary: "Obfuscated SIN 130\u200B.692\u200C/544 in text.",
    });
    assert.equal(zwSin.ok, false);
    assert.ok(zwSin.reasons.includes("canadian_sin_pattern"));

    const fullWidthSin = detectProhibitedPiiOrSecrets({
      ...baseSub,
      summary: "Fullwidth SIN \uFF11\uFF13\uFF10-\uFF16\uFF19\uFF12-\uFF15\uFF14\uFF14 in export.",
    });
    assert.equal(fullWidthSin.ok, false);
    assert.ok(fullWidthSin.reasons.includes("canadian_sin_pattern"));

    const dotCard = detectProhibitedPiiOrSecrets({
      ...baseSub,
      summary: "Exposed card 4532.0151/1283.0366 in checkout logs.",
    });
    assert.equal(dotCard.ok, false);
    assert.ok(dotCard.reasons.includes("payment_card_number"));

    const domainSin = detectProhibitedPiiOrSecrets({
      ...baseSub,
      entity_domain: "130-692-544.example.ca",
      summary: "Clean summary without identifiers describing vendor incident notice.",
    });
    assert.equal(domainSin.ok, false);
    assert.ok(domainSin.reasons.includes("canadian_sin_pattern"));

    const t0 = performance.now();
    const redosCheck = detectProhibitedPiiOrSecrets({
      ...baseSub,
      summary: "-----BEGIN " + "A ".repeat(4000) + "NOT A KEY",
    });
    const elapsedMs = performance.now() - t0;
    assert.equal(redosCheck.ok, true);
    assert.ok(elapsedMs < 50, `Expected linear PEM regex <50ms, took ${elapsedMs.toFixed(2)}ms`);

    // 7. Strict MCP JSON-RPC id type checking (rejects object, array, boolean)
    for (const badId of [{ nested: 1 }, [1, 2], true, false]) {
      const badRes = await worker.fetch(
        new Request("https://intake.eyeeh.ca/mcp", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: badId, method: "ping" }),
        }),
        env,
      );
      assert.equal(badRes.status, 400);
      const badJson = (await badRes.json()) as { id: unknown; error: { code: number } };
      assert.equal(badJson.id, null);
      assert.equal(badJson.error.code, -32600);
    }
    for (const goodId of ["str-1", 42, null]) {
      const okRes = await worker.fetch(
        new Request("https://intake.eyeeh.ca/mcp", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: goodId, method: "ping" }),
        }),
        env,
      );
      assert.equal(okRes.status, 200);
      const okJson = (await okRes.json()) as { id: unknown };
      assert.equal(okJson.id, goodId);
    }

    // 8. Concurrent burst at cap boundary (submissions = 249): atomic batch accepts 1, rejects 3 with 503
    const burstEnv = makeEnv();
    const burstWorker = createWorkerHandler({ nowMs: () => nowMs });
    await burstEnv.DB.prepare(
      "INSERT INTO intake_quota_ledger (utc_day, submissions, d1_writes, updated_at) VALUES (?, 249, 2400, ?)",
    )
      .bind("2026-12-23", new Date(nowMs).toISOString())
      .run();
    const solvedChallenges = await Promise.all(
      [0, 1, 2, 3].map(async (idx) => {
        const c = await issueChallenge(TEST_POW_SECRET, 8, 600, nowMs);
        const n = await solvePow(c.challenge_token, c.difficulty_bits);
        return { idx, token: c.challenge_token, nonce: n };
      }),
    );
    const burstResponses = await Promise.all(
      solvedChallenges.map(({ idx, token, nonce: n }) =>
        burstWorker.fetch(
          new Request("https://intake.eyeeh.ca/v1/tips", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              ...validTipBase({ entity_name: `Cap Burst Org ${idx}` }),
              pow: { challenge_token: token, nonce: n },
            }),
          }),
          burstEnv,
        ),
      ),
    );
    assert.deepEqual(
      burstResponses.map((r) => r.status).sort(),
      [201, 503, 503, 503],
    );
    const burstLedger = await burstEnv.DB.prepare(
      "SELECT submissions FROM intake_quota_ledger WHERE utc_day = ?",
    )
      .bind("2026-12-23")
      .first<{ submissions: number }>();
    assert.equal(burstLedger?.submissions, 250);
    const burstNonces = await burstEnv.DB.prepare("SELECT COUNT(*) AS c FROM used_nonces").first<{
      c: number;
    }>();
    assert.equal(burstNonces?.c, 1);
  });

  it("Wave 2 security hardening: migration 0004 preservation, sinkhole fix, privacy evasions/FPs, CORS/Origin/CT, UNION ALL timing, PIPEDA delete, adaptive PoW, sanitizeText, and MCP strictness", async () => {
    // 1. Verify migration 0004 preserves existing rows inside a single transaction with PRAGMA foreign_keys = ON
    const migDb = new DatabaseSync(":memory:");
    migDb.exec("PRAGMA foreign_keys = ON;");
    migDb.exec(readFileSync(MIGRATION_PATH, "utf8"));
    migDb.exec(readFileSync(MIGRATION_0002_PATH, "utf8"));
    migDb.exec(readFileSync(MIGRATION_0003_PATH, "utf8"));
    migDb
      .prepare(
        `INSERT INTO breach_tips (
          id, fingerprint, entity_name, sector_slug, jurisdiction, incident_category,
          severity, summary, reporter_role, channel, status, created_at, updated_at
        ) VALUES ('tip_0123456789abcdef', 'fp_legacy', 'Legacy Corp', 'other', 'ON', 'suspected_exposure',
          'high', 'Existing pre-migration tip record for migration check.', 'public_observer',
          'private_triage', 'staged', '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z')`,
      )
      .run();
    migDb
      .prepare(
        `INSERT INTO tip_corroborations (tip_id, receipt_id, reporter_role, created_at)
         VALUES ('tip_0123456789abcdef', 'tip_fedcba9876543210', 'journalist', '2026-12-03T00:00:00Z')`,
      )
      .run();
    migDb.exec("BEGIN");
    migDb.exec(readFileSync(MIGRATION_0004_PATH, "utf8"));
    migDb.exec("COMMIT");
    const migratedTip = migDb
      .prepare("SELECT id, status_updated_at FROM breach_tips WHERE id = 'tip_0123456789abcdef'")
      .get() as { id: string; status_updated_at: string };
    assert.equal(migratedTip.status_updated_at, "2026-12-02T00:00:00Z");
    const migratedCorr = migDb
      .prepare("SELECT receipt_id FROM tip_corroborations WHERE receipt_id = 'tip_fedcba9876543210'")
      .get() as { receipt_id: string };
    assert.equal(migratedCorr.receipt_id, "tip_fedcba9876543210");
    assert.deepEqual(migDb.prepare("PRAGMA foreign_key_check").all(), []);

    // 2. Verify rejected tip NEVER sinkholes subsequent genuine whistleblower reports (P1-1)
    let nowMs = Date.parse("2026-12-23T12:00:00Z");
    let queryCount = 0;
    const env = makeEnv({
      onQuery: () => {
        queryCount += 1;
      },
    });
    const worker = createWorkerHandler({ nowMs: () => nowMs });

    const submit = async (overrides: Record<string, unknown>) => {
      const ch = (await (
        await worker.fetch(new Request("https://intake.eyeeh.ca/v1/challenge"), env)
      ).json()) as { challenge_token: string; difficulty_bits: number };
      const nonce = await solvePow(ch.challenge_token, ch.difficulty_bits);
      return worker.fetch(
        new Request("https://intake.eyeeh.ca/v1/tips", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ...validTipBase(overrides),
            pow: { challenge_token: ch.challenge_token, nonce },
          }),
        }),
        env,
      );
    };

    const rSquat = await submit({ entity_name: "Target Hospital", entity_domain: "targethosp.ca" });
    assert.equal(rSquat.status, 201);
    const jSquat = (await rSquat.json()) as { id: string };

    // Admin rejects squat tip
    const rejectRes = await worker.fetch(
      new Request(`https://intake.eyeeh.ca/v1/admin/tips/${jSquat.id}`, {
        method: "PATCH",
        headers: {
          Authorization: `Bearer ${TEST_ADMIN_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ status: "rejected" }),
      }),
      env,
    );
    assert.equal(rejectRes.status, 200);

    // Real whistleblower submits -> creates a NEW staged tip instead of being buried under rejected row!
    nowMs += 600_000;
    const rWhistle = await submit({
      entity_name: "Target Hospital",
      entity_domain: "targethosp.ca",
      reporter_role: "employee_whistleblower",
      summary: "Real whistleblower disclosing unauthorized portal access impacting clinical schedules.",
    });
    assert.equal(rWhistle.status, 201);
    const jWhistle = (await rWhistle.json()) as { id: string };
    assert.notEqual(jWhistle.id, jSquat.id);

    const stagedList = (await (
      await worker.fetch(new Request("https://intake.eyeeh.ca/v1/admin/tips?status=staged", {
        headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
      }), env)
    ).json()) as { count: number; tips: Array<{ id: string; channel: string }> };
    assert.equal(stagedList.count, 1);
    assert.equal(stagedList.tips[0].id, jWhistle.id);
    assert.equal(stagedList.tips[0].channel, "private_sensitive");

    // 3. Corroboration of private_sensitive tip by public_observer NEVER downgrades channel (P2-2)
    nowMs += 600_000;
    const rPubCorr = await submit({
      entity_name: "Target Hospital",
      entity_domain: "targethosp.ca",
      reporter_role: "public_observer",
      summary: "Public observer also noticed outage and error messages on patient portal.",
    });
    assert.equal(rPubCorr.status, 201);
    const jPubCorr = (await rPubCorr.json()) as { id: string };

    // Single-query UNION ALL timing parity for BOTH primary tip AND corroboration receipt (P2-1)
    queryCount = 0;
    const primaryReceipt = await getPublicTipReceipt(env.DB, jWhistle.id);
    assert.equal(queryCount, 1);
    assert.equal(primaryReceipt?.id, jWhistle.id);

    queryCount = 0;
    const corrReceipt = await getPublicTipReceipt(env.DB, jPubCorr.id);
    assert.equal(queryCount, 1);
    assert.equal(corrReceipt?.id, jPubCorr.id);

    // Admin detail resolves corroboration receipt ID & confirms channel stayed private_sensitive (P2-2 & P2-7)
    const corrDetailRes = await worker.fetch(
      new Request(`https://intake.eyeeh.ca/v1/admin/tips/${jPubCorr.id}`, {
        headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
      }),
      env,
    );
    assert.equal(corrDetailRes.status, 200);
    const corrDetail = (await corrDetailRes.json()) as {
      id: string;
      channel: string;
      corroborations: number;
      matched_corroboration_receipt_id: string;
    };
    assert.equal(corrDetail.id, jWhistle.id);
    assert.equal(corrDetail.channel, "private_sensitive");
    assert.equal(corrDetail.corroborations, 2);
    assert.equal(corrDetail.matched_corroboration_receipt_id, jPubCorr.id);

    // Authenticated DELETE removes single corroboration without deleting parent tip, then deletes parent tip (P2-7)
    const delCorrRes = await worker.fetch(
      new Request(`https://intake.eyeeh.ca/v1/admin/tips/${jPubCorr.id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
      }),
      env,
    );
    assert.equal(delCorrRes.status, 200);
    const delCorrJson = (await delCorrRes.json()) as { ok: boolean; scope: string; parent_tip_id: string };
    assert.equal(delCorrJson.scope, "corroboration");
    assert.equal(delCorrJson.parent_tip_id, jWhistle.id);

    const parentAfterCorrDel = (await (
      await worker.fetch(
        new Request(`https://intake.eyeeh.ca/v1/admin/tips/${jWhistle.id}`, {
          headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
        }),
        env,
      )
    ).json()) as { corroborations: number };
    assert.equal(parentAfterCorrDel.corroborations, 1);

    const delTipRes = await worker.fetch(
      new Request(`https://intake.eyeeh.ca/v1/admin/tips/${jWhistle.id}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
      }),
      env,
    );
    assert.equal(delTipRes.status, 200);
    const afterDelCheck = await worker.fetch(
      new Request(`https://intake.eyeeh.ca/v1/tips/${jWhistle.id}`),
      env,
    );
    assert.equal(afterDelCheck.status, 404);

    // Legacy 16-hex receipt IDs remain backward compatible
    await env.DB.prepare(
      `INSERT INTO breach_tips (
        id, fingerprint, entity_name, sector_slug, jurisdiction, incident_category,
        severity, summary, reporter_role, channel, status, created_at, updated_at, status_updated_at
      ) VALUES ('tip_0123456789abcdef', 'fp_legacy_compat', 'Legacy Co', 'other', 'ON', 'suspected_exposure',
        'low', 'Legacy 16-hex receipt compatibility check summary.', 'public_observer',
        'private_triage', 'staged', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z')`,
    ).run();
    const legacyReceipt = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/tips/tip_0123456789abcdef"),
      env,
    );
    assert.equal(legacyReceipt.status, 200);

    // 4. Privacy evasions blocked & legitimate-tip false positives allowed (P1-2 & P1-3)
    const baseSub = validTipBase() as Parameters<typeof detectProhibitedPiiOrSecrets>[0];
    for (const bypassSub of [
      { ...baseSub, summary: "Leaked SIN 130\u2013692\u2013544 in exported sheet." },
      { ...baseSub, summary: "Leaked SIN 130\u2011692\u2011544 in exported sheet." },
      { ...baseSub, summary: "Leaked SIN 130\u034F-692-544 in exported sheet." },
      { ...baseSub, summary: "-----BEGIN RSA PRI\uFE0FVATE KEY-----" },
      { ...baseSub, summary: "a@example.ca,Passw0rd1!\nb@example.ca,Passw0rd2!" },
      { ...baseSub, summary: "  a@example.ca:Passw0rd1! (admin)\n  b@example.ca:Passw0rd2! (user)" },
    ]) {
      assert.equal(detectProhibitedPiiOrSecrets(bypassSub).ok, false);
    }

    for (const legitimateSub of [
      { ...baseSub, reporter_contact: "4373321211 on Signal" },
      { ...baseSub, summary: "Incident lasted from 2024 2025 affecting port 8080 8443 logs." },
      {
        ...baseSub,
        evidence_urls: ["https://web.archive.org/web/20261229065838/https://example.ca/notice"],
      },
      { ...baseSub, summary: "Observed egress traffic to 198.168.106.1 in firewall logs." },
      { ...baseSub, evidence_urls: ["https://example.ca/news/130692544/breach-story"] },
      { ...baseSub, summary: "Charity filing BN 130692544 RR0001 disclosed vendor exposure." },
    ]) {
      const res = detectProhibitedPiiOrSecrets(legitimateSub);
      assert.equal(res.ok, true, `Unexpected false positive: ${JSON.stringify(res.reasons)}`);
    }

    // 5. Content-Type: application/json & Origin enforcement on POST /v1/tips & POST /mcp (P2-3)
    const ctReject = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/tips", {
        method: "POST",
        headers: { "Content-Type": "text/plain" },
        body: "{}",
      }),
      env,
    );
    assert.equal(ctReject.status, 415);

    const originReject = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/tips", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "https://evil.example" },
        body: "{}",
      }),
      env,
    );
    assert.equal(originReject.status, 403);

    const mcpOriginReject = await worker.fetch(
      new Request("https://intake.eyeeh.ca/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json", Origin: "https://evil.example" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
      }),
      env,
    );
    assert.equal(mcpOriginReject.status, 403);

    // 6. Invalid UTF-8 bytes rejected with 400 (P3-8)
    const badUtf8 = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/tips", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: new Uint8Array([0x7b, 0xff, 0xfe, 0x7d]),
      }),
      env,
    );
    assert.equal(badUtf8.status, 400);

    // 7. Linear sanitizeText blocks nested tag smuggling, >200-char tags, C1 controls & Bidi overrides (P2-4, P2-5)
    assert.equal(sanitizeText("<<a >script>alert(1)<</a >/script>"), "alert(1)");
    assert.equal(sanitizeText(`<script ${"a".repeat(250)}>alert(1)</script>`), "alert(1)");
    assert.equal(sanitizeText("Clean \u009b31m\u202etext < 500 and > 100"), "Clean 31mtext < 500 and > 100");
    assert.equal(validateEvidenceUrl("https://100.64.0.1/admin"), null);
    assert.equal(validateEvidenceUrl("https://8.8.8.8/leak"), null);
    assert.equal(validateEvidenceUrl("https://intranet/secret"), null);
    assert.equal(validateEvidenceUrl("https://metadata.google.internal/computeMetadata/v1/"), null);

    // 8. Adaptive PoW difficulty scaling (P1-4)
    assert.equal(computeEffectiveDifficultyBits(18, 0), 18);
    assert.equal(computeEffectiveDifficultyBits(18, 50), 20);
    assert.equal(computeEffectiveDifficultyBits(18, 150), 22);
    assert.equal(computeEffectiveDifficultyBits(22, 200), 24);
    assert.equal(computeEffectiveDifficultyBits(26, 200), 26);

    const adaptEnv = makeEnv({ powBits: "18" });
    const adaptWorker = createWorkerHandler({ nowMs: () => nowMs });
    await adaptEnv.DB.prepare(
      "INSERT INTO intake_quota_ledger (utc_day, submissions, d1_writes, updated_at) VALUES (?, 60, 800, ?)",
    )
      .bind("2026-12-23", new Date(nowMs).toISOString())
      .run();
    const adaptCh = (await (
      await adaptWorker.fetch(new Request("https://intake.eyeeh.ca/v1/challenge"), adaptEnv)
    ).json()) as { difficulty_bits: number };
    assert.equal(adaptCh.difficulty_bits, 20);

    // 9. MCP strict notification/id, additionalProperties, and truncated error reflection (P3-3, P3-4)
    const notifWithId = await worker.fetch(
      new Request("https://intake.eyeeh.ca/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 5, method: "notifications/initialized" }),
      }),
      env,
    );
    assert.equal(notifWithId.status, 400);

    const idlessPing = await worker.fetch(
      new Request("https://intake.eyeeh.ca/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", method: "ping" }),
      }),
      env,
    );
    assert.equal(idlessPing.status, 202);

    const extraArg = await worker.fetch(
      new Request("https://intake.eyeeh.ca/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 6,
          method: "tools/call",
          params: { name: "get_intake_schema", arguments: { junk: true } },
        }),
      }),
      env,
    );
    const extraArgJson = (await extraArg.json()) as { error: { code: number } };
    assert.equal(extraArgJson.error.code, -32602);

    const longMethod = await worker.fetch(
      new Request("https://intake.eyeeh.ca/mcp", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "m".repeat(500) }),
      }),
      env,
    );
    const longMethodJson = (await longMethod.json()) as { error: { message: string } };
    assert.ok(longMethodJson.error.message.length < 100);

    // 10. Extra pow property rejected & whitespace nonce preserved without trimming (P3-2, P3-4)
    const chWs = (await (
      await worker.fetch(new Request("https://intake.eyeeh.ca/v1/challenge"), env)
    ).json()) as { challenge_token: string; difficulty_bits: number };
    const extraPowRes = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/tips", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...validTipBase({ entity_name: "Extra Pow Corp" }),
          pow: { challenge_token: chWs.challenge_token, nonce: "0", extra: 1 },
        }),
      }),
      env,
    );
    assert.equal(extraPowRes.status, 400);

    const enc = new TextEncoder();
    let paddedNonce = "";
    for (let i = 0; i < 500_000; i += 1) {
      const candidate = ` ${i} `;
      const h = await crypto.subtle.digest("SHA-256", enc.encode(`${chWs.challenge_token}:${candidate}`));
      if (countLeadingZeroBits(new Uint8Array(h)) >= chWs.difficulty_bits) {
        paddedNonce = candidate;
        break;
      }
    }
    assert.ok(paddedNonce.length > 0);
    const wsNonceRes = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/tips", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          ...validTipBase({ entity_name: "Whitespace Nonce Corp" }),
          pow: { challenge_token: chWs.challenge_token, nonce: paddedNonce },
        }),
      }),
      env,
    );
    assert.equal(wsNonceRes.status, 201);
  });

  it("Wave 3: enforces <50ms ReDoS bounds on 32KB pathological inputs, replays 0001->0004 on seeded SQLite, and validates write-cap, adaptive PoW, and fuzz boundaries", async () => {
    const baseSub = validTipBase() as Parameters<typeof detectProhibitedPiiOrSecrets>[0];

    // 1. 32 KB ReDoS timing assertions (<50ms each) across all privacy & sanitization regexes
    const redosVectors: Array<[string, string]> = [
      ["ohip 32KB spaces", "ohip" + " ".repeat(32_000) + "!"],
      ["ramq 32KB spaces", "ramq" + " ".repeat(32_000) + "!"],
      ["phn 32KB spaces", "phn" + " ".repeat(32_000) + "!"],
      ["bearer 32KB spaces", "Authorization" + " ".repeat(32_000) + "!"],
      ["pem 32KB spaces", "-----BEGIN " + " ".repeat(32_000) + "X"],
      ["pem 32KB alternating", "-----BEGIN " + "A ".repeat(16_000) + "NOT A KEY"],
      ["sin-like 32KB non-Luhn", "130-692-543 ".repeat(2_600)],
      ["card-like 32KB non-Luhn", "4111-1111-1111-1112 ".repeat(1_600)],
      ["url 32KB repeated scheme", "https://".repeat(4_000)],
      ["url 32KB numeric path slugs", "https://example.ca/" + "130692544/".repeat(3_000)],
      ["cred 32KB dotted domain", "a@" + "a.".repeat(15_000) + "!"],
      ["cred 32KB leading spaces", " ".repeat(32_000) + "a@example.ca:secret123"],
    ];
    for (const [label, text] of redosVectors) {
      const t0 = performance.now();
      detectProhibitedPiiOrSecrets({ ...baseSub, summary: text });
      const elapsed = performance.now() - t0;
      assert.ok(elapsed < 50, `ReDoS regression on "${label}": took ${elapsed.toFixed(2)}ms (>=50ms)`);
    }

    for (const [label, htmlFuzz] of [
      ["unclosed <a 32KB", "<a".repeat(16_000)],
      ["nested <<<a>> 30KB", "<<<a>>".repeat(5_000)],
      ["deep nested script", "<".repeat(12) + "<a>script>alert(1)<</</a>/script>"],
    ] as Array<[string, string]>) {
      const t0 = performance.now();
      const cleaned = sanitizeText(htmlFuzz);
      const elapsed = performance.now() - t0;
      assert.ok(elapsed < 50, `sanitizeText slow on "${label}": ${elapsed.toFixed(2)}ms`);
      assert.equal(/<script/i.test(cleaned), false, `Tag survived sanitizeText on "${label}"`);
    }

    // 2. Unicode confusable / \p{Mn} / Unicode dashes & spaces / Bidi / C1 fuzz vectors
    for (const dash of ["\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2015", "\u2212"]) {
      const res = detectProhibitedPiiOrSecrets({
        ...baseSub,
        summary: `Leaked SIN 130${dash}692${dash}544 in report.`,
      });
      assert.equal(res.ok, false, `Expected block for dash U+${dash.charCodeAt(0).toString(16)}`);
    }
    for (const space of ["\u00A0", "\u2002", "\u2003", "\u2009", "\u3000"]) {
      const res = detectProhibitedPiiOrSecrets({
        ...baseSub,
        summary: `Leaked SIN 130${space}692${space}544 in report.`,
      });
      assert.equal(res.ok, false, `Expected block for space U+${space.charCodeAt(0).toString(16)}`);
    }
    for (const invis of ["\u034F", "\uFE0E", "\uFE0F", "\u200B", "\u200C", "\u200D", "\uFEFF"]) {
      const res = detectProhibitedPiiOrSecrets({
        ...baseSub,
        summary: `Leaked SIN 130${invis}-692${invis}-544 in report.`,
      });
      assert.equal(res.ok, false, `Expected block for invisible U+${invis.charCodeAt(0).toString(16)}`);
    }
    const strippedCtrl = sanitizeText(
      "Safe\u0080\u009b31m\u009d0;title\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069Text",
    );
    assert.equal(strippedCtrl, "Safe31m0;titleText");

    // 3. Real SQLite end-to-end 0001 -> 0002 -> 0003 -> 0004 migration replay on realistic seeded data
    if (typeof DatabaseSync === "function") {
      const replaySqlite = new DatabaseSync(":memory:");
      replaySqlite.exec("PRAGMA foreign_keys = ON;");
      replaySqlite.exec(readFileSync(MIGRATION_PATH, "utf8"));
      replaySqlite.exec(readFileSync(MIGRATION_0002_PATH, "utf8"));
      replaySqlite.exec(readFileSync(MIGRATION_0003_PATH, "utf8"));

      const nowReplayMs = Date.parse("2026-12-23T12:00:00Z");
      const makeFp = async (entity: string, domain: string | null) =>
        computeTipFingerprint(
          {
            ...baseSub,
            entity_name: entity,
            entity_domain: domain,
          },
          nowReplayMs,
        );

      const seededTips: Array<[string, string, string, string, string, string]> = [
        ["tip_aaaa1111aaaa1111", "Staged Seed Corp", "stagedseed.ca", "staged", "private_triage", "2026-12-20T10:00:00.000Z"],
        ["tip_bbbb2222bbbb2222", "Rejected Seed Corp", "rejectedseed.ca", "rejected", "private_triage", "2026-12-20T11:00:00.000Z"],
        ["tip_cccc3333cccc3333", "Duplicate Seed Corp", "dupseed.ca", "duplicate", "private_triage", "2026-12-20T12:00:00.000Z"],
        ["tip_dddd4444dddd4444", "Published Seed Corp", "pubseed.ca", "published", "private_triage", "2026-12-20T13:00:00.000Z"],
        ["tip_eeee5555eeee5555", "Sensitive Seed Corp", "sensitiveseed.ca", "staged", "private_sensitive", "2026-12-20T14:00:00.000Z"],
      ];
      for (const [tipId, entity, domain, status, channel, ts] of seededTips) {
        const fp = await makeFp(entity, domain);
        replaySqlite
          .prepare(
            `INSERT INTO breach_tips (
              id, fingerprint, entity_name, entity_domain, sector_slug, jurisdiction,
              incident_category, severity, summary, reporter_role, channel,
              status, corroborations, created_at, updated_at
            ) VALUES (?, ?, ?, ?, 'healthcare', 'ON', 'suspected_exposure', 'high',
              'Pre-migration seeded tip summary for migration replay verification.',
              'public_observer', ?, ?, 2, ?, ?)`,
          )
          .run(tipId, fp, entity, domain, channel, status, ts, ts);
      }
      replaySqlite
        .prepare(
          `INSERT INTO tip_corroborations (tip_id, receipt_id, reporter_role, summary_note, created_at)
           VALUES ('tip_aaaa1111aaaa1111', 'tip_1111aaaa1111aaaa', 'journalist', 'Pre-migration corr note', '2026-12-21T09:00:00.000Z')`,
        )
        .run();

      // Replay migration 0004 inside a single D1-like transaction with foreign keys ON
      replaySqlite.exec("BEGIN");
      replaySqlite.exec(readFileSync(MIGRATION_0004_PATH, "utf8"));
      replaySqlite.exec("COMMIT");
      assert.deepEqual(replaySqlite.prepare("PRAGMA foreign_key_check").all(), []);

      const makeReplayStmt = (query: string, values: unknown[] = []): D1PreparedStatement => ({
        bind(...next: unknown[]) {
          return makeReplayStmt(query, next);
        },
        async first<T = Record<string, unknown>>() {
          const row = replaySqlite.prepare(query).get(...(values as Array<string | number | null>));
          return (row ?? null) as T | null;
        },
        async run<T = Record<string, unknown>>() {
          const info = replaySqlite.prepare(query).run(...(values as Array<string | number | null>));
          return { success: true, results: [] as T[], meta: { changes: Number(info.changes ?? 0) } };
        },
        async all<T = Record<string, unknown>>() {
          const rows = replaySqlite.prepare(query).all(...(values as Array<string | number | null>));
          return { success: true, results: rows as T[], meta: {} };
        },
      });
      const replayDb: D1Database = {
        prepare: (q) => makeReplayStmt(q),
        async batch<T = Record<string, unknown>>(stmts: D1PreparedStatement[]) {
          replaySqlite.exec("BEGIN");
          try {
            const out = [];
            for (const s of stmts) out.push(await s.run<T>());
            replaySqlite.exec("COMMIT");
            return out;
          } catch (err) {
            replaySqlite.exec("ROLLBACK");
            throw err;
          }
        },
      };
      let replayNow = nowReplayMs;
      const replayEnv: Env = {
        DB: replayDb,
        POW_SECRET: TEST_POW_SECRET,
        ADMIN_TOKEN: TEST_ADMIN_TOKEN,
        POW_DIFFICULTY_BITS: "8",
        POW_TTL_SECONDS: "600",
        MAX_BODY_BYTES: "32768",
        ALLOWED_ORIGIN: "https://eyeeh.ca",
      };
      const replayWorker = createWorkerHandler({ nowMs: () => replayNow });

      const replaySubmit = async (overrides: Record<string, unknown>) => {
        const ch = (await (
          await replayWorker.fetch(new Request("https://intake.eyeeh.ca/v1/challenge"), replayEnv)
        ).json()) as { challenge_token: string; difficulty_bits: number };
        const n = await solvePow(ch.challenge_token, ch.difficulty_bits);
        return replayWorker.fetch(
          new Request("https://intake.eyeeh.ca/v1/tips", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              ...validTipBase(overrides),
              pow: { challenge_token: ch.challenge_token, nonce: n },
            }),
          }),
          replayEnv,
        );
      };

      // (a) Active staged tip deduplicates, escalates to private_sensitive, AND leaves status_updated_at immutable!
      const stagedCorrRes = await replaySubmit({
        entity_name: "Staged Seed Corp",
        entity_domain: "stagedseed.ca",
        reporter_role: "employee_whistleblower",
      });
      assert.equal(stagedCorrRes.status, 201);
      const stagedCorrJson = (await stagedCorrRes.json()) as { id: string };
      const stagedReceiptAfter = (await (
        await replayWorker.fetch(new Request("https://intake.eyeeh.ca/v1/tips/tip_aaaa1111aaaa1111"), replayEnv)
      ).json()) as { status: string; updated_at: string };
      assert.equal(stagedReceiptAfter.status, "staged");
      assert.equal(stagedReceiptAfter.updated_at, "2026-12-20T10:00:00.000Z");

      // (b) Rejected, duplicate, and published tips allow fresh re-submission without sinkholing!
      for (const [entity, domain, oldId] of [
        ["Rejected Seed Corp", "rejectedseed.ca", "tip_bbbb2222bbbb2222"],
        ["Duplicate Seed Corp", "dupseed.ca", "tip_cccc3333cccc3333"],
        ["Published Seed Corp", "pubseed.ca", "tip_dddd4444dddd4444"],
      ]) {
        const freshRes = await replaySubmit({ entity_name: entity, entity_domain: domain });
        assert.equal(freshRes.status, 201);
        const freshJson = (await freshRes.json()) as { id: string };
        assert.notEqual(freshJson.id, oldId);
        const freshDetail = await replayWorker.fetch(
          new Request(`https://intake.eyeeh.ca/v1/admin/tips/${freshJson.id}`, {
            headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
          }),
          replayEnv,
        );
        assert.equal(freshDetail.status, 200);
        const freshDetailJson = (await freshDetail.json()) as { id: string; status: string };
        assert.equal(freshDetailJson.id, freshJson.id);
        assert.equal(freshDetailJson.status, "staged");
      }

      // (c) Atomic SQL CASE channel escalation: private_sensitive never downgraded by public_observer
      const noDowngradeRes = await replaySubmit({
        entity_name: "Sensitive Seed Corp",
        entity_domain: "sensitiveseed.ca",
        reporter_role: "public_observer",
      });
      assert.equal(noDowngradeRes.status, 201);
      const sensDetail = (await (
        await replayWorker.fetch(new Request("https://intake.eyeeh.ca/v1/admin/tips/tip_eeee5555eeee5555"), {
          ...replayEnv,
        })
      ).json()) as { error: string };
      assert.equal(sensDetail.error, "unauthorized");
      const sensAuthDetail = (await (
        await replayWorker.fetch(
          new Request("https://intake.eyeeh.ca/v1/admin/tips/tip_eeee5555eeee5555", {
            headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
          }),
          replayEnv,
        )
      ).json()) as { channel: string; corroborations: number };
      assert.equal(sensAuthDetail.channel, "private_sensitive");
      assert.equal(sensAuthDetail.corroborations, 3);

      // (d) DELETE corroboration removes only that receipt; DELETE primary tip cascades remaining corroborations
      const delSingleCorr = await replayWorker.fetch(
        new Request(`https://intake.eyeeh.ca/v1/admin/tips/${stagedCorrJson.id}`, {
          method: "DELETE",
          headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
        }),
        replayEnv,
      );
      assert.equal(delSingleCorr.status, 200);
      const preMigCorrStillExists = replaySqlite
        .prepare("SELECT COUNT(*) AS c FROM tip_corroborations WHERE tip_id = 'tip_aaaa1111aaaa1111'")
        .get() as { c: number };
      assert.equal(preMigCorrStillExists.c, 1);

      const delPrimary = await replayWorker.fetch(
        new Request("https://intake.eyeeh.ca/v1/admin/tips/tip_aaaa1111aaaa1111", {
          method: "DELETE",
          headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
        }),
        replayEnv,
      );
      assert.equal(delPrimary.status, 200);
      const afterCascade = replaySqlite
        .prepare("SELECT COUNT(*) AS c FROM tip_corroborations WHERE tip_id = 'tip_aaaa1111aaaa1111'")
        .get() as { c: number };
      assert.equal(afterCascade.c, 0);
      replayNow += 1000;
    }

    // 4. D1 write-cap non-overshoot boundary tests (2482 accepts w/ 0 cleanup & <=2500; 2483/2485/2499/2500 -> 503 w/ 0 writes)
    const capNowMs = Date.parse("2026-12-23T12:00:00Z");
    const capNowSec = Math.floor(capNowMs / 1000);
    for (const [startWrites, expectedStatus] of [
      [2482, 201],
      [2483, 503],
      [2485, 503],
      [2499, 503],
      [2500, 503],
    ] as Array<[number, number]>) {
      const capEnv = makeEnv({ rowsWrittenPerChange: 4 });
      const capWorker = createWorkerHandler({ nowMs: () => capNowMs });
      for (let i = 0; i < 30; i += 1) {
        await capEnv.DB.prepare("INSERT INTO used_nonces (challenge_id, expires_at) VALUES (?, ?)")
          .bind(`exp_cap_${i}`, capNowSec - 100 - i)
          .run();
      }
      await capEnv.DB.prepare(
        "INSERT INTO intake_quota_ledger (utc_day, submissions, d1_writes, updated_at) VALUES (?, 50, ?, ?)",
      )
        .bind("2026-12-23", startWrites, new Date(capNowMs).toISOString())
        .run();

      const ch = (await (
        await capWorker.fetch(new Request("https://intake.eyeeh.ca/v1/challenge"), capEnv)
      ).json()) as { challenge_token: string; difficulty_bits: number };
      const n = await solvePow(ch.challenge_token, ch.difficulty_bits);
      const res = await capWorker.fetch(
        new Request("https://intake.eyeeh.ca/v1/tips", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ...validTipBase({ entity_name: `Boundary ${startWrites} Corp` }),
            pow: { challenge_token: ch.challenge_token, nonce: n },
          }),
        }),
        capEnv,
      );
      assert.equal(res.status, expectedStatus, `Unexpected status for startWrites=${startWrites}`);
      const expiredLeft = await capEnv.DB.prepare(
        "SELECT COUNT(*) AS c FROM used_nonces WHERE expires_at < ?",
      )
        .bind(capNowSec)
        .first<{ c: number }>();
      // Headroom is < 50 in every case, so ZERO expired nonces may be deleted!
      assert.equal(expiredLeft?.c, 30);
      const finalLedger = await capEnv.DB.prepare(
        "SELECT d1_writes FROM intake_quota_ledger WHERE utc_day = ?",
      )
        .bind("2026-12-23")
        .first<{ d1_writes: number }>();
      assert.ok(
        (finalLedger?.d1_writes ?? 0) <= 2500,
        `D1 write cap overshot for startWrites=${startWrites}: got ${finalLedger?.d1_writes}`,
      );
    }

    // 5. Adaptive PoW difficulty boundary matrix across REST & MCP (0, 49, 50, 149, 150, 249)
    const expectedAdaptive: Array<[number, number]> = [
      [0, 18],
      [49, 18],
      [50, 20],
      [149, 20],
      [150, 22],
      [249, 22],
    ];
    for (const [dailyCount, expectedBits] of expectedAdaptive) {
      assert.equal(computeEffectiveDifficultyBits(18, dailyCount), expectedBits);
      const adaptEnv = makeEnv({ powBits: "18" });
      const adaptWorker = createWorkerHandler({ nowMs: () => capNowMs });
      if (dailyCount > 0) {
        await adaptEnv.DB.prepare(
          "INSERT INTO intake_quota_ledger (utc_day, submissions, d1_writes, updated_at) VALUES (?, ?, 500, ?)",
        )
          .bind("2026-12-23", dailyCount, new Date(capNowMs).toISOString())
          .run();
      }
      const restCh = (await (
        await adaptWorker.fetch(new Request("https://intake.eyeeh.ca/v1/challenge"), adaptEnv)
      ).json()) as { difficulty_bits: number };
      assert.equal(restCh.difficulty_bits, expectedBits);

      const mcpChRes = (await (
        await adaptWorker.fetch(
          new Request("https://intake.eyeeh.ca/mcp", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: dailyCount + 1,
              method: "tools/call",
              params: { name: "get_pow_challenge", arguments: {} },
            }),
          }),
          adaptEnv,
        )
      ).json()) as { result: { content: Array<{ text: string }> } };
      const mcpCh = JSON.parse(mcpChRes.result.content[0].text) as { difficulty_bits: number };
      assert.equal(mcpCh.difficulty_bits, expectedBits);
    }
  });
});
