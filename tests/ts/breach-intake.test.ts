import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";

import { createWorkerHandler } from "../../workers/breach-intake/src/index.ts";
import { countLeadingZeroBits, issueChallenge, verifyChallengeSolution } from "../../workers/breach-intake/src/pow.ts";
import { detectProhibitedPiiOrSecrets, passesLuhn } from "../../workers/breach-intake/src/privacy.ts";
import {
  INITIAL_ESTIMATED_D1_WRITES,
  NONCE_CLEANUP_LIMIT,
  computeTipFingerprint,
  consumeNonce,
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
const TEST_POW_SECRET = "test-pow-secret-key-for-unit-tests-only-123456";
const TEST_ADMIN_TOKEN = "test-admin-token-for-unit-tests-only-1234567890";

function createTestD1(opts: { rowsWrittenPerChange?: number } = {}): D1Database {
  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec("PRAGMA foreign_keys = ON;");
  sqlite.exec(readFileSync(MIGRATION_PATH, "utf8"));
  sqlite.exec(readFileSync(MIGRATION_0002_PATH, "utf8"));
  sqlite.exec(readFileSync(MIGRATION_0003_PATH, "utf8"));

  function makeStmt(query: string, values: unknown[] = []): D1PreparedStatement {
    return {
      bind(...next: unknown[]) {
        return makeStmt(query, next);
      },
      async first<T = Record<string, unknown>>() {
        const stmt = sqlite.prepare(query);
        const row = stmt.get(...(values as Array<string | number | null>));
        return (row ?? null) as T | null;
      },
      async run<T = Record<string, unknown>>() {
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

function makeEnv(opts: { rowsWrittenPerChange?: number } = {}): Env {
  return {
    DB: createTestD1(opts),
    POW_SECRET: TEST_POW_SECRET,
    ADMIN_TOKEN: TEST_ADMIN_TOKEN,
    POW_DIFFICULTY_BITS: "8",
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
  it("handles service descriptor, health, schema, submission, replay, dedup, receipt privacy, and admin triage", async () => {
    let nowMs = Date.parse("2026-12-23T12:00:00Z");
    const env = makeEnv();
    const worker = createWorkerHandler({ nowMs: () => nowMs });

    const rootRes = await worker.fetch(new Request("https://intake.eyeeh.ca/"), env);
    assert.equal(rootRes.status, 200);
    const rootJson = (await rootRes.json()) as { service: string; status: string };
    assert.equal(rootJson.status, "private-staging-only");

    const healthRes = await worker.fetch(new Request("https://intake.eyeeh.ca/health"), env);
    assert.equal(healthRes.status, 200);

    const schemaRes = await worker.fetch(new Request("https://intake.eyeeh.ca/v1/schema"), env);
    assert.equal(schemaRes.status, 200);

    // Issue PoW challenge #1
    const ch1Res = await worker.fetch(new Request("https://intake.eyeeh.ca/v1/challenge"), env);
    assert.equal(ch1Res.status, 200);
    const ch1 = (await ch1Res.json()) as { challenge_token: string; difficulty_bits: number };
    const nonce1 = await solvePow(ch1.challenge_token, ch1.difficulty_bits);

    // Submit valid tip
    const submit1 = await worker.fetch(
      new Request("https://intake.eyeeh.ca/v1/tips", {
        method: "POST",
        headers: { "Content-Type": "application/json", "User-Agent": "TestBrowser/1.0" },
        body: JSON.stringify({
          ...validTipBase(),
          pow: { challenge_token: ch1.challenge_token, nonce: nonce1 },
        }),
      }),
      env,
    );
    assert.equal(submit1.status, 201);
    const s1 = (await submit1.json()) as Record<string, unknown>;
    assert.match(String(s1.id), /^tip_[0-9a-f]{16}$/);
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
    // while returning a unique per-submission receipt ID and uniform 201 response (no enumeration oracle).
    nowMs += 3600_000;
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
            summary:
              "Internal staff noticed unpatched portal access exposing appointment metadata and notified leadership.",
          }),
          pow: { challenge_token: ch2.challenge_token, nonce: nonce2 },
        }),
      }),
      env,
    );
    assert.equal(submit2.status, 201);
    const s2 = (await submit2.json()) as Record<string, unknown>;
    assert.match(String(s2.id), /^tip_[0-9a-f]{16}$/);
    assert.notEqual(s2.id, s1.id);
    assert.equal("deduplicated" in s2, false);
    assert.equal("corroborations" in s2, false);
    assert.equal("channel" in s2, false);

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

    // Primary receipt reflects updated review status, while corroboration receipt stays
    // isolated at status="staged" with created_at === updated_at (no cross-submitter oracle).
    const receipt1Updated = (await (
      await worker.fetch(new Request(`https://intake.eyeeh.ca/v1/tips/${String(s1.id)}`), env)
    ).json()) as { status: string };
    assert.equal(receipt1Updated.status, "reviewing");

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

    // Admin detail endpoint returns full tip + corroborations_list including private receipt_id
    const detailRes = await worker.fetch(
      new Request(`https://intake.eyeeh.ca/v1/admin/tips/${String(s1.id)}`, {
        headers: { Authorization: `Bearer ${TEST_ADMIN_TOKEN}` },
      }),
      env,
    );
    assert.equal(detailRes.status, 200);
    const detail = (await detailRes.json()) as {
      id: string;
      corroborations_list: Array<{ reporter_role: string; receipt_id: string }>;
    };
    assert.equal(detail.id, s1.id);
    assert.equal(detail.corroborations_list.length, 1);
    assert.equal(detail.corroborations_list[0].reporter_role, "employee_whistleblower");
    assert.equal(detail.corroborations_list[0].receipt_id, s2.id);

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

    // Invalid evidence URLs (including *.localhost SSRF parity) -> 400
    for (const unsafeUrl of ["https://127.0.0.1/secret", "https://sub.localhost/secret"]) {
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

    // Rolled-over impossible calendar dates (e.g. Feb 31, Apr 31) -> 400
    for (const badDate of ["2026-02-31", "2026-04-31"]) {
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
      assert.equal(badDateRes.status, 400, `Expected 400 for impossible date ${badDate}`);
      const badDateJson = (await badDateRes.json()) as { errors: string[] };
      assert.ok(badDateJson.errors.some((e) => e.includes("valid calendar date")));
    }

    // Construct Luhn-valid synthetic SIN dynamically (046-454-286 is CRA sample SIN)
    const sampleSin = "046-454-286";
    assert.equal(passesLuhn("130692544"), true);
    const cases: Array<[string, string]> = [
      ["canadian_sin_pattern", `Found exposed record with SIN 130-692-544 in summary text.`],
      ["health_card_identifier", `Exposed Ontario OHIP card 1234-567-890-AB in portal log.`],
      ["pem_private_key", `Leaked key -----BEGIN` + ` RSA PRIVATE KEY----- in repo dump.`],
      ["secret_or_api_token", `Exposed token ` + `AKIA` + `IOSFODNN7EXAMPLE in public paste.`],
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
      assert.equal(res.status, 422, `Expected 422 for ${expectedReason}`);
      const json = (await res.json()) as { error: string; reasons: string[] };
      assert.equal(json.error, "pii_or_secret_detected");
      assert.ok(json.reasons.includes(expectedReason), `Missing ${expectedReason} in ${json.reasons}`);
    }
    assert.ok(sampleSin.length > 0);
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
    assert.match(String(receipt.id), /^tip_[0-9a-f]{16}$/);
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

  it("consumes PoW nonce before reserving quota, rejects malformed tokens, and propagates D1 errors", async () => {
    const env = makeEnv();
    const worker = createWorkerHandler();
    const ch = await issueChallenge(TEST_POW_SECRET, 8, 600);
    const nonce = await solvePow(ch.challenge_token, ch.difficulty_bits);

    // Non-canonical token (leading zero in difficulty bits) rejected even with valid HMAC payload
    const parts = ch.challenge_token.split(".");
    const nonCanonical = `${parts[0]}.${parts[1]}.0${parts[2]}.${parts[3]}.${parts[4]}`;
    const ncCheck = await verifyChallengeSolution(TEST_POW_SECRET, nonCanonical, nonce);
    assert.equal(ncCheck.ok, false);
    assert.equal(ncCheck.errorCode, "invalid_challenge_token");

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

    // consumeNonce propagates D1 errors instead of returning false (409)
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
    await assert.rejects(() => consumeNonce(brokenDb, "cid12345", 2_000_000_000, 1_900_000_000), /D1 outage/);
  });

  it("Cycle 5: bounds expired nonce cleanup, reconciles actual D1 rows_written, hardens PII/ReDoS, NFKD fingerprints, and enforces strict MCP id types", async () => {
    const nowMs = Date.parse("2026-12-23T12:00:00Z");
    const nowSec = Math.floor(nowMs / 1000);
    // Simulate Cloudflare D1 reporting 4 rows_written per modified row (table + indexes)
    const env = makeEnv({ rowsWrittenPerChange: 4 });
    const worker = createWorkerHandler({ nowMs: () => nowMs });

    // 1. Seed 75 expired nonces; verify cleanup is strictly bounded to NONCE_CLEANUP_LIMIT (50)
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

    // 2. Verify actual D1 rows_written reconciliation (1 nonce + 50 deletes + 1 quota + 1 tip = 53 changes * 4 + 1 reconcile = 213)
    const ledger = await env.DB.prepare(
      "SELECT submissions, d1_writes FROM intake_quota_ledger WHERE utc_day = ?",
    )
      .bind("2026-12-23")
      .first<{ submissions: number; d1_writes: number }>();
    assert.equal(ledger?.submissions, 1);
    assert.equal(ledger?.d1_writes, (1 + NONCE_CLEANUP_LIMIT + 1 + 1) * 4 + 1);

    // 3. Exhaust d1_writes quota (2495 + 10 > 2500) -> 503 with ZERO writes to used_nonces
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

    // 4. NFKD + \p{L}\p{N} fingerprinting preserves non-Latin scripts and folds accents
    const baseSub = validTipBase() as Parameters<typeof computeTipFingerprint>[0];
    const fpJp1 = await computeTipFingerprint({ ...baseSub, entity_name: "株式会社テスト", entity_domain: null }, nowMs);
    const fpJp2 = await computeTipFingerprint({ ...baseSub, entity_name: "株式会社別の会社", entity_domain: null }, nowMs);
    assert.notEqual(fpJp1, fpJp2);
    const fpFr1 = await computeTipFingerprint({ ...baseSub, entity_name: "Québec Télécom" }, nowMs);
    const fpFr2 = await computeTipFingerprint({ ...baseSub, entity_name: "Quebec Telecom" }, nowMs);
    assert.equal(fpFr1, fpFr2);

    // 5. Privacy hardening: NFKC full-width digits, zero-width \p{Cf}, dot/slash separators, entity_domain scan, linear PEM regex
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

    // 6. Strict MCP JSON-RPC id type checking (rejects object, array, boolean)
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

    // 7. Concurrent burst at cap boundary (submissions = 249): atomic batch accepts 1, rejects 3 with 503,
    //    and writes ONLY 1 row into used_nonces (zero extra nonce inserts for rejected burst requests).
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
});
