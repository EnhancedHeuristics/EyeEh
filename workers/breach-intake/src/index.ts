import { handleMcpJsonRpc } from "./mcp.ts";
import {
  computeEffectiveDifficultyBits,
  constantTimeEqualSecret,
  issueChallenge,
  verifyChallengeSolution,
} from "./pow.ts";
import { classifyTipChannel, detectProhibitedPiiOrSecrets } from "./privacy.ts";
import {
  sanitizeReflectedToken,
  sanitizeText,
  TIP_SCHEMA_V1,
  validateTipSubmission,
} from "./schema.ts";
import {
  INITIAL_ESTIMATED_D1_WRITES,
  consumeNonceAndReserveQuotaAtomic,
  deleteAdminTipOrCorroboration,
  getAdminTipDetail,
  getAdminTipStats,
  getDailySubmissionCount,
  getPublicTipReceipt,
  isIntakeQuotaAvailable,
  isNonceUsed,
  listAdminTips,
  reconcileIntakeWriteQuota,
  storeOrCorroborateTip,
  updateAdminTipStatus,
} from "./storage.ts";
import type { Env, ObservedClientTelemetry } from "./types.ts";

const DEFAULT_MAX_BODY_BYTES = 32_768;
const MIN_BODY_BYTES = 1_024;
const MAX_BODY_BYTES_CAP = 65_536;
const DEFAULT_POW_BITS = 18;
const DEFAULT_POW_TTL = 600;

export interface WorkerRuntimeOptions {
  nowMs?: () => number;
}

interface CfRequestMetadata {
  asn?: number;
  asOrganization?: string;
  country?: string;
  colo?: string;
  httpProtocol?: string;
  tlsVersion?: string;
}

function getAllowedOrigin(env: Env): string {
  return env.ALLOWED_ORIGIN && env.ALLOWED_ORIGIN.startsWith("https://")
    ? env.ALLOWED_ORIGIN
    : "https://eyeeh.ca";
}

function extractObservedTelemetry(
  request: Request,
  transport: "rest" | "mcp",
  payloadBytes: number,
  powDifficultyBits: number,
): ObservedClientTelemetry {
  const cf = (request as Request & { cf?: CfRequestMetadata }).cf;
  const uaRaw = request.headers.get("user-agent");
  const acceptRaw = request.headers.get("accept");

  // Explicitly NO raw client IP addresses stored
  return {
    transport,
    user_agent: uaRaw ? sanitizeText(uaRaw).trim().slice(0, 256) : null,
    accept: acceptRaw ? sanitizeText(acceptRaw).trim().slice(0, 128) : null,
    cf_asn: typeof cf?.asn === "number" ? cf.asn : null,
    cf_as_org:
      typeof cf?.asOrganization === "string"
        ? sanitizeText(cf.asOrganization).slice(0, 128)
        : null,
    cf_country: typeof cf?.country === "string" ? sanitizeText(cf.country).slice(0, 8) : null,
    cf_colo: typeof cf?.colo === "string" ? sanitizeText(cf.colo).slice(0, 16) : null,
    cf_http_protocol:
      typeof cf?.httpProtocol === "string" ? sanitizeText(cf.httpProtocol).slice(0, 32) : null,
    cf_tls_version:
      typeof cf?.tlsVersion === "string" ? sanitizeText(cf.tlsVersion).slice(0, 32) : null,
    pow_difficulty_bits: powDifficultyBits,
    payload_bytes: payloadBytes,
  };
}

function baseHeaders(env: Env, extra?: Record<string, string>): Headers {
  const origin = getAllowedOrigin(env);
  const h = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cross-Origin-Resource-Policy": "cross-origin",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "X-Robots-Tag": "noindex, nofollow",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": origin,
    "Vary": "Origin",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Accept, MCP-Protocol-Version",
  });
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      h.set(k, v);
    }
  }
  return h;
}

function jsonResponse(
  env: Env,
  body: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
  headOnly = false,
): Response {
  const headers = baseHeaders(env, extraHeaders);
  if (headOnly) {
    return new Response(null, { status, headers });
  }
  return new Response(JSON.stringify(body, null, 2), { status, headers });
}

function validateOriginHeader(
  request: Request,
  env: Env,
): { ok: true } | { ok: false; status: number; error: string; message: string } {
  const origin = request.headers.get("origin");
  if (origin === null) {
    // Allow non-browser CLI/MCP clients that do not emit an Origin header.
    return { ok: true };
  }
  const allowed = getAllowedOrigin(env);
  if (origin.trim() !== allowed) {
    return {
      ok: false,
      status: 403,
      error: "forbidden_origin",
      message: "Cross-origin requests from untrusted Origin headers are not permitted.",
    };
  }
  return { ok: true };
}

function validateJsonContentType(
  request: Request,
): { ok: true } | { ok: false; status: number; error: string; message: string } {
  const raw = request.headers.get("content-type") ?? "";
  const mediaType = raw.split(";")[0].trim().toLowerCase();
  if (mediaType !== "application/json") {
    return {
      ok: false,
      status: 415,
      error: "unsupported_media_type",
      message: "Content-Type must be application/json.",
    };
  }
  return { ok: true };
}

async function readBoundedJson(
  request: Request,
  maxBytes: number,
): Promise<
  | { ok: true; data: unknown; byteLength: number }
  | { ok: false; status: number; error: string; message: string }
> {
  const cl = request.headers.get("content-length");
  if (cl !== null) {
    const parsedLen = Number.parseInt(cl, 10);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      return {
        ok: false,
        status: 413,
        error: "payload_too_large",
        message: `Request body exceeds maximum allowed size of ${maxBytes} bytes.`,
      };
    }
  }

  let rawBytes: Uint8Array;
  if (!request.body) {
    rawBytes = new Uint8Array(0);
  } else {
    const reader = request.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          try {
            await reader.cancel("payload_too_large");
          } catch {
            // Best-effort cancel.
          }
          return {
            ok: false,
            status: 413,
            error: "payload_too_large",
            message: `Request body exceeds maximum allowed size of ${maxBytes} bytes.`,
          };
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
    rawBytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      rawBytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
  }
  const actualBytes = rawBytes.byteLength;

  try {
    const rawText = new TextDecoder("utf-8", { fatal: true }).decode(rawBytes);
    return { ok: true, data: JSON.parse(rawText), byteLength: actualBytes };
  } catch {
    return {
      ok: false,
      status: 400,
      error: "invalid_json",
      message: "Request body must be valid UTF-8 JSON.",
    };
  }
}

async function checkAdminAuth(request: Request, env: Env): Promise<boolean> {
  if (!env.ADMIN_TOKEN || env.ADMIN_TOKEN.trim().length < 24) {
    return false;
  }
  const auth = request.headers.get("authorization") ?? "";
  if (!auth.startsWith("Bearer ")) {
    return false;
  }
  const supplied = auth.slice("Bearer ".length).trim();
  if (!supplied) {
    return false;
  }
  return constantTimeEqualSecret(supplied, env.ADMIN_TOKEN);
}

function parseIntEnv(value: string | undefined, fallback: number): number {
  if (!value) return fallback;
  const n = Number.parseInt(value, 10);
  return Number.isFinite(n) ? n : fallback;
}

export async function processTipSubmission(
  rawPayload: unknown,
  env: Env,
  request: Request,
  transport: "rest" | "mcp",
  payloadBytes: number,
  runtime?: WorkerRuntimeOptions,
): Promise<{ httpStatus: number; body: Record<string, unknown> }> {
  const nowMs = runtime?.nowMs ? runtime.nowMs() : Date.now();
  const minPowBits = parseIntEnv(env.POW_DIFFICULTY_BITS, DEFAULT_POW_BITS);
  const maxPowTtl = parseIntEnv(env.POW_TTL_SECONDS, DEFAULT_POW_TTL);

  // 1. Cheapest gate first: deterministic schema validation
  const validated = validateTipSubmission(rawPayload, nowMs);
  if (!validated.ok) {
    return {
      httpStatus: 400,
      body: { error: "schema_validation_failed", errors: validated.errors },
    };
  }
  const submission = validated.value;

  // 2. Hard privacy & secret screen (rejects SIN, OHIP/RAMQ/PHN, payment cards, PEM/PGP keys, API/Bearer tokens, DB URIs, bulk creds)
  const piiCheck = detectProhibitedPiiOrSecrets(submission);
  if (!piiCheck.ok) {
    return {
      httpStatus: 422,
      body: {
        error: "pii_or_secret_detected",
        reasons: piiCheck.reasons,
        message:
          "Submission blocked because it appears to contain personal identifiers (SIN, health card, payment card), credentials, or private keys. Remove sensitive data and resubmit.",
      },
    };
  }

  // 3. In-memory HMAC-SHA256 Hashcash PoW verification with configured difficulty floor & TTL bound
  const powCheck = await verifyChallengeSolution(
    env.POW_SECRET,
    submission.pow.challenge_token,
    submission.pow.nonce,
    nowMs,
    { minDifficultyBits: minPowBits, maxTtlSeconds: maxPowTtl },
  );
  if (!powCheck.ok || !powCheck.challengeId || !powCheck.expiresAt || !powCheck.difficultyBits) {
    return {
      httpStatus: powCheck.errorCode === "server_misconfigured" ? 500 : 403,
      body: {
        error: powCheck.errorCode ?? "pow_failed",
        message: powCheck.errorMessage ?? "Proof-of-work verification failed.",
      },
    };
  }

  // 4. Read-only replay check BEFORE any D1 write so replayed PoW challenges
  //    cannot exhaust the daily intake submission cap or write to D1.
  if (await isNonceUsed(env.DB, powCheck.challengeId)) {
    return {
      httpStatus: 409,
      body: {
        error: "challenge_replayed",
        message: "This PoW challenge token has already been used. Request a fresh challenge.",
      },
    };
  }

  // 5. Read-only quota gate BEFORE ANY D1 write so exhausted days perform zero writes.
  const utcDay = new Date(nowMs).toISOString().slice(0, 10);
  const nowIso = new Date(nowMs).toISOString();
  if (!(await isIntakeQuotaAvailable(env.DB, utcDay, INITIAL_ESTIMATED_D1_WRITES))) {
    return {
      httpStatus: 503,
      body: {
        error: "intake_daily_cap_reached",
        message:
          "Daily automated intake cap reached. Send sanitized summaries directly to security@enhancedheuristics.ca.",
      },
    };
  }

  // 6. Atomic single-batch nonce consumption + daily quota reservation (E5 shared-account protection).
  const gateOutcome = await consumeNonceAndReserveQuotaAtomic(
    env.DB,
    powCheck.challengeId,
    powCheck.expiresAt,
    Math.floor(nowMs / 1000),
    utcDay,
    nowIso,
    INITIAL_ESTIMATED_D1_WRITES,
  );
  if (gateOutcome.status === "replayed") {
    return {
      httpStatus: 409,
      body: {
        error: "challenge_replayed",
        message: "This PoW challenge token has already been used. Request a fresh challenge.",
      },
    };
  }
  if (gateOutcome.status === "quota_exceeded") {
    return {
      httpStatus: 503,
      body: {
        error: "intake_daily_cap_reached",
        message:
          "Daily automated intake cap reached. Send sanitized summaries directly to security@enhancedheuristics.ca.",
      },
    };
  }

  // 7. Sensitivity routing & non-PII edge telemetry
  const routing = classifyTipChannel(submission);
  const observedClient = extractObservedTelemetry(
    request,
    transport,
    payloadBytes,
    powCheck.difficultyBits,
  );

  // 8. Store or deduplicate/corroborate privately in D1 (never auto-publishes)
  const stored = await storeOrCorroborateTip(
    env.DB,
    {
      submission,
      observedClient,
      channel: routing.channel,
      sensitivityReasons: routing.reasons,
    },
    nowMs,
  );

  // 9. Reconcile actual D1 writes (including index writes and headroom-aware nonce cleanup)
  //    back into intake_quota_ledger so the 2,500/day circuit breaker is enforceable.
  const actualWrites = gateOutcome.writes + stored.d1_writes;
  const hasRowsWrittenMeta = gateOutcome.hasRowsWrittenMeta || stored.has_rows_written_meta;
  const deltaWrites = actualWrites + 1 - INITIAL_ESTIMATED_D1_WRITES;
  if ((hasRowsWrittenMeta && deltaWrites !== 0) || (!hasRowsWrittenMeta && deltaWrites > 0)) {
    await reconcileIntakeWriteQuota(env.DB, utcDay, deltaWrites, nowIso);
  }

  // Privacy-preserving uniform 201 receipt: unique per-submission receipt_id,
  // zero corroboration/deduplication/channel disclosure to prevent fingerprint enumeration.
  const responseBody: Record<string, unknown> = {
    id: stored.receipt_id,
    status: "staged",
    status_url: `/v1/tips/${stored.receipt_id}`,
    notice:
      "Tip received in EyeEh's private triage queue. Submissions are reviewed before any public publication.",
  };

  return {
    httpStatus: 201,
    body: responseBody,
  };
}

export function createWorkerHandler(runtime?: WorkerRuntimeOptions) {
  return {
    async fetch(request: Request, env: Env): Promise<Response> {
      try {
        const url = new URL(request.url);
        const path = url.pathname;
        const method = request.method.toUpperCase();

        if (method === "OPTIONS") {
          const headers = baseHeaders(env, { "Access-Control-Max-Age": "600" });
          headers.delete("Content-Type");
          return new Response(null, { status: 204, headers });
        }

        if (!env.POW_SECRET || env.POW_SECRET.trim().length < 16) {
          return jsonResponse(
            env,
            { error: "server_misconfigured", message: "POW_SECRET is not configured." },
            500,
          );
        }

        const maxBytes = Math.max(
          MIN_BODY_BYTES,
          Math.min(MAX_BODY_BYTES_CAP, parseIntEnv(env.MAX_BODY_BYTES, DEFAULT_MAX_BODY_BYTES)),
        );
        const powBits = parseIntEnv(env.POW_DIFFICULTY_BITS, DEFAULT_POW_BITS);
        const powTtl = parseIntEnv(env.POW_TTL_SECONDS, DEFAULT_POW_TTL);
        const nowMs = runtime?.nowMs ? runtime.nowMs() : Date.now();
        const isHead = method === "HEAD";

        if ((method === "GET" || isHead) && (path === "/" || path === "/v1")) {
          return jsonResponse(
            env,
            {
              service: "EyeEh Public Breach Intake",
              version: "1.0.0",
              status: "private-staging-only",
              notice:
                "Do not submit SINs, health card numbers, patient charts, payment cards, passwords, or private keys.",
              security_contact: "security@enhancedheuristics.ca",
              endpoints: {
                health: "GET /health",
                schema: "GET /v1/schema",
                challenge: "GET /v1/challenge",
                submit_tip: "POST /v1/tips",
                tip_status: "GET /v1/tips/{id}",
                mcp_streamable_http: "POST /mcp",
              },
            },
            200,
            { "Cache-Control": "public, max-age=300" },
            isHead,
          );
        }

        if ((method === "GET" || isHead) && path === "/health") {
          return jsonResponse(env, { ok: true, mode: "stateless-free-tier" }, 200, undefined, isHead);
        }

        if ((method === "GET" || isHead) && path === "/v1/schema") {
          return jsonResponse(
            env,
            TIP_SCHEMA_V1,
            200,
            { "Cache-Control": "public, max-age=300" },
            isHead,
          );
        }

        if (method === "GET" && path === "/v1/challenge") {
          const utcDay = new Date(nowMs).toISOString().slice(0, 10);
          const dailySubmissions = await getDailySubmissionCount(env.DB, utcDay);
          const effectiveBits = computeEffectiveDifficultyBits(powBits, dailySubmissions);
          const challenge = await issueChallenge(env.POW_SECRET, effectiveBits, powTtl, nowMs);
          return jsonResponse(env, challenge);
        }

        if (method === "POST" && path === "/v1/tips") {
          const originCheck = validateOriginHeader(request, env);
          if (!originCheck.ok) {
            return jsonResponse(
              env,
              { error: originCheck.error, message: originCheck.message },
              originCheck.status,
            );
          }
          const ctCheck = validateJsonContentType(request);
          if (!ctCheck.ok) {
            return jsonResponse(
              env,
              { error: ctCheck.error, message: ctCheck.message },
              ctCheck.status,
            );
          }
          const parsed = await readBoundedJson(request, maxBytes);
          if (!parsed.ok) {
            return jsonResponse(
              env,
              { error: parsed.error, message: parsed.message },
              parsed.status,
            );
          }
          const outcome = await processTipSubmission(
            parsed.data,
            env,
            request,
            "rest",
            parsed.byteLength,
            runtime,
          );
          return jsonResponse(env, outcome.body, outcome.httpStatus);
        }

        if (method === "GET" && path.startsWith("/v1/tips/")) {
          const id = path.slice("/v1/tips/".length).trim();
          const receipt = await getPublicTipReceipt(env.DB, id);
          if (!receipt) {
            return jsonResponse(env, { error: "not_found", message: "Tip ID not found." }, 404);
          }
          return jsonResponse(env, receipt);
        }

        if (path === "/mcp") {
          if (method === "GET") {
            return jsonResponse(
              env,
              {
                error: "method_not_allowed",
                message:
                  "Stateless Streamable HTTP MCP only (no SSE). Send JSON-RPC 2.0 via POST /mcp.",
              },
              405,
              { Allow: "POST, OPTIONS" },
            );
          }
          if (method !== "POST") {
            return jsonResponse(env, { error: "method_not_allowed" }, 405, {
              Allow: "POST, OPTIONS",
            });
          }
          const originCheck = validateOriginHeader(request, env);
          if (!originCheck.ok) {
            return jsonResponse(
              env,
              { jsonrpc: "2.0", id: null, error: { code: -32600, message: originCheck.message } },
              originCheck.status,
            );
          }
          const ctCheck = validateJsonContentType(request);
          if (!ctCheck.ok) {
            return jsonResponse(
              env,
              { jsonrpc: "2.0", id: null, error: { code: -32600, message: ctCheck.message } },
              ctCheck.status,
            );
          }
          const parsed = await readBoundedJson(request, maxBytes);
          if (!parsed.ok) {
            return jsonResponse(
              env,
              { jsonrpc: "2.0", id: null, error: { code: -32700, message: parsed.message } },
              parsed.status,
            );
          }
          const utcDay = new Date(nowMs).toISOString().slice(0, 10);
          const mcpOutcome = await handleMcpJsonRpc(parsed.data, env, {
            submitTip: (payload) =>
              processTipSubmission(payload, env, request, "mcp", parsed.byteLength, runtime),
            getPowDifficultyBits: async () => {
              const dailySubmissions = await getDailySubmissionCount(env.DB, utcDay);
              return computeEffectiveDifficultyBits(powBits, dailySubmissions);
            },
            powTtlSeconds: powTtl,
            nowMs,
          });
          if (mcpOutcome.body === null) {
            return new Response(null, { status: mcpOutcome.status, headers: baseHeaders(env) });
          }
          return jsonResponse(env, mcpOutcome.body, mcpOutcome.status);
        }

        // Authenticated private triage endpoints
        if (path === "/v1/admin/stats" && method === "GET") {
          if (!(await checkAdminAuth(request, env))) {
            return jsonResponse(env, { error: "unauthorized" }, 401);
          }
          const stats = await getAdminTipStats(env.DB);
          return jsonResponse(env, stats);
        }

        if (path === "/v1/admin/tips" && method === "GET") {
          if (!(await checkAdminAuth(request, env))) {
            return jsonResponse(env, { error: "unauthorized" }, 401);
          }
          const tips = await listAdminTips(env.DB, {
            channel: url.searchParams.get("channel") ?? undefined,
            status: url.searchParams.get("status") ?? undefined,
            sector: url.searchParams.get("sector") ?? undefined,
            jurisdiction: url.searchParams.get("jurisdiction") ?? undefined,
            limit: parseIntEnv(url.searchParams.get("limit") ?? undefined, 25),
          });
          return jsonResponse(env, { count: tips.length, tips });
        }

        if (path.startsWith("/v1/admin/tips/") && method === "GET") {
          if (!(await checkAdminAuth(request, env))) {
            return jsonResponse(env, { error: "unauthorized" }, 401);
          }
          const id = path.slice("/v1/admin/tips/".length).trim();
          const detail = await getAdminTipDetail(env.DB, id);
          if (!detail) {
            return jsonResponse(env, { error: "not_found", message: "Tip ID not found." }, 404);
          }
          return jsonResponse(env, detail);
        }

        if (path.startsWith("/v1/admin/tips/") && method === "PATCH") {
          const originCheck = validateOriginHeader(request, env);
          if (!originCheck.ok) {
            return jsonResponse(
              env,
              { error: originCheck.error, message: originCheck.message },
              originCheck.status,
            );
          }
          if (!(await checkAdminAuth(request, env))) {
            return jsonResponse(env, { error: "unauthorized" }, 401);
          }
          const ctCheck = validateJsonContentType(request);
          if (!ctCheck.ok) {
            return jsonResponse(
              env,
              { error: ctCheck.error, message: ctCheck.message },
              ctCheck.status,
            );
          }
          const id = path.slice("/v1/admin/tips/".length).trim();
          const parsed = await readBoundedJson(request, 2048);
          if (!parsed.ok) {
            return jsonResponse(
              env,
              { error: parsed.error, message: parsed.message },
              parsed.status,
            );
          }
          const nextStatus =
            typeof parsed.data === "object" &&
            parsed.data !== null &&
            typeof (parsed.data as Record<string, unknown>).status === "string"
              ? ((parsed.data as Record<string, unknown>).status as string)
              : "";
          const updated = await updateAdminTipStatus(
            env.DB,
            id,
            nextStatus,
            new Date(nowMs).toISOString(),
          );
          if (!updated) {
            return jsonResponse(
              env,
              { error: "update_failed", message: "Unknown tip ID or invalid status." },
              400,
            );
          }
          return jsonResponse(env, { ok: true, id, status: nextStatus });
        }

        if (path.startsWith("/v1/admin/tips/") && method === "DELETE") {
          const originCheck = validateOriginHeader(request, env);
          if (!originCheck.ok) {
            return jsonResponse(
              env,
              { error: originCheck.error, message: originCheck.message },
              originCheck.status,
            );
          }
          if (!(await checkAdminAuth(request, env))) {
            return jsonResponse(env, { error: "unauthorized" }, 401);
          }
          const id = path.slice("/v1/admin/tips/".length).trim();
          const outcome = await deleteAdminTipOrCorroboration(
            env.DB,
            id,
            new Date(nowMs).toISOString(),
          );
          if (!outcome.deleted) {
            return jsonResponse(env, { error: "not_found", message: "Tip ID not found." }, 404);
          }
          return jsonResponse(env, { ok: true, ...outcome });
        }

        return jsonResponse(
          env,
          {
            error: "not_found",
            message: `Unknown route: ${sanitizeReflectedToken(method, 16)} ${sanitizeReflectedToken(path)}`,
          },
          404,
        );
      } catch {
        return jsonResponse(
          env,
          {
            error: "internal_error",
            message:
              "Temporary intake storage error. Send sanitized summaries directly to security@enhancedheuristics.ca.",
          },
          500,
        );
      }
    },
  };
}

export default createWorkerHandler();
