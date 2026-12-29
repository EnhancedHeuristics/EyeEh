import { issueChallenge } from "./pow.ts";
import { sanitizeReflectedToken, TIP_SCHEMA_V1 } from "./schema.ts";
import { getPublicTipReceipt } from "./storage.ts";
import type { Env } from "./types.ts";

const MCP_TOOLS = [
  {
    name: "get_intake_schema",
    description: "Return the EyeEh Public Breach Tip v1 JSON Schema and allowed enums.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "get_pow_challenge",
    description: "Issue an HMAC-SHA256 Hashcash Proof-of-Work challenge for submit_breach_tip.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
  {
    name: "submit_breach_tip",
    description:
      "Submit a sanitized, PII-free Canadian breach tip into EyeEh's private triage queue.",
    inputSchema: TIP_SCHEMA_V1,
  },
  {
    name: "get_tip_status",
    description: "Check non-sensitive receipt status for a tip ID.",
    inputSchema: {
      type: "object",
      required: ["id"],
      additionalProperties: false,
      properties: { id: { type: "string", pattern: "^tip_[0-9a-f]{16}(?:[0-9a-f]{16})?$" } },
    },
  },
] as const;

function validateToolArgsObject(
  args: unknown,
  allowedKeys: ReadonlySet<string>,
): { ok: true; obj: Record<string, unknown> } | { ok: false; message: string } {
  if (args === undefined) {
    return { ok: true, obj: {} };
  }
  if (typeof args !== "object" || args === null || Array.isArray(args)) {
    return { ok: false, message: "Tool arguments must be a JSON object." };
  }
  const obj = args as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (!allowedKeys.has(key)) {
      return {
        ok: false,
        message: `Unexpected tool argument: ${sanitizeReflectedToken(key)}`,
      };
    }
  }
  return { ok: true, obj };
}

export async function handleMcpJsonRpc(
  rawBody: unknown,
  env: Env,
  ctx: {
    submitTip: (payload: unknown) => Promise<{ httpStatus: number; body: Record<string, unknown> }>;
    getPowDifficultyBits: () => Promise<number>;
    powTtlSeconds: number;
    nowMs: number;
  },
): Promise<{ status: number; body: Record<string, unknown> | null }> {
  if (typeof rawBody !== "object" || rawBody === null || Array.isArray(rawBody)) {
    return {
      status: 400,
      body: { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC request." } },
    };
  }
  const req = rawBody as Record<string, unknown>;
  const hasId = Object.prototype.hasOwnProperty.call(req, "id");
  const rawId = req.id;
  if (
    hasId &&
    rawId !== null &&
    typeof rawId !== "string" &&
    !(typeof rawId === "number" && Number.isFinite(rawId))
  ) {
    return {
      status: 400,
      body: {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Invalid JSON-RPC id: expected string, number, or null." },
      },
    };
  }
  const id: string | number | null = hasId ? (rawId as string | number | null) : null;

  if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    return {
      status: 400,
      body: { jsonrpc: "2.0", id, error: { code: -32600, message: "Expected jsonrpc 2.0 and method." } },
    };
  }

  // Notifications carry no id and expect 202 with empty body.
  if (req.method === "notifications/initialized" || req.method.startsWith("notifications/")) {
    if (hasId) {
      return {
        status: 400,
        body: {
          jsonrpc: "2.0",
          id,
          error: { code: -32600, message: "JSON-RPC notifications must not include an id." },
        },
      };
    }
    return { status: 202, body: null };
  }

  // Per JSON-RPC 2.0, any request without an "id" member is a notification and gets no response body.
  if (!hasId) {
    return { status: 202, body: null };
  }

  if (req.method === "ping") {
    return { status: 200, body: { jsonrpc: "2.0", id, result: {} } };
  }

  if (req.method === "initialize") {
    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2025-03-26",
          capabilities: { tools: {} },
          serverInfo: { name: "eyeeh-breach-intake", version: "1.0.0" },
        },
      },
    };
  }

  if (req.method === "tools/list") {
    return {
      status: 200,
      body: { jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } },
    };
  }

  if (req.method === "tools/call") {
    const params: Record<string, unknown> =
      typeof req.params === "object" && req.params !== null && !Array.isArray(req.params)
        ? (req.params as Record<string, unknown>)
        : {};
    const name = typeof params.name === "string" ? params.name : "";
    const args = params.arguments;

    if (name === "get_intake_schema") {
      const check = validateToolArgsObject(args, new Set());
      if (!check.ok) {
        return {
          status: 200,
          body: { jsonrpc: "2.0", id, error: { code: -32602, message: check.message } },
        };
      }
      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(TIP_SCHEMA_V1, null, 2) }] },
        },
      };
    }

    if (name === "get_pow_challenge") {
      const check = validateToolArgsObject(args, new Set());
      if (!check.ok) {
        return {
          status: 200,
          body: { jsonrpc: "2.0", id, error: { code: -32602, message: check.message } },
        };
      }
      const effectiveBits = await ctx.getPowDifficultyBits();
      const challenge = await issueChallenge(
        env.POW_SECRET,
        effectiveBits,
        ctx.powTtlSeconds,
        ctx.nowMs,
      );
      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(challenge, null, 2) }] },
        },
      };
    }

    if (name === "submit_breach_tip") {
      const outcome = await ctx.submitTip(args);
      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: {
            isError: outcome.httpStatus >= 400,
            content: [{ type: "text", text: JSON.stringify(outcome.body, null, 2) }],
          },
        },
      };
    }

    if (name === "get_tip_status") {
      const check = validateToolArgsObject(args, new Set(["id"]));
      if (!check.ok) {
        return {
          status: 200,
          body: { jsonrpc: "2.0", id, error: { code: -32602, message: check.message } },
        };
      }
      const tipId = typeof check.obj.id === "string" ? check.obj.id.trim() : "";
      if (!tipId) {
        return {
          status: 200,
          body: {
            jsonrpc: "2.0",
            id,
            error: { code: -32602, message: "Missing required argument: id" },
          },
        };
      }
      const receipt = await getPublicTipReceipt(env.DB, tipId);
      if (!receipt) {
        return {
          status: 200,
          body: {
            jsonrpc: "2.0",
            id,
            result: {
              isError: true,
              content: [{ type: "text", text: JSON.stringify({ error: "not_found" }) }],
            },
          },
        };
      }
      return {
        status: 200,
        body: {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(receipt, null, 2) }] },
        },
      };
    }

    return {
      status: 200,
      body: {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `Unknown MCP tool: ${sanitizeReflectedToken(name)}` },
      },
    };
  }

  return {
    status: 200,
    body: {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${sanitizeReflectedToken(req.method)}` },
    },
  };
}
