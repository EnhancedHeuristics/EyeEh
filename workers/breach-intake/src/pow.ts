const encoder = new TextEncoder();

export const MIN_POW_SECRET_LEN = 16;
export const MIN_POW_BITS = 8;
export const MAX_POW_BITS = 28;
export const MAX_ADAPTIVE_POW_BITS = 24;
export const MIN_POW_TTL_SECONDS = 60;
export const MAX_POW_TTL_SECONDS = 3600;
export const EXPIRES_AT_SKEW_SECONDS = 60;

export interface IssuedChallenge {
  challenge_token: string;
  challenge_id: string;
  difficulty_bits: number;
  expires_at: number;
  algorithm: "sha256-leading-zero-bits";
  instructions: string;
}

export interface PowVerificationOptions {
  minDifficultyBits?: number;
  maxTtlSeconds?: number;
}

export interface PowVerificationResult {
  ok: boolean;
  challengeId?: string;
  expiresAt?: number;
  difficultyBits?: number;
  errorCode?: string;
  errorMessage?: string;
}

function assertValidSecret(secret: string): void {
  if (typeof secret !== "string" || secret.trim().length < MIN_POW_SECRET_LEN) {
    throw new Error("POW_SECRET must be a non-empty string of at least 16 non-whitespace characters.");
  }
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(input: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) {
    return null;
  }
  const padded = input + "=".repeat((4 - (input.length % 4)) % 4);
  const b64 = padded.replace(/-/g, "+").replace(/_/g, "/");
  try {
    const binary = atob(b64);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  const subtleWithTse = crypto.subtle as SubtleCrypto & {
    timingSafeEqual?: (x: ArrayBufferView, y: ArrayBufferView) => boolean;
  };
  if (typeof subtleWithTse.timingSafeEqual === "function") {
    return subtleWithTse.timingSafeEqual(a, b);
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/**
 * Constant-time string comparison using fixed-size SHA-256 digests so comparison
 * duration does not leak secret length differences.
 */
export async function constantTimeEqualSecret(a: string, b: string): Promise<boolean> {
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(a)),
    crypto.subtle.digest("SHA-256", encoder.encode(b)),
  ]);
  return constantTimeEqual(new Uint8Array(da), new Uint8Array(db));
}

export function constantTimeEqualString(a: string, b: string): boolean {
  const ba = encoder.encode(a);
  const bb = encoder.encode(b);
  const maxLen = Math.max(ba.length, bb.length);
  let diff = ba.length ^ bb.length;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (i < ba.length ? ba[i] : 0) ^ (i < bb.length ? bb[i] : 0);
  }
  return diff === 0;
}

async function hmacSha256(secret: string, message: string): Promise<Uint8Array> {
  assertValidSecret(secret);
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return new Uint8Array(sig);
}

export function countLeadingZeroBits(bytes: Uint8Array): number {
  let count = 0;
  for (let i = 0; i < bytes.length; i += 1) {
    const byte = bytes[i];
    if (byte === 0) {
      count += 8;
      continue;
    }
    for (let bit = 7; bit >= 0; bit -= 1) {
      if ((byte & (1 << bit)) === 0) {
        count += 1;
      } else {
        return count;
      }
    }
  }
  return count;
}

/**
 * Scales PoW difficulty upward as daily submission volume rises, deterring bulk
 * daily-quota exhaustion while keeping adaptive scaling capped at 24 bits unless
 * operators explicitly configure a higher base difficulty (up to 28 bits).
 */
export function computeEffectiveDifficultyBits(
  baseDifficultyBits: number,
  dailySubmissions: number,
): number {
  const base = Math.max(MIN_POW_BITS, Math.min(MAX_POW_BITS, Math.floor(baseDifficultyBits)));
  const count = Number.isFinite(dailySubmissions) ? Math.max(0, Math.floor(dailySubmissions)) : 0;
  let bump = 0;
  if (count >= 150) {
    bump = 4;
  } else if (count >= 50) {
    bump = 2;
  }
  if (bump === 0) return base;
  const adaptiveCap = Math.max(base, MAX_ADAPTIVE_POW_BITS);
  return Math.min(MAX_POW_BITS, Math.min(adaptiveCap, base + bump));
}

export async function issueChallenge(
  secret: string,
  difficultyBits: number,
  ttlSeconds: number,
  nowMs = Date.now(),
): Promise<IssuedChallenge> {
  assertValidSecret(secret);
  const clampedBits = Math.max(MIN_POW_BITS, Math.min(MAX_POW_BITS, Math.floor(difficultyBits)));
  const clampedTtl = Math.max(
    MIN_POW_TTL_SECONDS,
    Math.min(MAX_POW_TTL_SECONDS, Math.floor(ttlSeconds)),
  );
  const nowSec = Math.floor(nowMs / 1000);
  const expiresAt = nowSec + clampedTtl;

  const randBytes = new Uint8Array(12);
  crypto.getRandomValues(randBytes);
  const challengeId = toBase64Url(randBytes);

  const payload = `v1.${challengeId}.${clampedBits}.${expiresAt}`;
  const sig = await hmacSha256(secret, payload);
  const challengeToken = `${payload}.${toBase64Url(sig)}`;

  return {
    challenge_token: challengeToken,
    challenge_id: challengeId,
    difficulty_bits: clampedBits,
    expires_at: expiresAt,
    algorithm: "sha256-leading-zero-bits",
    instructions: `Find any string 'nonce' (1-128 chars) such that SHA-256("${challengeToken}:" + nonce) has at least ${clampedBits} leading zero bits.`,
  };
}

export async function verifyChallengeSolution(
  secret: string,
  challengeToken: string,
  nonce: string,
  nowMs = Date.now(),
  options?: PowVerificationOptions,
): Promise<PowVerificationResult> {
  if (typeof secret !== "string" || secret.trim().length < MIN_POW_SECRET_LEN) {
    return {
      ok: false,
      errorCode: "server_misconfigured",
      errorMessage: "POW_SECRET is not configured.",
    };
  }

  if (!challengeToken || !nonce || nonce.length > 128) {
    return {
      ok: false,
      errorCode: "invalid_pow_format",
      errorMessage: "Missing or malformed PoW challenge_token or nonce.",
    };
  }

  const parts = challengeToken.split(".");
  if (parts.length !== 5 || parts[0] !== "v1") {
    return {
      ok: false,
      errorCode: "invalid_challenge_token",
      errorMessage: "Challenge token format is invalid.",
    };
  }

  const [, challengeId, bitsStr, expStr, sigB64] = parts;
  if (!/^[A-Za-z0-9_-]{8,32}$/.test(challengeId)) {
    return {
      ok: false,
      errorCode: "invalid_challenge_token",
      errorMessage: "Challenge ID is invalid.",
    };
  }

  if (!/^[1-9]\d{0,1}$/.test(bitsStr)) {
    return {
      ok: false,
      errorCode: "invalid_challenge_token",
      errorMessage: "Challenge difficulty is invalid.",
    };
  }
  if (!/^[1-9]\d{8,11}$/.test(expStr)) {
    return {
      ok: false,
      errorCode: "invalid_challenge_token",
      errorMessage: "Challenge expiration is invalid.",
    };
  }

  const difficultyBits = Number.parseInt(bitsStr, 10);
  const expiresAt = Number.parseInt(expStr, 10);
  if (!Number.isInteger(difficultyBits) || difficultyBits < MIN_POW_BITS || difficultyBits > MAX_POW_BITS) {
    return {
      ok: false,
      errorCode: "invalid_challenge_token",
      errorMessage: "Challenge difficulty is invalid.",
    };
  }
  if (!Number.isInteger(expiresAt) || expiresAt <= 0) {
    return {
      ok: false,
      errorCode: "invalid_challenge_token",
      errorMessage: "Challenge expiration is invalid.",
    };
  }

  if (options?.minDifficultyBits !== undefined) {
    const minBits = Math.max(
      MIN_POW_BITS,
      Math.min(MAX_POW_BITS, Math.floor(options.minDifficultyBits)),
    );
    if (difficultyBits < minBits) {
      return {
        ok: false,
        errorCode: "insufficient_difficulty",
        errorMessage: `Challenge difficulty (${difficultyBits} bits) is below required minimum (${minBits} bits).`,
      };
    }
  }

  const providedSig = fromBase64Url(sigB64);
  if (!providedSig || providedSig.length !== 32 || sigB64.length !== 43) {
    return {
      ok: false,
      errorCode: "invalid_challenge_signature",
      errorMessage: "Challenge signature is malformed.",
    };
  }

  const payload = `v1.${challengeId}.${difficultyBits}.${expiresAt}`;
  if (challengeToken !== `${payload}.${sigB64}`) {
    return {
      ok: false,
      errorCode: "invalid_challenge_token",
      errorMessage: "Challenge token format is non-canonical.",
    };
  }

  const expectedSig = await hmacSha256(secret, payload);
  const expectedSigB64 = toBase64Url(expectedSig);
  // Verify both raw 32-byte HMAC digest AND exact canonical 43-char base64url encoding
  // so non-canonical trailing 2-bit variants are rejected.
  if (
    !constantTimeEqual(providedSig, expectedSig) ||
    !constantTimeEqual(encoder.encode(sigB64), encoder.encode(expectedSigB64))
  ) {
    return {
      ok: false,
      errorCode: "invalid_challenge_signature",
      errorMessage: "Challenge signature verification failed.",
    };
  }

  const nowSec = Math.floor(nowMs / 1000);
  if (nowSec > expiresAt) {
    return {
      ok: false,
      errorCode: "challenge_expired",
      errorMessage: "Challenge token has expired; request a new challenge.",
    };
  }

  const maxTtl = Math.max(
    MIN_POW_TTL_SECONDS,
    Math.min(MAX_POW_TTL_SECONDS, Math.floor(options?.maxTtlSeconds ?? MAX_POW_TTL_SECONDS)),
  );
  if (expiresAt > nowSec + maxTtl + EXPIRES_AT_SKEW_SECONDS) {
    return {
      ok: false,
      errorCode: "invalid_challenge_token",
      errorMessage: "Challenge expiration exceeds maximum allowed TTL.",
    };
  }

  const digestBuf = await crypto.subtle.digest(
    "SHA-256",
    encoder.encode(`${challengeToken}:${nonce}`),
  );
  const zeroBits = countLeadingZeroBits(new Uint8Array(digestBuf));
  if (zeroBits < difficultyBits) {
    return {
      ok: false,
      errorCode: "insufficient_pow",
      errorMessage: `Proof-of-work hash had ${zeroBits} leading zero bits; ${difficultyBits} required.`,
    };
  }

  return {
    ok: true,
    challengeId,
    expiresAt,
    difficultyBits,
  };
}
