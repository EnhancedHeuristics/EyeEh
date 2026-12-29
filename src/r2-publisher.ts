/**
 * SHA-256 delta-gated R2 publisher for EyeEh static artifacts.
 * Enforces invariant E5 (zero R2.list(); put() only when content digest or HTTP metadata changes).
 */

import type { ArtifactDigestRow, R2LikeBucket } from "./types.ts";

export interface PublishArtifactItem {
  key: string;
  body: string;
  contentType: string;
  cacheControl: string;
}

export interface PublishResult {
  uploaded: string[];
  skipped: string[];
  updatedDigests: ArtifactDigestRow[];
  r2ClassA: number;
}

const UTF8_ENCODER = new TextEncoder();

async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as BufferSource);
  const view = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < view.length; i += 1) {
    hex += view[i].toString(16).padStart(2, "0");
  }
  return hex;
}

/** Normalizes a published artifact path (e.g. "/v1/status.json") into an R2 object key ("v1/status.json"). */
export function computeR2Key(artifactPath: string): string {
  return artifactPath.replace(/^\/+/, "");
}

export interface PublishArtifactsOptions {
  onPut?: (digest: ArtifactDigestRow) => void;
}

/**
 * Computes SHA-256 hex digest for each artifact and calls bucket.put() ONLY when missing
 * from existingDigests or when digest, Content-Type, or Cache-Control changed.
 */
export async function publishArtifactsDelta(
  bucket: R2LikeBucket,
  existingDigests: ReadonlyMap<string, ArtifactDigestRow>,
  artifacts: readonly PublishArtifactItem[],
  nowMs: number,
  options?: PublishArtifactsOptions,
): Promise<PublishResult> {
  const uploaded: string[] = [];
  const skipped: string[] = [];
  const updatedDigests: ArtifactDigestRow[] = [];
  const publishedAtMs = Math.trunc(nowMs);

  for (const item of artifacts) {
    const key = computeR2Key(item.key);
    if (key.length === 0) {
      continue;
    }

    const encodedBytes = UTF8_ENCODER.encode(item.body);
    const digest = await sha256HexBytes(encodedBytes);
    const prev = existingDigests.get(key);
    if (
      prev !== undefined &&
      prev.content_sha256 === digest &&
      prev.cache_control === item.cacheControl &&
      prev.content_type === item.contentType
    ) {
      skipped.push(key);
      continue;
    }

    await bucket.put(key, item.body, {
      httpMetadata: {
        contentType: item.contentType,
        cacheControl: item.cacheControl,
      },
    });

    const byteLength = encodedBytes.byteLength;
    const digestRow: ArtifactDigestRow = {
      artifact_key: key,
      content_sha256: digest,
      cache_control: item.cacheControl,
      content_type: item.contentType,
      byte_length: byteLength,
      published_at_ms: publishedAtMs,
    };
    uploaded.push(key);
    updatedDigests.push(digestRow);
    options?.onPut?.(digestRow);
  }

  return {
    uploaded,
    skipped,
    updatedDigests,
    r2ClassA: uploaded.length,
  };
}
