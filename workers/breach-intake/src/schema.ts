import type {
  BreachTipSubmission,
  IncidentCategory,
  ReporterRole,
  TipJurisdiction,
  TipSector,
  TipSeverity,
} from "./types.ts";

export const ALLOWED_SECTORS: ReadonlyArray<TipSector> = [
  "financial-services",
  "healthcare",
  "retail-hospitality",
  "public-sector",
  "logistics-supply-chain",
  "professional-services",
  "telecom-msp",
  "education-research",
  "energy-utilities",
  "saas-digital-commerce",
  "other",
];

export const ALLOWED_JURISDICTIONS: ReadonlyArray<TipJurisdiction> = [
  "CA",
  "BC",
  "AB",
  "SK",
  "MB",
  "ON",
  "QC",
  "NB",
  "NS",
  "PE",
  "NL",
  "YT",
  "NT",
  "NU",
];

export const ALLOWED_CATEGORIES: ReadonlyArray<IncidentCategory> = [
  "confirmed_breach",
  "suspected_exposure",
  "ransomware_claim",
  "regulator_notice",
  "vulnerability_disclosure",
];

export const ALLOWED_SEVERITIES: ReadonlyArray<TipSeverity> = [
  "low",
  "medium",
  "high",
  "critical",
];

export const ALLOWED_ROLES: ReadonlyArray<ReporterRole> = [
  "affected_individual",
  "employee_whistleblower",
  "security_researcher",
  "organization_representative",
  "journalist",
  "public_observer",
];

export const ALLOWED_DATA_TYPES: ReadonlyArray<string> = [
  "names_contacts",
  "email_addresses",
  "credentials_hashes",
  "financial_payment",
  "government_ids",
  "health_records",
  "employee_hr",
  "customer_records",
  "source_code_internal",
  "unknown",
];

export const MIN_INCIDENT_DATE = "1990-01-01";

// Strips C0 controls (except \t, \n, \r), DEL, C1 controls (U+0080-U+009F), and Unicode Bidi overrides/isolates.
const UNSAFE_CONTROLS_RE =
  /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const DOMAIN_RE = /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const BLOCKED_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".arpa",
  ".corp",
  ".lan",
  ".localdomain",
];

function isAsciiLetter(ch: string | undefined): boolean {
  if (!ch) return false;
  const code = ch.charCodeAt(0);
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

/**
 * Linear O(n) single-pass HTML tag stripper that handles arbitrarily long tags without
 * quadratic backtracking while preserving plain mathematical inequalities ("< 500 and > 100").
 */
function stripHtmlTagsOnePass(input: string): string {
  let out = "";
  let i = 0;
  const n = input.length;
  while (i < n) {
    const lt = input.indexOf("<", i);
    if (lt === -1) {
      out += input.slice(i);
      break;
    }
    out += input.slice(i, lt);
    const next = input[lt + 1];
    const isTagStart =
      isAsciiLetter(next) ||
      next === "!" ||
      (next === "/" && isAsciiLetter(input[lt + 2]));
    if (!isTagStart) {
      out += "<";
      i = lt + 1;
      continue;
    }
    const gt = input.indexOf(">", lt + 1);
    if (gt === -1) {
      out += input.slice(lt);
      break;
    }
    i = gt + 1;
  }
  return out;
}

export function sanitizeText(value: string): string {
  let cur = value.replace(UNSAFE_CONTROLS_RE, "");
  // Up to 4 linear passes defeat nested tag reassembly ("<<a >script>..."); if nested
  // smuggling still mutates after pass 4, strip remaining angle brackets in O(n).
  for (let pass = 0; pass < 4; pass += 1) {
    const next = stripHtmlTagsOnePass(cur);
    if (next === cur) return cur;
    cur = next;
  }
  const verify = stripHtmlTagsOnePass(cur);
  if (verify !== cur) {
    return verify.replace(/[<>]/g, "");
  }
  return cur;
}

export function sanitizeReflectedToken(value: unknown, maxLen = 64): string {
  return String(value ?? "")
    .replace(/[^\x20-\x7e]/g, "")
    .trim()
    .slice(0, maxLen);
}

export function isBlockedHost(hostname: string): boolean {
  const h = hostname.toLowerCase();
  if (!h || h === "localhost" || h.endsWith(".")) {
    return true;
  }
  if (BLOCKED_SUFFIXES.some((suffix) => h.endsWith(suffix))) {
    return true;
  }
  if (h.includes(":") || h.includes("[")) return true;
  if (/^\d+$/.test(h) || /^0x[0-9a-f]+$/i.test(h)) return true;
  if (/^\d+(?:\.\d+){1,3}$/.test(h)) return true;
  if (!DOMAIN_RE.test(h)) return true;
  return false;
}

export function validateEvidenceUrl(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 512 || /[\u0000-\u001f\u007f\\]/.test(trimmed)) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:") return null;
  if (parsed.username || parsed.password) return null;
  if (parsed.port && parsed.port !== "443") return null;
  if (isBlockedHost(parsed.hostname)) return null;
  return parsed.toString();
}

export const TIP_SCHEMA_V1 = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  title: "EyeEh Public Breach Tip v1",
  type: "object",
  additionalProperties: false,
  required: [
    "entity_name",
    "sector_slug",
    "jurisdiction",
    "incident_category",
    "severity",
    "summary",
    "reporter_role",
    "pow",
  ],
  properties: {
    entity_name: { type: "string", minLength: 2, maxLength: 160 },
    entity_domain: { type: ["string", "null"], maxLength: 253 },
    sector_slug: { type: "string", enum: [...ALLOWED_SECTORS] },
    jurisdiction: { type: "string", enum: [...ALLOWED_JURISDICTIONS] },
    incident_category: { type: "string", enum: [...ALLOWED_CATEGORIES] },
    severity: { type: "string", enum: [...ALLOWED_SEVERITIES] },
    incident_date: { type: ["string", "null"], pattern: "^\\d{4}-\\d{2}-\\d{2}$" },
    summary: { type: "string", minLength: 20, maxLength: 2000 },
    affected_data_types: {
      type: "array",
      maxItems: 10,
      items: { type: "string", enum: [...ALLOWED_DATA_TYPES] },
    },
    evidence_urls: {
      type: "array",
      maxItems: 5,
      items: { type: "string", format: "uri", maxLength: 512 },
    },
    reporter_role: { type: "string", enum: [...ALLOWED_ROLES] },
    reporter_contact: { type: ["string", "null"], maxLength: 160 },
    pow: {
      type: "object",
      additionalProperties: false,
      required: ["challenge_token", "nonce"],
      properties: {
        challenge_token: { type: "string", minLength: 16, maxLength: 256 },
        nonce: { type: "string", minLength: 1, maxLength: 128 },
      },
    },
  },
} as const;

export function validateTipSubmission(
  raw: unknown,
  nowMs = Date.now(),
): { ok: true; value: BreachTipSubmission } | { ok: false; errors: string[] } {
  const errors: string[] = [];
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ["Payload must be a JSON object."] };
  }
  const obj = raw as Record<string, unknown>;

  const allowedKeys = new Set([
    "entity_name",
    "entity_domain",
    "sector_slug",
    "jurisdiction",
    "incident_category",
    "severity",
    "incident_date",
    "summary",
    "affected_data_types",
    "evidence_urls",
    "reporter_role",
    "reporter_contact",
    "pow",
  ]);
  for (const k of Object.keys(obj)) {
    if (!allowedKeys.has(k)) {
      errors.push(`Unexpected property: ${sanitizeReflectedToken(k)}`);
    }
  }

  const entityName =
    typeof obj.entity_name === "string" ? sanitizeText(obj.entity_name).trim() : "";
  if (entityName.length < 2 || entityName.length > 160) {
    errors.push("entity_name must be 2–160 characters.");
  }

  let entityDomain: string | null = null;
  if (obj.entity_domain !== undefined && obj.entity_domain !== null && obj.entity_domain !== "") {
    if (typeof obj.entity_domain !== "string") {
      errors.push("entity_domain must be a string or null.");
    } else {
      const norm = obj.entity_domain.trim().toLowerCase();
      if (!DOMAIN_RE.test(norm) || isBlockedHost(norm)) {
        errors.push("entity_domain must be a valid public domain name (no URL or IP literal).");
      } else {
        entityDomain = norm;
      }
    }
  }

  const sectorSlug = String(obj.sector_slug ?? "") as TipSector;
  if (!ALLOWED_SECTORS.includes(sectorSlug)) {
    errors.push("sector_slug must be a valid EyeEh sector slug or 'other'.");
  }

  const jurisdiction = String(obj.jurisdiction ?? "").toUpperCase() as TipJurisdiction;
  if (!ALLOWED_JURISDICTIONS.includes(jurisdiction)) {
    errors.push("jurisdiction must be 'CA' or a valid 2-letter province/territory code.");
  }

  const category = String(obj.incident_category ?? "") as IncidentCategory;
  if (!ALLOWED_CATEGORIES.includes(category)) {
    errors.push("incident_category is invalid.");
  }

  const severity = String(obj.severity ?? "") as TipSeverity;
  if (!ALLOWED_SEVERITIES.includes(severity)) {
    errors.push("severity must be low, medium, high, or critical.");
  }

  let incidentDate: string | null = null;
  if (obj.incident_date !== undefined && obj.incident_date !== null && obj.incident_date !== "") {
    if (typeof obj.incident_date !== "string" || !DATE_RE.test(obj.incident_date.trim())) {
      errors.push("incident_date must use YYYY-MM-DD format.");
    } else {
      const trimmedDate = obj.incident_date.trim();
      const parsedMs = Date.parse(`${trimmedDate}T00:00:00Z`);
      const maxDateStr = new Date(nowMs + 86_400_000).toISOString().slice(0, 10);
      if (
        !Number.isFinite(parsedMs) ||
        new Date(parsedMs).toISOString().slice(0, 10) !== trimmedDate
      ) {
        errors.push("incident_date is not a valid calendar date.");
      } else if (trimmedDate < MIN_INCIDENT_DATE || trimmedDate > maxDateStr) {
        errors.push(`incident_date must be between ${MIN_INCIDENT_DATE} and ${maxDateStr}.`);
      } else {
        incidentDate = trimmedDate;
      }
    }
  }

  const summary = typeof obj.summary === "string" ? sanitizeText(obj.summary).trim() : "";
  if (summary.length < 20 || summary.length > 2000) {
    errors.push("summary must be 20–2000 characters.");
  }

  const dataTypes: string[] = [];
  if (obj.affected_data_types !== undefined) {
    if (!Array.isArray(obj.affected_data_types) || obj.affected_data_types.length > 10) {
      errors.push("affected_data_types must be an array of at most 10 items.");
    } else {
      for (const item of obj.affected_data_types) {
        if (typeof item !== "string" || !ALLOWED_DATA_TYPES.includes(item)) {
          errors.push(`Invalid affected_data_types item: ${sanitizeReflectedToken(item)}`);
        } else if (!dataTypes.includes(item)) {
          dataTypes.push(item);
        }
      }
    }
  }

  const evidenceUrls: string[] = [];
  if (obj.evidence_urls !== undefined) {
    if (!Array.isArray(obj.evidence_urls) || obj.evidence_urls.length > 5) {
      errors.push("evidence_urls must be an array of at most 5 HTTPS URLs.");
    } else {
      for (const rawUrl of obj.evidence_urls) {
        const checked = validateEvidenceUrl(rawUrl);
        if (!checked) {
          errors.push("Each evidence_urls item must be a valid public HTTPS port-443 URL.");
        } else if (!evidenceUrls.includes(checked)) {
          evidenceUrls.push(checked);
        }
      }
    }
  }

  const reporterRole = String(obj.reporter_role ?? "") as ReporterRole;
  if (!ALLOWED_ROLES.includes(reporterRole)) {
    errors.push("reporter_role is invalid.");
  }

  let reporterContact: string | null = null;
  if (
    obj.reporter_contact !== undefined &&
    obj.reporter_contact !== null &&
    obj.reporter_contact !== ""
  ) {
    if (typeof obj.reporter_contact !== "string") {
      errors.push("reporter_contact must be a string or null.");
    } else {
      const cleaned = sanitizeText(obj.reporter_contact).trim();
      if (cleaned.length > 160) {
        errors.push("reporter_contact must be at most 160 characters.");
      } else if (cleaned.length > 0) {
        reporterContact = cleaned;
      }
    }
  }

  const powRaw = obj.pow;
  let challengeToken = "";
  let nonce = "";
  if (typeof powRaw !== "object" || powRaw === null || Array.isArray(powRaw)) {
    errors.push("pow object with challenge_token and nonce is required.");
  } else {
    const p = powRaw as Record<string, unknown>;
    const allowedPowKeys = new Set(["challenge_token", "nonce"]);
    for (const pk of Object.keys(p)) {
      if (!allowedPowKeys.has(pk)) {
        errors.push(`Unexpected pow property: ${sanitizeReflectedToken(pk)}`);
      }
    }
    challengeToken = typeof p.challenge_token === "string" ? p.challenge_token.trim() : "";
    // Preserve raw nonce bytes without trimming so valid whitespace nonces are not mutated.
    nonce = typeof p.nonce === "string" ? p.nonce : "";
    if (!challengeToken || challengeToken.length < 16 || challengeToken.length > 256) {
      errors.push("pow.challenge_token is missing or invalid length.");
    }
    if (!nonce || nonce.length > 128) {
      errors.push("pow.nonce must be 1–128 characters.");
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      entity_name: entityName,
      entity_domain: entityDomain,
      sector_slug: sectorSlug,
      jurisdiction,
      incident_category: category,
      severity,
      incident_date: incidentDate,
      summary,
      affected_data_types: dataTypes,
      evidence_urls: evidenceUrls,
      reporter_role: reporterRole,
      reporter_contact: reporterContact,
      pow: { challenge_token: challengeToken, nonce },
    },
  };
}
