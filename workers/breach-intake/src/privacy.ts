import type { BreachTipSubmission, TipChannel } from "./types.ts";

export interface PiiScreenResult {
  ok: boolean;
  reasons: string[];
}

export interface SensitivityRoutingResult {
  channel: TipChannel;
  reasons: string[];
}

export function passesLuhn(digits: string): boolean {
  if (!/^\d+$/.test(digits)) return false;
  let sum = 0;
  let alternate = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = Number(digits[i]);
    if (alternate) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alternate = !alternate;
  }
  return sum > 0 && sum % 10 === 0;
}

/**
 * Validates standard payment-card IIN/BIN prefix and digit length to avoid false
 * positives on Wayback Machine timestamps, Snowflake IDs, and Unix ms epochs.
 */
export function hasPaymentCardBinAndLength(digits: string): boolean {
  if (/^4\d{12}(?:\d{3})?(?:\d{3})?$/.test(digits)) return true; // Visa (13, 16, 19)
  if (/^(?:5[1-5]\d{14}|2(?:22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12})$/.test(digits)) {
    return true; // Mastercard (16)
  }
  if (/^3[47]\d{13}$/.test(digits)) return true; // Amex (15)
  if (/^(?:6011\d{12}|65\d{14}|64[4-9]\d{13})$/.test(digits)) return true; // Discover (16)
  if (/^3(?:0[0-5]|[68]\d)\d{11}$/.test(digits)) return true; // Diners Club (14)
  if (/^35(?:2[89]|[3-8]\d)\d{12}$/.test(digits)) return true; // JCB (16)
  if (/^62\d{14,17}$/.test(digits)) return true; // UnionPay (16-19)
  return false;
}

export function normalizeForPrivacyScan(text: string): string {
  return text
    .normalize("NFKC")
    .replace(/[\p{Pd}\u2212]/gu, "-")
    .replace(/\p{Zs}/gu, " ")
    .replace(/[\p{Cf}\u034F\uFE00-\uFE0F]+/gu, "");
}

// CRA Business Numbers: 9 digits + optional space + 2-letter program account + 4 digits
const CRA_BN_RE = /\b\d{9}\s?(?:RC|RP|RT|RM|RZ|RR|RD|RE|RN|RG|SL|LT|ZA)\d{4}\b/gi;
const IPV4_LITERAL_RE =
  /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
const URL_TOKEN_RE = /https?:\/\/[^\s?#]{1,512}/gi;
const SIN_CANDIDATE_RE = /\b(\d{3})[\s.\-\/]?(\d{3})[\s.\-\/]?(\d{3})\b/g;

// Health cards: case-insensitive when explicitly labeled (bounded whitespace to guarantee O(n));
// strict uppercase & structured when unlabeled so Canadian Signal phone contacts and year phrases pass.
const OHIP_LABELED_RE =
  /\b(?:ohip|health[ \t]{0,4}card)(?:[ \t]{0,4}(?:#|no\.?|number))?[ \t]{0,4}[:=]?[ \t]{0,4}\d{4}[-\s]?\d{3}[-\s]?\d{3}(?:[-\s]?[A-Z]{2})?\b/i;
const OHIP_UNLABELED_RE = /\b\d{4}[-\s]\d{3}[-\s]\d{3}[-\s]?[A-Z]{2}\b|\b\d{10}-[A-Z]{2}\b/;
const RAMQ_LABELED_RE =
  /\b(?:ramq|nam|assurance[ \t]{1,4}maladie)(?:[ \t]{0,4}(?:#|no\.?|number|num[eé]ro))?[ \t]{0,4}[:=]?[ \t]{0,4}[A-Z]{4}[-\s]?\d{4}[-\s]?\d{4}\b/i;
const RAMQ_UNLABELED_RE =
  /\b[A-Z]{4}[-\s]\d{2}(?:0[1-9]|1[0-2]|5[1-9]|6[0-2])[-\s](?:0[1-9]|[12]\d|3[01])\d{2}\b/;
const PHN_RE =
  /\b(?:phn|care[ \t]{0,4}card|personal[ \t]{1,4}health[ \t]{1,4}(?:number|id))(?:[ \t]{0,4}(?:#|no\.?|number))?[ \t]{0,4}[:=]?[ \t]{0,4}\d{3,4}[-\s]?\d{3}[-\s]?\d{3,4}\b/i;

const CARD_CANDIDATE_RE = /\b\d(?:[\s.\-\/]?\d){12,18}\b/g;
const PEM_KEY_RE = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/i;
const SECRET_TOKEN_RE =
  /\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[baprs]-[A-Za-z0-9-]{20,}|eyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}|cf(?:at|ut)?_[A-Za-z0-9_-]{30,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{35}|sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{30,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{30,})\b/;
const BEARER_HEADER_RE = /\bAuthorization[ \t]{0,4}:[ \t]{0,8}Bearer[ \t]{1,8}[A-Za-z0-9._~+/=-]{20,}\b/i;
const DB_URI_CRED_RE =
  /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql):\/\/[^/\s:@]{1,64}:[^/\s@]{4,128}@[^\s/]{2,}/i;

const CRED_COLON_LINE_RE =
  /^[ \t]{0,16}[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,10}[A-Za-z]{2,63}[ \t]{0,8}[:\t|][ \t]{0,8}[^\s]{6,256}(?:[ \t]{1,4}\([^)\r\n]{1,32}\))?[ \t]{0,16}$/gm;
const CRED_CSV_LINE_RE =
  /^[ \t]{0,16}[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,10}[A-Za-z]{2,63}[,;][^\s,;]{6,256}(?:[,;][^\r\n]{0,64})?[ \t]{0,16}$/gm;

/**
 * Deterministic hard-block against accidental PII, PHI, payment cards, or secret dumps.
 * Never returns or logs matched values — only abstract reason codes.
 */
export function detectProhibitedPiiOrSecrets(submission: BreachTipSubmission): PiiScreenResult {
  const reasons = new Set<string>();
  const textFields = [
    submission.entity_name,
    submission.entity_domain ?? "",
    submission.summary,
    submission.reporter_contact ?? "",
    ...submission.evidence_urls,
  ];
  const corpus = normalizeForPrivacyScan(textFields.join("\n"));

  if (PEM_KEY_RE.test(corpus)) reasons.add("pem_private_key");
  if (
    SECRET_TOKEN_RE.test(corpus) ||
    BEARER_HEADER_RE.test(corpus) ||
    DB_URI_CRED_RE.test(corpus)
  ) {
    reasons.add("secret_or_api_token");
  }
  if (
    OHIP_LABELED_RE.test(corpus) ||
    OHIP_UNLABELED_RE.test(corpus) ||
    RAMQ_LABELED_RE.test(corpus) ||
    RAMQ_UNLABELED_RE.test(corpus) ||
    PHN_RE.test(corpus)
  ) {
    reasons.add("health_card_identifier");
  }

  const colonCreds = corpus.match(CRED_COLON_LINE_RE) ?? [];
  const csvCreds = corpus.match(CRED_CSV_LINE_RE) ?? [];
  if (colonCreds.length + csvCreds.length >= 2) {
    reasons.add("bulk_credential_dump");
  }

  // Exclude CRA Business Numbers, valid IPv4 literals, and bare 9-digit URL path slugs from SIN Luhn scan.
  const sinCorpus = corpus
    .replace(CRA_BN_RE, " ")
    .replace(IPV4_LITERAL_RE, " ")
    .replace(URL_TOKEN_RE, (u) => u.replace(/\/\d{9}(?=\/|$)/g, "/"));
  SIN_CANDIDATE_RE.lastIndex = 0;
  let sinMatch: RegExpExecArray | null;
  while ((sinMatch = SIN_CANDIDATE_RE.exec(sinCorpus)) !== null) {
    const digits = `${sinMatch[1]}${sinMatch[2]}${sinMatch[3]}`;
    if (digits[0] !== "0" && digits[0] !== "8" && passesLuhn(digits)) {
      reasons.add("canadian_sin_pattern");
      break;
    }
  }

  CARD_CANDIDATE_RE.lastIndex = 0;
  let cardMatch: RegExpExecArray | null;
  while ((cardMatch = CARD_CANDIDATE_RE.exec(corpus)) !== null) {
    const digits = cardMatch[0].replace(/[\s.\-\/]/g, "");
    if (
      digits.length >= 13 &&
      digits.length <= 19 &&
      hasPaymentCardBinAndLength(digits) &&
      passesLuhn(digits)
    ) {
      reasons.add("payment_card_number");
      break;
    }
  }

  return { ok: reasons.size === 0, reasons: [...reasons] };
}

const SENSITIVE_KEYWORDS: ReadonlyArray<{ id: string; regex: RegExp }> = [
  { id: "zero_day", regex: /\b(zero[- ]day|0[- ]day|unpatched|actively\s+exploited)\b/i },
  { id: "active_ransomware", regex: /\b(ongoing\s+ransomware|ransomware\s+in\s+progress|active\s+extortion)\b/i },
  { id: "live_exposure", regex: /\b(open\s+bucket|unauthenticated\s+(database|api|admin)|exposed\s+credentials|publicly\s+accessible\s+patient)\b/i },
  { id: "cve_rce", regex: /\b(cve-\d{4}-\d{4,}|rce|remote\s+code\s+execution|sql\s+injection|auth(entication)?\s+bypass)\b/i },
];

/**
 * Classifies quarantined tips into private_sensitive vs private_triage.
 * Neither channel ever auto-publishes to data.eyeeh.ca.
 */
export function classifyTipChannel(submission: BreachTipSubmission): SensitivityRoutingResult {
  const reasons: string[] = [];

  if (submission.incident_category === "vulnerability_disclosure") {
    reasons.push("category:vulnerability_disclosure");
  }
  if (submission.reporter_role === "employee_whistleblower") {
    reasons.push("role:employee_whistleblower");
  }
  if (
    submission.severity === "critical" &&
    (submission.sector_slug === "healthcare" ||
      submission.sector_slug === "energy-utilities" ||
      submission.sector_slug === "financial-services")
  ) {
    reasons.push(`critical_sector:${submission.sector_slug}`);
  }

  for (const rule of SENSITIVE_KEYWORDS) {
    if (rule.regex.test(submission.summary)) {
      reasons.push(`keyword:${rule.id}`);
    }
  }

  return {
    channel: reasons.length > 0 ? "private_sensitive" : "private_triage",
    reasons,
  };
}
