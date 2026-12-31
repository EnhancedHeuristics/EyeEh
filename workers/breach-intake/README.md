# EyeEh Public Breach Intake (`intake.eyeeh.ca`)

Standalone Cloudflare Worker + Stateless Streamable HTTP MCP server providing a zero-cost (`\$0/month` on Cloudflare Free tier) public intake queue for potential Canadian breach tips, modeled directly on `TitanHold/agent-intake`.

## Architecture Guarantees

- **Isolated from `eyeeh-poller` & `eyeeh.ca` Pages:** `site/` remains 100% pure static with zero `_worker.js`/`functions/`, and `eyeeh-poller` stays route-less with 1 cron trigger.
- **Zero Cron Triggers & Minimal Metadata Retention:** `eyeeh-breach-intake` consumes `0` cron triggers, `0` Durable Objects, `0` R2 buckets, `0` Workers AI calls, and disables Workers Observability invocation log persistence (`observability.enabled: false`).
- **Private Staging & Anti-Enumeration Receipts (`0003_receipt_privacy.sql`, `0004_receipt_oracle_and_triage_hardening.sql`):** Submissions never auto-publish to `data.eyeeh.ca`. Every accepted submission (including corroborations) receives a unique 128-bit per-submission `receipt_id` (`tip_<32-hex>`, backward compatible with legacy `tip_<16-hex>`), and public receipt lookups (`GET /v1/tips/{id}`) run in a single `UNION ALL` D1 query returning only `id`, `status`, `created_at`, and `status_updated_at` (mutated solely on maintainer triage updates, never on corroborations).
- **Daily D1 Write Circuit Breaker (`0002_quota_ledger.sql`):** Enforces an authoritative daily `intake_quota_ledger` circuit breaker (`submissions <= 250/day`, `d1_writes <= 2,500/day`) protecting shared-account Cloudflare Free-tier limits:
  - Performs read-only nonce-replay (`409 challenge_replayed`) and quota-availability (`503 intake_daily_cap_reached`) prechecks before any D1 write.
  - Executes single-use PoW nonce consumption and daily quota reservation atomically in a single `db.batch(...)`, reconciles actual `meta.rows_written`, and runs headroom-aware expired-nonce cleanup (`<= 3` rows per accepted tip, skipped when remaining daily write budget `< 50`).
- **Deterministic Anti-Spam & Privacy Screening:**
  1. `32 KB` body cap enforced before strict UTF-8 JSON parsing, requiring `Content-Type: application/json` (`415`) and validating present `Origin` headers against `ALLOWED_ORIGIN` (`403`).
  2. Strict schema validation (`sector_slug`, `jurisdiction`, `incident_category`, calendar-bounded `incident_date`, public multi-label FQDN `https://` evidence links without IP literals or credentials, linear `O(n)` HTML/C1/Bidi sanitization).
  3. Hard rejection (`422 pii_or_secret_detected`) of Luhn-valid Canadian SINs, health card identifiers (OHIP, RAMQ, PHN), IIN/BIN-validated Luhn payment cards, PEM/PGP private keys, API/Bearer/cloud tokens, DB credential URIs, and delimited credential dumps — with NFKC, Unicode dash, and invisible-character normalization.
  4. Adaptive HMAC-SHA256 Hashcash Proof-of-Work (`GET /v1/challenge`, `18` leading zero bits base scaling to `+2` at 50+ and `+4` at 150+ daily submissions) with single-use nonce consumption in D1 (`409 challenge_replayed`) and `HEAD` health/schema probe support.
  5. Active-tip deduplication & corroboration keyed by normalized entity + category + 30-day bucket (`staged`/`reviewing`/`verified` only, so `rejected`/`duplicate`/`published` tips never sinkhole new reports), preserving full corroboration details and atomic channel escalation (`private_sensitive`).

## Provisioning & Deployment (One-Time Setup)

1. Create the dedicated D1 database and record its ID (do **not** commit real IDs to `wrangler.jsonc` — keep `<D1_DATABASE_ID>` placeholder):

   ```bash
   npx wrangler d1 create eyeeh-breach-intake
   ```

2. Apply schema migrations (`0001_init.sql` through `0004_receipt_oracle_and_triage_hardening.sql`):

   ```bash
   CI=true npx cf d1 migrations apply "${BREACH_INTAKE_D1_DATABASE_ID}" --dir workers/breach-intake/migrations
   ```

3. Set the required Worker secrets (`POW_SECRET` >= 32 random chars recommended, minimum 16; `ADMIN_TOKEN` >= 32 random chars recommended, minimum 24):

   ```bash
   npx wrangler secret put POW_SECRET --config workers/breach-intake/wrangler.jsonc
   npx wrangler secret put ADMIN_TOKEN --config workers/breach-intake/wrangler.jsonc
   ```

4. Deploy from a staged working directory containing `cloudflare.config.ts` (matching `.github/workflows/deploy.yml`, since `cf deploy` resolves `cloudflare.config.ts` from the current working directory rather than a `--config` flag):

   ```bash
   stage="$(mktemp -d)"
   trap 'rm -rf "$stage"' EXIT
   cp workers/breach-intake/cloudflare.config.ts "$stage/"
   cp -r workers/breach-intake/src "$stage/"
   cp package.json "$stage/"
   ln -s "$PWD/node_modules" "$stage/node_modules"
   (cd "$stage" && BREACH_INTAKE_D1_DATABASE_ID="<your-id>" "$PWD/node_modules/.bin/cf" deploy --no-provision --force)
   ```

## Maintainer Triage CLI

```bash
export EYEEH_INTAKE_ADMIN_TOKEN="..."
python3 scripts/triage_breach_tips.py stats
python3 scripts/triage_breach_tips.py list --status staged --channel private_sensitive
python3 scripts/triage_breach_tips.py show <tip-or-corroboration-receipt-id>
python3 scripts/triage_breach_tips.py update <tip-id> --status reviewing
python3 scripts/triage_breach_tips.py delete <tip-or-corroboration-receipt-id>
```

## Security Contact

- Email: `security@enhancedheuristics.ca`
- Direct Messaging: `+1 (437) 332-1211` (Telegram `TitanHoldCA` / Signal)
