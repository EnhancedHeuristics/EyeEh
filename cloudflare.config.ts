import { bindings, defineConfig, triggers } from "cf/config";

// EyeEh poller Worker config (E2: route-less single-cron, zero committed tokens/IDs).
// Zone-level E8 edge hardening is managed via scoped rulesets (preserving ceh_waf_1..5,
// ceh_hdr_1..4, ceh_cfg_1 disable_rum=true, ceh_rw_eyeeh_strip_qs, ceh_cache_eyeeh_data,
// ceh_redir_www_to_root, ceh_rl_1) and verified by scripts/verify_repo.py + scripts/verify_live.py:
//   - ceh_waf_1: data.eyeeh.ca GET/HEAD/OPTIONS + exact 44-path allowlist
//   - ceh_waf_5: Canada-only enforcement + intake.eyeeh.ca path & method allowlist
//     (GET/HEAD on /, /v1, /health, /v1/schema; GET /v1/challenge, /v1/tips/*; POST /v1/tips, /mcp;
//      OPTIONS preflight; authenticated GET/PATCH/DELETE on /v1/admin/tips/* for PIPEDA/Law 25 deletion)
//   - ceh_hdr_2 (data.eyeeh.ca) & ceh_hdr_4 (intake.eyeeh.ca): CORP cross-origin + strict CSP/HSTS/nosniff
export default defineConfig({
  worker: {
    name: "eyeeh-poller",
    compatibilityDate: "2026-12-19",
    entrypoint: "src/index.ts",
    workersDev: false,
    previewUrls: false,
    observability: {
      enabled: true,
      headSamplingRate: 1,
      traces: {
        enabled: true,
        headSamplingRate: 0.05,
      },
    },
    triggers: [triggers.scheduled({ schedule: "*/2 * * * *" })],
    env: {
      EYEEH_DB: bindings.d1({
        name: "eyeeh-db",
        ...(process.env.D1_DATABASE_ID ? { id: process.env.D1_DATABASE_ID } : {}),
      }),
      EYEEH_SNAPSHOTS: bindings.r2({ name: "eyeeh-snapshots" }),
      AI: bindings.ai(),
      PUBLIC_DATA_ORIGIN: bindings.text("https://data.eyeeh.ca"),
      PUBLIC_SITE_ORIGIN: bindings.text("https://eyeeh.ca"),
      SHARD_COUNT: bindings.text("3"),
    },
  },
});
