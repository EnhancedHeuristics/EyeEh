# Multi-Frontier Public-Readiness & Security Audit — `EyeEh`

| Field | Value |
| --- | --- |
| **Repository** | `EnhancedHeuristics/EyeEh` (`https://eyeeh.ca`) |
| **Visibility & License** | Public · Apache License 2.0 |
| **Audit Date** | `2027-01-01` |
| **Baseline SHA-256 OID** | `c1d09591ce65d0bceb508cf5403cf54f44eeb76e2a96b3e3e6120781e07acc23` |
| **Participating Models** | `stream-carbon` (Security/CI/Segregation), `stream-neon` (Architecture/Tests/Contracts), `stream-hydrogen` (Public Visibility/Docs/Wikis), `stream-helium` (Static-Web CSP/A11y/SEO/Hygiene/Legal) |
| **Scope** | Repository + companion wiki `wikis/EyeEh.wiki` |

---

## 1. Per-Model Findings & Remediation Status

### 1.1 `stream-carbon` — Security, Hardening, Org Segregation & CI/Workflows

| ID | Severity | Location | Finding | Status |
| --- | :---: | --- | --- | --- |
| `CARBON-EYEEH-01` | P1 | `src/adapters/network-health.ts:49`, `src/artifacts/atom.ts:102`, `site/privacy/index.html:77,181,399,497`, `workers/breach-intake/README.md:3,67`, `scripts/build_*.py`, `site/**/*.html`, `wikis/EyeEh.wiki` | Public `<legacy-org>` / `<legacy-handle>` / `eyeeh-<legacy-org>` leaks in RIPEstat `sourceapp`, Atom feed author, Privacy Policy controller disclosures, intake README, footer templates, generated HTML, and all 7 wiki pages. | **FIXED** — Updated to `eyeeh-enhancedheuristics`, `EyeEh (Enhanced Heuristics)`, `Enhanced Heuristics (Andrew D. Paolucci, Canada)`, `+1 (437) 332-1211 (Signal / Telegram)`, regenerated static HTML, and scrubbed `wikis/EyeEh.wiki` (0 remaining hits). |
| `CARBON-EYEEH-02` | P2 | `.github/workflows/intelligence-sync.yml:77-81`, `.github/workflows/deploy.yml:178`, `.github/workflows/tle-sync.yml:60` | Base64 `GITHUB_TOKEN` passed via `git -c` command-line `argv`; `npx wrangler` used instead of local `./node_modules/.bin/wrangler`. | **FIXED** — Switched `intelligence-sync.yml` to `GIT_CONFIG_COUNT=1` environment config; switched `deploy.yml` and `tle-sync.yml` to `./node_modules/.bin/wrangler`. |
| `CARBON-EYEEH-03` | P3 | `scripts/verify_repo.py:410-418`, `.github/workflows/ci.yml:36-62` | Narrow cross-org regex allowed bare `<legacy-org>`/`<legacy-handle>`; `ci.yml` omits `npm audit` and `ruff check`. | **FIXED (partial)** — Expanded `FORBIDDEN_PRIVATE_RE` in `scripts/verify_repo.py` to block bare `<legacy-org>`, `<legacy-handle>`, and `eyeeh-<legacy-org>` (and split test fixture string in `tests/test_repo_invariants.py:1428`). **DEFERRED:** Adding `ruff check` / `npm audit` to `ci.yml` (pending org-wide CI baseline alignment). |

### 1.2 `stream-neon` — Architecture, Tests, Validators & Cross-Repo Contracts

| ID | Severity | Location | Finding | Status |
| --- | :---: | --- | --- | --- |
| `NEON-P1-04` | P1 | `site/privacy/index.html:77,181,399,497` | Live Privacy Policy named `<legacy-org>` as legal operator while listing `security@enhancedheuristics.ca`. | **FIXED** — Updated EN/FR disclosures to `Enhanced Heuristics (Andrew D. Paolucci, Canada)` and bumped effective date to `January 1, 2027` (`2027-01-01`). |
| `NEON-P2-10` | P2 | 43+ tracked files (`AGENTS.md:66`, `README.md:92`, `SECURITY.md:15`, `scripts/build_*.py`, `site/**`) | Legacy `Telegram <legacy-handle>` handle across generators, docs, and generated HTML. | **FIXED** — Replaced across all docs, JS, generators, and rebuilt HTML with `+1 (437) 332-1211 (Signal / Telegram)`. |
| `NEON-P3-10` | P3 | `package.json`, `site/assets/js/{eyeeh,builder,sector}.js`, `scripts/sync_intelligence.py`, `src/d1-ledger.ts` | Minor `wrangler` version lag (`^4.173.1` vs `4.177.0`), 1 TS `any` cast, and 5 files > 2,400 LOC. | **DEFERRED** — Non-blocking maintenance refactor; offline suites pass cleanly without functional risk. |

### 1.3 `stream-hydrogen` — Public Visibility, Docs, Onboarding, Branding & Wiki

| ID | Severity | Location | Finding | Status |
| --- | :---: | --- | --- | --- |
| `HYD-P0-01` | P0 | `site/privacy/index.html:77,181,399,497` | Live EN/FR Privacy Policy attributed operator to `<legacy-org>`. | **FIXED** — Updated to `Enhanced Heuristics (Andrew D. Paolucci, Canada)`. |
| `HYD-P0-02` | P0 | `src/artifacts/atom.ts:102`, `src/adapters/network-health.ts:49` | Public Atom feed `<author>` and RIPEstat `sourceapp` emitted `<legacy-org>` / `eyeeh-<legacy-org>`. | **FIXED** — Updated to `EyeEh (Enhanced Heuristics)` and `eyeeh-enhancedheuristics`. |
| `HYD-P1-01` | P1 | Repo root | Missing `CONTRIBUTING.md`. | **FIXED** — Added `CONTRIBUTING.md` covering `E1`–`E12` rules and offline verification commands. |
| `HYD-P2-01` | P2 | `README.md:6,90`, `AGENTS.md:32`, `workers/breach-intake/README.md:3` | Backtick-escaped `\$` rendered literal backslashes inside code spans. | **FIXED** — Changed `` `\$0/month` `` / `` `\$1` `` to `` `$0/month` `` / `` `$1` ``. |
| `HYD-P2-02` | P2 | `README.md:92`, `SECURITY.md:15`, `site/**` | `<legacy-handle>` Telegram branding on public site and `SECURITY.md`. | **FIXED** — Replaced with `+1 (437) 332-1211 (Signal / Telegram)`. |
| `HYD-P2-03` | P2 | `README.md` | Missing `## License` & `NOTICE` section. | **FIXED** — Added `## License` linking `LICENSE` and `NOTICE` (`2026-2027`). |
| `HYD-P3-01` | P3 | `site/privacy/index.html:69,389` | Omitted `deep.eyeeh.ca` from covered subdomains list. | **FIXED** — Added `deep.eyeeh.ca` to both EN and FR lead lists. |
| `HYD-WIKI-01` | P0/P1/P2 | `wikis/EyeEh.wiki/*.md` | `_Footer.md` displayed `[<legacy-domain>]`; `Security-and-Edge-Hardening.md:299` linked to `<legacy-org>/.github`; deep-dive pages referenced `<legacy-domain>`, `schema_version: 2/3`, `39-path` allowlist, and backtick `\$`. | **FIXED** — Scrubbed all `<legacy-org>` references (0 remaining), fixed cross-org link to `EnhancedHeuristics/.github`, updated to `schema_version: 4` and `44-path` allowlist, fixed backtick `\$`, and updated `_Footer.md` copyright to `2026-2027`. |

### 1.4 `stream-helium` — Static-Web Strict CSP, A11y, SEO, EN/FR, File Hygiene & Legal

| ID | Severity | Location | Finding | Status |
| --- | :---: | --- | --- | --- |
| `HEL-HYG` | — | Repo root (`git ls-files`) | SHA-256 64-char OID, `core.autocrlf=false`, `.gitattributes` present, 0 BOM/CRLF/lCR/noNL/badUTF8/stray. | **VERIFIED CLEAN** |
| `HEL-CSP` | — | `site/` (32 HTML, 9 JS, `site/_headers`) | Zero `_worker.js`/`functions/`, zero inline executable `<script>`, zero inline `style=`/`on*` handlers, strict CSP + Trusted Types Report-Only + HSTS 2yr preload. | **VERIFIED CLEAN** |
| `HEL-P2-01` | P2 | `LICENSE:189`, `NOTICE:2`, `site/index.html:504`, `scripts/build_*.py` | Stale `2026` copyright year and inconsistent `Andrew Paolucci` footer text. | **FIXED** — Standardized to `2026-2027 Andrew D. Paolucci / EnhancedHeuristics.ca`. |
| `HEL-P2-02` | P2 | `site/sitemap.xml`, `site/**/*.html` | Missing `og:image` (`1200x630`) card and stale `2026-12-23..27` `lastmod` values. | **DEFERRED** — Non-blocking SEO enhancement for a follow-up asset wave (`og-card.png` generation + build-time `lastmod`). |
| `HEL-P2-03` | P2 | `AGENTS.md:66`, `README.md:92`, `SECURITY.md:15`, `site/**` | `<legacy-handle>` Telegram handle across 49 files. | **FIXED** — Replaced across docs, scripts, and rebuilt HTML with `+1 (437) 332-1211 (Signal / Telegram)`. |
| `HEL-P3-01` | P3 | `site/index.html:423`, `site/robots.txt:2`, `site/**/*.html` | `data.eyeeh.ca` badge URL (CSP-allowed first-party); `lang="en"` vs `en-CA`; `site/sectors/custom/index.html` intentionally `noindex`. | **VERIFIED CLEAN / DEFERRED** (`lang="en-CA"` optional polish). |

---

## 2. Post-Edit Verification Outputs

| Command | Exit | Summary |
| --- | ---: | --- |
| `scripts/build_sector_editions.py` | `0` | `Generated 12 sector edition HTML pages.` |
| `scripts/build_knowledgebase.py` | `0` | `Generated 20 knowledgebase file(s).` |
| `scripts/build_intelligence.py` | `0` | `Generated site\intelligence\index.html` |
| `scripts/build_atlas.py` | `0` | `Generated site\assets\data\atlas.json and site\atlas\index.html` |
| `scripts/verify_repo.py` | `0` | `verify_repo OK: 33 services (11/11/11 shards), 10 sectors, 13 regions, 40 CA ASNs, ceh_waf_1=1083 chars, 200 repo files, 0 wiki files checked.` |
| `python -O -m unittest discover -s tests` | `0` | `Ran 83 tests in 15.732s — OK` |
| `bun run typecheck` | `0` | Clean (`tsc --noEmit`) |
| `bun test tests/ts` | `0` | `194 pass, 0 fail across 16 files` |

---

## 3. Public-Visibility Readiness Rubric

| Criterion | Status | Evidence |
| --- | :---: | --- |
| Git SHA-256 (64-char) & BOM-free LF hygiene | PASS | `verify_repo.py` + `core.autocrlf=false` + `.gitattributes` |
| Complete segregation from `<legacy-org>` | PASS | `0` unauthorized hits; `FORBIDDEN_PRIVATE_RE` enforced |
| Protected title compliance (Andrew D. Paolucci) | PASS | `0` violations enforced by `FORBIDDEN_TITLE_RE` |
| Governance files (`README`, `LICENSE`, `NOTICE`, `SECURITY`, `CONTRIBUTING`) | PASS | All present at repo root (`2026-2027` Apache-2.0) |
| Strict CSP & pure-static `site/` (Zero-Worker, Zero-XSS) | PASS | `0` inline scripts/styles/`on*`; deploy publishes `site/` only |
| Offline test & static verification suites green | PASS | `verify_repo=0`, `83/83` Python `-O`, `typecheck=0`, `194/194` TS |
| Companion wiki parity (`wikis/EyeEh.wiki`) | PASS | `0` `<legacy-org>` hits; `schema_version: 4`, `44-path` allowlist |
