# Contributing to EyeEh

Thank you for your interest in contributing to **EyeEh** (`eyeeh.ca`). This repository uses **64-character SHA-256 Git object format** (`Git 2.41+`), BOM-free UTF-8 encoding, and Unix LF (`\n`) line endings.

## Ground Rules

1. **Pure-Static Zero-XSS Frontend:** Never add `site/_worker.js`, `site/functions/`, inline scripts, inline styles, `on*` event attributes, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, or `eval`.
2. **Direct Platform Probes Only:** Monitored services in `config/services.json` must target publicly documented vendor platform/API/OIDC/gateway endpoints — never externally hosted status pages or bare marketing homepages.
3. **Zero Secrets, PII, or Cross-Org References:** Never commit tokens, raw Cloudflare account/zone/D1 IDs, personal paths, PHI/PII, or references to unrelated organizations.
4. **Protected Title Restriction:** Never refer to Andrew D. Paolucci using the legally protected title in Canada in code, documentation, metadata, or commit messages.
5. **Security Disclosures:** Report vulnerabilities privately via [GitHub Private Vulnerability Reporting](https://github.com/EnhancedHeuristics/EyeEh/security/advisories/new) or `security@enhancedheuristics.ca` (see [SECURITY.md](SECURITY.md)).

## Local Verification

Before opening a pull request, run the offline build and verification suite from the repository root:

```bash
python3 scripts/build_sector_editions.py --check
python3 scripts/build_knowledgebase.py --check
python3 scripts/build_intelligence.py --check
python3 scripts/build_atlas.py --check
python3 scripts/sync_satellites_tle.py --check
python3 scripts/verify_repo.py
python3 -O -m unittest discover -s tests -v
npm run typecheck
node --test tests/ts/*.test.ts
```

When modifying `scripts/build_*.py` or `config/*.json`, re-run the corresponding generator script (without `--check`) so generated `site/` artifacts remain deterministic and in sync.
