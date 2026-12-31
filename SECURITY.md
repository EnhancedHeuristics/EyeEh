# Security Policy

## Scope

We take the security of **EyeEh** and all in-scope public endpoints seriously:

- `https://eyeeh.ca` — pure-static Cloudflare Pages dashboard, sector editions, knowledgebase, intelligence hub, infrastructure atlas, and custom builder
- `https://data.eyeeh.ca` — R2 snapshot & feed data plane (`eyeeh-snapshots`)
- `https://intake.eyeeh.ca` — isolated Public Breach Tip Intake Worker & stateless Streamable HTTP MCP endpoint (`eyeeh-breach-intake`)

## Reporting a Vulnerability

- **Primary (Preferred):** [GitHub Private Vulnerability Reporting](https://github.com/EnhancedHeuristics/EyeEh/security/advisories/new)
- **Secondary:** `security@enhancedheuristics.ca` — please include the 64-character SHA-256 commit hash or release tag, impact assessment, minimal reproduction steps, and any suggested fix.
- **Direct Messaging:** `+1 (437) 332-1211` via Telegram ([`TitanHoldCA`](https://t.me/TitanHoldCA)) or Signal.

## Response & Disclosure

- **Initial Acknowledgement Target:** Within **72 hours**.
- **Coordinated Disclosure:** Please allow reasonable time to investigate, remediate, and deploy fixes before public disclosure.
- **Provenance:** This repository uses 64-character SHA-256 Git object format (`Git 2.41+`). Always include the full commit SHA-256 or release tag in security reports.
