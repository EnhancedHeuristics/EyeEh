-- Additive D1 migration expanding EyeEh /breaches/ from 10 to 14 structured sources:
-- adds federal privacy regulator OPC Canada (opc_ca) plus Canadian breach news feeds
-- Global News Canada (globalnews_ca), CTV News Canada (ctvnews_ca), and MobileSyrup (mobilesyrup).
-- SQLite cannot alter a CHECK constraint in place, so rebuild breaches preserving existing rows
-- and recreate both idx_breaches_reported and idx_breaches_source_reported.

CREATE TABLE IF NOT EXISTS breaches_v4 (
  breach_id TEXT PRIMARY KEY,
  source TEXT NOT NULL CHECK (source IN (
    'hibp',
    'xposedornot',
    'ransomfeed',
    'ransomware_live',
    'ransomlook_leaks',
    'databreaches',
    'therecord',
    'globalnews_ca',
    'ctvnews_ca',
    'mobilesyrup',
    'cccs',
    'opc_ca',
    'oipc_ab',
    'cisa_kev'
  )),
  entity_name TEXT NOT NULL,
  domain TEXT,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  breach_date TEXT,
  reported_at_ms INTEGER NOT NULL,
  pwn_count INTEGER,
  data_classes_json TEXT NOT NULL DEFAULT '[]',
  sector TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  verification TEXT NOT NULL DEFAULT 'confirmed_breach',
  is_canadian INTEGER NOT NULL DEFAULT 1,
  reference_url TEXT NOT NULL,
  attribution TEXT NOT NULL,
  ai_summary TEXT,
  updated_at_ms INTEGER NOT NULL
);

INSERT OR IGNORE INTO breaches_v4 (
  breach_id, source, entity_name, domain, title, summary,
  breach_date, reported_at_ms, pwn_count, data_classes_json,
  sector, severity, verification, is_canadian, reference_url, attribution, ai_summary, updated_at_ms
)
SELECT
  breach_id, source, entity_name, domain, title, summary,
  breach_date, reported_at_ms, pwn_count, data_classes_json,
  sector, severity, verification, is_canadian, reference_url, attribution, ai_summary, updated_at_ms
FROM breaches;

DROP TABLE breaches;
ALTER TABLE breaches_v4 RENAME TO breaches;

CREATE INDEX IF NOT EXISTS idx_breaches_reported
  ON breaches (reported_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_breaches_source_reported
  ON breaches (source, reported_at_ms);
