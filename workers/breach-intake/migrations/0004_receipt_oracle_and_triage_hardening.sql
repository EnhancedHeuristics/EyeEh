-- EyeEh Public Breach Intake hardening migration (Wave 2):
-- 1. Adds status_updated_at to breach_tips (backfilled from updated_at) so public
--    receipt lookups never expose corroboration timestamps (eliminates oracle).
-- 2. Replaces table-wide UNIQUE(fingerprint) with an active-status partial unique
--    index (staged/reviewing/verified) so rejected/duplicate/published rows never
--    sinkhole subsequent genuine reports within a 30-day bucket.
-- 3. Adds severity, incident_date, affected_data_types_json, and
--    sensitivity_reasons_json to tip_corroborations while preserving all rows
--    safely under PRAGMA foreign_keys = ON inside a single D1 transaction.

CREATE TABLE tip_corroborations_v4_backup AS
SELECT
  id,
  tip_id,
  receipt_id,
  reporter_role,
  reporter_contact,
  evidence_urls_json,
  summary_note,
  observed_client_json,
  created_at
FROM tip_corroborations;

DROP TABLE tip_corroborations;

CREATE TABLE breach_tips_v4 (
  id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL,
  entity_name TEXT NOT NULL,
  entity_domain TEXT,
  sector_slug TEXT NOT NULL CHECK (sector_slug IN (
    'financial-services',
    'healthcare',
    'retail-hospitality',
    'public-sector',
    'logistics-supply-chain',
    'professional-services',
    'telecom-msp',
    'education-research',
    'energy-utilities',
    'saas-digital-commerce',
    'other'
  )),
  jurisdiction TEXT NOT NULL CHECK (jurisdiction IN (
    'CA', 'BC', 'AB', 'SK', 'MB', 'ON', 'QC', 'NB', 'NS', 'PE', 'NL', 'YT', 'NT', 'NU'
  )),
  incident_category TEXT NOT NULL CHECK (incident_category IN (
    'confirmed_breach',
    'suspected_exposure',
    'ransomware_claim',
    'regulator_notice',
    'vulnerability_disclosure'
  )),
  severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  incident_date TEXT,
  summary TEXT NOT NULL,
  affected_data_types_json TEXT NOT NULL DEFAULT '[]',
  evidence_urls_json TEXT NOT NULL DEFAULT '[]',
  reporter_role TEXT NOT NULL CHECK (reporter_role IN (
    'affected_individual',
    'employee_whistleblower',
    'security_researcher',
    'organization_representative',
    'journalist',
    'public_observer'
  )),
  reporter_contact TEXT,
  channel TEXT NOT NULL CHECK (channel IN ('private_triage', 'private_sensitive')),
  sensitivity_reasons_json TEXT NOT NULL DEFAULT '[]',
  observed_client_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'staged' CHECK (status IN (
    'staged',
    'reviewing',
    'verified',
    'duplicate',
    'rejected',
    'published'
  )),
  corroborations INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  status_updated_at TEXT NOT NULL
);

INSERT INTO breach_tips_v4 (
  id, fingerprint, entity_name, entity_domain, sector_slug, jurisdiction,
  incident_category, severity, incident_date, summary,
  affected_data_types_json, evidence_urls_json, reporter_role, reporter_contact,
  channel, sensitivity_reasons_json, observed_client_json,
  status, corroborations, created_at, updated_at, status_updated_at
)
SELECT
  id, fingerprint, entity_name, entity_domain, sector_slug, jurisdiction,
  incident_category, severity, incident_date, summary,
  affected_data_types_json, evidence_urls_json, reporter_role, reporter_contact,
  channel, sensitivity_reasons_json, observed_client_json,
  status, corroborations, created_at, updated_at, updated_at
FROM breach_tips;

DROP TABLE breach_tips;
ALTER TABLE breach_tips_v4 RENAME TO breach_tips;

CREATE UNIQUE INDEX IF NOT EXISTS idx_breach_tips_active_fingerprint
  ON breach_tips (fingerprint)
  WHERE status IN ('staged', 'reviewing', 'verified');

CREATE INDEX IF NOT EXISTS idx_breach_tips_channel_status
  ON breach_tips (channel, status, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_breach_tips_sector_pt
  ON breach_tips (sector_slug, jurisdiction, created_at DESC);

CREATE TABLE tip_corroborations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tip_id TEXT NOT NULL REFERENCES breach_tips(id) ON DELETE CASCADE,
  receipt_id TEXT,
  reporter_role TEXT NOT NULL CHECK (reporter_role IN (
    'affected_individual',
    'employee_whistleblower',
    'security_researcher',
    'organization_representative',
    'journalist',
    'public_observer'
  )),
  reporter_contact TEXT,
  evidence_urls_json TEXT NOT NULL DEFAULT '[]',
  summary_note TEXT,
  severity TEXT CHECK (severity IS NULL OR severity IN ('low', 'medium', 'high', 'critical')),
  incident_date TEXT,
  affected_data_types_json TEXT NOT NULL DEFAULT '[]',
  sensitivity_reasons_json TEXT NOT NULL DEFAULT '[]',
  observed_client_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

INSERT INTO tip_corroborations (
  id, tip_id, receipt_id, reporter_role, reporter_contact,
  evidence_urls_json, summary_note, severity, incident_date,
  affected_data_types_json, sensitivity_reasons_json,
  observed_client_json, created_at
)
SELECT
  id, tip_id, receipt_id, reporter_role, reporter_contact,
  evidence_urls_json, summary_note, NULL, NULL,
  '[]', '[]',
  observed_client_json, created_at
FROM tip_corroborations_v4_backup;

DROP TABLE tip_corroborations_v4_backup;

CREATE INDEX IF NOT EXISTS idx_tip_corroborations_tip_id
  ON tip_corroborations (tip_id, created_at DESC);

CREATE UNIQUE INDEX IF NOT EXISTS idx_tip_corroborations_receipt_id
  ON tip_corroborations (receipt_id)
  WHERE receipt_id IS NOT NULL;
