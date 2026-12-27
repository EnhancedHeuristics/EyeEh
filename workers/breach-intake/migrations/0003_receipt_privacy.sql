-- Additive migration for per-submission private receipt IDs on corroborations.
-- Prevents fingerprint enumeration and cross-submitter tip ID disclosure.
ALTER TABLE tip_corroborations ADD COLUMN receipt_id TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_tip_corroborations_receipt_id
  ON tip_corroborations (receipt_id)
  WHERE receipt_id IS NOT NULL;
