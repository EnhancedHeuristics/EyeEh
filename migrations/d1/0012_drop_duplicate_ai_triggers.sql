-- Additive D1 migration dropping the redundant quota_ledger AI cap triggers from
-- 0008_audit_indexes.sql while keeping the 0010_ai_quota_guard.sql pair intact.

DROP TRIGGER IF EXISTS trg_quota_ledger_ai_cap_insert;
DROP TRIGGER IF EXISTS trg_quota_ledger_ai_cap_update;
