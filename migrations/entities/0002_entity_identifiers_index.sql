-- Additive entities D1 migration adding a foreign-key index on
-- entity_identifiers(entity_id) to avoid full-table scans on ON DELETE CASCADE.

CREATE INDEX IF NOT EXISTS idx_entity_identifiers_entity
  ON entity_identifiers (entity_id);
