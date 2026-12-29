-- Rebuild entity_identifiers with a composite PRIMARY KEY (entity_id, id_type, id_value)
-- so shared ASNs or domains across multiple Canadian entities do not clobber earlier rows.

CREATE TABLE IF NOT EXISTS entity_identifiers_new (
  entity_id TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
  id_type TEXT NOT NULL,
  id_value TEXT NOT NULL,
  PRIMARY KEY (entity_id, id_type, id_value)
);

INSERT OR IGNORE INTO entity_identifiers_new (entity_id, id_type, id_value)
SELECT entity_id, id_type, id_value
FROM entity_identifiers;

DROP TABLE entity_identifiers;

ALTER TABLE entity_identifiers_new RENAME TO entity_identifiers;

CREATE INDEX IF NOT EXISTS idx_entity_identifiers_entity
  ON entity_identifiers (entity_id);

CREATE INDEX IF NOT EXISTS idx_entity_identifiers_type_value
  ON entity_identifiers (id_type, id_value);
