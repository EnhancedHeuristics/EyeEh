-- Additive D1 migration:
-- 1) Add (reported_at_ms DESC, breach_id ASC) index so loadRecentBreaches() avoids temp B-tree sorts.
-- 2) Normalize legacy news-source breach rows recorded before 'news_report' verification existed.

CREATE INDEX IF NOT EXISTS idx_breaches_reported_id
  ON breaches (reported_at_ms DESC, breach_id ASC);

UPDATE breaches
   SET verification = 'news_report'
 WHERE source IN ('databreaches', 'therecord', 'globalnews_ca', 'ctvnews_ca', 'mobilesyrup')
   AND verification = 'confirmed_breach';
