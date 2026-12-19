SELECT pattern_id, text, valid_from, evidence_event_ids
FROM patterns
WHERE superseded_by IS NULL AND revoked_at IS NULL
  AND valid_from <= %(ts)s
  AND (valid_to IS NULL OR valid_to > %(ts)s)
ORDER BY valid_from DESC
LIMIT 10;
