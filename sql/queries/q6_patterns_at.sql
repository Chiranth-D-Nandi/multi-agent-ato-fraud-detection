SELECT pattern_id, text, valid_from, valid_to, superseded_by
FROM patterns
WHERE valid_from <= %(at)s
  AND (valid_to IS NULL OR valid_to > %(at)s)
  AND (revoked_at IS NULL OR revoked_at > %(at)s)
ORDER BY valid_from DESC;
