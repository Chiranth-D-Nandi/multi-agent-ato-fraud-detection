-- Explainable IP co-occurrence fraud rings (PostgreSQL 16)
SELECT
  ip,
  count(DISTINCT account_id) AS accounts,
  array_agg(DISTINCT account_id ORDER BY account_id) AS members,
  min(ts) AS first_seen,
  max(ts) AS last_seen
FROM events
WHERE ip IS NOT NULL
  AND ts <= %(ts)s
  AND ts > %(ts)s - INTERVAL '24 hours'
GROUP BY ip
HAVING count(DISTINCT account_id) >= %(min_accounts)s
ORDER BY accounts DESC, ip ASC;
