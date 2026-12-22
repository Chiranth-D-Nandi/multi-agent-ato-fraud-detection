-- Explainable device co-occurrence fraud rings (PostgreSQL 16)
SELECT
  device_id,
  count(DISTINCT account_id) AS accounts,
  array_agg(DISTINCT account_id ORDER BY account_id) AS members,
  min(ts) AS first_seen,
  max(ts) AS last_seen
FROM events
WHERE device_id IS NOT NULL
  AND ts <= %(ts)s
  AND ts > %(ts)s - INTERVAL '7 days'
GROUP BY device_id
HAVING count(DISTINCT account_id) >= %(min_accounts)s
ORDER BY accounts DESC, device_id ASC;
