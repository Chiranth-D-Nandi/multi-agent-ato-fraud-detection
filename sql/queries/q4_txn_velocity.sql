SELECT count(*) AS small_txns_30m,
       COALESCE(sum(amount_usd), 0) AS sum_30m
FROM events
WHERE account_id = %(aid)s AND event_type IN ('small_txn','txn_attempt')
  AND ts > %(ts)s - INTERVAL '30 minutes' AND ts <= %(ts)s;
