SELECT count(*) AS fails_10m
FROM events
WHERE account_id = %(aid)s AND event_type = 'login_fail'
  AND ts > %(ts)s - INTERVAL '10 minutes' AND ts <= %(ts)s;
