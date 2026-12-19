SELECT count(*) AS resets_1h,
       max(ts) FILTER (WHERE event_type = 'password_reset_confirm') AS last_confirm
FROM events
WHERE account_id = %(aid)s AND event_type IN
      ('password_reset_request','password_reset_confirm')
  AND ts > %(ts)s - INTERVAL '1 hour' AND ts <= %(ts)s;
