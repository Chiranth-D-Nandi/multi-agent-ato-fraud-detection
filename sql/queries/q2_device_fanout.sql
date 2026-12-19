SELECT count(DISTINCT account_id) AS accounts_on_device,
       count(*)                   AS events_on_device
FROM events
WHERE device_id = %(did)s AND ts <= %(ts)s
  AND ts > %(ts)s - INTERVAL '7 days';
