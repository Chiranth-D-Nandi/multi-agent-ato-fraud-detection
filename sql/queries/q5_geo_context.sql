SELECT geo, ts
FROM events
WHERE account_id = %(aid)s AND ts <= %(ts)s
ORDER BY ts DESC
LIMIT 3;
