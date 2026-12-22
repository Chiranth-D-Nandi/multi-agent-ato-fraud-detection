-- Per-session feature aggregates for drift monitoring (events only, NO labels)
SELECT
  count(*) AS total_events,
  count(*) FILTER (WHERE event_type = 'login_fail') AS login_fails,
  count(DISTINCT device_id) FILTER (WHERE device_id IS NOT NULL) AS distinct_devices,
  count(DISTINCT account_id) AS distinct_accounts,
  count(DISTINCT geo) FILTER (WHERE geo IS NOT NULL) AS distinct_geos,
  count(*) FILTER (WHERE event_type = 'support_contact') AS support_contacts,
  count(*) FILTER (WHERE event_type = 'small_txn') AS small_txns,
  count(*) FILTER (WHERE event_type IN ('password_reset_request', 'password_reset_confirm')) AS resets
FROM events
WHERE seed = %(seed)s
  AND seq >= %(seq_start)s
  AND seq <= %(seq_end)s;
