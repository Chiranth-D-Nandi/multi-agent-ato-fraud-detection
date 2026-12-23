-- Explainable promo-abuse / referral-farm ring query (PostgreSQL 16)
-- Detects promo_code shared across >= %(min_accounts)s distinct accounts in window.
SELECT
  json_extract_path_text(payload_json::json, 'promo_code') AS promo_code,
  count(DISTINCT account_id) AS accounts,
  array_agg(DISTINCT account_id ORDER BY account_id) AS members,
  min(ts) AS first_seen,
  max(ts) AS last_seen
FROM events
WHERE event_type IN ('promo_redeem', 'coupon_stack', 'referral_bonus')
  AND ts <= %(ts)s
  AND ts > %(ts)s - INTERVAL '24 hours'
  AND json_extract_path_text(payload_json::json, 'promo_code') IS NOT NULL
GROUP BY json_extract_path_text(payload_json::json, 'promo_code')
HAVING count(DISTINCT account_id) >= %(min_accounts)s
ORDER BY accounts DESC, promo_code ASC;
