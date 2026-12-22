# Adaptive Step-Up Authentication Policy

## Principles
- **Never block legitimate password resets alone.** Unlike stateless baselines, ATO Watchtower requires multi-channel corroboration before escalating.
- **Step-up triggers:**
  - Two distinct detection agents report correlated anomalies on the same account within the correlation window.
  - A `new_device` combined with a `geo_change` triggers step-up only when accompanied by reset or support-risk signals.
- **Hard block triggers:**
  - Three or more distinct agents report anomalies on the account.
  - A `payout_attempt` arrives while two or more agents have active corroborated risk signals.
  - A live (non-superseded, non-revoked) pattern in the `patterns` datapack matches the active signal set.
