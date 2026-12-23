# External-Data Validation

> SYNTHETIC — scripted events; results are policy points on seeded synthetic streams, not calibrated probabilities on real traffic.

## Honesty Framing

These are **third-party, independently generated published datasets** — not our generator, with external ground-truth labels we did not plant. They are **not** real user data and we never describe them as unqualified "real-world data":

- **CC2026** (`mohan13krishna/Credit-Card-Fraud-Detection-Dataset-2026`, `CC0-1.0`): synthetic tabular transactions calibrated against published industry statistics.
- **PaySim** (`ealaxi/paysim1` mirror `vitaliy-sharandin/synthetic-fraud-detection`, `CC BY-SA 4.0`): calibrated on one month of real mobile-money logs (Lopez-Rojas, Elmir, & Axelsson, *EMSS 2016*).

The synthetic causal benchmark (`R1 → R4` in [TEMPORAL_EVALUATION.md](TEMPORAL_EVALUATION.md)) remains the core evaluation because ablations require controlled planting; external validation below is additive and tests transfer of our detection logic, SQL ring query, and PSI/KS drift detector against data we did not generate.

Raw dataset rows are **never committed** (`data/external/` is gitignored). Reproduce locally with:

```bash
PYTHONPATH=src python scripts/import_external.py --source all
```

## Attribution & SHA-256 Ledger

| Dataset | License | Rows | SHA-256 | Source |
|---|---|---:|---|---|
| CC2026 (`credit_card_fraud_detection_2026.csv`) | `CC0-1.0` | 100,000 | `f2a88b63357bb1c9dcef06709bb11fccc558c55265ff093a2248a015bfebc379` | `https://raw.githubusercontent.com/mohan13krishna/Credit-Card-Fraud-Detection-Dataset-2026/main/credit_card_fraud_detection_2026.csv` |
| PaySim (`PS_20174392719_1491204439457_log.csv`) | `CC BY-SA 4.0` | 6,362,620 | `16910f90577b0d981bf8ff289714510bb89bc71bff7d3f220f024e287e4eea6b` | `https://huggingface.co/datasets/vitaliy-sharandin/synthetic-fraud-detection/resolve/main/PS_20174392719_1491204439457_log.csv` |

**PaySim citation:** Lopez-Rojas, E. A., Elmir, A., & Axelsson, S. (2016). *PaySim: A financial mobile money simulator for fraud detection.* 28th European Modeling and Simulation Symposium (EMSS 2016). Kaggle canonical dataset: `ealaxi/paysim1`.

---

## P1a — ATO-Labeled Transfer Evaluation (CC2026)

Source aggregate: `out/external/cc2026_validation.json` · **Mapping fidelity: `approximated`** (43 columns; tabular rows lack multi-step event/conversation timelines and hardware `device_id`).

### Schema Mapping Table

| Source Columns | Target Channel | Approximation Notes |
|---|---|---|
| `transactions_last_1h`, `transactions_last_24h`, `transaction_amount`, `amount_vs_avg_ratio` | `transaction` | Q4-style velocity/amount check (`>=3` in 1h, `>=6` in 24h, `>=$500`, or `>=3x` 30d avg) |
| `international_transaction`, `high_risk_country`, `distance_from_home_km`, `distance_from_last_tx_km` | `device` | Q2/Q5-style geo/distance anomaly check (no raw hardware `device_id`) |
| `transaction_hour` (`0–5`) + `card_present=0` + `used_chip=0` + `used_pin=0` | `login` | Approximated proxy for Q1-style off-hours unverified auth check (no `login_fail` events) |
| `num_declined_last_30d`, `num_chargebacks_ever` | `support` | Approximated proxy for Q3-style account friction/prior-incident history (no ticket text) |

Labels (`is_fraud`, `fraud_type`, `fraud_amount_lost`) are read **only** for post-hoc evaluation metrics, never in decision logic.

### Results (Zero-Shot Transfer, 100,000 Rows)

Class counts: **447** ATO-labeled rows, **1,608** other-fraud rows, **97,945** legitimate rows.

| Metric | Value |
|---|---:|
| ATO rows → `ALLOW` | 91 |
| ATO rows → `STEP_UP` | 218 |
| ATO rows → `BLOCK` | 138 |
| **ATO recall (`STEP_UP` or `BLOCK`)** | **0.7964** |
| ATO recall (`BLOCK` only) | 0.3087 |
| Legitimate rows → `ALLOW` | 61,951 |
| Legitimate rows → `STEP_UP` | 29,567 |
| Legitimate rows → `BLOCK` | 6,427 |
| **Legitimate false-block rate** | **0.0656** |
| Distinct `device_type:browser` cohorts (`>=3` accounts) | 13 / 13 |

*What this means:* Without tuning thresholds or learning from feedback, Arm C's multi-channel composite logic flags **79.64%** of ATO-labeled rows (`STEP_UP` or `BLOCK`) while falsely blocking **6.56%** of legitimate rows — higher false-positive pressure than our synthetic stream because the `approximated` mapping lacks login-event timelines and hardware device IDs.

---

## P1b — Mule-Hub Fraud-Ring Detection (PaySim)

Source aggregate: `out/external/paysim_rings.json`.

### Dataset Traps Handled & Disclosed

1. **Excluded balance columns:** `oldbalanceOrg`, `newbalanceOrig`, `oldbalanceDest`, and `newbalanceDest` are **excluded** because post-transaction balances leak the fraud label (97.8% of PaySim fraud equals the full balance).
2. **Days 0–16 window only (`step <= 384`):** Post-day-16 base-rate jump is a known simulator artifact.
3. **`TRANSFER` and `CASH_OUT` only:** Fraud occurs only in these two transaction types in PaySim.

**Ring definition:** Mule hub = `>= 3` distinct `nameOrig` accounts sending `TRANSFER` or `CASH_OUT` to the same `nameDest` within days 0–16. The exact SQL query is stored in `out/external/paysim_rings.json` under `sql_query`.

### Results (2,428,042 Rows in Window)

| Metric | Value |
|---|---:|
| Rings found (`>= 3` distinct `nameOrig`) | **264,722** |
| Rings containing `>= 1` `isFraud=1` txn | **2,962** |
| Label purity (share of rings with `isFraud=1`) | **0.0112** |
| Max ring members | 73 |
| Mean ring members | 8.24 |

*What this means:* Fan-in destination hubs alone have low fraud purity (**1.12%**) because high-volume cash-out agents and legitimate merchants also receive transfers from many accounts — reinforcing Watchtower's design choice that SQL rings are **attached evidence, never a standalone block rule**.

---

## P1c — Temporal Drift Validation (PaySim)

Source aggregate: `out/external/paysim_drift.json`. Thresholds: `PSI >= 0.2` or `KS >= 0.25`, with relative delta guard `>= 0.15`.

| Window Pair | Days | Alerts Fired | `txns_per_day` Base → Curr | `txns_per_day` PSI | `txns_per_day` KS | Rel. Delta |
|---|---|---:|---|---:|---:|---:|
| Control (`control_stable`) | 1–4 vs 5–8 | **3** | 264,700.75 → 330,253.5 | 1.1552 | 0.5 | 0.2476 |
| Post-day-16 shift (`shift_post_day16`) | 1–8 vs 17–24 | **1** | 297,477.125 → 79,942.875 | 1.3892 | 0.5 | 0.7313 |

*What this means:* The detector fires cleanly on PaySim's documented post-day-16 volume collapse (`-73.13%`, `PSI = 1.3892`), while **honestly reporting** that the small `n=4` daily control window (`days 1–4` vs `5–8`) also tripped 3 of 5 features (`txns_per_day`, `transfer_share`, `mean_amount`) due to early-day simulator variance. We did not retune thresholds to hide those control alerts.

---

## P4 — Fairness Slice Audit (CC2026)

Source aggregate: `out/external/cc2026_fairness.json`. **Honest frame:** Measured on synthetic third-party data with small ATO slice counts (total ATO `n=447`). This is a **methodology demonstration**, **not** a fairness certification — we never claim the model is "fair"; we publish measured slice metrics and max−min deltas.

### `customer_gender`

| Slice | Rows (`n`) | ATO (`ato_n`) | Recall (`STEP_UP` or `BLOCK`) | Legit False-Block Rate |
|---|---:|---:|---:|---:|
| Female | 50,641 | 205 | 0.8098 | 0.0666 |
| Male | 47,573 | 234 | 0.7821 | 0.0646 |
| Other *(small slice)* | 1,786 | 8 | 0.8750 | 0.0642 |

Max−min deltas: recall Δ **`0.0929`**, false-block-rate Δ **`0.0024`**.

### `customer_age_band` (`18-29`, `30-44`, `45-59`, `60+`)

| Slice | Rows (`n`) | ATO (`ato_n`) | Recall (`STEP_UP` or `BLOCK`) | Legit False-Block Rate |
|---|---:|---:|---:|---:|
| 18-29 | 20,140 | 96 | 0.7708 | 0.0642 |
| 30-44 | 37,125 | 166 | 0.8253 | 0.0650 |
| 45-59 | 30,907 | 133 | 0.7895 | 0.0666 |
| 60+ *(small slice)* | 11,828 | 52 | 0.7692 | 0.0675 |

Max−min deltas: recall Δ **`0.0561`**, false-block-rate Δ **`0.0033`**.

### `customer_state_grouped` (top 5 states: `AL, CT, NE, SC, VA` + `Other`)

| Slice | Rows (`n`) | ATO (`ato_n`) | Recall (`STEP_UP` or `BLOCK`) | Legit False-Block Rate |
|---|---:|---:|---:|---:|
| AL *(small slice)* | 2,791 | 14 | 0.8571 | 0.0657 |
| CT *(small slice)* | 2,873 | 10 | 0.6000 | 0.0608 |
| NE *(small slice)* | 2,855 | 14 | 0.5714 | 0.0742 |
| Other | 86,019 | 379 | 0.8074 | 0.0656 |
| SC *(small slice)* | 2,753 | 17 | 0.7059 | 0.0633 |
| VA *(small slice)* | 2,709 | 13 | 0.9231 | 0.0649 |

Max−min deltas: recall Δ **`0.3517`**, false-block-rate Δ **`0.0134`**.

*What this means:* False-block rates stay tightly clustered across gender (`Δ 0.0024`), age (`Δ 0.0033`), and state (`Δ 0.0134`). Larger recall deltas (especially across states: `0.3517`, and gender `Other`: `ato_n=8`) are dominated by tiny ATO slice sizes (`8–17` rows each) on synthetic third-party data.

---

## F3 — Threat-Intel Ingestion (OpenPhish Community Feed)

Source aggregate: `out/intel/ingest_summary.json` · Refresh script: `scripts/intel_refresh.py` (direct HTTP, no Firecrawl).

### License Gate & Redistribution Policy
- **Selected feed:** **OpenPhish Community Feed** (`https://raw.githubusercontent.com/openphish/feed/main/feed.txt`)
- **Terms URL:** `https://openphish.com/terms.html` (retrieved `2026-12-23`)
- **Terms excerpt:** Permitted for personal, independent, or non-commercial academic research with attribution (`openphish.com` + access date); **no redistribution** to third parties — raw/sample rows stay gitignored under `data/intel/`, and **only aggregate counts** are committed.
- *Feed availability note (2026-12-23):* URLhaus public unauthenticated downloads returned `HTTP 410 Gone`, and PhishTank returned `HTTP 429 Too Many Requests`; OpenPhish Community Feed returned `HTTP 200`.

| Metric | Value |
|---|---:|
| URLs fetched (bounded `<= 500`) | **300** |
| Accepted by EGAP `threat_url` gate | **299** |
| Rejected by EGAP `threat_url` gate | **1** (`PII_FILTER: 1`) |

*What this means:* Live attacker infrastructure is normalized to domain + path SHA-256 hash features and screened by the EGAP gate before storage — and the gate genuinely rejected **1** real feed item matching `PII_FILTER`.

---

## Limitations

- Neither dataset contains real user PII or live production traffic; both are third-party synthetic/simulator-calibrated datasets.
- CC2026 mapping is `approximated`: no multi-step conversation/event timelines, no hardware `device_id`, and no session feedback loop.
- PaySim is calibrated on one month of mobile-money logs from a single market; balance columns are **excluded** and ring analysis is restricted to days 0–16.
- PaySim drift uses daily aggregate windows (`n=4` for control, `n=8` for shift), where small sample counts increase PSI/KS sensitivity.
