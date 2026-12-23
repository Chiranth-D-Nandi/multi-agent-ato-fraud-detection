# Dataset & Feed Licenses

**ATO Watchtower** source code is licensed under **Apache-2.0** (see root [LICENSE](LICENSE)).  
External datasets and threat-intel feeds are **not committed** to this repository as raw rows (`data/external/` and `data/intel/` are gitignored). Only aggregate evaluation summaries are committed under `out/`.

| Dataset / Feed | License | Redistribution | Citation / Terms | Committed Output |
|---|---|---|---|---|
| **Synthetic Watchtower Streams** (generator) | Apache-2.0 (original code) | Allowed | Seeded deterministic generator (`src/watchtower/generator/`) | `out/raw/results.csv`, `out/sessions/` |
| **CC2026** (`mohan13krishna/Credit-Card-Fraud-Detection-Dataset-2026`) | `CC0-1.0` (Public Domain) | Allowed (not committed here; downloaded on demand) | Synthetic tabular dataset calibrated against industry statistics | `out/external/cc2026_validation.json`, `out/external/cc2026_fairness.json` |
| **PaySim** (`ealaxi/paysim1` via HuggingFace `vitaliy-sharandin/synthetic-fraud-detection`) | `CC BY-SA 4.0` | Allowed with attribution (not committed here; SHA-256 verified on download) | Lopez-Rojas, E. A., Elmir, A., & Axelsson, S. (2016). *PaySim: A financial mobile money simulator for fraud detection.* EMSS 2016. | `out/external/paysim_rings.json`, `out/external/paysim_drift.json` |
| **OpenPhish Community Feed** (`openphish/feed`) | Non-commercial academic/personal research | **Prohibited** — raw & sample rows strictly gitignored | `https://openphish.com/terms.html` (accessed `2026-12-23`) | `out/intel/ingest_summary.json` (aggregates only) |

Neither CC2026 nor PaySim contains real customer records or live production traffic. Do not describe them as unqualified "real-world data."
