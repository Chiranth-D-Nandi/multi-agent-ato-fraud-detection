# Video Upload Metadata (Ready for Recording)

## Title
ATO Watchtower: Multi-Agent Account Takeover Detection with Governed Shared Memory

## Chapters
- `0:00` Act 1: One decision in plain words (`#traces`)
- `0:15` Act 2: Fast-burn attack and SQL fraud ring (`#replay` S1)
- `0:55` Act 3: Closed-loop learning and cross-agent reuse (`#learning`)
- `1:45` Act 4: R3 and R4 causal ablations (erase memory, stops 0 of 3)
- `2:30` Act 5: Honesty beat (poisoning refusal and `NO MEMORY HIT`)
- `3:05` Act 6: External dataset validation (CC2026 and PaySim)
- `3:45` Act 7: Live Control Room and open-source repo

## Description
ATO Watchtower detects multi-step account takeover (ATO) across login, device, support, and transaction channels using five deterministic agents sharing governed memory (`LLM_MODE=off` by default). Every signal write passes a 7-check evidence-gated anti-poisoning (EGAP) gate, promoted attack patterns carry bitemporal validity windows, and every decision renders as a one-sentence explanation backed by clickable evidence chips. Across 50 seeded synthetic streams, Arm C stops 12 of 12 planted ATOs with 0 false blocks and protects \$143,096.18 per stream (median 8.08 lead steps). When learned patterns are revoked (`R3`) or memory is turned off (`R4`), follow-up interception drops from 3 of 3 to 0 of 3. All events are scripted and seeded synthetic streams, scores are policy points rather than calibrated production probabilities.

## Links
- Live Control Room: https://chiranth-d-nandi.github.io/multi-agent-ato-fraud-detection/
- Repository & README: https://github.com/Chiranth-D-Nandi/multi-agent-ato-fraud-detection
- Benchmark Metrics: https://github.com/Chiranth-D-Nandi/multi-agent-ato-fraud-detection/blob/main/docs/METRICS.md
- Honesty & Platform Limits: https://github.com/Chiranth-D-Nandi/multi-agent-ato-fraud-detection/blob/main/docs/HONESTY.md

## Tags
`account-takeover`, `fraud-detection`, `multi-agent`, `shared-memory`, `mcp`, `postgresql`, `explainable-ai`, `contextcon`, `security`, `open-source`
