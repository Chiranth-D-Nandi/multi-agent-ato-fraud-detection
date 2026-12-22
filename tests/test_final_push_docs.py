"""Docs-integrity guards for P1 (scalability), P3 (token/relevance), and P4 (R4 ablation)."""

from __future__ import annotations

import json

from watchtower.config import REPO_ROOT


def test_scalability_docs_match_json() -> None:
    data = json.loads((REPO_ROOT / "out" / "perf" / "load_smoke.json").read_text(encoding="utf-8"))
    arch = (REPO_ROOT / "docs" / "ARCHITECTURE.md").read_text(encoding="utf-8")
    assert str(data["ingest"]["events_per_sec"]) in arch
    assert str(data["adjudicate"]["decisions_per_sec"]) in arch
    assert str(data["memory_search"]["avg_ms"]) in arch
    assert str(data["memory_search"]["p95_ms"]) in arch


def test_token_metrics_docs_match_json() -> None:
    data = json.loads((REPO_ROOT / "out" / "perf" / "token_metrics.json").read_text(encoding="utf-8"))
    doc = (REPO_ROOT / "docs" / "TOKEN-RELEVANCE-METRICS.md").read_text(encoding="utf-8")
    mwe = data["memory_write_efficiency"]
    assert str(mwe["seed_7_raw_tokens_est"]) in doc
    assert str(mwe["approved_patterns_tokens_est_total"]) in doc
    assert str(mwe["raw_to_pattern_compression_ratio"]) in doc
    assert "ESTIMATE" in doc


def test_r4_ablation_docs_match_json() -> None:
    r4 = json.loads((REPO_ROOT / "out" / "sessions" / "ablation_postgres_only.json").read_text(encoding="utf-8"))
    doc = (REPO_ROOT / "docs" / "TEMPORAL_EVALUATION.md").read_text(encoding="utf-8")
    off = r4["memory_off_sql_only"]
    on = r4["memory_on_arm_c"]
    assert f"{off['v2_intercepted_before_confirm_mean']:.2f}" in doc
    assert f"{on['v2_intercepted_before_confirm_mean']:.2f}" in doc
    assert str(on["reuse_citations_total"]) in doc


def test_lighthouse_phase4_docs_match_json() -> None:
    lh = json.loads((REPO_ROOT / "audit" / "lighthouse_phase4.json").read_text(encoding="utf-8"))
    perf = f"{lh['scores']['performance']:.2f}"
    a11y = f"{lh['scores']['accessibility']:.2f}"
    bp = f"{lh['scores']['best-practices']:.2f}"
    seo = f"{lh['scores']['seo']:.2f}"
    for doc_name in ("README.md", "docs/PRESENTATION.md"):
        txt = (REPO_ROOT / doc_name).read_text(encoding="utf-8")
        assert perf in txt, f"Expected perf={perf} in {doc_name}"
        assert a11y in txt, f"Expected a11y={a11y} in {doc_name}"
        assert bp in txt, f"Expected bp={bp} in {doc_name}"
        assert seo in txt, f"Expected seo={seo} in {doc_name}"
