"""Determinism tests for synthetic stream generator (Section 4.1)."""

from __future__ import annotations

from pathlib import Path

from watchtower.generator.events import generate


def test_generator_bit_for_bit_reproducible(tmp_path: Path) -> None:
    m1 = generate(7, tmp_path / "run1")
    m2 = generate(7, tmp_path / "run2")
    assert m1.sha256 == m2.sha256
    assert m1.n_events == m2.n_events
    assert Path(m1.events_path).read_bytes() == Path(m2.events_path).read_bytes()


def test_different_seeds_differ(tmp_path: Path) -> None:
    m1 = generate(7, tmp_path / "s7")
    m2 = generate(42, tmp_path / "s42")
    assert m1.sha256 != m2.sha256
