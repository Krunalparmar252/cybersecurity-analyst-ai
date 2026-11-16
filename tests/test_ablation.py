"""
Unit tests for Phase 5 Ablation Study Harness.
Validates that run_full_ablation() executes all four configurations (A, B, C, D),
computes consistent metrics, and exports benchmarks/results/ablation.json.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from benchmarks.run_ablation import run_full_ablation, ConfigResult


def test_ablation_harness_generates_all_configurations():
    results = run_full_ablation()
    assert len(results) == 4

    config_names = [r.config_name for r in results]
    assert "Config A (Rules Only)" in config_names
    assert "Config B (Rules + LLM Snippet Only)" in config_names
    assert "Config C (Rules + Grounded Context)" in config_names
    assert "Config D (Config C + Corroboration)" in config_names

    # Check exported JSON file
    out_file = Path("benchmarks/results/ablation.json")
    assert out_file.exists()
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert len(data) == 4

    # Verify ground truth recall is preserved across all configs
    for r in results:
        assert r.true_positives == 67
        assert r.false_negatives == 0
        assert r.recall == 1.0

    # Config C and D must reject decoys with 100% precision
    res_c = next(r for r in results if "Config C" in r.config_name)
    assert res_c.decoys_rejected == 5
    assert res_c.decoy_rejection_rate == 1.0
    assert res_c.precision == 1.0
    assert res_c.f1_score == 1.0
