"""Unit tests for the LLM reasoning cache and replay modes (Phase 5)."""

import pytest

from analyst.reasoning.cache import (
    CacheReplayMissError,
    compute_cache_key,
    get_cached_response,
    save_cached_response,
)
from analyst.reasoning.schema import ReasoningResult


def test_cache_key_deterministic():
    k1 = compute_cache_key("prompt text A", "model-x", "v5.0")
    k2 = compute_cache_key("prompt text A", "model-x", "v5.0")
    k3 = compute_cache_key("prompt text B", "model-x", "v5.0")
    assert k1 == k2
    assert k1 != k3


def test_cache_save_and_retrieve(tmp_path):
    key = "test_key_123"
    raw_resp = {"confirmed": True, "verdict": "confirmed"}
    result_obj = ReasoningResult(
        verdict="confirmed",
        confidence=0.9,
        exploitability="high",
        reachability="reachable",
        cwe="CWE-89",
        owasp_category="A03:2021 - Injection",
        explanation="SQL Injection.",
        attack_scenario="Exploit.",
        fix_guidance="Prepared statements.",
    )

    save_cached_response(
        cache_key=key,
        model_name="test-model",
        raw_response=raw_resp,
        result_dict=result_obj.to_dict(),
        cache_dir=tmp_path,
    )

    retrieved = get_cached_response(key, cache_dir=tmp_path)
    assert retrieved is not None
    assert retrieved["cache_key"] == key
    assert retrieved["raw_response"]["confirmed"] is True
    assert retrieved["result"]["cwe"] == "CWE-89"


def test_raw_secrets_scrubbed_from_cache(tmp_path):
    key = "secret_cache_key"
    raw_secret = "AKIA1234567890TESTIN"
    raw_resp = {"snippet": f'key = "{raw_secret}"'}
    result_obj = ReasoningResult(
        verdict="confirmed",
        confidence=0.9,
        exploitability="high",
        reachability="reachable",
        cwe="CWE-798",
        owasp_category="A07:2021 - Identification and Authentication Failures",
        explanation=f"Hardcoded key: {raw_secret}",
        attack_scenario="Attacker reads key.",
        fix_guidance="Use env var.",
    )

    save_cached_response(
        cache_key=key,
        model_name="test-model",
        raw_response=raw_resp,
        result_dict=result_obj.to_dict(),
        cache_dir=tmp_path,
    )

    retrieved = get_cached_response(key, cache_dir=tmp_path)
    assert raw_secret not in str(retrieved)
