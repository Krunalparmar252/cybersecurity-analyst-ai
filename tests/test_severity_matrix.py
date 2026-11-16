"""Unit tests for deterministic severity matrix (Phase 5)."""

import pytest
from analyst.reasoning.severity import compute_severity


def test_rejected_is_always_none():
    assert compute_severity("SQL Injection", "SQLI-001", "high", "reachable", verdict="rejected") == "NONE"
    assert compute_severity("Command Injection", "CMDINJ-001", "high", "reachable", verdict="rejected") == "NONE"


def test_critical_base_classes():
    assert compute_severity("SQL Injection", "SQLI-001", "high", "reachable") == "CRITICAL"
    assert compute_severity("Command Injection", "CMDINJ-001", "medium", "reachable") == "CRITICAL"
    assert compute_severity("Insecure Deserialization", "DESER-001", "medium", "reachable") == "CRITICAL"


def test_exploitability_downgrades():
    # Low exploitability drops CRITICAL to HIGH
    assert compute_severity("SQL Injection", "SQLI-001", "low", "reachable") == "HIGH"
    # None exploitability drops to LOW
    assert compute_severity("SQL Injection", "SQLI-001", "none", "reachable") == "LOW"


def test_unreachable_capped_at_low():
    assert compute_severity("SQL Injection", "SQLI-001", "high", "unreachable") == "LOW"
    assert compute_severity("Server-Side Request Forgery", "SSRF-001", "high", "unreachable") == "LOW"


def test_corroboration_preserves_or_elevates():
    # HIGH with high exploitability + corroboration can reach CRITICAL
    assert compute_severity("Server-Side Request Forgery", "SSRF-001", "high", "reachable", corroborated_by=["semgrep"]) == "CRITICAL"
    # But does not drop below MEDIUM for critical base
    assert compute_severity("SQL Injection", "SQLI-001", "low", "reachable", corroborated_by=["bandit"]) == "HIGH"


def test_rule_specific_overrides():
    assert compute_severity("Hardcoded Secrets", "SECRET-007", "medium", "reachable") == "CRITICAL"
    assert compute_severity("Hardcoded Secrets", "SECRET-005", "medium", "reachable") == "MEDIUM"
    assert compute_severity("Security Misconfiguration", "CONFIG-001", "medium", "reachable") == "LOW"
