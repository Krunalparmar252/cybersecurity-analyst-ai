"""Tests for ReasoningResult schema and Pydantic validation (Phase 5)."""

import pytest
from pydantic import ValidationError

from analyst.reasoning.schema import EvidenceItem, ReasoningResult, ReasoningStep


def test_reasoning_result_valid_construction():
    res = ReasoningResult(
        verdict="confirmed",
        confidence=0.92,
        exploitability="high",
        reachability="reachable",
        reasoning_steps=[
            ReasoningStep(step=1, line=10, claim="User input flows directly into SQL query."),
        ],
        evidence=[
            EvidenceItem(file="app.py", line=10, quote_under_200_chars='cursor.execute(f"SELECT * FROM users WHERE id={uid}")'),
        ],
        cwe="CWE-89",
        owasp_category="A03:2021 - Injection",
        explanation="SQL injection detected via string interpolation into database cursor execution.",
        attack_scenario="An attacker inputs '1 OR 1=1' in the uid parameter to retrieve all user records.",
        fix_guidance="Use parameterized queries with placeholders: cursor.execute('SELECT * FROM users WHERE id=?', (uid,))",
    )
    assert res.verdict == "confirmed"
    assert res.confidence == 0.92
    assert res.exploitability == "high"
    assert res.reachability == "reachable"
    assert len(res.reasoning_steps) == 1
    assert len(res.evidence) == 1
    d = res.to_dict()
    assert d["cwe"] == "CWE-89"
    assert d["verdict"] == "confirmed"


def test_confidence_clamping():
    res1 = ReasoningResult(
        verdict="confirmed",
        confidence=1.5,
        exploitability="medium",
        reachability="reachable",
        cwe="CWE-79",
        owasp_category="A03:2021 - Injection",
        explanation="XSS flaw.",
        attack_scenario="Attacker injects script.",
        fix_guidance="Use html.escape().",
    )
    assert res1.confidence == 1.0

    res2 = ReasoningResult(
        verdict="uncertain",
        confidence=-0.4,
        exploitability="low",
        reachability="unknown",
        cwe="CWE-79",
        owasp_category="A03:2021 - Injection",
        explanation="Ambiguous.",
        attack_scenario="Attacker injects script.",
        fix_guidance="Sanitize input.",
    )
    assert res2.confidence == 0.0


def test_invalid_verdict_raises():
    with pytest.raises(ValidationError):
        ReasoningResult(
            verdict="maybe",  # not in confirmed | rejected | uncertain
            confidence=0.5,
            exploitability="low",
            reachability="unknown",
            cwe="CWE-79",
            owasp_category="A03:2021 - Injection",
            explanation="Test.",
            attack_scenario="Scenario.",
            fix_guidance="Fix.",
        )


def test_invalid_exploitability_raises():
    with pytest.raises(ValidationError):
        ReasoningResult(
            verdict="confirmed",
            confidence=0.8,
            exploitability="extreme",  # invalid
            reachability="reachable",
            cwe="CWE-89",
            owasp_category="A03:2021 - Injection",
            explanation="Test.",
            attack_scenario="Scenario.",
            fix_guidance="Fix.",
        )
