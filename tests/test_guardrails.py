"""Unit tests for programmatic reasoning guardrails (Phase 5)."""

from analyst.common.types import CandidateFinding
from analyst.reasoning.guardrails import apply_guardrails
from analyst.reasoning.schema import EvidenceItem, ReasoningResult


def _dummy_finding():
    return CandidateFinding(
        rule_id="SQLI-001",
        vuln_class="SQL Injection",
        file="app.py",
        line=5,
        snippet="cursor.execute(query)",
        confidence="high",
        source_scanner="static",
    )


def test_rejection_without_verifiable_evidence_is_downgraded():
    finding = _sqli = _dummy_finding()
    source = b"""
def run_query(user_val):
    query = f"SELECT * FROM items WHERE id={user_val}"
    cursor.execute(query)
"""
    # LLM hallucinates that a sanitizer was used
    hallucinated_res = ReasoningResult(
        verdict="rejected",
        confidence=0.9,
        exploitability="none",
        reachability="unreachable",
        evidence=[
            EvidenceItem(file="app.py", line=3, quote_under_200_chars="user_val = sanitize_sql(user_val)")
        ],
        cwe="CWE-89",
        owasp_category="A03:2021 - Injection",
        explanation="Sanitized input.",
        attack_scenario="None.",
        fix_guidance="None.",
    )

    guarded, notes = apply_guardrails(hallucinated_res, finding, source)
    assert guarded.verdict == "uncertain"
    assert any("Rejection guard triggered" in n for n in notes)


def test_rejection_with_verified_evidence_is_accepted():
    finding = _dummy_finding()
    source = b"""
def run_query(user_val):
    safe_val = int(user_val)  # cast guard
    query = f"SELECT * FROM items WHERE id={safe_val}"
    cursor.execute(query)
"""
    valid_rejection = ReasoningResult(
        verdict="rejected",
        confidence=0.95,
        exploitability="none",
        reachability="reachable",
        evidence=[
            EvidenceItem(file="app.py", line=3, quote_under_200_chars="safe_val = int(user_val)")
        ],
        cwe="CWE-89",
        owasp_category="A03:2021 - Injection",
        explanation="Input is guaranteed integer cast, eliminating SQL injection syntax manipulation.",
        attack_scenario="No SQL syntax injection is possible through an integer cast.",
        fix_guidance="Cast or parameterize inputs.",
    )

    guarded, notes = apply_guardrails(valid_rejection, finding, source)
    assert guarded.verdict == "rejected"
    assert any("Rejection guard passed" in n for n in notes)


def test_consistency_guard_resolves_unreachable_confirmed():
    finding = _dummy_finding()
    source = b"cursor.execute(query)"
    inconsistent_res = ReasoningResult(
        verdict="confirmed",
        confidence=0.88,
        exploitability="high",
        reachability="unreachable",
        cwe="CWE-89",
        owasp_category="A03:2021 - Injection",
        explanation="Exploitable SQLi.",
        attack_scenario="Attacker sends payload.",
        fix_guidance="Parameterize query.",
    )

    guarded, notes = apply_guardrails(inconsistent_res, finding, source)
    assert guarded.reachability == "unknown"
    assert any("Inconsistency" in n for n in notes)
