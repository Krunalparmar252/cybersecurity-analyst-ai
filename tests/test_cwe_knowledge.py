"""Unit tests for the CWE Knowledge Base (Phase 5)."""

from analyst.reasoning.knowledge import (
    get_cwe_database,
    get_cwe_for_rule,
    get_knowledge_for_cwe,
    get_knowledge_for_rule,
)


def test_database_loads_completely():
    db = get_cwe_database()
    assert len(db) >= 20
    assert "CWE-89" in db
    assert "CWE-78" in db
    assert "CWE-79" in db
    assert "CWE-502" in db
    assert "CWE-918" in db
    assert "CWE-798" in db


def test_rule_to_cwe_mapping():
    assert get_cwe_for_rule("SQLI-001") == "CWE-89"
    assert get_cwe_for_rule("CMDINJ-001") == "CWE-78"
    assert get_cwe_for_rule("SSRF-001") == "CWE-918"
    assert get_cwe_for_rule("SECRET-001") == "CWE-798"
    assert get_cwe_for_rule("AUTH-004") == "CWE-312"


def test_knowledge_entry_structure():
    entry = get_knowledge_for_cwe("CWE-89")
    assert entry is not None
    assert entry["cwe_id"] == "CWE-89"
    assert "Injection" in entry["owasp_category"]
    assert "Parameterized" in "; ".join(entry["common_mitigations"]) or "parameterized" in "; ".join(entry["common_mitigations"]).lower()
    assert "python" in entry["safe_code_idioms"]
    assert "javascript" in entry["safe_code_idioms"]


def test_get_knowledge_for_rule():
    info = get_knowledge_for_rule("XSS-002")
    assert info is not None
    assert info["cwe_id"] == "CWE-79"
    assert "Cross-Site Scripting" in info["name"]
