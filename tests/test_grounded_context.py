"""Unit tests for grounded analytical context generation (Phase 5)."""

from analyst.common.types import CandidateFinding
from analyst.reasoning.context import (
    UNTRUSTED_DELIMITER_END,
    UNTRUSTED_DELIMITER_START,
    build_grounded_context,
    is_test_or_example_file,
)


def test_untrusted_delimiters_and_structure():
    finding = CandidateFinding(
        rule_id="SQLI-001",
        vuln_class="SQL Injection",
        file="routes/users.py",
        line=6,
        snippet='query = f"SELECT * FROM users WHERE name=\'{username}\'"',
        confidence="high",
        source_scanner="static",
        dataflow=[
            {"file": "routes/users.py", "line": 4, "description": "request.args.get('username')"},
            {"file": "routes/users.py", "line": 6, "description": "query formatting sink"},
        ],
        corroborated_by=["semgrep"],
    )
    source = b'''from flask import request
import sqlite3

def get_user():
    username = request.args.get("username")
    conn = sqlite3.connect("db.sqlite")
    query = f"SELECT * FROM users WHERE name='{username}'"
    return conn.execute(query).fetchall()
'''
    ctx = build_grounded_context(finding, source)
    assert ctx.cwe == "CWE-89"
    assert UNTRUSTED_DELIMITER_START in ctx.formatted_user_prompt
    assert UNTRUSTED_DELIMITER_END in ctx.formatted_user_prompt
    assert "### TAINT DATAFLOW TRACE" in ctx.formatted_user_prompt
    assert "request.args.get('username')" in ctx.formatted_user_prompt
    assert "semgrep" in ctx.formatted_user_prompt
    assert ctx.is_test_file is False


def test_raw_secrets_are_redacted_before_prompt():
    raw_secret = "AKIA1234567890EXAMPL"
    finding = CandidateFinding(
        rule_id="SECRET-001",
        vuln_class="Hardcoded Secrets",
        file="config.py",
        line=2,
        snippet=f'AWS_KEY = "{raw_secret}"',
        confidence="high",
        source_scanner="secrets",
    )
    source = f'# Config file\nAWS_KEY = "{raw_secret}"\n'.encode("utf-8")
    ctx = build_grounded_context(finding, source)
    assert raw_secret not in ctx.formatted_user_prompt
    assert raw_secret not in ctx.snippet
    assert raw_secret not in ctx.code_block


def test_is_test_or_example_file():
    assert is_test_or_example_file("tests/test_login.py") is True
    assert is_test_or_example_file("test/unit.js") is True
    assert is_test_or_example_file("demo_app/service.ts") is True
    assert is_test_or_example_file("fixtures/bad.py") is True
    assert is_test_or_example_file("src/controllers/auth.py") is False
    assert is_test_or_example_file("routes/payment.ts") is False
