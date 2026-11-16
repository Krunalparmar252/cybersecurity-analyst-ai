"""Local CWE knowledge base interface (Phase 5).

Loads and retrieves CWE guidance, typical attack impact, mitigations, and safe
code idioms from analyst/reasoning/knowledge/cwe.json without any runtime network calls.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional

_KNOWLEDGE_DIR = Path(__file__).resolve().parent / "knowledge"
_CWE_JSON_PATH = _KNOWLEDGE_DIR / "cwe.json"

_RULE_TO_CWE: dict[str, str] = {
    "SQLI-001": "CWE-89",
    "CMDINJ-001": "CWE-78",
    "CMDINJ-002": "CWE-78",
    "PATHTRAV-001": "CWE-22",
    "PATHTRAV-002": "CWE-22",
    "DESER-001": "CWE-502",
    "DESER-002": "CWE-502",
    "DESER-003": "CWE-502",
    "SSRF-001": "CWE-918",
    "XSS-001": "CWE-79",
    "XSS-002": "CWE-79",
    "XSS-003": "CWE-79",
    "XSS-004": "CWE-79",
    "REDIR-001": "CWE-601",
    "SECRET-001": "CWE-798",
    "SECRET-002": "CWE-798",
    "SECRET-003": "CWE-798",
    "SECRET-004": "CWE-798",
    "SECRET-005": "CWE-798",
    "SECRET-006": "CWE-798",
    "SECRET-007": "CWE-798",
    "SECRET-008": "CWE-798",
    "AUTH-001": "CWE-287",
    "AUTH-002": "CWE-287",
    "AUTH-003": "CWE-307",
    "AUTH-004": "CWE-312",
    "AUTH-005": "CWE-384",
    "AUTH-006": "CWE-614",
    "CRYPTO-001": "CWE-328",
    "CRYPTO-002": "CWE-327",
    "CRYPTO-003": "CWE-338",
    "TLS-001": "CWE-295",
    "CONFIG-001": "CWE-489",
    "CONFIG-002": "CWE-614",
    "JWT-001": "CWE-347",
    "CORS-001": "CWE-942",
    "XXE-001": "CWE-611",
    "SSTI-001": "CWE-1336",
    "ZIPSLIP-001": "CWE-22",
}

_CACHE: Optional[dict[str, dict[str, Any]]] = None


def get_cwe_database() -> dict[str, dict[str, Any]]:
    """Return the full CWE knowledge dictionary."""
    global _CACHE
    if _CACHE is None:
        if _CWE_JSON_PATH.exists():
            with open(_CWE_JSON_PATH, "r", encoding="utf-8") as f:
                _CACHE = json.load(f)
        else:
            _CACHE = {}
    return _CACHE


def get_cwe_for_rule(rule_id: str) -> str:
    """Return the standard CWE ID for a given rule_id."""
    return _RULE_TO_CWE.get(rule_id, "CWE-200")


def get_knowledge_for_cwe(cwe_id: str) -> Optional[dict[str, Any]]:
    """Return the structured knowledge base entry for a CWE ID."""
    db = get_cwe_database()
    return db.get(cwe_id)


def get_knowledge_for_rule(rule_id: str) -> Optional[dict[str, Any]]:
    """Convenience helper to retrieve the CWE entry directly for a rule_id."""
    cwe_id = get_cwe_for_rule(rule_id)
    return get_knowledge_for_cwe(cwe_id)
