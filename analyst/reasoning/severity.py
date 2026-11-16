"""Deterministic severity calculation matrix (Phase 5).

The LLM provides analytical inputs (exploitability, reachability, evidence),
while final severity is computed DETERMINISTICALLY from rule class, exploitability,
reachability, and scanner corroboration.
"""

from __future__ import annotations

from typing import List, Literal, Optional

# Base severity tiers by vulnerability class family
_CLASS_BASE_SEVERITY: dict[str, str] = {
    # High-impact remote code execution / authentication bypass
    "SQL Injection": "CRITICAL",
    "Command Injection": "CRITICAL",
    "Insecure Deserialization": "CRITICAL",
    "Authentication Bypass": "CRITICAL",
    "XML External Entity (XXE)": "CRITICAL",
    "Server-Side Template Injection": "CRITICAL",

    # High-impact access control / boundary traversal
    "Server-Side Request Forgery": "HIGH",
    "Path Traversal": "HIGH",
    "Broken JWT": "HIGH",
    "Zip Slip": "HIGH",

    # Client-side and policy violations
    "Cross-Site Scripting": "MEDIUM",
    "Open Redirect": "MEDIUM",
    "Permissive CORS": "MEDIUM",
    "Insecure TLS": "MEDIUM",
    "Weak Cryptography": "MEDIUM",
    "Insecure Session Management": "MEDIUM",
    "Insecure Cookie Flags": "MEDIUM",
    "Weak Password Hashing": "HIGH",

    # Secret exposure
    "Hardcoded Secrets": "HIGH",

    # Configuration hygiene
    "Debug Mode Enabled": "LOW",
    "Security Misconfiguration": "LOW",
}

# Rule-specific overrides where a specific rule warrants a higher or lower base
_RULE_BASE_OVERRIDE: dict[str, str] = {
    "SECRET-001": "HIGH",     # AWS Access Key
    "SECRET-002": "HIGH",     # AWS Secret Key
    "SECRET-003": "HIGH",     # GitHub Personal Access Token
    "SECRET-004": "HIGH",     # Slack Token
    "SECRET-005": "MEDIUM",   # Generic High-Entropy String
    "SECRET-006": "MEDIUM",   # High-Entropy Hex/B64 String
    "SECRET-007": "CRITICAL", # RSA Private Key
    "SECRET-008": "MEDIUM",   # Unredacted .env commit
    "AUTH-001": "CRITICAL",   # Missing auth on admin route
    "AUTH-002": "CRITICAL",   # Hardcoded admin credentials
    "AUTH-003": "MEDIUM",     # Missing rate limit
    "AUTH-004": "HIGH",       # Plaintext password storage
    "AUTH-005": "MEDIUM",     # Session fixation
    "AUTH-006": "MEDIUM",     # Missing HttpOnly/Secure flags
    "CONFIG-001": "LOW",      # Flask debug=True
    "CONFIG-002": "LOW",      # Missing security headers
}

_TIER_RANKS = {
    "NONE": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}
_RANK_TO_TIER = {0: "NONE", 1: "LOW", 2: "MEDIUM", 3: "HIGH", 4: "CRITICAL"}


def compute_severity(
    vuln_class: str,
    rule_id: str,
    exploitability: Literal["none", "low", "medium", "high"],
    reachability: Literal["reachable", "unreachable", "unknown"],
    corroborated_by: Optional[List[str]] = None,
    verdict: Literal["confirmed", "rejected", "uncertain"] = "confirmed",
) -> str:
    """Compute deterministic severity tier: CRITICAL, HIGH, MEDIUM, LOW, or NONE.

    Matrix logic:
    1. If verdict is 'rejected', severity is strictly 'NONE'.
    2. Base tier is looked up from rule-specific override or vuln_class.
    3. Exploitability adjustment:
       - 'high': +0 (or +1 if corroborated and baseline < CRITICAL)
       - 'medium': +0
       - 'low': -1 tier
       - 'none': forced to 'LOW' (or 'NONE' if reachability is unreachable)
    4. Reachability adjustment:
       - 'reachable': +0
       - 'unknown': +0
       - 'unreachable': capped at 'LOW'
    5. Corroboration adjustment:
       - Multi-scanner confirmation (>=1 external scanner) ensures finding cannot drop
         below MEDIUM if base was HIGH or CRITICAL.
    """
    if verdict == "rejected":
        return "NONE"

    base_tier = _RULE_BASE_OVERRIDE.get(rule_id, _CLASS_BASE_SEVERITY.get(vuln_class, "MEDIUM"))
    rank = _TIER_RANKS.get(base_tier, 2)

    # Exploitability shift
    if exploitability == "high":
        # If corroborated by multiple scanners and exploitability is high, bump up if room
        if corroborated_by and len(corroborated_by) >= 1 and rank < 4 and base_tier == "HIGH":
            rank += 1
    elif exploitability == "low":
        rank = max(1, rank - 1)
    elif exploitability == "none":
        rank = 1

    # Reachability capping
    if reachability == "unreachable":
        rank = min(rank, 1)

    # Multi-scanner floor
    if corroborated_by and len(corroborated_by) >= 1 and reachability != "unreachable":
        if _TIER_RANKS.get(base_tier, 2) >= 3:
            rank = max(rank, 2)  # High/Critical findings corroborated by Semgrep/Bandit stay >= MEDIUM

    return _RANK_TO_TIER.get(rank, "MEDIUM")
