"""Deterministic fallback explainer for offline mode and LLM error recovery (Phase 5).

Generates rich, grounded, structured ReasoningResult instances entirely offline
using the CWE knowledge base, AST findings, taint dataflow traces, and scanner
corroborations without requiring any network access or LLM API keys.
"""

from __future__ import annotations

from typing import Optional

from analyst.common.redact import scrub_text
from analyst.common.types import CandidateFinding
from analyst.reasoning.context import GroundedContext, build_grounded_context
from analyst.reasoning.knowledge import get_cwe_for_rule, get_knowledge_for_rule
from analyst.reasoning.schema import EvidenceItem, ReasoningResult, ReasoningStep

_CLASS_EXPLOITABILITY: dict[str, str] = {
    "SQL Injection": "high",
    "Command Injection": "high",
    "Insecure Deserialization": "high",
    "XML External Entity (XXE)": "high",
    "Server-Side Template Injection": "high",
    "Server-Side Request Forgery": "high",
    "Path Traversal": "medium",
    "Broken JWT": "medium",
    "Cross-Site Scripting": "medium",
    "Open Redirect": "medium",
    "Hardcoded Secrets": "medium",
    "Authentication Bypass": "high",
    "Weak Password Hashing": "medium",
    "Insecure TLS": "low",
    "Permissive CORS": "low",
    "Weak Cryptography": "medium",
    "Security Misconfiguration": "low",
    "Debug Mode Enabled": "low",
}

_BASE_CONFIDENCE = {
    "high": 0.95,
    "medium": 0.85,
    "low": 0.70,
}


def generate_deterministic_reasoning(
    finding: CandidateFinding,
    source_bytes: bytes,
    context: Optional[GroundedContext] = None,
    llm_failed: bool = False,
    trigger_reason: Optional[str] = None,
) -> ReasoningResult:
    """Produce a complete, structured ReasoningResult deterministically."""
    cwe_id = get_cwe_for_rule(finding.rule_id)
    cwe_info = get_knowledge_for_rule(finding.rule_id) or {}

    base_conf = _BASE_CONFIDENCE.get(str(finding.confidence).lower(), 0.85)
    corroboration = getattr(finding, "corroborated_by", [])
    if corroboration:
        base_conf = min(1.0, base_conf + 0.05 * len(corroboration))

    exploitability = _CLASS_EXPLOITABILITY.get(finding.vuln_class, "medium")
    reachability = "reachable"

    # Assemble reasoning steps from dataflow if available
    reasoning_steps: list[ReasoningStep] = [
        ReasoningStep(
            step=1,
            line=finding.line,
            claim=f"Rule {finding.rule_id} detected vulnerable AST sink pattern for {finding.vuln_class}.",
        )
    ]

    dataflow = getattr(finding, "dataflow", [])
    if dataflow:
        for idx, step in enumerate(dataflow):
            desc = scrub_text(step.get("description", "Taint propagation step"))
            s_line = step.get("line", finding.line)
            reasoning_steps.append(
                ReasoningStep(
                    step=idx + 2,
                    refers_to_dataflow_index=idx,
                    line=s_line,
                    claim=desc,
                )
            )

    if corroboration:
        reasoning_steps.append(
            ReasoningStep(
                step=len(reasoning_steps) + 1,
                line=finding.line,
                claim=f"Independently corroborated by static analysis scanner(s): {', '.join(corroboration)}.",
            )
        )

    # Evidence
    safe_snippet = scrub_text(finding.snippet)[:190]
    evidence = [
        EvidenceItem(
            file=finding.file,
            line=finding.line,
            quote_under_200_chars=safe_snippet,
        )
    ]

    # Description and explanation
    cwe_desc = cwe_info.get("description", "Vulnerable code construct detected.")
    explanation = f"{cwe_desc} Line {finding.line} directly handles untrusted input without verified sanitization."

    # Attack scenario
    typical_impact = cwe_info.get("typical_impact", "Unauthorized manipulation of application state.")
    attack_scenario = (
        f"An attacker provides crafted payloads to target endpoint parameters. "
        f"Because input reaches the sensitive sink without sufficient validation, {typical_impact.lower()} "
        f"This allows unauthorized privilege escalation or data exposure."
    )

    # Fix guidance
    mitigations = cwe_info.get("common_mitigations", ["Sanitize or parameterize all untrusted inputs."])
    lang = "python" if finding.file.endswith(".py") else "typescript" if finding.file.endswith(".ts") else "javascript"
    safe_idioms = cwe_info.get("safe_code_idioms", {})
    idiom_example = safe_idioms.get(lang, "")
    fix_guidance = "; ".join(mitigations)
    if idiom_example:
        fix_guidance += f" Recommended pattern: `{idiom_example}`"

    limitations = (
        f"Deterministic rule and CWE knowledge base analysis (offline mode). "
        f"Trigger: {trigger_reason or 'deterministic_engine'}."
    )

    return ReasoningResult(
        verdict="confirmed",
        confidence=round(base_conf, 3),
        exploitability=exploitability,  # type: ignore[arg-type]
        reachability=reachability,      # type: ignore[arg-type]
        reasoning_steps=reasoning_steps,
        evidence=evidence,
        cwe=cwe_id,
        owasp_category=cwe_info.get("owasp_category", "A03:2021 - Injection"),
        explanation=explanation,
        attack_scenario=attack_scenario,
        fix_guidance=fix_guidance,
        limitations=limitations,
        llm_failed=llm_failed,
    )
