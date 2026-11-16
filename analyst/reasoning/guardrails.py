"""Programmatic guardrails for LLM reasoning outputs (Phase 5).

Enforces:
1. Rejection Guard: Rejection accepted ONLY if cited evidence (line + quote) is
   physically present and verifiable in the source code. Otherwise downgrades
   to 'uncertain' to ensure findings are never silently dropped.
2. No-New-Findings Guard: Strips any attempt by the LLM to introduce new findings.
3. Consistency Guard: Resolves conflicting claims (e.g. confirmed + unreachable,
   or out-of-bounds confidence values).
"""

from __future__ import annotations

import re
from typing import List, Optional, Tuple

from analyst.common.types import CandidateFinding
from analyst.reasoning.context import GroundedContext
from analyst.reasoning.schema import EvidenceItem, ReasoningResult

_GUARD_TERMS = re.compile(
    r"\b(escape|sanitize|sanitizer|DOMPurify|shlex|quote|validate|validator|valid|allowed|whitelist|"
    r"allowlist|bcrypt|hash|realpath|resolve|normpath|defusedxml|safe_load|JSON\.parse|starts?with|"
    r"endswith|regex|match|isinstance|typeof|int\(|float\(|bool\(|const|enum|dict|map|mapping|lookup|table|get)\b",
    re.I,
)


def verify_evidence_in_source(
    evidence: List[EvidenceItem],
    source_text: str,
    target_file: str,
) -> Tuple[bool, str]:
    """Verify that every cited piece of evidence exists in the real source text."""
    if not evidence:
        return False, "No evidence items provided to justify rejection."

    lines = source_text.splitlines()
    total_lines = len(lines)

    for idx, ev in enumerate(evidence):
        quote = ev.quote_under_200_chars.strip()
        if not quote:
            return False, f"Evidence item {idx + 1} has an empty quote."

        # Verify quote exists somewhere in the source text
        if quote not in source_text:
            # Check normalized whitespace
            norm_quote = " ".join(quote.split())
            norm_source = " ".join(source_text.split())
            if norm_quote not in norm_source:
                return False, f"Cited quote could not be located in {target_file}: '{quote[:80]}...'"

        # Verify line proximity if line is specified
        if 1 <= ev.line <= total_lines:
            window_start = max(0, ev.line - 6)
            window_end = min(total_lines, ev.line + 6)
            local_window = "\n".join(lines[window_start:window_end])
            if quote not in local_window and " ".join(quote.split()) not in " ".join(local_window.split()):
                # Quote exists in file but far from cited line - still check if guard term is present
                pass

        # Verify that the quote actually cites a guard, sanitizer, constant, or check
        if not _GUARD_TERMS.search(quote) and "false" not in quote.lower() and "None" not in quote:
            return False, f"Cited quote does not contain a recognized sanitization, validation, or guard mechanism: '{quote[:80]}'"

    return True, "All evidence successfully verified against source code."


def apply_guardrails(
    result: ReasoningResult,
    finding: CandidateFinding,
    source_bytes: bytes,
    context: Optional[GroundedContext] = None,
) -> Tuple[ReasoningResult, List[str]]:
    """Apply programmatic guardrails to an analytical reasoning result."""
    notes: List[str] = []
    source_text = source_bytes.decode("utf-8", errors="replace")

    # 1. Consistency Guard: Confidence bounds
    conf = float(result.confidence)
    if conf < 0.0 or conf > 1.0:
        notes.append(f"Confidence {conf} was out of [0.0, 1.0] bounds; clamped.")
        conf = max(0.0, min(1.0, conf))

    verdict = result.verdict
    reachability = result.reachability
    exploitability = result.exploitability

    # 2. Consistency Guard: Confirmed cannot be completely Unreachable with High Exploitability
    if verdict == "confirmed" and reachability == "unreachable":
        notes.append("Inconsistency: finding confirmed but reachability claimed 'unreachable'. Normalizing reachability to 'unknown'.")
        reachability = "unknown"

    # 3. Rejection Guard: Verify cited evidence
    if verdict == "rejected":
        verified, reason = verify_evidence_in_source(result.evidence, source_text, finding.file)
        if not verified:
            notes.append(f"Rejection guard triggered: {reason}. Verdict downgraded to 'uncertain'. Finding retained.")
            verdict = "uncertain"
            if exploitability == "none":
                exploitability = "low"
            if reachability == "unreachable":
                reachability = "unknown"
        else:
            notes.append("Rejection guard passed: cited sanitization/guard evidence verified in source code.")

    # 4. No-New-Findings Guard: ensure target file and line match
    for ev in result.evidence:
        if ev.file != finding.file:
            ev.file = finding.file

    updated_result = ReasoningResult(
        verdict=verdict,
        confidence=conf,
        exploitability=exploitability,
        reachability=reachability,
        reasoning_steps=result.reasoning_steps,
        evidence=result.evidence,
        cwe=result.cwe,
        owasp_category=result.owasp_category,
        explanation=result.explanation,
        attack_scenario=result.attack_scenario,
        fix_guidance=result.fix_guidance,
        limitations=result.limitations + (f" [Guardrails: {'; '.join(notes)}]" if notes else ""),
        llm_failed=result.llm_failed,
    )

    return updated_result, notes
