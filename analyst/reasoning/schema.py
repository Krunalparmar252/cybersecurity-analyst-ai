"""Structured reasoning schemas for vulnerability analysis (Phase 5).

Provides strict Pydantic models for LLM structured output and deterministic
reasoning results. The rule engine originates ALL findings; the reasoning engine
only confirms, rejects (with verified evidence), scores, and explains.
"""

from __future__ import annotations

from typing import List, Literal, Optional
from pydantic import BaseModel, Field, field_validator


class ReasoningStep(BaseModel):
    """A discrete step in the analytical chain-of-thought."""

    step: int = Field(..., description="1-indexed sequence number of this step.")
    refers_to_dataflow_index: Optional[int] = Field(
        None,
        description="0-indexed step in the candidate finding's dataflow trace, if applicable.",
    )
    line: Optional[int] = Field(
        None,
        description="Source code line number referenced by this reasoning step.",
    )
    claim: str = Field(
        ...,
        min_length=1,
        description="Analytical claim explaining why this step propagates or mitigates risk.",
    )


class EvidenceItem(BaseModel):
    """Concrete evidence citing source code for confirmation or rejection."""

    file: str = Field(..., description="Target file path relative to repo root.")
    line: int = Field(..., ge=1, description="1-indexed line number in the source file.")
    quote_under_200_chars: str = Field(
        ...,
        max_length=200,
        description="Exact quote of the sanitiser, guard, or sink from source code (under 200 chars).",
    )


class ReasoningResult(BaseModel):
    """Strict, grounded reasoning output for a candidate finding."""

    verdict: Literal["confirmed", "rejected", "uncertain"] = Field(
        ...,
        description="confirmed = genuine exploit risk; rejected = false positive with proof; uncertain = insufficient evidence.",
    )
    confidence: float = Field(
        ...,
        ge=0.0,
        le=1.0,
        description="Confidence score between 0.0 and 1.0.",
    )
    exploitability: Literal["none", "low", "medium", "high"] = Field(
        ...,
        description="Degree of ease for an attacker to trigger unintended behavior.",
    )
    reachability: Literal["reachable", "unreachable", "unknown"] = Field(
        ...,
        description="Whether tainted input can feasibly reach the sink from an external surface.",
    )
    reasoning_steps: List[ReasoningStep] = Field(
        default_factory=list,
        description="Step-by-step trace evaluating dataflow, sanitization, and context.",
    )
    evidence: List[EvidenceItem] = Field(
        default_factory=list,
        description="Citations of code evidence supporting the verdict.",
    )
    cwe: str = Field(..., description="CWE identifier, e.g. 'CWE-89'.")
    owasp_category: str = Field(..., description="OWASP Top 10 category, e.g. 'A03:2021 - Injection'.")
    explanation: str = Field(
        ...,
        description="Clear, plain-English summary of root cause and security risk for developers.",
    )
    attack_scenario: str = Field(
        ...,
        description="2-3 sentence realistic walkthrough of how an attacker would exploit this.",
    )
    fix_guidance: str = Field(
        ...,
        description="Remediation guidance explaining the safe idiom or API to use.",
    )
    limitations: str = Field(
        default="None noted.",
        description="What the analysis could not definitively determine from static scope.",
    )
    llm_failed: bool = Field(
        default=False,
        description="True if LLM invocation/schema failed and deterministic fallback was used.",
    )

    @field_validator("confidence", mode="before")
    @classmethod
    def clamp_confidence(cls, v: object) -> float:
        try:
            val = float(v)  # type: ignore[arg-type]
            if val < 0.0:
                return 0.0
            if val > 1.0:
                return 1.0
            return round(val, 3)
        except Exception:
            return 0.5

    def to_dict(self) -> dict:
        return self.model_dump()
