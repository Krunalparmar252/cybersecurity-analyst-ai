"""Deterministic patch templates for Hardcoded Secrets (SECRET-001 through SECRET-007)."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Optional

from analyst.common.types import CandidateFinding
from analyst.patching.base import (
    PatchResult,
    PatchTemplate,
    detect_line_ending,
    generate_unified_diff,
    insert_js_import,
    insert_python_import,
)

_SECRET_ASSIGN_PY = re.compile(
    r"""^(\s*)([A-Za-z_]\w*)\s*(:\s*[\w\[\], ]+\s*)?=\s*(["'])(.+?)\4\s*(#.*)?$"""
)
_SECRET_ASSIGN_JS = re.compile(
    r"""^(\s*)(?:const|let|var)\s+([A-Za-z_]\w*)\s*(:\s*[\w\[\], ]+\s*)?=\s*(["'])(.+?)\4\s*(;)?\s*(//.*)?$"""
)

_SECRET_RULE_IDS = [
    "SECRET-001",
    "SECRET-002",
    "SECRET-003",
    "SECRET-004",
    "SECRET-005",
    "SECRET-006",
    "SECRET-007",
]


def _append_to_env_example(var_name: str) -> None:
    """Safely append VAR_NAME= to .env.example without creating or touching .env."""
    try:
        env_ex = Path(".env.example")
        if env_ex.exists():
            existing = env_ex.read_text(encoding="utf-8")
            if f"{var_name}=" not in existing:
                with env_ex.open("a", encoding="utf-8") as f:
                    if existing and not existing.endswith("\n"):
                        f.write("\n")
                    f.write(f"{var_name}=\n")
        else:
            env_ex.write_text(f"{var_name}=\n", encoding="utf-8")
    except Exception:
        pass


def _redact_diff(diff_text: str) -> str:
    """Scrub potential raw secrets from diff."""
    # Scrub secret string values across all lines
    return re.sub(
        r"""(["'])(?:AKIA[0-9A-Z]{16}|ghp_[0-9a-zA-Z]{36}|xox[baprs]-[0-9a-zA-Z]{10,48}|ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{10,})?|-----BEGIN[^\n"']+|[A-Za-z0-9+/=_-]{16,})\1""",
        r'"[REDACTED_SECRET]"',
        diff_text,
    )


class SecretsPythonTemplate(PatchTemplate):
    """Replaces hardcoded secrets with os.environ lookups in Python."""

    rule_ids = _SECRET_RULE_IDS
    languages = ["python"]
    description = "Extracts hardcoded credentials into os.environ[] environment variables and updates .env.example."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_SECRET_ASSIGN_PY.match(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        m = _SECRET_ASSIGN_PY.match(line)
        if not m:
            return None

        indent, var, annotation, quote, raw_secret, comment = m.groups()
        env_var_name = re.sub(r"\W", "_", var).upper()
        if not env_var_name.endswith(("_KEY", "_SECRET", "_TOKEN", "_PWD", "_PASSWORD")):
            env_var_name = f"{env_var_name}_SECRET"

        _append_to_env_example(env_var_name)

        replacement_lines = [
            f"{indent}# Secret moved to environment variable. Rotate previous credential immediately.",
            f'{indent}{var} = os.environ["{env_var_name}"]',
        ]

        target_lines = list(lines)
        target_lines[idx] = "\n".join(replacement_lines)
        target_lines = insert_python_import(target_lines, "import os", "os")

        flattened = []
        for l in target_lines:
            flattened.extend(l.split("\n"))

        new_content = line_ending.join(flattened)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        raw_diff = generate_unified_diff(content, new_content, finding.file, n=0)
        clean_diff = _redact_diff(raw_diff)

        return PatchResult(
            new_content=new_content,
            patch_diff=clean_diff,
            required_imports=["import os"],
            explanation=f"Replaced hardcoded secret literal with os.environ['{env_var_name}'] lookup and registered key in .env.example.",
            needs_review_note="Rotate the exposed secret key immediately; committed value is compromised.",
            target_file=finding.file,
        )


class SecretsJSTSTemplate(PatchTemplate):
    """Replaces hardcoded secrets with process.env lookups in JavaScript and TypeScript."""

    rule_ids = _SECRET_RULE_IDS
    languages = ["javascript", "typescript"]
    description = "Extracts hardcoded credentials into process.env environment variables and updates .env.example."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_SECRET_ASSIGN_JS.match(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        m = _SECRET_ASSIGN_JS.match(line)
        if not m:
            return None

        indent, var, annotation, quote, raw_secret, semi, comment = m.groups()
        env_var_name = re.sub(r"\W", "_", var).upper()
        if not env_var_name.endswith(("_KEY", "_SECRET", "_TOKEN", "_PWD", "_PASSWORD")):
            env_var_name = f"{env_var_name}_SECRET"

        _append_to_env_example(env_var_name)

        semicolon = semi or ";"
        replacement_lines = [
            f"{indent}// Secret moved to environment variable. Rotate previous credential immediately.",
            f"{indent}const {var} = process.env.{env_var_name}{semicolon}",
        ]

        target_lines = list(lines)
        target_lines[idx] = "\n".join(replacement_lines)

        flattened = []
        for l in target_lines:
            flattened.extend(l.split("\n"))

        new_content = line_ending.join(flattened)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        raw_diff = generate_unified_diff(content, new_content, finding.file, n=0)
        clean_diff = _redact_diff(raw_diff)

        return PatchResult(
            new_content=new_content,
            patch_diff=clean_diff,
            explanation=f"Replaced hardcoded credential with process.env.{env_var_name} and added entry to .env.example.",
            needs_review_note="Rotate the exposed secret key immediately; committed value is compromised.",
            target_file=finding.file,
        )

