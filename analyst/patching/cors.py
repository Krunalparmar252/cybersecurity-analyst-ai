"""Deterministic patch templates for CORS Misconfiguration (CORS-001)."""

from __future__ import annotations

import re
from typing import Optional

from analyst.common.types import CandidateFinding
from analyst.patching.base import (
    PatchResult,
    PatchTemplate,
    detect_line_ending,
    generate_unified_diff,
    insert_python_import,
)

_CORS_WILDCARD_PY = re.compile(r"""\borigins\s*=\s*['"]\*['"]""")
_CORS_WILDCARD_JS = re.compile(r"""\borigin\s*:\s*['"]\*['"]""")


class CORSPythonTemplate(PatchTemplate):
    """Replaces wildcard CORS origins combined with credentials in Python (CORS-001)."""

    rule_ids = ["CORS-001"]
    languages = ["python"]
    description = "Replaces insecure wildcard origin with an environment-configured origin allowlist."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        line = lines[idx]
        return bool(_CORS_WILDCARD_PY.search(line) and "supports_credentials" in line)

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        patched_line = _CORS_WILDCARD_PY.sub('origins=os.environ.get("ALLOWED_CORS_ORIGIN", "https://trusted.example.com")', line)

        target_lines = list(lines)
        target_lines[idx] = patched_line
        target_lines = insert_python_import(target_lines, "import os", "os")

        new_content = line_ending.join(target_lines)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            required_imports=["import os"],
            explanation="Replaced wildcard CORS origin with ALLOWED_CORS_ORIGIN environment variable.",
            target_file=finding.file,
        )


class CORSJSTSTemplate(PatchTemplate):
    """Replaces wildcard CORS origins combined with credentials in JS/TS (CORS-001)."""

    rule_ids = ["CORS-001"]
    languages = ["javascript", "typescript"]
    description = "Replaces insecure wildcard origin with an environment-configured origin allowlist."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        line = lines[idx]
        return bool(_CORS_WILDCARD_JS.search(line) and "credentials" in line)

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        patched_line = _CORS_WILDCARD_JS.sub("origin: process.env.ALLOWED_CORS_ORIGIN || 'https://trusted.example.com'", line)

        target_lines = list(lines)
        target_lines[idx] = patched_line

        new_content = line_ending.join(target_lines)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            explanation="Replaced wildcard CORS origin with ALLOWED_CORS_ORIGIN environment variable.",
            target_file=finding.file,
        )

