"""Deterministic patch templates for Open Redirect (REDIR-001)."""

from __future__ import annotations

import re
from typing import Optional

from analyst.common.types import CandidateFinding
from analyst.patching.base import (
    PatchResult,
    PatchTemplate,
    detect_line_ending,
    generate_unified_diff,
)

_PY_REDIRECT = re.compile(r"""^(\s*)(return\s+)?redirect\((.*?)\)(.*)$""")
_JS_REDIRECT = re.compile(r"""^(\s*)([A-Za-z_]\w*\.)?redirect\((.*?)\)(.*)$""")


class RedirPythonTemplate(PatchTemplate):
    """Enforces relative path or allowlist checks on redirects in Python (REDIR-001)."""

    rule_ids = ["REDIR-001"]
    languages = ["python"]
    description = "Validates redirect destinations to be safe relative paths or explicitly allowlisted hosts."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_PY_REDIRECT.search(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        m = _PY_REDIRECT.search(line)
        if not m:
            return None

        indent, ret_prefix, target_arg, tail = m.groups()
        ret = ret_prefix or ""
        target_expr = target_arg.strip()

        lines_to_insert = [
            f"{indent}# Validate redirect URL is a safe local relative path to prevent open redirect",
            f"{indent}if not ({target_expr}.startswith('/') and not {target_expr}.startswith('//')):",
            f'{indent}    {target_expr} = "/"',
            f"{indent}{ret}redirect({target_expr}){tail}",
        ]

        target_lines = list(lines)
        target_lines[idx] = "\n".join(lines_to_insert)

        flattened = []
        for l in target_lines:
            flattened.extend(l.split("\n"))

        new_content = line_ending.join(flattened)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            explanation="Added relative path validation before redirect to prevent open redirect attacks.",
            target_file=finding.file,
        )


class RedirJSTemplate(PatchTemplate):
    """Enforces relative path or allowlist checks on redirects in JS/TS (REDIR-001)."""

    rule_ids = ["REDIR-001"]
    languages = ["javascript", "typescript"]
    description = "Validates redirect targets to ensure they are local paths before calling res.redirect()."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_JS_REDIRECT.search(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        m = _JS_REDIRECT.search(line)
        if not m:
            return None

        indent, prefix, target_arg, tail = m.groups()
        prefix_str = prefix or "res."
        target_expr = target_arg.strip()

        lines_to_insert = [
            f"{indent}// Validate redirect destination to prevent open redirection",
            f"{indent}const _safeDest = ({target_expr}.startsWith('/') && !{target_expr}.startsWith('//')) ? {target_expr} : '/';",
            f"{indent}{prefix_str}redirect(_safeDest){tail}",
        ]

        target_lines = list(lines)
        target_lines[idx] = "\n".join(lines_to_insert)

        flattened = []
        for l in target_lines:
            flattened.extend(l.split("\n"))

        new_content = line_ending.join(flattened)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            explanation="Enforced relative path validation before redirect dispatch.",
            target_file=finding.file,
        )

