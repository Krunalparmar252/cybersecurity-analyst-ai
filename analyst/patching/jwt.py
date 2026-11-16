"""Deterministic patch templates for Insecure JWT Authentication (JWT-001)."""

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

_JWT_VERIFY_FALSE_PY = re.compile(
    r"""(\bjwt\.decode)\((.*?)(?:options\s*=\s*\{\s*['"]verify_signature['"]\s*:\s*False\s*\}|verify\s*=\s*False)(.*?)\)"""
)
_JWT_NONE_ALG_JS = re.compile(
    r"""(\bjwt\.verify)\((.*?)algorithms\s*:\s*\[\s*['"]none['"]\s*\](.*)\)"""
)


class JWTPythonTemplate(PatchTemplate):
    """Enforces signature verification and explicit algorithm on PyJWT decode calls (JWT-001)."""

    rule_ids = ["JWT-001"]
    languages = ["python"]
    description = "Enforces JWT signature verification and requires explicit algorithms=['HS256']."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_JWT_VERIFY_FALSE_PY.search(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        m = _JWT_VERIFY_FALSE_PY.search(line)
        if not m:
            return None

        call_name, prefix_args, tail_args = m.groups()
        token_arg = prefix_args.split(",")[0].strip()

        # Re-encode with verified secret and algorithms
        new_call = f'{call_name}({token_arg}, os.environ.get("JWT_SECRET_KEY", "secret"), algorithms=["HS256"])'
        patched_line = line[: m.start()] + new_call + line[m.end() :]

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
            explanation="Enforced JWT cryptographic signature verification and explicit algorithm HS256.",
            target_file=finding.file,
        )


class JWTJSTSTemplate(PatchTemplate):
    """Enforces cryptographic algorithms on jsonwebtoken verify calls in JS/TS (JWT-001)."""

    rule_ids = ["JWT-001"]
    languages = ["javascript", "typescript"]
    description = "Removes insecure 'none' algorithm and requires algorithms: ['HS256']."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_JWT_NONE_ALG_JS.search(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        patched_line = _JWT_NONE_ALG_JS.sub(r"\1(\2algorithms: ['HS256']\3)", line)

        target_lines = list(lines)
        target_lines[idx] = patched_line

        new_content = line_ending.join(target_lines)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            explanation="Replaced insecure algorithm 'none' with 'HS256' to ensure token integrity.",
            target_file=finding.file,
        )

