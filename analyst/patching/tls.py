"""Deterministic patch templates for Insecure TLS Configuration (TLS-001)."""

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

_TLS_VERIFY_FALSE_PY = re.compile(r"""\bverify\s*=\s*False\b""")
_SSL_UNVERIFIED_PY = re.compile(r"""ssl\._create_unverified_context\(\)""")

_TLS_REJECT_UNAUTH_JS = re.compile(r"""\brejectUnauthorized\s*:\s*false\b""", re.I)
_NODE_TLS_REJECT_ZERO_JS = re.compile(r"""process\.env\.NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]0['"]""")


class TLSPythonTemplate(PatchTemplate):
    """Enforces strict TLS certificate verification in Python (TLS-001)."""

    rule_ids = ["TLS-001"]
    languages = ["python"]
    description = "Enforces TLS verification by setting verify=True and removing unverified SSL contexts."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        line = lines[idx]
        return bool(_TLS_VERIFY_FALSE_PY.search(line) or _SSL_UNVERIFIED_PY.search(line))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        target_lines = list(lines)

        patched_line = _TLS_VERIFY_FALSE_PY.sub("verify=True", line)
        patched_line = _SSL_UNVERIFIED_PY.sub("ssl.create_default_context()", patched_line)

        target_lines[idx] = patched_line

        new_content = line_ending.join(target_lines)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            explanation="Re-enabled strict TLS certificate verification (verify=True).",
            target_file=finding.file,
        )


class TLSJSTSTemplate(PatchTemplate):
    """Enforces strict TLS certificate verification in JS/TS (TLS-001)."""

    rule_ids = ["TLS-001"]
    languages = ["javascript", "typescript"]
    description = "Enforces rejectUnauthorized: true on HTTPS agent configurations."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        line = lines[idx]
        return bool(_TLS_REJECT_UNAUTH_JS.search(line) or _NODE_TLS_REJECT_ZERO_JS.search(line))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        target_lines = list(lines)

        patched_line = _TLS_REJECT_UNAUTH_JS.sub("rejectUnauthorized: true", line)
        patched_line = _NODE_TLS_REJECT_ZERO_JS.sub("process.env.NODE_TLS_REJECT_UNAUTHORIZED = '1'", patched_line)

        target_lines[idx] = patched_line

        new_content = line_ending.join(target_lines)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            explanation="Re-enabled strict TLS certificate verification (rejectUnauthorized: true).",
            target_file=finding.file,
        )

