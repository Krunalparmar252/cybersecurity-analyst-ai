"""Deterministic patch templates for XML External Entity (XXE-001)."""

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

_ET_PARSE_PY = re.compile(r"""\bET\.(?:fromstring|parse)\b""")
_XML_NOENT_JS = re.compile(r"""\bnoent\s*:\s*true\b""", re.I)


class XXEPythonTemplate(PatchTemplate):
    """Replaces unsafe XML parsers with defusedxml in Python (XXE-001)."""

    rule_ids = ["XXE-001"]
    languages = ["python"]
    description = "Substitutes standard library ElementTree with defusedxml to block external entity resolution."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        line = lines[idx]
        return bool(_ET_PARSE_PY.search(line) or "xml.etree" in line)

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()

        target_lines = list(lines)
        replaced_import = False
        for i, l in enumerate(target_lines):
            if "xml.etree.ElementTree" in l:
                target_lines[i] = l.replace("xml.etree.ElementTree", "defusedxml.ElementTree")
                replaced_import = True

        if not replaced_import:
            target_lines = insert_python_import(target_lines, "import defusedxml.ElementTree as ET", "defusedxml")

        new_content = line_ending.join(target_lines)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            required_imports=["import defusedxml.ElementTree as ET"],
            required_dependencies=["defusedxml>=0.7.0"],
            explanation="Replaced standard XML parser with defusedxml to prevent XML External Entity (XXE) expansion.",
            target_file=finding.file,
        )


class XXEJSTSTemplate(PatchTemplate):
    """Disables external entity parsing options in JS/TS XML parsers (XXE-001)."""

    rule_ids = ["XXE-001"]
    languages = ["javascript", "typescript"]
    description = "Disables entity expansion (noent: false) in XML parser options."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_XML_NOENT_JS.search(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        patched_line = _XML_NOENT_JS.sub("noent: false", line)

        target_lines = list(lines)
        target_lines[idx] = patched_line

        new_content = line_ending.join(target_lines)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            explanation="Disabled XML entity expansion (noent: false) to prevent XXE injection.",
            target_file=finding.file,
        )

