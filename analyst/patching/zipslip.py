"""Deterministic patch templates for Zip Slip Path Traversal (ZIPSLIP-001)."""

from __future__ import annotations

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

_EXTRACTALL_PY = re.compile(r"""^(\s*)([A-Za-z_]\w*)\.extractall\((.*?)\)(.*)$""")
_EXTRACTALLTO_JS = re.compile(r"""^(\s*)([A-Za-z_]\w*)\.extractAllTo\((.*?)\)(.*)$""")


class ZipSlipPythonTemplate(PatchTemplate):
    """Enforces target directory containment verification for archive extraction in Python (ZIPSLIP-001)."""

    rule_ids = ["ZIPSLIP-001"]
    languages = ["python"]
    description = "Inspects each archive member path with os.path.realpath() to prevent Zip Slip directory escapes."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_EXTRACTALL_PY.match(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        m = _EXTRACTALL_PY.match(line)
        if not m:
            return None

        indent, archive_var, dest_arg, tail = m.groups()
        target_dir = dest_arg.strip() or "'.'"

        validation_lines = [
            f"{indent}# Validate archive members to prevent Zip Slip path traversal",
            f"{indent}_dest_dir = os.path.realpath({target_dir})",
            f"{indent}_members = {archive_var}.getmembers() if hasattr({archive_var}, 'getmembers') else {archive_var}.infolist()",
            f"{indent}for _m in _members:",
            f"{indent}    _m_name = getattr(_m, 'name', getattr(_m, 'filename', ''))",
            f"{indent}    if not os.path.realpath(os.path.join(_dest_dir, _m_name)).startswith(_dest_dir):",
            f'{indent}        raise PermissionError(f"Zip slip path traversal attempt detected: {{_m_name}}")',
            f"{indent}{archive_var}.extractall({dest_arg}){tail}",
        ]

        target_lines = list(lines)
        target_lines[idx] = "\n".join(validation_lines)
        target_lines = insert_python_import(target_lines, "import os", "os")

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
            required_imports=["import os"],
            explanation="Added pre-extraction member path canonicalization to prevent Zip Slip directory escapes.",
            target_file=finding.file,
            helper_added=True,
        )


class ZipSlipJSTSTemplate(PatchTemplate):
    """Enforces target directory containment verification for archive extraction in JS/TS (ZIPSLIP-001)."""

    rule_ids = ["ZIPSLIP-001"]
    languages = ["javascript", "typescript"]
    description = "Validates zip entry filenames against target directory path prior to extractAllTo."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_EXTRACTALLTO_JS.match(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        m = _EXTRACTALLTO_JS.match(line)
        if not m:
            return None

        indent, zip_var, args_str, tail = m.groups()
        args = [a.strip() for a in args_str.split(",")]
        dest_dir = args[0] if args else "'.'"
        extra_args = f", {', '.join(args[1:])}" if len(args) > 1 else ""

        validation_lines = [
            f"{indent}// Validate archive entry paths to prevent Zip Slip vulnerability",
            f"{indent}const _resolvedDest = path.resolve({dest_dir});",
            f"{indent}{zip_var}.getEntries().forEach(_entry => {{",
            f"{indent}    const _entryTarget = path.resolve(_resolvedDest, _entry.entryName);",
            f"{indent}    if (!_entryTarget.startsWith(_resolvedDest)) {{",
            f"{indent}        throw new Error(`Zip slip path traversal detected in entry: ${{_entry.entryName}}`);",
            f"{indent}    }}",
            f"{indent}}});",
            f"{indent}{zip_var}.extractAllTo(_resolvedDest{extra_args}){tail}",
        ]

        target_lines = list(lines)
        target_lines[idx] = "\n".join(validation_lines)
        target_lines = insert_js_import(target_lines, "const path = require('path');", "path")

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
            required_imports=["const path = require('path');"],
            explanation="Added entry target verification using path.resolve() before archive extraction.",
            target_file=finding.file,
            helper_added=True,
        )

