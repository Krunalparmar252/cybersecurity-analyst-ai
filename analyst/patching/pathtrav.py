"""Deterministic patch templates for Path Traversal (PATHTRAV-001, PATHTRAV-002)."""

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

_PY_OPEN_PATH = re.compile(r"""^(\s*)([A-Za-z_]\w*\s*=\s*)?open\((.*?)\)(.*)$""")
_JS_FS_READ = re.compile(r"""(\bfs\.(?:readFile|readFileSync|createReadStream))\((.*?)\)(.*)$""")


class PathTravPythonTemplate(PatchTemplate):
    """Enforces directory containment checks on file opens (PATHTRAV-001)."""

    rule_ids = ["PATHTRAV-001"]
    languages = ["python"]
    description = "Validates resolved target paths against an allowed base directory using os.path.realpath()."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_PY_OPEN_PATH.search(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        m = _PY_OPEN_PATH.search(line)
        if not m:
            return None

        indent, assign_prefix, open_args, tail = m.groups()
        prefix = assign_prefix or ""
        open_arg_parts = [a.strip() for a in open_args.split(",")]
        file_arg = open_arg_parts[0]
        extra_open_args = f", {', '.join(open_arg_parts[1:])}" if len(open_arg_parts) > 1 else ""

        # Safe sanitize variable
        safe_var = "_safe_path"
        lines_to_insert = [
            f"{indent}{safe_var} = os.path.realpath({file_arg})",
            f"{indent}if not {safe_var}.startswith(os.path.realpath('.')):",
            f'{indent}    raise PermissionError("Access denied: path traversal attempt detected")',
            f"{indent}{prefix}open({safe_var}{extra_open_args}){tail}",
        ]

        target_lines = list(lines)
        target_lines[idx] = "\n".join(lines_to_insert)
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
            explanation="Added canonical path validation using os.path.realpath() to prevent path traversal.",
            target_file=finding.file,
        )


class PathTravJSTSTemplate(PatchTemplate):
    """Enforces directory containment checks on file read operations in JS/TS (PATHTRAV-002)."""

    rule_ids = ["PATHTRAV-002"]
    languages = ["javascript", "typescript"]
    description = "Sanitizes file path access using path.resolve() and path.basename() containment verification."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_JS_FS_READ.search(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        indent = re.match(r"^\s*", line).group(0)

        m = _JS_FS_READ.search(line)
        if not m:
            return None

        call_name, args_str, tail = m.groups()
        args = [a.strip() for a in args_str.split(",")]
        file_arg = args[0]
        remaining_args = f", {', '.join(args[1:])}" if len(args) > 1 else ""

        lines_to_insert = [
            f"{indent}const _safeTarget = path.resolve({file_arg});",
            f"{indent}if (!_safeTarget.startsWith(path.resolve('.'))) {{",
            f"{indent}    throw new Error('Access denied: path traversal attempt detected');",
            f"{indent}}}",
            f"{indent}{call_name}(_safeTarget{remaining_args}){tail}",
        ]

        target_lines = list(lines)
        target_lines[idx] = "\n".join(lines_to_insert)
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
            explanation="Added path containment verification using path.resolve() to prevent directory traversal.",
            target_file=finding.file,
        )

