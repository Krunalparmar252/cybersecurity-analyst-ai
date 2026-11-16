"""Deterministic patch templates for Command Injection (CMDINJ-001, CMDINJ-002)."""

from __future__ import annotations

import re
import shlex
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

_OS_SYSTEM = re.compile(r"""^(\s*)os\.system\(\s*f(["'])(.*?)\2\s*\)(.*)$""")
_SUBPROCESS_SHELL_TRUE = re.compile(r"""^(\s*)subprocess\.(run|Popen|call|check_output)\(\s*f(["'])(.*?)\3\s*,\s*(.*?shell\s*=\s*True.*?)\)(.*)$""")
_EXEC_TEMPLATE = re.compile(r"""(\b(?:child_process\.)?exec(?:Sync)?)\(\s*`([^`]+)`(.*)$""")


class CMDINJPythonTemplate(PatchTemplate):
    """Replaces os.system() and subprocess(..., shell=True) with safe argument list execution (CMDINJ-001)."""

    rule_ids = ["CMDINJ-001"]
    languages = ["python"]
    description = "Converts shell-interpolated command strings to subprocess.run([...], shell=False) with discrete argument lists."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        line = lines[idx]
        # os.system return code semantics (int) differ from subprocess.run (CompletedProcess),
        # so os.system requires manual review rather than auto-patching.
        return bool(_SUBPROCESS_SHELL_TRUE.search(line))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        target_lines = list(lines)

        m_os = _OS_SYSTEM.search(line)
        if m_os:
            indent, quote, cmd_body, tail = m_os.groups()
            # Split constant parts and extract variables
            # E.g. "ping -c 1 {host}" -> ["ping", "-c", "1", host]
            tokens = []
            # Tokenize around {var}
            parts = re.split(r"\{([^{}]+)\}", cmd_body)
            args_list: list[str] = []
            for i, part in enumerate(parts):
                if i % 2 == 0:
                    # Constant text
                    split_const = shlex.split(part)
                    for c in split_const:
                        args_list.append(f'"{c}"')
                else:
                    # Variable expression
                    var_expr = part.strip()
                    if not re.fullmatch(r"[A-Za-z_][\w\.\[\]]*", var_expr):
                        return None
                    args_list.append(var_expr)

            args_repr = f"[{', '.join(args_list)}]"
            replacement = f"{indent}subprocess.run({args_repr}, shell=False, check=True){tail}"
            target_lines[idx] = replacement
            target_lines = insert_python_import(target_lines, "import subprocess", "subprocess")

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                required_imports=["import subprocess"],
                explanation="Replaced os.system() shell execution with subprocess.run([...], shell=False).",
                target_file=finding.file,
            )

        m_sub = _SUBPROCESS_SHELL_TRUE.search(line)
        if m_sub:
            indent, method, quote, cmd_body, args_tail, tail = m_sub.groups()
            # Replace shell=True with shell=False
            fixed_args = re.sub(r"shell\s*=\s*True", "shell=False", args_tail)

            parts = re.split(r"\{([^{}]+)\}", cmd_body)
            args_list = []
            for i, part in enumerate(parts):
                if i % 2 == 0:
                    split_const = shlex.split(part)
                    for c in split_const:
                        args_list.append(f'"{c}"')
                else:
                    var_expr = part.strip()
                    if not re.fullmatch(r"[A-Za-z_][\w\.\[\]]*", var_expr):
                        return None
                    args_list.append(var_expr)

            args_repr = f"[{', '.join(args_list)}]"
            replacement = f"{indent}subprocess.{method}({args_repr}, {fixed_args}){tail}"
            target_lines[idx] = replacement

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                explanation="Disabled shell=True and transformed command into an explicit argument list.",
                target_file=finding.file,
            )

        return None


class CMDINJJSTemplate(PatchTemplate):
    """Replaces child_process.exec() with execFile() using an argument list (CMDINJ-002)."""

    rule_ids = ["CMDINJ-002"]
    languages = ["javascript", "typescript"]
    description = "Replaces child_process.exec() shell invocation with execFile() and a discrete argument list."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_EXEC_TEMPLATE.search(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        m = _EXEC_TEMPLATE.search(line)
        if not m:
            return None

        call_name, cmd_body, tail = m.groups()
        # E.g. ping -c 1 ${host}
        parts = re.split(r"\$\{([^{}]+)\}", cmd_body)
        binary = ""
        args_list: list[str] = []

        first_const = shlex.split(parts[0]) if parts else []
        if not first_const:
            return None
        binary = first_const[0]
        for c in first_const[1:]:
            args_list.append(f"'{c}'")

        for i in range(1, len(parts), 2):
            var_expr = parts[i].strip()
            if not re.fullmatch(r"[A-Za-z_][\w\.\[\]]*", var_expr):
                return None
            args_list.append(var_expr)
            if i + 1 < len(parts):
                for c in shlex.split(parts[i + 1]):
                    args_list.append(f"'{c}'")

        exec_replacement = "execFile" if "execSync" not in call_name else "execFileSync"
        if "child_process." in call_name:
            new_call = f"child_process.{exec_replacement}('{binary}', [{', '.join(args_list)}]{tail}"
        else:
            new_call = f"{exec_replacement}('{binary}', [{', '.join(args_list)}]{tail}"

        patched_line = line[: m.start()] + new_call
        target_lines = list(lines)
        target_lines[idx] = patched_line

        # Insert execFile import if needed
        if "child_process." not in call_name and "execFile" not in content:
            target_lines = insert_js_import(
                target_lines, "const { execFile } = require('child_process');", "execFile"
            )

        new_content = line_ending.join(target_lines)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            explanation=f"Replaced {call_name}() with {exec_replacement}() using an arguments array to avoid shell invocation.",
            target_file=finding.file,
        )

