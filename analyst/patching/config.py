"""Deterministic patch templates for Security Misconfiguration (CONFIG-001, CONFIG-002)."""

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

_DEBUG_TRUE_PY = re.compile(r"""\bdebug\s*=\s*True\b""")
_SET_COOKIE_PY = re.compile(r"""(\b(?:response|resp)\.set_cookie)\((.*?)\)""")

_ENV_DEV_JS = re.compile(r"""app\.set\(\s*['"]env['"]\s*,\s*['"]development['"]\s*\)""")
_RES_COOKIE_JS = re.compile(r"""(\bres\.cookie)\((.*?)\)""")


class ConfigPythonTemplate(PatchTemplate):
    """Secures debug modes and cookie flags in Python (CONFIG-001, CONFIG-002)."""

    rule_ids = ["CONFIG-001", "CONFIG-002"]
    languages = ["python"]
    description = "Disables hardcoded debug mode and enforces Secure/HttpOnly flags on cookies."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        line = lines[idx]

        if finding.rule_id == "CONFIG-001":
            return bool(_DEBUG_TRUE_PY.search(line))
        if finding.rule_id == "CONFIG-002":
            return bool(_SET_COOKIE_PY.search(line))
        return False

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        target_lines = list(lines)

        if finding.rule_id == "CONFIG-001":
            patched_line = _DEBUG_TRUE_PY.sub('debug=os.environ.get("FLASK_DEBUG", "0").lower() in ("1", "true")', line)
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
                explanation="Bound debug mode to FLASK_DEBUG environment variable defaulting to False in production.",
                target_file=finding.file,
            )

        if finding.rule_id == "CONFIG-002":
            m = _SET_COOKIE_PY.search(line)
            if not m:
                return None
            call_name, args_str = m.groups()
            args = [a.strip() for a in args_str.split(",") if a.strip()]

            clean_args = [a for a in args if not any(k in a for k in ("httponly", "secure", "samesite"))]
            clean_args.extend(["httponly=True", "secure=True", "samesite='Lax'"])
            new_call = f"{call_name}({', '.join(clean_args)})"

            patched_line = line[: m.start()] + new_call + line[m.end() :]
            target_lines[idx] = patched_line

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                explanation="Configured cookie flags with httponly=True, secure=True, and samesite='Lax'.",
                target_file=finding.file,
            )

        return None


class ConfigJSTSTemplate(PatchTemplate):
    """Secures Express environment and cookie flags in JS/TS (CONFIG-001, CONFIG-002)."""

    rule_ids = ["CONFIG-001", "CONFIG-002"]
    languages = ["javascript", "typescript"]
    description = "Enforces production NODE_ENV and secure cookie attributes in Express."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        line = lines[idx]

        if finding.rule_id == "CONFIG-001":
            return bool(_ENV_DEV_JS.search(line))
        if finding.rule_id == "CONFIG-002":
            return bool(_RES_COOKIE_JS.search(line))
        return False

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        target_lines = list(lines)

        if finding.rule_id == "CONFIG-001":
            patched_line = _ENV_DEV_JS.sub("app.set('env', process.env.NODE_ENV || 'production')", line)
            target_lines[idx] = patched_line

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                explanation="Defaulted Express environment setting to process.env.NODE_ENV or 'production'.",
                target_file=finding.file,
            )

        if finding.rule_id == "CONFIG-002":
            m = _RES_COOKIE_JS.search(line)
            if not m:
                return None
            call_name, args_str = m.groups()
            args = [a.strip() for a in args_str.split(",") if a.strip()]
            name_arg = args[0] if len(args) > 0 else "'cookie'"
            val_arg = args[1] if len(args) > 1 else "'val'"

            cookie_options = "{ httpOnly: true, secure: true, sameSite: 'lax' }"
            new_call = f"{call_name}({name_arg}, {val_arg}, {cookie_options})"
            patched_line = line[: m.start()] + new_call + line[m.end() :]
            target_lines[idx] = patched_line

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                explanation="Enforced httpOnly: true, secure: true, and sameSite: 'lax' on Express cookie.",
                target_file=finding.file,
            )

        return None

