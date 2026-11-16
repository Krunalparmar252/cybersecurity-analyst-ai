"""Deterministic patch templates for Broken Authentication (AUTH-001, AUTH-002, AUTH-004, AUTH-005, AUTH-006)."""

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

_PASSWORD_EQ_PY = re.compile(
    r"""^(\s*)(if\s+)?([A-Za-z_]\w*(?:\[[^\]]+\]|\.\w+)*)\s*(?:==|!=)\s*([A-Za-z_]\w*(?:\[[^\]]+\]|\.\w+)*)\s*(:)?\s*$"""
)
_MD5_HASH_PY = re.compile(
    r"""hashlib\.md5\(\s*([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)(?:\.encode\(\))?\s*\)\.hexdigest\(\)"""
)
_SET_COOKIE_PY = re.compile(r"""(\b(?:response|resp)\.set_cookie)\((.*?)\)""")

_PASSWORD_EQ_JS = re.compile(
    r"""(\b[A-Za-z_]\w*(?:\[[^\]]+\]|\.\w+)*)\s*(?:===|==)\s*([A-Za-z_]\w*(?:\[[^\]]+\]|\.\w+)*)"""
)
_MD5_HASH_JS = re.compile(
    r"""crypto\.createHash\(\s*['"]md5['"]\s*\)\.update\((.*?)\)\.digest\(\s*['"]hex['"]\s*\)"""
)
_RES_COOKIE_JS = re.compile(r"""(\bres\.cookie)\((.*?)\)""")


class AuthPythonTemplate(PatchTemplate):
    """Secures password comparison, hashing, and session cookies in Python (AUTH-001, AUTH-002, AUTH-004)."""

    rule_ids = ["AUTH-001", "AUTH-002", "AUTH-004"]
    languages = ["python"]
    description = "Replaces weak password comparisons/hashes with bcrypt and secures session cookies."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        line = lines[idx]

        if finding.rule_id == "AUTH-001":
            return bool(_PASSWORD_EQ_PY.match(line) and "pass" in line.lower())
        if finding.rule_id == "AUTH-002":
            return bool(_MD5_HASH_PY.search(line))
        if finding.rule_id == "AUTH-004":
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

        if finding.rule_id == "AUTH-001":
            m = _PASSWORD_EQ_PY.match(line)
            if not m:
                return None
            indent, if_prefix, left, right, colon = m.groups()
            colon_str = colon or ""
            if_str = if_prefix or ""

            # Check which side is the plaintext password vs stored hash
            left_is_hash = "hash" in left.lower() or "stored" in left.lower()
            pwd = right if left_is_hash else left
            stored = left if left_is_hash else right

            # Coerce strings to bytes for bcrypt.checkpw
            patched_condition = f"bcrypt.checkpw(str({pwd}).encode('utf-8'), str({stored}).encode('utf-8'))"
            if "!=" in line:
                patched_condition = f"not {patched_condition}"

            target_lines[idx] = f"{indent}{if_str}{patched_condition}{colon_str}"
            target_lines = insert_python_import(target_lines, "import bcrypt", "bcrypt")

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                required_imports=["import bcrypt"],
                required_dependencies=["bcrypt>=4.0.0"],
                explanation="Replaced plaintext/insecure password comparison with constant-time bcrypt.checkpw().",
                needs_review_note="Existing stored plaintext or legacy password values must be migrated to bcrypt hashes.",
                target_file=finding.file,
            )

        if finding.rule_id == "AUTH-002":
            m = _MD5_HASH_PY.search(line)
            if not m:
                return None
            pwd_expr = m.group(1).strip()
            replacement = f"bcrypt.hashpw(str({pwd_expr}).encode('utf-8'), bcrypt.gensalt()).decode('utf-8')"
            patched_line = line[: m.start()] + replacement + line[m.end() :]
            target_lines[idx] = patched_line
            target_lines = insert_python_import(target_lines, "import bcrypt", "bcrypt")

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                required_imports=["import bcrypt"],
                required_dependencies=["bcrypt>=4.0.0"],
                explanation="Replaced weak MD5 password hash with salted bcrypt.hashpw().",
                needs_review_note="Existing MD5 password hashes in the database require migration to bcrypt.",
                target_file=finding.file,
            )

        if finding.rule_id == "AUTH-004":
            m = _SET_COOKIE_PY.search(line)
            if not m:
                return None
            call_name, args_str = m.groups()
            args = [a.strip() for a in args_str.split(",") if a.strip()]

            # Filter out any existing insecure flags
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
                explanation="Configured session cookie with httponly=True, secure=True, and samesite='Lax'.",
                target_file=finding.file,
            )

        return None


class AuthJSTSTemplate(PatchTemplate):
    """Secures password comparison, hashing, and session cookies in JS/TS (AUTH-004, AUTH-005, AUTH-006)."""

    rule_ids = ["AUTH-004", "AUTH-005", "AUTH-006"]
    languages = ["javascript", "typescript"]
    description = "Replaces weak password comparisons/hashes with bcrypt and secures Express cookies."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        line = lines[idx]

        if finding.rule_id == "AUTH-005":
            return bool(_PASSWORD_EQ_JS.search(line) and "pass" in line.lower())
        if finding.rule_id == "AUTH-006":
            return bool(_MD5_HASH_JS.search(line))
        if finding.rule_id == "AUTH-004":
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

        if finding.rule_id == "AUTH-005":
            m = _PASSWORD_EQ_JS.search(line)
            if not m:
                return None
            left, right = m.groups()
            left_is_hash = "hash" in left.lower() or "stored" in left.lower()
            pwd = right if left_is_hash else left
            stored = left if left_is_hash else right

            replacement = f"bcrypt.compareSync({pwd}, {stored})"
            patched_line = line[: m.start()] + replacement + line[m.end() :]
            target_lines[idx] = patched_line
            target_lines = insert_js_import(
                target_lines, "const bcrypt = require('bcrypt');", "bcrypt"
            )

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                required_imports=["const bcrypt = require('bcrypt');"],
                required_dependencies=["bcrypt>=5.1.0"],
                explanation="Replaced plaintext password comparison with constant-time bcrypt.compareSync().",
                needs_review_note="Existing stored passwords require migration to bcrypt hashes.",
                target_file=finding.file,
            )

        if finding.rule_id == "AUTH-006":
            m = _MD5_HASH_JS.search(line)
            if not m:
                return None
            pwd_expr = m.group(1).strip()
            replacement = f"bcrypt.hashSync({pwd_expr}, 10)"
            patched_line = line[: m.start()] + replacement + line[m.end() :]
            target_lines[idx] = patched_line
            target_lines = insert_js_import(
                target_lines, "const bcrypt = require('bcrypt');", "bcrypt"
            )

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                required_imports=["const bcrypt = require('bcrypt');"],
                required_dependencies=["bcrypt>=5.1.0"],
                explanation="Replaced weak MD5 password hash with bcrypt.hashSync().",
                needs_review_note="Existing password hashes require migration to bcrypt.",
                target_file=finding.file,
            )

        if finding.rule_id == "AUTH-004":
            m = _RES_COOKIE_JS.search(line)
            if not m:
                return None
            call_name, args_str = m.groups()
            args = [a.strip() for a in args_str.split(",") if a.strip()]
            name_arg = args[0] if len(args) > 0 else "'session'"
            val_arg = args[1] if len(args) > 1 else "token"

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
                explanation="Configured Express cookie with httpOnly: true, secure: true, and sameSite: 'lax'.",
                target_file=finding.file,
            )

        return None

