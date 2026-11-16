"""Deterministic patch templates for SQL Injection (SQLI-001, SQLI-002)."""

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

_FSTRING_ASSIGN = re.compile(r"""^(\s*)([A-Za-z_]\w*)\s*=\s*f(["'])(.*)\3\s*$""")
_FSTRING_EXECUTE = re.compile(r"""^(\s*)([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\.execute(?:many)?)\(\s*f(["'])(.*)\3\s*\)(.*)$""")
_PCT_FORMAT_ASSIGN = re.compile(r"""^(\s*)([A-Za-z_]\w*)\s*=\s*(["'])(.*)\3\s*%\s*(.+)\s*$""")
_STR_FORMAT_ASSIGN = re.compile(r"""^(\s*)([A-Za-z_]\w*)\s*=\s*(["'])(.*)\3\.format\((.+)\)\s*$""")

_SQL_KEYWORDS = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE|WHERE|FROM)\b", re.I)
_TABLE_COLUMN_INTERP = re.compile(r"\b(FROM|INTO|UPDATE|JOIN|TABLE)\s+['\"]?\{[^{}]+\}['\"]?", re.I)


class SQLIPythonTemplate(PatchTemplate):
    """Parameterizes string-formatted SQL queries in Python."""

    rule_ids = ["SQLI-001", "SQLI-002"]
    languages = ["python"]
    description = "Converts string-formatted SQL queries to parameterized queries with bound parameters."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False

        line = lines[idx]
        if not _SQL_KEYWORDS.search(line):
            return False

        # Reject dynamic table / column name interpolation
        if _TABLE_COLUMN_INTERP.search(line):
            return False

        # Reject multi-statement queries
        if ";" in line and not line.strip().endswith(";"):
            return False

        return bool(
            _FSTRING_ASSIGN.match(line)
            or _FSTRING_EXECUTE.match(line)
            or _PCT_FORMAT_ASSIGN.match(line)
            or _STR_FORMAT_ASSIGN.match(line)
        )

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        target_lines = list(lines)

        # Case 1: cursor.execute(f"SELECT ... '{x}'") directly inline
        m_exec = _FSTRING_EXECUTE.match(line)
        if m_exec:
            indent, call, quote, body, tail = m_exec.groups()
            params = [p.strip() for p in re.findall(r"'?\"?\{([^{}]+)\}\"?'?", body)]
            if not params or any(not re.fullmatch(r"[A-Za-z_][\w\.\[\]'\"]*", p) for p in params):
                return None
            param_query = re.sub(r"'?\"?\{[^{}]+\}\"?'?", "?", body)
            tuple_params = f"({params[0]},)" if len(params) == 1 else f"({', '.join(params)})"
            target_lines[idx] = f"{indent}{call}({quote}{param_query}{quote}, {tuple_params}){tail}"

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending
            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                explanation="Replaced inline f-string query with parameterized execute call.",
                target_file=finding.file,
            )

        # Case 2: query = f"SELECT ... '{x}'"
        m_fstr = _FSTRING_ASSIGN.match(line)
        if m_fstr:
            indent, var, quote, body = m_fstr.groups()
            params = [p.strip() for p in re.findall(r"'?\"?\{([^{}]+)\}\"?'?", body)]
            if not params or any(not re.fullmatch(r"[A-Za-z_][\w\.\[\]'\"]*", p) for p in params):
                return None

            param_query = re.sub(r"'?\"?\{[^{}]+\}\"?'?", "?", body)
            tuple_params = f"({params[0]},)" if len(params) == 1 else f"({', '.join(params)})"

            # Check if execution site is in the same function / scope
            exec_re = re.compile(rf"^(\s*)(.*?\.execute(?:many)?)\(\s*{re.escape(var)}\s*\)(.*)$")
            patched_exec = False
            for j in range(idx + 1, min(len(target_lines), idx + 25)):
                exec_match = exec_re.match(target_lines[j])
                if exec_match:
                    ex_indent, call, tail = exec_match.groups()
                    target_lines[j] = f"{ex_indent}{call}({var}, {var}_params){tail}"
                    patched_exec = True
                    break

            if not patched_exec:
                return None  # Cannot locate matching execute call

            target_lines[idx] = f"{indent}{var} = {quote}{param_query}{quote}\n{indent}{var}_params = {tuple_params}"
            # Flatten potential multi-line inserted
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
                explanation="Parameterized f-string SQL query and updated execution site.",
                target_file=finding.file,
            )

        # Case 3: query = "SELECT ... '%s'" % role
        m_pct = _PCT_FORMAT_ASSIGN.match(line)
        if m_pct:
            indent, var, quote, body, rhs = m_pct.groups()
            param_query = re.sub(r"'?%s'?", "?", body)
            rhs_clean = rhs.strip()
            if not rhs_clean.startswith("("):
                tuple_params = f"({rhs_clean},)"
            else:
                tuple_params = rhs_clean

            exec_re = re.compile(rf"^(\s*)(.*?\.execute(?:many)?)\(\s*{re.escape(var)}\s*\)(.*)$")
            patched_exec = False
            for j in range(idx + 1, min(len(target_lines), idx + 25)):
                exec_match = exec_re.match(target_lines[j])
                if exec_match:
                    ex_indent, call, tail = exec_match.groups()
                    target_lines[j] = f"{ex_indent}{call}({var}, {var}_params){tail}"
                    patched_exec = True
                    break

            if not patched_exec:
                return None

            target_lines[idx] = f"{indent}{var} = {quote}{param_query}{quote}\n{indent}{var}_params = {tuple_params}"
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
                explanation="Replaced %-formatted query with parameterized query and parameter tuple.",
                target_file=finding.file,
            )

        # Case 4: query = "SELECT ... '{}'".format(...)
        m_fmt = _STR_FORMAT_ASSIGN.match(line)
        if m_fmt:
            indent, var, quote, body, args = m_fmt.groups()
            param_query = re.sub(r"'?\{\}'?", "?", body)
            args_clean = args.strip()
            tuple_params = f"({args_clean},)" if "," not in args_clean else f"({args_clean})"

            exec_re = re.compile(rf"^(\s*)(.*?\.execute(?:many)?)\(\s*{re.escape(var)}\s*\)(.*)$")
            patched_exec = False
            for j in range(idx + 1, min(len(target_lines), idx + 25)):
                exec_match = exec_re.match(target_lines[j])
                if exec_match:
                    ex_indent, call, tail = exec_match.groups()
                    target_lines[j] = f"{ex_indent}{call}({var}, {var}_params){tail}"
                    patched_exec = True
                    break

            if not patched_exec:
                return None

            target_lines[idx] = f"{indent}{var} = {quote}{param_query}{quote}\n{indent}{var}_params = {tuple_params}"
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
                explanation="Replaced .format() SQL query with parameterized query and parameter tuple.",
                target_file=finding.file,
            )

        return None


class SQLIJSTSTemplate(PatchTemplate):
    """Parameterizes template literal SQL queries in JavaScript / TypeScript."""

    rule_ids = ["SQLI-001"]
    languages = ["javascript", "typescript"]
    description = "Replaces template literal interpolations in SQL queries with parameter placeholders and parameter arrays."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False

        line = lines[idx]
        if "`" not in line or "${" not in line:
            return False

        if not _SQL_KEYWORDS.search(line):
            return False

        if _TABLE_COLUMN_INTERP.search(line):
            return False

        return "query(" in line

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        m = re.search(r"`(.*?)`", line)
        if not m:
            return None

        query_str = m.group(1)
        params = [p.strip() for p in re.findall(r"'?\"?\$\{([^{}]+)\}\"?'?", query_str)]
        if not params or any(not re.fullmatch(r"[A-Za-z_][\w\.\[\]'\"]*", p) for p in params):
            return None

        # Determine placeholder style: $1, $2 for postgres / client.query or ? for mysql/db.query
        is_pg = "client.query" in line or "pg" in finding.file.lower()
        if is_pg:
            param_query = query_str
            for i, p in enumerate(params, start=1):
                param_query = re.sub(r"'?\"?\$\{" + re.escape(p) + r"\}\"?'?", f"${i}", param_query, count=1)
        else:
            param_query = re.sub(r"'?\"?\$\{[^{}]+\}\"?'?", "?", query_str)

        param_array = f"[{', '.join(params)}]"
        replacement_call = f"'{param_query}', {param_array}"

        patched_line = line[: m.start()] + replacement_call + line[m.end() :]
        target_lines = list(lines)
        target_lines[idx] = patched_line

        new_content = line_ending.join(target_lines)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            explanation="Converted template literal query into parameterized query with parameters array.",
            target_file=finding.file,
        )
