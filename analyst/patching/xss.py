"""Deterministic patch templates for Cross-Site Scripting (XSS-001 through XSS-004)."""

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

_FSTRING_HTML = re.compile(r"""^(\s*)([A-Za-z_]\w*\s*=\s*|return\s+)f(["'])(.*<[a-zA-Z\/][^>]*>.*)\3\s*$""")
_EJS_UNESCAPED = re.compile(r"<%-\s*([^%]+?)\s*%>")
_JINJA_SAFE = re.compile(r"\{\{\s*([^}|]+?)\s*\|\s*safe\s*\}\}")
_RTS_FSTRING = re.compile(r"""render_template_string\(\s*f(["'])(.*?)\1\s*(,\s*.*?)?\)""")
_DANGEROUSLY_HTML = re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]+?)\s*\}\}")


class XSSHTMLPythonTemplate(PatchTemplate):
    """Escapes interpolated values in Python HTML string constructions (XSS-002)."""

    rule_ids = ["XSS-002"]
    languages = ["python"]
    description = "Wraps untrusted variables in html.escape() when interpolating into HTML markup."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_FSTRING_HTML.match(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        m = _FSTRING_HTML.match(line)
        if not m:
            return None

        indent, prefix, quote, body = m.groups()
        placeholders = list(re.finditer(r"\{([^{}]+)\}", body))
        if not placeholders:
            return None

        parts: list[str] = []
        cursor = 0
        for p in placeholders:
            literal = body[cursor : p.start()]
            if literal:
                parts.append(f"{quote}{literal}{quote}")
            expr = p.group(1).strip()
            if not re.fullmatch(r"[A-Za-z_][\w\.]*", expr):
                return None
            parts.append(f"escape({expr})")
            cursor = p.end()
        trailing = body[cursor:]
        if trailing:
            parts.append(f"{quote}{trailing}{quote}")

        replacement_line = f"{indent}{prefix}{' + '.join(parts)}"
        target_lines = list(lines)
        target_lines[idx] = replacement_line

        # Insert escape import
        target_lines = insert_python_import(target_lines, "from markupsafe import escape", "escape")

        new_content = line_ending.join(target_lines)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            required_imports=["from markupsafe import escape"],
            explanation="Replaced raw f-string HTML concatenation with markupsafe.escape() sanitization.",
            target_file=finding.file,
        )


class XSSSafeFilterTemplate(PatchTemplate):
    """Removes |safe filter in Jinja2 templates and converts unescaped EJS tags to escaped tags (XSS-003)."""

    rule_ids = ["XSS-003"]
    languages = ["python", "javascript", "typescript"]
    description = "Removes Jinja2 |safe filters or converts unescaped EJS <%- tags to safe escaped <%= tags."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        line = lines[idx]
        return bool(_JINJA_SAFE.search(line) or _EJS_UNESCAPED.search(line))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        if _JINJA_SAFE.search(line):
            patched_line = _JINJA_SAFE.sub(r"{{ \1 }}", line)
            explanation = "Removed Jinja2 |safe filter to enforce automatic HTML entity escaping."
        elif _EJS_UNESCAPED.search(line):
            patched_line = _EJS_UNESCAPED.sub(r"<%= \1 %>", line)
            explanation = "Converted unescaped EJS <%- tag to HTML-escaped <%= tag."
        else:
            return None

        target_lines = list(lines)
        target_lines[idx] = patched_line

        new_content = line_ending.join(target_lines)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            explanation=explanation,
            target_file=finding.file,
        )


class XSSRTSPythonTemplate(PatchTemplate):
    """Replaces tainted template strings in Flask render_template_string (XSS-004)."""

    rule_ids = ["XSS-004"]
    languages = ["python"]
    description = "Passes dynamic variables as Jinja2 context variables to render_template_string."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_RTS_FSTRING.search(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        m = _RTS_FSTRING.search(line)
        if not m:
            return None

        quote, body, extra_args = m.groups()
        extra_args_str = extra_args or ""

        # Extract placeholder expressions
        placeholders = re.findall(r"\{([^{}]+)\}", body)
        if not placeholders or any(not re.fullmatch(r"[A-Za-z_]\w*", p.strip()) for p in placeholders):
            return None

        static_template = re.sub(r"\{([^{}]+)\}", r"{{ \1 }}", body)
        context_kwargs = ", ".join(f"{p.strip()}={p.strip()}" for p in placeholders)
        all_kwargs = f"{context_kwargs}{extra_args_str}" if extra_args_str else context_kwargs

        new_call = f"render_template_string({quote}{static_template}{quote}, {all_kwargs})"
        patched_line = line[: m.start()] + new_call + line[m.end() :]

        target_lines = list(lines)
        target_lines[idx] = patched_line

        new_content = line_ending.join(target_lines)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            explanation="Converted tainted template string to a static Jinja2 template with context keyword arguments.",
            target_file=finding.file,
        )


class XSSDOMPurifyJSTemplate(PatchTemplate):
    """Sanitizes dangerouslySetInnerHTML using DOMPurify (XSS-001)."""

    rule_ids = ["XSS-001"]
    languages = ["javascript", "typescript"]
    description = "Sanitizes raw HTML passed to dangerouslySetInnerHTML with DOMPurify.sanitize()."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_DANGEROUSLY_HTML.search(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        m = _DANGEROUSLY_HTML.search(line)
        if not m:
            return None

        expr = m.group(1).strip()
        if "DOMPurify.sanitize" in expr:
            return None

        patched_clause = f"dangerouslySetInnerHTML={{{{ __html: DOMPurify.sanitize({expr}) }}}}"
        patched_line = line[: m.start()] + patched_clause + line[m.end() :]

        target_lines = list(lines)
        target_lines[idx] = patched_line

        # Insert DOMPurify import
        target_lines = insert_js_import(target_lines, "import DOMPurify from 'dompurify';", "DOMPurify")

        new_content = line_ending.join(target_lines)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            required_imports=["import DOMPurify from 'dompurify';"],
            required_dependencies=["dompurify>=3.0.0"],
            explanation="Wrapped unsanitized dangerouslySetInnerHTML property in DOMPurify.sanitize().",
            target_file=finding.file,
        )


class XSSEscapeJSTemplate(PatchTemplate):
    """Sanitizes template interpolations rendered into HTML responses (XSS-002 JS/TS)."""

    rule_ids = ["XSS-002"]
    languages = ["javascript", "typescript"]
    description = "Escapes dynamic variables before rendering them in HTML responses via res.send()."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        line = lines[idx]
        return "res.send(" in line and "`" in line and "${" in line

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        # Replace ${var} with ${encodeURIComponent(var)} or escapeHtml(var)
        patched_line = re.sub(
            r"\$\{([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\}",
            r"${encodeURIComponent(\1)}",
            line,
        )
        if patched_line == line:
            return None

        target_lines = list(lines)
        target_lines[idx] = patched_line

        new_content = line_ending.join(target_lines)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            explanation="Wrapped HTML template interpolation variables in encodeURIComponent() to prevent script injection.",
            target_file=finding.file,
        )

