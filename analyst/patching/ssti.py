"""Deterministic patch templates for Server-Side Template Injection (SSTI-001)."""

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

_JINJA_TEMPLATE_PY = re.compile(r"""\b(?:jinja2\.)?Template\((.*?)\)""")
_EJS_RENDER_JS = re.compile(r"""\bejs\.render\((.*?)\)""")


class SSTIPythonTemplate(PatchTemplate):
    """Replaces dynamic template string compilation with parameterized context variables in Python (SSTI-001)."""

    rule_ids = ["SSTI-001"]
    languages = ["python"]
    description = "Compiles a static template with safe context variables instead of compiling untrusted strings."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_JINJA_TEMPLATE_PY.search(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        m = _JINJA_TEMPLATE_PY.search(line)
        if not m:
            return None

        var_arg = m.group(1).strip()
        patched_call = f'Template("{{{{ content }}}}").render(content={var_arg})'
        patched_line = line[: m.start()] + patched_call + line[m.end() :]

        target_lines = list(lines)
        target_lines[idx] = patched_line

        new_content = line_ending.join(target_lines)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            explanation="Replaced dynamic template string compilation with a constant template and safe context variable binding.",
            target_file=finding.file,
        )


class SSTIJSTSTemplate(PatchTemplate):
    """Replaces dynamic template string compilation with parameterized context variables in JS/TS (SSTI-001)."""

    rule_ids = ["SSTI-001"]
    languages = ["javascript", "typescript"]
    description = "Passes dynamic input as context parameters to a static EJS template string."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_EJS_RENDER_JS.search(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        m = _EJS_RENDER_JS.search(line)
        if not m:
            return None

        args_str = m.group(1)
        args = [a.strip() for a in args_str.split(",")]
        tmpl_var = args[0]
        context_obj = args[1] if len(args) > 1 else "{}"

        # Combine context: Object.assign({}, context_obj, { content: tmpl_var })
        patched_call = f"ejs.render('<%= content %>', Object.assign({context_obj}, {{ content: {tmpl_var} }}))"
        patched_line = line[: m.start()] + patched_call + line[m.end() :]

        target_lines = list(lines)
        target_lines[idx] = patched_line

        new_content = line_ending.join(target_lines)
        if content.endswith("\n") or content.endswith("\r\n"):
            new_content += line_ending

        diff = generate_unified_diff(content, new_content, finding.file)
        return PatchResult(
            new_content=new_content,
            patch_diff=diff,
            explanation="Bound dynamic input as an escaped EJS context variable rather than compiling untrusted template code.",
            target_file=finding.file,
        )

