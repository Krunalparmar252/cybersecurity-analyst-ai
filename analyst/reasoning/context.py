"""Grounded context builder for LLM reasoning (Phase 5).

Assembles rich, structured, secret-redacted analytical context for each finding:
- Finding details (Rule ID, Vulnerability Class, CWE)
- Taint dataflow steps from Phase 2
- Enclosing function/class scope plus configurable N-line window
- File imports and relevant sanitiser candidates in scope
- Test/example code detection
- Corroborating static scanners (Bandit, Semgrep)
- Strict untrusted code delimiters to defend against prompt injection
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

from analyst.common.redact import scrub_text
from analyst.common.types import CandidateFinding
from analyst.reasoning.knowledge import get_cwe_for_rule, get_knowledge_for_rule

UNTRUSTED_DELIMITER_START = "=== UNTRUSTED CODE DATA START ==="
UNTRUSTED_DELIMITER_END = "=== UNTRUSTED CODE DATA END ==="

_KNOWN_SANITIZERS = (
    "escape", "html.escape", "markupsafe.escape", "DOMPurify", "sanitize",
    "shlex.quote", "quote", "urlparse", "is_safe_url", "ALLOWED",
    "bcrypt", "checkpw", "hashpw", "compareSync", "hashSync",
    "path.resolve", "realpath", "abspath", "normpath", "basename",
    "defusedxml", "ElementTree", "yaml.safe_load", "JSON.parse",
    "secrets.token", "crypto.randomBytes",
)

_TEST_FILE_PATTERNS = re.compile(
    r"(?:^|[\\/])(tests?|specs?|fixtures?|mocks?|decoys?|examples?|demo_app[^\\/]*|demo_[^\\/]*)[\\/]|[._](?:test|spec)\.[a-z]+$",
    re.IGNORECASE,
)


@dataclass
class GroundedContext:
    rule_id: str
    vuln_class: str
    cwe: str
    file: str
    line: int
    snippet: str
    code_block: str
    dataflow_steps: list[dict]
    imports: list[str]
    sanitizers_found: list[str]
    is_test_file: bool
    corroborating_scanners: list[str]
    cwe_info: Optional[dict] = None
    formatted_user_prompt: str = ""


def is_test_or_example_file(filepath: str) -> bool:
    """Determine if a file is test, benchmark, or example code."""
    clean = filepath.replace("\\", "/")
    return bool(_TEST_FILE_PATTERNS.search(clean))


def extract_imports(source_text: str, filename: str) -> list[str]:
    """Extract top-level import statements from Python or JS/TS code."""
    imports = []
    lines = source_text.splitlines()
    if filename.endswith(".py"):
        try:
            tree = ast.parse(source_text)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imports.append(f"import {alias.name}")
                elif isinstance(node, ast.ImportFrom):
                    module = node.module or ""
                    names = ", ".join(n.name for n in node.names)
                    imports.append(f"from {module} import {names}")
            if imports:
                return imports
        except Exception:
            pass

    # Regex fallback for Python, JS, and TS
    import_re = re.compile(r"^\s*(import\s+.+|from\s+.+\s+import\s+.+|const\s+.+=\s*require\(.+\));?")
    for line in lines[:50]:  # scan first 50 lines
        m = import_re.match(line)
        if m:
            imports.append(m.group(0).strip())
    return imports


def find_sanitizer_candidates(source_text: str) -> list[str]:
    """Identify candidate sanitizer functions or variables present in the file."""
    found = set()
    for s in _KNOWN_SANITIZERS:
        if re.search(rf"\b{re.escape(s)}\b", source_text):
            found.add(s)
    return sorted(found)


def extract_enclosing_scope(
    source_text: str,
    target_line: int,
    filename: str,
    n_lines: int = 10,
) -> tuple[int, int, str]:
    """Extract enclosing function/class or line window around target_line."""
    lines = source_text.splitlines()
    total = len(lines)
    if total == 0:
        return 1, 1, ""

    if filename.endswith(".py"):
        try:
            tree = ast.parse(source_text)
            best_scope = None
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    start = getattr(node, "lineno", 1)
                    end = getattr(node, "end_lineno", start + 30)
                    if start <= target_line <= end:
                        if best_scope is None or (end - start) < (best_scope[1] - best_scope[0]):
                            best_scope = (start, end)
            if best_scope:
                s, e = best_scope
                # Pad slightly if within bounds
                p_start = max(1, s - 2)
                p_end = min(total, e + 2)
                return p_start, p_end, "\n".join(lines[p_start - 1 : p_end])
        except Exception:
            pass

    start = max(1, target_line - n_lines)
    end = min(total, target_line + n_lines)
    return start, end, "\n".join(lines[start - 1 : end])


def build_grounded_context(
    finding: CandidateFinding,
    source: bytes,
    sources: Optional[dict] = None,
    n_window_lines: int = 8,
) -> GroundedContext:
    """Construct complete, sanitized, grounded analytical context for finding."""
    source_text = source.decode("utf-8", errors="replace")
    cwe_id = get_cwe_for_rule(finding.rule_id)
    cwe_info = get_knowledge_for_rule(finding.rule_id)

    scope_start, scope_end, raw_scope = extract_enclosing_scope(
        source_text, finding.line, finding.file, n_lines=n_window_lines
    )
    # Strictly redact any raw secrets from snippet and code before prompt inclusion
    safe_snippet = scrub_text(finding.snippet)
    safe_scope = scrub_text(raw_scope)

    imports = extract_imports(source_text, finding.file)
    sanitizers = find_sanitizer_candidates(source_text)
    is_test = is_test_or_example_file(finding.file)
    corroborating = getattr(finding, "corroborated_by", [])
    dataflow = getattr(finding, "dataflow", [])

    # Format user prompt
    prompt_sections = [
        f"### CANDIDATE FINDING TO REVIEW",
        f"- **Rule ID:** {finding.rule_id}",
        f"- **Vulnerability Class:** {finding.vuln_class}",
        f"- **CWE:** {cwe_id} ({cwe_info.get('name', 'Unknown') if cwe_info else 'Unknown'})",
        f"- **OWASP Category:** {cwe_info.get('owasp_category', 'Unknown') if cwe_info else 'Unknown'}",
        f"- **Target File:** {finding.file} (Line {finding.line})",
        f"- **Is Test / Example File:** {'YES' if is_test else 'NO'}",
        f"- **Detection Confidence:** {finding.confidence}",
        f"- **Corroborating Static Scanners:** {', '.join(corroborating) if corroborating else 'None (native only)'}",
        "",
        f"### CWE KNOWLEDGE BASE SUMMARY",
        f"{cwe_info.get('description', '') if cwe_info else ''}",
        f"**Typical Impact:** {cwe_info.get('typical_impact', '') if cwe_info else ''}",
        f"**Common Mitigations:** {'; '.join(cwe_info.get('common_mitigations', [])) if cwe_info else ''}",
        "",
    ]

    if dataflow:
        prompt_sections.append("### TAINT DATAFLOW TRACE (Source to Sink)")
        for idx, step in enumerate(dataflow):
            desc = scrub_text(step.get("description", ""))
            s_file = step.get("file", finding.file)
            s_line = step.get("line", finding.line)
            prompt_sections.append(f"  Step {idx + 1}: [{s_file}:{s_line}] {desc}")
        prompt_sections.append("")

    if imports:
        prompt_sections.append(f"### IMPORTS IN SCOPE")
        prompt_sections.append("\n".join(imports[:15]))
        prompt_sections.append("")

    if sanitizers:
        prompt_sections.append(f"### POTENTIAL SANITIZERS / GUARDS IN SCOPE")
        prompt_sections.append(f"Found mentions of: {', '.join(sanitizers)}")
        prompt_sections.append("")

    prompt_sections.append(f"### SURROUNDING SOURCE CODE (Lines {scope_start}-{scope_end})")
    prompt_sections.append(UNTRUSTED_DELIMITER_START)
    prompt_sections.append(safe_scope)
    prompt_sections.append(UNTRUSTED_DELIMITER_END)
    prompt_sections.append("")
    prompt_sections.append(f"### FLAGGED SNIPPET (Line {finding.line})")
    prompt_sections.append(UNTRUSTED_DELIMITER_START)
    prompt_sections.append(safe_snippet)
    prompt_sections.append(UNTRUSTED_DELIMITER_END)

    formatted_prompt = "\n".join(prompt_sections)

    return GroundedContext(
        rule_id=finding.rule_id,
        vuln_class=finding.vuln_class,
        cwe=cwe_id,
        file=finding.file,
        line=finding.line,
        snippet=safe_snippet,
        code_block=safe_scope,
        dataflow_steps=dataflow,
        imports=imports,
        sanitizers_found=sanitizers,
        is_test_file=is_test,
        corroborating_scanners=corroborating,
        cwe_info=cwe_info,
        formatted_user_prompt=formatted_prompt,
    )
