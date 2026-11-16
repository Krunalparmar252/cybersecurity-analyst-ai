"""Base classes and utility functions for the deterministic patch engine."""

from __future__ import annotations

import abc
import difflib
import re
from dataclasses import dataclass, field
from typing import Optional

from analyst.common.types import CandidateFinding


@dataclass
class PatchResult:
    """The result of applying a deterministic patch template."""

    new_content: str
    patch_diff: str
    required_imports: list[str] = field(default_factory=list)
    required_dependencies: list[str] = field(default_factory=list)
    explanation: str = ""
    safe_to_autoapply: bool = True
    needs_review_note: Optional[str] = None
    target_file: str = ""
    helper_added: bool = False

    def to_dict(self) -> dict:
        return {
            "patch_diff": self.patch_diff,
            "required_imports": self.required_imports,
            "required_dependencies": self.required_dependencies,
            "explanation": self.explanation,
            "safe_to_autoapply": self.safe_to_autoapply,
            "needs_review_note": self.needs_review_note,
            "target_file": self.target_file,
            "helper_added": self.helper_added,
        }


def detect_line_ending(content: str) -> str:
    """Detect whether text predominantly uses CRLF or LF line endings."""
    return "\r\n" if "\r\n" in content else "\n"


_SECRET_DIFF_RE = re.compile(
    r"""(["'])(?:AKIA[0-9A-Z]{16}|ghp_[0-9a-zA-Z]{36}|xox[baprs]-[0-9a-zA-Z]{10,48}|ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{10,})?|-----BEGIN[^\n"']+|[A-Za-z0-9+/=_-]{12,})\1"""
)
_PEM_DIFF_RE = re.compile(r"""-----BEGIN (?:RSA )?PRIVATE KEY-----[^\n"']*""")


def _redact_diff_text(diff_text: str) -> str:
    """Scrub potential raw secrets from diffs so they never leak into artifacts or reports."""
    cleaned = _SECRET_DIFF_RE.sub(r'"[REDACTED_SECRET]"', diff_text)
    return _PEM_DIFF_RE.sub("[REDACTED_SECRET]", cleaned)


def generate_unified_diff(original: str, modified: str, filepath: str, n: int = 3) -> str:
    """Generate a clean unified diff between original and modified text."""
    orig_lines = original.splitlines(keepends=True)
    mod_lines = modified.splitlines(keepends=True)

    # Standardize header paths
    clean_path = filepath.replace("\\", "/")
    from_file = f"a/{clean_path}"
    to_file = f"b/{clean_path}"

    diff_lines = list(
        difflib.unified_diff(
            orig_lines,
            mod_lines,
            fromfile=from_file,
            tofile=to_file,
            lineterm="\n",
            n=n,
        )
    )
    raw_diff = "".join(diff_lines)
    return _redact_diff_text(raw_diff)


def insert_python_import(lines: list[str], import_stmt: str, token_check: Optional[str] = None) -> list[str]:
    """Insert a Python import statement at the top of file or after existing imports.
    
    Skips insertion if token_check is already imported or found in an import line.
    """
    check = token_check or import_stmt.split()[-1]
    token_pattern = re.compile(rf"\b{re.escape(check)}\b")

    for line in lines:
        stripped = line.strip()
        if (stripped.startswith("import ") or stripped.startswith("from ")) and token_pattern.search(stripped):
            return lines  # Already imported

    insert_idx = 0
    in_docstring = False
    docstring_char = None

    for i, line in enumerate(lines):
        stripped = line.strip()
        if not in_docstring:
            if stripped.startswith(('"""', "'''")):
                in_docstring = True
                docstring_char = stripped[:3]
                if stripped.count(docstring_char) >= 2 and len(stripped) > 3:
                    in_docstring = False
                continue
            if stripped.startswith("#"):
                insert_idx = i + 1
                continue
            if stripped.startswith(("import ", "from ")):
                insert_idx = i + 1
                continue
            if stripped and insert_idx > 0:
                break
        else:
            if docstring_char and docstring_char in stripped:
                in_docstring = False
                insert_idx = i + 1
            continue

    new_lines = list(lines)
    new_lines.insert(insert_idx, import_stmt)
    return new_lines


def insert_js_import(lines: list[str], import_stmt: str, token_check: Optional[str] = None) -> list[str]:
    """Insert a JS/TS require or import statement at the top of file or after existing imports."""
    check = token_check or (import_stmt.split()[1] if "import" in import_stmt else import_stmt.split()[1])
    token_pattern = re.compile(rf"\b{re.escape(check)}\b")

    for line in lines:
        stripped = line.strip()
        if ("require(" in stripped or stripped.startswith("import ")) and token_pattern.search(stripped):
            return lines  # Already present

    insert_idx = 0
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith(("//", "/*", "*")):
            insert_idx = i + 1
            continue
        if stripped.startswith(("const ", "var ", "let ")) and "require(" in stripped:
            insert_idx = i + 1
            continue
        if stripped.startswith("import "):
            insert_idx = i + 1
            continue
        if stripped and insert_idx > 0:
            break

    new_lines = list(lines)
    new_lines.insert(insert_idx, import_stmt)
    return new_lines


class PatchTemplate(abc.ABC):
    """Abstract base class for all deterministic patch templates."""

    rule_ids: list[str]
    languages: list[str]
    description: str = ""

    @abc.abstractmethod
    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        """Check whether the finding and surrounding code shape can be safely patched."""
        raise NotImplementedError

    @abc.abstractmethod
    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        """Generate a PatchResult for the finding, or return None if application fails."""
        raise NotImplementedError
