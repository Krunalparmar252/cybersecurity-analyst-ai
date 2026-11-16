"""Deterministic patch templates for Unsafe Deserialization (DESER-001, DESER-002, DESER-003)."""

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

_YAML_LOAD_PY = re.compile(r"""\byaml\.load\((.*?)\)""")
_PICKLE_LOADS_PY = re.compile(r"""\bpickle\.(?:loads|load)\((.*?)\)""")
_NODE_SERIALIZE = re.compile(r"""\b(?:serialize|node-serialize)\.unserialize\((.*?)\)""")
_EVAL_DESER = re.compile(r"""\beval\((.*?)\)""")
_FUNCTION_DESER = re.compile(r"""new\s+Function\((.*?)\)""")


class DeserPythonTemplate(PatchTemplate):
    """Replaces unsafe yaml.load() and pickle with safe alternatives (DESER-001)."""

    rule_ids = ["DESER-001"]
    languages = ["python"]
    description = "Replaces unsafe yaml.load() with yaml.safe_load() and pickle.loads() with json.loads()."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        line = lines[idx]
        # Only yaml.load can be safely and drop-in migrated to yaml.safe_load deterministically.
        # Arbitrary pickle deserialization has unknown object schema and must decline to manual review.
        return bool(_YAML_LOAD_PY.search(line))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        target_lines = list(lines)

        m_yaml = _YAML_LOAD_PY.search(line)
        if m_yaml:
            arg = m_yaml.group(1).split(",")[0].strip()
            patched_line = line[: m_yaml.start()] + f"yaml.safe_load({arg})" + line[m_yaml.end() :]
            target_lines[idx] = patched_line

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                safe_to_autoapply=True,
                explanation="Replaced unsafe yaml.load() with yaml.safe_load() to prevent arbitrary code execution.",
                target_file=finding.file,
            )

        m_pickle = _PICKLE_LOADS_PY.search(line)
        if m_pickle:
            arg = m_pickle.group(1).split(",")[0].strip()
            patched_line = line[: m_pickle.start()] + f"json.loads({arg})" + line[m_pickle.end() :]
            target_lines[idx] = patched_line
            target_lines = insert_python_import(target_lines, "import json", "json")

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                required_imports=["import json"],
                safe_to_autoapply=False,
                needs_review_note="Replaced pickle.loads() with json.loads(). Ensure upstream payloads are serialized as JSON.",
                explanation="Replaced dangerous pickle deserialization with safe json.loads().",
                target_file=finding.file,
            )

        return None


class DeserJSTSTemplate(PatchTemplate):
    """Replaces node-serialize.unserialize and eval with JSON.parse (DESER-002, DESER-003)."""

    rule_ids = ["DESER-002", "DESER-003"]
    languages = ["javascript", "typescript"]
    description = "Replaces node-serialize and eval with JSON.parse()."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        line = lines[idx]
        return bool(_NODE_SERIALIZE.search(line) or _EVAL_DESER.search(line) or _FUNCTION_DESER.search(line))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        target_lines = list(lines)

        m_ns = _NODE_SERIALIZE.search(line)
        if m_ns:
            arg = m_ns.group(1).strip()
            patched_line = line[: m_ns.start()] + f"JSON.parse({arg})" + line[m_ns.end() :]
            target_lines[idx] = patched_line

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                safe_to_autoapply=False,
                needs_review_note="node-serialize replaced with JSON.parse. Verify serialized payload structure is migrated to standard JSON.",
                explanation="Replaced dangerous node-serialize.unserialize() with safe JSON.parse().",
                target_file=finding.file,
            )

        m_eval = _EVAL_DESER.search(line)
        if m_eval:
            arg = m_eval.group(1).strip()
            patched_line = line[: m_eval.start()] + f"JSON.parse({arg})" + line[m_eval.end() :]
            target_lines[idx] = patched_line

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                safe_to_autoapply=False,
                needs_review_note="eval() replaced with JSON.parse(). Ensure inputs are valid JSON strings.",
                explanation="Replaced unsafe eval() code execution with JSON.parse().",
                target_file=finding.file,
            )

        m_fn = _FUNCTION_DESER.search(line)
        if m_fn:
            arg = m_fn.group(1).strip()
            patched_line = line[: m_fn.start()] + f"JSON.parse({arg})" + line[m_fn.end() :]
            target_lines[idx] = patched_line

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                safe_to_autoapply=False,
                needs_review_note="new Function() replaced with JSON.parse(). Ensure inputs are JSON data.",
                explanation="Replaced new Function() invocation with JSON.parse().",
                target_file=finding.file,
            )

        return None
