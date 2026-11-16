"""Deterministic patch templates for Server-Side Request Forgery (SSRF-001)."""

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

_HTTP_CLIENT_PY = re.compile(r"""^(\s*)([A-Za-z_]\w*\s*=\s*)?(requests\.(?:get|post|put|delete|request)|urllib\.request\.urlopen|httpx\.(?:get|post))\((.*?)\)(.*)$""")
_FETCH_CLIENT_JS = re.compile(r"""^(\s*)([A-Za-z_]\w*\s*=\s*|await\s+)?(fetch|axios\.(?:get|post)|http\.get)\((.*?)\)(.*)$""")


class SSRFPythonTemplate(PatchTemplate):
    """Adds URL allowlist and scheme validation before outbound HTTP requests in Python (SSRF-001)."""

    rule_ids = ["SSRF-001"]
    languages = ["python"]
    description = "Enforces HTTP/HTTPS scheme and hostname allowlist checks prior to outbound HTTP requests."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_HTTP_CLIENT_PY.search(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        m = _HTTP_CLIENT_PY.search(line)
        if not m:
            return None

        indent, assign_prefix, call, args, tail = m.groups()
        prefix = assign_prefix or ""
        url_arg = args.split(",")[0].strip()

        validation_check = [
            f"{indent}# Validate target URL against scheme and domain allowlist to prevent SSRF",
            f"{indent}_parsed_url = urlparse({url_arg})",
            f"{indent}if _parsed_url.scheme not in ('http', 'https') or not _parsed_url.netloc:",
            f'{indent}    raise ValueError("Invalid URL scheme: only http/https allowed")',
            f"{indent}ALLOWED_HOSTS = os.environ.get('ALLOWED_SSRF_HOSTS', 'api.trusted.com,internal-service.local').split(',')",
            f"{indent}if _parsed_url.hostname not in ALLOWED_HOSTS and not any(_parsed_url.hostname.endswith('.' + h) for h in ALLOWED_HOSTS if h):",
            f'{indent}    raise PermissionError("Access to destination host is not permitted by SSRF policy")',
            f"{indent}{prefix}{call}({args}){tail}",
        ]

        target_lines = list(lines)
        target_lines[idx] = "\n".join(validation_check)
        target_lines = insert_python_import(target_lines, "from urllib.parse import urlparse", "urlparse")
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
            required_imports=["from urllib.parse import urlparse", "import os"],
            explanation="Added strict URL scheme and hostname allowlist validation prior to HTTP dispatch.",
            target_file=finding.file,
            helper_added=True,
        )


class SSRFJSTSTemplate(PatchTemplate):
    """Adds URL allowlist and scheme validation before outbound HTTP requests in JS/TS (SSRF-001)."""

    rule_ids = ["SSRF-001"]
    languages = ["javascript", "typescript"]
    description = "Enforces URL protocol and hostname allowlist validation before outbound fetch/axios calls."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        return bool(_FETCH_CLIENT_JS.search(lines[idx]))

    def apply(self, finding: CandidateFinding, source: bytes) -> Optional[PatchResult]:
        content = source.decode("utf-8", errors="replace")
        line_ending = detect_line_ending(content)
        lines = content.splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return None

        line = lines[idx]
        m = _FETCH_CLIENT_JS.search(line)
        if not m:
            return None

        indent, prefix, call, args, tail = m.groups()
        prefix_str = prefix or ""
        url_arg = args.split(",")[0].strip()

        validation_check = [
            f"{indent}// Validate target URL against protocol and hostname allowlist to prevent SSRF",
            f"{indent}const _urlObj = new URL({url_arg});",
            f"{indent}const _allowedHosts = (process.env.ALLOWED_SSRF_HOSTS || 'api.trusted.com,trusted-service.internal').split(',');",
            f"{indent}if (!['http:', 'https:'].includes(_urlObj.protocol) || !_allowedHosts.some(h => _urlObj.hostname === h || _urlObj.hostname.endsWith('.' + h))) {{",
            f"{indent}    throw new Error('Destination host blocked by SSRF policy');",
            f"{indent}}}",
            f"{indent}{prefix_str}{call}({args}){tail}",
        ]

        target_lines = list(lines)
        target_lines[idx] = "\n".join(validation_check)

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
            explanation="Added URL protocol and hostname allowlist validation before outbound HTTP request.",
            target_file=finding.file,
            helper_added=True,
        )

