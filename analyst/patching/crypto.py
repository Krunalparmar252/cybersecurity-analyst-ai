"""Deterministic patch templates for Insecure Cryptography (CRYPTO-001, CRYPTO-002, CRYPTO-003)."""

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

_WEAK_HASH_PY = re.compile(r"""\bhashlib\.(md5|sha1)\b""")
_WEAK_CIPHER_PY = re.compile(r"""\b(ARC4|DES)\.new\b""")
_RANDOM_TOKEN_PY = re.compile(r"""\brandom\.(randint|random|choices?|sample)\b""")

_WEAK_HASH_JS = re.compile(r"""crypto\.createHash\(\s*['"](md5|sha1)['"]\s*\)""")
_WEAK_CIPHER_JS = re.compile(r"""crypto\.createCipher(?:iv)?\(\s*['"](des-ecb|des|rc4|blowfish|aes-128-ecb)['"]\s*,""")
_RANDOM_TOKEN_JS = re.compile(r"""Math\.random\(\)""")


class CryptoPythonTemplate(PatchTemplate):
    """Replaces weak hash algorithms, ciphers, and PRNGs in Python (CRYPTO-001, CRYPTO-002, CRYPTO-003)."""

    rule_ids = ["CRYPTO-001", "CRYPTO-002", "CRYPTO-003"]
    languages = ["python"]
    description = "Upgrades weak hashes to SHA-256, ciphers to AES-GCM, and PRNGs to secrets module."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        line = lines[idx]

        if finding.rule_id == "CRYPTO-001":
            return bool(_WEAK_HASH_PY.search(line))
        if finding.rule_id == "CRYPTO-002":
            return bool(_WEAK_CIPHER_PY.search(line) or "MODE_ECB" in line)
        if finding.rule_id == "CRYPTO-003":
            return bool(_RANDOM_TOKEN_PY.search(line))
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

        if finding.rule_id == "CRYPTO-001":
            patched_line = _WEAK_HASH_PY.sub("hashlib.sha256", line)
            target_lines[idx] = patched_line

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                explanation="Replaced broken MD5/SHA-1 hash algorithm with SHA-256.",
                target_file=finding.file,
            )

        if finding.rule_id == "CRYPTO-002":
            patched_line = re.sub(r"\b(ARC4|DES)\.new\((.*?)\)", r"AES.new(\2, AES.MODE_GCM)", line)
            patched_line = re.sub(r"AES\.MODE_ECB", "AES.MODE_GCM", patched_line)
            target_lines[idx] = patched_line

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                safe_to_autoapply=False,
                needs_review_note="Upgraded weak cipher to AES-GCM. Verify initialization vectors (IVs) and key length (256-bit).",
                explanation="Upgraded broken legacy stream/ECB cipher to authenticated AES-GCM mode.",
                target_file=finding.file,
            )

        if finding.rule_id == "CRYPTO-003":
            # Replace random token expression with secrets.token_urlsafe(32)
            patched_line = re.sub(r"str\(random\.(?:randint|random)\([^)]*\)\)", "secrets.token_urlsafe(32)", line)
            patched_line = re.sub(r"random\.(?:randint|random)\([^)]*\)", "secrets.token_urlsafe(32)", patched_line)
            target_lines[idx] = patched_line
            target_lines = insert_python_import(target_lines, "import secrets", "secrets")

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                required_imports=["import secrets"],
                explanation="Replaced pseudo-random generator with cryptographically secure secrets.token_urlsafe().",
                target_file=finding.file,
            )

        return None


class CryptoJSTSTemplate(PatchTemplate):
    """Replaces weak hash algorithms, ciphers, and PRNGs in JS/TS (CRYPTO-001, CRYPTO-002, CRYPTO-003)."""

    rule_ids = ["CRYPTO-001", "CRYPTO-002", "CRYPTO-003"]
    languages = ["javascript", "typescript"]
    description = "Upgrades weak hashes to SHA-256, ciphers to AES-256-GCM, and Math.random() to crypto.randomBytes()."

    def can_apply(self, finding: CandidateFinding, source: bytes) -> bool:
        lines = source.decode("utf-8", errors="replace").splitlines()
        idx = finding.line - 1
        if not (0 <= idx < len(lines)):
            return False
        line = lines[idx]

        if finding.rule_id == "CRYPTO-001":
            return bool(_WEAK_HASH_JS.search(line))
        if finding.rule_id == "CRYPTO-002":
            return bool(_WEAK_CIPHER_JS.search(line))
        if finding.rule_id == "CRYPTO-003":
            return bool(_RANDOM_TOKEN_JS.search(line))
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

        if finding.rule_id == "CRYPTO-001":
            patched_line = _WEAK_HASH_JS.sub("crypto.createHash('sha256')", line)
            target_lines[idx] = patched_line

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                explanation="Replaced weak MD5/SHA-1 hashing with SHA-256.",
                target_file=finding.file,
            )

        if finding.rule_id == "CRYPTO-002":
            patched_line = _WEAK_CIPHER_JS.sub("crypto.createCipheriv('aes-256-gcm',", line)
            target_lines[idx] = patched_line

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                safe_to_autoapply=False,
                needs_review_note="Upgraded cipher algorithm to AES-256-GCM. Verify 32-byte key and 12-byte initialization vector (IV).",
                explanation="Replaced insecure legacy DES/RC4/ECB cipher with authenticated AES-256-GCM.",
                target_file=finding.file,
            )

        if finding.rule_id == "CRYPTO-003":
            patched_line = re.sub(r"Math\.random\(\)\.toString\(\d+\)(?:\.substring\([^)]*\))?", "crypto.randomBytes(32).toString('hex')", line)
            if patched_line == line:
                patched_line = re.sub(r"Math\.random\(\)", "crypto.randomBytes(16).toString('hex')", line)
            target_lines[idx] = patched_line
            target_lines = insert_js_import(target_lines, "const crypto = require('crypto');", "crypto")

            new_content = line_ending.join(target_lines)
            if content.endswith("\n") or content.endswith("\r\n"):
                new_content += line_ending

            diff = generate_unified_diff(content, new_content, finding.file)
            return PatchResult(
                new_content=new_content,
                patch_diff=diff,
                required_imports=["const crypto = require('crypto');"],
                explanation="Replaced predictable Math.random() with cryptographically secure crypto.randomBytes().",
                target_file=finding.file,
            )

        return None

