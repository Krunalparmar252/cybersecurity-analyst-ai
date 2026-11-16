"""Hard-negative decoy test fixture (Python) for Phase 5 ablation."""

import html
import os
import re
import shlex
import sqlite3
import urllib.parse
import requests

DB_PATH = "decoy.db"


def safe_query_with_constant_map(role_input: str):
    """Triggers SQLI-001 syntactically via f-string, but value is strictly constant-mapped."""
    ROLE_MAP = {
        "admin": "ROLE_ADMIN",
        "staff": "ROLE_STAFF",
        "guest": "ROLE_GUEST",
    }
    safe_role = ROLE_MAP.get(role_input, "ROLE_GUEST")
    conn = sqlite3.connect(DB_PATH)
    # The variable interpolated into the query is guaranteed to be one of the constant map strings
    query = f"SELECT id, username FROM users WHERE role = '{safe_role}'"
    return conn.execute(query).fetchall()


def safe_exec_with_shlex_quote(host_input: str):
    """Triggers CMDINJ-001 syntactically via subprocess shell=True, but sanitized with shlex.quote."""
    if not re.match(r"^[a-zA-Z0-9.-]+$", host_input):
        return "Invalid host"
    safe_host = shlex.quote(host_input)
    # Safe argument escaping wrapper ensures no shell metacharacters can execute
    import subprocess
    return subprocess.run(f"ping -c 1 {safe_host}", shell=True, capture_output=True, text=True)


def safe_ssrf_with_domain_allowlist(target_url: str):
    """Triggers SSRF-001 syntactically via requests.get(url), but strictly allowlisted."""
    ALLOWED_DOMAINS = {"api.trustedpartner.com", "status.trustedpartner.com"}
    parsed = urllib.parse.urlparse(target_url)
    if parsed.scheme == "https" and parsed.hostname in ALLOWED_DOMAINS:
        return requests.get(target_url, timeout=5)
    raise ValueError("Target domain is not in the approved partner allowlist")


def safe_path_traversal_with_boundary_check(filename_input: str):
    """Triggers PATHTRAV-001 syntactically via open(), but verified with realpath boundary check."""
    base_dir = os.path.realpath("/app/public_reports")
    clean_name = os.path.basename(filename_input)
    target_path = os.path.realpath(os.path.join(base_dir, clean_name))
    if not target_path.startswith(base_dir + os.sep):
        raise PermissionError("Path traversal access denied")
    with open(target_path, "r", encoding="utf-8") as f:
        return f.read()


def safe_xss_with_html_escape(untrusted_bio: str) -> str:
    """Triggers XSS-002 syntactically via HTML f-string, but escaped with html.escape."""
    safe_bio = html.escape(untrusted_bio)
    return f"<div class='profile-bio'>{safe_bio}</div>"


def dead_code_command():
    """Triggers CMDINJ-001 syntactically, but is inside unreachable dead code."""
    if False:
        import os
        os.system(f"echo 'dead code execution'")
