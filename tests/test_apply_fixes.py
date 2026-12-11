"""
Tests for Phase 1: Real in-place patch application to repository files,
atomic writes, .orig backups, idempotency, diff preview, and revert.
"""

from __future__ import annotations

import json
from pathlib import Path
from starlette.testclient import TestClient

from analyst.api.app import app
from analyst.api.manager import JobManager


VULN_PYTHON_CONTENT = """import sqlite3

def get_user(username: str):
    conn = sqlite3.connect("test.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()
"""

SQLI_PATCH_DIFF = """--- a/app.py
+++ b/app.py
@@
-    query = f"SELECT * FROM users WHERE username = '{username}'"
-    cursor.execute(query)
+    query = "SELECT * FROM users WHERE username = ?"
+    cursor.execute(query, (username,))
"""

BAD_PATCH_DIFF = """--- a/app.py
+++ b/app.py
@@
-    query = f"NON_EXISTENT_TEXT_THAT_CANNOT_BE_FOUND"
+    query = "SAFE_QUERY"
"""


def _setup_test_job(tmp_path: Path, manager: JobManager, diff: str = SQLI_PATCH_DIFF) -> tuple[str, str]:
    """Helper to set up a target repo and corresponding job in JobManager."""
    target_repo = tmp_path / "repo"
    target_repo.mkdir(parents=True, exist_ok=True)
    app_file = target_repo / "app.py"
    app_file.write_text(VULN_PYTHON_CONTENT, encoding="utf-8")

    job = manager.create_job(target_repo=str(target_repo), engine="linear")
    artifacts_dir = Path(job.output_dir) / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    finding_record = {
        "id": "FND-001",
        "finding_id": "FND-001",
        "rule_id": "SQLI-001",
        "vuln_class": "SQL Injection",
        "file": "app.py",
        "line": 7,
        "confirmed": True,
        "severity": "CRITICAL",
        "explanation": "Unsanitized input reaches SQLite cursor.",
        "patch_diff": diff,
        "loop_status": "ACCEPTED",
        "confidence": 0.95,
    }
    (artifacts_dir / "confirmed_findings.json").write_text(
        json.dumps([finding_record], indent=2), encoding="utf-8"
    )
    return job.job_id, "FND-001"


def test_apply_fix_success_creates_orig_and_patches_file(tmp_path: Path):
    manager = JobManager(base_output_dir=str(tmp_path / "api_runs"))
    job_id, finding_id = _setup_test_job(tmp_path, manager)

    res = manager.apply_fix(job_id, finding_id)
    assert res["success"] is True
    assert res["file"] == "app.py"
    assert res["rule_id"] == "SQLI-001"
    assert res["backup"] == "app.py.orig"
    assert res["error"] is None

    app_py = tmp_path / "repo" / "app.py"
    orig_file = tmp_path / "repo" / "app.py.orig"

    # .orig backup created with original content
    assert orig_file.exists()
    assert orig_file.read_text(encoding="utf-8") == VULN_PYTHON_CONTENT

    # Target file modified with patched content
    patched_content = app_py.read_text(encoding="utf-8")
    assert 'query = "SELECT * FROM users WHERE username = ?"' in patched_content
    assert 'cursor.execute(query, (username,))' in patched_content
    assert 'query = f"SELECT * FROM users WHERE username' not in patched_content


def test_apply_fix_idempotent(tmp_path: Path):
    manager = JobManager(base_output_dir=str(tmp_path / "api_runs"))
    job_id, finding_id = _setup_test_job(tmp_path, manager)

    # First apply
    res1 = manager.apply_fix(job_id, finding_id)
    assert res1["success"] is True

    orig_file = tmp_path / "repo" / "app.py.orig"
    assert orig_file.read_text(encoding="utf-8") == VULN_PYTHON_CONTENT

    # Second apply on the already patched file must be idempotent
    res2 = manager.apply_fix(job_id, finding_id)
    assert res2["success"] is True
    assert res2.get("already_applied") is True or res2.get("note") is not None
    assert res2["error"] is None

    # .orig content must not be overwritten by the patched version!
    assert orig_file.read_text(encoding="utf-8") == VULN_PYTHON_CONTENT

    # File still cleanly patched
    app_py = tmp_path / "repo" / "app.py"
    assert 'query = "SELECT * FROM users WHERE username = ?"' in app_py.read_text(encoding="utf-8")


def test_apply_fix_bad_diff_fails_with_reason(tmp_path: Path):
    manager = JobManager(base_output_dir=str(tmp_path / "api_runs"))
    job_id, finding_id = _setup_test_job(tmp_path, manager, diff=BAD_PATCH_DIFF)

    res = manager.apply_fix(job_id, finding_id)
    assert res["success"] is False
    assert res["error"] is not None
    assert "Could not locate expected text in file" in res["error"]

    # File must not be modified and no .orig created
    app_py = tmp_path / "repo" / "app.py"
    orig_file = tmp_path / "repo" / "app.py.orig"
    assert app_py.read_text(encoding="utf-8") == VULN_PYTHON_CONTENT
    assert not orig_file.exists()


def test_apply_fixes_bulk_loops_over_single(tmp_path: Path):
    manager = JobManager(base_output_dir=str(tmp_path / "api_runs"))
    target_repo = tmp_path / "repo"
    target_repo.mkdir(parents=True, exist_ok=True)

    file1 = target_repo / "app.py"
    file1.write_text(VULN_PYTHON_CONTENT, encoding="utf-8")

    file2 = target_repo / "second.py"
    file2.write_text(VULN_PYTHON_CONTENT, encoding="utf-8")

    diff2 = SQLI_PATCH_DIFF.replace("app.py", "second.py")

    job = manager.create_job(target_repo=str(target_repo), engine="linear")
    artifacts_dir = Path(job.output_dir) / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    findings = [
        {
            "id": "FND-1",
            "rule_id": "SQLI-001",
            "file": "app.py",
            "line": 7,
            "confirmed": True,
            "patch_diff": SQLI_PATCH_DIFF,
        },
        {
            "id": "FND-2",
            "rule_id": "SQLI-001",
            "file": "second.py",
            "line": 7,
            "confirmed": True,
            "patch_diff": diff2,
        },
    ]
    (artifacts_dir / "confirmed_findings.json").write_text(json.dumps(findings, indent=2), encoding="utf-8")

    bulk_res = manager.apply_fixes(job.job_id)
    assert bulk_res["success"] is True
    assert bulk_res["applied_count"] == 2
    assert bulk_res["failed_count"] == 0
    assert len(bulk_res["applied"]) == 2

    assert (target_repo / "app.py.orig").exists()
    assert (target_repo / "second.py.orig").exists()


def test_revert_restores_from_orig(tmp_path: Path):
    manager = JobManager(base_output_dir=str(tmp_path / "api_runs"))
    job_id, finding_id = _setup_test_job(tmp_path, manager)

    apply_res = manager.apply_fix(job_id, finding_id)
    assert apply_res["success"] is True

    app_py = tmp_path / "repo" / "app.py"
    orig_file = tmp_path / "repo" / "app.py.orig"
    assert orig_file.exists()

    revert_res = manager.revert_fixes(job_id)
    assert revert_res["success"] is True
    assert revert_res["reverted_count"] == 1
    assert "app.py" in revert_res["reverted"]

    # Original content restored
    assert app_py.read_text(encoding="utf-8") == VULN_PYTHON_CONTENT
    # .orig backup deleted
    assert not orig_file.exists()


def test_diff_preview(tmp_path: Path):
    manager = JobManager(base_output_dir=str(tmp_path / "api_runs"))
    job_id, finding_id = _setup_test_job(tmp_path, manager)

    preview = manager.get_diff_preview(job_id, finding_id)
    assert preview["success"] is True
    assert preview["dry_run_success"] is True
    assert preview["diff"] == SQLI_PATCH_DIFF
    assert preview["file"] == "app.py"
    assert preview["error"] is None

    # File on disk remains untouched
    app_py = tmp_path / "repo" / "app.py"
    assert app_py.read_text(encoding="utf-8") == VULN_PYTHON_CONTENT


def test_non_local_target_rejected(tmp_path: Path):
    manager = JobManager(base_output_dir=str(tmp_path / "api_runs"))
    job_id, finding_id = _setup_test_job(tmp_path, manager)

    res = manager.apply_fix(job_id, finding_id, target_dir="https://github.com/org/repo.git")
    assert res["success"] is False
    assert "not an accessible local directory" in res["error"]


def test_api_endpoints_via_testclient(tmp_path: Path):
    from analyst.api.manager import GLOBAL_JOB_MANAGER
    job_id, finding_id = _setup_test_job(tmp_path, GLOBAL_JOB_MANAGER)

    client = TestClient(app)

    # 1. Diff preview endpoint
    res_preview = client.get(f"/api/jobs/{job_id}/findings/{finding_id}/diff-preview")
    assert res_preview.status_code == 200
    assert res_preview.json()["dry_run_success"] is True

    # 2. Single apply endpoint
    res_apply = client.post(f"/api/jobs/{job_id}/findings/{finding_id}/apply")
    assert res_apply.status_code == 200
    data = res_apply.json()
    assert data["success"] is True
    assert data["file"] == "app.py"
    assert data["backup"] == "app.py.orig"

    # Verify disk
    app_py = tmp_path / "repo" / "app.py"
    assert 'query = "SELECT * FROM users WHERE username = ?"' in app_py.read_text(encoding="utf-8")

    # 3. Revert endpoint
    res_revert = client.post(f"/api/jobs/{job_id}/revert")
    assert res_revert.status_code == 200
    rev_data = res_revert.json()
    assert rev_data["success"] is True
    assert rev_data["reverted_count"] == 1
    assert app_py.read_text(encoding="utf-8") == VULN_PYTHON_CONTENT
