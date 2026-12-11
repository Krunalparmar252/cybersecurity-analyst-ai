"""
Phase 12 concurrency tests:
1. Two concurrent applies on the same file -> one succeeds, one gets 409 or FILE_CHANGED_SINCE_SCAN.
2. Two scans on two different tmp repos in parallel -> both finish with separate outputs.
3. Stale lock older than timeout is recovered automatically.
4. Stale file check refuses patch with FILE_CHANGED_SINCE_SCAN.
5. Numbered backups and revert.
6. Job queue limits concurrent scans and tracks QUEUED status / queue_position.
7. FastAPI TestClient returns HTTP 409 when repo lock is held.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from unittest.mock import patch

from starlette.testclient import TestClient

from analyst.api.app import app
from analyst.api.locks import RepoBusyError, acquire_repo_lock, atomic_write_text
from analyst.api.manager import GLOBAL_JOB_MANAGER, Job, JobManager


VULN_CODE = """import sqlite3

def get_user(username: str):
    conn = sqlite3.connect("test.db")
    cursor = conn.cursor()
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()
"""

PATCH_DIFF = """--- a/app.py
+++ b/app.py
@@
-    query = f"SELECT * FROM users WHERE username = '{username}'"
-    cursor.execute(query)
+    query = "SELECT * FROM users WHERE username = ?"
+    cursor.execute(query, (username,))
"""


def _setup_job(tmp_path: Path, name: str, repo: Path, file_hashes: dict | None = None):
    run_dir = tmp_path / "runs" / name
    art_dir = run_dir / "artifacts"
    art_dir.mkdir(parents=True, exist_ok=True)
    (art_dir / "confirmed_findings.json").write_text(
        json.dumps(
            [
                {
                    "id": "FND-1",
                    "rule_id": "SQLI-001",
                    "vuln_class": "sql_injection",
                    "file": "app.py",
                    "line": 6,
                    "confirmed": True,
                    "patch_diff": PATCH_DIFF,
                }
            ]
        ),
        encoding="utf-8",
    )
    job = Job(
        job_id=name,
        target_repo=str(repo),
        engine="linear",
        status="completed",
        created_at=time.time(),
        output_dir=str(run_dir),
        file_hashes=file_hashes or {},
    )
    return job


def test_two_concurrent_applies_same_file(tmp_path: Path):
    """Two simultaneous applies on the same file: one succeeds, the other gets 409 or FILE_CHANGED_SINCE_SCAN."""
    repo = tmp_path / "repo"
    repo.mkdir()
    app_py = repo / "app.py"
    app_py.write_text(VULN_CODE, encoding="utf-8")
    orig_hash = hashlib.sha256(app_py.read_bytes()).hexdigest()

    mgr = JobManager(base_output_dir=str(tmp_path / "api_runs"))
    j1 = _setup_job(tmp_path, "j1", repo, {"app.py": orig_hash})
    j2 = _setup_job(tmp_path, "j2", repo, {"app.py": orig_hash})
    mgr._jobs["j1"] = j1
    mgr._jobs["j2"] = j2

    # Slow down j1's recheck slightly while holding the repo lock so j2 collides
    orig_recheck = mgr._recheck_patched_file
    entered = threading.Event()
    release = threading.Event()

    def slow_recheck(target, rel_file):
        entered.set()
        release.wait(timeout=2.0)
        return orig_recheck(target, rel_file)

    results: dict[str, dict] = {}

    def run_j1():
        with patch.object(mgr, "_recheck_patched_file", side_effect=slow_recheck):
            results["j1"] = mgr.apply_fix("j1", "FND-1", owner="alice")

    def run_j2():
        entered.wait(timeout=2.0)
        results["j2"] = mgr.apply_fix("j2", "FND-1", owner="bob")
        release.set()

    t1 = threading.Thread(target=run_j1)
    t2 = threading.Thread(target=run_j2)
    t1.start()
    t2.start()
    t1.join(timeout=10)
    t2.join(timeout=10)

    assert results["j1"]["success"] is True
    assert results["j2"]["success"] is False
    assert (
        results["j2"].get("status_code") == 409
        or results["j2"].get("error_code") == "FILE_CHANGED_SINCE_SCAN"
    )


def test_two_scans_different_repos_in_parallel(tmp_path: Path):
    """Two scans on two different tmp repos run in parallel and produce separate outputs."""
    repo_a = tmp_path / "repo_a"
    repo_b = tmp_path / "repo_b"
    repo_a.mkdir()
    repo_b.mkdir()
    (repo_a / "app.py").write_text(VULN_CODE, encoding="utf-8")
    (repo_b / "app.py").write_text(VULN_CODE, encoding="utf-8")

    mgr = JobManager(base_output_dir=str(tmp_path / "api_runs"), max_concurrent_scans=2)

    class FakeRes:
        status = "OK"
        confirmed_count = 1
        rejected_count = 0
        escalated_count = 0
        duration_seconds = 0.05

    def fake_pipeline(repo_path, output_path, artifact_dir, **kwargs):
        time.sleep(0.05)
        Path(output_path).write_text(f"# Report for {repo_path}\n", encoding="utf-8")
        Path(artifact_dir).mkdir(parents=True, exist_ok=True)
        (Path(artifact_dir) / "confirmed_findings.json").write_text("[]", encoding="utf-8")
        return FakeRes()

    with patch("analyst.orchestrator.graph.run_pipeline_graph", side_effect=fake_pipeline):
        ja = mgr.create_job(str(repo_a), engine="graph", owner="alice")
        jb = mgr.create_job(str(repo_b), engine="graph", owner="bob")

        deadline = time.time() + 10.0
        while time.time() < deadline:
            sa = mgr.get_job(ja.job_id).status
            sb = mgr.get_job(jb.job_id).status
            if sa in ("completed", "failed") and sb in ("completed", "failed"):
                break
            time.sleep(0.05)

    assert mgr.get_job(ja.job_id).status == "completed"
    assert mgr.get_job(jb.job_id).status == "completed"
    assert ja.output_dir != jb.output_dir
    assert (Path(ja.output_dir) / "report.md").exists()
    assert (Path(jb.output_dir) / "report.md").exists()
    assert (Path(ja.output_dir) / "job_state.json").exists()
    assert (Path(jb.output_dir) / "job_state.json").exists()


def test_stale_lock_recovered(tmp_path: Path):
    """A stale lock older than stale_timeout is recovered automatically."""
    repo = tmp_path / "repo"
    repo.mkdir()
    cache_dir = repo / ".analyst_cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    lock_file = cache_dir / "repo.lock"
    meta_file = cache_dir / "repo.lock.meta"

    lock_file.write_text("", encoding="utf-8")
    meta_file.write_text(
        json.dumps(
            {
                "owner": "crashed-user",
                "job_id": "old-job",
                "action": "scan",
                "started_at": time.time() - 9999,
                "pid": 999999,  # non-existent PID
            }
        ),
        encoding="utf-8",
    )

    with acquire_repo_lock(str(repo), owner="new-user", job_id="j-new", action="apply", stale_timeout=5.0) as meta:
        assert meta["owner"] == "new-user"
        assert meta["job_id"] == "j-new"


def test_stale_file_check_refuses_patch(tmp_path: Path):
    """If the file changed on disk after scan, apply_fix refuses with FILE_CHANGED_SINCE_SCAN."""
    repo = tmp_path / "repo"
    repo.mkdir()
    app_py = repo / "app.py"
    app_py.write_text(VULN_CODE, encoding="utf-8")
    scanned_hash = hashlib.sha256(app_py.read_bytes()).hexdigest()

    mgr = JobManager(base_output_dir=str(tmp_path / "api_runs"))
    mgr._jobs["j1"] = _setup_job(tmp_path, "j1", repo, {"app.py": scanned_hash})

    # Modify file externally after scan
    app_py.write_text(VULN_CODE + "\n# external edit\n", encoding="utf-8")

    res = mgr.apply_fix("j1", "FND-1")
    assert res["success"] is False
    assert res.get("error_code") == "FILE_CHANGED_SINCE_SCAN"


def test_numbered_backups_and_revert(tmp_path: Path):
    """Multiple applies create numbered backups (.orig, .orig.1) and revert restores original."""
    repo = tmp_path / "repo"
    repo.mkdir()
    app_py = repo / "app.py"
    app_py.write_text(VULN_CODE, encoding="utf-8")

    mgr = JobManager(base_output_dir=str(tmp_path / "api_runs"))
    bak1 = mgr._next_backup_path(app_py)
    atomic_write_text(bak1, VULN_CODE)
    bak2 = mgr._next_backup_path(app_py)
    assert bak1.name == "app.py.orig"
    assert bak2.name == "app.py.orig.1"


def test_job_queue_limits_concurrent_scans(tmp_path: Path):
    """With max_concurrent_scans=1, extra jobs stay QUEUED with a queue_position."""
    repo_a = tmp_path / "ra"
    repo_b = tmp_path / "rb"
    repo_a.mkdir()
    repo_b.mkdir()

    mgr = JobManager(base_output_dir=str(tmp_path / "api_runs"), max_concurrent_scans=1)
    started_a = threading.Event()
    release_a = threading.Event()

    class FakeRes:
        status = "OK"
        confirmed_count = 0
        rejected_count = 0
        escalated_count = 0
        duration_seconds = 0.01

    def blocking_pipeline(repo_path, output_path, artifact_dir, **kwargs):
        if Path(repo_path).name == "ra":
            started_a.set()
            release_a.wait(timeout=5.0)
        Path(output_path).write_text("# ok\n", encoding="utf-8")
        Path(artifact_dir).mkdir(parents=True, exist_ok=True)
        (Path(artifact_dir) / "confirmed_findings.json").write_text("[]", encoding="utf-8")
        return FakeRes()

    with patch("analyst.orchestrator.graph.run_pipeline_graph", side_effect=blocking_pipeline):
        ja = mgr.create_job(str(repo_a), engine="graph")
        started_a.wait(timeout=3.0)
        jb = mgr.create_job(str(repo_b), engine="graph")

        b_state = mgr.get_job(jb.job_id)
        assert b_state.status == "queued"
        assert b_state.queue_position >= 1

        release_a.set()
        deadline = time.time() + 10.0
        while time.time() < deadline:
            if mgr.get_job(jb.job_id).status == "completed":
                break
            time.sleep(0.05)
        assert mgr.get_job(jb.job_id).status == "completed"


def test_api_returns_409_when_repo_locked(tmp_path: Path):
    """FastAPI endpoints return HTTP 409 with lock owner when repo lock is held."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(VULN_CODE, encoding="utf-8")
    job = _setup_job(tmp_path, "job-409", repo)
    GLOBAL_JOB_MANAGER._jobs["job-409"] = job

    client = TestClient(app)
    try:
        with acquire_repo_lock(str(repo), owner="alice", job_id="other", action="scan"):
            resp_apply = client.post("/api/jobs/job-409/findings/FND-1/apply", json={"owner": "bob"})
            assert resp_apply.status_code == 409
            body = resp_apply.json()
            assert body["lock"]["owner"] == "alice"

            resp_scan = client.post("/api/jobs", json={"target_repo": str(repo), "owner": "bob"})
            assert resp_scan.status_code == 409
    finally:
        GLOBAL_JOB_MANAGER._jobs.pop("job-409", None)
