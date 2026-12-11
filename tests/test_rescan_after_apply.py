"""
Phase 2 verification tests: Re-scan must not report fixed findings again.
Tests cache invalidation, sha256 hash-based change detection (schema_version 2),
v1 backward readability, non-git folder hash fallback, *.orig / .analyst_cache
exclusion from ingestion, and end-to-end demo_app_phase2 scan -> apply -> rescan.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from analyst.api.manager import Job, JobManager
from analyst.ingestion.manifest import ingest_repo
from analyst.ingestion.scan_cache import (
    CACHE_DIR_NAME,
    CACHE_FILE_NAME,
    CACHE_SCHEMA_VERSION,
    get_changed_files,
    invalidate_files,
    load_cache,
    save_cache,
)
from analyst.orchestrator.pipeline import _apply_incremental_filter, run_pipeline


DEMO_PHASE2 = Path(__file__).resolve().parent.parent / "demo_app_phase2"


def test_rescan_after_apply_demo_app_phase2(tmp_path: Path):
    """Scan demo_app_phase2 copy, apply all patches, rescan incrementally,
    and assert patched findings are gone and .orig/.analyst_cache are ignored."""
    repo = tmp_path / "demo_copy"
    shutil.copytree(DEMO_PHASE2, repo)

    out1 = tmp_path / "report1.md"
    art1 = tmp_path / "artifacts1"
    res1 = run_pipeline(
        repo_path=str(repo),
        output_path=str(out1),
        artifact_dir=str(art1),
        offline=True,
        incremental=True,
    )
    assert res1.status in ("OK", "PARTIAL")
    assert res1.confirmed_count > 0

    # Verify schema_version 2 cache with file_hashes was written
    cache1 = load_cache(repo)
    assert cache1 is not None
    assert cache1["schema_version"] == CACHE_SCHEMA_VERSION
    assert isinstance(cache1.get("file_hashes"), dict)
    assert len(cache1["file_hashes"]) > 0

    # Register job with JobManager and apply all patches
    mgr = JobManager(base_output_dir=str(tmp_path / "runs"))
    job = Job(
        job_id="job-phase2-rescan",
        target_repo=str(repo),
        engine="pipeline",
        status="completed",
        created_at=0.0,
        output_dir=str(tmp_path),
    )
    # Place artifacts under tmp_path/artifacts as expected by JobManager
    job_art = tmp_path / "artifacts"
    shutil.copytree(art1, job_art)
    mgr._jobs[job.job_id] = job

    apply_res = mgr.apply_fixes(job.job_id)
    assert apply_res["applied_count"] > 0

    # Verify get_findings / get_fixes flag applied items
    fixes = mgr.get_fixes(job.job_id)
    assert any(f.get("applied") is True for f in fixes)
    findings_data = mgr.get_findings(job.job_id)
    assert any(f.get("applied") is True for f in findings_data["confirmed"])

    # Verify cache was invalidated (last_commit is None)
    cache_after_apply = load_cache(repo)
    assert cache_after_apply is not None
    assert cache_after_apply["last_commit"] is None

    # Rescan with incremental=True
    out2 = tmp_path / "report2.md"
    art2 = tmp_path / "artifacts2"
    res2 = run_pipeline(
        repo_path=str(repo),
        output_path=str(out2),
        artifact_dir=str(art2),
        offline=True,
        incremental=True,
    )
    assert res2.status in ("OK", "PARTIAL")
    assert res2.confirmed_count < res1.confirmed_count

    # Verify *.orig and .analyst_cache are never ingested
    ing = ingest_repo(str(repo))
    ingested_paths = [f.path for f in ing.manifest.files]
    assert not any(p.endswith(".orig") for p in ingested_paths)
    assert not any(".analyst_cache" in p for p in ingested_paths)


def test_invalidate_files_clears_entries_and_commit(tmp_path: Path):
    """invalidate_files removes patched files from findings_by_file and resets last_commit."""
    app_file = tmp_path / "app.py"
    other_file = tmp_path / "other.py"
    app_file.write_text("x = 1\n", encoding="utf-8")
    other_file.write_text("y = 2\n", encoding="utf-8")

    save_cache(
        tmp_path,
        last_commit="abc1234",
        findings_by_file={
            "app.py": [{"rule_id": "SQLI-001", "line": 1}],
            "other.py": [{"rule_id": "XSS-001", "line": 1}],
        },
    )

    updated = invalidate_files(tmp_path, ["app.py"])
    assert updated is True

    cache = load_cache(tmp_path)
    assert cache is not None
    assert cache["last_commit"] is None
    assert "app.py" not in cache["findings_by_file"]
    assert "other.py" in cache["findings_by_file"]
    assert "app.py" not in cache["file_hashes"]
    assert "other.py" in cache["file_hashes"]


def test_get_changed_files_non_git_hash_fallback(tmp_path: Path):
    """get_changed_files falls back to content hashes for non-git directories."""
    f1 = tmp_path / "a.py"
    f2 = tmp_path / "b.py"
    f1.write_text("print('a')\n", encoding="utf-8")
    f2.write_text("print('b')\n", encoding="utf-8")

    save_cache(tmp_path, last_commit=None, findings_by_file={"a.py": [], "b.py": []})
    cache = load_cache(tmp_path)
    assert cache is not None
    hashes = cache["file_hashes"]

    # Modify a.py, delete b.py, add c.py
    f1.write_text("print('a modified')\n", encoding="utf-8")
    f2.unlink()
    (tmp_path / "c.py").write_text("print('c')\n", encoding="utf-8")

    changed = get_changed_files(tmp_path, last_commit=None, file_hashes=hashes)
    assert changed is not None
    assert "a.py" in changed.modified
    assert "b.py" in changed.deleted
    assert "c.py" in changed.added


def test_v1_cache_readable_and_treated_as_full_scan(tmp_path: Path):
    """v1 cache is readable by load_cache but treated as full scan by _apply_incremental_filter."""
    cache_dir = tmp_path / CACHE_DIR_NAME
    cache_dir.mkdir(parents=True, exist_ok=True)
    (cache_dir / CACHE_FILE_NAME).write_text(
        json.dumps(
            {
                "schema_version": 1,
                "repo_path": str(tmp_path),
                "last_commit": "deadbeef",
                "scanned_at": "2026-01-01T00:00:00+00:00",
                "findings_by_file": {"app.py": [{"rule_id": "SQLI-001", "line": 1}]},
            }
        ),
        encoding="utf-8",
    )

    loaded = load_cache(tmp_path)
    assert loaded is not None
    assert loaded["schema_version"] == 1

    candidates = []
    merged, summary = _apply_incremental_filter(str(tmp_path), candidates)
    assert merged is candidates
    assert summary is None


def test_apply_fix_returns_remaining_violations(tmp_path: Path):
    """apply_fix runs targeted rule.recheck on the patched file and returns remaining_violations."""
    repo = tmp_path / "repo"
    repo.mkdir()
    target_file = repo / "app.py"
    target_file.write_text(
        "import sqlite3\ndef q(conn, uid):\n    return conn.execute(f'SELECT * FROM u WHERE id = {uid}')\n",
        encoding="utf-8",
    )

    art_dir = tmp_path / "artifacts"
    art_dir.mkdir()
    diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -2,2 +2,2 @@\n"
        " def q(conn, uid):\n"
        "-    return conn.execute(f'SELECT * FROM u WHERE id = {uid}')\n"
        "+    return conn.execute('SELECT * FROM u WHERE id = ?', (uid,))\n"
    )
    (art_dir / "confirmed_findings.json").write_text(
        json.dumps(
            [
                {
                    "id": "FND-1",
                    "rule_id": "SQLI-001",
                    "vuln_class": "sql_injection",
                    "file": "app.py",
                    "line": 3,
                    "confirmed": True,
                    "patch_diff": diff,
                }
            ]
        ),
        encoding="utf-8",
    )

    mgr = JobManager(base_output_dir=str(tmp_path / "runs"))
    mgr._jobs["j1"] = Job(
        job_id="j1",
        target_repo=str(repo),
        engine="pipeline",
        status="completed",
        created_at=0.0,
        output_dir=str(tmp_path),
    )

    res = mgr.apply_fix("j1", "FND-1")
    assert res["success"] is True
    assert "remaining_violations" in res
    assert res["remaining_violations"] == []
