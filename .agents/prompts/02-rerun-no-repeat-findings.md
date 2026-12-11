PHASE 2 - RE-SCAN MUST NOT REPORT FIXED FINDINGS AGAIN
 - After a successful apply, update the scan cache: for each patched file delete its entry from findings_by_file in .analyst_cache/last_scan.json,
   and set last_commit to null so the next incremental run treats the file as changed. Add invalidate_files(repo_root, rel_paths) to analyst/ingestion/scan_cache.py.
 - Persist applied state in the job (applied_fix_ids) and have get_findings/get_fixes exclude or flag applied ones.
 - In _apply_incremental_filter, never carry forward a cached finding for a file whose current content hash differs from the hash stored at scan time.
   Store a sha256 per file in the cache (schema_version 2, keep v1 readable and treat it as full scan).
 - Make get_changed_files robust for non-git folders by falling back to content hashes.
 - After apply, optionally trigger a targeted rule.recheck on only the patched files and return remaining violations in the apply response.
 - Make sure *.orig and .analyst_cache are never ingested (IGNORED_DIR_NAMES / extension filter in analyst/ingestion/manifest.py).
Tests: tests/test_rescan_after_apply.py - scan demo_app_phase2 copy, apply all, rescan with incremental=True, assert the patched findings are gone.
Acceptance: make verify-rescan passes. Manual: scan, apply, scan again on the same repo gives fewer findings.
