PHASE 1 - MAKE APPLY PATCH REALLY CHANGE THE REPO
Backend:
 - Add POST /api/jobs/{job_id}/findings/{finding_id}/apply in analyst/api/app.py, backed by a new JobManager.apply_fix(job_id, finding_id, target_dir=None) in analyst/api/manager.py.
   Refactor apply_fixes() to loop over apply_fix() so single and bulk share one code path.
 - apply_fix must: resolve the target dir, reject non-local targets with a clear error, read the file, run apply_patch_to_text, write a one-time .orig backup,
   write the patched file atomically (temp file + os.replace), and return {success, file, rule_id, backup, error}.
 - Use the same PatchApplyError reasons in the response. Never return success=true when zero files changed.
 - Add GET /api/jobs/{job_id}/findings/{finding_id}/diff-preview that returns the unified diff of what would change (dry run).
 - Add POST /api/jobs/{job_id}/revert that restores from .orig backups.
Frontend (lib/api.ts and callers):
 - Delete the mock branches. applyPatch() and applyAllPatchesForScan() must call the backend, await the JSON, and surface applied, failed and error text to the UI.
 - Remove the silent catch. On failure show the real reason in the existing notice banner (findings/[id]/page.tsx and scan/[id]/page.tsx).
 - Only set a finding to applied after the backend confirms. Re-fetch the job after apply instead of patching local state.
 - Make real-backend mode the default whenever NEXT_PUBLIC_API_URL is set. Keep the mock only when the backend is unreachable, and show a visible Demo Mode badge in that case.
 - Rename the button label to reflect reality: Apply Patch to Repository.
Tests: tests/test_apply_fixes.py using tmp_path: vulnerable file in, patched file out on disk, .orig created, second apply is idempotent, bad diff returns failed with a reason.
Acceptance: make verify-apply passes, and clicking Apply Patch changes the file on disk (git diff shows it).
