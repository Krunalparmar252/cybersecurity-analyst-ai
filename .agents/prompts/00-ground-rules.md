PHASE 0 - GROUND RULES (read first, applies to every phase)
Project: Next.js 14 (app router, Tailwind, GSAP, Lenis, zustand) frontend + FastAPI/Python backend in analyst/.
Work phase by phase. After each phase run: make typecheck && make lint && make test. Do not start the next phase while red.
Never edit .env, never commit secrets. Keep every existing route working: / , /architecture , /dashboard , /scan/new ,
/scan/[id] , /findings , /findings/[id] , /traffic , /reports , /settings.
Prefer small, reviewable commits: one per phase.
Root causes already found (do not re-investigate, just fix):
 R1. lib/api.ts applyPatch() is a MOCK. It only mutates in-memory state and sets exploitStatus to PATCH_CONFIRMED_IMMUNE. It never calls the backend.
 R2. lib/api.ts applyAllPatchesForScan() only calls POST /api/jobs/{id}/apply when NEXT_PUBLIC_USE_REAL_BACKEND is true, wraps it in try/catch that swallows errors,
     ignores the response body, and reports success with a locally computed count. So the UI says applied while nothing was written.
 R3. analyst/api/app.py exposes only the bulk apply endpoint. There is no per-finding apply endpoint.
 R4. analyst/api/manager.py apply_fixes() writes files but does not invalidate the incremental scan cache (analyst/ingestion/scan_cache.py)
     and does not mark findings as fixed, so a re-run on the same repo carries the old findings forward or re-reports them.
 R5. analyst/orchestrator/pipeline.py _apply_incremental_filter() carries findings forward per file from .analyst_cache/last_scan.json keyed on last_commit.
     Applied patches are uncommitted, so correctness depends on git status. Non-git repos and edge cases fall back to stale cache.
