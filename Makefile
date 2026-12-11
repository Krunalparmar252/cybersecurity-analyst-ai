# =============================================================================
#  cybersecurity-analyst-ai  -  Makefile (Antigravity edition)
#
#  Usage in Antigravity:
#     make workflow      writes .agents/workflows/final-edition.md  (run it as /final-edition)
#     make prompts       writes one prompt file per task to .agents/prompts/
#     make brief         prints the full brief to paste into the agent chat
#     make phase-1 ...   prints one phase brief at a time (phase-1 .. phase-10)
#     make verify        typecheck + lint + tests + build + bundle-size gate
#
#  Original benchmark targets are kept at the bottom.
# =============================================================================

SHELL  := bash
PY     ?= python
NPM    ?= npm
WF     := .agents/workflows/final-edition.md

.DEFAULT_GOAL := help
.PHONY: help setup dev dev-api dev-web build start lint typecheck test test-py test-web \
        e2e perf verify verify-apply verify-rescan clean tidy brief workflow \
        phase-0 phase-1 phase-2 phase-3 phase-4 phase-5 phase-6 phase-7 phase-8 phase-9 phase-10 \
        all benchmarks fetch-benchmarks run-benchmarks labels

help:
	@echo "setup | dev | dev-api | dev-web | build | lint | typecheck | test | e2e | perf | verify"
	@echo "verify-apply | verify-rescan | clean | tidy"
	@echo "brief | workflow | phase-0 .. phase-10"

# ----------------------------------------------------------------- toolchain --
setup:
	$(PY) -m pip install -r requirements.txt
	$(NPM) install

dev-api:
	$(PY) -m uvicorn analyst.api.app:app --reload --port 8000

dev-web:
	NEXT_PUBLIC_USE_REAL_BACKEND=true NEXT_PUBLIC_API_URL=http://localhost:8000 $(NPM) run dev

# run both: API in background, web in foreground
dev:
	@$(MAKE) -j2 dev-api dev-web

build:
	$(NPM) run build

start:
	$(NPM) run start

lint:
	$(NPM) run lint
	-ruff check analyst

typecheck:
	npx tsc --noEmit

test-py:
	pytest -q

test-web:
	$(NPM) run test

test: test-py test-web

e2e:
	$(NPM) run test:e2e

perf: build
	$(NPM) run test:perf

verify: typecheck lint test build perf
	@echo "VERIFY OK"

# --- targeted checks for the two backend bugs --------------------------------
verify-apply:
	pytest -q tests/test_apply_fixes.py

verify-rescan:
	pytest -q tests/test_rescan_after_apply.py

verify-concurrency:
	pytest -q tests/test_concurrency.py

clean:
	rm -rf .next .pytest_cache .ruff_cache test-results tsconfig.tsbuildinfo
	find . -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true

# remove generated / local-only files from git tracking (does NOT delete from disk)
tidy:
	git rm -r --cached --ignore-unmatch -q .venv venv .next node_modules .pytest_cache .ruff_cache \
	    __pycache__ test-results tsconfig.tsbuildinfo api_runs artifacts real_world_run .env
	git rm --cached --ignore-unmatch -q 'analyst/orchestrator/*.mid1_backup' 'analyst/orchestrator/*.pre_agentic_backup'
	@echo "Now make sure .gitignore lists: .venv venv .next node_modules api_runs artifacts real_world_run .env *.orig .analyst_cache __pycache__ *.tsbuildinfo"

# =============================================================================
#  AGENT BRIEFS  (plain text, no shell expansion: each lives in an env var)
# =============================================================================

define P0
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
endef

define P1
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
endef

define P2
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
endef

define P3
PHASE 3 - THEME: DEEP-BLACK EMERALD GRADIENT (match the reference image exactly)
Reference: near-black canvas with a soft blurred emerald/teal aurora that sweeps from the upper-left down through the center and fades to the right. No hard edges, no grain overlay required.
Tokens (put them in styles/tokens.css, import from globals.css, and map them in tailwind.config.ts, replacing the current navy + amber palette):
  --bg-canvas: #0A0E0F;  --bg-surface: #0F1517;  --bg-surface-subtle: #131C1E;  --bg-surface-elevated: #1A2628;
  --aurora-1: #1B9C7E;  --aurora-2: #146B5C;  --aurora-3: #0C3A3A;  --aurora-4: #0A2326;
  --signal: #2FD4A4;  --signal-hover: #5BE3BC;  --signal-dim: rgba(47,212,164,0.14);
  --line: rgba(255,255,255,0.08);  --line-strong: rgba(47,212,164,0.28);
  text: #ECF5F2 / #9FB5B0 / #6B817C.
Severity colors stay distinct from the brand color (critical red, high orange, medium yellow, low blue).
Build one reusable <AuroraBackground/> in components/ui: fixed, pointer-events-none, three blurred radial-gradient blobs (blur 80-120px) positioned like the image,
slow drift animation with transform only, disabled under prefers-reduced-motion. Use it in both route groups so marketing and app share one look.
Cards use translucent surfaces: background rgba(15,21,23,0.6), backdrop-filter blur(14px), 1px border var(--line), gradient border on hover.
Replace every hard-coded amber/hex in components and pages with tokens. Contrast must stay at least WCAG AA.
endef

define P4
PHASE 4 - ONE DOCK FOR THE WHOLE SITE (kill the left sidebar)
Problem: marketing pages show the nav on top, but the app group swaps to a left sidebar in app/(app)/layout.tsx, which looks inconsistent.
Build components/layout/Dock.tsx and use it from BOTH app/(marketing)/layout.tsx and app/(app)/layout.tsx. Delete the sidebar and the mobile drawer.
 - Floating glass pill, horizontally centered, fixed top on desktop (top: 16px + env(safe-area-inset-top)), fixed bottom on screens below 768px.
 - Items: Home, Dashboard, New Scan, Live, Findings, Traffic, Reports, Architecture, Settings, plus a search/command-palette button and a status dot (backend online/offline).
 - Icon-only by default. On hover or focus an item morphs: the pill widens, label slides in, neighbours scale 1.0 to 1.12 (macOS-style magnification using pointer distance, GPU transforms only).
 - Active item has a shared-layout highlight that morphs between items (use a single absolutely positioned indicator moved with transform, or Framer Motion layoutId if you add it).
 - Auto-hide on scroll down, reveal on scroll up, always visible at the top of the page.
 - Keyboard: arrow keys move focus, Enter navigates, Cmd/Ctrl+K opens the palette. aria-current on active item, proper nav landmark, 44px touch targets on mobile.
 - Remove sidebarCollapsed/toggleSidebar from lib/store.ts if unused afterwards. Page content gets top padding equal to the dock height, never a left margin.
Acceptance: navigating between / and /dashboard keeps the dock in the exact same place and style.
endef

define P5
PHASE 5 - FIX SCROLL OVERLAP + PAGINATION
Overlap bug (main page): sections overlap when scrolling to the bottom. Investigate components/motion/PinnedScene.tsx, StageRail.tsx, components/scenes/PinnedPipeline.tsx,
SmoothScroll.tsx and app/(marketing)/layout.tsx. Typical causes: pin-spacer height not recalculated after fonts/images/layout shifts, missing ScrollTrigger.refresh(),
sticky and fixed layers sharing z-index, 100vh on mobile, negative margins, animations leaving elements at transform offsets after unmount.
Fix: give each section its own stacking context (position: relative; isolation: isolate), set explicit z-index tiers in tokens, use 100svh/100dvh, call ScrollTrigger.refresh()
after document.fonts.ready and on resize (debounced), kill triggers on cleanup, and set anticipatePin. Add a Playwright test that scrolls to the bottom and asserts no section bounding boxes intersect.
Pagination (dashboard and findings): create components/ui/Pagination.tsx and hooks/usePagination.ts.
 - Dashboard scans list: 6 per page. Findings list: 10 per page. Reports: 8 per page.
 - Page size selector (6/12/24), prev/next, numbered pages with ellipsis, keyboard accessible, page stored in the URL (?page=2) so refresh and back work.
 - Wrap list items in React.memo, keep the page transition under 150ms, no layout jump (reserve min-height).
endef

define P6
PHASE 6 - DECLUTTER: SHOW LESS, REVEAL ON HOVER
The UI is crowded. Rules for every page (dashboard, scan, findings, traffic, reports, settings):
 - Default view shows only: title, severity chip, one-line summary, one primary metric.
 - Everything else (CWE, file path, rule id, confidence, timestamps, module stats, explanations) moves into a HoverCard / popover: components/ui/HoverCard.tsx.
   Opens after 120ms hover or on focus, closes on leave/blur/Escape, positions itself with flip logic so it never leaves the viewport, portal-rendered.
 - On touch devices there is no hover: the same content opens on tap and closes on outside tap. Never hide critical data behind hover only.
 - Dashboard: reduce to 4 KPI tiles, one chart, one paginated table. Move system modules into a collapsible panel.
 - Increase spacing scale (section gaps 48-64px desktop, 32px mobile), max content width 1200px, consistent card padding of 20-24px, smaller type steps (max 3 sizes per card).
endef

define P7
PHASE 7 - MOTION: MORPH + IN/OUT ANIMATIONS
 - Page transitions: rewrite components/motion/RouteTransition.tsx so outgoing pages animate OUT (opacity 1 to 0, translateY 0 to -8px, 180ms) and incoming pages animate IN
   (opacity 0 to 1, translateY 12px to 0, 260ms, ease cubic-bezier(0.22,1,0.36,1)). No waiting on blocking work; the new page must be interactive immediately.
 - Morph animations: list row to detail (findings/[id]) uses a shared element morph for the severity chip and title (View Transitions API where supported, FLIP fallback).
   Dock indicator morph (phase 4). Cards expand in place on click with height animation via grid-template-rows 0fr to 1fr.
 - Reveal on scroll: IntersectionObserver based, once only, stagger 40ms, transform and opacity only.
 - Modal/popover/toast: scale 0.96 to 1 + fade on enter, reverse on exit, using a small AnimatePresence-style helper (or CSS @starting-style).
 - Respect prefers-reduced-motion everywhere (swap to simple fades). Never animate width/height/top/left. Total JS animation budget: nothing runs while the tab is hidden.
endef

define P8
PHASE 8 - PERFORMANCE: FAST, NO LAG
 - Dynamic import heavy things: three / @react-three/fiber / drei only on the marketing hero (next/dynamic, ssr:false), GSAP plugins only where used, CommandPalette on first open.
 - Remove the global CustomCursor on touch devices and on the app group. Make SmoothScroll (Lenis) marketing-only and off for reduced motion.
 - App group data: add SWR-style caching in lib/store.ts or a small cache layer in lib/api.ts (stale-while-revalidate, 30s TTL, request de-duplication), optimistic UI only AFTER backend confirmation for patch actions.
 - Replace polling with SSE or a single 2s poll for the active scan only. Debounce search inputs (200ms). Virtualize or paginate any list over 50 rows (phase 5).
 - Add loading.tsx skeletons that match final layout (no spinners), prefetch dock links on hover, set next/font with display swap, images via next/image.
 - Backend: cache job list and report reads in memory with mtime invalidation in analyst/api/manager.py, add GZip middleware, return only needed fields on list endpoints.
 - Budgets enforced by make perf (scripts/test-bundle-size.mjs): marketing first-load JS under 220 kB, app routes under 150 kB. Lighthouse perf 90+ on /dashboard.
endef

define P9
PHASE 9 - RESPONSIVE ON EVERY DEVICE
 - Breakpoints: 360, 480, 768, 1024, 1280, 1536. Test each in Playwright (tests/e2e/responsive.spec.ts) for horizontal overflow (document.scrollWidth must equal innerWidth).
 - Mobile first CSS. Tables become stacked cards under 768px. Charts use container queries / ResizeObserver, never fixed pixel widths.
 - Use dvh/svh, safe-area insets, fluid type with clamp(), minimum 44px touch targets, no hover-only interactions (phase 6 fallback), font-size 16px on inputs to stop iOS zoom.
 - The dock switches to bottom position under 768px and shows 5 primary items plus a More sheet.
 - Code and diff viewers scroll horizontally inside their own container only.
endef

define P10
PHASE 10 - ORGANISE THE REPOSITORY
Frontend target layout (move with git mv, then fix imports, keep the @/ alias working):
  src/
    app/                     routes only: (marketing)/ and (app)/ with thin page.tsx files
    components/
      layout/                Dock, AuroraBackground, PageShell
      ui/                    Pagination, HoverCard, CommandPalette, Badge, Card, Skeleton
      motion/                existing motion primitives
      features/
        dashboard/ findings/ scan/ reports/ traffic/ marketing/ (scenes move here)
    hooks/                   usePagination, useMediaQuery, useReducedMotion
    lib/                     api/ (client.ts, jobs.ts, findings.ts, mock.ts), store.ts, types.ts, utils.ts
    styles/                  globals.css, tokens.css
Update tsconfig paths, tailwind content globs, vitest config and next.config.mjs for src/.
Backend: keep analyst/ as is. Delete analyst/orchestrator/pipeline.py.mid1_backup and pipeline.py.pre_agentic_backup (git history has them).
Move root clutter: PHASE*_REPORT.md, BENCHMARK_REPORT.md, PERF_REPORT.md, SECURITY_REPORT.md, DEMO_SCRIPT.md, log.md, tasks.md, implementation-plan.md, requirements.md, design.md
into docs/ (reports into docs/reports/). Move test_*.py and conftest.py from root into tests/. Move run_real_world_scan.py and manual_verify_reasoning.py into scripts/.
Move demo_app* fixtures into fixtures/. Keep README.md, Makefile, Dockerfile, package.json, pyproject.toml at root.
Run make tidy, extend .gitignore (.venv venv .next node_modules api_runs artifacts real_world_run .env *.orig .analyst_cache __pycache__ *.tsbuildinfo test-results).
SECURITY: .env is inside the project archive. Rotate any API key it contains and keep only .env.example in git.
Finish with make verify and update PROJECT_STRUCTURE.md and FRONTEND_ARCHITECTURE.md to the new layout.
endef

export P0 P1 P2 P3 P4 P5 P6 P7 P8 P9 P10

phase-0:  ; @printf '%s\n\n' "$$P0"
phase-1:  ; @printf '%s\n\n' "$$P1"
phase-2:  ; @printf '%s\n\n' "$$P2"
phase-3:  ; @printf '%s\n\n' "$$P3"
phase-4:  ; @printf '%s\n\n' "$$P4"
phase-5:  ; @printf '%s\n\n' "$$P5"
phase-6:  ; @printf '%s\n\n' "$$P6"
phase-7:  ; @printf '%s\n\n' "$$P7"
phase-8:  ; @printf '%s\n\n' "$$P8"
phase-9:  ; @printf '%s\n\n' "$$P9"
phase-10: ; @printf '%s\n\n' "$$P10"

brief: phase-0 phase-1 phase-2 phase-3 phase-4 phase-5 phase-6 phase-7 phase-8 phase-9 phase-10
	@printf '%s\n' "FINAL STEP: run make verify. Report what changed per phase and anything you could not finish."

# writes an Antigravity workflow you can trigger with /final-edition
workflow:
	@mkdir -p .agents/workflows
	@{ printf -- '---\ndescription: Final Edition - fix apply/rescan, new dock + theme, pagination, motion, perf, responsive, reorg\n---\n\n'; \
	   $(MAKE) --no-print-directory brief; } > $(WF)
	@echo "Wrote $(WF)  ->  in Antigravity chat type /final-edition"


# one prompt file per task, ready to paste into separate Antigravity chats
PROMPT_DIR := .agents/prompts
prompts:
	@mkdir -p $(PROMPT_DIR)
	@printf '%s\n' "$$P0" > $(PROMPT_DIR)/00-ground-rules.md
	@printf '%s\n' "$$P1" > $(PROMPT_DIR)/01-apply-patch-writes-to-repo.md
	@printf '%s\n' "$$P2" > $(PROMPT_DIR)/02-rerun-no-repeat-findings.md
	@printf '%s\n' "$$P3" > $(PROMPT_DIR)/03-gradient-theme.md
	@printf '%s\n' "$$P4" > $(PROMPT_DIR)/04-dock-redesign.md
	@printf '%s\n' "$$P5" > $(PROMPT_DIR)/05-scroll-overlap-and-pagination.md
	@printf '%s\n' "$$P6" > $(PROMPT_DIR)/06-declutter-hover-details.md
	@printf '%s\n' "$$P7" > $(PROMPT_DIR)/07-morph-in-out-animation.md
	@printf '%s\n' "$$P8" > $(PROMPT_DIR)/08-performance.md
	@printf '%s\n' "$$P9" > $(PROMPT_DIR)/09-responsive.md
	@printf '%s\n' "$$P10" > $(PROMPT_DIR)/10-file-structure.md
	@echo "Wrote 11 prompts to $(PROMPT_DIR)/"

# =============================================================================
#  ORIGINAL TARGETS (unchanged)
# =============================================================================
all: test

labels:
	python benchmarks/generate_labels.py

fetch-benchmarks:
	python benchmarks/fetch.py

run-benchmarks:
	python benchmarks/run_benchmarks.py

benchmarks: fetch-benchmarks labels run-benchmarks
