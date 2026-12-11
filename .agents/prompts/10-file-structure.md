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
