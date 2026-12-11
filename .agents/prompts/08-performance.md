PHASE 8 - PERFORMANCE: FAST, NO LAG
 - Dynamic import heavy things: three / @react-three/fiber / drei only on the marketing hero (next/dynamic, ssr:false), GSAP plugins only where used, CommandPalette on first open.
 - Remove the global CustomCursor on touch devices and on the app group. Make SmoothScroll (Lenis) marketing-only and off for reduced motion.
 - App group data: add SWR-style caching in lib/store.ts or a small cache layer in lib/api.ts (stale-while-revalidate, 30s TTL, request de-duplication), optimistic UI only AFTER backend confirmation for patch actions.
 - Replace polling with SSE or a single 2s poll for the active scan only. Debounce search inputs (200ms). Virtualize or paginate any list over 50 rows (phase 5).
 - Add loading.tsx skeletons that match final layout (no spinners), prefetch dock links on hover, set next/font with display swap, images via next/image.
 - Backend: cache job list and report reads in memory with mtime invalidation in analyst/api/manager.py, add GZip middleware, return only needed fields on list endpoints.
 - Budgets enforced by make perf (scripts/test-bundle-size.mjs): marketing first-load JS under 220 kB, app routes under 150 kB. Lighthouse perf 90+ on /dashboard.
