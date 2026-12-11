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
