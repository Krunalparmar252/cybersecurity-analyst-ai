PHASE 9 - RESPONSIVE ON EVERY DEVICE
 - Breakpoints: 360, 480, 768, 1024, 1280, 1536. Test each in Playwright (tests/e2e/responsive.spec.ts) for horizontal overflow (document.scrollWidth must equal innerWidth).
 - Mobile first CSS. Tables become stacked cards under 768px. Charts use container queries / ResizeObserver, never fixed pixel widths.
 - Use dvh/svh, safe-area insets, fluid type with clamp(), minimum 44px touch targets, no hover-only interactions (phase 6 fallback), font-size 16px on inputs to stop iOS zoom.
 - The dock switches to bottom position under 768px and shows 5 primary items plus a More sheet.
 - Code and diff viewers scroll horizontally inside their own container only.
