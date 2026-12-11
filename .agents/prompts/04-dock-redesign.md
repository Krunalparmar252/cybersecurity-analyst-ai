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
