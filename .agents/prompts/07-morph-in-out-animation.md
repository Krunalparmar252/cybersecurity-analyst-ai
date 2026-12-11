PHASE 7 - MOTION: MORPH + IN/OUT ANIMATIONS
 - Page transitions: rewrite components/motion/RouteTransition.tsx so outgoing pages animate OUT (opacity 1 to 0, translateY 0 to -8px, 180ms) and incoming pages animate IN
   (opacity 0 to 1, translateY 12px to 0, 260ms, ease cubic-bezier(0.22,1,0.36,1)). No waiting on blocking work; the new page must be interactive immediately.
 - Morph animations: list row to detail (findings/[id]) uses a shared element morph for the severity chip and title (View Transitions API where supported, FLIP fallback).
   Dock indicator morph (phase 4). Cards expand in place on click with height animation via grid-template-rows 0fr to 1fr.
 - Reveal on scroll: IntersectionObserver based, once only, stagger 40ms, transform and opacity only.
 - Modal/popover/toast: scale 0.96 to 1 + fade on enter, reverse on exit, using a small AnimatePresence-style helper (or CSS @starting-style).
 - Respect prefers-reduced-motion everywhere (swap to simple fades). Never animate width/height/top/left. Total JS animation budget: nothing runs while the tab is hidden.
