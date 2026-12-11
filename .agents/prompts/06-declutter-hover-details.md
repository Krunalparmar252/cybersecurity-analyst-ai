PHASE 6 - DECLUTTER: SHOW LESS, REVEAL ON HOVER
The UI is crowded. Rules for every page (dashboard, scan, findings, traffic, reports, settings):
 - Default view shows only: title, severity chip, one-line summary, one primary metric.
 - Everything else (CWE, file path, rule id, confidence, timestamps, module stats, explanations) moves into a HoverCard / popover: components/ui/HoverCard.tsx.
   Opens after 120ms hover or on focus, closes on leave/blur/Escape, positions itself with flip logic so it never leaves the viewport, portal-rendered.
 - On touch devices there is no hover: the same content opens on tap and closes on outside tap. Never hide critical data behind hover only.
 - Dashboard: reduce to 4 KPI tiles, one chart, one paginated table. Move system modules into a collapsible panel.
 - Increase spacing scale (section gaps 48-64px desktop, 32px mobile), max content width 1200px, consistent card padding of 20-24px, smaller type steps (max 3 sizes per card).
