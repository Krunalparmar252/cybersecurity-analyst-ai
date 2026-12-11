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
