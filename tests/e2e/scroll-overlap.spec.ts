import { test, expect } from '@playwright/test';

test.describe('Landing Page Scroll Overlap', () => {
  test('scrolling to the bottom produces zero intersecting section bounding boxes', async ({ page }) => {
    await page.setViewportSize({ width: 1280, height: 800 });
    await page.goto('/', { waitUntil: 'networkidle' });

    // Scroll incrementally to the bottom so dynamic sections and ScrollTrigger settle
    await page.evaluate(async () => {
      const step = 400;
      const maxY = document.documentElement.scrollHeight;
      for (let y = 0; y <= maxY; y += step) {
        window.scrollTo(0, y);
        await new Promise((r) => setTimeout(r, 40));
      }
      window.scrollTo(0, document.documentElement.scrollHeight);
      await new Promise((r) => setTimeout(r, 150));
    });

    const boxes = await page.evaluate(() => {
      const main = document.querySelector('main');
      if (!main) return [];
      const children = Array.from(main.children).flatMap((el) =>
        Array.from(el.children)
      );
      return children.map((el, idx) => {
        const rect = el.getBoundingClientRect();
        return {
          idx,
          id: el.id || el.tagName,
          top: rect.top + window.scrollY,
          bottom: rect.bottom + window.scrollY,
          height: rect.height,
        };
      });
    });

    expect(boxes.length).toBeGreaterThanOrEqual(4);

    for (let i = 0; i < boxes.length - 1; i++) {
      const curr = boxes[i];
      const next = boxes[i + 1];
      // Allow 2px subpixel tolerance; consecutive top-level sections must not overlap
      expect(curr.bottom).toBeLessThanOrEqual(next.top + 2);
    }
  });
});
