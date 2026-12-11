import { test, expect } from '@playwright/test';

const BREAKPOINTS = [360, 480, 768, 1024, 1280, 1536];
const ROUTES = ['/', '/dashboard', '/findings', '/reports', '/traffic'];

test.describe('Responsive Breakpoints & Zero Horizontal Overflow', () => {
  for (const width of BREAKPOINTS) {
    for (const route of ROUTES) {
      test(`${route} at ${width}px has no horizontal overflow`, async ({ page }) => {
        await page.setViewportSize({ width, height: 800 });
        await page.goto(route, { waitUntil: 'domcontentloaded' });
        await page.waitForTimeout(200);

        const metrics = await page.evaluate(() => ({
          scrollWidth: document.documentElement.scrollWidth,
          innerWidth: window.innerWidth,
        }));

        expect(metrics.scrollWidth).toBeLessThanOrEqual(metrics.innerWidth);
      });
    }
  }
});
