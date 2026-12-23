import { test, expect } from '@playwright/test';
import AxeBuilder from '@axe-core/playwright';

const TABS = ['home', 'replay', 'traces', 'memory', 'learning', 'benchmark', 'architecture'];

for (const tab of TABS) {
  test(`axe scan zero critical/serious on tab #${tab}`, async ({ page }) => {
    await page.goto(`/#${tab}`);
    await page.waitForSelector(`#tab-${tab}:not(.hidden)`);
    const results = await new AxeBuilder({ page }).analyze();
    const serious = results.violations.filter(
      (v) => v.impact === 'critical' || v.impact === 'serious'
    );
    expect(serious, JSON.stringify(serious, null, 2)).toEqual([]);
  });
}
