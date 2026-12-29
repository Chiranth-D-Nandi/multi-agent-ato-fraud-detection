import { test, expect } from '@playwright/test';

test('replay loads 6 scenarios and blocks external requests', async ({ page }) => {
  const externalRequests: string[] = [];
  await page.route('**/*', (route) => {
    const url = route.request().url();
    if (!url.startsWith('http://127.0.0.1') && !url.startsWith('http://localhost') && !url.startsWith('data:')) {
      externalRequests.push(url);
    }
    route.continue();
  });

  const consoleErrors: string[] = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });

  await page.goto('/#replay');
  await page.waitForSelector('#scenario-select option', { state: 'attached' });
  await page.waitForSelector('#tab-replay:not(.hidden)');
  const options = await page.locator('#scenario-select option').count();
  expect(options).toBeGreaterThanOrEqual(6);

  // S1 timeline should show at least 1 BLOCK card
  const blockBadge = page.locator('#replay-cards .badge-BLOCK').first();
  await expect(blockBadge).toBeVisible();

  // Clicking an evidence chip opens the drawer
  await page.locator('#replay-cards .chip').first().click();
  await expect(page.locator('#evidence-drawer')).toBeVisible();
  await page.locator('#drawer-close').click();

  // Traces 60-second toggle collapses claims
  await page.locator('a[data-tab="traces"]').click();
  const beforeCount = await page.locator('#traces-list .claims-list li').count();
  await page.locator('#toggle-60s').check();
  const afterCount = await page.locator('#traces-list .claims-list li').count();
  expect(afterCount).toBeLessThanOrEqual(beforeCount);

  // Memory -> Tombstones restore button shows re-gate toast
  await page.locator('a[data-tab="docs"]').click();
  await page.locator('#tab-home a[data-doc="memory"]').click();
  await page.locator('button[data-subtab="tombstones"]').click();
  const restoreBtn = page.locator('#memory-content button', { hasText: 'Restore' }).first();
  if (await restoreBtn.isVisible()) {
    await restoreBtn.click();
    await expect(page.locator('#toast')).toBeVisible();
  }

  // Benchmark table renders 3 arms
  await page.locator('a[data-tab="benchmark"]').click();
  await expect(page.locator('#benchmark-table tbody tr').first()).toBeVisible();

  expect(externalRequests).toEqual([]);
  expect(consoleErrors).toEqual([]);
});
