import { test, expect } from '@playwright/test';

test('full interaction walkthrough across all 7 tabs', async ({ page }) => {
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

  // Home tab: tour links visible and navigable
  await page.goto('/#home');
  await page.waitForSelector('#tab-home:not(.hidden)');
  await expect(page.locator('#tab-home a[href="#home-tour"]')).toBeVisible();
  await expect(page.locator('#tab-home a[href="#replay"]').first()).toBeVisible();
  await page.locator('#tab-home a[href="#replay"]').first().click();

  // Replay tab: scenario select, step, reset, play
  await page.waitForSelector('#tab-replay:not(.hidden)');
  await page.waitForSelector('#scenario-select option', { state: 'attached' });
  await page.selectOption('#scenario-select', 'S1');
  await page.locator('#btn-reset').click();
  await page.locator('#btn-step').click();
  await expect(page.locator('#scenario-status')).not.toBeEmpty();
  await page.locator('#btn-play').click();
  await page.waitForTimeout(200);
  await page.locator('#btn-reset').click();

  // Traces tab: chip drawer + 60s toggle
  await page.locator('a[data-tab="traces"]').click();
  await page.waitForSelector('#tab-traces:not(.hidden)');
  const claimsBefore = await page.locator('#traces-list .claims-list li').count();
  await page.locator('#toggle-60s').check();
  const claimsAfter = await page.locator('#traces-list .claims-list li').count();
  expect(claimsAfter).toBeLessThanOrEqual(claimsBefore);
  const firstChip = page.locator('#traces-list .chip').first();
  if (await firstChip.isVisible()) {
    await firstChip.click();
    await expect(page.locator('#evidence-drawer')).toBeVisible();
    await page.locator('#drawer-close').click();
  }

  // Memory tab: subtabs + tombstone restore when visible
  await page.locator('a[data-tab="docs"]').click();
  await page.waitForSelector('#tab-home:not(.hidden)');
  await page.locator('#tab-home a[data-doc="memory"]').click();
  await page.waitForSelector('#tab-memory:not(.hidden)');
  for (const sub of ['signals', 'patterns', 'tombstones']) {
    const btn = page.locator(`button[data-subtab="${sub}"]`);
    await btn.click();
    await expect(btn).toHaveAttribute('aria-selected', 'true');
    await expect(page.locator('#memory-content')).not.toBeEmpty();
  }
  const restoreBtn = page.locator('#memory-content button', { hasText: 'Restore' }).first();
  if (await restoreBtn.isVisible()) {
    await restoreBtn.click();
    await expect(page.locator('#toast')).toBeVisible();
  }

  // Learning tab: live refresh button clickable + content present
  await page.locator('#tab-memory a[data-doc="learning"]').click();
  await page.waitForSelector('#tab-learning:not(.hidden)');
  await expect(page.locator('#btn-live-learning')).toBeVisible();
  await page.locator('#btn-live-learning').click();
  await expect(page.locator('#tab-learning')).not.toBeEmpty();

  // Benchmark tab: table rows rendered
  await page.locator('a[data-tab="benchmark"]').click();
  await page.waitForSelector('#tab-benchmark:not(.hidden)');
  const benchRows = await page.locator('#benchmark-table tbody tr').count();
  expect(benchRows).toBeGreaterThanOrEqual(3);

  // Architecture tab: links visible
  await page.locator('a[data-tab="docs"]').click();
  await page.waitForSelector('#tab-home:not(.hidden)');
  await page.locator('#tab-home a[data-doc="architecture"]').click();
  await page.waitForSelector('#tab-architecture:not(.hidden)');
  await expect(page.locator('#tab-architecture')).not.toBeEmpty();

  expect(externalRequests).toEqual([]);
  expect(consoleErrors).toEqual([]);
});
