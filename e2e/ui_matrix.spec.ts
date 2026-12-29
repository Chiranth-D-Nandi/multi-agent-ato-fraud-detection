import { test, expect } from '@playwright/test';
import * as fs from 'fs';
import * as path from 'path';

const TABS = ['home', 'replay', 'traces', 'memory', 'learning', 'benchmark', 'architecture'];
const DEPLOYED_URL = process.env.DEPLOYED_URL || '';

function recordLine(reportLines: string[], line: string) {
  reportLines.push(line);
  console.log(line);
}

test('full UI control matrix + mobile 375x812 (local or deployed)', async ({ page }) => {
  const target = DEPLOYED_URL || 'http://127.0.0.1:8080';
  const reportFile = DEPLOYED_URL
    ? path.resolve(__dirname, '../audit/ui_deployed_report.txt')
    : path.resolve(__dirname, '../audit/ui_matrix_report.txt');
  const lines: string[] = [
    `UI QA MATRIX REPORT: ${DEPLOYED_URL ? 'DEPLOYED' : 'LOCAL'}`,
    `Target: ${target}`,
    `Timestamp: ${new Date().toISOString()}`,
    '',
  ];

  const consoleErrors: string[] = [];
  const failedRequests: string[] = [];
  const pageErrors: string[] = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  page.on('requestfailed', (req) => {
    failedRequests.push(`${req.method()} ${req.url()} (${req.failure()?.errorText || 'failed'})`);
  });
  page.on('response', (resp) => {
    if (resp.status() >= 400 && !resp.url().includes('favicon.ico')) {
      failedRequests.push(`HTTP ${resp.status()} ${resp.url()}`);
    }
  });
  page.on('pageerror', (err) => {
    pageErrors.push(err.message);
  });

  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto(target, { waitUntil: 'networkidle' });
  await page.waitForSelector('#scenario-select option', { state: 'attached' });

  // 1. Console (#replay) is default landing view and exercises S1-S9
  await page.waitForSelector('#tab-replay:not(.hidden)');
  const scenarioValues = await page.locator('#scenario-select option').evaluateAll((els) =>
    els.map((e) => (e as HTMLOptionElement).value)
  );
  recordLine(lines, `[PASS] scenarios loaded: ${scenarioValues.length} (${scenarioValues.join(', ')})`);
  expect(scenarioValues.length).toBeGreaterThanOrEqual(9);

  let ringDrawerChecked = false;
  for (const val of scenarioValues) {
    await page.selectOption('#scenario-select', val);
    await page.waitForTimeout(120);
    const cardCount = await page.locator('#replay-cards .trace-card').count();
    if (val === 'S1') {
      expect(cardCount).toBeGreaterThanOrEqual(1);
    }
    recordLine(lines, `[PASS] scenario=${val} replay_cards=${cardCount}`);
    // Check ring chip drawer payload when present
    if (!ringDrawerChecked) {
      const ringChip = page.locator('#replay-cards .chip', { hasText: 'ring:' }).first();
      if ((await ringChip.count()) > 0 && (await ringChip.isVisible())) {
        await ringChip.click();
        await expect(page.locator('#evidence-drawer')).toBeVisible();
        const bodyText = (await page.locator('#drawer-body').textContent()) || '';
        expect(bodyText.length).toBeGreaterThan(10);
        if (val === 'S9') {
          const svgCount = await page.locator('#drawer-svg-wrap svg').count();
          expect(svgCount).toBeGreaterThanOrEqual(1);
          recordLine(lines, `[PASS] S9 inline SVG ring graph rendered (count=${svgCount})`);
        }
        await page.locator('#drawer-close').click();
        ringDrawerChecked = true;
        recordLine(lines, `[PASS] ring chip drawer opened on ${val} (len=${bodyText.length})`);
      }
    }
  }
  if (!ringDrawerChecked) {
    // Still test first available evidence chip drawer
    await page.selectOption('#scenario-select', scenarioValues[0]);
    await page.waitForTimeout(100);
    const anyChip = page.locator('#replay-cards .chip').first();
    await anyChip.click();
    await expect(page.locator('#evidence-drawer')).toBeVisible();
    const bodyText = (await page.locator('#drawer-body').textContent()) || '';
    await page.locator('#drawer-close').click();
    recordLine(lines, `[PASS] evidence chip drawer opened on ${scenarioValues[0]} (len=${bodyText.length})`);
  }

  // 2. Replay Step / Reset / Play controls
  await page.selectOption('#scenario-select', scenarioValues[0]);
  await page.waitForTimeout(100);
  const acctChip = page.locator('#replay-cards .chip', { hasText: 'acct:' }).first();
  if ((await acctChip.count()) > 0) {
    const firstRawDetails = page.locator('#replay-cards details.raw-details summary').first();
    if (await firstRawDetails.isVisible()) {
      await firstRawDetails.click();
    }
    await acctChip.click();
    await expect(page.locator('#evidence-drawer')).toBeVisible();
    const caseBody = (await page.locator('#drawer-body').textContent()) || '';
    expect(caseBody).toContain('first signal');
    await page.locator('#drawer-close').click();
    recordLine(lines, `[PASS] case timeline drawer opened via acct: chip (len=${caseBody.length})`);
  }
  await page.locator('#btn-step').click();
  await page.locator('#btn-reset').click();
  await page.locator('#btn-play').click();
  await page.waitForTimeout(250);
  await page.locator('#btn-reset').click();
  recordLine(lines, '[PASS] replay controls (step, reset, play, reset) exercised');

  async function openTab(tab: string) {
    if (tab === 'home' || tab === 'memory' || tab === 'learning' || tab === 'architecture') {
      await page.locator('a[data-tab="docs"]').click();
      await page.waitForSelector('#tab-home:not(.hidden)');
      if (tab !== 'home') {
        await page.locator(`#tab-home a[data-doc="${tab}"]`).click();
      }
    } else {
      await page.locator(`a[data-tab="${tab}"]`).click();
    }
    await page.waitForSelector(`#tab-${tab}:not(.hidden)`);
  }

  // 3. Visit every tab + check Traces 60s toggle
  for (const tab of TABS) {
    await openTab(tab);
    recordLine(lines, `[PASS] tab=${tab} rendered`);
  }

  // Traces 60-second toggle
  await openTab('traces');
  const beforeClaims = await page.locator('#traces-list .claims-list li').count();
  await page.locator('#toggle-60s').check();
  await page.waitForTimeout(100);
  const afterClaims = await page.locator('#traces-list .claims-list li').count();
  expect(afterClaims).toBeLessThanOrEqual(beforeClaims);
  await page.locator('#toggle-60s').uncheck();
  recordLine(lines, `[PASS] toggle-60s claims: ${beforeClaims} -> ${afterClaims}`);

  // Memory subtabs + tombstone restore
  await openTab('memory');
  for (const st of ['signals', 'patterns', 'tombstones']) {
    await page.locator(`button[data-subtab="${st}"]`).click();
    await page.waitForTimeout(100);
    recordLine(lines, `[PASS] memory subtab=${st}`);
  }
  const restoreBtn = page.locator('#memory-content button', { hasText: 'Restore' }).first();
  if ((await restoreBtn.count()) > 0 && (await restoreBtn.isVisible())) {
    await restoreBtn.click();
    await expect(page.locator('#toast')).toBeVisible();
    recordLine(lines, '[PASS] tombstone restore toast visible');
  }

  // Benchmark tables + Learning table
  await openTab('learning');
  const slText = (await page.locator('#selflearning-body').textContent()) || '';
  expect(slText.length).toBeGreaterThan(5);
  recordLine(lines, `[PASS] learning selflearning panel populated (len=${slText.length})`);

  await openTab('benchmark');
  const bmRows = await page.locator('#benchmark-table tbody tr').count();
  const sgRows = await page.locator('#sessions-gain-table tbody tr').count();
  expect(bmRows).toBeGreaterThanOrEqual(1);
  expect(sgRows).toBeGreaterThanOrEqual(1);
  recordLine(lines, `[PASS] benchmark rows=${bmRows}, sessions_gain_rows=${sgRows}`);

  // 4. Mobile 375x812 viewport check - zero horizontal overflow on every tab
  await page.setViewportSize({ width: 375, height: 812 });
  for (const tab of TABS) {
    await openTab(tab);
    await page.waitForTimeout(120);
    const overflow = await page.evaluate(() => ({
      scrollWidth: document.documentElement.scrollWidth,
      clientWidth: document.documentElement.clientWidth,
    }));
    const hasOverflow = overflow.scrollWidth > overflow.clientWidth + 1;
    recordLine(
      lines,
      `[${hasOverflow ? 'FAIL' : 'PASS'}] mobile 375x812 tab=${tab} scrollWidth=${overflow.scrollWidth} clientWidth=${overflow.clientWidth}`
    );
    expect(overflow.scrollWidth).toBeLessThanOrEqual(overflow.clientWidth + 1);
  }

  lines.push('');
  lines.push(`Console errors: ${consoleErrors.length}`);
  if (consoleErrors.length) lines.push(...consoleErrors.map((e) => `  CONSOLE: ${e}`));
  lines.push(`Failed requests: ${failedRequests.length}`);
  if (failedRequests.length) lines.push(...failedRequests.map((e) => `  REQ: ${e}`));
  lines.push(`Uncaught exceptions: ${pageErrors.length}`);
  if (pageErrors.length) lines.push(...pageErrors.map((e) => `  PAGEERR: ${e}`));

  fs.mkdirSync(path.dirname(reportFile), { recursive: true });
  fs.writeFileSync(reportFile, lines.join('\n') + '\n', 'utf-8');

  expect(consoleErrors).toEqual([]);
  expect(failedRequests).toEqual([]);
  expect(pageErrors).toEqual([]);
});
