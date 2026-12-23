import { test } from '@playwright/test';
import * as fs from 'fs';
import * as path from 'path';

const TABS = ['home', 'replay', 'traces', 'memory', 'learning', 'benchmark', 'architecture'];

test('capture screenshots of all Control Room tabs', async ({ page }) => {
  const outDir = path.resolve(__dirname, '../docs/screenshots');
  fs.mkdirSync(outDir, { recursive: true });
  await page.setViewportSize({ width: 1280, height: 800 });
  for (const tab of TABS) {
    await page.goto(`/#${tab}`);
    await page.waitForSelector(`#tab-${tab}:not(.hidden)`);
    await page.waitForTimeout(250);
    await page.screenshot({ path: path.join(outDir, `${tab}.png`), fullPage: true });
  }
});
