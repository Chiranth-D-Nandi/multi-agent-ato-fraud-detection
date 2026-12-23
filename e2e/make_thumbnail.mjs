import { chromium } from '@playwright/test';
import * as fs from 'fs';
import * as path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const out = path.resolve(__dirname, '../docs/video/thumbnail.png');
fs.mkdirSync(path.dirname(out), { recursive: true });

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1280, height: 720 }, deviceScaleFactor: 1 });
await page.setContent(`<!doctype html><html><body style="margin:0;width:1280px;height:720px;background:#fff5d8;color:#2b181c;font-family:system-ui,-apple-system,sans-serif;display:flex;flex-direction:column;justify-content:space-between;padding:64px 72px;box-sizing:border-box;border:12px solid #9e1735;">
  <div style="display:flex;justify-content:space-between;align-items:center;">
    <span style="font-size:22px;font-weight:700;letter-spacing:0.06em;color:#9e1735;text-transform:uppercase;">ContextCon Challenge 03</span>
    <span style="font-size:18px;padding:8px 18px;border-radius:999px;background:#9e1735;color:#ffffff;font-weight:600;">4:15 Demo Walkthrough</span>
  </div>
  <div>
    <h1 style="font-size:84px;margin:0 0 20px 0;line-height:1.05;color:#2b181c;">ATO Watchtower</h1>
    <p style="font-size:32px;margin:0;color:#5c3740;max-width:1020px;line-height:1.35;">Five agents share one governed memory to stop multi-step account takeover and explain every decision in one sentence.</p>
  </div>
  <div style="display:flex;gap:18px;align-items:center;font-size:20px;font-weight:700;">
    <span style="padding:12px 22px;border-radius:6px;background:#ffffff;border:2px solid #e2cb93;color:#14532d;">12/12 ATO Stopped</span>
    <span style="padding:12px 22px;border-radius:6px;background:#ffffff;border:2px solid #e2cb93;color:#2b181c;">0 False Blocks</span>
    <span style="padding:12px 22px;border-radius:6px;background:#ffffff;border:2px solid #e2cb93;color:#9e1735;">Remove Memory: 0 of 3</span>
  </div>
  <div style="font-size:19px;color:#5c3740;">Live Control Room · Apache-2.0 · LLM_MODE=off · 50-Seed Benchmark</div>
</body></html>`);
await page.screenshot({ path: out });
await browser.close();
console.log('WROTE', out);
