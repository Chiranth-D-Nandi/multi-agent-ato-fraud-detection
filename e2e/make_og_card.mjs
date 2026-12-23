import { chromium } from '@playwright/test';
import * as fs from 'fs';
import * as path from 'path';
import { fileURLToPath } from 'url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const out = path.resolve(__dirname, '../docs/assets/og-card.png');
fs.mkdirSync(path.dirname(out), { recursive: true });

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1280, height: 640 }, deviceScaleFactor: 1 });
await page.setContent(`<!doctype html><html><body style="margin:0;width:1280px;height:640px;background:#0f172a;color:#f8fafc;font-family:system-ui,-apple-system,sans-serif;display:flex;flex-direction:column;justify-content:space-between;padding:56px 64px;box-sizing:border-box;">
  <div style="display:flex;justify-content:space-between;align-items:center;">
    <span style="font-size:20px;font-weight:700;letter-spacing:0.08em;color:#38bdf8;text-transform:uppercase;">ContextCon Challenge 03 · Remember the Attacker</span>
    <span style="font-size:16px;padding:6px 14px;border-radius:999px;background:#1e293b;border:1px solid #334155;color:#cbd5e1;">Apache-2.0 · LLM_MODE=off</span>
  </div>
  <div>
    <h1 style="font-size:74px;margin:0 0 18px 0;line-height:1.05;color:#ffffff;">ATO Watchtower</h1>
    <p style="font-size:28px;margin:0;color:#cbd5e1;max-width:980px;line-height:1.35;">Multi-agent account takeover detection with EGAP-governed shared memory, bitemporal recall, and R1–R4 causal ablations.</p>
  </div>
  <div style="display:flex;gap:18px;align-items:center;font-size:18px;">
    <span style="padding:10px 18px;border-radius:10px;background:#064e3b;color:#a7f3d0;font-weight:600;">Lighthouse 100 / 100 / 96 / 90</span>
    <span style="padding:10px 18px;border-radius:10px;background:#1e3a8a;color:#bfdbfe;font-weight:600;">OSSF Scorecard 5.1 / 10</span>
    <span style="padding:10px 18px;border-radius:10px;background:#3b0764;color:#e9d5ff;font-weight:600;">50 Seeds: 12/12 ATO · 0 False Blocks</span>
  </div>
  <div style="font-size:17px;color:#94a3b8;">github.com/Chiranth-D-Nandi/multi-agent-ato-fraud-detection · Live: chiranth-d-nandi.github.io/multi-agent-ato-fraud-detection/</div>
</body></html>`);
await page.screenshot({ path: out });
await browser.close();
console.log('WROTE', out);
