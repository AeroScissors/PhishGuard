// Live HTTPS app screenshots, using Playwright's bundled Chromium, not installed Chrome.
import { chromium } from '../extension/node_modules/playwright/index.mjs';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
const here = path.dirname(fileURLToPath(import.meta.url));
const password = await fs.readFile(path.join(os.tmpdir(), 'phishguard-qa-admin-password.local'), 'utf8');
const browser = await chromium.launch({ channel: 'chromium', headless: true });
const context = await browser.newContext({ viewport: { width: 1366, height: 900 } });
const page = await context.newPage();
const errors = [];
const parityInputs = ["https://example.test/a<b", "https://example.test/path?q='x'", "https://example.test/path?", "https://example.test/a%3Cb", "https://example.test/path?q=normal"];
page.on('pageerror', e => errors.push(String(e)));
await page.goto('https://localhost/');
await page.getByLabel('Email', { exact: true }).fill('local-qa@phishguard.test');
await page.getByLabel('Password', { exact: true }).fill(password);
await page.getByRole('button', { name: 'Sign in', exact: true }).click();
await page.getByRole('heading', { name: 'Dashboard', exact: true }).waitFor();
const pages = [
  ['dashboard', '/', 'Dashboard'], ['history', '/verdicts', 'Verdict history'],
  ['lists', '/lists', 'Allow and block lists'], ['feedback', '/feedback', 'False-positive reports'],
  ['devices', '/devices', 'Devices'], ['models', '/models', 'Models and metrics'],
  ['retraining', '/retraining', 'Retraining'], ['reports', '/reports', 'Reports'], ['settings', '/settings', 'Settings'],
];
const results = [];
for (const width of [1366, 390]) {
  await page.setViewportSize({ width, height: 900 });
  for (const [name, url, heading] of pages) {
    await page.goto(`https://localhost${url}`);
    await page.getByRole('heading', { name: heading, exact: true }).waitFor();
    await page.waitForLoadState('networkidle');
    const size = await page.evaluate(() => ({ viewport: document.documentElement.clientWidth, page: document.documentElement.scrollWidth }));
    if (width === 390 && name === 'models') {
      const linkWidth = await page.getByRole('table', { name: 'Links the model rated higher than the rules' }).locator('tbody tr').first().locator('td').nth(1).evaluate(el => el.getBoundingClientRect().width);
      console.log(JSON.stringify({ monitoringLinkColumnWidth: linkWidth }));
      if (linkWidth < 200) throw new Error('Monitoring URLs collapse into an unreadable narrow column on phones');
    }
    await page.screenshot({ path: path.join(here, `screenshots/${name}-${width}-bundled-chromium.png`), fullPage: true });
    results.push({ name, width, ...size, noHorizontalOverflow: size.page <= size.viewport });
  }
}
await fs.writeFile(path.join(here, 'test-results/console-layouts.json'), JSON.stringify({ browser: await browser.version(), engine: 'bundled Chromium, no extension', errors, results }, null, 2));
const canonical = await page.evaluate(urls => urls.map(raw => ({ raw, browser: new URL(raw).href })), parityInputs);
await fs.writeFile(path.join(here, 'test-results/browser-url-normalization.json'), JSON.stringify(canonical, null, 2));
await browser.close();
console.log(JSON.stringify({ screenshots: results.length, overflow: results.filter(r => !r.noHorizontalOverflow), errors }));
