// @ts-check
/**
 * Screenshots of the preview pages, light and dark, served with the real CSP
 * so a violation fails the run.
 *
 *   cargo run -p weldid-ui --example preview -- <pages_dir>
 *   node crates/weldid-ui/tools/screenshots.cjs <pages_dir> <png_dir> [filter]
 *
 * Needs Playwright with Chromium (`npm i -g playwright`; set NODE_PATH to the
 * global node_modules if `require('playwright')` doesn't resolve).
 */
'use strict';

const fs = require('node:fs');
const http = require('node:http');
const path = require('node:path');
const { chromium } = require('playwright');

const [pagesDir, pngDir, filter = ''] = process.argv.slice(2);
if (!pagesDir || !pngDir) {
  console.error('usage: screenshots.cjs <pages_dir> <png_dir> [filter]');
  process.exit(2);
}

const CSP = [
  "default-src 'none'",
  "script-src 'nonce-preview-nonce'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
].join('; ');

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
};

const server = http.createServer((req, res) => {
  const url = new URL(req.url ?? '/', 'http://localhost');
  const file = path.join(pagesDir, decodeURIComponent(url.pathname));
  // No backend behind the previews: the script's JSON calls (passkey options)
  // get an empty answer and give up quietly, as when a ceremony is refused.
  if (req.method === 'POST') {
    res.writeHead(204).end();
    return;
  }
  if (!file.startsWith(path.resolve(pagesDir)) || !fs.existsSync(file) || fs.statSync(file).isDirectory()) {
    res.writeHead(404).end();
    return;
  }
  res.writeHead(200, {
    'Content-Type': TYPES[path.extname(file)] ?? 'application/octet-stream',
    'Content-Security-Policy': CSP,
    'X-Content-Type-Options': 'nosniff',
  });
  fs.createReadStream(file).pipe(res);
});

/**
 * A window as tall as the page, so the account pages' fixed sidebar reaches
 * the bottom of the picture.
 *
 * @param {import('playwright').Page} page
 */
async function fitHeight(page) {
  const size = page.viewportSize();
  const height = await page.evaluate(() => document.documentElement.scrollHeight);
  if (size && height > size.height) await page.setViewportSize({ width: size.width, height });
}

(async () => {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(undefined)));
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : 0;
  fs.mkdirSync(pngDir, { recursive: true });

  const files = fs
    .readdirSync(pagesDir)
    .filter((name) => name.endsWith('.html') && name !== 'index.html' && name.includes(filter))
    .sort();
  const browser = await chromium.launch();
  const problems = [];
  for (const scheme of /** @type {const} */ (['light', 'dark'])) {
    const context = await browser.newContext({
      viewport: { width: 1280, height: 860 },
      deviceScaleFactor: 1,
      colorScheme: scheme,
    });
    for (const file of files) {
      const page = await context.newPage();
      page.on('console', (message) => {
        if (message.type() === 'error' || message.text().includes('Content Security Policy')) {
          problems.push(`${file} (${scheme}): ${message.text()}`);
        }
      });
      page.on('pageerror', (error) => problems.push(`${file} (${scheme}): ${error.message}`));
      await page.goto(`http://127.0.0.1:${port}/${file}`, { waitUntil: 'networkidle' });
      await page.evaluate(() => document.fonts.ready);
      // Script ran: toggles are visible.
      const toggles = await page.locator('button[data-toggle-password]:not([hidden])').count();
      const expected = await page.locator('button[data-toggle-password]').count();
      if (toggles !== expected) problems.push(`${file} (${scheme}): script did not run`);
      const name = file.replace(/\.html$/, '');
      await fitHeight(page);
      await page.screenshot({ path: path.join(pngDir, `${name}.${scheme}.png`), fullPage: true });
      await page.close();
    }
    await context.close();
  }

  // A few pages at phone width.
  const phone = await browser.newContext({
    viewport: { width: 390, height: 844 },
    deviceScaleFactor: 1,
    colorScheme: 'light',
  });
  for (const file of files.filter((name) => /^(login_methods|login_sso|signup|account_sessions|account_linked-sso|account_two_step|recovery_codes|totp_setup|consent|account_apps)\.en\.html$/.test(name))) {
    const page = await phone.newPage();
    await page.goto(`http://127.0.0.1:${port}/${file}`, { waitUntil: 'networkidle' });
    await fitHeight(page);
    await page.screenshot({ path: path.join(pngDir, `${file.replace(/\.html$/, '')}.phone.png`), fullPage: true });
    await page.close();
  }
  await browser.close();
  server.close();

  if (problems.length) {
    console.error(problems.join('\n'));
    process.exit(1);
  }
  console.log(`${files.length} pages, light and dark: no CSP violations or script errors`);
})();
