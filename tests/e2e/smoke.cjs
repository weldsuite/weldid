// End-to-end smoke test of a running WeldID: sign up through the real UI,
// verify the email with the code from the SMTP sink, finish the OIDC code
// flow with PKCE, exchange the code, call userinfo, refresh, sign out, then
// sign in again with a password and with an emailed code.
const { chromium } = require('playwright');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const BASE = 'http://localhost:8080';
const CLIENT = 'weldsuite-web';
const REDIRECT = 'http://127.0.0.1:9000/callback';
const SHOTS = path.join(__dirname, 'shots');
const MAIL = path.join(__dirname, 'mail');
fs.mkdirSync(SHOTS, { recursive: true });

const b64url = (buf) => buf.toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const pkce = () => {
  const verifier = b64url(crypto.randomBytes(32));
  return { verifier, challenge: b64url(crypto.createHash('sha256').update(verifier).digest()) };
};
const decodeJwt = (jwt) => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString());
const latestCode = (to) => {
  const files = fs.readdirSync(MAIL).sort().reverse();
  for (const f of files) {
    const raw = fs.readFileSync(path.join(MAIL, f), 'utf8');
    if (!raw.toLowerCase().includes(to.toLowerCase())) continue;
    const m = raw.match(/\b(\d{3}[\s-]?\d{3})\b/);
    if (m) return m[1].replace(/\D/g, '');
  }
  throw new Error('no code mailed to ' + to);
};
const waitForMail = async (to, count) => {
  for (let i = 0; i < 50; i++) {
    const n = fs.readdirSync(MAIL).filter((f) => fs.readFileSync(path.join(MAIL, f), 'utf8').toLowerCase().includes(to)).length;
    if (n >= count) return;
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('mail did not arrive for ' + to);
};
// The page's script submits a complete code by itself; click only if it didn't.
const submitCode = async (page, code) => {
  await page.fill('input[name=code]', code);
  try { await page.waitForURL((u) => !/verify|login\/code/.test(u.pathname), { timeout: 3000 }); }
  catch { await page.click('button[type=submit]'); }
};
const check = (cond, label) => {
  if (!cond) throw new Error('FAILED: ' + label);
  console.log('ok  ' + label);
};

async function authorize(page, extra = {}) {
  const { verifier, challenge } = pkce();
  const state = b64url(crypto.randomBytes(12));
  const nonce = b64url(crypto.randomBytes(12));
  const params = new URLSearchParams({
    client_id: CLIENT, redirect_uri: REDIRECT, response_type: 'code',
    scope: 'openid profile email offline_access', state, nonce,
    code_challenge: challenge, code_challenge_method: 'S256', ...extra,
  });
  await page.goto(`${BASE}/oauth/authorize?${params}`);
  return { verifier, state, nonce };
}

async function finishCodeFlow(callbackUrl, flow, label) {
  const url = new URL(callbackUrl);
  check(url.searchParams.get('state') === flow.state, `${label}: state echoed`);
  check(url.searchParams.get('iss') === BASE, `${label}: iss parameter (RFC 9207)`);
  const code = url.searchParams.get('code');
  const res = await fetch(`${BASE}/oauth/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded', origin: 'http://127.0.0.1:9000' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: REDIRECT, client_id: CLIENT, code_verifier: flow.verifier }),
  });
  const tokens = await res.json();
  check(res.status === 200 && tokens.access_token && tokens.id_token, `${label}: token exchange`);
  check(res.headers.get('access-control-allow-origin') === 'http://127.0.0.1:9000', `${label}: CORS for the SPA origin`);
  const id = decodeJwt(tokens.id_token);
  check(id.nonce === flow.nonce && id.iss === BASE && id.aud === CLIENT, `${label}: ID token nonce/iss/aud`);
  const header = JSON.parse(Buffer.from(tokens.id_token.split('.')[0], 'base64url').toString());
  check(header.alg === 'RS256', `${label}: ID token signed RS256`);
  return { tokens, id, code, verifier: flow.verifier };
}

const http = require('http');
let lastCallback = null;
http.createServer((req, res) => { lastCallback = 'http://127.0.0.1:9000' + req.url; res.writeHead(200, { 'content-type': 'text/html' }); res.end('<h1>Back in the app</h1>'); }).listen(9000, '127.0.0.1');

(async () => {
  const browser = await chromium.launch();
  const context = await browser.newContext({ viewport: { width: 1280, height: 860 } });
  const page = await context.newPage();

  const email = `sanne+${Date.now()}@example.com`;
  const password = 'correct horse battery staple 42';

  // 1. Sign up through prompt=create.
  let flow = await authorize(page, { prompt: 'create' });
  await page.screenshot({ path: `${SHOTS}/01-signup.png` });
  await page.fill('input[name=given_name]', 'Sanne');
  await page.fill('input[name=family_name]', 'de Vries');
  await page.fill('input[name=email]', email);
  await page.fill('input[name=password]', password);
  await page.click('button[type=submit]');
  await page.waitForLoadState();
  await page.screenshot({ path: `${SHOTS}/02-verify.png` });
  await waitForMail(email, 1);
  await submitCode(page, latestCode(email));
  await page.waitForURL(/127\.0\.0\.1:9000/);
  let { tokens, id, code: firstCode, verifier: firstVerifier } = await finishCodeFlow(lastCallback, flow, 'sign-up');
  check(id.email === email && id.email_verified === true, 'sign-up: email verified in ID token');

  // 2. Userinfo and refresh.
  const ui = await fetch(`${BASE}/oauth/userinfo`, { headers: { authorization: `Bearer ${tokens.access_token}` } });
  const info = await ui.json();
  check(ui.status === 200 && info.sub === id.sub && info.given_name === 'Sanne', 'userinfo');
  const at = decodeJwt(tokens.access_token);
  check(!('org_id' in at) && at.aud.includes('weldsuite-api'), 'access token: no workspace claim, audience weldsuite-api');
  const refreshed = await fetch(`${BASE}/oauth/token`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: tokens.refresh_token, client_id: CLIENT }),
  }).then((r) => r.json());
  check(refreshed.refresh_token && refreshed.refresh_token !== tokens.refresh_token, 'refresh rotates the refresh token');
  const reuse = await fetch(`${BASE}/oauth/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'authorization_code', code: firstCode, redirect_uri: REDIRECT, client_id: CLIENT, code_verifier: firstVerifier }) });
  check(reuse.status === 400, 'authorization code cannot be used twice');
  const afterReuse = await fetch(`${BASE}/oauth/token`, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refreshed.refresh_token, client_id: CLIENT }) });
  check(afterReuse.status === 400, 'code reuse revoked the refresh tokens it issued (RFC 6749 4.1.2)');

  // 3. Silent re-authorization reuses the session (prompt=none).
  flow = await authorize(page, { prompt: 'none' });
  await page.waitForURL(/127\.0\.0\.1:9000/);
  await finishCodeFlow(lastCallback, flow, 'prompt=none');

  // 4. Account page.
  await page.goto(`${BASE}/account`);
  await page.screenshot({ path: `${SHOTS}/03-account.png`, fullPage: true });
  await page.goto(`${BASE}/account/sessions`);
  await page.screenshot({ path: `${SHOTS}/04-sessions.png` });

  // 5. RP-initiated logout.
  await page.goto(`${BASE}/oauth/logout?${new URLSearchParams({ id_token_hint: tokens.id_token, post_logout_redirect_uri: 'http://127.0.0.1:9000/signed-out', state: 'bye' })}`);
  await page.waitForURL(/127\.0\.0\.1:9000/);
  check(lastCallback && lastCallback.includes('/signed-out') && lastCallback.includes('state=bye'), 'logout redirects back with state');
  const afterLogout = await fetch(`${BASE}/oauth/token`, {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refreshed.refresh_token, client_id: CLIENT }),
  });
  check(afterLogout.status === 400, 'refresh token dies with the session');

  // 6. Sign in again with the password.
  flow = await authorize(page);
  await page.fill('input[name=email]', email);
  await page.click('button[type=submit]');
  await page.waitForSelector('input[name=password]');
  await page.screenshot({ path: `${SHOTS}/05-methods.png` });
  await page.fill('input[name=password]', 'wrong password here');
  await page.click('form[action$="/login/password"] button[type=submit]');
  await page.waitForLoadState();
  await page.screenshot({ path: `${SHOTS}/06-wrong-password.png` });
  await page.fill('input[name=password]', password);
  await page.click('form[action$="/login/password"] button[type=submit]');
  await page.waitForURL(/127\.0\.0\.1:9000/);
  ({ id } = await finishCodeFlow(lastCallback, flow, 'password sign-in'));
  check(id.amr.includes('pwd'), 'password sign-in: amr pwd');

  // 7. Sign in with an emailed code in a fresh browser.
  const context2 = await browser.newContext({ viewport: { width: 1280, height: 860 } });
  const page2 = await context2.newPage();
  const mailsBefore = fs.readdirSync(MAIL).length;
  flow = await authorize(page2);
  await page2.fill('input[name=email]', email);
  await page2.click('button[type=submit]');
  await page2.waitForSelector('form[action$="/login/code/send"]');
  await page2.click('form[action$="/login/code/send"] button[type=submit]');
  await page2.waitForSelector('input[name=code]');
  await page2.screenshot({ path: `${SHOTS}/07-code.png` });
  for (let i = 0; i < 50 && fs.readdirSync(MAIL).length <= mailsBefore; i++) await new Promise((r) => setTimeout(r, 200));
  await submitCode(page2, latestCode(email));
  await page2.waitForURL(/127\.0\.0\.1:9000/);
  ({ id } = await finishCodeFlow(lastCallback, flow, 'email-code sign-in'));
  check(id.amr.includes('email'), 'email-code sign-in: amr email');

  // 8. Unknown email gets the same methods page (no enumeration).
  const page3 = await (await browser.newContext()).newPage();
  await authorize(page3);
  await page3.fill('input[name=email]', `nobody-${Date.now()}@example.com`);
  await page3.click('button[type=submit]');
  await page3.waitForSelector('input[name=password]');
  check(await page3.isVisible('form[action$="/login/code/send"]'), 'unknown email: same methods page');

  await browser.close();
  console.log('\nALL CHECKS PASSED');
})().catch((e) => { console.error(e); process.exit(1); });
