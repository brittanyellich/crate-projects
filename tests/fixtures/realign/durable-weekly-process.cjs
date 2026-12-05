const assert = require('node:assert/strict');
const { spawn, execFileSync } = require('node:child_process');
const { once } = require('node:events');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const path = require('node:path');
const { chromium } = require(process.env.PLANNER_PLAYWRIGHT_MODULE || 'playwright');

const [test, directory, origin, issuer, pds] = process.argv.slice(2);
const target = new URL(origin);
const ready = path.join(directory, 'backend');
const key = path.join(directory, 'tls.key');
const cert = path.join(directory, 'tls.crt');
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
let app;
let browser;
let proxy;
let backend;

async function start() {
  fs.rmSync(ready, { force: true });
  app = spawn(test, ['--exact', 'hosted_signin::tests::weekly_preview::durable_weekly_app_process'], {
    env: {
      ...process.env,
      PLANNER_DURABLE_FIXTURE_DIR: directory,
      PLANNER_DURABLE_FIXTURE_ORIGIN: origin,
      PLANNER_DURABLE_FIXTURE_ISSUER: issuer,
    },
    stdio: 'inherit',
  });
  for (let attempt = 0; attempt < 100; attempt++) {
    if (app.exitCode !== null) throw new Error('Planner process exited before readiness');
    if (fs.existsSync(ready)) {
      backend = fs.readFileSync(ready, 'utf8').trim();
      if (backend) return app.pid;
    }
    await delay(50);
  }
  throw new Error('Planner process did not start');
}

async function stop() {
  if (!app || app.exitCode !== null || app.signalCode !== null) return;
  const exited = once(app, 'exit');
  app.kill();
  await exited;
}

async function openBrowser() {
  browser = await chromium.launchPersistentContext(path.join(directory, 'chrome'), {
    executablePath: process.env.PLANNER_CHROME_PATH,
    ignoreHTTPSErrors: true,
    headless: true,
    viewport: { width: 390, height: 844 },
  });
  const page = browser.pages()[0];
  page.setDefaultTimeout(5000);
  await browser.route(pds + '/authorize?*', async route => {
    const state = await (await fetch(issuer + '/state')).text();
    const callback = new URL('/oauth/atproto/callback', origin);
    callback.search = new URLSearchParams({ state, iss: pds, code: 'synthetic-pds-code' });
    await route.fulfill({ status: 303, headers: { location: callback.href } });
  });
  return page;
}

async function run() {
  try {
    execFileSync('openssl', [
      'req', '-x509', '-nodes', '-newkey', 'rsa:2048', '-days', '1',
      '-subj', '/CN=127.0.0.1', '-keyout', key, '-out', cert,
    ], { stdio: 'ignore' });
    proxy = https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) },
      (incoming, outgoing) => {
        const upstream = http.request(backend + incoming.url, {
          method: incoming.method,
          headers: incoming.headers,
        }, response => {
          outgoing.writeHead(response.statusCode, response.headers);
          response.pipe(outgoing);
        });
        upstream.on('error', () => outgoing.writeHead(502).end());
        incoming.pipe(upstream);
      });
    proxy.listen(Number(target.port), target.hostname);
    await once(proxy, 'listening');
    const firstPid = await start();
    let page = await openBrowser();
    await page.goto(origin + '/weekly');
    await page.getByRole('button', { name: 'Sign in with Atmosphere' }).click();
    await page.getByRole('button', { name: 'Open weekly review' }).click();
    const week = origin + '/weekly?period=2027-W02';
    await page.goto(week);
    await page.getByText('Restart fixture marker', { exact: true }).waitFor();
    const cookieName = '__Host-planner-weekly';
    const original = (await browser.cookies()).find(cookie => cookie.name === cookieName);
    assert.ok(original?.secure && original?.httpOnly && original.expires > Date.now() / 1000);
    await browser.close();
    browser = null;
    await stop();
    await delay(5500);
    assert.equal((await fetch(issuer + '/expire', { method: 'POST' })).status, 204);
    const secondPid = await start();
    assert.notEqual(secondPid, firstPid);
    page = await openBrowser();
    assert.equal((await browser.cookies()).find(cookie => cookie.name === cookieName)?.value, original.value);
    await page.goto(week);
    await page.getByText('Restart fixture marker', { exact: true }).waitFor();
    await browser.close();
    browser = null;
    await stop();
    assert.notEqual(await start(), secondPid);
    page = await openBrowser();
    assert.equal((await browser.cookies()).find(cookie => cookie.name === cookieName)?.value, original.value);
    await page.goto(week);
    await page.getByText('Restart fixture marker', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'Sign out' }).click();
    await page.getByRole('button', { name: 'Sign in with Atmosphere' }).waitFor();
    assert.equal((await browser.cookies()).some(cookie => cookie.name === cookieName), false);
  } finally {
    if (browser) await browser.close();
    await stop();
    if (proxy) proxy.close();
  }
}

run().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
