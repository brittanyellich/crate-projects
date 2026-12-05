const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const https = require('node:https');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require(process.env.PLANNER_PLAYWRIGHT_MODULE || 'playwright');

const [origin, backend, pds, answer] = process.argv.slice(2);
const target = new URL(origin);

async function run() {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'planner-weekly-tls-'));
  const key = path.join(directory, 'key.pem');
  const certificate = path.join(directory, 'cert.pem');
  let proxy;
  let browser;
  try {
    execFileSync('openssl', [
      'req', '-x509', '-nodes', '-newkey', 'rsa:2048', '-days', '1',
      '-subj', '/CN=127.0.0.1', '-keyout', key, '-out', certificate,
    ], { stdio: 'ignore' });
    proxy = https.createServer({ key: fs.readFileSync(key), cert: fs.readFileSync(certificate) },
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
    await new Promise((resolve, reject) => {
      proxy.once('error', reject);
      proxy.listen(Number(target.port), target.hostname, resolve);
    });
    browser = await chromium.launchPersistentContext(path.join(directory, 'chrome'), {
      executablePath: process.env.PLANNER_CHROME_PATH,
      headless: true,
      ignoreHTTPSErrors: true,
      viewport: { width: 390, height: 844 },
    });
    const page = browser.pages()[0];
    page.setDefaultTimeout(5000);

    // Only the external PDS navigation is simulated. Planner requests go through real HTTPS.
    await browser.route(pds + '/authorize?*', async route => {
      assert.equal(route.request().method(), 'GET');
      assert.equal((await route.request().allHeaders()).referer, undefined);
      const state = await (await fetch(backend + '/__fixture/pds-state')).text();
      const callback = new URL('/oauth/atproto/callback', origin);
      callback.search = new URLSearchParams({ state, iss: pds, code: 'synthetic-pds-code' });
      await route.fulfill({ status: 303, headers: { location: callback.href } });
    });

    const formOrigins = [];
    page.on('request', request => {
      if (request.method() === 'POST' && request.url().startsWith(origin + '/weekly')) {
        formOrigins.push(request.allHeaders().then(headers => headers.origin));
      }
    });
    await page.goto(origin + '/weekly');
    const cdp = await page.context().newCDPSession(page);
    const installability = await cdp.send('Page.getInstallabilityErrors');
    assert.deepEqual(installability.installabilityErrors, []);
    const manifestLink = await page.locator('link[rel=manifest]').getAttribute('href');
    const manifestResponse = await page.request.get(origin + manifestLink);
    assert.match(manifestResponse.headers()['content-type'], /^application\/manifest\+json/);
    const manifest = await manifestResponse.json();
    assert.equal(manifest.start_url, '/weekly');
    assert.equal(manifest.display, 'standalone');
    assert.deepEqual(manifest.icons.map(icon => icon.sizes), ['192x192', '512x512']);
    for (const icon of manifest.icons) {
      const response = await page.request.get(origin + icon.src);
      assert.equal(response.status(), 200);
      const data = await response.body();
      const size = Number(icon.sizes.split('x')[0]);
      assert.deepEqual([data.readUInt32BE(16), data.readUInt32BE(20)], [size, size]);
    }
    const direct = page.waitForResponse(response => response.url() === origin + '/weekly/sign-in');
    await page.getByRole('button', { name: 'Sign in with Atmosphere' }).click();
    assert.equal((await direct).status(), 303);
    await page.getByRole('button', { name: 'Open weekly review' }).click();
    const columnCount = () => page.locator('.columns').evaluate(element =>
      getComputedStyle(element).gridTemplateColumns.split(' ').length);
    assert.equal(await columnCount(), 1);
    await page.setViewportSize({width:1280,height:960});
    assert.equal(await columnCount(), 2);
    await page.setViewportSize({width:390,height:844});
    await page.getByRole('button', { name: 'Connect your agent' }).click();
    const agent = page.getByRole('dialog', {name:'Connect your agent'});
    await agent.waitFor();
    assert.equal(await agent.getByLabel('MCP endpoint').inputValue(), origin + '/mcp');
    await agent.getByRole('button', {name:'Close'}).click();
    await page.getByText('Jump to a week', { exact: true }).click();
    await page.getByLabel('Week (YYYY-Www)').fill('2027-W02');
    await page.getByRole('button', { name: 'Open week' }).click();
    const wins = page.getByLabel('What went well?');
    await wins.fill(answer);
    const save = page.getByRole('button', { name: 'Save reflection' });
    await save.click();
    await page.getByText('Could not confirm the save.', { exact: false }).waitFor();
    assert.equal(await wins.inputValue(), answer);
    await save.click();
    const history = page.getByRole('complementary', { name: 'Saved reflections' });
    await history.getByText(answer, { exact: true }).waitFor();
    await page.reload();
    await history.getByText(answer, { exact: true }).waitFor();
    assert.equal(await history.locator('dl').count(), 2);
    const expired = await page.request.post(origin + '/__fixture/expire-browser');
    assert.equal(expired.status(), 204);
    await wins.fill(answer);
    await save.click();
    await page.getByText('Your session expired.', { exact: true }).waitFor();
    assert.equal(await wins.inputValue(), answer);
    const signInTab = page.waitForEvent('popup');
    await page.getByRole('link', {name:'Sign in again'}).click();
    const tab = await signInTab;
    await tab.getByRole('button', {name:'Sign in with Atmosphere'}).click();
    await tab.getByRole('button', {name:'Open weekly review'}).click();
    await tab.getByRole('button', {name:'Connect your agent'}).waitFor();
    await tab.close();
    await page.getByRole('button', {name:'Resume review'}).click();
    await page.getByText('Signed in. Your answers are ready to save.').waitFor();
    assert.equal(await wins.inputValue(), answer);
    await save.click();
    await history.getByText(answer, {exact:true}).waitFor();
    assert.equal(await history.locator('dl').count(), 2);
    await page.getByRole('button', { name: 'Sign out' }).click();
    await page.getByRole('button', { name: 'Sign in with Atmosphere' }).waitFor();
    assert.deepEqual(await Promise.all(formOrigins), Array(6).fill(origin));
    console.log('Native Chrome completed hosted HTTPS sign-in, save/retry, reload, session recovery, and sign-out.');
  } finally {
    if (browser) await browser.close();
    if (proxy) await new Promise(resolve => proxy.close(resolve));
    fs.rmSync(directory, { recursive: true });
  }
}

run().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
