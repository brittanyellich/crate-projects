const assert = require('node:assert/strict');
const fs = require('node:fs');
const { chromium } = require(process.env.PLANNER_PLAYWRIGHT_MODULE || 'playwright');

async function run() {
  const browser = await chromium.launch({executablePath: process.env.PLANNER_CHROME_PATH});
  try {
    const page = await browser.newPage();
    const now = new Date();
    await page.clock.install({time: now});
    await page.clock.pauseAt(new Date(+now + 1000));
    const attempts = [];
    const waitForAttempt = async count => {
      for (let i = 0; i < 50 && attempts.length < count; i++) {
        await new Promise(resolve => setTimeout(resolve, 10));
      }
      assert.equal(attempts.length, count);
    };
    const replies = [];
    const html = fs.readFileSync('web/realign.html', 'utf8')
      .replace('<html lang="en">', '<html lang="en" data-planner-hosted>');
    await page.route('**/*', route => {
      const path = new URL(route.request().url()).pathname;
      if (path === '/realign') return route.fulfill({contentType:'text/html', body:html});
      if (path !== '/realign/api') return route.abort();
      if (route.request().method() === 'GET') {
        return route.fulfill({json:{state:{}, revision:null, skipLookBack:true}});
      }
      attempts.push(route.request().postDataJSON());
      return new Promise(resolve => replies.push(async response => {
        await route.fulfill(response);
        resolve();
      }));
    });
    await page.goto('https://planner.test/realign#intentions');
    const word = page.locator('[data-k="intent.word"]');
    await word.fill('First draft');
    const first = page.waitForRequest(request => request.method() === "PUT");
    await page.clock.runFor(650);
    await first;
    await waitForAttempt(1);
    await word.fill('Edited during save');
    await replies.shift()({json:{revision:'first'}});
    await page.locator('#status').getByText('Unsaved changes').waitFor();
    await page.clock.runFor(500);
    assert.equal(attempts.length,1);
    const next = page.waitForRequest(request => request.method() === 'PUT');
    await page.clock.runFor(150);
    await next;
    await waitForAttempt(2);
    assert.equal(attempts[1].revision,'first');
    await word.fill('Latest draft');
    await replies.shift()({status:502,json:{error:'getSpace failed or returned an unreadable response'}});
    await page.getByRole('button',{name:'Retry save'}).waitFor();
    await page.clock.runFor(1300);
    assert.equal(attempts.length,2);
    const retried = page.waitForRequest(request => request.method() === 'PUT');
    await page.getByRole('button',{name:'Retry save'}).click();
    await retried;
    await waitForAttempt(3);
    assert.equal(attempts[2].state.intent.word,'Latest draft');
    assert.equal(attempts[2].revision,'first');
    await replies.shift()({json:{revision:'final'}});
    await page.getByText('Saved to your planner Space',{exact:true}).waitFor();
  } finally {
    await browser.close();
  }
}
run().catch(error => { console.error(error); process.exitCode = 1; });
