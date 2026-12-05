const assert = require('node:assert/strict');
const { chromium } = require(process.env.PLANNER_PLAYWRIGHT_MODULE || 'playwright');
const [origin, token] = process.argv.slice(2);

async function run() {
  const browser = await chromium.launch({executablePath: process.env.PLANNER_CHROME_PATH});
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(5000);
    const open = async install => {
      await page.goto(origin + '/realign');
      await page.locator('#token').fill(token);
      await page.locator(install ? '#install' : '#connect button[type=submit]').click();
      await page.getByText('Connected to your planner Space').waitFor().catch(async error => { throw Error(await page.locator('#status').innerText(), {cause: error}); });
    };
    const saved = () => page.getByText('Saved to your planner Space', {exact: true}).waitFor();
    await open(true);
    await page.getByRole('button', {name: /One evening/}).click();
    const look = page.locator('[data-k="look.wins"]');
    await look.fill('Synthetic 2026 win');
    await saved();
    await page.locator('.nav a[href="#compass"]').click();
    await page.locator('#main a[href="#release"]').click();
    await page.goto(origin + '/realign#intentions');
    const word = page.locator('[data-k="intent.word"]');
    await word.fill('Steady');
    await saved();
    await page.goto(origin + '/realign#rhythms');
    await page.getByLabel('Weekly review day').selectOption('5');
    await page.getByLabel('Monthly review timing').selectOption('firstWeekend');
    await saved();
    await page.goto('about:blank');
    await open(false);
    await page.getByRole('link', {name: 'Resume Rhythms'}).click();
    assert.equal(await page.getByLabel('Weekly review day').inputValue(), '5');
    assert.equal(await page.getByLabel('Monthly review timing').inputValue(), 'firstWeekend');
    await page.goto(origin + '/realign#intentions');
    assert.equal(await word.inputValue(), 'Steady');
    await page.goto(origin + '/realign#look-back');
    assert.equal(await look.inputValue(), 'Synthetic 2026 win');
    await page.goto(origin + '/realign#goals');
    const goalInput=page.locator('[data-add="personal"]');
    await goalInput.fill('Synthetic native annual goal');
    await goalInput.press('Enter');
    await saved();
    await page.goto(origin + '/realign#summary');
    await page.getByRole('button',{name:'Save annual plan'}).click();
    await page.getByText('Annual plan saved to your Planner Space.',{exact:false}).waitFor();
    await page.getByRole('button',{name:'Save annual plan'}).click();
    await page.getByText('0 added,',{exact:false}).waitFor();
  } finally {
    await browser.close();
  }
}
run().catch(error => { console.error(error); process.exitCode = 1; });
