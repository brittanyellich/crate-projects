const assert = require('node:assert/strict');
const { chromium } = require(process.env.PLANNER_PLAYWRIGHT_MODULE || 'playwright');

const [origin, token] = process.argv.slice(2);
const agentAnswer = 'Reflection saved by the agent';
const browserAnswer = 'Reflection saved in Chrome';

async function run() {
  const browser = await chromium.launch({
    executablePath: process.env.PLANNER_CHROME_PATH,
    headless: true,
  });
  try {
    const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
    page.setDefaultTimeout(5000);
    await page.goto(origin + '/realign');
    assert.equal(await page.locator('#weekly-review').isVisible(), false);

    async function openWeek() {
      await page.getByLabel('Planner token').fill(token);
      await page.getByRole('button', { name: 'Connect', exact: true }).click();
      const title = page.getByText('Weekly review', { exact: true });
      await title.waitFor();
      if (!await page.locator('#weekly-review').evaluate(details => details.open)) {
        await title.click();
      }
      await page.getByLabel('Week', { exact: true }).fill('2025-W01');
      await page.getByRole('button', { name: 'Refresh', exact: true }).click();
    }

    await openWeek();
    await page.locator('#weekly-history').getByText(agentAnswer, { exact: true }).waitFor();
    const wins = page.getByLabel('What went well?', { exact: true });
    const save = page.getByRole('button', { name: 'Save reflection', exact: true });
    await wins.fill(browserAnswer);
    await save.click();
    await page.getByText('Could not confirm the save.', { exact: false }).waitFor();
    assert.equal(await wins.inputValue(), browserAnswer);
    await save.click();
    await page.getByText('Reflection saved to your planner Space.', { exact: false }).waitFor();

    await page.reload();
    await openWeek();
    const history = page.locator('#weekly-history');
    await history.getByText(agentAnswer, { exact: true }).waitFor();
    await history.getByText(browserAnswer, { exact: true }).waitFor();
    assert.equal(await history.locator('dl').count(), 2);
  } finally {
    await browser.close();
  }
}

run().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
