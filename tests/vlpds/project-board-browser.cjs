const assert = require('node:assert/strict');
const { chromium } = require(process.env.CRATE_BOARD_PLAYWRIGHT || 'playwright');

async function main() {
  const browser = await chromium.launch({
    channel: process.env.CRATE_BOARD_CHROME_CHANNEL || 'chrome',
    headless: true,
  });
  try {
    const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
    await page.goto(process.env.CRATE_BOARD_TEST_URL);
    await page.getByLabel('Demo token').fill(process.env.CRATE_BOARD_TEST_TICKET);
    await page.getByRole('button', { name: 'Open board' }).click();
    const selector = page.getByRole('combobox', { name: 'Project board' });
    await selector.getByRole('option', { name: 'Crate projects' }).waitFor({ state: 'attached' });
    await selector.getByRole('option', { name: 'Shared practice board' }).waitFor({ state: 'attached' });
    assert.equal(await selector.getByRole('option').count(), 2);
    await page.getByText('5/8 things done!').waitFor();
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await selector.selectOption('sandbox');
    await page.getByText('No workstreams on this board.').waitFor();
    await selector.selectOption('crate');
    const decision = page.locator('#queue article').filter({ hasText: 'Who should own the hosted check?' });
    await decision.getByLabel('Your answer').fill('Assign the disposable agent.');
    await decision.getByRole('button', { name: 'Record answer' }).click();
    await page.getByText('Answer recorded.').waitFor();
    assert.equal(await decision.count(), 0);
  } finally {
    await browser.close();
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
