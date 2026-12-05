const assert = require('node:assert/strict');
const { chromium } = require(process.env.PLANNER_PLAYWRIGHT_MODULE || 'playwright');
const [origin, token] = process.argv.slice(2);

async function run() {
  const browser = await chromium.launch({executablePath: process.env.PLANNER_CHROME_PATH});
  try {
    const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
    page.setDefaultTimeout(6000);
    const open = async () => {
      await page.goto(origin + '/today');
      await page.getByLabel('Planner token').fill(token);
      await page.getByRole('button', {name:'Connect'}).click();
      await page.getByText('Connected to your Planner Space.').waitFor();
      await page.getByLabel('Day', {exact:true}).fill('2027-01-01');
      await page.locator('#date').dispatchEvent('change');
    };
    const saved = () => page.getByText('Saved to your Planner Space.', {exact:true}).waitFor();
    await open();
    const agentTask = page.locator('#tasks li').filter({hasText:'Task from MCP'});
    await agentTask.waitFor();
    await page.locator('#schedule').getByText('Synthetic planning meeting',{exact:false}).waitFor();
    const note = page.getByRole('link',{name:'Open in Obsidian'});
    assert.equal(await note.getAttribute('href'),'obsidian://open?vault=Fixture&file=Meeting');
    await page.getByLabel('Action items',{exact:true}).selectOption({label:'Task from MCP'});
    await page.getByRole('button',{name:'Save meeting link'}).click();
    await page.locator('#meeting-links').getByText('Task from MCP',{exact:true}).waitFor();
    const routine=page.locator('#routines li').filter({hasText:'Morning walk'});
    await routine.getByRole('checkbox').check();
    await page.getByText('Routine saved.').waitFor();
    await page.getByLabel('Block title').fill('Uninterrupted focus');
    await page.getByLabel('Starts').fill('10:00');
    await page.getByLabel('Ends').fill('11:00');
    await page.getByLabel('Task',{exact:true}).selectOption({label:'Task from MCP'});
    await page.getByRole('button',{name:'Add focus block'}).click();
    await page.locator('#schedule').getByText('Uninterrupted focus',{exact:false}).waitFor();
    await agentTask.getByRole('checkbox').check();
    await page.getByLabel('Energy').fill('7');
    await page.getByLabel('One line on the day').fill('Synthetic wrap');
    await page.getByRole('button', {name:'Save day'}).click();
    await saved();
    await agentTask.getByRole('button', {name:'Done', exact:true}).click();
    await page.locator('#done').getByText('Task from MCP').waitFor();
    await page.getByRole('button', {name:'Star as a win'}).click();
    await page.getByRole('button', {name:'Remove win star'}).waitFor();
    await page.getByLabel('New task').fill('Carry this task');
    await page.getByRole('button', {name:'Add task'}).click();
    const wrap = page.locator('#open li').filter({hasText:'Carry this task'});
    await wrap.getByRole('button', {name:'Apply'}).click();
    await wrap.waitFor({state:'hidden'});
    await page.getByLabel('ISO week').fill('2026-W53');
    await page.getByRole('button', {name:'Load evidence'}).click();
    await page.locator('#week-triage').getByText('Carry this task · Carried',{exact:false}).waitFor();
    await page.getByText('Win: Task from MCP').waitFor();
    await page.getByText('2027-01-01 · Energy 7 · Synthetic wrap').waitFor();
    await page.reload();
    await page.getByLabel('Planner token').fill(token);
    await page.getByRole('button', {name:'Connect'}).click();
    await page.getByText('Connected to your Planner Space.').waitFor();
    await page.getByLabel('Day', {exact:true}).fill('2027-01-02');
    await page.locator('#date').dispatchEvent('change');
    await page.locator('#tasks').getByText('Carry this task', {exact:false}).waitFor();
    assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    await page.clock.setFixedTime(new Date(2027, 0, 2, 12));
    await page.goto(origin + '/home');
    await page.getByLabel('Planner token').fill(token);
    await page.getByRole('button', {name:'Connect'}).click();
    await page.locator('#tasks').getByText('Carry this task').waitFor();
    await page.getByText('Review waiting').waitFor();
    assert.ok(await page.locator('.bottom').isVisible());
    assert.equal(await page.locator('.layout').evaluate(el =>
      getComputedStyle(el).gridTemplateColumns.split(' ').length), 1);
    await page.setViewportSize({width:1280,height:1120});
    assert.ok(await page.locator('.topnav').isVisible());
    assert.equal(await page.locator('.layout').evaluate(el =>
      getComputedStyle(el).gridTemplateColumns.split(' ').length), 2);
    assert.ok(await page.locator('.brand img').evaluate(img=>img.complete&&img.naturalWidth>0));
    await page.goto(origin + '/realign?week=2026-W53#weekly-review');
    await page.getByLabel('Planner token').fill(token);
    await page.getByRole('button',{name:'Connect',exact:true}).click();
    await page.locator('#weekly-evidence').getByText('Synthetic wrap',{exact:false}).waitFor();
    assert.ok(await page.getByRole('checkbox',{name:'Task from MCP'}).isChecked());
    await page.getByLabel('What worked?',{exact:true}).fill('Synthetic weekly insight');
    await page.getByRole('button',{name:'Save reflection'}).click();
    await page.getByText('Reflection saved to your planner Space.',{exact:false}).waitFor();
  } finally {
    await browser.close();
  }
}
run().catch(error => {console.error(error); process.exitCode=1});
