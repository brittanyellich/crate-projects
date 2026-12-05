const assert = require('node:assert/strict');
const { chromium } = require(process.env.PLANNER_PLAYWRIGHT_MODULE || 'playwright');
const [origin, token] = process.argv.slice(2);

async function run() {
  const browser = await chromium.launch({executablePath: process.env.PLANNER_CHROME_PATH});
  try {
    const page = await browser.newPage({viewport:{width:390,height:844}});
    page.setDefaultTimeout(5000);
    const choose = async (rhythm, period) => {
      await page.getByLabel('Review', {exact:true}).selectOption(rhythm);
      await page.getByLabel('Period', {exact:true}).fill(period);
      await page.getByRole('button',{name:'Open review'}).click();
      await page.getByText('Opened '+period+'.').waitFor();
    };
    const save = async () => {
      await page.getByRole('button',{name:'Save review'}).click();
      await page.getByText('Saved to your Planner Space.').waitFor();
    };
    await page.goto(origin + '/review');
    await page.getByLabel('Planner token').fill(token);
    await choose('monthly-review','2027-01');
    assert.equal(await page.locator('#period-plan').getAttribute('href'),'/plan?rhythm=monthly-plan&period=2027-01');
    await page.getByLabel('What worked?').fill('Synthetic month evidence');
    await page.getByLabel('Add a win').fill('Synthetic shared win');
    await save();
    await save();
    assert.equal(await page.locator('#saved li').count(),1);
    await choose('quarterly-review','2027-Q1');
    const quarterPlan=await page.locator('#period-plan').getAttribute('href');
    assert.equal(quarterPlan,'/plan?rhythm=quarterly-plan&period=2027-Q1');
    assert.ok(await page.locator('#compass-comparison').isHidden());
    for (const input of await page.locator('#compass-scores input').all()) {
      await input.fill('6');
    }
    await page.getByRole('button',{name:'Save Compass'}).click();
    await page.getByText('Health: 4 → 6 · +2').waitFor();
    assert.equal(await page.locator('#compass-wheel svg').count(),1);
    await page.locator('#evidence').getByText('Synthetic month evidence',{exact:false}).waitFor();
    await page.getByRole('checkbox',{name:'Synthetic shared win'}).check();
    await page.getByLabel('What still matters?').fill('Synthetic quarter evidence');
    await save();
    await choose('annual-review','2027');
    const goal = page.locator('#goals li').filter({hasText:'Annual fixture goal'});
    await goal.getByRole('combobox').selectOption('partlyDone');
    await goal.getByRole('button',{name:'Save outcome'}).click();
    await page.getByText('Goal outcome saved.').waitFor();
    await page.locator('#evidence').getByText('Synthetic quarter evidence',{exact:false}).waitFor();
    await page.getByRole('checkbox',{name:'Synthetic shared win'}).check();
    await page.getByLabel('What were the highlights?').fill('Synthetic year evidence');
    await save();
    await page.reload();
    await page.getByLabel('Planner token').fill(token);
    await choose('annual-review','2027');
    assert.equal(await goal.getByRole('combobox').inputValue(),'partlyDone');
    await page.locator('#saved').getByText('Synthetic year evidence',{exact:false}).waitFor();
    await choose('annual-review','2026');
    assert.equal(await page.locator('#saved li').count(),0);
    await page.goto(origin + quarterPlan);
    assert.equal(await page.getByLabel('Plan',{exact:true}).inputValue(),'quarterly-plan');
    assert.equal(await page.getByLabel('Period',{exact:true}).inputValue(),'2027-Q1');
    await page.getByLabel('Planner token').fill(token);
    for(const [rhythm,period,parent,title] of [
      ['quarterly-plan','2027-Q1','Annual fixture goal','Quarter goal'],
      ['monthly-plan','2027-01','Quarter goal','Month goal'],
      ['weekly-plan','2027-W02','Month goal','Week goal']
    ]){
      await page.getByLabel('Plan',{exact:true}).selectOption(rhythm);
      await page.getByLabel('Period',{exact:true}).fill(period);
      await page.getByRole('button',{name:'Open plan'}).click();
      await page.getByText('Opened '+period+'.').waitFor();
      await page.getByLabel('Parent goal').selectOption({label:parent});
      await page.getByLabel('Goal title').fill(title);
      await page.getByRole('button',{name:'Save goal'}).click();
      await page.getByText('Saved to your Planner Space.').waitFor();
      await page.locator('#goals').getByText(title+' · active · '+parent).waitFor();
      await page.goto(origin+'/plan?'+new URLSearchParams({rhythm,period}));
      await page.getByLabel('Planner token').fill(token);
      await page.getByRole('button',{name:'Open plan'}).click();
      await page.locator('#goals').getByText(title+' · active · '+parent).waitFor();
    }
  } finally {
    await browser.close();
  }
}
run().catch(error => {console.error(error);process.exitCode=1});
