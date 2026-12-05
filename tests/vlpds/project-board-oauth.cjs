const assert = require('node:assert/strict');
const { chromium } = require(process.env.CRATE_BOARD_PLAYWRIGHT || 'playwright');

const base = process.env.CRATE_BOARD_TEST_URL;
const password = process.env.CRATE_BOARD_TEST_PASSWORD;

async function signIn(page, link, handle, action = "allow") {
  await page.goto(base);
  await page.getByRole('link', { name: link }).click();
  await page.locator('input[name="identifier"]').fill(handle);
  await page.locator('input[name="password"]').fill(password);
  await page.locator('form[action="/oauth/authorize/sign-in"] button[type="submit"]').first().click();
  await page.getByText('Authorize access', { exact: true }).first().waitFor();
  const allow = page.locator('form[action="/oauth/authorize/consent"] button[value="' + action + '"]');
  await allow.click();
  await page.waitForURL(url => url.origin === base);
}

async function main() {
  const browser = await chromium.launch({
    channel: process.env.CRATE_BOARD_CHROME_CHANNEL || 'chrome',
    headless: true,
  });
  try {
    const humanPage = await browser.newPage();
    const agentPage = await browser.newPage();
    await humanPage.goto(base);
    assert.equal(await humanPage.title(), 'Project Board');
    assert.equal(await humanPage.getByRole('heading', { level: 1 }).innerText(), 'Project Board');
    await signIn(humanPage, 'Sign in with AT Protocol', process.env.CRATE_BOARD_TEST_HUMAN);
    await humanPage.getByText('Brittany (test)', { exact: false }).waitFor();
    await signIn(agentPage, 'Connect a coding agent', process.env.CRATE_BOARD_TEST_AGENT);
    await agentPage.waitForURL(base + '/agent-grant');
    const grant = await agentPage.locator('body').innerText();
    const agent = grant.match(/Bearer token: (\S+)/)?.[1];
    assert.ok(agent, 'Expected an MCP bearer from the agent consent callback');
    assert.equal((await agentPage.reload()).status(), 401, 'Grant display should be single-use');
    const wrongAccount = await browser.newPage();
    await signIn(wrongAccount, 'Sign in with AT Protocol', process.env.CRATE_BOARD_TEST_AGENT);
    await wrongAccount.getByText('Authorization required.', {exact: false}).waitFor();
    assert.ok(!(await wrongAccount.context().cookies(base)).some(cookie => cookie.name === 'crate-board-browser'));
    const declined = await browser.newPage();
    await signIn(declined, 'Connect a coding agent', process.env.CRATE_BOARD_TEST_AGENT, 'deny');
    await declined.getByText('Authorization required.', {exact: false}).waitFor();
    assert.ok(!(await declined.context().cookies(base)).some(cookie => cookie.name === 'crate-board-grant'));
    const human = await humanPage.context().cookies(base);
    const browserTicket = human.find(cookie => cookie.name === 'crate-board-browser')?.value;
    assert.ok(browserTicket);
    assert.notEqual(agent, browserTicket);
    let id = 0;
    async function rpc(bearer, method, params, status = 200) {
      const result = await fetch(base + '/mcp', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json, text/event-stream',
          Authorization: 'Bearer ' + bearer,
          'MCP-Protocol-Version': '2025-11-25',
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }),
      });
      const text = await result.text();
      assert.equal(result.status, status, text);
      if (status !== 200) return;
      const payload = JSON.parse(text);
      assert.ok(payload.result, text);
      return payload.result;
    }
    const call = (name, args) => rpc(agent, 'tools/call', { name, arguments: args });
    const init = { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'board-test', version: '1' } };
    await rpc(agent, 'initialize', init);
    await rpc(browserTicket, 'initialize', init, 401);
    const cannotUseAgentInBrowser = await fetch(base + '/boards', { headers: { Authorization: 'Bearer ' + agent } });
    assert.equal(cannotUseAgentInBrowser.status, 401);
    const first = (await call('read_board', { board: 'crate' })).structuredContent;
    const humanDid = first.participants.find(person => person.role === 'human').did;
    assert.notEqual(first.viewer, humanDid);
    const update = (revision, operation) => call('update_board', {
      board: 'crate', change: { revision, workstream: 'planner', operation },
    });
    const record = { action: 'record', progress: {
      summary: 'Checked the release workflow.',
      evidence: ['https://example.com/disposable-workflow'],
      next_step: 'Confirm who owns it.',
    } };
    assert.equal((await update(first.revision, record)).structuredContent.revision, 2);
    assert.equal((await update(first.revision, record)).isError, true);
    assert.equal((await update(2, {
      action: 'ask', question: 'Who owns the release workflow?', addressed_to: humanDid,
    })).structuredContent.revision, 3);
    await update(3, { action: 'append_timeline', text: 'Added a branch for the check.' });
    await update(4, { action: 'append_timeline', text: 'Expanded the check to cover retries.' });
    await humanPage.getByRole('button', { name: 'Refresh' }).click();
    const decision = humanPage.locator('#queue article').filter({ hasText: 'Who owns the release workflow?' });
    await decision.getByRole('button').click();
    await humanPage.getByRole('dialog').getByLabel('Your answer').fill('The disposable agent can own it.');
    await humanPage.getByRole('dialog').getByRole('button', { name: 'Record answer' }).click();
    await humanPage.getByText('Answer recorded.').waitFor();
    const project = humanPage.locator('#streams article').filter({
      has: humanPage.getByRole('heading', { name: 'Planner', exact: true }),
    });
    await project.getByText('Checked the release workflow.', { exact: true }).first().waitFor();
    assert.equal(await project.getByText('Expanded the check to cover retries.').isVisible(), false);
    await project.getByRole('button', { name: 'Planner' }).click();
    const details = humanPage.getByRole('dialog');
    await details.getByText('Timeline', { exact: true }).click();
    await details.getByText('Expanded the check to cover retries.').waitFor();
    await details.getByText('Added a branch for the check.').waitFor();
    await humanPage.getByRole('button', { name: 'Close details' }).click();
    const readback = (await call('read_board', { board: 'crate' })).structuredContent;
    const planner = readback.workstreams.planner;
    assert.equal(planner.decisions[0].answer.text, 'The disposable agent can own it.');
    assert.equal(planner.decisions[0].answer.author, humanDid);
    assert.equal(planner.milestones[1].author, first.viewer);
    assert.equal(planner.timeline.length, 2);
    assert.ok(planner.timeline.every(entry => entry.author === first.viewer));
    const planWrite = {
      board: 'crate',
      change: {
        revision: readback.revision, workstream: 'book-club', request_id: 'book-club-plan-disposable',
        operation: { action: 'plan', change: {
          kind: 'save_milestone', milestone: 'disposable-parity',
          outcome: 'The browser and MCP see the same disposable agenda.',
          acceptance: 'Compare the group ID and agenda across both surfaces.',
        } },
      },
    };
    const saved = (await call('update_board', planWrite)).structuredContent;
    assert.equal(saved.revision, readback.revision + 1);
    const retry = (await call('update_board', planWrite)).structuredContent;
    assert.equal(retry.revision, saved.revision);
    const savedPlan = (await call('read_milestone', {
      board: 'crate', workstream: 'book-club', milestone: 'disposable-parity',
    })).structuredContent;
    assert.equal(savedPlan.milestone.record.outcome, planWrite.change.operation.change.outcome);
    assert.equal(savedPlan.milestone.record.authored.author, first.viewer);

    // Pass the short-lived local tickets to the parent process over a pipe.
    process.stdout.write(JSON.stringify({ browser: browserTicket, agent }));
  } finally {
    await browser.close();
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
