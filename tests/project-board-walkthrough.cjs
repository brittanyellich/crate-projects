const assert = require('node:assert/strict');
const { once } = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');
const { createInterface } = require('node:readline');

const [mode, binary, source] = process.argv.slice(2);
assert.ok(['daily', 'planning'].includes(mode) && binary && source,
  'usage: node tests/project-board-walkthrough.cjs <daily|planning> <binary> <snapshot.json>');
const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'project-board-test-'));
const boardDirectory = path.join(folder, 'data');
const seedFile = path.join(folder, 'seed.json');
const seed = JSON.parse(fs.readFileSync(source));
if (mode === 'planning') {
  seed.extra_implementation_agent = true;
  for (const workstream of Object.values(seed.streams)) delete workstream.plan;
}
fs.writeFileSync(seedFile, JSON.stringify(seed), { mode: 0o600 });
const children = new Set();
const milestone = { local: 'disposable-agenda-parity', hosted: 'hosted-club' };

function receipt(event, details) {
  process.stdout.write(JSON.stringify({ event, ...details }) + '\n');
}

function child(args, env, stdio) {
  const processChild = spawn(binary, ['project-board', ...args], { env, stdio });
  children.add(processChild);
  processChild.once('exit', () => children.delete(processChild));
  return processChild;
}

async function stop(processChild) {
  if (processChild.exitCode === null && processChild.signalCode === null) {
    const exited = once(processChild, 'exit');
    processChild.kill();
    await exited;
  }
}

async function connect(token) {
  const proc = child(['mcp', boardDirectory],
    { ...process.env, CRATE_BOARD_TOKEN: token }, ['pipe', 'pipe', 'inherit']);
  const lines = createInterface({ input: proc.stdout })[Symbol.asyncIterator]();
  let id = 0;
  function send(message) {
    proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', ...message }) + '\n');
  }
  async function rpc(method, params) {
    send({ id: ++id, method, params });
    const response = JSON.parse((await lines.next()).value);
    assert.equal(response.id, id);
    assert.ok(response.result, JSON.stringify(response));
    return response.result;
  }
  await rpc('initialize', { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'board-walkthrough', version: '1' } });
  send({ method: 'notifications/initialized' });
  return {
    proc,
    call: (name, args) => rpc('tools/call', { name, arguments: args }),
    tools: () => rpc('tools/list', {}),
  };
}

async function serve() {
  const proc = child(['web', boardDirectory, '0'], process.env, ['ignore', 'ignore', 'pipe']);
  const [line] = await once(createInterface({ input: proc.stderr }), 'line');
  return { proc, base: line.split(' at ')[1] };
}

async function fetchBoard(client) {
  return (await client.call('read_board', { board: 'crate' })).structuredContent;
}

function update(client, change) {
  return client.call('update_board', { board: 'crate', change });
}

async function daily([human, otto, muse]) {
  const { chromium } = require(process.env.CRATE_BOARD_PLAYWRIGHT || 'playwright');
  const browser = await chromium.launch({ channel: 'chrome', headless: true });
  async function open(base) {
    const page = await browser.newPage();
    await page.goto(base);
    await page.getByLabel('Demo token').fill(human);
    await page.getByRole('button', { name: 'Open board' }).click();
    await page.getByRole('heading', { name: 'Needs you' }).waitFor();
    await page.getByRole('heading', { name: 'Ideas', exact: true }).waitFor();
    return page;
  }
  const title = 'Sketch the disposable Muse handoff';
  const handoff = 'Explore one small, private workflow.';
  const museNote = 'Claimed the idea and drafted three questions.';
  const ottoNote = 'Checked the local Book Club acceptance script.';
  try {
    let { proc: web, base } = await serve();
    let museClient = await connect(muse);
    let ottoClient = await connect(otto);
    let page = await open(base);
    assert.equal(await page.locator('#streams article').count(), Object.keys(seed.streams).length);
    await page.getByText('Add', {exact: true}).click();
    await page.getByRole('button', {name: 'Add workstream'}).click();
    await page.getByLabel('Workstream title').fill('Disposable workstream');
    await page.getByRole('button', {name: 'Create workstream'}).click();
    await page.getByText('Workstream created.', {exact: true}).waitFor();
    await page.getByRole('button', {name: 'Disposable workstream', exact: true}).click();
    await page.getByText('Edit card', {exact: true}).click();
    await page.getByLabel('Card title').fill('Renamed workstream');
    await page.getByRole('button', {name: 'Save title'}).click();
    await page.getByText('Card title saved.', {exact: true}).waitFor();
    await page.getByText('Edit card', {exact: true}).click();
    page.once('dialog', dialog => dialog.accept());
    await page.getByRole('button', {name: 'Archive card'}).click();
    await page.getByText('Card archived.', {exact: true}).waitFor();
    assert.equal(await page.locator('#streams article').filter({hasText: 'Renamed workstream'}).count(), 0);

    const person = {did: 'did:plc:testperson', handle: 'coworker.example.com', displayName: 'Test Coworker'};
    const agent = {did: 'did:plc:testagent', handle: 'agent.example.com', displayName: 'Test Agent'};
    await page.route('https://public.api.bsky.app/xrpc/app.bsky.actor.searchActorsTypeahead?*', route => {
      const query = new URL(route.request().url()).searchParams.get('q');
      assert.ok(['Test Coworker', 'coworker.example.com'].includes(query));
      return route.fulfill({json: {actors: [person]}});
    });
    await page.route('https://pds.crate.social/xrpc/com.atproto.repo.listRecords?*', route => {
      const repo = new URL(route.request().url()).searchParams.get('repo');
      return route.fulfill({json: {records: [{
        uri: 'at://' + repo + '/link.ident.endorsement/' + agent.did,
        value: {$type: 'link.ident.endorsement', agent: agent.did},
      }]}});
    });
    await page.route('https://public.api.bsky.app/xrpc/app.bsky.actor.getProfiles?*', route => route.fulfill({json: {profiles: [agent]}}));
    const openSpaceMenu = () => page.getByLabel('Switch project board').click();
    await openSpaceMenu();
    await page.getByRole('button', {name: 'Add Space', exact: true}).click();
    await page.getByLabel('Space name').fill('Personal');
    await page.getByLabel('People', {exact: true}).fill('Test Coworker');
    await page.getByRole('button', {name: 'Test Coworker · @coworker.example.com', exact: true}).waitFor();
    await page.getByLabel('People', {exact: true}).fill('@coworker.example.com');
    await page.getByRole('button', {name: 'Test Coworker · @coworker.example.com', exact: true}).click();
    await page.getByText('Choose an endorsed agent', {exact: true}).click();
    await page.getByRole('button', {name: 'Test Agent · @agent.example.com', exact: true}).click();
    await page.getByRole('button', {name: 'Keep for this session'}).click();
    await page.getByText('Selections kept for this session.').waitFor();
    assert.equal(await page.evaluate(() => Object.keys(localStorage).some(key => key.startsWith('projects-space-draft:'))), false);
    await page.getByRole('button', {name: 'Close details', exact: true}).click();
    await openSpaceMenu();
    await page.getByRole('button', {name: 'Add Space', exact: true}).click();
    assert.equal(await page.getByLabel('Space name').inputValue(), 'Personal');
    await page.getByRole('button', {name: 'Remove Test Coworker · @coworker.example.com'}).waitFor();
    await page.getByRole('button', {name: 'Remove Test Agent · @agent.example.com'}).waitFor();
    await page.getByRole('button', {name: 'Close details', exact: true}).click();
    await openSpaceMenu();
    await page.getByRole('button', {name: 'Edit Space details for Crate'}).click();
    await page.getByLabel('Space name').fill('Work');
    await page.getByLabel('Space icon').click();
    await page.getByRole('button', {name: 'Briefcase', exact: true}).click();
    await page.getByLabel('Blocked label').fill('Waiting');
    await page.getByLabel('Blocked color').selectOption('blue');
    await page.getByRole('button', {name: 'Save Space details'}).click();
    await page.getByRole('heading', {name: 'Waiting', exact: true}).waitFor();
    const savedNotice = page.getByText('Space details saved.', {exact: true});
    await savedNotice.waitFor();
    await savedNotice.waitFor({state: 'hidden', timeout: 5000});
    assert.equal(await page.locator('#board-mark use').getAttribute('href'), '#lucide-briefcase');
    await page.getByLabel('Account menu').click();
    await page.getByRole('button', {name: 'Dark', exact: true}).click();
    assert.equal(await page.locator('html').getAttribute('data-theme'), 'dark');
    await page.getByRole('button', {name: 'Connect your agent'}).click();
    await page.getByRole('button', {name: 'Copy setup details'}).waitFor();
    await page.waitForFunction(() => document.querySelector('#drawer textarea')?.value.includes('poll_my_work'));
    await page.getByRole('button', {name: 'Close details', exact: true}).click();

    await page.getByRole('button', { name: 'Collapse Ideas' }).click();
    assert.equal(await page.locator('#future').isVisible(), false);
    await page.getByRole('button', { name: 'List view', exact: true }).click();
    assert.equal(await page.locator('#future').isVisible(), false);
    await page.getByRole('button', { name: 'Expand Ideas' }).click();
    assert.equal(await page.locator('#future').isVisible(), true);
    await page.getByText('Add', {exact: true}).click();
    await page.getByRole('button', { name: 'Add idea' }).click();
    await page.getByLabel('Future item title').fill(title);
    await page.getByLabel('Note').fill(handoff);
    await page.getByRole('dialog').getByRole('button', { name: 'Add idea' }).click();
    await page.getByText('Future item saved.').waitFor();
    const personalTitle = 'Disposable owner response';
    const response = 'Reviewed and ready for implementation.';
    await page.getByText('Add', {exact: true}).click();
    await page.getByRole('button', { name: 'Add idea' }).click();
    await page.getByLabel('Future item title').fill(personalTitle);
    await page.getByLabel('Owner').selectOption({label: 'Me'});
    await page.getByLabel('Note').fill('Please review.');
    await page.getByRole('dialog').getByRole('button', { name: 'Add idea' }).click();
    const personal = page.locator('#queue article').filter({hasText: personalTitle});
    await personal.locator('.owner-badge:not([data-agent]) .owner-avatar').waitFor();
    await personal.getByRole('button', {name: 'Respond'}).click();
    await personal.getByLabel('Progress note').fill(response);
    const ottoBoard = await fetchBoard(ottoClient);
    await personal.getByLabel('Send to agent').selectOption(ottoBoard.viewer);
    await personal.getByRole('button', {name: 'Send response'}).click();
    await personal.waitFor({state: 'detached'});
    const returnedBoard = await fetchBoard(ottoClient);
    const returned = Object.values(returnedBoard.future).find(entry => entry.title === personalTitle);
    assert.equal(returned.owner, ottoBoard.viewer);
    assert.equal(returned.status, 'queued');
    assert.equal(returned.updates.at(-1).note, response);
    const poll = (await ottoClient.call('poll_my_work', {board: 'crate'})).structuredContent;
    assert.ok(Object.values(poll.assigned_items).some(entry => entry.title === personalTitle));
    const musePoll = (await museClient.call('poll_my_work', {board: 'crate'})).structuredContent;
    assert.ok(!Object.values(musePoll.assigned_items).some(entry => entry.title === personalTitle));

    const personalId = Object.entries(returnedBoard.future).find(([, entry]) => entry.title === personalTitle)[0];
    const handBack = await update(ottoClient, {
      revision: returnedBoard.revision,
      operation: {action: 'future', change: {
        kind: 'assign', item: personalId, owner: returned.updates.at(-1).author,
        note: 'Please confirm the implementation scope.',
      }},
    });
    assert.ok(!handBack.isError);
    await page.getByLabel('More options').click();
    await page.getByRole('button', {name: 'Refresh board'}).click();
    await personal.getByRole('button', {name: 'Respond'}).click();
    assert.equal(await personal.getByLabel('Send to agent').inputValue(), ottoBoard.viewer);
    await personal.getByLabel('Progress note').fill('Confirmed the scope.');
    await personal.getByRole('button', {name: 'Send response'}).click();
    await personal.waitFor({state: 'detached'});
    const afterResponse = (await ottoClient.call('poll_my_work', {board: 'crate'})).structuredContent;
    assert.equal(afterResponse.assigned_items[personalId].updates.at(-1).note, 'Confirmed the scope.');
    const assigned = page.locator('#future article').filter({hasText: personalTitle});
    const transfer = await page.evaluateHandle(() => new DataTransfer());
    await assigned.dispatchEvent('dragstart', {dataTransfer: transfer});
    await page.locator('#blocked').dispatchEvent('dragover', {dataTransfer: transfer});
    await page.locator('#blocked').dispatchEvent('drop', {dataTransfer: transfer});
    await transfer.dispose();
    const moved = page.locator('#blocked article').filter({hasText: personalTitle});
    await moved.waitFor();
    await moved.getByText('Confirmed the scope.', {exact: true}).waitFor();
    const afterMove = (await ottoClient.call('poll_my_work', {board: 'crate'})).structuredContent;
    assert.equal(afterMove.assigned_items[personalId].status, 'blocked');

    const capture = (await update(ottoClient, {
      revision: afterMove.revision,
      operation: {action: 'future', change: {
        kind: 'add', item: 'agent-captured-idea', title: 'Agent-captured idea',
        owner: ottoBoard.viewer, note: 'Follow up on the review findings.',
      }},
    })).structuredContent;
    assert.equal(capture.future['agent-captured-idea'].updates[0].author, ottoBoard.viewer);
    const captured = (await ottoClient.call('poll_my_work', {board: 'crate'})).structuredContent;
    assert.equal(captured.assigned_items['agent-captured-idea'].owner, ottoBoard.viewer);
    let view = await fetchBoard(museClient);
    const [item, added] = Object.entries(view.future).find(([, entry]) => entry.title === title);
    const brittany = view.participants.find(person => person.role === 'human');
    assert.equal(added.owner, view.viewer);
    assert.equal(added.updates[0].author, brittany.did);
    const museChange = { action: 'future', change: { kind: 'update', item, status: 'in_progress', note: museNote } };
    const unauthorized = await update(ottoClient, { revision: view.revision, operation: museChange });
    assert.equal(unauthorized.isError, true);
    const pickedUp = (await update(museClient, { revision: view.revision, operation: museChange })).structuredContent;
    assert.equal(pickedUp.future[item].updates[1].author, view.viewer);
    const record = { action: 'record', progress: { summary: ottoNote, evidence: ['https://example.com/synthetic-book-club'], next_step: 'Review the disposable run.' } };
    assert.equal((await update(museClient, { revision: pickedUp.revision, workstream: 'book-club', operation: record })).isError, true);
    const implementation = (await update(ottoClient, { revision: pickedUp.revision, workstream: 'book-club', operation: record })).structuredContent;
    assert.equal(implementation.workstreams['book-club'].milestones.at(-1).author, implementation.viewer);
    const existingDecision = page.locator('#queue article').filter({ has: page.getByText('Record answer', {exact: true}) }).first();
    if (await existingDecision.count()) {
      await page.getByLabel('More options').click();
      await page.getByRole('button', { name: 'Refresh board' }).click();
      await page.getByText(ottoNote, { exact: true }).first().waitFor();
      await existingDecision.getByRole('button', { name: 'Respond', exact: true }).click();
      await existingDecision.getByLabel('Your answer').fill('Keep this as a synthetic browser receipt.');
      await existingDecision.getByRole('button', { name: 'Record answer' }).click();
      await page.getByText('Answer recorded.').waitFor();
    }
    await Promise.all([stop(web), stop(museClient.proc), stop(ottoClient.proc)]);
    await page.close();
    const duplicate = spawnSync(binary, ['project-board', 'init-daily', boardDirectory, seedFile]);
    assert.notEqual(duplicate.status, 0);
    ({ proc: web, base } = await serve());
    page = await open(base);
    assert.equal(await page.locator('#board-name').innerText(), 'Work');
    const archiveSwitch = page.getByRole('checkbox', {name: 'Show archived'});
    const archive = page.getByRole('region', {name: 'Archived cards'});
    assert.equal(await archive.isVisible(), false);
    await archiveSwitch.check();
    await archive.waitFor();
    await archiveSwitch.uncheck();
    assert.equal(await archive.isVisible(), false);
    await archiveSwitch.check();
    await page.getByRole('button', {name: 'Restore Renamed workstream'}).click();
    await page.getByRole('button', {name: 'Renamed workstream', exact: true}).waitFor();
    await page.getByRole('heading', {name: 'Waiting', exact: true}).waitFor();
    await page.locator('#blocked article').filter({hasText: personalTitle}).waitFor();
    assert.equal(await page.locator('#board-mark use').getAttribute('href'), '#lucide-briefcase');
    await page.getByText(museNote, { exact: true }).first().waitFor();
    await page.getByText(ottoNote, { exact: true }).first().waitFor();
    const card = page.locator('#streams article').filter({ has: page.getByRole('heading', { name: title }) });
    const agentBadge = card.locator('.owner-badge[data-agent]');
    await agentBadge.getByText('Agent', {exact: true}).waitFor();
    await agentBadge.hover();
    await agentBadge.locator('.owner-profile').waitFor();
    await card.getByText(museNote, { exact: true }).click();
    const detail = page.getByRole('dialog');
    await detail.getByText('Timeline').click();
    await detail.getByText(handoff, { exact: true }).waitFor();
    assert.equal(await card.count(), 1);
    museClient = await connect(muse);
    view = await fetchBoard(museClient);
    assert.equal(Object.keys(view.future).length, Object.keys(seed.future).length + 3);
    assert.equal(view.future[item].updates.length, 2);
    assert.equal(view.workstreams['book-club'].milestones.length, 2);
    if (seed.streams['docs-catalog']?.question) {
      assert.equal(view.workstreams['docs-catalog'].decisions[0].answer.text, 'Keep this as a synthetic browser receipt.');
    }
    receipt('daily_restart', {
      workstreams: Object.keys(view.workstreams), future_seeded: Object.keys(seed.future).length,
      added: { title, owner: 'Muse', status: view.future[item].status, handoff_by: 'Brittany', update_by: 'Muse' },
      implementation_by: 'Otto', decision_preserved: Boolean(seed.streams['docs-catalog']?.question),
      duplicate_initialization_rejected: true,
    });
  } finally {
    await browser.close();
  }
}

async function planning([human, otto, muse, reviewer]) {
  const clients = await Promise.all([human, otto, muse, reviewer].map(connect));
  const [brittany, agent, future, independent] = clients;
  const initial = await fetchBoard(agent);
  const owner = initial.participants.find(person => person.role === 'human').did;
  const tools = (await agent.tools()).tools.map(tool => tool.name);
  assert.ok(tools.includes('list_boards') && tools.includes('read_milestone'));
  let view = initial;
  const project = 'book-club';
  const context = client => async id => (await client.call('read_milestone', {
    board: 'crate', workstream: project, milestone: id,
  })).structuredContent;
  const request = (change, request_id) => ({
    revision: view.revision, workstream: project, request_id, operation: { action: 'plan', change },
  });
  async function apply(client, change) {
    const result = await update(client, request(change));
    assert.ok(result.structuredContent, JSON.stringify(result));
    view = result.structuredContent;
    return view;
  }
  async function saveMilestone(id, outcome, acceptance) {
    await apply(agent, { kind: 'save_milestone', milestone: id, outcome, acceptance });
  }
  async function saveStep(id, step, change, context, verify, prerequisites = []) {
    await apply(agent, { kind: 'save_step', milestone: id, step, spec: { change, context, verify, prerequisites } });
  }
  await saveMilestone(milestone.local, 'Browser and MCP read the same disposable agenda.',
    'Compare the exact agenda item and group ID returned by both surfaces.');
  await saveMilestone(milestone.hosted, 'A hosted club can read its agenda.',
    'A real Group Host identity signs into the chosen HTTPS app and reads its private agenda.');
  await saveStep(milestone.local, 'same-agenda', 'Compare browser and MCP agenda readback.',
    'Use the local Book Club browser/MCP fixture and one fictional Group Host group.', 'Save the matching agenda response and actor IDs.');
  await saveStep(milestone.local, 'revocation-check', 'Revoke one disposable grant.',
    'Reuse the same test group and keep the second grant active.', 'Confirm only the revoked surface loses access.',
    [{ kind: 'step', milestone: milestone.local, step: 'same-agenda' }]);
  await apply(agent, { kind: 'ask', milestone: milestone.hosted, decision: 'choose-host', question: 'Which host should serve the club?', addressed_to: owner });
  await saveStep(milestone.hosted, 'deploy-candidate', 'Prepare the host-specific adapter configuration.',
    'Use the reference Group Host and chosen HTTPS resource. Require real-account consent before a hosted test.',
    'Read a private agenda using the authorized hosted account.',
    [{ kind: 'step', milestone: milestone.local, step: 'same-agenda' }, { kind: 'decision', milestone: milestone.hosted, decision: 'choose-host' }]);
  const hosted = await context(agent)(milestone.hosted);
  assert.equal(hosted.completed_steps, 0);
  assert.ok(hosted.dependency_milestones[milestone.local]);
  const local = await context(agent)(milestone.local);
  assert.equal(local.ready_steps.length, 1);
  assert.equal(local.ready_steps[0].step, 'same-agenda');
  receipt('read_milestone', {
    milestone: milestone.local, ready: local.ready_steps[0],
    hosted: { id: milestone.hosted, outcome: hosted.milestone.record.outcome,
      acceptance: hosted.milestone.record.acceptance, blocked: hosted.ready_steps.length === 0 },
  });

  const cycle = await update(agent, request({ kind: 'save_step', milestone: milestone.local, step: 'same-agenda',
    spec: { change: 'Bad cycle', context: 'Fixture', verify: 'Fixture', prerequisites: [{ kind: 'step', milestone: milestone.local, step: 'revocation-check' }] } }));
  assert.equal(cycle.isError, true);
  const claim = request({ kind: 'claim', milestone: milestone.local, step: 'same-agenda' }, 'same-agenda-claim');
  assert.equal((await update(future, claim)).isError, true);
  const agents = [agent, independent];
  const race = await Promise.all(agents.map(client => update(client, claim)));
  assert.equal(race.filter(result => !result.isError).length, 1);
  const won = race.findIndex(result => !result.isError);
  const winner = agents[won];
  const verifier = agents[1 - won];
  view = race[won].structuredContent;
  const retry = (await update(winner, claim)).structuredContent;
  assert.equal(retry.revision, view.revision);
  const collision = structuredClone(claim);
  collision.operation.change.step = 'revocation-check';
  assert.equal((await update(winner, collision)).isError, true);
  receipt('concurrent_claim', { winning_identity: won === 0 ? 'Otto' : 'Reviewer', rejected: 1, retry_revision: retry.revision });

  const evidence = ['https://example.com/synthetic-receipt'];
  await apply(winner, { kind: 'complete', milestone: milestone.local, step: 'same-agenda',
    note: 'Synthetic fixture returned matching agenda rows.', evidence });
  assert.deepEqual(view.ready_steps.map(step => step.step), ['revocation-check']);
  const pending = (await fetchBoard(brittany)).pending_plan_decisions;
  assert.equal(pending[0].decision, 'choose-host');
  receipt('complete', { unblocked: view.ready_steps[0], hosted_decision: pending[0], evidence });
  await apply(winner, { kind: 'claim', milestone: milestone.local, step: 'revocation-check' });
  await apply(winner, { kind: 'complete', milestone: milestone.local, step: 'revocation-check', note: 'Synthetic grant revocation left the sibling path working.', evidence });
  const beforeVerification = await context(winner)(milestone.local);
  assert.equal(beforeVerification.completed_steps, 2);
  assert.equal(beforeVerification.milestone.record.verified, null);
  const verify = { kind: 'verify', milestone: milestone.local, note: 'Independently checked the synthetic receipt against both expected results.', evidence };
  assert.equal((await update(winner, request(verify))).isError, true);
  await apply(verifier, verify);
  receipt('verify', { milestone: milestone.local, completed_steps: 2,
    verified_by: won === 0 ? 'Reviewer' : 'Otto', evidence });
  const verified = await context(verifier)(milestone.local);
  assert.notEqual(verified.milestone.record.verified.author, verified.milestone.record.steps['same-agenda'].result.author);
  await apply(brittany, { kind: 'answer', milestone: milestone.hosted, decision: 'choose-host', text: 'Use the synthetic test host for rehearsal only.' });
  assert.equal(view.pending_plan_decisions.length, 0);
  await Promise.all(clients.map(client => stop(client.proc)));
  const reopened = await connect(otto);
  const after = await context(reopened)(milestone.local);
  const afterHosted = await context(reopened)(milestone.hosted);
  assert.deepEqual(after.milestone.record, verified.milestone.record);
  assert.equal(afterHosted.ready_steps[0].step, 'deploy-candidate');
  assert.equal(afterHosted.completed_steps, 0);
  assert.equal(afterHosted.milestone.record.verified, null);
  assert.equal(afterHosted.milestone.record.decisions['choose-host'].answer.author, owner);
  receipt('restart', {
    verified_local: after.completed_steps, total_local: after.total_steps, hosted_verified: false,
    decision_answer: afterHosted.milestone.record.decisions['choose-host'].answer.note,
    next_ready_step: afterHosted.ready_steps[0].step,
  });
}

async function main() {
  try {
    const init = spawnSync(binary, ['project-board', 'init-daily', boardDirectory, seedFile], { encoding: 'utf8' });
    assert.equal(init.status, 0, init.stderr);
    const tokens = init.stdout.trim().split('\n').map(line => line.split(' token: ')[1]);
    await (mode === 'daily' ? daily(tokens) : planning(tokens));
  } finally {
    await Promise.all([...children].map(stop));
    fs.rmSync(folder, { recursive: true, force: true });
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
