import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';

const page = readFileSync(new URL('../web/project-board.html', import.meta.url), 'utf8');
const between = (start, end) => page.slice(page.indexOf(start), page.indexOf(end, page.indexOf(start)));

test('header has an Add menu with idea, workstream and craft', () => {
  const menu = between('<details id="add-menu"', '</details>');
  for (const id of ['add-idea', 'add-workstream', 'add-craft']) assert.match(menu, new RegExp(`id="${id}"`));
});

test('the ⋯ menu holds Crafts with a count, Refresh board and Board settings', () => {
  const menu = between('<details id="more-menu"', '</details>');
  assert.match(menu, /aria-label="More options"/);
  assert.match(menu, /id="open-crafts"[^]*id="crafts-count"/);
  assert.match(menu, /id="reload"[^]*Refresh board/);
  assert.match(menu, /id="open-settings"[^]*Board settings/);
});

test('crafts open in a slide-over sheet, not inline on the board', () => {
  const sheet = between('<dialog id="crafts-sheet"', '</dialog>');
  for (const id of ['new-craft', 'show-archived-crafts', 'crafts-list', 'close-crafts']) {
    assert.match(sheet, new RegExp(`id="${id}"`));
  }
  assert.match(sheet, /Show archived/);
  assert.doesNotMatch(between('<div id="board-view"', '<dialog id="crafts-sheet"'), /crafts-list/);
});

test('no external fonts or scripts', () => {
  assert.doesNotMatch(page, /fonts\.googleapis|<script[^>]+src=|<link[^>]+stylesheet/);
});

test('status pills cover every lane, plus All', () => {
  const tabs = between('<nav id="status-tabs"', '</nav>');
  for (const status of ['all', 'queue', 'future', 'streams', 'blocked', 'done']) {
    assert.match(tabs, new RegExp(`data-status="${status}"`));
    if (status !== 'all') assert.match(page, new RegExp(`class="cards" id="${status}"`));
  }
});

test('owner filter is an All cards menu and the layout toggles are labelled icons', () => {
  const owner = between('<details id="owner-menu"', '</details>');
  assert.match(owner, /All cards[^]*data-filter="mine"[^]*Assigned to me[^]*data-filter="unassigned"/);
  const layouts = between('<nav id="layouts"', '</nav>');
  assert.match(layouts, /aria-label="Board view"[^]*aria-label="List view"/);
});

test('Respond gets its own full-width row below the owner', () => {
  assert.match(page, /:is\(\.metadata, \.card-footer\):has\(\.card-reply\) \{ flex-wrap: wrap; \}/);
  assert.match(page, /\.cards article \.card-reply \{ flex: 1 0 100%; width: 100%;/);
});

const mainScript = (() => {
  const start = page.indexOf('<script>', page.indexOf('id="guide-templates"'));
  return page.slice(start + '<script>'.length, page.indexOf('</script>', start));
})();
const topLevelFunction = name => {
  const start = mainScript.search(new RegExp(`^  (?:async )?function ${name}\\(`, 'm'));
  assert.notEqual(start, -1, `missing ${name}`);
  return mainScript.slice(start, mainScript.indexOf('\n  }\n', start) + 4);
};

test('the board script declares each top-level function only once', () => {
  const names = [...mainScript.matchAll(/^  (?:async )?function ([\w$]+)/gm)].map(match => match[1]);
  const duplicates = names.filter((name, index) => names.indexOf(name) !== index);
  assert.deepEqual(duplicates, []);
});

test('a failed /boards load shows its error message in the status element', async () => {
  const {runInNewContext} = await import('node:vm');
  const status = {textContent: '', dataset: {}};
  const context = {status, setTimeout, clearTimeout};
  runInNewContext(`let statusTimer;\n${topLevelFunction('showStatus')}\n${topLevelFunction('showFilterStatus')}`, context);
  const response = {status: 500, body: {error: 'The board store is unavailable.'}};
  context.showStatus(new Error(response.body.error).message);
  assert.equal(status.textContent, 'The board store is unavailable.');
});

test('the status filter still updates lanes and pills', async () => {
  const {runInNewContext} = await import('node:vm');
  const classes = () => { const set = new Set(); return {set, toggle: (name, on) => on ? set.add(name) : set.delete(name)}; };
  const lane = id => ({classList: classes(), querySelector: () => ({id})});
  const lanes = [lane('queue'), lane('done')];
  const pills = ['all', 'queue', 'done'].map(status => ({dataset: {status}, attrs: {}, setAttribute(key, value) { this.attrs[key] = value; }}));
  const lanesElement = {classList: classes()};
  const context = {
    statusFilter: 'done',
    document: {querySelectorAll: () => lanes},
    element: id => id === 'lanes' ? lanesElement : {querySelectorAll: () => pills},
  };
  runInNewContext(`${topLevelFunction('showFilterStatus')}\nshowFilterStatus();`, context);
  assert.ok(lanes[0].classList.set.has('filtered-out'));
  assert.ok(!lanes[1].classList.set.has('filtered-out'));
  assert.ok(lanesElement.classList.set.has('single'));
  assert.deepEqual(pills.map(pill => pill.attrs['aria-pressed']), ['false', 'false', 'true']);
  assert.match(mainScript, /statusFilter = button\.dataset\.status;\n\s+showFilterStatus\(\);/);
});

test('a skipped agent-access step shows one notice and strips only its parameter', async () => {
  const {runInNewContext} = await import('node:vm');
  const status = {textContent: '', dataset: {}};
  const replaced = [];
  const context = {
    status, setTimeout: () => 0, clearTimeout, URL,
    location: {href: 'https://project.crate.social/?space=workspace-abc&agent_access=skipped&view=list#card-7'},
    history: {state: null, replaceState: (_, __, url) => replaced.push(url)},
  };
  runInNewContext(`let statusTimer;\n${topLevelFunction('showStatus')}\n${topLevelFunction('takeAgentAccessNotice')}`, context);
  context.takeAgentAccessNotice();
  assert.equal(status.textContent, 'Your board is ready. Optional agent access wasn’t turned on; you can enable it later.');
  assert.deepEqual(replaced, ['/?space=workspace-abc&view=list#card-7']);
  context.location.href = 'https://project.crate.social/?space=workspace-abc';
  status.textContent = '';
  context.takeAgentAccessNotice();
  assert.equal(status.textContent, '');
  assert.equal(replaced.length, 1);
  assert.match(mainScript, /if \(loaded\) takeAgentAccessNotice\(\);/);
});

test('phones show one full-width, snapping lane at a time with a sticky header', () => {
  const mobile = between('@media (max-width: 860px) {\n    main:has', '</style>');
  assert.match(mobile, /grid-auto-columns: 100%;[^}]*scroll-snap-type: x mandatory/);
  assert.match(mobile, /> header \{ position: sticky; top: 0;/);
  assert.match(mobile, /\.board-surface \.lane \{ min-height: 0; \}/);
});

test('phone header lets the ignored-events notice shrink instead of pushing controls off-screen', () => {
  const mobile = between('@media (max-width: 860px) {\n    main:has', '</style>');
  assert.match(mobile, /#board-actions \{ flex: 0 1 auto; min-width: 0;/);
  assert.match(mobile, /#board-actions > :not\(#ignored-events\) \{ flex: none; \}/);
  assert.match(mobile, /#ignored-events \{ min-width: 26px; max-width: [^;]+; overflow: hidden; \}/);
  assert.match(mobile, /#ignored-events > span \{[^}]*text-overflow: ellipsis;/);
});

test('phone status strip fades its right edge only while more chips remain', () => {
  const mobile = between('@media (max-width: 860px) {\n    main:has', '</style>');
  assert.match(mobile, /#status-tabs\.more \{[^}]*mask-image: linear-gradient\(to left, transparent/);
  assert.doesNotMatch(page.slice(0, page.indexOf('@media (max-width: 860px) {\n    main:has')), /#status-tabs\.more/);
  const script = between('function showStripFade()', 'button.onclick');
  assert.match(script, /classList\.toggle\('more', strip\.scrollLeft \+ strip\.clientWidth < strip\.scrollWidth - 1\)/);
  assert.match(script, /addEventListener\('scroll', showStripFade/);
  assert.match(script, /new ResizeObserver\(showStripFade\)/);
  assert.doesNotMatch(page, /\son(scroll|resize)=/);
});

test('landing example pairs each agent with its owner, accessibly', () => {
  const demo = between('<figure class="demo"', '</figure>');
  assert.doesNotMatch(demo, /class="demo-frame" aria-hidden/);
  for (const [agent, owner] of [['Claude', 'Alex'], ['Release bot', 'Jo']]) {
    const label = `${agent}, agent for ${owner}`;
    const pairs = demo.match(new RegExp(`<span class="demo-pair" role="img" aria-label="${label}" title="${label}"><i[^>]* aria-hidden="true">.</i><span class="principal-mark" aria-hidden="true">.</span></span>`, 'g'));
    assert.ok(pairs && pairs.length >= 2, label);
    assert.match(demo, new RegExp(`<span aria-hidden="true">${agent} <u>agent</u> · for ${owner}</span>`));
  }
  assert.match(between('<span class="demo-members"', '</div>'), /role="group" aria-label="Board members"/);
});

test('landing hero links ident.link for agent identity', () => {
  const hero = between('<div class="welcome-hero">', '<section class="welcome-card welcome-signin"');
  assert.match(hero, /Agents sign in with their own atproto identity, verified with <a href="https:\/\/ident\.link">ident\.link<\/a>\./);
  assert.doesNotMatch(between('<section id="oauth"', '</section>\n  <form id="signin">'), /\son[a-z]+=/);
});
