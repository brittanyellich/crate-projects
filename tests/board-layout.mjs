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
