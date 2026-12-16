import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';

const page = readFileSync(new URL('../web/project-board.html', import.meta.url), 'utf8');

function extract(name) {
  const start = page.indexOf(`  function ${name}(`);
  assert.ok(start >= 0, `missing ${name}`);
  let depth = 0;
  for (let i = page.indexOf('{', start); i < page.length; i++) {
    if (page[i] === '{') depth++;
    if (page[i] === '}' && --depth === 0) return page.slice(start, i + 1);
  }
  throw new Error(`unbalanced ${name}`);
}

class Node {
  constructor(tag) { this.tag = tag; this.children = []; this.attributes = {}; this.hidden = false; this.className = ''; this._text = ''; this.dataset = {}; }
  append(...items) { for (const item of items) this.children.push(typeof item === 'string' ? Object.assign(new Node('#text'), {_text: item}) : item); }
  appendChild(item) { this.append(item); return item; }
  replaceChildren(...items) { this.children = []; this._text = ''; this.append(...items); }
  setAttribute(key, value) { this.attributes[key] = String(value); }
  toggleAttribute(key, on) { if (on) this.attributes[key] = ''; else delete this.attributes[key]; }
  set textContent(value) { this.children = []; this._text = String(value); }
  get textContent() { return this._text + this.children.map(child => child.textContent).join(''); }
  get visibleText() { return this.hidden ? '' : this._text + ' ' + this.children.map(child => child.visibleText ?? child._text).join(' '); }
}

function harness(profiles) {
  const document = {createElement: tag => new Node(tag), createElementNS: (_, tag) => new Node(tag)};
  const add = (parent, tag, text) => { const node = new Node(tag); if (text !== undefined) node.textContent = text; parent.append(node); return node; };
  const publicProfile = did => Promise.resolve(profiles[did] ?? null);
  class Image extends Node { constructor() { super('img'); } }
  const activityTime = {format: date => date.toISOString()};
  const names = ['identityText', 'labelFor', 'nameSpan', 'activityCredit', 'agentGlyph', 'principalText', 'ownerText', 'agentFor', 'cdnAvatar', 'principalLine', 'ownerBadge'];
  const source = "const isAgent = person => person?.role === 'agent' || person?.role === 'future_agent';\n" + names.map(extract).join('\n');
  return new Function('document', 'add', 'publicProfile', 'Image', 'activityTime', 'oauth',
    `${source}; return {identityText, labelFor, ownerBadge, activityCredit, ownerText};`)(document, add, publicProfile, Image, activityTime, true);
}

const did = 'did:plc:4hodhjl2kposuchzvpiviwps';
const snapshot = {participants: [
  {did, role: 'agent', label: did},
  {did: 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa', role: 'human', label: 'Brittany'},
]};

test('identity falls back from display name to @handle to Member, never a DID', () => {
  const {identityText} = harness({});
  assert.deepEqual(identityText(did, {displayName: 'Attie', handle: 'attie.bsky.social'}), {name: 'Attie', handle: '@attie.bsky.social'});
  assert.deepEqual(identityText(did, {handle: 'attie.bsky.social'}), {name: '@attie.bsky.social', handle: ''});
  assert.deepEqual(identityText(did, {handle: 'handle.invalid'}), {name: 'Member', handle: ''});
  assert.deepEqual(identityText(did, null), {name: 'Member', handle: ''});
  assert.deepEqual(identityText(undefined, {handle: did}), {name: 'Member', handle: ''});
});

test('no rendered card owner or credit text contains "did:"', async () => {
  for (const profiles of [{}, {[did]: {handle: 'handle.invalid'}}, {[did]: {displayName: 'Attie', handle: 'attie.bsky.social'}}]) {
    const {ownerBadge, activityCredit, labelFor} = harness(profiles);
    const card = new Node('article');
    for (const person of [...snapshot.participants.map(p => p.did), 'did:plc:unknownunknownunknownxx', undefined]) {
      ownerBadge(card, snapshot, person);
      activityCredit(add(card), snapshot, person, '2026-12-16T12:00:00Z');
      card.append(labelFor(snapshot, person));
    }
    await new Promise(resolve => setTimeout(resolve, 0));
    assert.doesNotMatch(card.visibleText, /did:/);
  }
  function add(parent) { const node = new Node('small'); parent.append(node); return node; }
});

test('owner badge stacks the display name over the @handle', async () => {
  const {ownerBadge} = harness({[did]: {displayName: 'Attie', handle: 'attie.bsky.social'}});
  const card = new Node('div');
  ownerBadge(card, snapshot, did);
  await new Promise(resolve => setTimeout(resolve, 0));
  const text = find(card, node => node.className === 'owner-text');
  assert.equal(text.children[0].children[0].tag, 'strong');
  assert.equal(text.children[0].children[0].textContent, 'Attie');
  assert.equal(text.children[1].textContent, '@attie.bsky.social');
});

function find(node, match) {
  if (match(node)) return node;
  for (const child of node.children) { const found = find(child, match); if (found) return found; }
}

const human = 'did:plc:aaaaaaaaaaaaaaaaaaaaaaaa';
const cases = {
  linked: {did: human, label: 'Brittany', member: true},
  unresolved: {did: 'did:plc:bbbbbbbbbbbbbbbbbbbbbbbb', label: null, member: true},
  former: {did: 'did:plc:cccccccccccccccccccccccc', label: null, member: false},
  unknown: {did: 'did:plc:dddddddddddddddddddddddd', label: null, member: false},
};

test('an agent shows who it acts for, with a clear fallback for every broken link and never a DID', async () => {
  const profiles = {[cases.unresolved.did]: null, [cases.former.did]: {displayName: 'Pieter'}};
  const expected = {
    linked: ['ok', 'Brittany'], unresolved: ['unresolved', 'A Space member'],
    former: ['former', 'Pieter'], unknown: ['unknown', 'Unknown person'], none: ['unlinked', 'Not linked to a person'],
  };
  for (const [key, [state, name]] of Object.entries(expected)) {
    const {ownerBadge, activityCredit, ownerText} = harness(profiles);
    const agent = {did, role: 'agent', label: 'Otto', ...(cases[key] && {principal: cases[key]})};
    const board = {participants: [agent, {did: human, role: 'human', label: 'Brittany'}]};
    const card = new Node('article');
    ownerBadge(card, board, did);
    activityCredit(add(card, 'small'), board, did, '2026-12-16T12:00:00Z');
    card.append(ownerText(board, did));
    await new Promise(resolve => setTimeout(resolve, 0));
    const line = find(card, node => node.className === 'principal-line');
    assert.equal(line.dataset.state, state, key);
    assert.match(line.visibleText, new RegExp(name), key);
    assert.doesNotMatch(card.visibleText, /did:/, key);
  }
  function add(parent, tag) { const node = new Node(tag); parent.append(node); return node; }
});

test('an owner who left the Space is a former member, not a DID', async () => {
  const {ownerBadge, ownerText} = harness({});
  const card = new Node('div');
  ownerBadge(card, snapshot, 'did:plc:zzzzzzzzzzzzzzzzzzzzzzzz');
  await new Promise(resolve => setTimeout(resolve, 0));
  assert.match(card.visibleText, /Former member/);
  assert.match(card.visibleText, /Not in this Space/);
  assert.equal(ownerText(snapshot, 'did:plc:zzzzzzzzzzzzzzzzzzzzzzzz'), 'Former member');
});
