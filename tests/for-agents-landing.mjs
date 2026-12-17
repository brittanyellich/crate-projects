import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const html = await readFile(new URL('../web/project-board.html', import.meta.url), 'utf8');
const rust = await readFile(new URL('../src/hosted_signin/for_agents.rs', import.meta.url), 'utf8');
const board = await readFile(new URL('../src/project_board.rs', import.meta.url), 'utf8');

test('the signed-out landing has one For agents slot, after Connect your agent', () => {
  const slot = '      <!-- for-agents -->\n';
  assert.equal(html.split(slot).length, 2);
  const oauth = html.slice(html.indexOf('<section id="oauth"'), html.indexOf('<form id="signin">'));
  assert(oauth.indexOf('id="connect-agent"') < oauth.indexOf(slot));
  assert(oauth.includes(slot));
  assert(board.includes('"      <!-- for-agents -->\\n"'));
});

test('the For agents block follows the strict CSP and stays responsive', () => {
  const start = rust.indexOf('<section id="for-agents"');
  const block = rust.slice(start, rust.indexOf('</section>', start));
  assert(block.includes('aria-labelledby="for-agents-title"'));
  assert(!/\sstyle=|\son[a-z]+=|<script/i.test(block));
  for (const label of ['MCP server', 'Sign-in', 'Scopes', 'Lifetimes', 'First call']) assert(rust.includes(`label: "${label}"`));
  assert(block.includes('<dl>'));
  assert(block.includes('href="{LLMS_PATH}"'));
  assert(block.includes('<h3>Rules and errors</h3>'));
  assert(block.includes('<ul class="for-agents-rules"'));
  assert.match(html, /\.for-agents dd \{[^}]*overflow-wrap: anywhere/);
  assert.match(html, /@media \(max-width: 640px\) \{ \.for-agents dl \{ grid-template-columns: minmax\(0, 1fr\)/);
});
