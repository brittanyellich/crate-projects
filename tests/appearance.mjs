import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';

const page = readFileSync(new URL('../web/project-board.html', import.meta.url), 'utf8');
const head = page.slice(0, page.indexOf('</head>'));
const early = head.slice(head.indexOf('// appearance:start'), head.indexOf('// appearance:end'));

function resolve(stored, systemDark) {
  const root = {dataset: {}};
  const storage = {getItem: () => stored};
  new Function('document', 'localStorage', 'matchMedia', early)(
    {documentElement: root}, storage, () => ({matches: systemDark}));
  return root.dataset;
}

test('appearance is applied in <head>, before the body paints', () => {
  assert.ok(early.length > 0 && head.lastIndexOf('<style') < head.indexOf('// appearance:start'));
});

test('System follows prefers-color-scheme and is the default', () => {
  assert.deepEqual(resolve(null, true), {themeChoice: 'system', theme: 'dark'});
  assert.deepEqual(resolve(null, false), {themeChoice: 'system', theme: 'light'});
  assert.deepEqual(resolve('bogus', true), {themeChoice: 'system', theme: 'dark'});
});

test('Light and Dark override the system setting', () => {
  assert.equal(resolve('light', true).theme, 'light');
  assert.equal(resolve('dark', false).theme, 'dark');
});

test('the account menu offers System, Light and Dark', () => {
  const options = page.slice(page.indexOf('id="theme-options"'), page.indexOf('</div>', page.indexOf('id="theme-options"')));
  assert.match(options, /data-theme-choice="system"[^]*data-theme-choice="light"[^]*data-theme-choice="dark"/);
});
