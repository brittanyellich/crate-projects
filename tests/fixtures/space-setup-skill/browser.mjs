import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { once } from 'node:events';
import { createInterface } from 'node:readline';
import { join, resolve } from 'node:path';

const [catalog, bundle] = process.argv.slice(2).map(path => resolve(path));
const {chromium} = createRequire(join(catalog, 'catalog/preview-smoke.mjs'))('playwright');
const script = join(bundle, 'scripts/setup.py');
const python = spawn('python3', ['-I', '-B', '-c', `
import importlib.util, sys
spec = importlib.util.spec_from_file_location("setup", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
raise SystemExit(0 if mod.review({"Operation":"create","Space key":"weekly","Permission":"read_self + manage=create"}, True) else 1)
`, script], {stdio:['ignore','inherit','pipe']});
const exited = once(python, 'exit');
const lines = createInterface({input:python.stderr});
let browser;
try {
  const url = await Promise.race([
    once(lines, 'line').then(([line]) => new URL(line)),
    exited.then(() => { throw new Error('Review did not start.'); }),
  ]);
  assert.equal(url.hostname, '127.0.0.1');
  const data = await (await fetch(new URL('/target.json', url))).json();
  const forged = await fetch(new URL('/confirm', url), {
    method:'POST', headers:{Origin:'https://wrong.example','Content-Type':'application/json'},
    body:JSON.stringify({token:data.token}),
  });
  assert.equal(forged.status, 403);
  browser = await chromium.launch({channel:'chrome'});
  const page = await browser.newPage({viewport:{width:360,height:800}});
  await page.goto(url.href);
  await page.getByText('read_self + manage=create', {exact:true}).waitFor();
  await page.getByRole('button',{name:'Continue to OAuth'}).click();
  await page.getByText('Review confirmed. Return to the terminal for OAuth.').waitFor();
  assert.deepEqual(await exited, [0,null]);
  await assert.rejects(fetch(url));
  console.log('PASS Chrome reviewed exact permissions, rejected foreign origin, and closed loopback.');
} finally {
  if (python.exitCode === null) python.kill();
  await browser?.close();
}
