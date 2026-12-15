import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const workflow = readFileSync(new URL('../.github/workflows/deploy.yml', import.meta.url), 'utf8');

test('deploys only by manual dispatch from main into the production environment', () => {
  assert.match(workflow, /^on:\n  workflow_dispatch:\n\n/m);
  assert.doesNotMatch(workflow, /^\s+(push|pull_request|schedule):/m);
  assert.match(workflow, /if: github\.ref == 'refs\/heads\/main'/);
  assert.match(workflow, /environment: production\n/);
  assert.match(workflow, /permissions:\n  contents: read\n/);
});

test('smoke-tests the container before deploying and the public host after', () => {
  const container = workflow.indexOf('smoke-container.sh');
  const deploy = workflow.indexOf('wrangler@4.169.0 deploy --keep-vars');
  const publicSmoke = workflow.indexOf('sh deploy/projects/smoke.sh');
  assert.ok(container > 0 && deploy > container && publicSmoke > deploy);
});

test('names only the Cloudflare token and account, without secret values', () => {
  const secrets = [...workflow.matchAll(/secrets\.([A-Z_]+)/g)].map(match => match[1]);
  assert.deepEqual(secrets, ['CLOUDFLARE_API_TOKEN']);
  assert.deepEqual([...workflow.matchAll(/vars\.([A-Z_]+)/g)].map(match => match[1]), ['CLOUDFLARE_ACCOUNT_ID']);
});

test('retries the public smoke check for about five minutes after deploy', () => {
  const step = workflow.slice(workflow.indexOf('Verify public Projects routes'));
  const attempts = Number(step.match(/seq 1 (\d+)/)[1]);
  const delay = Number(step.match(/sleep (\d+)/)[1]);
  assert.ok(attempts * delay >= 280 && attempts * delay <= 330, `${attempts * delay}s`);
});
