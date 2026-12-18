import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

const source = await readFile(new URL('../deploy/projects/projects-worker.js', import.meta.url), 'utf8');
const runtime = `
  class DurableObject { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }
  class WorkerEntrypoint { constructor(env) { this.env = env; } }
`;
const moduleSource = source.replace('import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";', runtime);
const { ProjectsContainer, ProjectsPolicyStore, default: worker } =
  await import('data:text/javascript;base64,' + Buffer.from(moduleSource).toString('base64'));
const name = 'project.crate.social';
const grantUrl = 'http://projects-policy-store.internal/grant';

function context(records = new Map()) {
  return {
    storage: {
      get: key => records.get(key),
      put: (key, value) => records.set(key, value),
      delete: key => records.delete(key),
      list: ({ prefix, end, limit }) => new Map([...records].filter(([key]) =>
        key.startsWith(prefix) && (end === undefined || key < end)).sort(([a], [b]) => a < b ? -1 : 1).slice(0, limit)),
      async transaction(run) { return await run(this); },
    },
  };
}

test('policy ciphertext survives object recreation and stays off public routes', async () => {
  const ctx = context();
  let object = new ProjectsContainer(ctx, {});
  const env = { PROJECTS: { getByName: key => {
    assert.equal(key, name);
    return object;
  } } };
  const internal = new ProjectsPolicyStore(env);
  const send = (method, body, type = 'application/octet-stream', version) => internal.fetch(
    new Request(grantUrl, { method, body, headers: {
      'content-type': type,
      ...(version ? { 'if-match': version } : {}),
    } }),
  );

  const empty = await send('GET');
  assert.equal(empty.status, 404);
  const initialVersion = empty.headers.get('etag');
  const ciphertext = Uint8Array.of(1, 2, 3);
  assert.equal((await send('PUT', ciphertext)).status, 428);
  assert.equal((await send('PUT', ciphertext, 'application/octet-stream', initialVersion)).status, 204);
  const version = (await send('GET')).headers.get('etag');
  assert.equal((await send('PUT', ciphertext, 'application/json', version)).status, 415);
  assert.equal((await send('PUT', new Uint8Array(65537), 'application/octet-stream', version)).status, 413);
  assert.equal((await send('PUT', new Uint8Array(), 'application/octet-stream', version)).status, 400);

  object = new ProjectsContainer(ctx, {});
  const restored = await send('GET');
  assert.equal(restored.headers.get('cache-control'), 'no-store');
  assert.deepEqual(new Uint8Array(await restored.arrayBuffer()), ciphertext);
  assert.equal((await worker.fetch(new Request(`https://${name}/grant`), env)).status, 404);

  // Begin an old write before deletion, delaying its body until after removal.
  let sendOldBody;
  const delayed = internal.fetch(new Request(grantUrl, {
    method: 'PUT',
    headers: { 'content-type': 'application/octet-stream', 'if-match': version },
    body: new ReadableStream({
      start(controller) {
        sendOldBody = () => {
          controller.enqueue(ciphertext);
          controller.close();
        };
      },
    }),
    duplex: 'half',
  }));
  assert.equal((await send('DELETE', undefined, 'application/octet-stream', version)).status, 204);
  object = new ProjectsContainer(ctx, {});
  sendOldBody();
  assert.equal((await delayed).status, 412);
  const removed = await send('GET');
  assert.equal(removed.status, 404);
  assert.notEqual(removed.headers.get('etag'), version);
  assert.notEqual(removed.headers.get('etag'), initialVersion);
});

test('container always installs internal storage (the jti store needs no key)', async () => {
  const settings = Array.from({ length: 8 }, (_, flags) => [
    Boolean(flags & 1), Boolean(flags & 2), Boolean(flags & 4),
  ]);
  for (const [policy, browser, connector] of settings) {
    const ctx = context();
    const env = Object.fromEntries([
      'PROJECTS_SIGNING_JWK', 'PROJECTS_AUTHORITY_DID', 'PROJECTS_ROSTER',
      'PROJECTS_PDS', 'PROJECTS_SPACE_KEY', 'PROJECTS_BIND',
    ].map(key => [key, 'synthetic-fixture']));
    if (policy) env.PROJECTS_POLICY_KEY_B64 = 'synthetic-policy-key';
    if (browser) env.PROJECTS_BROWSER_KEY_B64 = 'synthetic-browser-key';
    if (connector) env.PROJECTS_MCP_KEY_B64 = 'synthetic-connector-key';
    if (policy || browser || connector) env.PROJECTS_ORIGIN = 'https://projects-rehearsal.example';

    const calls = [];
    const binding = {};
    ctx.exports = { ProjectsPolicyStore: binding };
    ctx.container = {
      running: false,
      images: { base: 'fixture-image' },
      interceptOutboundHttp: async (host, handler) => {
        assert.equal(host, 'projects-policy-store.internal');
        assert.equal(handler, binding);
        calls.push('intercept');
      },
      start: options => {
        calls.push('start');
        assert.equal(options.env.PROJECTS_POLICY_WORKER, policy ? '1' : undefined);
        assert.equal(options.env.PROJECTS_POLICY_KEY_B64, env.PROJECTS_POLICY_KEY_B64);
        assert.equal(options.env.PROJECTS_MCP_KEY_B64, env.PROJECTS_MCP_KEY_B64);
        assert.equal(options.env.PROJECTS_BROWSER_WORKER, browser ? '1' : undefined);
        assert.equal(options.env.PROJECTS_BROWSER_KEY_B64, env.PROJECTS_BROWSER_KEY_B64);
        assert.equal(options.env.PROJECTS_RESOURCE, (policy || browser || connector) ? 'https://projects-rehearsal.example/mcp' : undefined);
      },
      setInactivityTimeout: async () => {},
      getTcpPort: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    };

    await new ProjectsContainer(ctx, env).ready();
    assert.deepEqual(calls, ['intercept', 'start']);
  }
});

test('a restarted object reinstalls interception on a running container without restarting it', async () => {
  for (const keyed of [true, false]) {
    const calls = [];
    const binding = {};
    const ctx = {
      storage: {
        get: async () => 'same-image',
        put: async () => calls.push('put'),
        delete: async () => calls.push('storage-delete'),
        deleteAll: async () => calls.push('storage-delete'),
      },
      exports: { ProjectsPolicyStore: binding },
      container: {
        running: true,
        images: { base: 'same-image' },
        monitor: () => { calls.push('monitor'); return new Promise(() => {}); },
        destroy: async () => calls.push('destroy'),
        interceptOutboundHttp: async (host, handler) => {
          assert.equal(host, 'projects-policy-store.internal');
          assert.equal(handler, binding);
          calls.push('intercept');
        },
        start: () => calls.push('start'),
        setInactivityTimeout: async () => {},
        getTcpPort: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
      },
      blockConcurrencyWhile: async callback => callback(),
    };
    const env = {
      PROJECTS_SIGNING_JWK: 'jwk', PROJECTS_AUTHORITY_DID: 'did:plc:a',
      PROJECTS_PDS: 'https://pds.example', PROJECTS_SPACE_KEY: 'projects', PROJECTS_BIND: '0.0.0.0:8084',
    };
    if (keyed) env.PROJECTS_POLICY_KEY_B64 = 'synthetic-policy-key';
    await new ProjectsContainer(ctx, env).ready();
    const restarted = new ProjectsContainer(ctx, env);
    await Promise.all([restarted.ready(), restarted.ready(), restarted.ready()]);
    await restarted.ready();
    // Installed with or without a key: the jti store always needs it.
    assert.deepEqual(calls, ['intercept', 'intercept']);
  }
});

test('a container that stops and starts again on the same object is registered again', async () => {
  const calls = [];
  let running = false;
  const ctx = {
    storage: { get: async () => 'same-image', put: async () => {}, delete: async () => calls.push('storage-delete'), deleteAll: async () => calls.push('storage-delete') },
    exports: { ProjectsPolicyStore: {} },
    container: {
      get running() { return running; },
      images: { base: 'same-image' },
      interceptOutboundHttp: async () => calls.push('intercept'),
      start: () => { calls.push('start'); running = true; },
      destroy: async () => calls.push('destroy'),
      setInactivityTimeout: async () => {},
      getTcpPort: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
    blockConcurrencyWhile: async callback => callback(),
  };
  const env = {
    PROJECTS_SIGNING_JWK: 'jwk', PROJECTS_AUTHORITY_DID: 'did:plc:a',
    PROJECTS_PDS: 'https://pds.example', PROJECTS_SPACE_KEY: 'projects', PROJECTS_BIND: '0.0.0.0:8084',
    PROJECTS_POLICY_KEY_B64: 'synthetic-policy-key',
  };
  const object = new ProjectsContainer(ctx, env);
  await object.ready();
  await object.ready();
  running = false;
  await object.ready();
  assert.deepEqual(calls, ['intercept', 'start', 'intercept', 'start']);
});

test('a failed interception install is retried by the next ready()', async () => {
  let failures = 1;
  const calls = [];
  const ctx = {
    storage: { get: async () => 'same-image', put: async () => {}, delete: async () => calls.push('storage-delete'), deleteAll: async () => calls.push('storage-delete') },
    exports: { ProjectsPolicyStore: {} },
    container: {
      running: true,
      images: { base: 'same-image' },
      interceptOutboundHttp: async () => {
        calls.push('intercept');
        if (failures-- > 0) throw new Error('transient');
      },
      start: () => calls.push('start'),
      destroy: async () => calls.push('destroy'),
      setInactivityTimeout: async () => {},
      getTcpPort: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
    blockConcurrencyWhile: async callback => callback(),
  };
  const env = {
    PROJECTS_SIGNING_JWK: 'jwk', PROJECTS_AUTHORITY_DID: 'did:plc:a',
    PROJECTS_PDS: 'https://pds.example', PROJECTS_SPACE_KEY: 'projects', PROJECTS_BIND: '0.0.0.0:8084',
    PROJECTS_MCP_KEY_B64: 'synthetic-connector-key',
  };
  const object = new ProjectsContainer(ctx, env);
  await assert.rejects(object.ready(), /transient/);
  await object.ready();
  await object.ready();
  assert.deepEqual(calls, ['intercept', 'intercept']);
});

test('a new image stops the old process before starting, instead of draining', async () => {
  const calls = [];
  let running = true;
  const ctx = {
    storage: { get: async () => 'old-image', put: async (key, value) => calls.push(['put', key, value]) },
    container: {
      get running() { return running; },
      images: { base: 'new-image' },
      monitor: () => new Promise(resolve => { ctx.exit = resolve; }),
      destroy: async () => { calls.push('destroy'); running = false; ctx.exit(); },
      interceptOutboundHttp: async () => {},
      start: () => { assert.equal(running, false, 'old process must exit first'); calls.push('start'); running = true; },
      setInactivityTimeout: async () => {},
      getTcpPort: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
    },
    blockConcurrencyWhile: async callback => callback(),
    exports: {},
  };
  const env = {
    PROJECTS_SIGNING_JWK: 'jwk', PROJECTS_AUTHORITY_DID: 'did:plc:a', PROJECTS_ROSTER: 'r',
    PROJECTS_PDS: 'https://pds.example', PROJECTS_SPACE_KEY: 'projects', PROJECTS_BIND: '0.0.0.0:8084',
  };
  await new ProjectsContainer(ctx, env).ready();
  assert.deepEqual(calls, ['destroy', 'start', ['put', 'active-image', 'new-image']]);
});

test('a rehearsal origin accepts its own routes and rejects the production host', async () => {
  const rehearsalOrigin = 'https://projects-rehearsal.example';
  const env = {
    PROJECTS_ORIGIN: rehearsalOrigin,
    PROJECTS: { getByName: () => ({
      fetch: async () => new Response(null, { status: 204 }),
    }) },
  };
  assert.equal((await worker.fetch(new Request(`${rehearsalOrigin}/healthz`), env)).status, 204);
  assert.equal((await worker.fetch(new Request(`https://${name}/healthz`), env)).status, 404);
});

test('the Worker forwards the browser OAuth client metadata route', async () => {
  const path = '/oauth/atproto/projects-browser-metadata.json';
  const requests = [];
  const env = {
    PROJECTS: { getByName: () => ({
      fetch: async request => {
        requests.push(new URL(request.url).pathname);
        return Response.json({ grant_types: ['authorization_code', 'refresh_token'] });
      },
    }) },
  };
  const response = await worker.fetch(new Request(`https://${name}${path}`), env);
  assert.equal(response.status, 200);
  assert.deepEqual(requests, [path]);
});

test('the Worker forwards dynamic client registration to the container', async () => {
  const requests = [];
  const env = {
    PROJECTS: { getByName: () => ({
      fetch: async request => {
        requests.push([request.method, new URL(request.url).pathname]);
        return Response.json({ client_id: 'dcr1.x' }, { status: 201 });
      },
    }) },
  };
  const response = await worker.fetch(new Request(`https://${name}/oauth/register`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}',
  }), env);
  assert.equal(response.status, 201);
  assert.deepEqual(requests, [['POST', '/oauth/register']]);
  assert.equal((await worker.fetch(new Request(`https://${name}/oauth/register/x`, { method: 'POST' }), env)).status, 404);
});

test('the Worker forwards member management routes', async () => {
  const requests = [];
  const env = {
    PROJECTS: { getByName: () => ({
      fetch: async request => {
        requests.push(new URL(request.url).pathname);
        return Response.json({ members: [] });
      },
    }) },
  };
  for (const path of ['/members', '/members/remove', '/members/import-roster']) {
    const response = await worker.fetch(new Request(`https://${name}${path}`), env);
    assert.equal(response.status, 200);
  }
  const outside = await worker.fetch(new Request(`https://${name}/members/other`), env);
  assert.equal(outside.status, 404);
  assert.deepEqual(requests, ['/members', '/members/remove', '/members/import-roster']);
});

test('workspace policy grants survive reconstruction and removal is scoped', async () => {
  const ctx = context();
  let object = new ProjectsContainer(ctx, {});
  const env = { PROJECTS: { getByName: () => object } };
  let internal = new ProjectsPolicyStore(env);
  const first = grantUrl + '/policy-' + 'a'.repeat(43);
  const second = grantUrl + '/policy-' + 'b'.repeat(43);
  const request = (url, method, version, body) => internal.fetch(new Request(url, {
    method,
    body,
    headers: {
      'content-type': 'application/octet-stream',
      ...(version ? { 'if-match': version } : {}),
    },
  }));

  for (const [url, body] of [[first, 'first grant'], [second, 'second grant']]) {
    const empty = await request(url, 'GET');
    assert.equal(empty.status, 404);
    assert.equal((await request(url, 'PUT', empty.headers.get('etag'), body)).status, 204);
  }

  object = new ProjectsContainer(ctx, {});
  internal = new ProjectsPolicyStore(env);
  const restoredFirst = await request(first, 'GET');
  const restoredSecond = await request(second, 'GET');
  const firstVersion = restoredFirst.headers.get('etag');
  const secondVersion = restoredSecond.headers.get('etag');
  assert.equal(await restoredFirst.text(), 'first grant');
  assert.equal(await restoredSecond.text(), 'second grant');
  assert.notEqual(firstVersion, secondVersion);
  assert.equal((await request(first, 'DELETE', secondVersion)).status, 412);
  assert.equal((await request(first, 'DELETE', firstVersion)).status, 204);
  assert.equal((await request(first, 'GET')).status, 404);
  const neighbor = await request(second, 'GET');
  assert.equal(neighbor.headers.get('etag'), secondVersion);
  assert.equal(await neighbor.text(), 'second grant');
  assert.equal((await request(grantUrl, 'GET')).status, 404);
});

test('browser sign-out preserves policy, connector, and neighboring browser sessions', async () => {
  const ctx = context();
  let object = new ProjectsContainer(ctx, {});
  const env = { PROJECTS: { getByName: () => object } };
  const internal = new ProjectsPolicyStore(env);
  const session = suffix => new URL('/browser-session/' + suffix.repeat(43), grantUrl);
  const connector = new URL('/connector-session/' + 'a'.repeat(43), grantUrl);
  const request = (url, method, version, body) => internal.fetch(new Request(url, {
    method,
    body,
    headers: {
      'content-type': 'application/octet-stream',
      ...(version ? { 'if-match': version } : {}),
    },
  }));
  const disabled = await request(session('a'), 'GET');
  assert.equal(disabled.status, 404);
  assert.equal(disabled.headers.has('etag'), false);
  env.PROJECTS_BROWSER_KEY_B64 = 'synthetic-browser-key';
  env.PROJECTS_MCP_KEY_B64 = 'synthetic-connector-key';
  for (const [url, ciphertext] of [
    [grantUrl, 'policy ciphertext'],
    [connector, 'connector ciphertext'],
    [session('a'), 'first browser ciphertext'],
    [session('b'), 'second browser ciphertext'],
  ]) {
    const empty = await request(url, 'GET');
    assert.equal(empty.status, 404);
    assert.equal((await request(url, 'PUT', empty.headers.get('etag'), ciphertext)).status, 204);
  }

  object = new ProjectsContainer(ctx, {});
  const restored = await request(session('a'), 'GET');
  const version = restored.headers.get('etag');
  assert.equal(await restored.text(), 'first browser ciphertext');
  assert.equal((await request(session('a'), 'DELETE', version)).status, 204);
  assert.equal((await request(session('a'), 'PUT', version, 'stale ciphertext')).status, 412);
  assert.equal((await request(session('a'), 'GET')).status, 404);
  assert.equal(await (await request(session('b'), 'GET')).text(), 'second browser ciphertext');
  assert.equal(await (await request(grantUrl, 'GET')).text(), 'policy ciphertext');
  assert.equal(await (await request(connector, 'GET')).text(), 'connector ciphertext');
  assert.equal((await worker.fetch(new Request(`https://${name}${session('a').pathname}`), env)).status, 404);
});

test('the forwarded CF-Connecting-IP is the edge value, whatever other address headers say', async () => {
  const seen = [];
  const env = { PROJECTS: { getByName: () => ({
    fetch: async request => {
      seen.push(request.headers.get('cf-connecting-ip'));
      return Response.json({}, { status: 201 });
    },
  }) } };
  const register = headers => worker.fetch(new Request(`https://${name}/oauth/register`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: '{}',
  }), env);
  await register({ 'CF-Connecting-IP': '203.0.113.9' });
  await register({ 'CF-Connecting-IP': '203.0.113.9', 'X-Forwarded-For': '198.51.100.1',
    'True-Client-IP': '198.51.100.2', 'X-Real-IP': '198.51.100.3', 'x-collective-client-ip': '198.51.100.4' });
  await register({ 'X-Forwarded-For': '198.51.100.1', 'True-Client-IP': '198.51.100.2' });
  await register({ 'CF-Connecting-IP': 'x'.repeat(65) });
  assert.deepEqual(seen, ['203.0.113.9', '203.0.113.9', null, null]);
});

test('DCR client markers are internal, keyed and need the connector key', async () => {
  const ctx = context();
  const object = new ProjectsContainer(ctx, {});
  const env = { PROJECTS: { getByName: () => object } };
  const marker = new URL('/dcr-client/' + 'a'.repeat(43), grantUrl);
  const internal = new ProjectsPolicyStore(env);
  const request = (method, version, body) => internal.fetch(new Request(marker, {
    method, body, headers: { 'content-type': 'application/octet-stream', ...(version ? { 'if-match': version } : {}) },
  }));
  assert.equal((await request('GET')).status, 404);
  env.PROJECTS_MCP_KEY_B64 = 'synthetic-connector-key';
  const empty = await request('GET');
  assert.equal((await request('PUT', empty.headers.get('etag'), 'sealed marker')).status, 204);
  assert.equal(await (await request('GET')).text(), 'sealed marker');
  assert(ctx.storage.get('projects-dcr-client-v1:' + 'a'.repeat(43)));
  assert.equal((await worker.fetch(new Request(`https://${name}${marker.pathname}`), env)).status, 404);
});

test('connector grants rotate and revoke independently across Worker reconstruction', async () => {
  const ctx = context();
  let object = new ProjectsContainer(ctx, {});
  const env = { PROJECTS: { getByName: () => object } };
  const first = new URL('/connector-session/' + 'a'.repeat(43), grantUrl);
  const second = new URL('/connector-session/' + 'b'.repeat(43), grantUrl);
  const browser = new URL('/browser-session/' + 'a'.repeat(43), grantUrl);
  let internal = new ProjectsPolicyStore(env);
  const request = (url, method, version, body) => internal.fetch(new Request(url, {
    method,
    body,
    headers: {
      'content-type': 'application/octet-stream',
      ...(version ? { 'if-match': version } : {}),
    },
  }));
  const disabled = await request(first, 'GET');
  assert.equal(disabled.status, 404);
  assert.equal(disabled.headers.has('etag'), false);
  env.PROJECTS_MCP_KEY_B64 = 'synthetic-connector-key';
  env.PROJECTS_BROWSER_KEY_B64 = 'synthetic-browser-key';
  for (const [url, ciphertext] of [
    [first, 'first encrypted grant'],
    [second, 'other encrypted grant'],
    [browser, 'browser ciphertext'],
  ]) {
    const empty = await request(url, 'GET');
    assert.equal(empty.status, 404);
    assert.equal((await request(url, 'PUT', empty.headers.get('etag'), ciphertext)).status, 204);
  }

  object = new ProjectsContainer(ctx, {});
  internal = new ProjectsPolicyStore(env);
  const original = await request(first, 'GET');
  assert.equal(await original.text(), 'first encrypted grant');
  const version = original.headers.get('etag');
  assert.equal((await request(first, 'PUT', version, 'rotated encrypted grant')).status, 204);
  assert.equal((await request(first, 'PUT', version, 'stale encrypted grant')).status, 412);
  const rotated = await request(first, 'GET');
  assert.equal(await rotated.text(), 'rotated encrypted grant');
  assert.equal((await request(first, 'DELETE', rotated.headers.get('etag'))).status, 204);
  assert.equal((await request(first, 'PUT', rotated.headers.get('etag'), 'late refresh')).status, 412);
  assert.equal((await request(first, 'GET')).status, 404);
  assert.equal(await (await request(second, 'GET')).text(), 'other encrypted grant');
  assert.equal(await (await request(browser, 'GET')).text(), 'browser ciphertext');
  assert.equal((await worker.fetch(new Request(`https://${name}${first.pathname}`), env)).status, 404);
});

test('Space index entries are versioned internally and never served publicly', async () => {
  const ctx = context();
  const object = new ProjectsContainer(ctx, {});
  const env = { PROJECTS: { getByName: () => object } };
  const internal = new ProjectsPolicyStore(env);
  const entry = suffix => new URL('/space-index/' + suffix.repeat(43), grantUrl);
  const request = (url, method, version, body) => internal.fetch(new Request(url, {
    method,
    body,
    headers: {
      'content-type': 'application/octet-stream',
      ...(version ? { 'if-match': version } : {}),
    },
  }));
  const empty = await request(entry('a'), 'GET');
  assert.equal(empty.status, 404);
  const version = empty.headers.get('etag');
  assert.equal((await request(entry('a'), 'PUT', version, 'member ciphertext')).status, 204);
  assert.equal((await request(entry('a'), 'PUT', version, 'stale ciphertext')).status, 412);
  assert.equal(await (await request(entry('a'), 'GET')).text(), 'member ciphertext');
  assert.equal((await request(entry('b'), 'GET')).status, 404);
  assert.equal((await request(grantUrl, 'GET')).status, 404);
  assert.equal((await request(new URL('/space-index/short', grantUrl), 'GET')).status, 404);
  assert.equal((await worker.fetch(new Request(`https://${name}${entry('a').pathname}`), env)).status, 404);
});

test('the container starts without PROJECTS_ROSTER and passes it only when set', async () => {
  for (const roster of [undefined, '{}']) {
    const started = [];
    const ctx = {
      exports: {},
      storage: { get: async () => undefined, put: async () => {} },
      container: {
        running: false,
        images: { base: 'fixture-image' },
        interceptOutboundHttp: async () => {},
        start: options => { started.push(options.env); ctx.container.running = true; },
        monitor: () => new Promise(() => {}),
        setInactivityTimeout: async () => {},
        getTcpPort: () => ({ fetch: async () => new Response(null, { status: 204 }) }),
      },
      blockConcurrencyWhile: async callback => callback(),
    exports: {},
    };
    const env = {
      PROJECTS_SIGNING_JWK: 'jwk', PROJECTS_AUTHORITY_DID: 'did:plc:a',
      PROJECTS_PDS: 'https://pds.example', PROJECTS_SPACE_KEY: 'projects', PROJECTS_BIND: '0.0.0.0:8084',
    };
    if (roster !== undefined) env.PROJECTS_ROSTER = roster;
    await new ProjectsContainer(ctx, env).ready();
    assert.equal(started.length, 1);
    assert.equal(Object.hasOwn(started[0], 'PROJECTS_ROSTER'), roster !== undefined);
    if (roster !== undefined) assert.equal(started[0].PROJECTS_ROSTER, roster);
  }
});

// x-crate-diag: logged only when allowlisted, always stripped.
const diagBody = '{"error":"The board store is unavailable."}';
const headers = () => ({
  'content-type': 'application/json',
  'cache-control': 'no-store',
  'x-other': 'kept',
});

async function proxy(diag, path = '/boards', method = 'GET') {
  const env = { PROJECTS: { getByName: () => ({
    fetch: async () => new Response(diagBody, {
      status: 500,
      headers: diag === undefined ? headers() : { ...headers(), 'x-crate-diag': diag },
    }),
  }) } };
  const logs = [];
  const original = console.log;
  console.log = (...args) => logs.push(args.join(' '));
  try {
    const response = await worker.fetch(new Request(`https://project.crate.social${path}`, { method }), env);
    return { response, logs };
  } finally {
    console.log = original;
  }
}

async function assertSecuredResponse(response) {
  assert.equal(response.status, 500);
  assert.equal(await response.text(), diagBody);
  assert.equal(response.headers.get('x-crate-diag'), null);
  assert.deepEqual([...response.headers].sort(), Object.entries({
    ...headers(),
    'strict-transport-security': 'max-age=31536000',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
  }).sort());
}

test('a valid diagnostic is logged as structured fields and stripped', async () => {
  const value = 'stage=authorize_space_sync;status=502;error=UpstreamFailure;class=xrpc_other;ref=0a1b2c3d';
  const { response, logs } = await proxy(value);
  await assertSecuredResponse(response);
  assert.equal(logs.length, 1);
  assert.deepEqual(JSON.parse(logs[0]), {
    diag: { stage: 'authorize_space_sync', status: 502, error: 'UpstreamFailure', class: 'xrpc_other', ref: '0a1b2c3d' },
    route: 'boards',
    status: 500,
  });
});

test('invalid or injected diagnostics are stripped and never logged verbatim', async () => {
  const did = 'did:plc:abcdefghijklmnopqrstuvwx';
  const token = 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln';
  for (const value of [
    `stage=get_space;status=500;error=other;class=xrpc_other;ref=0a1b2c3d;did=${did}`,
    `stage=${did};status=500;error=other;class=xrpc_other;ref=0a1b2c3d`,
    `stage=get_space;status=500;error=${token};class=xrpc_other;ref=0a1b2c3d`,
    'stage=get_space;status=500;error=Custom;class=xrpc_other;ref=0a1b2c3d',
    'stage=get_space;status=5000;error=other;class=xrpc_other;ref=0a1b2c3d',
    'stage=get_space;status=500;error=other;class=xrpc_other;ref=0A1B2C3D',
    'garbage',
  ]) {
    const { response, logs } = await proxy(value);
    await assertSecuredResponse(response);
    assert.equal(logs.length, 1);
    assert.deepEqual(JSON.parse(logs[0]), { diag: 'invalid', route: 'boards', status: 500 });
    assert(!logs[0].includes(did) && !logs[0].includes(token) && !logs[0].includes('Custom'));
  }
  // A newline can't be sent in a header; a value that tries is refused by
  // the runtime before it reaches the Worker.
  assert.throws(() => new Headers({ 'x-crate-diag': 'stage=get_space\nx: y' }));
});

test('responses without a diagnostic retain their content and are not logged', async () => {
  const { response, logs } = await proxy(undefined);
  await assertSecuredResponse(response);
  assert.deepEqual(logs, []);
});

test('diagnostic logs name fixed routes and never echo the path', async () => {
  const valid = 'stage=get_space;status=502;error=UpstreamFailure;class=xrpc_other;ref=0a1b2c3d';
  const did = 'did:plc:abcdefghijklmnopqrstuvwx';
  const privatePaths = [
    [`/oauth/atproto/projects-owned-policy/${did}/workspace-xyz`, ['workspace-xyz']],
    ['/boards/secret-board-42', ['secret-board-42']],
  ];
  for (const [path, secrets] of privatePaths) {
    for (const value of [valid, `stage=${did};status=500`]) {
      const { response, logs } = await proxy(value, path);
      assert.equal(response.headers.get('x-crate-diag'), null);
      assert.equal(logs.length, 1);
      assert.equal(JSON.parse(logs[0]).route, 'other');
      for (const secret of [did, 'did:', ...secrets]) assert(!logs[0].includes(secret), logs[0]);
    }
  }
  for (const [path, route, method] of [['/boards', 'boards'], ['/mcp', 'mcp'], ['/oauth/atproto/callback', 'callback'],
    ['/api/actions/read_board', 'action_api', 'POST'], ['/auth/guide/secret-board/enable', 'guide_consent', 'POST'],
    [`/oauth/atproto/projects-guide/${did}/secret-key`, 'guide_metadata'], ['/.well-known/did.json', 'did_document']]) {
    const { logs } = await proxy(valid, path, method);
    assert.equal(JSON.parse(logs[0]).route, route);
    for (const secret of ['secret-board', 'secret-key', did]) assert(!logs[0].includes(secret), logs[0]);
  }
});

test('one-use jti slots insert once, expire, clean up in bounded batches, and fail closed', async () => {
  const records = new Map();
  const ctx = context(records);
  let object = new ProjectsContainer(ctx, {});
  const env = { PROJECTS: { getByName: () => object } };
  const internal = new ProjectsPolicyStore(env);
  const hash = 'a'.repeat(43);
  const now = Math.floor(Date.now() / 1000);
  const claim = (key, exp, method = 'POST') => internal.fetch(new Request(
    `http://projects-policy-store.internal/jti/${key}`, { method, headers: { 'x-jti-exp': String(exp) } }));
  assert.equal((await claim(hash, now + 60)).status, 201);
  object = new ProjectsContainer(ctx, {}); // restart: same storage
  assert.equal((await claim(hash, now + 60)).status, 409);
  assert.equal((await claim(hash, now + 60, 'GET')).status, 405);
  assert.equal((await claim(hash, now - 1)).status, 400);
  assert.equal((await claim(hash, now + 601)).status, 400);
  assert.equal((await claim('short', now + 60)).status, 404);
  for (const value of records.keys()) assert.ok(!value.includes('eyJ'), 'no token material is stored');

  // Expired rows are refused by exp upstream and removed at most 50 per insert.
  records.clear();
  for (let i = 0; i < 120; i++) await object.claimJti(String(i).padStart(43, 'x'), now + 10, now);
  assert.equal(records.get('projects-jti-count-v1'), 120);
  assert.equal(await object.claimJti('n'.repeat(43), now + 100, now + 20), 'created');
  assert.equal(records.get('projects-jti-count-v1'), 71);
  assert.equal(await object.claimJti('m'.repeat(43), now + 100, now + 20), 'created');
  assert.equal(records.get('projects-jti-count-v1'), 22);

  // Full of live ids: refuse rather than forget one.
  records.clear();
  records.set('projects-jti-count-v1', 10_000);
  assert.equal(await object.claimJti(hash, now + 60, now), 'full');
  assert.equal((await claim(hash, now + 60)).status, 503);
  object = { claimJti: async () => { throw new Error('storage down'); } };
  assert.equal((await claim(hash, now + 60)).status, 503);
});

test('the Worker forwards only the exact action API, DID document and guide consent routes', async () => {
  const seen = [];
  const env = { PROJECTS: { getByName: () => ({
    fetch: async request => { seen.push(`${request.method} ${new URL(request.url).pathname}`); return new Response(null, { status: 204 }); },
  }) } };
  const send = (method, path) => worker.fetch(new Request(`https://${name}${path}`, { method }), env);
  const allowed = [
    ['POST', '/api/actions/list_members'], ['GET', '/.well-known/did.json'],
    ['POST', '/auth/guide/crate/enable'], ['POST', '/auth/guide/workspace-x/disable'],
    ['GET', `/oauth/atproto/projects-guide/did:plc:${'a'.repeat(24)}/projects`],
  ];
  for (const [method, path] of allowed) assert.equal((await send(method, path)).status, 204, path);
  const refused = [
    ['GET', '/api/actions/list_members'], ['POST', '/api/actions/Claim'], ['POST', '/api/actions/a/b'],
    ['POST', `/api/actions/${'a'.repeat(41)}`], ['POST', '/api/actions/'], ['POST', '/.well-known/did.json'],
    ['GET', '/auth/guide/crate/enable'], ['POST', '/auth/guide/crate/toggle'], ['POST', '/auth/guide/crate'],
    ['GET', '/oauth/atproto/projects-guide/did:web:x/projects'],
  ];
  for (const [method, path] of refused) assert.equal((await send(method, path)).status, 404, `${method} ${path}`);
  assert.deepEqual(seen, allowed.map(([m, p]) => `${m} ${p}`));
});

test('OAuth routes log one fixed line with nothing from the URL, headers or body', async () => {
  const secret = 'code=abc123&state=s3cret&client_id=https%3A%2F%2Fclient.example%2Fmeta&did=did:plc:abcdefghijklmnopqrstuvwx';
  for (const [path, method, route] of [
    ['/oauth/authorize', 'GET', 'authorize'], ['/oauth/atproto/callback', 'GET', 'callback'],
    ['/oauth/consent', 'POST', 'consent'], ['/oauth/token', 'POST', 'token'], ['/oauth/register', 'POST', 'register'],
  ]) {
    const { response, logs } = await proxy(undefined, `${path}?${secret}`, method);
    await assertSecuredResponse(response);
    assert.equal(logs.length, 1);
    assert.deepEqual(JSON.parse(logs[0]), { event: 'oauth', route, method, status: 500 });
    for (const part of ['abc123', 's3cret', 'client.example', 'did:plc', '?']) assert(!logs[0].includes(part));
  }
  {
    const value = 'stage=storage;status=0;error=other;class=internal;ref=0a1b2c3d';
    const { logs } = await proxy(value, '/oauth/token?code=abc123', 'POST');
    assert.deepEqual(logs.map((line) => JSON.parse(line)), [
      { event: 'oauth', route: 'token', method: 'POST', status: 500 },
      { diag: { stage: 'storage', status: 0, error: 'other', class: 'internal', ref: '0a1b2c3d' }, route: 'token', status: 500 },
    ]);
  }
  for (const method of ['PUT', 'DELETE', 'OPTIONS']) {
    const { logs } = await proxy(undefined, '/oauth/token?x=1', method);
    assert.deepEqual(JSON.parse(logs[0]), { event: 'oauth', route: 'token', method: 'other', status: 500 });
  }
  for (const path of ['/boards', '/mcp', '/healthz']) {
    const { logs } = await proxy(undefined, path);
    assert.equal(logs.length, 0);
  }
});

test('saved observability is off, with redaction kept', async () => {
  const text = await readFile(new URL('../deploy/projects/wrangler.jsonc', import.meta.url), 'utf8');
  const config = JSON.parse(text);
  assert.deepEqual(config.observability, {
    enabled: false, redact_query_string: true,
    logs: { enabled: false, invocation_logs: false, persist: false },
    traces: { enabled: false }, issues: { enabled: false },
  });
  for (const container of config.containers) assert.deepEqual(container.observability, { logs: { enabled: false } });
  // The Worker's only log emitters are the two fixed-shape lines in stripDiagnostic.
  assert.equal(source.match(/console\.(log|info|warn|error|debug)\(/g).length, 3);
  assert(!/console\.(info|warn|error|debug)\(/.test(source));
});

// Storage whose transactions buffer writes and apply them only if `run`
// resolves, like Durable Object storage; `failOn` makes a put to that key throw.
function transactional(records = new Map(), failOn = { key: null }) {
  const storage = {
    get: key => records.get(key),
    put: (key, value) => records.set(key, value),
    delete: key => records.delete(key),
    // Serialized, as a Durable Object's transactions are.
    queue: Promise.resolve(),
    transaction(run) {
      const next = this.queue.then(() => this.apply(run));
      this.queue = next.catch(() => {});
      return next;
    },
    async apply(run) {
      const writes = new Map();
      const tx = {
        get: async key => writes.has(key) ? writes.get(key) : records.get(key),
        put: async (key, value) => {
          if (key === failOn.key) throw new Error('injected storage failure');
          writes.set(key, value);
        },
      };
      const result = await run(tx);
      for (const [key, value] of writes) records.set(key, value);
      return result;
    },
  };
  return { storage };
}

function commitHarness(failOn) {
  const ctx = transactional(new Map(), failOn);
  const object = new ProjectsContainer(ctx, {});
  const env = { PROJECTS: { getByName: () => object }, PROJECTS_MCP_KEY_B64: 'synthetic-connector-key' };
  const internal = new ProjectsPolicyStore(env);
  const slot = 'c'.repeat(43);
  const markerId = 'd'.repeat(43);
  const grantPath = new URL('/connector-session/' + slot, grantUrl);
  const markerPath = new URL('/dcr-client/' + markerId, grantUrl);
  const get = async url => {
    const response = await internal.fetch(new Request(url));
    return { status: response.status, etag: response.headers.get('etag'), text: await response.text() };
  };
  const commit = (grantVersion, markerVersion, grant, marker, until, extra = {}) => internal.fetch(
    new Request(new URL('/connector-commit/' + slot, grantUrl), {
      method: 'PUT',
      body: grant,
      headers: {
        'content-type': 'application/octet-stream',
        'if-match': grantVersion,
        'x-dcr-marker-if-match': markerVersion,
        'x-dcr-marker-id': markerId,
        'x-dcr-marker-until': String(until),
        'x-dcr-marker': Buffer.from(marker).toString('base64url'),
        ...extra,
      },
    }));
  return { ctx, env, internal, slot, markerId, grantPath, markerPath, get, commit };
}

test('a connector commit writes the grant and the DCR marker together, each CAS on its own version', async () => {
  const h = commitHarness();
  const [grant0, marker0] = [await h.get(h.grantPath), await h.get(h.markerPath)];
  assert.equal(grant0.status, 404);
  const sealedMarker = 'sealed active marker, '.repeat(3);
  assert.equal((await h.commit(grant0.etag, marker0.etag, 'sealed grant one', sealedMarker, 1000)).status, 204);
  const [grant1, marker1] = [await h.get(h.grantPath), await h.get(h.markerPath)];
  assert.equal(grant1.text, 'sealed grant one');
  assert.equal(marker1.text, sealedMarker);
  // Stale grant version: nothing changes, and the conflict names the grant.
  const staleGrant = await h.commit(grant0.etag, marker1.etag, 'stale', sealedMarker, 2000);
  assert.equal(staleGrant.status, 412);
  assert.equal(staleGrant.headers.get('x-conflict'), 'grant');
  // Stale marker version: nothing changes either, not even the grant.
  const staleMarker = await h.commit(grant1.etag, marker0.etag, 'stale', sealedMarker, 2000);
  assert.equal(staleMarker.status, 412);
  assert.equal(staleMarker.headers.get('x-conflict'), 'marker');
  assert.deepEqual([await h.get(h.grantPath), await h.get(h.markerPath)], [grant1, marker1]);
  // The marker only moves forward; an older deadline still commits the grant.
  assert.equal((await h.commit(grant1.etag, marker1.etag, 'sealed grant two', 'older marker, '.repeat(4), 500)).status, 204);
  assert.equal((await h.get(h.grantPath)).text, 'sealed grant two');
  assert.deepEqual(await h.get(h.markerPath), marker1);
  // Old marker records (written by #82's PUT, without `until`) still read and commit.
  assert.equal(h.ctx.storage.get('projects-dcr-client-v1:' + h.markerId).until, 1000);
});

test('two racing connector commits: exactly one wins, the other gets 412 and wins on retry', async () => {
  const h = commitHarness();
  const [grant, marker] = [await h.get(h.grantPath), await h.get(h.markerPath)];
  const results = await Promise.all([
    h.commit(grant.etag, marker.etag, 'first', 'first marker, '.repeat(4), 1000),
    h.commit(grant.etag, marker.etag, 'second', 'second marker, '.repeat(4), 1000),
  ]);
  assert.deepEqual(results.map(r => r.status).sort(), [204, 412]);
  const winner = (await h.get(h.grantPath)).text;
  assert(['first', 'second'].includes(winner));
  const [grantNow, markerNow] = [await h.get(h.grantPath), await h.get(h.markerPath)];
  assert.equal((await h.commit(grantNow.etag, markerNow.etag, 'retry', 'retry marker, '.repeat(4), 2000)).status, 204);
  assert.equal((await h.get(h.grantPath)).text, 'retry');
  assert.equal((await h.get(h.markerPath)).text, 'retry marker, '.repeat(4));
});

test('a failed connector commit transaction writes neither key and is retryable', async () => {
  const failOn = { key: 'projects-dcr-client-v1:' + 'd'.repeat(43) };
  const h = commitHarness(failOn);
  const [grant, marker] = [await h.get(h.grantPath), await h.get(h.markerPath)];
  assert.equal((await h.commit(grant.etag, marker.etag, 'grant', 'marker, '.repeat(6), 1000)).status, 503);
  assert.equal((await h.get(h.grantPath)).status, 404);
  assert.equal((await h.get(h.markerPath)).status, 404);
  failOn.key = null;
  assert.equal((await h.commit(grant.etag, marker.etag, 'grant', 'marker, '.repeat(6), 1000)).status, 204);
  assert.equal((await h.get(h.grantPath)).text, 'grant');
});

test('the connector commit route is internal, needs the connector key and validates its input', async () => {
  const h = commitHarness();
  const [grant, marker] = [await h.get(h.grantPath), await h.get(h.markerPath)];
  const path = '/connector-commit/' + h.slot;
  assert.equal((await worker.fetch(new Request(`https://${name}${path}`, { method: 'PUT', body: 'x' }), h.env)).status, 404);
  assert.equal((await h.commit(grant.etag, marker.etag, 'g', 'm'.repeat(48), 1, { 'x-dcr-marker-id': 'short' })).status, 400);
  assert.equal((await h.commit(grant.etag, marker.etag, 'g', 'm'.repeat(48), 'soon')).status, 400);
  assert.equal((await h.commit(grant.etag, '', 'g', 'm'.repeat(48), 1)).status, 428);
  delete h.env.PROJECTS_MCP_KEY_B64;
  assert.equal((await h.commit(grant.etag, marker.etag, 'g', 'm'.repeat(48), 1)).status, 404);
  assert.equal((await h.get(h.grantPath)).status, 404);
});

test('the Worker forwards the For agents discovery documents', async () => {
  const requests = [];
  const env = { PROJECTS: { getByName: () => ({
    fetch: async request => {
      requests.push([request.method, new URL(request.url).pathname]);
      return new Response('ok');
    },
  }) } };
  const paths = ['/llms.txt', '/.well-known/oauth-protected-resource', '/.well-known/oauth-protected-resource/mcp'];
  for (const path of paths) {
    assert.equal((await worker.fetch(new Request(`https://${name}${path}`), env)).status, 200, path);
  }
  assert.deepEqual(requests, paths.map(path => ['GET', path]));
  for (const path of ['/llms.txt/x', '/.well-known/oauth-protected-resource/other', '/LLMS.txt']) {
    assert.equal((await worker.fetch(new Request(`https://${name}${path}`), env)).status, 404, path);
  }
});

test('every public Worker response carries nosniff and Referrer-Policy', async () => {
  const listed = [...source.match(/const paths = new Set\(\[([\s\S]*?)\]\);/)[1].matchAll(/"([^"]+)"/g)].map(match => match[1]);
  assert.ok(listed.includes('/') && listed.includes('/auth/human') && listed.length > 20);
  const dynamic = [
    ['GET', '/boards/crate'],
    ['GET', '/boards/crate/invitations'],
    ['POST', '/api/actions/read_board'],
    ['GET', '/.well-known/did.json'],
    ['POST', '/auth/guide/crate/enable'],
    ['POST', '/auth/members/workspace-team'],
  ];
  const routes = [...listed.flatMap(path => [['GET', path], ['POST', path]]), ...dynamic, ['GET', '/not-a-route']];
  const check = (response, label) => {
    assert.equal(response.headers.get('x-content-type-options'), 'nosniff', label);
    assert.ok(['same-origin', 'no-referrer'].includes(response.headers.get('referrer-policy')), label);
  };
  // Bare upstream responses with no headers of their own.
  let env = { PROJECTS: { getByName: () => ({ fetch: async () => new Response('ok') }) } };
  for (const [method, path] of routes) {
    check(await worker.fetch(new Request(`https://${name}${path}`, { method }), env), `${method} ${path}`);
  }
  // The Worker's own 503 when the container is down.
  const down = new ProjectsContainer(context(), {});
  down.ready = async () => { throw new Error('down'); };
  env = { PROJECTS: { getByName: () => down } };
  const unavailable = await worker.fetch(new Request(`https://${name}/`), env);
  assert.equal(unavailable.status, 503);
  check(unavailable, '503');
  // A value the container chose is kept.
  env = { PROJECTS: { getByName: () => ({ fetch: async () => new Response('ok', {
    headers: { 'Referrer-Policy': 'no-referrer' } }) }) } };
  assert.equal((await worker.fetch(new Request(`https://${name}/mcp`, { method: 'POST' }), env)).headers.get('referrer-policy'), 'no-referrer');
});

test('the Worker forwards security.txt at both paths, unauthenticated', async () => {
  const requests = [];
  const env = { PROJECTS: { getByName: () => ({
    fetch: async request => {
      requests.push([request.method, new URL(request.url).pathname, request.headers.get('authorization')]);
      return new Response('ok');
    },
  }) } };
  const paths = ['/.well-known/security.txt', '/security.txt'];
  for (const path of paths) {
    assert.equal((await worker.fetch(new Request(`https://${name}${path}`), env)).status, 200, path);
  }
  assert.deepEqual(requests, paths.map(path => ['GET', path, null]));
  for (const path of ['/.well-known/security.txt/x', '/SECURITY.txt']) {
    assert.equal((await worker.fetch(new Request(`https://${name}${path}`), env)).status, 404, path);
  }
});
