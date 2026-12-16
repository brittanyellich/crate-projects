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

test('container installs internal storage for any configured grant key', async () => {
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
    assert.deepEqual(calls, (policy || browser || connector) ? ['intercept', 'start'] : ['start']);
  }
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

async function firstSeenHarness() {
  const { DatabaseSync } = await import('node:sqlite');
  const db = new DatabaseSync(':memory:');
  const records = new Map();
  const ctx = {
    storage: {
      get: async key => records.get(key),
      put: async (key, value) => records.set(key, value),
      sql: {
        exec(query, ...bindings) {
          if (!bindings.length && query.includes(';')) { db.exec(query); return { toArray: () => [], one: () => undefined }; }
          const rows = db.prepare(query).all(...bindings);
          return { toArray: () => rows, one: () => rows[0] };
        },
      },
      transactionSync(run) {
        db.exec('BEGIN');
        try { const value = run(); db.exec('COMMIT'); return value; } catch (error) { db.exec('ROLLBACK'); throw error; }
      },
    },
  };
  const object = new ProjectsContainer(ctx, {});
  const internal = new ProjectsPolicyStore({ PROJECTS: { getByName: () => object } });
  const space = 'S'.repeat(43);
  const post = async (body, id = space) => {
    const response = await internal.fetch(new Request(`http://projects-policy-store.internal/first-seen/${id}`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
    }));
    return response.status === 200 ? await response.json() : response.status;
  };
  return { db, records, post, space };
}

const fsKey = (rkey, cid = 'c1') => ({ repo: 'did:plc:a', collection: 'social.crate.projects.board', rkey, cid });
const fsRound = (keys, extra = {}) => ({ op: 'round', keys, complete: true, known: false, known_in_index: false, ...extra });

async function fsHash(keys) {
  const sorted = [...keys].sort((a, b) => [a.repo, a.collection, a.rkey, a.cid].join('\0') < [b.repo, b.collection, b.rkey, b.cid].join('\0') ? -1 : 1);
  const text = sorted.map(key => [key.repo, key.collection, key.rkey, key.cid, key.role ?? ''].map(field => `${field}\n`).join('')).join('');
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

async function fsSnapshot(post, keys, chunks = [keys]) {
  const hash = await fsHash(keys);
  assert.equal((await post({ op: 'manifest', snapshot: hash, chunks: chunks.length, hash })).status, 'staged');
  for (const [chunk, part] of chunks.entries()) {
    assert.equal((await post({ op: 'stage', snapshot: hash, chunk, keys: part })).status, 'staged');
  }
  return hash;
}

test('first-seen slot stages, publishes once, and batches later keys', async () => {
  const { post } = await firstSeenHarness();
  assert.equal(await post(fsRound([fsKey('x')]), 'short'), 404);
  assert.equal(await post({ op: 'restore', snapshot: 'a'.repeat(64) }), 400);
  assert.equal((await post(fsRound([fsKey('p')], { complete: false }))).status, 'pending');
  assert.equal((await post(fsRound([fsKey('a')]))).status, 'needs_snapshot');

  const keys = [fsKey('a'), fsKey('b'), fsKey('c')];
  const snapshot = await fsSnapshot(post, keys, [[keys[0]], [keys[1], keys[2]]]);
  // A retried chunk changes nothing.
  assert.equal((await post({ op: 'stage', snapshot, chunk: 1, keys: [keys[1], keys[2]] })).status, 'staged');
  // Nothing is visible before publish.
  assert.equal((await post(fsRound(keys))).status, 'needs_snapshot');
  assert.equal((await post({ op: 'publish', snapshot })).status, 'published');
  const [first] = [await post(fsRound(keys, { known: true }))];
  assert.deepEqual(first.rows.map(row => [row.rkey, row.batch, row.legacy]), [['a', 0, true], ['b', 0, true], ['c', 0, true]]);
  // A publish retry after success is idempotent.
  assert.equal((await post({ op: 'publish', snapshot })).status, 'published');
  assert.equal((await post(fsRound(keys, { known: true }))).cutover_ms, first.cutover_ms);

  const [, next] = [null, await post(fsRound([fsKey('a'), fsKey('d'), fsKey('e')], { known: true }))];
  assert.deepEqual(next.rows.map(row => [row.rkey, row.batch, row.legacy]), [['a', 0, true], ['d', 1, false], ['e', 1, false]]);
  assert.equal(next.rows[1].seen_ms, next.rows[2].seen_ms);
});

test('first-seen publish rejects incomplete and mismatched snapshots without exposing them', async () => {
  const { db, post } = await firstSeenHarness();
  const keys = [fsKey('a'), fsKey('b')];
  const hash = await fsHash(keys);
  assert.equal((await post({ op: 'manifest', snapshot: hash, chunks: 2, hash })).status, 'staged');
  assert.equal((await post({ op: 'stage', snapshot: hash, chunk: 0, keys: [keys[0]] })).status, 'staged');
  // The final chunk never arrived.
  assert.equal((await post({ op: 'publish', snapshot: hash })).status, 'incomplete');
  assert.equal((await post(fsRound(keys))).status, 'needs_snapshot');
  // A chunk with keys the manifest doesn't cover.
  assert.equal((await post({ op: 'stage', snapshot: hash, chunk: 1, keys: [fsKey('zzz')] })).status, 'staged');
  assert.equal((await post({ op: 'publish', snapshot: hash })).status, 'mismatch');
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM first_seen_staging').get().n, 0);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM first_seen').get().n, 0);
  assert.equal((await post(fsRound(keys))).status, 'needs_snapshot');
});

test('first-seen loss fails closed from the cut-over marker, and an operator reset recovers', async () => {
  const { db, records, post, space } = await firstSeenHarness();
  const keys = [fsKey('a')];
  await post({ op: 'publish', snapshot: await fsSnapshot(post, keys) });
  assert.equal(records.get(`first-seen-cutover-v1:${space}`), true);
  db.exec('DROP TABLE first_seen; DROP TABLE space_cutover; DROP TABLE meta');
  // Not known to the process, not in the index: still lost.
  const lost = await post(fsRound(keys));
  assert.equal(lost.status, 'lost');
  assert.equal((await post(fsRound(keys))).status, 'lost', 'never reinitialized by itself');
  // Operator reset through Data Studio: a pending cutover row.
  db.prepare('INSERT INTO space_cutover (space_id, cutover_ms, reset_ms) VALUES (?, NULL, ?)').run(space, 1765000000000);
  assert.equal((await post(fsRound(keys))).status, 'needs_snapshot');
  assert.equal((await post({ op: 'publish', snapshot: await fsSnapshot(post, keys) })).status, 'published');
  const reset = await post(fsRound(keys, { known: true }));
  assert.equal(reset.reset_ms, 1765000000000);
  assert.equal(reset.rows[0].legacy, true);
});

test('abandoned first-seen staging expires', async () => {
  const { db, post } = await firstSeenHarness();
  const keys = [fsKey('a')];
  await fsSnapshot(post, keys);
  db.exec('UPDATE first_seen_staging SET created_ms = 0; UPDATE first_seen_manifest SET created_ms = 0; UPDATE first_seen_chunk SET created_ms = 0');
  await post(fsRound(keys, { complete: false }));
  for (const table of ['first_seen_staging', 'first_seen_manifest', 'first_seen_chunk']) {
    assert.equal(db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n, 0);
  }
});

test('first-seen manifest hash matches the Rust client', async () => {
  // The same keys and value as manifest_hash_matches_the_worker in first_seen tests.
  const keys = [
    { repo: 'did:plc:b', collection: 'social.crate.projects.member', rkey: 'did:plc:z', cid: 'c2', role: 'admin' },
    { repo: 'did:plc:a', collection: 'social.crate.projects.event', rkey: 'crate-1', cid: 'c1' },
  ];
  assert.equal(await fsHash(keys), 'c0b7a646ce7fc7581c7962d61e1081737b34587fb50d5a585f538efdcd55cdc6');
  const { post } = await firstSeenHarness();
  assert.equal((await post({ op: 'publish', snapshot: await fsSnapshot(post, keys) })).status, 'published');
});
