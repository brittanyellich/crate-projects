import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify } from 'node:crypto';
import test from 'node:test';
import { request } from 'node:http';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';

const {connectSession, target} = await import(pathToFileURL(resolve(
  process.env.SPACE_SETUP_BUNDLE ?? 'skills/create-or-connect-a-space', 'scripts/space.mjs',
)));
const issuer = 'https://fixture-pds.example';
const did = 'did:plc:abcdefghijklmnopqrstuvwx';
const type = 'social.crate.planner.notebook';
const descriptor = {$type:'com.atproto.personalspace.policy'};

function fixture(options = {}) {
  let occupied = options.occupied ?? false;
  let par;
  let proofKey;
  let creates = 0;
  const events = [];
  const authorize = operation => {
    const t = target(issuer, did, type, 'weekly', operation);
    const transport = async req => {
      const url = new URL(req.url);
      assert.equal(req.redirect, 'error');
      assert.equal(req.credentials, 'omit');
      if (url.origin === 'https://plc.directory') {
        assert.equal(decodeURIComponent(url.pathname), '/' + did);
        return Response.json({id:did, service:[{id:'#atproto_pds',
          type:'AtprotoPersonalDataServer', serviceEndpoint:issuer}]});
      }
      assert.equal(url.origin, issuer);
      events.push(url.pathname);
      const json = (body, status = 200) => Response.json(body, {status});
      switch (url.pathname) {
        case '/.well-known/oauth-protected-resource':
          return json({resource:issuer, authorization_servers:[issuer], scopes_supported:['atproto']});
        case '/.well-known/oauth-authorization-server':
          return json({issuer, authorization_endpoint:issuer + '/authorize', token_endpoint:issuer + '/token',
            pushed_authorization_request_endpoint:issuer + (options.createAsPar ? '/xrpc/com.atproto.space.createSpace' : '/par'), require_pushed_authorization_requests:true, client_id_metadata_document_supported:true,
            authorization_response_iss_parameter_supported:true, dpop_signing_alg_values_supported:['ES256'],
            scopes_supported:['atproto'], response_types_supported:['code'],
            grant_types_supported:['authorization_code','refresh_token'], token_endpoint_auth_methods_supported:['none'],
            code_challenge_methods_supported:['S256']});
      }
      const [head, body, signature] = req.headers.get('DPoP').split('.');
      const header = JSON.parse(Buffer.from(head, 'base64url'));
      const payload = JSON.parse(Buffer.from(body, 'base64url'));
      const key = createPublicKey({key:header.jwk,format:'jwk'});
      assert(verify('sha256', Buffer.from(head + '.' + body), {key,dsaEncoding:'ieee-p1363'}, Buffer.from(signature,'base64url')));
      proofKey ??= header.jwk;
      assert.deepEqual(header.jwk, proofKey);
      assert.equal(payload.htu, url.origin + url.pathname);
      assert.equal(payload.htm, req.method);
      switch (url.pathname) {
        case '/par':
          par = new URLSearchParams(await req.text());
          assert.equal(par.get('code_challenge_method'), 'S256');
          assert.equal(par.get('scope'), t.scope);
          assert.match(par.get('client_id'), /^http:\/\/localhost/);
          return json({request_uri:'urn:ietf:params:oauth:request_uri:fixture', expires_in:90},201);
        case '/token': {
          const token = new URLSearchParams(await req.text());
          assert.equal(token.get('grant_type'), 'authorization_code');
          assert.equal(token.get('code'), 'fixture-code');
          assert.equal(createHash('sha256').update(token.get('code_verifier')).digest('base64url'), par.get('code_challenge'));
          const scope = options.wider ? t.scope + ' offline_access' :
            `${t.scope} &authority=${encodeURIComponent(did)}`.replace(' &', '&');
          return json({sub:did, token_type:'DPoP', access_token:'fixture-token', scope, expires_in:600});
        }
        case '/xrpc/com.atproto.space.getSpace':
          assert.equal(req.headers.get('Authorization'), 'DPoP fixture-token');
          assert.equal(payload.ath, createHash('sha256').update('fixture-token').digest('base64url'));
          assert.equal(url.searchParams.get('space'), t.modern);
          return occupied ? json({space:t.modern,policy:descriptor}) : json({error:'SpaceNotFound'},404);
        case '/xrpc/com.atproto.space.createSpace':
          assert.equal(req.headers.get('Authorization'), 'DPoP fixture-token');
          assert.deepEqual(await req.json(), {spaceType:type,skey:'weekly',policy:descriptor});
          creates++;
          occupied = true;
          if (options.uncertain) throw new Error('synthetic lost response after commit');
          return json({space:t.modern});
        default:
          assert.fail('unexpected request path');
      }
    };
    proofKey = undefined;
    return connectSession(t, {transport, present:async url => {
      assert.equal(url.pathname, '/authorize');
      const callback = new URL(par.get('redirect_uri'));
      const malformed = await new Promise((ok, fail) => {
        const req = request(callback, {path:'//['}, res => {res.resume(); ok(res.statusCode);});
        req.on('error', fail);
        req.end();
      });
      assert.equal(malformed, 400);
      callback.search = new URLSearchParams({iss:issuer,state:'wrong',code:'fixture-code'});
      assert.equal((await fetch(callback)).status, 400);
      callback.searchParams.set('state',par.get('state'));
      assert.equal((await fetch(callback)).status, 200);
    }});
  };
  return {authorize, events, get creates() { return creates; }};
}

test('create uses SDK PKCE and DPoP with the exact weekly notebook grant', async () => {
  const pds = fixture();
  assert.equal((await pds.authorize('create')).status, 'created');
  assert.equal(pds.creates,1);
  assert.deepEqual(pds.events.filter(x => x.includes('com.atproto.space')), [
    '/xrpc/com.atproto.space.getSpace','/xrpc/com.atproto.space.createSpace','/xrpc/com.atproto.space.getSpace',
  ]);
});

test('existing connect is read-only and rejects a wider token before Space access', async () => {
  const pds = fixture({occupied:true});
  assert.equal((await pds.authorize('connect')).status, 'connected');
  assert.equal(pds.creates,0);
  const wider = fixture({occupied:true,wider:true});
  await assert.rejects(wider.authorize('connect'), /exact Space permissions/);
  assert(!wider.events.some(x => x.includes('com.atproto.space')));
});

test('lost create response is reconciled by a separate read-only connect', async () => {
  const pds = fixture({uncertain:true});
  await assert.rejects(pds.authorize('create'), /Run connect/);
  assert.equal((await pds.authorize('connect')).status, 'connected');
  assert.equal(pds.creates,1);
});


test('discovery cannot select createSpace as a pre-consent endpoint', async () => {
  const pds = fixture({createAsPar:true});
  await assert.rejects(pds.authorize('create'));
  assert(!pds.events.some(path => path.includes('com.atproto.space')));
  assert.equal(pds.creates, 0);
});
