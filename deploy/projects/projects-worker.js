import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";

const productionOrigin = "https://project.crate.social";
const port = 8084;
const idle = 10 * 60 * 1000;
const imageKey = "active-image";
const browserFormPaths = new Set(["/auth/human", "/auth/setup", "/auth/bootstrap"]);
const paths = new Set([
  "/", "/healthz", "/mcp", "/projects-agent-prompt.txt", "/projects-icon.png", "/auth/human", "/auth/agent", "/auth/signout", "/auth/setup", "/auth/bootstrap",
  "/boards", "/llms.txt", "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server",
  "/oauth/atproto/client-metadata.json", "/oauth/atproto/projects-setup-metadata.json", "/oauth/atproto/callback",
  "/oauth/atproto/projects-browser-metadata.json",
  "/oauth/atproto/projects-personal-setup-metadata.json", "/oauth/atproto/projects-personal-metadata.json",
  "/members", "/members/remove", "/members/import-roster", "/spaces/mine",
  "/auth/members", "/oauth/atproto/projects-members-metadata.json",
  "/auth/policy", "/auth/policy/remove", "/oauth/atproto/projects-policy-metadata.json",
  "/auth/spaces", "/oauth/atproto/projects-spaces-metadata.json", "/oauth/atproto/projects-create-space-metadata.json",
  "/oauth/authorize", "/oauth/consent", "/oauth/token", "/oauth/revoke", "/oauth/register",
]);

const policyStoreOrigin = "http://projects-policy-store.internal";
const policyStoreKey = "projects-owner-policy-v1";
const maxPolicyGrantBytes = 64 * 1024;
// One-use service-auth token ids: only sha256(iss|jti) and its expiry are kept.
const jtiPrefix = "projects-jti-v1:";
const jtiExpiryPrefix = "projects-jti-expiry-v1:";
const jtiCountKey = "projects-jti-count-v1";
const jtiCapacity = 10_000;
const jtiCleanupBatch = 50;
const jtiMaxLifetime = 600;
const expiryKey = (exp, hash) => `${jtiExpiryPrefix}${String(exp).padStart(12, "0")}:${hash}`;

export class ProjectsPolicyStore extends WorkerEntrypoint {
  async fetch(request) {
    const url = new URL(request.url);
    const workspaceSlot = /^\/grant\/(policy-[A-Za-z0-9_-]{43})$/.exec(url.pathname);
    const connectorSlot = /^\/connector-session\/([A-Za-z0-9_-]{43})$/.exec(url.pathname);
    const browserSlot = /^\/browser-session\/([A-Za-z0-9_-]{43})$/.exec(url.pathname);
    const indexSlot = /^\/space-index\/([A-Za-z0-9_-]{43})$/.exec(url.pathname);
    // Sealed "this registered client has a live grant" marker (open DCR).
    const dcrClientSlot = /^\/dcr-client\/([A-Za-z0-9_-]{43})$/.exec(url.pathname);
    const jtiSlot = /^\/jti\/([A-Za-z0-9_-]{43})$/.exec(url.pathname);
    const commitSlot = /^\/connector-commit\/([A-Za-z0-9_-]{43})$/.exec(url.pathname);
    if (commitSlot && url.origin === policyStoreOrigin && !url.search && this.env.PROJECTS_MCP_KEY_B64) {
      return await this.commitConnector(request, commitSlot[1]);
    }
    if (jtiSlot && url.origin === policyStoreOrigin && !url.search) {
      return await this.claimJti(request, jtiSlot[1]);
    }
    if (url.origin !== policyStoreOrigin || url.search ||
        (url.pathname !== "/grant" && !workspaceSlot && !browserSlot && !connectorSlot && !indexSlot && !dcrClientSlot) ||
        ((connectorSlot || dcrClientSlot) && !this.env.PROJECTS_MCP_KEY_B64) ||
        (browserSlot && !this.env.PROJECTS_BROWSER_KEY_B64)) {
      return new Response(null, { status: 404 });
    }
    let key = policyStoreKey;
    if (workspaceSlot) key = `${policyStoreKey}:${workspaceSlot[1]}`;
    if (connectorSlot) key = `projects-connector-session-v1:${connectorSlot[1]}`;
    if (browserSlot) key = `projects-browser-session-v1:${browserSlot[1]}`;
    if (indexSlot) key = `projects-space-index-v1:${indexSlot[1]}`;
    if (dcrClientSlot) key = `projects-dcr-client-v1:${dcrClientSlot[1]}`;
    const storage = this.env.PROJECTS.getByName("project.crate.social");
    const headers = { "Cache-Control": "no-store" };
    switch (request.method) {
      case "GET": {
        const { version, grant } = await storage.readPolicyGrant(key);
        headers.ETag = version;
        return new Response(grant, { status: grant === null ? 404 : 200, headers });
      }
      case "PUT": {
        const version = request.headers.get("if-match");
        if (!version) return new Response(null, { status: 428, headers });
        if (request.headers.get("content-type") !== "application/octet-stream" || !request.body) {
          return new Response(null, { status: 415, headers });
        }
        const reader = request.body.getReader();
        const grant = new Uint8Array(maxPolicyGrantBytes);
        let size = 0;
        try {
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            if (size + value.byteLength > grant.byteLength) {
              await reader.cancel();
              return new Response(null, { status: 413, headers });
            }
            grant.set(value, size);
            size += value.byteLength;
          }
        } finally {
          reader.releaseLock();
        }
        if (!size) return new Response(null, { status: 400, headers });
        const written = await storage.updatePolicyGrant(version, grant.slice(0, size), key);
        return new Response(null, { status: written ? 204 : 412, headers });
      }
      case "DELETE": {
        const version = request.headers.get("if-match");
        if (!version) return new Response(null, { status: 428, headers });
        const removed = await storage.updatePolicyGrant(version, null, key);
        return new Response(null, { status: removed ? 204 : 412, headers });
      }
      default:
        return new Response(null, { status: 405, headers });
    }
  }

  // A DCR client's connector grant and its active marker, committed together
  // (as crate-planner's grant store does): both CAS'd on their own If-Match
  // in one storage transaction, all or nothing. The marker only moves forward.
  async commitConnector(request, slot) {
    const headers = { "Cache-Control": "no-store" };
    if (request.method !== "PUT") return new Response(null, { status: 405, headers });
    const version = request.headers.get("if-match");
    const markerVersion = request.headers.get("x-dcr-marker-if-match");
    if (!version || !markerVersion) return new Response(null, { status: 428, headers });
    const markerId = request.headers.get("x-dcr-marker-id") ?? "";
    const sealed = request.headers.get("x-dcr-marker") ?? "";
    const untilText = request.headers.get("x-dcr-marker-until") ?? "";
    if (!/^[A-Za-z0-9_-]{43}$/.test(markerId) || !/^[A-Za-z0-9_-]{40,512}$/.test(sealed) ||
        sealed.length % 4 === 1 || !/^[0-9]{1,12}$/.test(untilText)) {
      return new Response(null, { status: 400, headers });
    }
    if (request.headers.get("content-type") !== "application/octet-stream" || !request.body) {
      return new Response(null, { status: 415, headers });
    }
    const grant = new Uint8Array(await request.arrayBuffer());
    if (!grant.byteLength || grant.byteLength > maxPolicyGrantBytes) return new Response(null, { status: 400, headers });
    const marker = Uint8Array.from(atob(sealed.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
    let result;
    try {
      result = await this.env.PROJECTS.getByName("project.crate.social").commitConnectorGrant(
        `projects-connector-session-v1:${slot}`, version, grant,
        `projects-dcr-client-v1:${markerId}`, markerVersion, marker, Number(untilText));
    } catch {
      // The transaction rolled back: neither key was written.
      return new Response(null, { status: 503, headers });
    }
    if (result === "ok") return new Response(null, { status: 204, headers });
    return new Response(null, { status: 412, headers: { ...headers, "x-conflict": result } });
  }

  async claimJti(request, hash) {
    const headers = { "Cache-Control": "no-store" };
    if (request.method !== "POST") return new Response(null, { status: 405, headers });
    const now = Math.floor(Date.now() / 1000);
    const text = request.headers.get("x-jti-exp") ?? "";
    const exp = /^[0-9]{1,12}$/.test(text) ? Number(text) : NaN;
    if (!(exp > now && exp <= now + jtiMaxLifetime)) return new Response(null, { status: 400, headers });
    try {
      const result = await this.env.PROJECTS.getByName("project.crate.social").claimJti(hash, exp, now);
      const status = { created: 201, replay: 409 }[result] ?? 503;
      return new Response(null, { status, headers });
    } catch {
      return new Response(null, { status: 503, headers });
    }
  }
}

export class ProjectsContainer extends DurableObject {
  starting;
  interceptionReady;

  constructor(ctx, env) {
    super(ctx, env);
    if (ctx.container?.running) void ctx.blockConcurrencyWhile(() => ctx.container.setInactivityTimeout(idle));
  }

  async readPolicyGrant(key = policyStoreKey) {
    return await this.ctx.storage.get(key) ?? { version: '"empty"', grant: null };
  }

  async updatePolicyGrant(expectedVersion, grant, key = policyStoreKey) {
    return await this.ctx.storage.transaction(async transaction => {
      const current = await transaction.get(key);
      if ((current?.version ?? '"empty"') !== expectedVersion) return false;
      await transaction.put(key, { version: `"${crypto.randomUUID()}"`, grant });
      return true;
    });
  }

  async commitConnectorGrant(key, version, grant, markerKey, markerVersion, marker, until) {
    return await this.ctx.storage.transaction(async transaction => {
      const current = await transaction.get(key);
      if ((current?.version ?? '"empty"') !== version) return "grant";
      const active = await transaction.get(markerKey);
      if ((active?.version ?? '"empty"') !== markerVersion) return "marker";
      await transaction.put(key, { version: `"${crypto.randomUUID()}"`, grant });
      if (!(active?.until > until)) {
        await transaction.put(markerKey, { version: `"${crypto.randomUUID()}"`, grant: marker, until });
      }
      return "ok";
    });
  }

  // Insert-if-absent with expiry. Each call first removes at most
  // jtiCleanupBatch expired ids; when every slot is live it refuses ("full").
  async claimJti(hash, exp, now) {
    return await this.ctx.storage.transaction(async transaction => {
      let count = (await transaction.get(jtiCountKey)) ?? 0;
      const expired = await transaction.list({
        prefix: jtiExpiryPrefix, end: expiryKey(now + 1, ""), limit: jtiCleanupBatch,
      });
      for (const key of expired.keys()) {
        const old = key.slice(key.lastIndexOf(":") + 1);
        await transaction.delete(key);
        if (expiryKey(await transaction.get(jtiPrefix + old), old) === key) {
          await transaction.delete(jtiPrefix + old);
          count = Math.max(0, count - 1);
        }
      }
      const existing = await transaction.get(jtiPrefix + hash);
      if (existing !== undefined && existing > now) {
        await transaction.put(jtiCountKey, count);
        return "replay";
      }
      if (existing !== undefined) {
        await transaction.delete(expiryKey(existing, hash));
      } else if (count >= jtiCapacity) {
        await transaction.put(jtiCountKey, count);
        return "full";
      } else {
        count += 1;
      }
      await transaction.put(jtiPrefix + hash, exp);
      await transaction.put(expiryKey(exp, hash), 1);
      await transaction.put(jtiCountKey, count);
      return "created";
    });
  }

  async ready() {
    const container = this.ctx.container;
    const image = container.images.base;
    const lastImage = await this.ctx.storage.get(imageKey);
    if (container.running && lastImage !== image) {
      // Stop the old image's process now rather than waiting for Cloudflare to
      // idle it out, which took minutes and served 503s meanwhile. Sessions and
      // policy grants are in Durable Object storage, so nothing durable is lost,
      // and a new writer still only starts once the old one has exited.
      const exited = container.monitor().catch(() => {});
      await container.destroy();
      await exited;
      if (container.running) throw new Error("Previous Projects image is still stopping");
    }
    // Intercepts last until the container stops and can be registered on a
    // running one, so a restarted Durable Object that finds its container still
    // running installs it once per instance; a new container needs it again.
    // https://developers.cloudflare.com/containers/api/durable-object-container/#interceptoutboundhttp
    // Always installed: the one-use token store needs no key, and the other
    // slots still refuse when their key isn't configured.
    if (!container.running) this.interceptionReady = undefined;
    this.interceptionReady ??= container.interceptOutboundHttp(
      new URL(policyStoreOrigin).hostname,
      this.ctx.exports.ProjectsPolicyStore,
    ).catch(error => {
      this.interceptionReady = undefined;
      throw error;
    });
    await this.interceptionReady;
    if (!container.running) {
      const keys = [
        "PROJECTS_SIGNING_JWK", "PROJECTS_AUTHORITY_DID",
        "PROJECTS_PDS", "PROJECTS_SPACE_KEY", "PROJECTS_BIND",
      ];
      const env = Object.fromEntries(keys.map(key => {
        const value = this.env[key];
        if (!value) throw new Error("Projects configuration incomplete");
        return [key, value];
      }));
      // The roster is an optional migration fallback; without it the Space's
      // member records decide who belongs.
      if (this.env.PROJECTS_ROSTER) env.PROJECTS_ROSTER = this.env.PROJECTS_ROSTER;
      if (this.env.PROJECTS_ORIGIN) {
        env.PROJECTS_RESOURCE = `${this.env.PROJECTS_ORIGIN}/mcp`;
      }
      if (this.env.PROJECTS_REHEARSAL_PLC) {
        env.PROJECTS_REHEARSAL_PLC = this.env.PROJECTS_REHEARSAL_PLC;
        if (this.env.PROJECTS_REHEARSAL_INGRESS) {
          env.PROJECTS_REHEARSAL_INGRESS = this.env.PROJECTS_REHEARSAL_INGRESS;
        }
      }
      if (this.env.PROJECTS_MCP_KEY_B64) {
        env.PROJECTS_MCP_KEY_B64 = this.env.PROJECTS_MCP_KEY_B64;
      }
      if (this.env.PROJECTS_POLICY_KEY_B64) {
        env.PROJECTS_POLICY_WORKER = "1";
        env.PROJECTS_POLICY_KEY_B64 = this.env.PROJECTS_POLICY_KEY_B64;
      }
      if (this.env.PROJECTS_BROWSER_KEY_B64) {
        env.PROJECTS_BROWSER_WORKER = "1";
        env.PROJECTS_BROWSER_KEY_B64 = this.env.PROJECTS_BROWSER_KEY_B64;
      }
      container.start({ image, instance: "lite", enableInternet: true, env });
    }
    await container.setInactivityTimeout(idle);
    const backend = container.getTcpPort(port);
    for (let attempt = 0; attempt < 45; attempt++) {
      try {
        const health = await backend.fetch("http://container/healthz", { signal: AbortSignal.timeout(1000) });
        await health.body?.cancel();
        if (health.status === 204) {
          if (lastImage !== image) await this.ctx.storage.put(imageKey, image);
          return;
        }
      } catch {
        // Retry readiness only. User requests are forwarded once.
      }
      await scheduler.wait(200);
    }
    throw new Error("Projects container did not become ready");
  }

  async fetch(request) {
    this.starting ??= this.ready().finally(() => { this.starting = undefined; });
    try {
      await this.starting;
      const url = new URL(request.url);
      url.protocol = "http:";
      const forwarded = new Request(url, request);
      forwarded.headers.delete("host");
      return await this.ctx.container.getTcpPort(port).fetch(forwarded);
    } catch {
      return new Response("Projects is unavailable. Try again shortly.", {
        status: 503,
        headers: { "Cache-Control": "no-store", "Retry-After": "5" },
      });
    }
  }
}

// The container's sanitized failure diagnostic (src/diag.rs). It is logged
// only when every field is allowlisted, and never reaches the client.
const diagHeader = "x-crate-diag";
const diagStages = "pds_refresh|get_delegation_token|authorize_space_sync|get_space|pds_call|did_resolve|policy_read|policy_decode|browser_session_decode|replay_verify|catalog|index_read|local_store|storage|callback|connector_seed|connector_seal|connector_slot|connector_subject|connector_store|connector_restore|connector_outage";
const diagErrors = "other|AuthMissing|AuthRequired|InvalidToken|ExpiredToken|InvalidRequest|InvalidGrant|InvalidClient|InvalidDpopProof|UseDpopNonce|MethodNotImplemented|InternalServerError|UpstreamFailure|UpstreamTimeout|NotEnoughResources|RateLimitExceeded|AccountTakedown|AccountDeactivated|AccountNotFound|RepoNotFound|RecordNotFound|InvalidSwap|ScopeMissingError|InsufficientScope|SpaceNotFound|SpaceAlreadyExists|RecordAlreadyExists|Forbidden|NotFound|invalid_scope|invalid_request|unauthorized_client|unsupported_response_type|server_error|temporarily_unavailable|login_required|consent_required|interaction_required|account_selection_required";
const diagClasses = "xrpc_auth|xrpc_invalid|xrpc_other|network|decode|timeout|internal";
const diagPattern = new RegExp(`^stage=(${diagStages});status=(\\d{1,3});error=(${diagErrors});class=(${diagClasses});ref=([0-9a-f]{8})$`);

// Fixed labels for exact paths only, so no DID, board id or workspace key
// from the path reaches the log.
const diagRoutes = new Map([
  ["/boards", "boards"], ["/mcp", "mcp"], ["/oauth/atproto/callback", "callback"],
  ["/oauth/token", "token"], ["/oauth/authorize", "authorize"], ["/oauth/consent", "consent"],
  ["/oauth/register", "register"],
  ["/members", "members"], ["/spaces/mine", "spaces_mine"],
  ["/.well-known/did.json", "did_document"],
]);

// OAuth routes always log one fixed line ({event, route, method, status}), then any diagnostic,
// so a single sign-in attempt is visible in Workers Logs even without a
// diagnostic. Nothing from the URL, headers or body is included.
const oauthRoutes = new Set(["authorize", "callback", "consent", "token", "register"]);

function stripDiagnostic(response, pathname, label, method) {
  const route = label ?? diagRoutes.get(pathname) ?? "other";
  if (oauthRoutes.has(route)) {
    console.log(JSON.stringify({ event: "oauth", route, method: method === "GET" || method === "POST" ? method : "other", status: response.status }));
  }
  const value = response.headers.get(diagHeader);
  if (value === null) return response;
  const match = value.length <= 160 ? diagPattern.exec(value) : null;
  if (match) {
    console.log(JSON.stringify({
      diag: { stage: match[1], status: Number(match[2]), error: match[3], class: match[4], ref: match[5] },
      route,
      status: response.status,
    }));
  } else {
    console.log(JSON.stringify({ diag: "invalid", route, status: response.status }));
  }
  const stripped = new Response(response.body, response);
  stripped.headers.delete(diagHeader);
  return stripped;
}

// The container keys registration limits on CF-Connecting-IP alone. Cloudflare
// overwrites that header at the edge, and the container has no public port:
// it is reached only through this Worker's Durable Object binding. The Worker
// still sets it explicitly from the edge value it received, and drops it when
// there is none, so the container falls back to one shared bucket. Other
// client-address headers (X-Forwarded-For, True-Client-IP, X-Real-IP) are
// never consulted.
function withClientAddress(request) {
  const address = request.headers.get("cf-connecting-ip");
  const forwarded = new Request(request);
  forwarded.headers.delete("cf-connecting-ip");
  if (address && address.length <= 64) forwarded.headers.set("cf-connecting-ip", address);
  return forwarded;
}

// Security headers on every public response, including the Worker's own 404
// and 503. Values the container already set are kept. same-origin is the
// strictest Referrer-Policy that keeps same-origin POST Origin validation:
// under no-referrer, browsers send Origin: null on sign-in forms.
function withSecurityHeaders(response) {
  const secured = new Response(response.body, response);
  if (!secured.headers.has("X-Content-Type-Options")) secured.headers.set("X-Content-Type-Options", "nosniff");
  if (!secured.headers.has("Referrer-Policy")) secured.headers.set("Referrer-Policy", "same-origin");
  return secured;
}

export default {
  async fetch(request, env) {
    return withSecurityHeaders(await route(request, env));
  },
};

async function route(request, env) {
  {
    const url = new URL(request.url);
    const ownedSpaceMetadata = request.method === "GET" &&
      /^\/oauth\/atproto\/projects-owned-(?:members|policy|agent)\/did:plc:[a-z2-7]{24}\/workspace-[a-z0-9-]{1,38}$/.test(url.pathname);
    const ownedSpaceConsent = request.method === "POST" &&
      /^\/auth\/(?:members\/workspace-[a-z0-9-]{1,38}|policy\/workspace-[a-z0-9-]{1,38}(?:\/remove)?)$/.test(url.pathname);
    // Shared Atmosphere MCP action API, its service DID document, and the
    // owner's one-time agent guide consent.
    const actionApi = request.method === "POST" && /^\/api\/actions\/[a-z_]{1,40}$/.test(url.pathname);
    const didDocument = request.method === "GET" && url.pathname === "/.well-known/did.json";
    const guideConsent = request.method === "POST" && /^\/auth\/guide\/[a-z0-9-]{1,48}\/(?:enable|disable)$/.test(url.pathname);
    const guideMetadata = request.method === "GET" &&
      /^\/oauth\/atproto\/projects-guide\/did:plc:[a-z2-7]{24}\/[a-z0-9-]{1,48}$/.test(url.pathname);
    const actionRoute = actionApi || didDocument || guideConsent || guideMetadata;
    if (url.origin !== (env.PROJECTS_ORIGIN ?? productionOrigin) || (!paths.has(url.pathname) && !ownedSpaceMetadata && !ownedSpaceConsent && !actionRoute && !/^\/boards\/[a-z0-9-]{1,48}(?:\/invitations)?$/.test(url.pathname))) {
      return new Response("Not found", { status: 404, headers: { "Cache-Control": "no-store" } });
    }
    const response = stripDiagnostic(await env.PROJECTS.getByName("project.crate.social").fetch(withClientAddress(request)), url.pathname,
      actionApi ? "action_api" : guideConsent ? "guide_consent" : guideMetadata ? "guide_metadata" : undefined,
      request.method);
    // Older app images set no-referrer on native sign-in forms. This
    // compatibility header preserves same-site POST Origin validation.
    if (request.method === "GET" && browserFormPaths.has(url.pathname) && response.ok
        && response.headers.get("Content-Type")?.startsWith("text/html")) {
      const form = new Response(response.body, response);
      form.headers.set("Referrer-Policy", "same-origin");
      // Chromium checks form-action on redirects too. Older images return
      // a 303 directly, so permit only the configured HTTPS PDS.
      if (url.pathname !== "/auth/bootstrap" && env.PROJECTS_PDS) {
        const pds = new URL(env.PROJECTS_PDS);
        const csp = form.headers.get("Content-Security-Policy");
        if (pds.protocol === "https:" && csp?.includes("form-action 'self';")) {
          form.headers.set("Content-Security-Policy",
            csp.replace("form-action 'self';", `form-action 'self' ${pds.origin};`));
        }
      }
      return form;
    }
    return response;
  }
}
