import { DurableObject, WorkerEntrypoint } from "cloudflare:workers";

const productionOrigin = "https://project.crate.social";
const port = 8084;
const idle = 10 * 60 * 1000;
const imageKey = "active-image";
const browserFormPaths = new Set(["/auth/human", "/auth/setup", "/auth/bootstrap"]);
const paths = new Set([
  "/", "/healthz", "/mcp", "/projects-agent-prompt.txt", "/projects-icon.png", "/auth/human", "/auth/agent", "/auth/signout", "/auth/setup", "/auth/bootstrap",
  "/boards", "/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-authorization-server",
  "/oauth/atproto/client-metadata.json", "/oauth/atproto/projects-setup-metadata.json", "/oauth/atproto/callback",
  "/oauth/atproto/projects-browser-metadata.json",
  "/oauth/atproto/projects-personal-setup-metadata.json", "/oauth/atproto/projects-personal-metadata.json",
  "/members", "/members/remove", "/members/import-roster", "/spaces/mine",
  "/auth/members", "/oauth/atproto/projects-members-metadata.json",
  "/auth/policy", "/auth/policy/remove", "/oauth/atproto/projects-policy-metadata.json",
  "/auth/spaces", "/oauth/atproto/projects-spaces-metadata.json", "/oauth/atproto/projects-create-space-metadata.json",
  "/oauth/authorize", "/oauth/consent", "/oauth/token", "/oauth/revoke",
]);

const policyStoreOrigin = "http://projects-policy-store.internal";
const policyStoreKey = "projects-owner-policy-v1";
const maxPolicyGrantBytes = 64 * 1024;
const maxFirstSeenBytes = 4 * 1024 * 1024;
const firstSeenMarker = "first-seen-epoch-v1";

export class ProjectsPolicyStore extends WorkerEntrypoint {
  async fetch(request) {
    const url = new URL(request.url);
    const workspaceSlot = /^\/grant\/(policy-[A-Za-z0-9_-]{43})$/.exec(url.pathname);
    const connectorSlot = /^\/connector-session\/([A-Za-z0-9_-]{43})$/.exec(url.pathname);
    const browserSlot = /^\/browser-session\/([A-Za-z0-9_-]{43})$/.exec(url.pathname);
    const indexSlot = /^\/space-index\/([A-Za-z0-9_-]{43})$/.exec(url.pathname);
    const firstSeenSlot = /^\/first-seen\/([A-Za-z0-9_-]{43})$/.exec(url.pathname);
    if (firstSeenSlot && url.origin === policyStoreOrigin && !url.search) {
      return await this.firstSeen(request, firstSeenSlot[1]);
    }
    if (url.origin !== policyStoreOrigin || url.search ||
        (url.pathname !== "/grant" && !workspaceSlot && !browserSlot && !connectorSlot && !indexSlot) ||
        (connectorSlot && !this.env.PROJECTS_MCP_KEY_B64) ||
        (browserSlot && !this.env.PROJECTS_BROWSER_KEY_B64)) {
      return new Response(null, { status: 404 });
    }
    let key = policyStoreKey;
    if (workspaceSlot) key = `${policyStoreKey}:${workspaceSlot[1]}`;
    if (connectorSlot) key = `projects-connector-session-v1:${connectorSlot[1]}`;
    if (browserSlot) key = `projects-browser-session-v1:${browserSlot[1]}`;
    if (indexSlot) key = `projects-space-index-v1:${indexSlot[1]}`;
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

  async firstSeen(request, spaceId) {
    const headers = { "Cache-Control": "no-store", "content-type": "application/json" };
    if (request.method !== "POST") return new Response(null, { status: 405, headers });
    if (request.headers.get("content-type") !== "application/json") return new Response(null, { status: 415, headers });
    const text = await request.text();
    if (text.length > maxFirstSeenBytes) return new Response(null, { status: 413, headers });
    let body;
    try {
      body = JSON.parse(text);
    } catch {
      return new Response(null, { status: 400, headers });
    }
    if (!Array.isArray(body?.keys) || body.keys.some(key =>
      ["repo", "collection", "rkey", "cid"].some(field => typeof key?.[field] !== "string") ||
      (key.role !== undefined && typeof key.role !== "string"))) {
      return new Response(null, { status: 400, headers });
    }
    const reply = await this.env.PROJECTS.getByName("project.crate.social").recordFirstSeen(spaceId, {
      keys: body.keys, complete: body.complete === true, known: body.known === true, known_in_index: body.known_in_index === true,
    });
    return reply ? new Response(JSON.stringify(reply), { headers }) : new Response(null, { status: 503, headers });
  }
}

export class ProjectsContainer extends DurableObject {
  starting;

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

  // First-seen times for Projects records (option C of the lease-time design):
  // one batch per verified round, one time from this object's clock, in one
  // transaction. Returns null while a point-in-time restore is being applied.
  async recordFirstSeen(spaceId, { keys, complete, known, known_in_index: knownInIndex }) {
    const storage = this.ctx.storage;
    const sql = storage.sql;
    const marked = await storage.get(firstSeenMarker);
    const hasMeta = sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'").toArray().length;
    const restoreTo = hasMeta ? sql.exec("SELECT value FROM meta WHERE key = 'restore_to_ms'").toArray()[0]?.value : undefined;
    if (restoreTo !== undefined) {
      // An operator asked for point-in-time recovery (see deploy/projects/README.md).
      sql.exec("DELETE FROM meta WHERE key = 'restore_to_ms'");
      const undo = await storage.getCurrentBookmark();
      const bookmark = await storage.getBookmarkForTime(Number(restoreTo));
      await storage.onNextSessionRestoreBookmark(bookmark);
      console.log(`projects first-seen: restoring to ${restoreTo} (bookmark ${bookmark}); undo bookmark ${undo}`);
      this.ctx.abort();
      return null;
    }
    const reply = storage.transactionSync(() => {
      const missing = !sql.exec("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'first_seen'").toArray().length;
      if (missing) {
        sql.exec(`CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
          CREATE TABLE IF NOT EXISTS space_cutover (space_id TEXT PRIMARY KEY, cutover_ms INTEGER, reset_ms INTEGER, next_batch INTEGER NOT NULL DEFAULT 1);
          CREATE TABLE first_seen (space_id TEXT NOT NULL, repo TEXT NOT NULL, collection TEXT NOT NULL, rkey TEXT NOT NULL, cid TEXT NOT NULL,
            seen_ms INTEGER NOT NULL, batch INTEGER NOT NULL, legacy INTEGER NOT NULL, member_role TEXT,
            PRIMARY KEY (space_id, repo, collection, rkey, cid))`);
        sql.exec("INSERT OR REPLACE INTO meta VALUES ('table_epoch', ?), ('origin', ?)", crypto.randomUUID(), marked ? "recreated" : "fresh");
        if (marked) console.error("projects first-seen: tables were missing and have been recreated; Spaces with history fail closed");
      }
      const meta = Object.fromEntries(sql.exec("SELECT key, value FROM meta").toArray().map(row => [row.key, row.value]));
      const epoch = meta.table_epoch;
      const now = Date.now();
      const insert = (key, batch, legacy) => sql.exec(
        "INSERT OR IGNORE INTO first_seen VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        spaceId, key.repo, key.collection, key.rkey, key.cid, now, batch, legacy ? 1 : 0, key.role ?? null);
      const cutover = sql.exec("SELECT cutover_ms, reset_ms, next_batch FROM space_cutover WHERE space_id = ?", spaceId).toArray()[0];
      if (!cutover || cutover.cutover_ms === null) {
        if (!cutover && (known || (meta.origin === "recreated" && knownInIndex))) return { status: "lost", epoch };
        if (!complete) return { status: "pending", epoch };
        // Cutover: this complete round is the legacy history.
        sql.exec("DELETE FROM first_seen WHERE space_id = ?", spaceId);
        for (const key of keys) insert(key, 0, true);
        sql.exec("INSERT OR REPLACE INTO space_cutover VALUES (?, ?, ?, 1)", spaceId, now, cutover?.reset_ms ?? null);
        console.log(`projects first-seen: ${spaceId} cut over at ${now}${cutover ? " after an operator reset" : ""}`);
      } else {
        const exists = key => sql.exec(
          "SELECT 1 FROM first_seen WHERE space_id = ? AND repo = ? AND collection = ? AND rkey = ? AND cid = ?",
          spaceId, key.repo, key.collection, key.rkey, key.cid).toArray().length;
        const fresh = keys.filter(key => !exists(key));
        if (fresh.length) {
          for (const key of fresh) insert(key, cutover.next_batch, false);
          sql.exec("UPDATE space_cutover SET next_batch = next_batch + 1 WHERE space_id = ?", spaceId);
        }
      }
      const { cutover_ms, reset_ms } = sql.exec("SELECT cutover_ms, reset_ms FROM space_cutover WHERE space_id = ?", spaceId).one();
      const row = stored => ({
        repo: stored.repo, collection: stored.collection, rkey: stored.rkey, cid: stored.cid,
        seen_ms: stored.seen_ms, batch: stored.batch, legacy: stored.legacy === 1,
        ...(stored.member_role === null ? {} : { role: stored.member_role }),
      });
      const rows = keys.flatMap(key => sql.exec(
        "SELECT * FROM first_seen WHERE space_id = ? AND repo = ? AND collection = ? AND rkey = ? AND cid = ?",
        spaceId, key.repo, key.collection, key.rkey, key.cid).toArray().map(row));
      const members = sql.exec(
        "SELECT * FROM first_seen WHERE space_id = ? AND collection = 'social.crate.projects.member'", spaceId).toArray().map(row);
      return { status: "ok", epoch, cutover_ms, reset_ms, rows, members };
    });
    if (!marked) await storage.put(firstSeenMarker, true);
    return reply;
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
      if (this.env.PROJECTS_POLICY_KEY_B64 || this.env.PROJECTS_MCP_KEY_B64 || this.env.PROJECTS_BROWSER_KEY_B64) {
        await container.interceptOutboundHttp(
          new URL(policyStoreOrigin).hostname,
          this.ctx.exports.ProjectsPolicyStore,
        );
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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const ownedSpaceMetadata = request.method === "GET" &&
      /^\/oauth\/atproto\/projects-owned-(?:members|policy|agent)\/did:plc:[a-z2-7]{24}\/workspace-[a-z0-9-]{1,38}$/.test(url.pathname);
    const ownedSpaceConsent = request.method === "POST" &&
      /^\/auth\/(?:members\/workspace-[a-z0-9-]{1,38}|policy\/workspace-[a-z0-9-]{1,38}(?:\/remove)?)$/.test(url.pathname);
    if (url.origin !== (env.PROJECTS_ORIGIN ?? productionOrigin) || (!paths.has(url.pathname) && !ownedSpaceMetadata && !ownedSpaceConsent && !/^\/boards\/[a-z0-9-]{1,48}(?:\/invitations)?$/.test(url.pathname))) {
      return new Response("Not found", { status: 404, headers: { "Cache-Control": "no-store" } });
    }
    const response = await env.PROJECTS.getByName("project.crate.social").fetch(request);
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
  },
};
