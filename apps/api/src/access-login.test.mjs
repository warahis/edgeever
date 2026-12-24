import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { Database } from "bun:sqlite";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fetchEdgeEverApp } from "./index.ts";
import { createSelfHostedStorageAdapter } from "./self-hosted-storage-adapter.ts";

const MIGRATIONS = resolve(import.meta.dir, "../../../migrations");
const TEAM = "team.cloudflareaccess.com";
const ctx = { waitUntil: () => undefined, passThroughOnException: () => undefined };
const b64 = (value) => Buffer.from(value).toString("base64url");
const realFetch = globalThis.fetch;
let keys;
let strangerKeys;

beforeAll(async () => {
  const make = () => crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true, ["sign", "verify"],
  );
  keys = await make();
  strangerKeys = await make();
  const jwk = { ...await crypto.subtle.exportKey("jwk", keys.publicKey), kid: "k1" };
  globalThis.fetch = (input, init) => String(input) === `https://${TEAM}/cdn-cgi/access/certs`
    ? Promise.resolve(Response.json({ keys: [jwk] }))
    : realFetch(input, init);
});
afterAll(() => { globalThis.fetch = realFetch; });

const token = async (claims = {}, { signer = keys, header = {} } = {}) => {
  const body = `${b64(JSON.stringify({ alg: "RS256", kid: "k1", ...header }))}.${b64(JSON.stringify({
    iss: `https://${TEAM}`, aud: ["tag"], email: "person@example.com", exp: Math.floor(Date.now() / 1000) + 600, ...claims,
  }))}`;
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", signer.privateKey, new TextEncoder().encode(body));
  return `${body}.${b64(new Uint8Array(signature))}`;
};

const withEnv = async (run, overrides = {}) => {
  const dir = mkdtempSync(join(tmpdir(), "edgeever-access-test-"));
  const sqlite = new Database(":memory:");
  sqlite.exec("PRAGMA foreign_keys = ON;");
  for (const file of readdirSync(MIGRATIONS).filter((name) => name.endsWith(".sql")).sort()) {
    sqlite.exec(readFileSync(join(MIGRATIONS, file), "utf8"));
  }
  const env = {
    storage: createSelfHostedStorageAdapter(sqlite, dir),
    EDGE_EVER_AUTH_PASSWORD: "correct horse battery",
    EDGE_EVER_ACCESS_TEAM_DOMAIN: TEAM,
    EDGE_EVER_ACCESS_AUD: "tag",
    ...overrides,
  };
  const request = (path, init) => fetchEdgeEverApp(new Request(`https://space.example.com${path}`, init), env, ctx);
  const session = (assertion, headers = {}) => request("/api/v1/auth/session", {
    headers: { ...(assertion ? { "Cf-Access-Jwt-Assertion": assertion } : {}), ...headers },
  });
  try { await run({ sqlite, request, session }); } finally {
    sqlite.close();
    rmSync(dir, { recursive: true, force: true });
  }
};

describe("Cloudflare Access sign-in", () => {
  it("signs in a verified visitor and keeps the password working", () => withEnv(async ({ sqlite, request, session }) => {
    const first = await session(await token());
    expect(await first.json()).toMatchObject({ authenticated: true, user: { username: "admin", role: "owner" } });
    const cookie = first.headers.get("set-cookie").split(";")[0];
    expect((await request("/api/v1/memos", { headers: { Cookie: cookie } })).status).toBe(200);

    // A visitor who already has a session does not get another one.
    expect((await session(await token(), { Cookie: cookie })).headers.get("set-cookie")).toBeNull();
    expect(sqlite.query("SELECT COUNT(*) AS n FROM sessions").get().n).toBe(1);

    const login = await request("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "admin", password: "correct horse battery" }),
    });
    expect(login.status).toBe(200);
    expect(sqlite.query("SELECT COUNT(*) AS n FROM users").get().n).toBe(1);
  }));

  it("refuses every token Access did not issue for this app", () => withEnv(async ({ sqlite, session }) => {
    const past = Math.floor(Date.now() / 1000) - 5;
    const bad = [
      undefined,
      "a.b.c",
      await token({}, { signer: strangerKeys }),
      await token({}, { header: { alg: "none" } }),
      await token({}, { header: { kid: "other" } }),
      await token({ aud: ["another-app"] }),
      await token({ iss: "https://other.cloudflareaccess.com" }),
      await token({ exp: past }),
      await token({ exp: undefined }),
      await token({ email: undefined }),
    ];
    for (const assertion of bad) {
      const response = await session(assertion);
      expect(await response.json()).toMatchObject({ authenticated: false, user: null });
      expect(response.headers.get("set-cookie")).toBeNull();
    }
    expect(sqlite.query("SELECT COUNT(*) AS n FROM users").get().n).toBe(0);
  }));

  it("stays off until both settings are present", async () => {
    for (const missing of ["EDGE_EVER_ACCESS_TEAM_DOMAIN", "EDGE_EVER_ACCESS_AUD"]) {
      await withEnv(async ({ session }) => {
        expect((await (await session(await token())).json()).authenticated).toBe(false);
      }, { [missing]: "" });
    }
  });

  it("does not open a disabled account", () => withEnv(async ({ sqlite, session }) => {
    await session(await token());
    sqlite.exec("UPDATE users SET is_disabled = 1; INSERT INTO users (id, username, password_hash, created_at, updated_at) VALUES ('usr_2', 'other', 'x', '', '');");
    expect((await (await session(await token())).json()).authenticated).toBe(false);
  }));

  const mcp = (request, headers, payload = { jsonrpc: "2.0", id: 1, method: "tools/list" }) => request("/mcp", {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", ...headers },
    body: JSON.stringify(payload),
  });

  it("lets an MCP client in through Access without creating a session", () => withEnv(async ({ sqlite, request }) => {
    // Access may pass its own bearer token along; EdgeEver does not know it.
    const headers = { "Cf-Access-Jwt-Assertion": await token(), Authorization: "Bearer access-oauth-token" };
    const list = await mcp(request, headers);
    expect(list.status).toBe(200);
    expect((await list.json()).result.tools.length).toBeGreaterThan(0);

    const call = await mcp(request, headers, {
      jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "get_current_user", arguments: {} },
    });
    expect((await call.json()).result).toMatchObject({ isError: false });
    expect(sqlite.query("SELECT COUNT(*) AS n FROM sessions").get().n).toBe(0);
  }));

  it("keeps MCP closed without a valid Access token or from another site", () => withEnv(async ({ request }) => {
    expect((await mcp(request, {})).status).toBe(401);
    expect((await mcp(request, { "Cf-Access-Jwt-Assertion": await token({ aud: ["another-app"] }) })).status).toBe(401);
    expect((await mcp(request, {
      "Cf-Access-Jwt-Assertion": await token(), Origin: "https://evil.example",
    })).status).toBe(403);
  }));

  it("only opens MCP this way, not the rest of the API", () => withEnv(async ({ request }) => {
    const headers = { "Cf-Access-Jwt-Assertion": await token() };
    expect((await request("/api/v1/memos", { headers })).status).toBe(401);
  }));
});
