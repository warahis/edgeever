import type { AppContext, AuthContext, Bindings } from "./api-context";
import { hashPassword } from "./auth-crypto";
import type { UserRow } from "./auth-routes";
import { getUserTotp, isTotpEnabled } from "./auth-totp";
import { createId, isoNow } from "./entity-utils";
import { ensureUserWorkspace } from "./workspace-provisioning";

/**
 * Optional sign-in through Cloudflare Access.
 *
 * A request that carries a valid, signed Access token for this application is
 * signed in as the configured administrator. Everything else, including a
 * hostname Access does not cover, keeps using the normal password and tokens.
 * Off unless both EDGE_EVER_ACCESS_TEAM_DOMAIN and EDGE_EVER_ACCESS_AUD are set.
 */
type AccessConfig = { team: string; audiences: string[] };

const KEY_TTL_MS = 60 * 60 * 1000;
const EARLY_REFETCH_MS = 60 * 1000;
const keyCache = new Map<string, { at: number; keys: Map<string, CryptoKey> }>();

const accessConfig = (env: Bindings): AccessConfig | null => {
  const team = (env.EDGE_EVER_ACCESS_TEAM_DOMAIN ?? "").trim().replace(/^https?:\/\//, "").replace(/\/$/, "");
  const audiences = (env.EDGE_EVER_ACCESS_AUD ?? "").split(",").map((value) => value.trim()).filter(Boolean);
  return team && audiences.length > 0 ? { team, audiences } : null;
};

const decodeBase64Url = (value: string) => {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(base64.padEnd(Math.ceil(base64.length / 4) * 4, "=")), (char) => char.charCodeAt(0));
};
const parsePart = (value: string) =>
  JSON.parse(new TextDecoder().decode(decodeBase64Url(value))) as Record<string, unknown>;

const signingKeys = async (team: string, keyId: string) => {
  const cached = keyCache.get(team);
  const age = cached ? Date.now() - cached.at : Number.POSITIVE_INFINITY;
  // An unknown key id refetches early because Access rotates keys, but at most
  // once a minute however many made-up tokens arrive.
  if (cached && age < (cached.keys.has(keyId) ? KEY_TTL_MS : EARLY_REFETCH_MS)) return cached.keys;

  const response = await fetch(`https://${team}/cdn-cgi/access/certs`);
  if (!response.ok) throw new Error(`Access signing keys returned ${response.status}`);
  const { keys: jwks = [] } = await response.json() as { keys?: Array<JsonWebKey & { kid?: string }> };
  const keys = new Map<string, CryptoKey>();
  for (const jwk of jwks) {
    if (jwk.kty !== "RSA" || !jwk.kid) continue;
    keys.set(jwk.kid, await crypto.subtle.importKey(
      "jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"],
    ));
  }
  keyCache.set(team, { at: Date.now(), keys });
  return keys;
};

const hasValidAccessToken = async (token: string, config: AccessConfig) => {
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  try {
    const header = parsePart(parts[0]);
    if (header.alg !== "RS256" || typeof header.kid !== "string") return false;
    const key = (await signingKeys(config.team, header.kid)).get(header.kid);
    if (!key) return false;
    const signed = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    if (!await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, decodeBase64Url(parts[2]), signed)) return false;

    const claims = parsePart(parts[1]);
    const audiences = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    const now = Math.floor(Date.now() / 1000);
    return claims.iss === `https://${config.team}`
      && audiences.some((audience) => config.audiences.includes(audience as string))
      // Service tokens carry no email; only people may open the workspace this way.
      && typeof claims.email === "string" && claims.email !== ""
      && typeof claims.exp === "number" && claims.exp > now
      && (typeof claims.nbf !== "number" || claims.nbf <= now + 60);
  } catch (error) {
    console.warn("EdgeEver could not verify a Cloudflare Access token", error);
    return false;
  }
};

/** Returns the administrator when Access has already signed this visitor in. */
export const getAccessUser = async (context: AppContext): Promise<UserRow | null> => {
  const config = accessConfig(context.env);
  const token = context.req.header("Cf-Access-Jwt-Assertion");
  if (!config || !token || !await hasValidAccessToken(token, config)) return null;

  const { storage: { db } } = context.env;
  const username = context.env.EDGE_EVER_AUTH_USERNAME?.trim() || "admin";
  const findUser = () => db.prepare(
    `SELECT id, username, password_hash, display_name, is_disabled FROM users WHERE username = ?`,
  ).bind(username).first<UserRow>();

  let user = await findUser();
  if (!user) {
    // Same account the first password sign-in would create, so the configured
    // password keeps working for the apps.
    const passwordHash = context.env.EDGE_EVER_AUTH_PASSWORD_HASH?.trim()
      || (context.env.EDGE_EVER_AUTH_PASSWORD ? await hashPassword(context.env.EDGE_EVER_AUTH_PASSWORD) : "");
    if (!passwordHash) return null;
    const now = isoNow();
    await db.prepare(
      `INSERT OR IGNORE INTO users (id, username, password_hash, display_name, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
    ).bind(createId("usr"), username, passwordHash, username, now, now).run();
    user = await findUser();
  }
  if (!user || user.is_disabled) return null;
  // An account with two-step verification still has to complete it.
  return isTotpEnabled(await getUserTotp(db, user.id)) ? null : user;
};

/**
 * Authenticates a single request from its Access token, without a session.
 * For clients such as MCP connectors, which sign in through Access on every
 * request and never keep the session cookie.
 */
export const authenticateAccessRequest = async (context: AppContext): Promise<AuthContext | null> => {
  const user = await getAccessUser(context);
  if (!user) return null;
  const workspace = await ensureUserWorkspace(
    context.env.storage.db, user.id, user.username, context.req.header("accept-language"),
  );
  return {
    kind: "user",
    actorType: "user",
    actorId: user.id,
    username: user.username,
    displayName: user.display_name,
    scopes: [],
    workspaceId: workspace.workspaceId,
    role: workspace.role,
  };
};
